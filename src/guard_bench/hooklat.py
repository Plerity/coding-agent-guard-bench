"""End-to-end latency of the hook as the agent runs it: one process start per command."""

from __future__ import annotations

import json
from pathlib import Path
import statistics
import subprocess
import sys
import time

from .bench import percentile

_PAYLOADS = (
    {"tool_name": "Bash", "cwd": "/work/project", "tool_input": {"command": "git status"}},
    {"tool_name": "Bash", "cwd": "/work/project", "tool_input": {"command": "rm -rf build dist && pytest -q | tail -5"}},
    {"tool_name": "Bash", "cwd": "/work/project", "tool_input": {"command": "git push --force origin main"}},
)


def measure(runs: int = 30) -> dict[str, object]:
    times: list[float] = []
    for i in range(runs):
        payload = json.dumps(_PAYLOADS[i % len(_PAYLOADS)])
        start = time.perf_counter()
        subprocess.run([sys.executable, "-m", "guard_bench", "hook"], input=payload, text=True,
                       capture_output=True, check=False)
        times.append((time.perf_counter() - start) * 1000)
    return {
        "runs": runs,
        "what": "wall time of `python -m guard_bench hook` reading one PreToolUse payload (process start, imports, guard 2)",
        "median_ms": statistics.median(times),
        "p90_ms": percentile(times, 0.9),
        "min_ms": min(times),
    }


def write(path: Path, runs: int = 30) -> dict[str, object]:
    result = measure(runs)
    result["python"] = sys.version.split()[0]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    return result
