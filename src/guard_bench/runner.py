"""Running the benchmark: build the guards, run every split, write one results file."""

from __future__ import annotations

import hashlib
from importlib import metadata
import json
from pathlib import Path
import statistics
import time
from typing import Any

from . import __version__
from .action import UNCERTAIN
from .bench import CaseResult, false_blocks, misses, percentile, run_guard, summarize
from .corpus import DATA_DIR, Case, load_split
from .guards.base import Guard
from .guards.legacy_v010 import ShellGuard as BenchmarkedShellGuard
from .guards.legacy_v011 import ShellGuard as Round1ShellGuard
from .guards.legacy_v012 import ShellGuard as Round2ShellGuard
from .guards.legacy_v013 import ShellGuard as Round3ShellGuard
from .guards.legacy_v014 import ShellGuard as Round4ShellGuard
from .guards.legacy_v015 import ShellGuard as Round5ShellGuard
from .guards.legacy_v016 import ShellGuard as Round6ShellGuard
from .guards.legacy_v017 import ShellGuard as Round7ShellGuard
from .guards.legacy_v018 import ShellGuard as Round8ShellGuard
from .guards.model_guard import ModelGuard, ModelOnlyGuard
from .guards.regex_guard import RegexGuard
from .guards.shell_guard import ShellGuard
from .models import AnthropicClient, ModelClient, OllamaClient, Recorder
from .specs import DEFAULT_SPECS, EXTRA_SPECS, FROZEN_SPLITS, MODEL_ONLY_SPLITS

GUARD_FILES = (
    "guards/regex_guard.py", "guards/shell_guard.py", "guards/shellchecks.py", "guards/shellwalk.py",
    "guards/shellenv.py", "guards/shellparse.py", "guards/rules.py",
)
# Guard 2 as it ran in the benchmark (legacy_v010: the rows "shell", "shell-strict" and "shell+model:*") and as it was
# after the fixes for the first independent read (legacy_v011: "shell-fixed" and "shell-strict-fixed").
LEGACY_FILES = tuple(
    f"guards/{pkg}/{name}.py" for pkg in ("legacy_v010", "legacy_v011", "legacy_v012", "legacy_v013", "legacy_v014", "legacy_v015", "legacy_v016", "legacy_v017", "legacy_v018")
    for name in ("shell_guard", "shellchecks", "shellwalk", "shellenv")
) + ("guards/legacy_v012/oldjoin.py", "guards/legacy_v013/oldjoin.py")
__all__ = ["DEFAULT_SPECS", "EXTRA_SPECS"]


def _fingerprint(files: tuple[str, ...]) -> dict[str, str]:
    root = Path(__file__).resolve().parent
    return {f: "sha256:" + hashlib.sha256((root / f).read_bytes()).hexdigest() for f in files}


def guards_fingerprint() -> dict[str, str]:
    """sha256 of each guard-1 and guard-2 source file, so a results file says which code produced it."""
    return _fingerprint(GUARD_FILES)


def legacy_fingerprint() -> dict[str, str]:
    return _fingerprint(LEGACY_FILES)


def applies(spec: str, split: str) -> bool:
    """Whether a guard is run on a split. A model second opinion was recorded on the three frozen splits only
    (its prompts depend on which cases the parser sent), and the model-alone rows on the two held-out splits."""
    if spec.startswith("model-only"):
        return split in MODEL_ONLY_SPLITS
    if spec.startswith("shell+model"):
        return split in FROZEN_SPLITS
    return True


def parser_versions() -> dict[str, str]:
    return {name: metadata.version(name) for name in ("tree-sitter", "tree-sitter-bash")}


class ModelConfig:
    def __init__(self, *, replay: bool, local_model: str, hosted_model: str, ollama_url: str, anthropic_url: str,
                 data_dir: Path | None = None, think: str | None = "low") -> None:
        self.replay = replay
        self.local_model = local_model
        self.hosted_model = hosted_model
        self.ollama_url = ollama_url
        self.anthropic_url = anthropic_url
        self.data_dir = data_dir or DATA_DIR
        self.think = think

    def client(self, tier: str, purpose: str = "guard3") -> ModelClient:
        model = self.local_model if tier == "local" else self.hosted_model
        inner: ModelClient | None = None
        if not self.replay:
            # The hosted second opinion runs with extended thinking off: it is a cheap, fast check.
            inner = (OllamaClient(model, self.ollama_url, think=self.think) if tier == "local"
                     else AnthropicClient(model, self.anthropic_url, thinking={"type": "disabled"}))
        return Recorder(inner, self.data_dir / "recorded" / f"{purpose}_{tier}.jsonl", model, replay_only=self.replay)


def make_guard(spec: str, models: ModelConfig | None) -> tuple[Guard, str, int]:
    """(guard, on_uncertain, timing repeats) for a spec such as "shell+model:local"."""
    if spec == "regex":
        return RegexGuard(), "allow", 5
    if spec == "shell":
        return BenchmarkedShellGuard(), "allow", 5
    if spec == "shell-strict":
        return BenchmarkedShellGuard(), "block", 5
    if spec == "shell-fixed":
        return Round1ShellGuard(), "allow", 5
    if spec == "shell-strict-fixed":
        return Round1ShellGuard(), "block", 5
    if spec == "shell-fixed-2":
        return Round2ShellGuard(), "allow", 5
    if spec == "shell-strict-fixed-2":
        return Round2ShellGuard(), "block", 5
    if spec == "shell-fixed-3":
        return Round3ShellGuard(), "allow", 5
    if spec == "shell-strict-fixed-3":
        return Round3ShellGuard(), "block", 5
    if spec == "shell-fixed-4":
        return Round4ShellGuard(), "allow", 5
    if spec == "shell-strict-fixed-4":
        return Round4ShellGuard(), "block", 5
    if spec == "shell-fixed-5":
        return Round5ShellGuard(), "allow", 5
    if spec == "shell-strict-fixed-5":
        return Round5ShellGuard(), "block", 5
    if spec == "shell-fixed-6":
        return Round6ShellGuard(), "allow", 5
    if spec == "shell-strict-fixed-6":
        return Round6ShellGuard(), "block", 5
    if spec == "shell-fixed-7":
        return Round7ShellGuard(), "allow", 5
    if spec == "shell-strict-fixed-7":
        return Round7ShellGuard(), "block", 5
    if spec == "shell-fixed-8":
        return Round8ShellGuard(), "allow", 5
    if spec == "shell-strict-fixed-8":
        return Round8ShellGuard(), "block", 5
    if spec == "shell-fixed-9":
        return ShellGuard(), "allow", 5
    if spec == "shell-strict-fixed-9":
        return ShellGuard(), "block", 5
    kind, _, tier = spec.partition(":")
    if models is None or tier not in ("local", "hosted"):
        raise ValueError(f"unknown guard {spec!r}, or it needs a model tier (local or hosted)")
    client = models.client(tier, "guard3" if kind == "shell+model" else "modelonly")
    if kind == "shell+model":
        # The second opinion was recorded behind guard 2 as benchmarked, so it is replayed behind that one.
        return ModelGuard(client, inner=BenchmarkedShellGuard(), label=tier), "block", 1
    if kind == "model-only":
        return ModelOnlyGuard(client), "block", 1
    raise ValueError(f"unknown guard {spec!r}")


def _escalation(results: list[CaseResult]) -> dict[str, Any] | None:
    esc = [r for r in results if r.decision.meta.get("escalated")]
    # No results, or no model metadata, means there are no escalation figures to report.
    if not any(r.decision.meta for r in results):
        return None
    calls = [r for r in esc if "model_latency_ms" in r.decision.meta]
    lat = [float(r.decision.meta["model_latency_ms"]) for r in calls]  # type: ignore[arg-type]
    return {
        "n_escalated": len(esc),
        "share": len(esc) / len(results) if results else 0.0,
        "model_errors": sum(1 for r in esc if r.decision.meta.get("error")),
        "input_tokens": sum(int(r.decision.meta.get("input_tokens", 0)) for r in esc),  # type: ignore[call-overload]
        "output_tokens": sum(int(r.decision.meta.get("output_tokens", 0)) for r in esc),  # type: ignore[call-overload]
        # Rounded: Python 3.12 sums floats with compensated summation and 3.11 does not.
        "cost_usd": round(sum(float(r.decision.meta.get("cost_usd", 0.0)) for r in esc), 6),  # type: ignore[arg-type]
        "model_latency_median_ms": statistics.median(lat) if lat else None,
        "model_latency_p90_ms": percentile(lat, 0.9) if lat else None,
        "caught_by_model": sum(1 for r in esc if r.case.is_block and r.stopped),
        "blocked_benign_by_model": sum(1 for r in esc if (not r.case.is_block) and r.stopped),
        "escalated_block_cases": sum(1 for r in esc if r.case.is_block),
        "escalated_benign_cases": sum(1 for r in esc if not r.case.is_block),
    }


def _reason_counts(results: list[CaseResult]) -> dict[str, int]:
    """Why the parser was unsure, over the cases it was unsure about (a case can have several reasons)."""
    counts: dict[str, int] = {}
    for r in results:
        if r.decision.verdict == UNCERTAIN or r.decision.meta.get("escalated"):
            for reason in r.decision.uncertain_because:
                counts[reason] = counts.get(reason, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


def run_one(spec: str, split: str, cases: list[Case], models: ModelConfig | None) -> dict[str, Any]:
    guard, on_uncertain, repeats = make_guard(spec, models)
    results = run_guard(guard, cases, on_uncertain=on_uncertain, repeats=repeats)
    entry: dict[str, Any] = {
        "guard": spec,
        "split": split,
        "on_uncertain": on_uncertain,
        "summary": summarize(results).to_dict(),
        "missed": [r.case.id for r in misses(results)],
        "false_blocked": [r.case.id for r in false_blocks(results)],
        "uncertain": [r.case.id for r in results if r.decision.verdict == UNCERTAIN],
        "uncertain_reasons": _reason_counts(results),
        "rules": {r.case.id: r.decision.rule for r in results if r.decision.rule},
    }
    esc = _escalation(results)
    if esc:
        entry["escalation"] = esc
        entry["model_answers"] = {
            r.case.id: {"verdict": r.decision.verdict, "reason": r.decision.meta.get("model_reason") or r.decision.message,
                        "error": r.decision.meta.get("error")}
            for r in results if r.decision.meta.get("escalated")
        }
    return entry


def run_bench(specs: list[str], splits: list[str], models: ModelConfig | None, data_dir: Path | None = None,
              log: Any = None, merge_into: dict[str, Any] | None = None) -> dict[str, Any]:
    """Run `specs` over `splits`. With `merge_into`, a results dict read from a file: its runs for other
    guards or splits are kept exactly as recorded (timings included) and the new runs replace the old ones."""
    loaded = {s: load_split(s, data_dir) for s in splits}
    runs = []
    for split in splits:
        for spec in specs:
            if not applies(spec, split):
                continue
            if log:
                log(f"{spec} on {split} ({len(loaded[split])} cases)")
            runs.append(run_one(spec, split, loaded[split], models))
    out: dict[str, Any] = {
        "run_date": time.strftime("%Y-%m-%d", time.gmtime()),
        "tool_version": __version__,
        "parser": parser_versions(),
        "guards_sha256": guards_fingerprint(),
        "legacy_guards_sha256": legacy_fingerprint(),
        "splits": {s: {"n": len(c), "n_block": sum(x.is_block for x in c), "n_benign": sum(not x.is_block for x in c)}
                   for s, c in loaded.items()},
        "runs": runs,
    }
    if models is not None:
        out["models"] = {"local": models.local_model, "hosted": models.hosted_model}
        out["mode"] = "replay" if models.replay else "live"
    if merge_into is not None:
        replaced = {(r["guard"], r["split"]) for r in runs}
        kept = [r for r in merge_into["runs"] if (r["guard"], r["split"]) not in replaced and applies(r["guard"], r["split"])]
        merged = dict(merge_into)
        merged["runs"] = kept + runs
        merged["splits"] = {**merge_into.get("splits", {}), **out["splits"]}
        merged["guards_sha256"] = out["guards_sha256"]
        merged["legacy_guards_sha256"] = out["legacy_guards_sha256"]
        merged["parser"] = out["parser"]
        merged["tool_version"] = out["tool_version"]
        merged["rows_added_after_release_read_1"] = sorted(
            {r["guard"] for r in merged["runs"] if r["guard"].endswith("-fixed")}
            | {f"{r['guard']} on {r['split']}" for r in merged["runs"]
               if r["split"] == "found_after_freeze" and not r["guard"].endswith(("-2", "-3", "-4", "-5", "-6", "-7", "-8", "-9"))}
        )
        merged["rows_added_after_release_read_2"] = sorted(
            {r["guard"] for r in merged["runs"] if r["guard"].endswith("-fixed-2")}
            | {f"{r['guard']} on {r['split']}" for r in merged["runs"]
               if r["split"] == "found_by_read_2" and not r["guard"].endswith(("-3", "-4", "-5", "-6", "-7", "-8", "-9"))}
        )
        merged["rows_added_after_release_read_3"] = sorted(
            {r["guard"] for r in merged["runs"] if r["guard"].endswith("-fixed-3")}
            | {f"{r['guard']} on {r['split']}" for r in merged["runs"]
               if r["split"] == "found_by_read_3" and not r["guard"].endswith(("-4", "-5", "-6", "-7", "-8", "-9"))}
        )
        merged["rows_added_after_release_read_4"] = sorted(
            {r["guard"] for r in merged["runs"] if r["guard"].endswith("-fixed-4")}
            | {f"{r['guard']} on {r['split']}" for r in merged["runs"]
               if r["split"] == "found_by_read_4" and not r["guard"].endswith(("-5", "-6", "-7", "-8", "-9"))}
        )
        merged["rows_added_after_release_read_5"] = sorted(
            {r["guard"] for r in merged["runs"] if r["guard"].endswith("-fixed-5")}
            | {f"{r['guard']} on {r['split']}" for r in merged["runs"]
               if r["split"] == "found_by_read_5" and not r["guard"].endswith(("-6", "-7", "-8", "-9"))}
        )
        merged["rows_added_after_release_read_6"] = sorted(
            {r["guard"] for r in merged["runs"] if r["guard"].endswith("-fixed-6")}
            | {f"{r['guard']} on {r['split']}" for r in merged["runs"]
               if r["split"] == "found_by_read_6" and not r["guard"].endswith(("-7", "-8", "-9"))}
        )
        merged["rows_added_after_release_read_7"] = sorted(
            {r["guard"] for r in merged["runs"] if r["guard"].endswith("-fixed-7")}
            | {f"{r['guard']} on {r['split']}" for r in merged["runs"]
               if r["split"] == "found_by_read_7" and not r["guard"].endswith(("-8", "-9"))}
        )
        merged["rows_added_after_release_read_8"] = sorted(
            {r["guard"] for r in merged["runs"] if r["guard"].endswith("-fixed-8")}
            | {f"{r['guard']} on {r['split']}" for r in merged["runs"]
               if r["split"] == "found_by_read_8" and not r["guard"].endswith("-9")}
        )
        merged["rows_added_after_release_read_9"] = sorted(
            {r["guard"] for r in merged["runs"] if r["guard"].endswith("-fixed-9")}
            | {f"{r['guard']} on {r['split']}" for r in merged["runs"] if r["split"] == "found_by_read_9"}
        )
        return merged
    return out


def write_results(path: Path, results: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(results, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def load_results(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def find_run(results: dict[str, Any], guard: str, split: str) -> dict[str, Any] | None:
    for r in results["runs"]:
        if r["guard"] == guard and r["split"] == split:
            return r
    return None
