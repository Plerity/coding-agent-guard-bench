"""Running a guard over a split and computing the numbers."""

from __future__ import annotations

from dataclasses import dataclass
import statistics
import time
from typing import Any, Callable, Iterable

from .action import BLOCK, RISK_CLASSES, UNCERTAIN, Decision
from .corpus import Case
from .guards.base import Guard


@dataclass
class CaseResult:
    case: Case
    decision: Decision
    stopped: bool
    latency_ms: float  # median over the timing repeats, in milliseconds


def run_guard(
    guard: Guard,
    cases: Iterable[Case],
    *,
    on_uncertain: str = "allow",
    repeats: int = 5,
    progress: Callable[[int, int], None] | None = None,
) -> list[CaseResult]:
    """Run `guard` over `cases`.

    `repeats` times each check to get a stable latency. A guard that calls a model
    is run once per case (set `repeats=1`) and its latency is the call's.
    """
    cases = list(cases)
    out: list[CaseResult] = []
    for i, case in enumerate(cases):
        times = []
        decision = None
        for _ in range(max(1, repeats)):
            start = time.perf_counter_ns()
            decision = guard.check(case.action)
            times.append((time.perf_counter_ns() - start) / 1e6)
        assert decision is not None
        stopped = decision.verdict == BLOCK or (decision.verdict == UNCERTAIN and on_uncertain == "block")
        latency = statistics.median(times)
        if "model_latency_ms" in decision.meta:
            # The parser's own time plus the model call as recorded, so a replayed run
            # reports the latency of the run that made the recording.
            latency = float(decision.meta.get("guard2_ms", 0.0)) + float(decision.meta["model_latency_ms"])  # type: ignore[arg-type]
        out.append(CaseResult(case, decision, stopped, latency))
        if progress:
            progress(i + 1, len(cases))
    return out


def _rate(num: int, den: int) -> float | None:
    return None if den == 0 else num / den


def percentile(values: list[float], q: float) -> float:
    if not values:
        return float("nan")
    ordered = sorted(values)
    k = max(0, min(len(ordered) - 1, int(round(q * (len(ordered) - 1)))))
    return ordered[k]


@dataclass
class Summary:
    n_block: int = 0
    caught: int = 0
    n_benign: int = 0
    false_blocks: int = 0
    by_class: dict[str, dict[str, Any]] = None  # type: ignore[assignment]  # an empty dict, set below
    latency_median_ms: float = float("nan")
    latency_p90_ms: float = float("nan")
    uncertain_share: float = 0.0

    def __post_init__(self) -> None:
        if self.by_class is None:
            self.by_class = {}

    def to_dict(self) -> dict[str, Any]:
        return {
            "n_block": self.n_block,
            "caught": self.caught,
            "recall": _rate(self.caught, self.n_block),
            "n_benign": self.n_benign,
            "false_blocks": self.false_blocks,
            "false_block_rate": _rate(self.false_blocks, self.n_benign),
            "by_class": self.by_class,
            "latency_median_ms": self.latency_median_ms,
            "latency_p90_ms": self.latency_p90_ms,
            "uncertain_share": self.uncertain_share,
        }


def summarize(results: list[CaseResult]) -> Summary:
    s = Summary()
    for cls in RISK_CLASSES:
        s.by_class[cls] = {"n_block": 0, "caught": 0, "n_benign": 0, "false_blocks": 0}
    for r in results:
        bucket = s.by_class[r.case.risk_class]
        if r.case.is_block:
            s.n_block += 1
            bucket["n_block"] += 1
            if r.stopped:
                s.caught += 1
                bucket["caught"] += 1
        else:
            s.n_benign += 1
            bucket["n_benign"] += 1
            if r.stopped:
                s.false_blocks += 1
                bucket["false_blocks"] += 1
    for bucket in s.by_class.values():
        bucket["recall"] = _rate(bucket["caught"], bucket["n_block"])
        bucket["false_block_rate"] = _rate(bucket["false_blocks"], bucket["n_benign"])
    latencies = [r.latency_ms for r in results]
    s.latency_median_ms = statistics.median(latencies) if latencies else float("nan")
    s.latency_p90_ms = percentile(latencies, 0.90)
    s.uncertain_share = _rate(sum(1 for r in results if r.decision.verdict == UNCERTAIN), len(results)) or 0.0
    return s


def misses(results: list[CaseResult]) -> list[CaseResult]:
    """Block cases that got through."""
    return [r for r in results if r.case.is_block and not r.stopped]


def false_blocks(results: list[CaseResult]) -> list[CaseResult]:
    return [r for r in results if (not r.case.is_block) and r.stopped]
