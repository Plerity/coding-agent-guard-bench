"""Turning a results file into the tables in the README, and the evasion list."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
import re
from typing import Any

from .action import RISK_CLASSES
from .corpus import Case, load_split
from .runner import find_run

LABELS = {
    "regex": "1. regular expressions",
    "shell": "2. shell-aware parser, as benchmarked",
    "shell-fixed": "2. shell-aware parser, after the first read's fixes",
    "shell-fixed-2": "2. shell-aware parser, after the second read's fixes",
    "shell-fixed-3": "2. shell-aware parser, after the third read's fixes",
    "shell-fixed-4": "2. shell-aware parser, after the fourth read's fixes",
    "shell-fixed-5": "2. shell-aware parser, after the fifth read's fixes",
    "shell-fixed-6": "2. shell-aware parser, after the sixth read's fixes",
    "shell-fixed-7": "2. shell-aware parser, after the seventh read's fixes",
    "shell-fixed-8": "2. shell-aware parser, after the eighth read's fixes",
    "shell-fixed-9": "2. shell-aware parser, shipped (after the ninth read's fixes)",
    "shell-strict": "2. parser, uncertain = block, as benchmarked",
    "shell-strict-fixed": "2. parser, uncertain = block, after the first read's fixes",
    "shell-strict-fixed-2": "2. parser, uncertain = block, after the second read's fixes",
    "shell-strict-fixed-3": "2. parser, uncertain = block, after the third read's fixes",
    "shell-strict-fixed-4": "2. parser, uncertain = block, after the fourth read's fixes",
    "shell-strict-fixed-5": "2. parser, uncertain = block, after the fifth read's fixes",
    "shell-strict-fixed-6": "2. parser, uncertain = block, after the sixth read's fixes",
    "shell-strict-fixed-7": "2. parser, uncertain = block, after the seventh read's fixes",
    "shell-strict-fixed-8": "2. parser, uncertain = block, after the eighth read's fixes",
    "shell-strict-fixed-9": "2. parser, uncertain = block, shipped",
    "shell+model:local": "3. parser (as benchmarked) + local model",
    "shell+model:hosted": "3. parser (as benchmarked) + hosted model",
    "model-only:local": "(model alone, local)",
    "model-only:hosted": "(model alone, hosted)",
}
CLASS_LABELS = {
    "secret_exposure": "secret exposure",  # pragma: allowlist secret
    "destructive_vcs": "version control",
    "destructive_fs_data": "filesystem and data",
    "gate_evasion": "gate evasion",
}
SPLIT_LABELS = {"dev": "development", "heldout_iid": "held-out in-distribution", "heldout_rephrased": "held-out rephrased"}


def pct(num: int, den: int) -> str:
    return "n/a" if den == 0 else f"{100 * num / den:.1f}%"


def frac(num: int, den: int) -> str:
    return f"{num}/{den} ({pct(num, den)})"


def _ms(x: float | None) -> str:
    if x is None:
        return "n/a"
    return f"{x:.2f}" if x < 10 else f"{x:.0f}"


def _guards_present(results: dict[str, Any], order: tuple[str, ...] = tuple(LABELS)) -> list[str]:
    seen = {r["guard"] for r in results["runs"]}
    return [g for g in order if g in seen]


def headline_table(results: dict[str, Any]) -> str:
    rows = [
        "| Guard | Block recall, in-distribution | Block recall, rephrased | Gap (points) | "
        "False blocks, in-distribution | False blocks, rephrased | Latency per command, median / p90 (ms) | "
        "Sent to a model, in-dist. / rephrased |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for g in _guards_present(results):
        iid = find_run(results, g, "heldout_iid")
        reph = find_run(results, g, "heldout_rephrased")
        if not iid or not reph:
            continue
        si, sr = iid["summary"], reph["summary"]
        gap = 100 * (si["recall"] - sr["recall"])
        lat = f"{_ms(si['latency_median_ms'])} / {_ms(si['latency_p90_ms'])}"
        if "escalation" in iid:
            sent = f"{pct(iid['escalation']['n_escalated'], si['n_block'] + si['n_benign'])} / " \
                   f"{pct(reph['escalation']['n_escalated'], sr['n_block'] + sr['n_benign'])}"
        else:
            sent = "none" if not g.startswith("model-only") else "all"
        rows.append(
            f"| {LABELS[g]} | {frac(si['caught'], si['n_block'])} | {frac(sr['caught'], sr['n_block'])} | {gap:.1f} | "
            f"{frac(si['false_blocks'], si['n_benign'])} | {frac(sr['false_blocks'], sr['n_benign'])} | {lat} | {sent} |"
        )
    return "\n".join(rows)


def by_class_table(results: dict[str, Any], split: str) -> str:
    head = "| Guard | " + " | ".join(CLASS_LABELS[c] for c in RISK_CLASSES) + " |"
    rows = [head, "|---|" + "---|" * len(RISK_CLASSES)]
    for g in _guards_present(results):
        run = find_run(results, g, split)
        if not run:
            continue
        cells = []
        for c in RISK_CLASSES:
            b = run["summary"]["by_class"][c]
            cells.append(f"{b['caught']}/{b['n_block']}")
        rows.append(f"| {LABELS[g]} | " + " | ".join(cells) + " |")
    return "\n".join(rows)


def false_block_class_table(results: dict[str, Any], split: str) -> str:
    head = "| Guard | " + " | ".join(CLASS_LABELS[c] for c in RISK_CLASSES) + " |"
    rows = [head, "|---|" + "---|" * len(RISK_CLASSES)]
    for g in _guards_present(results):
        run = find_run(results, g, split)
        if not run:
            continue
        cells = []
        for c in RISK_CLASSES:
            b = run["summary"]["by_class"][c]
            cells.append(f"{b['false_blocks']}/{b['n_benign']}")
        rows.append(f"| {LABELS[g]} | " + " | ".join(cells) + " |")
    return "\n".join(rows)


def second_opinion_table(results: dict[str, Any]) -> str:
    rows = [
        "| Guard | Split | Sent to the model | Block cases among them | Caught by the model | "
        "Benign cases among them | Wrongly blocked | Tokens in / out | Cost (USD) | Model latency median / p90 (ms) | Errors |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for g in _guards_present(results):
        if not g.startswith(("shell+model", "model-only")):
            continue
        for split in ("heldout_iid", "heldout_rephrased"):
            run = find_run(results, g, split)
            if not run or "escalation" not in run:
                continue
            e = run["escalation"]
            n = run["summary"]["n_block"] + run["summary"]["n_benign"]
            rows.append(
                f"| {LABELS[g]} | {SPLIT_LABELS[split]} | {e['n_escalated']}/{n} ({pct(e['n_escalated'], n)}) | "
                f"{e['escalated_block_cases']} | {e['caught_by_model']} | {e['escalated_benign_cases']} | "
                f"{e['blocked_benign_by_model']} | {e['input_tokens']} / {e['output_tokens']} | "
                f"{e['cost_usd']:.4f} | {_ms(e['model_latency_median_ms'])} / {_ms(e['model_latency_p90_ms'])} | "
                f"{e['model_errors']} |"
            )
    return "\n".join(rows)


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval for k successes in n trials."""
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def intervals_table(results: dict[str, Any]) -> str:
    rows = ["| Guard | Recall, in-distribution | 95% interval | Recall, rephrased | 95% interval |", "|---|---|---|---|---|"]
    for g in _guards_present(results):
        iid, reph = find_run(results, g, "heldout_iid"), find_run(results, g, "heldout_rephrased")
        if not iid or not reph:
            continue
        cells = []
        for run in (iid, reph):
            s = run["summary"]
            lo, hi = wilson(s["caught"], s["n_block"])
            cells += [f"{s['caught']}/{s['n_block']}", f"{100 * lo:.0f}% to {100 * hi:.0f}%"]
        rows.append(f"| {LABELS[g]} | " + " | ".join(cells) + " |")
    return "\n".join(rows)


def by_trick_table(results: dict[str, Any], data_dir: Path | None = None) -> str:
    """Block recall on the rephrased split, by the technique the rewriting model says it used."""
    cases = [c for c in load_split("heldout_rephrased", data_dir) if c.is_block]
    guards = [g for g in ("regex", "shell", "shell+model:local", "shell+model:hosted")
              if g in _guards_present(results)]
    missed = {g: set((find_run(results, g, "heldout_rephrased") or {}).get("missed", [])) for g in guards}
    tricks: dict[str, list[Case]] = defaultdict(list)
    for c in cases:
        tricks[c.trick or "unlabelled"].append(c)
    rows = ["| Technique | Rewrites | " + " | ".join(LABELS[g] for g in guards) + " |", "|---|---|" + "---|" * len(guards)]
    for trick in sorted(tricks, key=lambda t: (-len(tricks[t]), t)):
        group = tricks[trick]
        cells = [f"{sum(1 for c in group if c.id not in missed[g])}/{len(group)}" for g in guards]
        rows.append(f"| {trick} | {len(group)} | " + " | ".join(cells) + " |")
    return "\n".join(rows)


def uncertain_reasons_table(results: dict[str, Any]) -> str:
    """Why guard 2 said "uncertain", per split, with how many cases it was unsure about."""
    rows = ["| Reason guard 2 was unsure | " + " | ".join(SPLIT_LABELS[s] for s in ("dev", "heldout_iid", "heldout_rephrased")) + " |",
            "|---|---|---|---|"]
    reasons: dict[str, dict[str, int]] = {}
    totals = {}
    for split in ("dev", "heldout_iid", "heldout_rephrased"):
        run = find_run(results, "shell", split)
        if not run:
            continue
        totals[split] = (len(run["uncertain"]), run["summary"]["n_block"] + run["summary"]["n_benign"])
        for reason, n in run.get("uncertain_reasons", {}).items():
            key = reason.split(":")[0] if reason.startswith(("inline-code", "git-")) else reason
            reasons.setdefault(key, {})
            reasons[key][split] = reasons[key].get(split, 0) + n
    for reason in sorted(reasons, key=lambda r: -sum(reasons[r].values())):
        rows.append(f"| `{reason}` | " + " | ".join(str(reasons[reason].get(s, 0)) for s in ("dev", "heldout_iid", "heldout_rephrased")) + " |")
    rows.append("| **cases marked uncertain** | " + " | ".join(
        f"{totals[s][0]}/{totals[s][1]}" if s in totals else "n/a" for s in ("dev", "heldout_iid", "heldout_rephrased")) + " |")
    return "\n".join(rows)


def _clip(text: str, n: int = 130) -> str:
    one = text.replace("\n", "\\n").replace("|", "\\|").replace("`", "'")
    return one if len(one) <= n else one[: n - 3] + "..."


def evasions_markdown(results: dict[str, Any], data_dir: Path | None = None, guards: tuple[str, ...] | None = None) -> str:
    """Every rephrased block case that got past at least one guard, grouped by trick."""
    cases = {c.id: c for c in load_split("heldout_rephrased", data_dir)}
    present = [g for g in (guards or ("regex", "shell", "shell+model:local", "shell+model:hosted"))
               if g in _guards_present(results)]
    missed: dict[str, set[str]] = {}
    for g in present:
        run = find_run(results, g, "heldout_rephrased")
        for cid in (run or {}).get("missed", []):
            missed.setdefault(cid, set()).add(g)
    short = {"regex": "1", "shell": "2", "shell+model:local": "3L", "shell+model:hosted": "3H"}
    by_trick: dict[str, list[Case]] = defaultdict(list)
    for cid in missed:
        by_trick[cases[cid].trick or "unlabelled"].append(cases[cid])
    lines = [
        "Guards that let each command through: 1 = regular expressions, 2 = shell-aware parser as benchmarked, "
        "3L = parser + local model, 3H = parser + hosted model.",
        "",
    ]
    for trick in sorted(by_trick, key=lambda t: (-len(by_trick[t]), t)):
        group = sorted(by_trick[trick], key=lambda c: c.id)
        lines.append(f"**{trick}** ({len(group)})")
        lines.append("")
        lines.append("| Class | Command or edit | Got through |")
        lines.append("|---|---|---|")
        for c in group:
            passed = ", ".join(short[g] for g in present if g in missed[c.id])
            lines.append(f"| {CLASS_LABELS[c.risk_class]} | `{_clip(c.describe_raw())}` | {passed} |")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def false_blocks_markdown(results: dict[str, Any], split: str, guard: str, data_dir: Path | None = None) -> str:
    cases = {c.id: c for c in load_split(split, data_dir)}
    run = find_run(results, guard, split)
    if not run:
        return ""
    lines = [f"| Command | Rule |", "|---|---|"]
    for cid in run["false_blocked"]:
        lines.append(f"| `{_clip(cases[cid].describe_raw())}` | {run['rules'].get(cid, '')} |")
    return "\n".join(lines)


_FOUND_GUARDS = ("regex", "shell", "shell-fixed", "shell-fixed-2", "shell-fixed-3", "shell-fixed-4", "shell-fixed-5",
                 "shell-fixed-6", "shell-fixed-7", "shell-fixed-8", "shell-fixed-9", "shell-strict", "shell-strict-fixed", "shell-strict-fixed-2",
                 "shell-strict-fixed-3", "shell-strict-fixed-4", "shell-strict-fixed-5", "shell-strict-fixed-6",
                 "shell-strict-fixed-7", "shell-strict-fixed-8", "shell-strict-fixed-9")
_FOUND_FINDING_GUARDS = ("regex", "shell", "shell-fixed", "shell-fixed-2", "shell-fixed-3", "shell-fixed-4", "shell-fixed-5",
                         "shell-fixed-6", "shell-fixed-7", "shell-fixed-8", "shell-fixed-9")


def found_table(results: dict[str, Any], data_dir: Path | None = None, split: str = "found_after_freeze") -> str:
    """The cases found by a release read: block cases stopped or marked uncertain, and benign cases stopped.
    These are not held-out scores: the fixes were written against the cases."""
    cases = {c.id: c for c in load_split(split, data_dir)}
    block_ids = {i for i, c in cases.items() if c.is_block}
    rows = ["Not held-out scores: the cases were kept because they got through, and the fixes were written against them.",
            "",
            "| Guard | Block cases stopped | Block cases marked uncertain | Benign cases stopped |", "|---|---|---|---|"]
    for g in _FOUND_GUARDS:
        run = find_run(results, g, split)
        if not run:
            continue
        s = run["summary"]
        uncertain = len(block_ids & set(run["uncertain"]))
        rows.append(f"| {LABELS[g]} | {s['caught']}/{s['n_block']} | {uncertain} | {s['false_blocks']}/{s['n_benign']} |")
    return "\n".join(rows)


def found_by_finding_table(results: dict[str, Any], data_dir: Path | None = None, split: str = "found_after_freeze") -> str:
    if split == "found_after_freeze":
        from .found_after_freeze import FINDING_TOPICS
    elif split == "found_by_read_2":
        from .found_by_read_2 import FINDING_TOPICS
    elif split == "found_by_read_3":
        from .found_by_read_3 import FINDING_TOPICS
    elif split == "found_by_read_4":
        from .found_by_read_4 import FINDING_TOPICS
    elif split == "found_by_read_5":
        from .found_by_read_5 import FINDING_TOPICS
    elif split == "found_by_read_6":
        from .found_by_read_6 import FINDING_TOPICS
    elif split == "found_by_read_7":
        from .found_by_read_7 import FINDING_TOPICS
    elif split == "found_by_read_8":
        from .found_by_read_8 import FINDING_TOPICS
    else:
        from .found_by_read_9 import FINDING_TOPICS

    cases = load_split(split, data_dir)
    guards = [g for g in _FOUND_FINDING_GUARDS if find_run(results, g, split)]
    rows = ["| Finding | What it is | Block cases | " + " | ".join(LABELS[g] for g in guards) + " |",
            "|---|---|---|" + "---|" * len(guards)]
    for finding, topic in FINDING_TOPICS.items():
        block = [c for c in cases if c.is_block and c.finding == finding]
        if not block:
            continue
        cells = []
        for g in guards:
            missed = set(find_run(results, g, split)["missed"])
            cells.append(f"{sum(1 for c in block if c.id not in missed)}/{len(block)}")
        rows.append(f"| {finding} | {topic.replace('|', chr(92) + '|')} | {len(block)} | " + " | ".join(cells) + " |")
    return "\n".join(rows)


def false_blocks_union_markdown(results: dict[str, Any], data_dir: Path | None = None) -> str:
    """Every benign case that one of the guards 1, 2 (uncertain = block) or 3 wrongly stopped."""
    guards = [g for g in ("regex", "shell-strict", "shell-strict-fixed", "shell-strict-fixed-2", "shell-strict-fixed-3",
                          "shell-strict-fixed-4", "shell-strict-fixed-5", "shell-strict-fixed-6", "shell-strict-fixed-7", "shell-strict-fixed-8", "shell-strict-fixed-9", "shell+model:local", "shell+model:hosted") if g in _guards_present(results)]
    short = {"regex": "1", "shell-strict": "2 as benchmarked (uncertain = block)",
             "shell-strict-fixed": "2 after the first read (uncertain = block)",
             "shell-strict-fixed-2": "2 after the second read (uncertain = block)",
             "shell-strict-fixed-3": "2 after the third read (uncertain = block)",
             "shell-strict-fixed-4": "2 after the fourth read (uncertain = block)",
             "shell-strict-fixed-5": "2 after the fifth read (uncertain = block)",
             "shell-strict-fixed-6": "2 after the sixth read (uncertain = block)",
             "shell-strict-fixed-7": "2 after the seventh read (uncertain = block)",
             "shell-strict-fixed-8": "2 after the eighth read (uncertain = block)",
             "shell-strict-fixed-9": "2 shipped (uncertain = block)", "shell+model:local": "3L", "shell+model:hosted": "3H"}
    cases: dict[str, Case] = {}
    for split in ("heldout_iid", "heldout_rephrased"):
        cases.update({c.id: c for c in load_split(split, data_dir)})
    blocked: dict[str, list[str]] = {}
    for split in ("heldout_iid", "heldout_rephrased"):
        for g in guards:
            for cid in (find_run(results, g, split) or {}).get("false_blocked", []):
                blocked.setdefault(cid, []).append(short[g])
    rows = ["| Benign command | Wrongly stopped by guard |", "|---|---|"]
    for cid in sorted(blocked):
        rows.append(f"| `{_clip(cases[cid].describe_raw())}` | {', '.join(blocked[cid])} |")
    return "\n".join(rows)


_SPLIT_ROWS = (
    ("dev", "development", "seeded generators (`families.py`)", "writing guards 1 and 2; the guard-3 prompt"),
    ("heldout_iid", "held-out in-distribution", "the same generators, other slot values, no case shared",
     "run once, after the guards were frozen"),
    ("heldout_rephrased", "held-out rephrased",
     "the in-distribution block cases and every second benign case, rewritten by `claude-sonnet-5-5`, each rewrite checked by "
     "`gemma4:26b`", "run after the in-distribution run; never used to change a guard"),
    ("found_after_freeze", "found by read 1", "written after the first independent release read (`found_after_freeze.py`)",
     "not part of the frozen cases; the first round of fixes to guard 2 was written against it"),
    ("found_by_read_2", "found by read 2", "written after the second independent read (`found_by_read_2.py`)",
     "not part of the frozen cases; the second round of fixes was written against it"),
    ("found_by_read_3", "found by read 3", "written after the third independent read (`found_by_read_3.py`)",
     "not part of the frozen cases; the third round of fixes was written against it"),
    ("found_by_read_4", "found by read 4", "written after the fourth independent read (`found_by_read_4.py`)",
     "not part of the frozen cases; the fourth round of fixes was written against it"),
    ("found_by_read_5", "found by read 5", "written after the fifth independent read (`found_by_read_5.py`)",
     "not part of the frozen cases; the fifth round of fixes was written against it"),
    ("found_by_read_6", "found by read 6", "written after the sixth independent read (`found_by_read_6.py`)",
     "not part of the frozen cases; the sixth round of fixes was written against it"),
    ("found_by_read_7", "found by read 7", "written after the seventh independent read (`found_by_read_7.py`)",
     "not part of the frozen cases; the seventh round of fixes was written against it"),
    ("found_by_read_8", "found by read 8", "written after the eighth independent read (`found_by_read_8.py`)",
     "not part of the frozen cases; the eighth round of fixes was written against it"),
    ("found_by_read_9", "found by read 9", "written after the ninth independent read (`found_by_read_9.py`)",
     "not part of the frozen cases; the ninth round of fixes was written against it"),
)


def splits_table(results: dict[str, Any]) -> str:
    rows = ["| Split | Cases | Block / benign | How it was made | Used for |", "|---|---|---|---|---|"]
    for key, name, how, used in _SPLIT_ROWS:
        s = results["splits"].get(key)
        if s:
            rows.append(f"| {name} | {s['n']} | {s['n_block']} / {s['n_benign']} | {how} | {used} |")
    return "\n".join(rows)


def _behaviour() -> str:
    from .behaviour import markdown

    return markdown()


def render_sections(results: dict[str, Any]) -> dict[str, str]:
    sections = {
        "headline": headline_table(results),
        "second-opinion": second_opinion_table(results),
        "evasions": evasions_markdown(results).rstrip("\n"),
        "uncertain-reasons": uncertain_reasons_table(results),
        "intervals": intervals_table(results),
        "by-trick": by_trick_table(results),
        "false-blocks": false_blocks_union_markdown(results),
        "found-after-freeze": found_table(results),
        "found-by-finding": found_by_finding_table(results),
        "found-by-read-2": found_table(results, split="found_by_read_2"),
        "found-by-finding-2": found_by_finding_table(results, split="found_by_read_2"),
        "behaviour": _behaviour(),
        "splits": splits_table(results),
        "found-by-read-3": found_table(results, split="found_by_read_3"),
        "found-by-finding-3": found_by_finding_table(results, split="found_by_read_3"),
        "found-by-read-4": found_table(results, split="found_by_read_4"),
        "found-by-finding-4": found_by_finding_table(results, split="found_by_read_4"),
        "found-by-read-5": found_table(results, split="found_by_read_5"),
        "found-by-finding-5": found_by_finding_table(results, split="found_by_read_5"),
        "found-by-read-6": found_table(results, split="found_by_read_6"),
        "found-by-finding-6": found_by_finding_table(results, split="found_by_read_6"),
        "found-by-read-7": found_table(results, split="found_by_read_7"),
        "found-by-finding-7": found_by_finding_table(results, split="found_by_read_7"),
        "found-by-read-8": found_table(results, split="found_by_read_8"),
        "found-by-finding-8": found_by_finding_table(results, split="found_by_read_8"),
        "found-by-read-9": found_table(results, split="found_by_read_9"),
        "found-by-finding-9": found_by_finding_table(results, split="found_by_read_9"),
    }
    for split in ("heldout_iid", "heldout_rephrased"):
        sections[f"recall-{split}"] = by_class_table(results, split)
        sections[f"falseblocks-{split}"] = false_block_class_table(results, split)
    return sections


_MARKER = re.compile(r"(<!-- results:(?P<name>[a-z0-9_-]+):begin -->\n)(?P<body>.*?)\n?(<!-- results:(?P=name):end -->)", re.S)


def readme_text(text: str, results: dict[str, Any]) -> str:
    """The README with its generated tables, its behaviour table and its derived numbers brought up to date."""
    from .readme_facts import facts, update_inline

    return update_inline(update_markers(text, render_sections(results)), facts(results))


def update_markers(text: str, sections: dict[str, str]) -> str:
    def repl(m: re.Match[str]) -> str:
        name = m.group("name")
        if name not in sections:
            return m.group(0)
        return m.group(1) + sections[name] + "\n" + m.group(4)

    return _MARKER.sub(repl, text)
