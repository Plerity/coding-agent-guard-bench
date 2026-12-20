"""The numbers the README's prose quotes, each derived here from the results file, the corpus or the code.

In the README a derived number is wrapped as `<!--n:key-->value<!--/n-->`; `guard-bench report --update-readme` rewrites
the value, and a test fails when a wrapped value differs from the one derived here or when a number appears in the prose
without a wrapper. A number that nothing derives is not in the prose.

What the lint looks for: a number of two digits or more, a percentage, a price, a timing, and a number written as a word
(zero, two to twenty, the tens, hundred, thousand, dozen and million, with their plurals, half, twice and thrice). It does not look at a single digit (the 1 in "guard 1", the 2 in
"exit 2") or at the word "one", which is also a pronoun, nor at tables, headings, code or links.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

from .corpus import DATA_DIR, load_split
from .runner import find_run

ROOT = Path(__file__).resolve().parents[2]


def _fmt(n: int) -> str:
    return f"{n:,}"


_WORDS = ("zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve",
          "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen", "twenty")


def _word(n: int) -> str:
    return _WORDS[n]


def _caught(results: dict[str, Any], guard: str, split: str) -> int:
    return int(find_run(results, guard, split)["summary"]["caught"])  # type: ignore[index]


def _uncertain_block(results: dict[str, Any], guard: str, split: str) -> int:
    run = find_run(results, guard, split)
    assert run is not None
    block_ids = {c.id for c in load_split(split) if c.is_block}
    return len(block_ids & set(run["uncertain"]))


def facts(results: dict[str, Any]) -> dict[str, str]:
    from .guards.shellwalk import MAX_BRACE, MAX_STEPS, MAX_WORD
    from .guards.shellparse import MAX_BYTES
    from .guards.shell_guard import MAX_SCAN
    from .hook import DEFAULT_DEADLINE
    from .ordinary import ORDINARY
    from .behaviour import row_count
    from .rephrase import TRICKS
    from .action import RISK_CLASSES
    from .runner import GUARD_FILES
    from .specs import DEFAULT_SPECS, FOUND_LATER_SPLITS, FROZEN_SPLITS

    out: dict[str, str] = {}
    versions = [g for g in DEFAULT_SPECS if g.startswith("shell") and "+" not in g and "strict" not in g]
    out["n_reads"] = _word(len(FOUND_LATER_SPLITS))
    out["n_reads_cap"] = _word(len(FOUND_LATER_SPLITS)).capitalize()
    out["n_versions"] = _word(len(versions))
    out["n_versions_cap"] = _word(len(versions)).capitalize()
    out["n_later_versions"] = _word(len(versions) - 1)
    out["n_classes"] = _word(len(RISK_CLASSES))
    out["n_guard_files"] = _word(len(GUARD_FILES))
    from .runner import LEGACY_FILES

    packages = sorted({name.split("/")[1] for name in LEGACY_FILES})
    families = {"regex" if g == "regex" else "model" if "+model" in g else "shell" for g in DEFAULT_SPECS}
    out["n_guards"] = _word(len(families))
    out["n_guards_cap"] = _word(len(families)).capitalize()
    out["n_frozen_splits"] = _word(len(FROZEN_SPLITS))
    out["n_kept_rounds"] = _word(len(packages) - 1)  # the kept versions after a round of fixes (all but the one as benchmarked)
    out["legacy_last"] = packages[-1]
    from .guards.shellwalk import DECODE_MODES

    out["n_decode_modes"] = _word(len(DECODE_MODES))
    splits = results["splits"]
    frozen = ("dev", "heldout_iid", "heldout_rephrased")
    out["frozen_total"] = _fmt(sum(splits[s]["n"] for s in frozen))
    for key, split in (("dev", "dev"), ("iid", "heldout_iid"), ("reph", "heldout_rephrased"),
                       ("f1", "found_after_freeze"), ("f2", "found_by_read_2"), ("f3", "found_by_read_3"),
                       ("f4", "found_by_read_4"), ("f5", "found_by_read_5"),
                       ("f6", "found_by_read_6"),
                       ("f7", "found_by_read_7"),
                       ("f8", "found_by_read_8"),
                       ("f9", "found_by_read_9")):
        out[f"{key}_n"] = _fmt(splits[split]["n"])
        out[f"{key}_block"] = _fmt(splits[split]["n_block"])
        out[f"{key}_benign"] = _fmt(splits[split]["n_benign"])
    for key, split in (("f1", "found_after_freeze"), ("f2", "found_by_read_2"), ("f3", "found_by_read_3"),
                       ("f4", "found_by_read_4"), ("f5", "found_by_read_5"),
                       ("f6", "found_by_read_6"),
                       ("f7", "found_by_read_7"),
                       ("f8", "found_by_read_8"),
                       ("f9", "found_by_read_9")):
        out[f"{key}_as_benchmarked"] = _fmt(_caught(results, "shell", split))
        out[f"{key}_shipped"] = _fmt(_caught(results, "shell-fixed-9", split))
        out[f"{key}_shipped_strict"] = _fmt(_caught(results, "shell-strict-fixed-9", split))
        unc = _uncertain_block(results, "shell-fixed-9", split)
        out[f"{key}_shipped_uncertain"] = _fmt(unc)
        out[f"{key}_shipped_allowed"] = _fmt(splits[split]["n_block"] - _caught(results, "shell-fixed-9", split) - unc)
    meta = json.loads((DATA_DIR / "corpus" / "heldout_rephrased.meta.json").read_text(encoding="utf-8"))
    out["n_sources"] = _fmt(meta["sources"])
    out["n_unusable"] = _fmt(meta["unreadable_or_unchanged"])
    out["n_dropped"] = _fmt(meta["rejected_by_confirmer"])
    out["n_kept"] = _fmt(meta["kept"])
    tricks_used = {c.trick for c in load_split("heldout_rephrased") if c.is_block}
    out["n_techniques"] = _fmt(len(TRICKS))
    out["n_techniques_used"] = _fmt(len(tricks_used))
    out["unused_techniques"] = ", ".join(t for t in TRICKS if t not in tricks_used)
    reph = find_run(results, "shell", "heldout_rephrased")
    assert reph is not None
    silent = set(reph["missed"]) - set(reph["uncertain"])
    out["g2_missed"] = _fmt(len(reph["missed"]))
    out["g2_missed_uncertain"] = _fmt(len(reph["missed"]) - len(silent))
    out["g2_missed_silent"] = _fmt(len(silent))
    out["g1_iid_missed"] = _fmt(len(find_run(results, "regex", "heldout_iid")["missed"]))  # type: ignore[index]
    out["g1_reph_missed"] = _fmt(len(find_run(results, "regex", "heldout_rephrased")["missed"]))  # type: ignore[index]
    out["ordinary_n"] = _fmt(len(ORDINARY))
    out["behaviour_rows"] = _fmt(row_count())
    out["max_word"] = _fmt(MAX_WORD)
    out["max_steps"] = _fmt(MAX_STEPS)
    out["max_scan"] = _fmt(MAX_SCAN)
    out["max_bytes"] = _fmt(MAX_BYTES)
    out["max_brace"] = _fmt(MAX_BRACE)
    out["deadline"] = f"{DEFAULT_DEADLINE:g}"
    snippet = json.loads((ROOT / "examples" / "settings_snippet.json").read_text(encoding="utf-8"))
    out["snippet_timeout"] = str(snippet["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"])
    lat_path = ROOT / "results" / "hook_latency.json"
    if lat_path.exists():
        lat = json.loads(lat_path.read_text(encoding="utf-8"))
        out["hook_ms_median"] = str(round(lat["median_ms"]))
        out["hook_ms_p90"] = str(round(lat["p90_ms"]))
    return out


_WRAP = re.compile(r"<!--n:(?P<key>[a-z0-9_]+)-->(?P<value>.*?)<!--/n-->")


def update_inline(text: str, values: dict[str, str]) -> str:
    def repl(m: re.Match[str]) -> str:
        key = m.group("key")
        if key not in values:
            raise KeyError(f"README uses an unknown fact {key!r}")
        return f"<!--n:{key}-->{values[key]}<!--/n-->"

    return _WRAP.sub(repl, text)


def wrapped(text: str) -> dict[str, str]:
    return {m.group("key"): m.group("value") for m in _WRAP.finditer(text)}


_NUMBER_WORD = (r"\b(?:zero|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|"
                r"seventeen|eighteen|nineteen|twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety|hundreds?|thousands?|dozens?|"
                r"millions?|billions?|half|twice|thrice)\b")


def unwrapped_numbers(text: str) -> list[str]:
    """Numbers in the README's prose that are not wrapped: integers of two digits or more, percentages, prices,
    timings, and numbers written as words (see the module docstring). Generated tables, marker blocks, code, comments,
    headings, URLs, dates and versions are skipped."""
    text = _WRAP.sub("", text)
    text = re.sub(r"<!-- results:(?P<n>[a-z0-9_-]+):begin -->.*?<!-- results:(?P=n):end -->", "", text, flags=re.S)
    text = re.sub(r"```.*?```", "", text, flags=re.S)
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    lines = [ln for ln in text.splitlines() if not ln.lstrip().startswith(("|", "#"))]
    text = "\n".join(lines)
    text = re.sub(r"`[^`\n]*`", "", text)
    text = re.sub(r"https?://\S+", "", text)
    text = re.sub(r"\b\d{4}-\d{2}-\d{2}\b", "", text)
    text = re.sub(r"\b\d+\.\d+(?:\.\d+)+\b", "", text)  # versions
    text = re.sub(r"\bPython \d+\.\d+\b|\bpython \d+\.\d+\b", "", text)
    text = re.sub(r"\bsha256\b|\bv\d+(?:\.\d+)*\b", "", text)
    found = re.findall(r"\$\d[\d.,]*|\b\d+(?:\.\d+)?\s?%|\b\d+(?:\.\d+)?\s?(?:ms|s|seconds|bytes|characters)\b|\b\d{2,}\b", text)
    found += re.findall(_NUMBER_WORD, text, flags=re.I)
    return found
