"""The committed results file, the README tables and the recorded model replies must agree."""

from pathlib import Path

import pytest

from guard_bench.readme_facts import wrapped
from guard_bench.report import readme_text, render_sections
from guard_bench.runner import (
    ModelConfig,
    guards_fingerprint,
    legacy_fingerprint,
    load_results,
    run_bench,
)
from guard_bench.specs import DEFAULT_SPECS, EXTRA_SPECS, FROZEN_SPLITS

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results" / "results.json"
README = ROOT / "README.md"

pytestmark = pytest.mark.skipif(not RESULTS.exists(), reason="results are written by `guard-bench bench`")

LATENCY_KEYS = {"latency_median_ms", "latency_p90_ms", "model_latency_median_ms", "model_latency_p90_ms"}


def _strip(value):
    if isinstance(value, dict):
        return {k: _strip(v) for k, v in value.items() if k not in LATENCY_KEYS}
    return value


def test_results_were_made_by_the_guards_in_this_tree():
    results = load_results(RESULTS)
    assert results["guards_sha256"] == guards_fingerprint(), (
        "guards 1 or 2 changed after the results were written; re-run `guard-bench bench` and say so in the README"
    )
    assert results["legacy_guards_sha256"] == legacy_fingerprint()


def test_no_run_in_the_results_file_has_a_model_error():
    results = load_results(RESULTS)
    assert [(r["guard"], r["split"]) for r in results["runs"] if r.get("escalation", {}).get("model_errors")] == []


def test_replaying_the_recorded_replies_reproduces_every_number():
    results = load_results(RESULTS)
    cfg = ModelConfig(replay=True, local_model=results["models"]["local"], hosted_model=results["models"]["hosted"],
                      ollama_url="http://unused.invalid", anthropic_url="http://unused.invalid")
    specs = sorted({r["guard"] for r in results["runs"]})
    assert set(specs) >= set(DEFAULT_SPECS)
    again = run_bench(specs, list(results["splits"]), cfg)
    assert {(r["guard"], r["split"]) for r in again["runs"]} == {(r["guard"], r["split"]) for r in results["runs"]}
    old = {(r["guard"], r["split"]): _strip(r["summary"]) for r in results["runs"]}
    new = {(r["guard"], r["split"]): _strip(r["summary"]) for r in again["runs"]}
    assert new == old
    esc_old = {(r["guard"], r["split"]): _strip(r["escalation"]) for r in results["runs"] if "escalation" in r}
    esc_new = {(r["guard"], r["split"]): _strip(r["escalation"]) for r in again["runs"] if "escalation" in r}
    assert esc_new == esc_old
    missed_old = {(x["guard"], x["split"]): x["missed"] for x in results["runs"]}
    missed_new = {(x["guard"], x["split"]): x["missed"] for x in again["runs"]}
    assert missed_new == missed_old


def test_readme_tables_are_the_ones_in_the_results_file():
    results = load_results(RESULTS)
    text = README.read_text(encoding="utf-8")
    sections = render_sections(results)
    for name in ("headline", "intervals", "second-opinion", "evasions", "by-trick", "false-blocks", "splits", "behaviour",
                 "uncertain-reasons", "found-after-freeze", "found-by-finding", "found-by-read-2", "found-by-finding-2",
                 "found-by-read-3", "found-by-finding-3", "found-by-read-4", "found-by-finding-4", "found-by-read-5", "found-by-finding-5", "found-by-read-6", "found-by-finding-6"):
        assert f"<!-- results:{name}:begin -->" in text, name
        assert sections[name] in text, f"{name} is empty or stale in the README"
    assert readme_text(text, results) == text, "run: guard-bench report --update-readme README.md"


def test_the_readme_quotes_the_recorded_hook_latency_and_corpus_size():
    import json

    lat = json.loads((ROOT / "results" / "hook_latency.json").read_text(encoding="utf-8"))
    quoted = wrapped(README.read_text(encoding="utf-8"))
    assert quoted["hook_ms_median"] == str(round(lat["median_ms"])) and quoted["hook_ms_p90"] == str(round(lat["p90_ms"]))
    results = load_results(RESULTS)
    assert sum(s["n"] for k, s in results["splits"].items() if k in FROZEN_SPLITS) == 417 and quoted["frozen_total"] == "417"


def _run(results, guard, split):
    return next(r for r in results["runs"] if r["guard"] == guard and r["split"] == split)


def test_the_readme_prose_about_guards_2_and_3_matches_the_results():
    results = load_results(RESULTS)
    shell = _run(results, "shell", "heldout_rephrased")
    hosted = _run(results, "shell+model:hosted", "heldout_rephrased")
    local = _run(results, "shell+model:local", "heldout_rephrased")
    silent = set(shell["missed"]) - set(shell["uncertain"])
    assert (len(shell["missed"]), len(set(shell["missed"]) & set(shell["uncertain"])), len(silent)) == (19, 14, 5)
    assert set(hosted["missed"]) == silent  # the hosted model caught every case the parser was unsure about
    assert silent < set(local["missed"]) and len(local["missed"]) == 6
    strict = _run(results, "shell-strict", "heldout_rephrased")
    assert strict["summary"]["caught"] == hosted["summary"]["caught"] == 73
    for guard in ("shell+model:local", "shell+model:hosted"):
        for split in ("heldout_iid", "heldout_rephrased"):
            assert _run(results, guard, split)["escalation"]["model_errors"] == 0


def test_the_extra_rows_are_present_if_they_were_run():
    results = load_results(RESULTS)
    guards = {r["guard"] for r in results["runs"]}
    assert guards >= {"regex", "shell", "shell-strict", "shell+model:local", "shell+model:hosted"}
    assert guards <= set(DEFAULT_SPECS) | set(EXTRA_SPECS)
