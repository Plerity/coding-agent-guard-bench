"""The prose of the repository does not claim a result for a whole kind of input, and its counts come from the code.

A sentence that puts a quantifier (any, every, all, never, always, exact, complete, closed ...) near a word for a kind of
input (command, input, escape, form, shape, case, class) must be one of the sentences listed with a reason in
`tests/prose_allowlist.json`; every other such sentence fails this test. The same check runs over the records (the known
issues, the talk track, the page record) when the directory that holds them is given in `GUARD_BENCH_RECORDS`.
"""

import ast
import json
import os
from pathlib import Path

import pytest

from guard_bench.prose_lint import _strip_markdown, docstring_claims, markdown_claims, unwrapped_counts, universal_claims
from guard_bench.readme_facts import facts, wrapped
from guard_bench.runner import load_results

ROOT = Path(__file__).resolve().parents[1]
ALLOW = json.loads((ROOT / "tests" / "prose_allowlist.json").read_text(encoding="utf-8"))
RECORDS = Path(os.environ["GUARD_BENCH_RECORDS"]) if os.environ.get("GUARD_BENCH_RECORDS") else None
SRC = ROOT / "src" / "guard_bench"


def _unlisted(name: str, sentences: list[str], allow: list[dict[str, str]]) -> list[str]:
    mine = [a for a in allow if a["file"] == name]
    return [s for s in sentences if not any(a["contains"] in s for a in mine)]


def _stale(name: str, sentences: list[str], allow: list[dict[str, str]]) -> list[str]:
    return [a["contains"] for a in allow if a["file"] == name and not any(a["contains"] in s for s in sentences)]


@pytest.mark.parametrize("name", ["README.md", "POLICY.md", "SECURITY.md", "CHANGELOG.md"])
def test_a_document_does_not_claim_a_result_for_a_whole_kind_of_input(name):
    claims = markdown_claims((ROOT / name).read_text(encoding="utf-8"))
    assert _unlisted(name, claims, ALLOW) == [], "reword the sentence, or list it with a reason in tests/prose_allowlist.json"
    assert _stale(name, claims, ALLOW) == [], "an allowlist entry matches no sentence any more"


def test_a_docstring_does_not_claim_a_result_for_a_whole_kind_of_input():
    for path in sorted(SRC.rglob("*.py")):
        if "legacy_v" in path.parts[-2] or "data" in path.parts:
            continue  # the kept versions of guard 2 are the code that produced their rows, not a description of the shipped guard
        claims = docstring_claims(path)
        assert _unlisted(path.name, claims, ALLOW) == [], str(path)
    for entry in ALLOW:
        if entry["file"].endswith(".py"):
            hits = [s for p in SRC.rglob(entry["file"]) for s in docstring_claims(p)]
            assert any(entry["contains"] in s for s in hits), entry


def test_the_lint_finds_a_universal_sentence_and_lets_a_plain_one_pass():
    assert universal_claims("The guard blocks every command of that shape.")
    assert universal_claims("It never reads an escape that it does not decode.")
    assert universal_claims("Any shape that the grammar joins is answered uncertain.")
    assert not universal_claims("The guard answers the forms in the set uncertain, and other shapes may pass.")
    assert not universal_claims("Each class has a row.")


def test_the_ordinal_of_a_read_in_the_readme_is_derived_or_a_listed_version_name():
    plain = (ROOT / "README.md").read_text(encoding="utf-8")
    # the paragraph that names the versions of guard 2 (`legacy_v011` and the others) is where a read is named by its ordinal
    start, end = plain.index("Guard 2 exists in"), plain.index("**A backslash-newline gets a second reading.**")
    outside = _strip_markdown(plain[:start] + plain[end:])
    assert [c for c in unwrapped_counts(outside) if "fixes" in c.lower()] == []


@pytest.mark.parametrize("name", ["CHANGELOG.md", "SECURITY.md", "POLICY.md"])
def test_the_other_documents_hold_no_count_that_nothing_derives(name):
    assert unwrapped_counts((ROOT / name).read_text(encoding="utf-8")) == [], name


def test_the_walker_has_one_call_into_the_parser():
    tree = ast.parse((SRC / "guards" / "shellwalk.py").read_text(encoding="utf-8"))
    calls = [(node.lineno, fn.name) for fn in ast.walk(tree) if isinstance(fn, ast.FunctionDef)
             for node in ast.walk(fn) if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "parse"]
    assert [name for _, name in calls] == ["parse_text"]


# --- the records, when the directory that holds them is given
RECORD_FILES = ["known_issues_0_1_0.md", "talk_track.md"]


@pytest.mark.skipif(RECORDS is None, reason="GUARD_BENCH_RECORDS names the directory of the records")
def test_the_records_do_not_claim_a_result_for_a_whole_kind_of_input():
    allow = []
    listing = RECORDS / "prose_allowlist_records.txt"
    if listing.exists():
        for line in listing.read_text(encoding="utf-8").splitlines():
            if line.strip() and not line.startswith("#"):
                name, contains, reason = (part.strip() for part in line.split("|", 2))
                allow.append({"file": name, "contains": contains, "reason": reason})
    for name in RECORD_FILES + ["page_block.yaml"]:
        text = (RECORDS / name).read_text(encoding="utf-8")
        claims = markdown_claims(text) if name.endswith(".md") else universal_claims(" ".join(text.split()))
        assert _unlisted(name, claims, allow) == [], name
        assert _stale(name, claims, allow) == [], name


@pytest.mark.skipif(RECORDS is None, reason="GUARD_BENCH_RECORDS names the directory of the records")
def test_the_counts_in_the_known_issues_are_derived_and_current():
    text = (RECORDS / "known_issues_0_1_0.md").read_text(encoding="utf-8")
    derived = facts(load_results(ROOT / "results" / "results.json"))
    for key, value in wrapped(text).items():
        assert derived[key] == value, (key, value, derived[key])
    assert unwrapped_counts(text) == []
