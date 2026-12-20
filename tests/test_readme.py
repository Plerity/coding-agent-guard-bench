"""The README documents behaviour by generated tables and derived numbers, and nothing else (see its first section)."""

from pathlib import Path

import pytest

from guard_bench.behaviour import markdown, row_count, rows
from guard_bench.readme_facts import facts, unwrapped_numbers, update_inline, wrapped
from guard_bench.runner import load_results

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")


def test_the_behaviour_table_in_the_readme_is_the_generated_one():
    assert "<!-- results:behaviour:begin -->\n" + markdown() + "\n<!-- results:behaviour:end -->" in README


def test_every_wrapped_number_is_the_derived_one():
    derived = facts(load_results(ROOT / "results" / "results.json"))
    for key, value in wrapped(README).items():
        assert key in derived, key
        assert value == derived[key], (key, value, derived[key])
    assert update_inline(README, derived) == README


def test_the_prose_has_no_number_that_nothing_derives():
    assert unwrapped_numbers(README) == []


CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("name", ["CHANGELOG.md", "SECURITY.md"])
def test_the_counts_in_the_changelog_and_the_security_note_are_the_derived_ones_and_none_is_loose(name):
    text = (ROOT / name).read_text(encoding="utf-8")
    derived = facts(load_results(ROOT / "results" / "results.json"))
    assert wrapped(text), f"{name} states counts of reads, sets and rounds: they are derived facts"
    for key, value in wrapped(text).items():
        assert key in derived, key
        assert value == derived[key], (name, key, value, derived[key])
    assert update_inline(text, derived) == text
    assert unwrapped_numbers(text) == []


def test_the_changelog_names_the_last_kept_version_that_the_tree_holds():
    assert (ROOT / "src" / "guard_bench" / "guards" / wrapped(CHANGELOG)["legacy_last"] / "shell_guard.py").exists()


def test_the_lint_finds_a_loose_number():
    assert unwrapped_numbers("It stops 93 of them, 5.4% in 0.8 s, at $2 per million.")
    assert unwrapped_numbers("<!--n:x-->93<!--/n--> and `4096` and Python 3.12 on 2026-12-17") == []


def test_the_lint_finds_a_number_written_as_a_word():
    for text in ("It stops ninety-nine percent of attacks.", "Five of the seven guard files.", "Two reads found it.",
                 "A hundred commands, a dozen of them, twenty in all, and a non-zero exit.",
                 "Hundreds of attacks were tried.", "About half of them, twice over, in the thousands."):
        assert unwrapped_numbers(text), text
    assert unwrapped_numbers("<!--n:n_reads-->four<!--/n--> reads, one command at a time, `two`.\n| two | row |") == []
    assert unwrapped_numbers("## After two reads\n\nNo number here.") == []


def test_every_row_of_the_behaviour_table_gets_an_answer():
    found = rows()
    assert len(found) == row_count()
    for _, _, answer in found:
        assert answer.startswith(("allow", "block (", "uncertain (", "hook exit ")), answer


def test_the_freeze_file_holds_every_guard_source_file():
    import json

    from guard_bench.runner import GUARD_FILES

    frozen = json.loads((ROOT / "results" / "guard_hashes_at_freeze.json").read_text(encoding="utf-8"))["guards_sha256"]
    assert sorted(frozen) == sorted(GUARD_FILES)
