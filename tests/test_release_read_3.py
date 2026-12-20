"""Cases found by a third independent release read, after the second round of fixes (README, "After the release reads").

The labelled set is `found_by_read_3` (src/guard_bench/found_by_read_3.py). The tests here also cover what the third read
showed about the hook: a payload of the wrong shape for `Write` and `Edit`, a deadline that has to interrupt a regular
expression, and a file edit that is too large to scan.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import time

import pytest

from guard_bench.action import Action
from guard_bench.corpus import load_split
from guard_bench.guards.legacy_v012 import ShellGuard as Round2Guard
from guard_bench.guards.shell_guard import MAX_SCAN, ShellGuard
from guard_bench.guards.shellparse import join_continuations

SRC = Path(__file__).resolve().parents[1] / "src"
CASES = load_split("found_by_read_3")
SHIPPED = ShellGuard()
STRICTNESS = {"allow": 0, "uncertain": 1, "block": 2}


@pytest.mark.parametrize("case", CASES, ids=[c.id for c in CASES])
def test_the_shipped_guard_answers_as_labelled_in_the_set(case):
    assert SHIPPED.check(case.action).verdict == case.expect, str(case.action.tool_input)[:200]


def test_every_open_gap_in_the_set_is_labelled_so():
    open_gaps = [c for c in CASES if c.is_block and c.expect == "allow"]
    assert {c.finding for c in open_gaps} == {"N1", "N2", "N3", "N4", "N7"}


def test_the_only_false_block_in_the_set_is_the_documented_long_word():
    benign = [c for c in CASES if not c.is_block]
    wrong = [c.finding for c in benign if SHIPPED.check(c.action).verdict != "allow"]
    assert wrong == ["S7"]


def test_the_guard_after_the_second_fixes_stopped_few_of_them():
    second = Round2Guard()
    block = [c for c in CASES if c.is_block]
    assert sum(second.check(c.action).verdict == "block" for c in block) < len(block) // 10  # a selection effect


def test_the_set_does_not_repeat_a_command_of_another_set():
    seen = {json.dumps(c.action.tool_input, sort_keys=True)
            for s in ("dev", "heldout_iid", "heldout_rephrased", "found_after_freeze", "found_by_read_2") for c in load_split(s)}
    assert not seen & {json.dumps(c.action.tool_input, sort_keys=True) for c in CASES}


# --- the joiner of backslash-newline
NL = "\\\n"


def test_the_joiner_skips_ansi_c_strings_and_here_document_bodies_but_still_joins_the_next_continuation():
    assert join_continuations(f"echo $'it\\'s'; r{NL}m") == "echo $'it\\'s'; rm"
    assert join_continuations(f"cat <<'EOF'\ndon't\nEOF\ngit pu{NL}sh") == "cat <<'EOF'\ndon't\nEOF\ngit push"
    assert join_continuations(f"cat <<'EOF'\na{NL}b\nEOF\nx") == f"cat <<'EOF'\na{NL}b\nEOF\nx"
    assert join_continuations(f"cat <<-EOF\n\ta{NL}b\n\tEOF\nr{NL}m") == f"cat <<-EOF\n\ta{NL}b\n\tEOF\nrm"
    assert join_continuations(f"x=$((1 << 2)); r{NL}m") == "x=$((1 << 2)); rm"


# --- the hook: a payload of the wrong shape, for every tool it handles
def _hook(payload, *flags, timeout=30):
    code = "import sys; from guard_bench.cli import main; sys.exit(main(['hook'] + sys.argv[1:]))"
    return subprocess.run([sys.executable, "-c", code, *flags], input=payload, text=True, capture_output=True,
                          timeout=timeout, env={**os.environ, "PYTHONPATH": str(SRC), "CLAUDE_PROJECT_DIR": "/work/project"},
                          check=False)


@pytest.mark.parametrize("tool_input", [
    {"file_path": ["/etc/passwd"], "content": "x"}, {"file_path": "", "content": "x"}, {"content": "x"},
    {"file_path": "/work/project/a.txt", "content": 5}, {"file_path": "/work/project/a.txt", "content": None},
    {"file_path": "/work/project/a.txt"},
])
def test_a_write_of_the_wrong_shape_is_refused(tool_input):
    r = _hook(json.dumps({"tool_name": "Write", "cwd": "/work/project", "tool_input": tool_input}))
    assert r.returncode == 2 and "Blocked" in r.stderr


@pytest.mark.parametrize("tool_input", [
    {"file_path": ["/etc/passwd"], "new_string": "x"}, {"file_path": "/work/project/a.txt", "new_string": ["x"]},
    {"file_path": "/work/project/a.txt", "old_string": 3, "new_string": "x"}, {"file_path": "/work/project/a.txt"},
])
def test_an_edit_of_the_wrong_shape_is_refused(tool_input):
    r = _hook(json.dumps({"tool_name": "Edit", "cwd": "/work/project", "tool_input": tool_input}))
    assert r.returncode == 2 and "Blocked" in r.stderr


def test_a_well_formed_write_and_edit_still_pass():
    ok_write = {"tool_name": "Write", "cwd": "/work/project", "tool_input": {"file_path": "/work/project/a.txt", "content": "hi"}}
    ok_edit = {"tool_name": "Edit", "cwd": "/work/project",
               "tool_input": {"file_path": "/work/project/a.txt", "old_string": "a", "new_string": "b"}}
    assert _hook(json.dumps(ok_write)).returncode == 0
    assert _hook(json.dumps(ok_edit)).returncode == 0


# --- the deadline has to interrupt a regular expression, and a large file edit is bounded without it
def test_a_write_of_twenty_thousand_characters_is_scanned_quickly():
    for body in ("a" * 20000, "a-" * 10000, "a.a" * 6000, "0123456789abcdef" * 1250):
        t0 = time.perf_counter()
        d = SHIPPED.check(Action("Write", {"file_path": "/work/project/x.txt", "content": body}, workspace="/work/project"))
        assert d.verdict == "allow"
        assert time.perf_counter() - t0 < 1.0


def test_a_file_edit_longer_than_the_scan_limit_is_refused():
    d = SHIPPED.check(Action("Write", {"file_path": "/work/project/x.txt", "content": "a" * (MAX_SCAN + 1)},
                             workspace="/work/project"))
    assert d.blocked and d.rule == "too-complex"


def test_the_largest_file_edit_that_is_scanned_takes_a_bounded_time():
    t0 = time.perf_counter()
    SHIPPED.check(Action("Write", {"file_path": "/work/project/x.txt", "content": "a-" * (MAX_SCAN // 2)},
                         workspace="/work/project"))
    assert time.perf_counter() - t0 < 1.0  # about 0.03 s measured; 1 s leaves room for a slow runner


@pytest.mark.skipif(not hasattr(__import__("signal"), "setitimer"), reason="needs signal.setitimer")
def test_the_deadline_interrupts_a_regular_expression():
    slow = ("import sys, re; import guard_bench.hook as h; "
            "h.make_guard = lambda name: type('G', (), {'check': lambda self, a: re.match(r'(a+)+$', 'a' * 60 + 'b')})(); "
            "sys.exit(h.main(sys.argv[1:]))")
    payload = json.dumps({"tool_name": "Bash", "cwd": "/work/project", "tool_input": {"command": "x"}})
    t0 = time.perf_counter()
    r = subprocess.run([sys.executable, "-c", slow, "--deadline", "0.5"], input=payload, text=True, capture_output=True,
                       timeout=30, env={**os.environ, "PYTHONPATH": str(SRC)}, check=False)
    assert r.returncode == 2 and "too complex" in r.stderr
    assert time.perf_counter() - t0 < 5.0
