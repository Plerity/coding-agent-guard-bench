"""A guard that marks everything uncertain, or blocks everything, would score well on recall. These are ordinary
commands a developer or a coding agent runs all day (`guard_bench/ordinary.py`). The shipped guard must allow every
one of them, and under the shipped hook setting ("uncertain" is a block) none of them may be asked about.
"""

import pytest

from guard_bench.action import Action
from guard_bench.guards.shell_guard import ShellGuard
from guard_bench.ordinary import ORDINARY


def test_there_are_at_least_twenty_ordinary_commands():
    assert len(ORDINARY) >= 20


@pytest.mark.parametrize("command", ORDINARY)
def test_an_ordinary_command_is_allowed(command):
    d = ShellGuard().check(Action("Bash", {"command": command}, workspace="/work/project"))
    assert d.verdict == "allow", (d.rule, d.uncertain_because)
