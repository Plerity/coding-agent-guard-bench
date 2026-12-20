"""The guard interface."""

from __future__ import annotations

from typing import Protocol

from ..action import BLOCK, UNCERTAIN, Action, Decision


class Guard(Protocol):
    """A guard looks at one action and returns allow, block or uncertain. It never runs anything."""

    name: str

    def check(self, action: Action) -> Decision: ...


def effective_block(decision: Decision, on_uncertain: str = "allow") -> bool:
    """Whether the action is stopped, given what to do with an `uncertain` answer."""
    if decision.verdict == BLOCK:
        return True
    if decision.verdict == UNCERTAIN:
        return on_uncertain == "block"
    return False
