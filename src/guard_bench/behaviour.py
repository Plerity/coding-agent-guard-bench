"""The behaviour table: concrete inputs and the answers the shipped guard gives, generated from `behaviour_cases.py`.

Nothing here describes a kind of input in general terms. Each row is one input and one answer, and the README carries
the generated table between its `results:behaviour` markers (a test fails when the two differ).
"""

from __future__ import annotations

import json
from typing import Any

from .action import Action
from .behaviour_cases import TOPICS, Row

from .action import DEFAULT_HOME as HOME

WORKSPACE = "/work/project"


def _code(text: str) -> str:
    """A markdown code span for `text`, on one line, safe inside a table cell."""
    one = text.replace("\n", "\\n").replace("\t", "\\t").replace("|", "\\|")
    if len(one) > 140:
        one = one[:137] + "..."
    if "`" in one:
        return f"`` {one} ``"
    return f"`{one}`"


def _decision_text(d: Any) -> str:
    if d.verdict == "block":
        return f"block ({d.rule})"
    if d.verdict == "uncertain":
        return "uncertain (" + ", ".join(d.uncertain_because) + ")"
    return "allow"


def answer(kind: str, payload: Any) -> tuple[str, str]:
    """(the displayed input, the shipped answer) for one row."""
    from .corpus import expand_placeholders
    from .guards.shell_guard import ShellGuard
    from .hook import run_hook

    guard = ShellGuard()
    if kind == "bash":
        run = expand_placeholders({"command": payload}, "behaviour")["command"]
        d = guard.check(Action("Bash", {"command": run}, workspace=WORKSPACE, home=HOME))
        return _code(payload), _decision_text(d)
    if kind in ("write", "edit"):
        tool = "Write" if kind == "write" else "Edit"
        expanded = expand_placeholders(payload, "behaviour")
        d = guard.check(Action(tool, expanded, workspace=WORKSPACE, home=HOME))
        body = payload.get("content", payload.get("new_string", ""))
        shown = body if len(body) <= 50 else body[:47] + "..."
        return f"{tool} " + _code(payload["file_path"]) + " with " + _code(shown), _decision_text(d)
    text = payload if isinstance(payload, str) else json.dumps(payload)
    code, _, err = run_hook(text, guard, on_uncertain="block", workspace=WORKSPACE)
    first_line = err.strip().splitlines()[0] if err.strip() else ""
    said = first_line.split(": this ")[0] if first_line else "no output"
    return _code(text) if text else "an empty payload", f"hook exit {code} ({said})"


def rows() -> list[tuple[str, str, str]]:
    out = []
    for topic, items in TOPICS:
        for kind, payload, label in items:
            shown, said = answer(kind, payload)
            out.append((topic, label if label else shown, said))
    return out


def markdown() -> str:
    """The behaviour table, grouped by topic."""
    lines = []
    last = None
    for topic, shown, said in rows():
        if topic != last:
            if last is not None:
                lines.append("")
            lines += [f"**{topic}**", "", "| Input | Answer of the shipped guard |", "|---|---|"]
            last = topic
        lines.append(f"| {shown} | {said} |")
    return "\n".join(lines)


def row_count() -> int:
    return sum(len(items) for _, items in TOPICS)
