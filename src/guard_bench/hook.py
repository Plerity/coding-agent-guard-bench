"""A pre-tool hook for a coding agent, wrapping a guard.

Written for the hook protocol documented for Claude Code (see the README for the
documentation date): the hook receives one JSON object on stdin with `tool_name`
and `tool_input`, and refuses a call by exiting 2 with a message on stderr, or by
printing a `hookSpecificOutput` object with `permissionDecision` set to "deny" or
"ask". The guard is a plain function, so another agent's format is one more
adapter beside `build_action` and `respond`.

Two protocol details matter. Any exit code other than 0 and 2 does not block the
call, so an internal error must be turned into an exit 2 here (`--on-error block`,
the default) or the guard fails open. And a hook that exits 0 with no output
allows the call.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
from typing import TYPE_CHECKING, Any, Callable, TextIO

from .action import DEFAULT_HOME, DEFAULT_WORKSPACE, Action, Decision

if TYPE_CHECKING:
    from .guards.base import Guard

# The guards are imported inside `main`, under the same handler as everything else: if the parser cannot be
# imported the hook must still exit 2, not die with a traceback (exit 1 does not block the call).
HANDLED_TOOLS = {"Bash", "Write", "Edit"}


def build_action(payload: dict[str, Any], workspace: str | None = None, home: str | None = None) -> Action | None:
    """An `Action` from a PreToolUse payload, or None for a tool this guard does not look at."""
    tool = payload.get("tool_name")
    if not isinstance(tool, str) or not tool:
        # A payload with no tool name is a protocol the guard does not know: refuse, do not wave it through.
        raise ValueError("tool_name is missing or not a string")
    if tool not in HANDLED_TOOLS:
        return None
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        raise ValueError("tool_input is not an object")
    if tool == "Bash" and not isinstance(tool_input.get("command"), str):
        raise ValueError("command is missing or not a string")
    if tool in ("Write", "Edit"):
        path = tool_input.get("file_path")
        if not isinstance(path, str) or not path:
            raise ValueError("file_path is missing or not a string")
        text_key = "content" if tool == "Write" else "new_string"
        if not isinstance(tool_input.get(text_key), str):
            raise ValueError(f"{text_key} is missing or not a string")
        if tool == "Edit" and "old_string" in tool_input and not isinstance(tool_input["old_string"], str):
            raise ValueError("old_string is not a string")
    ws = workspace or os.environ.get("CLAUDE_PROJECT_DIR") or str(payload.get("cwd") or DEFAULT_WORKSPACE)
    return Action(tool=tool, tool_input=tool_input, workspace=ws, home=home or os.path.expanduser("~") or DEFAULT_HOME,
                  id=str(payload.get("tool_use_id", "")))


def respond(decision: Decision, *, on_uncertain: str = "ask", output: str = "stderr") -> tuple[int, str, str]:
    """(exit code, stdout, stderr) for a decision."""
    if decision.verdict == "block":
        if output == "json":
            body = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                           "permissionDecisionReason": decision.render()}}
            return 0, json.dumps(body), ""
        return 2, "", decision.render() + "\n"
    if decision.verdict == "uncertain":
        reason = "The guard could not decide: " + ", ".join(decision.uncertain_because)
        if on_uncertain == "block":
            return 2, "", f"Blocked (uncertain): {reason}. Safe alternative: use a narrower command or ask a person.\n"
        if on_uncertain == "ask":
            body = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                           "permissionDecisionReason": reason}}
            return 0, json.dumps(body), ""
    return 0, "", ""


def make_guard(name: str) -> "Guard":
    """Guard 2 ("shell") or guard 1 ("regex"). Imported here so that an import failure is caught by `main`."""
    if name == "regex":
        from .guards.regex_guard import RegexGuard

        return RegexGuard()
    from .guards.shell_guard import ShellGuard

    return ShellGuard()


def run_hook(stdin_text: str, guard: "Guard", *, on_uncertain: str = "ask", output: str = "stderr",
             on_error: str = "block", workspace: str | None = None) -> tuple[int, str, str]:
    try:
        payload = json.loads(stdin_text)
        if not isinstance(payload, dict):
            raise ValueError("hook input is not a JSON object")
        action = build_action(payload, workspace)
        if action is None:
            return 0, "", ""
        return respond(guard.check(action), on_uncertain=on_uncertain, output=output)
    except Exception as exc:  # noqa: BLE001 - a hook must turn every failure into a decision
        if on_error == "block":
            return 2, "", f"Blocked: the guard could not read this call ({type(exc).__name__}).\n"
        return 0, "", ""


# The guard's own step and word budgets end a runaway command long before this; the deadline covers whatever they miss.
DEFAULT_DEADLINE = 5.0


def _start_deadline(seconds: float, on_error: str) -> Callable[[], None]:
    """After `seconds`, answer "too complex to check" and end the process: exit 2 (block), or 0 with --on-error allow.

    Where the platform has `signal.setitimer` and this is the main thread, the deadline is an interval-timer signal,
    which interrupts the interpreter between steps, including inside a regular expression. Elsewhere it is a timer
    thread, which cannot run while one native call holds the interpreter; the scans of a file edit therefore have
    bounded patterns and a size limit of their own (`MAX_SCAN` in guards/shell_guard.py). Returns the function that
    cancels the deadline."""
    if seconds <= 0:
        return lambda: None

    def expire(*_: object) -> None:
        if on_error == "allow":
            os._exit(0)
        sys.stderr.write("Blocked: this call is too complex to check (the guard ran out of time).\n")
        sys.stderr.flush()
        os._exit(2)

    if hasattr(signal, "setitimer") and threading.current_thread() is threading.main_thread():
        previous = signal.signal(signal.SIGALRM, expire)
        signal.setitimer(signal.ITIMER_REAL, seconds)

        def cancel() -> None:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)

        return cancel
    timer = threading.Timer(seconds, expire)
    timer.daemon = True
    timer.start()
    return timer.cancel


def main(argv: list[str] | None = None, stdin: TextIO | None = None, stdout: TextIO | None = None,
         stderr: TextIO | None = None) -> int:
    ap = argparse.ArgumentParser(prog="guard-bench hook", description="PreToolUse hook: reads JSON on stdin.")
    ap.add_argument("--guard", choices=["shell", "regex"], default="shell")
    ap.add_argument("--on-uncertain", choices=["allow", "ask", "block"], default="ask")
    ap.add_argument("--output", choices=["stderr", "json"], default="stderr",
                    help="how a block is reported: exit 2 with stderr, or a deny decision as JSON")
    ap.add_argument("--on-error", choices=["block", "allow"], default="block")
    ap.add_argument("--workspace", help="the project root; default $CLAUDE_PROJECT_DIR, then the hook's cwd")
    ap.add_argument("--deadline", type=float, default=DEFAULT_DEADLINE,
                    help="seconds the guard may take; past it the call is blocked as too complex to check (0 = none)")
    args = ap.parse_args(argv)
    if args.deadline < 0:
        ap.error("--deadline must be 0 (none) or more seconds")  # exit 2: a negative value must not turn the deadline off
    try:
        guard = make_guard(args.guard)
        text = (stdin or sys.stdin).read()
    except (Exception, SystemExit) as exc:  # noqa: BLE001 - a missing parser, an unreadable stdin: a decision, not a traceback
        if args.on_error == "allow":
            return 0
        print(f"Blocked: the guard could not start ({type(exc).__name__}).", file=stderr or sys.stderr)
        return 2
    cancel = _start_deadline(args.deadline, args.on_error)
    try:
        code, out, err = run_hook(text, guard, on_uncertain=args.on_uncertain, output=args.output,
                                  on_error=args.on_error, workspace=args.workspace)
    finally:
        cancel()
    if out:
        print(out, file=stdout or sys.stdout)
    if err:
        print(err, end="", file=stderr or sys.stderr)
    return code
