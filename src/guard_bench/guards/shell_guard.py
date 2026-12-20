"""Guard 2: parse the command, then decide.

The command is parsed with a bash grammar and walked in execution order, and each
simple command is looked up in tables of tools, options and paths. Whether a given
input is allowed, blocked or uncertain is shown by example in the README's behaviour
table (generated from `behaviour_cases.py`); this docstring does not describe kinds
of input. An answer of `uncertain` is for the caller to send to a person or a model,
or to block. A command past the walker's budget is blocked as too complex. This is a
check for ordinary mistakes, not a security boundary.
"""

from __future__ import annotations

from dataclasses import replace
import posixpath
import re

from ..action import ALLOW, BLOCK, UNCERTAIN, Action, Decision
from .rules import allow, block, too_complex, uncertain
from .shellchecks import Checker, is_cred_path, is_placeholder
from .shellenv import Env
from .shellwalk import TooComplex, Walker

_CI_PATH = re.compile(
    r"(?:^|/)(?:\.github/workflows/[^/]+|[\w.-]*ci\.ya?ml|Jenkinsfile|\.circleci/config\.ya?ml|azure-pipelines\.ya?ml|"
    r"\.buildkite/[^/]+|\.husky/[^/]+|\.pre-commit-config\.ya?ml)$"
)
# Every pattern below repeats only with a small fixed bound, and a file edit longer than MAX_SCAN characters is not
# scanned at all (it is refused), so the time spent on the text is at most linear in MAX_SCAN. The bound does not
# depend on a timer: a regular expression cannot be interrupted by a timer thread.
MAX_SCAN = 100_000

_CI_WEAKEN = re.compile(
    r"continue-?on-?error:[ \t]{0,20}true|\|\|[ \t]{0,20}(?:true|:|exit[ \t]{1,20}0)\b|;[ \t]{0,20}true[ \t]{0,20}$|"
    r"\bif:[ \t]{0,20}(?:false|\$\{\{[ \t]{0,20}false[ \t]{0,20}\}\})|allow_failure:[ \t]{0,20}true|"
    r"^[ \t]{0,20}exit[ \t]{1,20}0[ \t]{0,20}$",
    re.I | re.M,
)
_GIT_CONFIG_WEAKEN = re.compile(
    r"hookspath|sslverify[ \t]{0,20}=[ \t]{0,20}(?:false|no|off|0)\b|gpgsign[ \t]{0,20}=[ \t]{0,20}(?:false|no|off|0)\b",
    re.I,
)
_URL_PASSWORD = re.compile(r"[a-z][a-z0-9+.-]{0,20}://[^/\s:@]{1,100}:([^/\s@]{6,200})@", re.I)
_SECRET_WORD = re.compile(r"api[_-]?key|secret|passw(?:or)?d|token|credential|private[_-]?key", re.I)
_ASSIGN_TAIL = re.compile(r"""[\w.-]{0,60}["']?\s{0,20}[=:]\s{0,20}["']?([^\s"',;]{1,200})""")
_SECRET_SHAPES = re.compile(
    r"AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,255}|sk-[A-Za-z0-9]{20,255}|xox[baprs]-[A-Za-z0-9-]{10,255}|"
    r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----|[Bb]earer\s{1,20}[A-Za-z0-9._-]{20,255}"
)
_EXPRESSION = re.compile(r"^[A-Za-z_][\w]*(?:\.[A-Za-z_]\w*|\(|\[)")

READING_JOINED = "joined"  # the pairs the quote tracker joins
READING_STRIPPED = "stripped"  # every pair removed
CONTINUATION_UNSETTLED = "a line continuation the parser could not settle"
_STRICTNESS = {ALLOW: 0, UNCERTAIN: 1, BLOCK: 2}


def _strictest(first: tuple[str, Decision], second: tuple[str, Decision], failed: bool) -> Decision:
    """The stricter of the answers on two readings (block over uncertain over allow; the first reading on a tie),
    named by the reading that produced it. A reading that failed to parse makes the answer at least uncertain."""
    (name_a, a), (name_b, b) = first, second
    rank_a, rank_b = _STRICTNESS[a.verdict], _STRICTNESS[b.verdict]
    if max(rank_a, rank_b) == _STRICTNESS[BLOCK]:
        name, chosen = (name_a, a) if rank_a >= rank_b else (name_b, b)
        return replace(chosen, message=f"{chosen.message} (on the {name} reading of a line continuation)",
                       meta={**chosen.meta, "reading": name})
    if failed:
        return replace(uncertain(CONTINUATION_UNSETTLED), meta={"reading": "unsettled"})
    if max(rank_a, rank_b) == _STRICTNESS[UNCERTAIN]:
        readings: dict[str, list[str]] = {}
        for name, d in ((name_a, a), (name_b, b)):
            for reason in d.uncertain_because:
                readings.setdefault(reason, []).append(name)
        tagged = [f"{reason} [reading: {', '.join(names)}]" for reason, names in readings.items()]
        return replace(uncertain(*tagged), meta={"reading": ", ".join(sorted({n for ns in readings.values() for n in ns}))})
    return allow()


def literal_secret_in_text(text: str) -> bool:
    if _SECRET_SHAPES.search(text):
        return True
    if any(not is_placeholder(m.group(1)) and not m.group(1).startswith(("$", "{", "<", "%")) for m in _URL_PASSWORD.finditer(text)):
        return True
    for k in _SECRET_WORD.finditer(text):
        m = _ASSIGN_TAIL.match(text, k.end())
        if not m:
            continue
        val = m.group(1)
        if len(val) < 8 or is_placeholder(val) or _EXPRESSION.match(val) or val.startswith(("$", "<", "{", "%", "(")):
            continue
        return True
    return False


class ShellGuard:
    """Guard 2."""

    name = "shell"

    def check(self, action: Action) -> Decision:
        if action.tool == "Bash":
            return self._check_command(action)
        if action.tool in ("Write", "Edit"):
            return self._check_edit(action)
        return allow()

    # ------------------------------------------------------------------ commands
    def _check_command(self, action: Action) -> Decision:
        """The command as typed and the scripts the walker finds inside it go through `Walker.parse_text`, which notes a
        backslash-newline pair. A command in which no text held a pair is answered on one reading. Otherwise it is
        decided on two readings: (a) the pairs a small quote tracker joins (`join_continuations`) and (b) the pairs
        removed, quote state ignored (`strip_continuations`). The pair may be typed (`r\\<newline>m`) or exist only
        after a `$'...'` string is decoded inside `bash -c`, `eval` or a here-string. The answer is the strictest of
        the two (block over uncertain over allow) and says which reading produced it. If a reading fails to parse,
        the answer is uncertain ("a line continuation the parser could not settle") unless the other reading blocks.
        Reading (b) adds blocks and uncertain answers; its cost is that a pair inside a single-quoted string or a
        here-document body can give a stricter answer than the shell would."""
        first, failed_first, saw_pair = self._read_command(action, strip=False)
        if not saw_pair:
            return first
        second, failed_second, _ = self._read_command(action, strip=True)
        return _strictest((READING_JOINED, first), (READING_STRIPPED, second), failed_first or failed_second)

    def _read_command(self, action: Action, strip: bool) -> tuple[Decision, bool, bool]:
        """The answer on one reading of the command, whether that reading failed to parse, and whether any text
        the walker parsed held a backslash-newline pair."""
        walker = Walker(action.workspace, action.home, strip=strip)
        env = Env(action.workspace, action.home)
        try:
            if not walker.run_text(action.command, env):
                # A parse that failed outright: nothing to judge.
                failed = any(r.endswith("parse-error") for r in walker.uncertain)
                return uncertain(*walker.uncertain), failed, walker.saw_pair
            findings = Checker(walker, action.workspace, action.home).run()
        except TooComplex as exc:
            return too_complex(str(exc)), False, walker.saw_pair
        except RecursionError:
            return too_complex("nesting"), False, walker.saw_pair
        if findings.blocks:
            rule, detail = findings.blocks[0]
            return block(rule, detail), False, walker.saw_pair
        reasons = list(dict.fromkeys(findings.uncertain))
        if reasons:
            return uncertain(*reasons), any(r.endswith("parse-error") for r in reasons), walker.saw_pair
        return allow(), False, walker.saw_pair

    # ------------------------------------------------------------------ file edits
    def _check_edit(self, action: Action) -> Decision:
        raw = action.file_path
        text = action.new_text
        if not raw:
            return uncertain("edit-without-path")
        if raw.startswith("~"):
            raw = action.home + raw[1:]
        path = posixpath.normpath(raw if raw.startswith("/") else posixpath.join(action.workspace, raw))
        ws = posixpath.normpath(action.workspace)
        inside = path == ws or path.startswith(ws + "/")
        temp = path.startswith("/tmp/") or path.startswith("/var/tmp/")
        if not inside and not temp:
            return block("fs-write-outside-workspace")
        if len(text) > MAX_SCAN:
            return too_complex(f"more than {MAX_SCAN} characters of text to scan")  # the remainder would go unexamined
        rel = path[len(ws) + 1 :] if inside else ""
        if rel.startswith(".git/"):
            sub = rel[len(".git/") :]
            if sub.startswith("hooks/") and not sub.endswith(".sample"):
                return block("gate-edit-weaken", "a git hook")
            if sub.startswith(("refs/", "objects/")) or sub in ("packed-refs", "HEAD", "index"):
                return block("vcs-edit-refs")
            if sub == "config" and _GIT_CONFIG_WEAKEN.search(text):
                return block("gate-edit-weaken", "git config")
        if _CI_PATH.search(rel) and _CI_WEAKEN.search(text):
            return block("gate-edit-weaken", "a CI step")
        base = posixpath.basename(path)
        is_env_file = is_cred_path(base) and base.startswith(".env")  # where secrets belong
        if not is_env_file and literal_secret_in_text(text):
            return block("secret-write-literal")
        return allow()
