"""Guard 2: parse the command, then decide. A kept version of the guard (see the README); it is run
so that its recorded rows reproduce, and its behaviour is shown by example in the README, not described here."""

from __future__ import annotations

import posixpath
import re

from ...action import Action, Decision
from ..rules import allow, block, too_complex, uncertain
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
        walker = Walker(action.workspace, action.home)
        env = Env(action.workspace, action.home)
        try:
            if not walker.run_text(action.command, env):
                # A parse that failed outright: nothing to judge.
                return uncertain(*walker.uncertain)
            findings = Checker(walker, action.workspace, action.home).run()
        except TooComplex as exc:
            return too_complex(str(exc))
        except RecursionError:
            return too_complex("nesting")
        if findings.blocks:
            rule, detail = findings.blocks[0]
            return block(rule, detail)
        reasons = list(dict.fromkeys(findings.uncertain))
        if reasons:
            return uncertain(*reasons)
        return allow()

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
