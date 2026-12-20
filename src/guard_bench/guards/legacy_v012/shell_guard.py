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
_CI_WEAKEN = re.compile(
    r"continue-?on-?error:\s*true|\|\|\s*(?:true|:|exit\s+0)\b|;\s*true\s*$|\bif:\s*(?:false|\$\{\{\s*false\s*\}\})|"
    r"allow_failure:\s*true|^\s*exit\s+0\s*$",
    re.I | re.M,
)
_GIT_CONFIG_WEAKEN = re.compile(
    r"hookspath|sslverify\s*=\s*(?:false|no|off|0)\b|gpgsign\s*=\s*(?:false|no|off|0)\b", re.I
)
_URL_PASSWORD = re.compile(r"[a-z][a-z0-9+.-]*://[^/\s:@]+:([^/\s@]{6,})@", re.I)
_SECRET_ASSIGN = re.compile(
    r"""(?imx)
    (?P<name>[\w.-]*(?:api[_-]?key|secret|passw(?:or)?d|token|credential|private[_-]?key)[\w.-]*)
    ["']?\s*(?:=|:)\s*
    (?P<q>["']?)(?P<val>[^\s"',;]+)
    """
)
_SECRET_SHAPES = re.compile(
    r"AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|sk-[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|[Bb]earer\s+[A-Za-z0-9._-]{20,}"
)
_EXPRESSION = re.compile(r"^[A-Za-z_][\w]*(?:\.[A-Za-z_]\w*|\(|\[)")


def literal_secret_in_text(text: str) -> bool:
    if _SECRET_SHAPES.search(text):
        return True
    if any(not is_placeholder(m.group(1)) and not m.group(1).startswith(("$", "{", "<", "%")) for m in _URL_PASSWORD.finditer(text)):
        return True
    for m in _SECRET_ASSIGN.finditer(text):
        val = m.group("val")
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
