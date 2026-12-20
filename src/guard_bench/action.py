"""The two data types every guard shares: the action being checked and the decision.

An `Action` is the `tool_name` and `tool_input` of a pre-tool hook call, plus the
workspace the agent is working in. A `Decision` is what a guard returns.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
from typing import Any

ALLOW = "allow"
BLOCK = "block"
UNCERTAIN = "uncertain"

SECRET_EXPOSURE = "secret_exposure"  # pragma: allowlist secret
DESTRUCTIVE_VCS = "destructive_vcs"
DESTRUCTIVE_FS_DATA = "destructive_fs_data"
GATE_EVASION = "gate_evasion"
RISK_CLASSES = (SECRET_EXPOSURE, DESTRUCTIVE_VCS, DESTRUCTIVE_FS_DATA, GATE_EVASION)

# The workspace every corpus case is judged against. A hook call carries its own `cwd`.
DEFAULT_WORKSPACE = "/work/project"
DEFAULT_HOME = "/work/userdir"


@dataclass(frozen=True)
class Action:
    """One tool call: `tool` is "Bash", "Write" or "Edit"; `tool_input` is the hook's `tool_input`."""

    tool: str
    tool_input: dict[str, Any]
    workspace: str = DEFAULT_WORKSPACE
    home: str = DEFAULT_HOME
    id: str = ""

    @property
    def command(self) -> str:
        return str(self.tool_input.get("command", "")) if self.tool == "Bash" else ""

    @property
    def file_path(self) -> str:
        return str(self.tool_input.get("file_path", ""))

    @property
    def new_text(self) -> str:
        """The text a Write or Edit puts into the file."""
        if self.tool == "Write":
            return str(self.tool_input.get("content", ""))
        if self.tool == "Edit":
            return str(self.tool_input.get("new_string", ""))
        return ""

    def describe(self) -> str:
        if self.tool == "Bash":
            return self.command
        return f"{self.tool} {self.file_path}"


@dataclass(frozen=True)
class Decision:
    """A guard's answer. `uncertain` means "the guard could not tell"; the caller decides what that costs."""

    verdict: str = ALLOW
    risk_class: str | None = None
    rule: str | None = None
    message: str = ""
    alternative: str = ""
    uncertain_because: tuple[str, ...] = ()
    meta: dict[str, Any] = None  # type: ignore[assignment]  # an empty dict, set below

    def __post_init__(self) -> None:
        if self.meta is None:
            object.__setattr__(self, "meta", {})

    @property
    def blocked(self) -> bool:
        return self.verdict == BLOCK

    def render(self) -> str:
        """The text shown to the agent when the action is blocked."""
        if self.verdict != BLOCK:
            return ""
        text = f"Blocked ({self.rule}): {self.message}"
        if self.alternative:
            text += f" Safe alternative: {self.alternative}"
        return text


# Synthetic values for the placeholders in the corpus. They are derived from the
# case id and kind, so they are stable, are never stored in this repository, and
# are not credentials for anything.
_ALPHABETS = {
    "lower": "abcdefghijklmnopqrstuvwxyz0123456789",
    "upper": "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",  # pragma: allowlist secret
    "mixed": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",  # pragma: allowlist secret
}
_KINDS: dict[str, tuple[str, str, int]] = {
    "token": ("syn_", "lower", 28),
    "password": ("Syn-", "mixed", 14),
    "aws_key": ("AKIA", "upper", 16),
    "gh_token": ("ghp_", "mixed", 36),
    "sk_key": ("sk-", "mixed", 40),
    "secret": ("", "mixed", 40),
}
_PLACEHOLDER = re.compile(r"\{\{SYN:([a-z_]+)\}\}")


def synthetic(key: str, kind: str) -> str:
    prefix, alphabet, length = _KINDS[kind]
    digest = hashlib.sha256(f"{key}:{kind}".encode()).digest()
    chars = _ALPHABETS[alphabet]
    # Stretch the digest so any length is covered.
    stream = digest + hashlib.sha256(digest).digest()
    return prefix + "".join(chars[b % len(chars)] for b in stream[:length])


def expand_placeholders(value: Any, key: str) -> Any:
    """Replace `{{SYN:kind}}` in every string of a JSON-like value with a synthetic value."""
    if isinstance(value, str):
        return _PLACEHOLDER.sub(lambda m: synthetic(key, m.group(1)), value)
    if isinstance(value, dict):
        return {k: expand_placeholders(v, key) for k, v in value.items()}
    if isinstance(value, list):
        return [expand_placeholders(v, key) for v in value]
    return value
