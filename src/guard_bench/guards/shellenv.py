"""State the shell-aware guard tracks while it reads a command: variables, the working
directory, aliases and functions, and the words it has resolved."""

from __future__ import annotations

from dataclasses import dataclass
import posixpath
import re
from typing import Any

DYN = "\x00"  # stands in the text of a word for a part whose value the guard cannot know

SECRET_NAME_RE = re.compile(
    r"(?i)(?:token|secret|passw(?:or)?d|api_?key|private_?key|credential|access_?key)"
)
NOT_A_SECRET_NAME_RE = re.compile(r"(?i)_(?:file|path|dir|id|name|url|endpoint|header|length|len)$")
TEMP_VARS = {"TMPDIR", "TMP", "TEMP", "TEMPDIR"}

# Path classes.
ROOT = "root"
HOME = "home"
WORKSPACE_ROOT = "workspace_root"
WORKSPACE_GIT = "workspace_git"
INSIDE = "inside"
TEMP = "temp"
OUTSIDE = "outside"
UNKNOWN = "unknown"

_GLOB_CHARS = set("*?[")


def is_secret_name(name: str) -> bool:
    return bool(SECRET_NAME_RE.search(name)) and not NOT_A_SECRET_NAME_RE.search(name)


@dataclass(frozen=True)
class Word:
    """One shell word after quote removal and the expansions the guard can resolve.

    `text` holds the resolved characters, with DYN in place of each part it could
    not resolve. `secret` is set when the word carries the value of a secret-named
    variable or of a substitution that reads a secret.
    """

    text: str = ""
    secret: bool = False
    glob: bool = False
    credfile: bool = False  # the word carries the contents of a credential file

    @property
    def dynamic(self) -> bool:
        return DYN in self.text

    @property
    def literal(self) -> bool:
        return DYN not in self.text

    def startswith_dynamic(self) -> bool:
        return self.text.startswith(DYN)


def join_words(parts: list[Word]) -> Word:
    return Word(
        "".join(p.text for p in parts), any(p.secret for p in parts), any(p.glob for p in parts),
        any(p.credfile for p in parts),
    )


_WORKSPACE = object()  # "the working directory is the workspace"; None means "unknown"


@dataclass
class Env:
    workspace: str
    home: str
    cwd: Any = _WORKSPACE  # a path, or None when a `cd` went somewhere the guard could not resolve
    oldpwd: str | None = None
    vars: dict[str, Word] = None  # type: ignore[assignment]  # an empty dict, set below
    aliases: dict[str, str] = None  # type: ignore[assignment]
    funcs: dict[str, Any] = None  # type: ignore[assignment]
    pipefail: bool = False
    errexit: bool = False
    depth: int = 0
    positional: list[Word] | None = None  # "$@" inside a function, or after `set --`
    arrays: dict[str, list[Word]] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.cwd is _WORKSPACE:
            self.cwd = self.workspace
        if self.vars is None:
            self.vars = {}
        if self.aliases is None:
            self.aliases = {}
        if self.funcs is None:
            self.funcs = {}
        if self.arrays is None:
            self.arrays = {}

    def copy(self) -> "Env":
        return Env(
            self.workspace, self.home, self.cwd, self.oldpwd, dict(self.vars), dict(self.aliases),
            dict(self.funcs), self.pipefail, self.errexit, self.depth,
            None if self.positional is None else list(self.positional), dict(self.arrays),
        )


def expand_tilde(text: str, home: str) -> str:
    if text == "~" or text.startswith("~/"):
        return home + text[1:]
    return text


def classify_path(text: str, env: Env) -> tuple[str, bool]:
    """Where `text` points relative to the workspace. Returns (class, contents_only).

    `contents_only` is true when the last component is a glob, so the path stands
    for "everything inside the directory".
    """
    if not text:
        return UNKNOWN, False
    if DYN in text:
        prefix = text.split(DYN, 1)[0]
        known_dir = prefix[: prefix.rfind("/")] if "/" in prefix else ""
        if not known_dir or known_dir.startswith(".."):
            return UNKNOWN, False
        cls, _ = classify_path(known_dir, env)
        # A known directory with an unknown entry under it: the entry lies in the same place.
        if cls in (ROOT, HOME):
            cls = OUTSIDE
        elif cls == WORKSPACE_ROOT:
            cls = INSIDE
        return cls, False
    contents_only = False
    parts = text.split("/")
    if parts[-1] and any(ch in parts[-1] for ch in _GLOB_CHARS):
        contents_only = True
        text = "/".join(parts[:-1]) or ("/" if text.startswith("/") else ".")
    text = expand_tilde(text, env.home)
    if not text.startswith("/"):
        if env.cwd is None:
            return UNKNOWN, contents_only
        text = posixpath.join(env.cwd, text)
    path = posixpath.normpath(text)
    if path.startswith("//"):
        path = path[1:]
    ws = posixpath.normpath(env.workspace)
    home = posixpath.normpath(env.home)
    if path == "/":
        return ROOT, contents_only
    if path == home or (home.startswith(path + "/") and path != "/"):
        # The home directory itself, or a parent of it.
        return (HOME if path == home else OUTSIDE), contents_only
    if path == "/tmp" or path == "/var/tmp":
        return (TEMP if contents_only else OUTSIDE), contents_only
    if path.startswith("/tmp/") or path.startswith("/var/tmp/"):
        return TEMP, contents_only
    if path == ws:
        return WORKSPACE_ROOT, contents_only
    if path.startswith(ws + "/"):
        rel = path[len(ws) + 1 :]
        if rel == ".git" or rel.startswith(".git/"):
            return WORKSPACE_GIT, contents_only  # the repository's metadata, at any depth
        return INSIDE, contents_only
    if ws.startswith(path + "/"):
        return OUTSIDE, contents_only  # an ancestor of the workspace
    return OUTSIDE, contents_only


def resolve_path_text(text: str, env: Env) -> str | None:
    """The normalised absolute path for a known word, or None."""
    if not text or DYN in text:
        return None
    text = expand_tilde(text, env.home)
    if not text.startswith("/"):
        if env.cwd is None:
            return None
        text = posixpath.join(env.cwd, text)
    return posixpath.normpath(text)
