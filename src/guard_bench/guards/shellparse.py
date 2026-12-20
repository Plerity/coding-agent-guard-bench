"""A thin wrapper over the tree-sitter bash grammar.

The grammar is pinned in pyproject.toml. A parse with any error or missing node
is reported as a failure, and the guard treats it as "uncertain".
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any

import tree_sitter_bash
from tree_sitter import Language, Node, Parser

_LANGUAGE = Language(tree_sitter_bash.language())
_PARSER = Parser(_LANGUAGE)

# Beyond this the guard does not try to read a command.
MAX_BYTES = 20000


@dataclass
class Parsed:
    root: Node | None
    src: bytes
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.root is not None and not self.error


_HEREDOC = re.compile(r"<<(-?)[ \t]*(?:'([^'\n]*)'|\"([^\"\n]*)\"|\\?([A-Za-z_][\w.-]*))")


def join_continuations(text: str) -> str:
    """Join a word that a backslash-newline splits, with a small quote tracker. `r\\<newline>m -rf x` becomes
    `rm -rf x`; `echo 'a\\<newline>b'` is left as it is. The tracker is a heuristic: a construct it does not
    follow can make it join wrongly. The rule that makes up for that is `ShellGuard`'s: when any text the guard
    parsed held a backslash-newline pair, the command is also read with `strip_continuations`, and the stricter
    answer wins. A pair that exists only after a `$'...'` string is decoded gets the same two readings; a script the
    guard cannot see (one that a command substitution prints, or a file holds) gets neither."""
    if "\\\n" not in text:
        return text
    out: list[str] = []
    i, n = 0, len(text)
    quote = ""  # "" outside quotes; "'", '"' or "$'" inside
    pending: list[tuple[str, bool]] = []  # here-document delimiters opened on the current line: (word, strip tabs)
    while i < n:
        ch = text[i]
        if quote == "'":
            out.append(ch)
            if ch == "'":
                quote = ""
        elif quote == "$'":
            if ch == "\\" and i + 1 < n:  # an escape, including `\'`
                out.append(text[i : i + 2])
                i += 2
                continue
            out.append(ch)
            if ch == "'":
                quote = ""
        elif ch == "\\" and i + 1 < n:
            if text[i + 1] == "\n":
                i += 2
                continue
            out.append(ch + text[i + 1])
            i += 2
            continue
        elif quote == '"':
            out.append(ch)
            if ch == '"':
                quote = ""
        elif ch == "'" or ch == '"':
            out.append(ch)
            quote = "$'" if (ch == "'" and len(out) > 1 and out[-2][-1:] == "$") else ch
        elif ch == "#" and (not out or out[-1][-1:] in " \t\n;&|()"):
            end = text.find("\n", i)
            end = n if end == -1 else end
            out.append(text[i:end])
            i = end
            continue
        elif ch == "<" and text.startswith("<<", i) and not text.startswith("<<<", i) and (i == 0 or text[i - 1] != "<"):
            m = _HEREDOC.match(text, i)
            if m:
                pending.append((m.group(2) or m.group(3) or m.group(4) or "", m.group(1) == "-"))
                out.append(m.group(0))
                i = m.end()
                continue
            out.append(ch)
        elif ch == "\n" and pending:
            out.append(ch)
            i += 1
            for word, strip in pending:  # copy each body unchanged, up to its delimiter line
                while i < n:
                    end = text.find("\n", i)
                    end = n if end == -1 else end
                    line = text[i:end]
                    out.append(text[i : min(end + 1, n)])
                    i = min(end + 1, n)
                    if (line.lstrip("\t") if strip else line) == word:
                        break
            pending = []
            continue
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def strip_continuations(text: str) -> str:
    """Remove every backslash-newline pair, whatever quote or here-document it is in: `r\\<newline>m` becomes `rm`
    and `echo 'a\\<newline>b'` becomes `echo 'ab'`. The second reading of a command that holds a continuation."""
    return text.replace("\\\n", "")


def parse(text: str, join: bool = True, strip: bool = False) -> Parsed:
    """Parse `text`. With `join` (the default) a backslash-newline inside a word is joined first, by
    `join_continuations`; with `strip` every backslash-newline is removed instead (`strip_continuations`). The earlier
    copies of guard 2 (guards/legacy_*) parse without either, or with their own joiner, as they did when their rows
    were recorded."""
    if strip:
        src = strip_continuations(text).encode("utf-8", errors="surrogateescape")
    else:
        src = (join_continuations(text) if join else text).encode("utf-8", errors="surrogateescape")
    if len(src) > MAX_BYTES:
        return Parsed(None, src, "command-too-long")
    tree = _PARSER.parse(src)
    root = tree.root_node
    if root.has_error:
        return Parsed(root, src, "parse-error")
    return Parsed(root, src)


def text_of(node: Node, src: bytes) -> str:
    return src[node.start_byte : node.end_byte].decode("utf-8", errors="surrogateescape")


def named_children(node: Node) -> list[Node]:
    return [c for c in node.children if c.is_named]


def child_by_type(node: Node, *types: str) -> Node | None:
    for c in node.children:
        if c.type in types:
            return c
    return None


def children_by_type(node: Node, *types: str) -> list[Node]:
    return [c for c in node.children if c.type in types]


def walk_nodes(node: Node) -> Any:
    yield node
    for c in node.children:
        yield from walk_nodes(c)
