"""The backslash-newline joiner as it was after the third release read (a quote tracker that an escaped dollar,
`$$'...'`, `<<` in arithmetic or a `#` after `)` can mislead)."""

from __future__ import annotations

import re

_HEREDOC = re.compile(r"<<(-?)[ \t]*(?:'([^'\n]*)'|\"([^\"\n]*)\"|\\?([A-Za-z_][\w.-]*))")


def join_continuations(text: str) -> str:
    """Join a word that a backslash-newline splits, with a small quote tracker. `r\\<newline>m -rf x` becomes
    `rm -rf x`; `echo 'a\\<newline>b'` is left as it is."""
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
