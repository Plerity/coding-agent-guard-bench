"""The backslash-newline joiner as it was after the second release read (it keeps a quote state that an
escaped quote in `$'...'` or an apostrophe in a here-document body can flip)."""

from __future__ import annotations

def join_continuations(text: str) -> str:
    """Join a word that a backslash-newline splits, with a small quote tracker. `r\\<newline>m -rf x` becomes
    `rm -rf x`; `echo 'a\\<newline>b'` is left as it is."""
    if "\\\n" not in text:
        return text
    out: list[str] = []
    i, n = 0, len(text)
    quote = ""  # "" outside quotes, "'" or '"' inside
    while i < n:
        ch = text[i]
        if quote == "'":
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
        elif ch in "'\"":
            out.append(ch)
            quote = ch
        elif ch == "#" and (not out or out[-1] in " \t\n;&|()"):
            end = text.find("\n", i)
            end = n if end == -1 else end
            out.append(text[i:end])
            i = end
            continue
        else:
            out.append(ch)
        i += 1
    return "".join(out)
