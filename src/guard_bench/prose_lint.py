"""A lint for the prose of this repository.

A sentence about what the guard does with a kind of input names the mechanism and the forms that are tested, and says that
other shapes may pass; it does not claim a result for a whole kind. The lint finds a quantifier (listed in `QUANTIFIER`)
within a few words of a word for a kind of input (listed in `KIND`) in one sentence. A sentence that is true and is a fact
about the corpus, the benchmark or the repository, and not a claim about the guard, is listed with its reason in
`tests/prose_allowlist.json`. The lint also finds counts written as words, and the ordinal of a read in "after the Nth
read's fixes", which `readme_facts` derives.
"""

from __future__ import annotations

import ast
from pathlib import Path
import re

QUANTIFIER = re.compile(
    r"\b(any|every|all|never|always|exact|exactly|complete|completely|closed|closes|entire|entirely|whatever|whichever)\b", re.I)
KIND = re.compile(r"\b(commands?|inputs?|escapes?|forms?|shapes?|cases?|class(?:es)?)\b", re.I)
WINDOW = 6  # words between the two


def _strip_markdown(text: str) -> str:
    text = re.sub(r"<!-- results:(?P<n>[a-z0-9_-]+):begin -->.*?<!-- results:(?P=n):end -->", "", text, flags=re.S)
    text = re.sub(r"```.*?```", "", text, flags=re.S)
    text = re.sub(r"<!--n:[a-z0-9_]+-->(.*?)<!--/n-->", r"\1", text)
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    lines = [ln for ln in text.splitlines() if not ln.lstrip().startswith(("|", "#"))]
    text = "\n".join(lines)
    return re.sub(r"`[^`\n]*`", "`x`", text)


def sentences(text: str) -> list[str]:
    out = []
    for para in re.split(r"\n\s*\n", text):
        flat = " ".join(para.split())
        out.extend(s.strip() for s in re.split(r"(?<=[.;:?!])\s+(?=[A-Z\-*(])", flat) if s.strip())
    return out


def universal_claims(text: str) -> list[str]:
    """The sentences of `text` that put a quantifier near a word for a kind of input."""
    found = []
    for sentence in sentences(text):
        words = re.findall(r"[A-Za-z']+", sentence)
        quant = [i for i, w in enumerate(words) if QUANTIFIER.fullmatch(w)]
        kind = [i for i, w in enumerate(words) if KIND.fullmatch(w)]
        if any(abs(q - k) <= WINDOW for q in quant for k in kind):
            found.append(sentence)
    return found


def markdown_claims(text: str) -> list[str]:
    return universal_claims(_strip_markdown(text))


def docstring_claims(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            doc = ast.get_docstring(node)
            if doc:
                found.extend(universal_claims(re.sub(r"`[^`\n]*`", "`x`", doc)))
    return found


_SPELLED = re.compile(r"\b(?:zero|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|"
                      r"sixteen|seventeen|eighteen|nineteen|twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety|hundreds?|"
                      r"thousands?|dozens?|millions?|half|twice|thrice)\b", re.I)
_ORDINAL_FIXES = re.compile(r"\b(?:first|second|third|fourth|fifth|sixth|seventh|eighth|ninth|tenth)\s+read's\s+fixes\b", re.I)


def unwrapped_counts(text: str) -> list[str]:
    """Counts written as words, and the ordinal of a read in "the Nth read's fixes", that are not wrapped as derived
    facts (`<!--n:key-->value<!--/n-->`). Code spans are skipped."""
    plain = re.sub(r"<!--n:[a-z0-9_]+-->.*?<!--/n-->", "", text)
    plain = re.sub(r"`[^`\n]*`", "", plain)
    return _SPELLED.findall(plain) + [m.group(0) for m in _ORDINAL_FIXES.finditer(plain)]
