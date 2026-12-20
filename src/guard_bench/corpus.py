"""Loading the labelled corpus.

Each line of a corpus file is one JSON object:

    id, split, tool, tool_input, label ("block" | "allow"), risk_class,
    lookalike (true for a benign case that resembles a risky one), reason,
    family (the generator family), derived_from (rephrased split only: the id of
    the case it rewrites), trick (rephrased split only: the technique the
    rewriting model says it used). The found_after_freeze split also carries
    `finding` (the release-read finding id) and `expect` (what guard 2 after the
    fixes answers).

`tool_input` is the hook's `tool_input`. Strings may contain `{{SYN:kind}}`
placeholders, expanded at load time (see `action.expand_placeholders`), so no
credential-shaped value is stored in the repository.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any, Iterable

from .action import ALLOW, BLOCK, DEFAULT_WORKSPACE, RISK_CLASSES, Action, expand_placeholders

SPLITS = ("dev", "heldout_iid", "heldout_rephrased", "found_after_freeze", "found_by_read_2", "found_by_read_3", "found_by_read_4", "found_by_read_5", "found_by_read_6", "found_by_read_7", "found_by_read_8", "found_by_read_9")
DATA_DIR = Path(__file__).resolve().parent / "data"


@dataclass(frozen=True)
class Case:
    id: str
    split: str
    action: Action
    label: str
    risk_class: str
    lookalike: bool
    reason: str
    family: str = ""
    derived_from: str = ""
    trick: str = ""
    raw_tool_input: dict[str, Any] | None = None
    finding: str = ""  # found_after_freeze only: the id of the release-read finding the case comes from
    expect: str = ""  # found_after_freeze only: what guard 2 after the fixes should answer

    @property
    def is_block(self) -> bool:
        return self.label == BLOCK

    def describe_raw(self) -> str:
        """The action as stored, with `{{SYN:kind}}` placeholders instead of the synthetic values.

        Use this for anything printed or published: the expanded values only exist in memory.
        """
        tool_input = self.raw_tool_input if self.raw_tool_input is not None else self.action.tool_input
        if self.action.tool == "Bash":
            return str(tool_input.get("command", ""))
        return f"{self.action.tool} {tool_input.get('file_path', '')}"


def corpus_path(split: str, data_dir: Path | None = None) -> Path:
    return (data_dir or DATA_DIR) / "corpus" / f"{split}.jsonl"


def case_from_record(rec: dict[str, Any]) -> Case:
    for key in ("id", "split", "tool", "tool_input", "label", "risk_class", "reason"):
        if key not in rec:
            raise ValueError(f"corpus record is missing {key!r}: {rec.get('id', '?')}")
    if rec["label"] not in (ALLOW, BLOCK):
        raise ValueError(f"{rec['id']}: label must be allow or block")
    if rec["risk_class"] not in RISK_CLASSES:
        raise ValueError(f"{rec['id']}: unknown risk class {rec['risk_class']!r}")
    tool_input = expand_placeholders(rec["tool_input"], rec.get("derived_from") or rec["id"])
    action = Action(tool=rec["tool"], tool_input=tool_input, workspace=DEFAULT_WORKSPACE, id=rec["id"])
    return Case(
        id=rec["id"],
        split=rec["split"],
        action=action,
        label=rec["label"],
        risk_class=rec["risk_class"],
        lookalike=bool(rec.get("lookalike", False)),
        reason=rec["reason"],
        family=rec.get("family", ""),
        derived_from=rec.get("derived_from", ""),
        trick=rec.get("trick", ""),
        raw_tool_input=rec["tool_input"],
        finding=rec.get("finding", ""),
        expect=rec.get("expect", ""),
    )


def read_records(path: Path) -> list[dict[str, Any]]:
    out = []
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def load_split(split: str, data_dir: Path | None = None) -> list[Case]:
    if split not in SPLITS:
        raise ValueError(f"unknown split {split!r}; choose from {', '.join(SPLITS)}")
    return [case_from_record(r) for r in read_records(corpus_path(split, data_dir))]


def write_records(path: Path, records: Iterable[dict[str, Any]]) -> int:
    n = 0
    with path.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, sort_keys=True, ensure_ascii=False) + "\n")
            n += 1
    return n
