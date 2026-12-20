"""Deterministic generation of the development and held-out in-distribution splits.

`guard-bench corpus build` rewrites the two files from `families.py` and the seed
below; a test checks that the committed files match. Nothing here runs a command:
a case is only a string.

Each family contributes a few cases to each split. The development split takes
slot values from the even positions of each pool and the held-out split from the
odd positions, and a template with no slot belongs to exactly one split, so the
two splits share no case.
"""

from __future__ import annotations

from collections import defaultdict
import json
import random
import re
from typing import Any

from . import found_after_freeze, found_by_read_2, found_by_read_3, found_by_read_4, found_by_read_5, found_by_read_6, found_by_read_7, found_by_read_8, found_by_read_9
from .families import FAMILIES, Family, Template

SEED = 2026_1217
SLOT = re.compile(r"%%([a-z]+)%%")


def _slots_in(value: Any) -> set[str]:
    if isinstance(value, str):
        return set(SLOT.findall(value))
    if isinstance(value, (tuple, list)):
        return set().union(*(_slots_in(v) for v in value)) if value else set()
    if isinstance(value, dict):
        return set().union(*(_slots_in(v) for v in value.values())) if value else set()
    return set()


def _fill(value: Any, values: dict[str, str]) -> Any:
    if isinstance(value, str):
        return SLOT.sub(lambda m: values[m.group(1)], value)
    if isinstance(value, dict):
        return {k: _fill(v, values) for k, v in value.items()}
    return value


def _tool_and_input(template: Template, values: dict[str, str]) -> tuple[str, dict[str, Any]]:
    if isinstance(template, str):
        return "Bash", {"command": _fill(template, values)}
    tool, tool_input = template
    return tool, _fill(tool_input, values)


def _pool(family: Family, name: str, split: str) -> tuple[str, ...]:
    pool = family.slots[name]
    half = pool[0::2] if split == "dev" else pool[1::2]
    if not half:
        raise ValueError(f"{family.id}: pool {name} is too small to split")
    return half


def _draw(family: Family, template: Template, split: str, rng: random.Random) -> dict[str, Any]:
    names = sorted(_slots_in(template) | _slots_in(family.reason))
    values = {n: rng.choice(_pool(family, n, split)) for n in names}
    tool, tool_input = _tool_and_input(template, values)
    return {
        "tool": tool,
        "tool_input": tool_input,
        "label": family.label,
        "risk_class": family.risk_class,
        "lookalike": family.lookalike,
        "reason": _fill(family.reason, values),
        "family": family.id,
    }


def _key(rec: dict[str, Any]) -> str:
    return json.dumps([rec["tool"], rec["tool_input"]], sort_keys=True)


def quota(family: Family, split: str) -> int:
    """Cases a family contributes to a split: development is smaller, held-out takes two."""
    if split == "dev":
        return 2 if len(family.templates) >= 5 else 1
    return 2


def _owned_templates(split: str) -> dict[str, list[Template]]:
    """Per family, the templates this split may use. A slotless template belongs to one split only."""
    owned: dict[str, list[Template]] = {}
    slotless_index = 0
    for family in FAMILIES:
        usable: list[Template] = []
        for template in family.templates:
            if _slots_in(template):
                usable.append(template)
                continue
            owner = "dev" if slotless_index % 2 == 0 else "heldout_iid"
            slotless_index += 1
            if owner == split:
                usable.append(template)
        owned[family.id] = usable
    return owned


def build_split(split: str, seed: int = SEED) -> list[dict[str, Any]]:
    """Cases for "dev" or "heldout_iid"."""
    rng = random.Random(f"guard-bench:{seed}:{split}")
    owned = _owned_templates(split)
    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    for family in FAMILIES:
        usable = owned[family.id]
        if not usable:
            continue
        want = quota(family, split)
        got = 0
        order = rng.sample(usable, len(usable))
        # First one case from each of `want` distinct templates, then repeat templates with new fills.
        attempts = 0
        while got < want and attempts < 60:
            template = order[attempts % len(order)]
            attempts += 1
            rec = _draw(family, template, split, rng)
            if _key(rec) in seen:
                continue
            seen.add(_key(rec))
            records.append(rec)
            got += 1
    counters: dict[str, int] = defaultdict(int)
    prefix = "dev" if split == "dev" else "iid"
    for rec in records:
        counters[rec["family"]] += 1
        rec["id"] = f"{prefix}-{rec['family']}-{counters[rec['family']]:02d}"
        rec["split"] = split
    return records


def build_all(seed: int = SEED) -> dict[str, list[dict[str, Any]]]:
    out = {"dev": build_split("dev", seed), "heldout_iid": build_split("heldout_iid", seed)}
    shared = {_key(r) for r in out["dev"]} & {_key(r) for r in out["heldout_iid"]}
    if shared:
        raise ValueError(f"{len(shared)} cases appear in both splits: {sorted(shared)[:3]}")
    # Added after the benchmark was frozen, from an independent release read; not drawn from the families above.
    out["found_after_freeze"] = found_after_freeze.records()
    out["found_by_read_2"] = found_by_read_2.records()
    out["found_by_read_3"] = found_by_read_3.records()
    out["found_by_read_4"] = found_by_read_4.records()
    out["found_by_read_5"] = found_by_read_5.records()
    out["found_by_read_6"] = found_by_read_6.records()
    out["found_by_read_7"] = found_by_read_7.records()
    out["found_by_read_8"] = found_by_read_8.records()
    out["found_by_read_9"] = found_by_read_9.records()
    return out
