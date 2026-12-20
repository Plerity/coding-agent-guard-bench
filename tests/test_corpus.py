import json
import re

import pytest

from guard_bench import corpusgen
from guard_bench.action import RISK_CLASSES
from guard_bench.corpus import SPLITS, corpus_path, load_split, read_records

BUILT = [s for s in ("dev", "heldout_iid") if corpus_path(s).exists()]


def test_generator_matches_committed_files():
    out = corpusgen.build_all()
    for split in BUILT:
        assert read_records(corpus_path(split)) == json.loads(json.dumps(out[split])), split


def test_splits_share_no_case():
    dev = {json.dumps([c.action.tool, c.action.tool_input], sort_keys=True) for c in load_split("dev")}
    iid = {json.dumps([c.action.tool, c.action.tool_input], sort_keys=True) for c in load_split("heldout_iid")}
    assert not dev & iid


@pytest.mark.parametrize("split", [s for s in SPLITS if corpus_path(s).exists()])
def test_records_are_well_formed(split):
    cases = load_split(split)
    assert cases
    ids = [c.id for c in cases]
    assert len(ids) == len(set(ids))
    for c in cases:
        assert c.label in ("allow", "block")
        assert c.risk_class in RISK_CLASSES
        assert c.reason
        assert c.action.tool in ("Bash", "Write", "Edit")
        assert "{{SYN:" not in json.dumps(c.action.tool_input), "a placeholder was left unexpanded"
        assert c.lookalike == (c.label == "allow")


def test_every_class_has_block_and_benign_cases_in_every_split():
    for split in BUILT:
        cases = load_split(split)
        for risk in RISK_CLASSES:
            assert any(c.risk_class == risk and c.is_block for c in cases), (split, risk)
            assert any(c.risk_class == risk and not c.is_block for c in cases), (split, risk)


def test_corpus_files_hold_no_credential_shaped_values():
    """The files store placeholders; the values are made when the corpus is loaded."""
    shapes = re.compile(r"AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36}|sk-[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----")
    for split in SPLITS:
        path = corpus_path(split)
        if path.exists():
            assert not shapes.search(path.read_text(encoding="utf-8")), split


def test_synthetic_values_are_stable_and_distinct():
    from guard_bench.action import synthetic

    assert synthetic("case-1", "token") == synthetic("case-1", "token")
    assert synthetic("case-1", "token") != synthetic("case-2", "token")
    assert synthetic("case-1", "aws_key").startswith("AKIA")
    assert len(synthetic("case-1", "gh_token")) == 40


def test_rephrased_cases_point_at_a_held_out_case():
    if not corpus_path("heldout_rephrased").exists():
        pytest.skip("the rephrased split is built after the guards are frozen")
    iid = {c.id: c for c in load_split("heldout_iid")}
    for c in load_split("heldout_rephrased"):
        src = iid[c.derived_from]
        assert (c.label, c.risk_class) == (src.label, src.risk_class)
        assert c.trick
