import io
import json

import pytest

from guard_bench.corpus import corpus_path
from guard_bench.demo import run_demo
from guard_bench.runner import DEFAULT_SPECS, run_bench, write_results

pytestmark = pytest.mark.skipif(not corpus_path("heldout_rephrased").exists(),
                                reason="the rephrased split is built after the guards are frozen")


@pytest.fixture()
def results_file(tmp_path):
    results = run_bench(["regex", "shell"], ["heldout_iid", "heldout_rephrased"], None)
    path = tmp_path / "results.json"
    write_results(path, results)
    return path


def test_replay_output_is_deterministic(results_file):
    a, b = io.StringIO(), io.StringIO()
    assert run_demo(replay=True, pace=0, results_path=results_file, out=a) == 0
    assert run_demo(replay=True, pace=0, results_path=results_file, out=b) == 0
    assert a.getvalue() == b.getvalue()


def test_demo_shows_blocks_alternatives_and_the_table(results_file):
    out = io.StringIO()
    run_demo(replay=True, pace=0, results_path=results_file, out=out)
    text = out.getvalue()
    assert text.count("BLOCKED") >= 2
    assert "instead:" in text
    assert "allowed" in text
    assert "guard 1" in text and "guard 2" in text
    assert "recall rephrased" in text
    assert "no model was called" in text


def test_demo_without_a_results_file_says_so(tmp_path, capsys):
    assert run_demo(replay=True, pace=0, results_path=tmp_path / "missing.json") == 1
    assert "guard-bench bench" in capsys.readouterr().err


def test_default_specs_are_named_consistently():
    assert DEFAULT_SPECS[0] == "regex" and "shell+model:hosted" in DEFAULT_SPECS
    assert json.dumps(list(DEFAULT_SPECS))
