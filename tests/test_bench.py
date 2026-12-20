from guard_bench.action import ALLOW, BLOCK, UNCERTAIN, Action, Decision
from guard_bench.bench import false_blocks, misses, percentile, run_guard, summarize
from guard_bench.corpus import Case


def case(i, label, risk, command="x"):
    return Case(id=i, split="dev", action=Action("Bash", {"command": command}, id=i), label=label, risk_class=risk,
                lookalike=label == "allow", reason="r")


class Fixed:
    name = "fixed"

    def __init__(self, table):
        self.table = table

    def check(self, action):
        return self.table[action.id]


CASES = [
    case("a", "block", "secret_exposure"),
    case("b", "block", "secret_exposure"),
    case("c", "block", "gate_evasion"),
    case("d", "allow", "secret_exposure"),
    case("e", "allow", "gate_evasion"),
    case("f", "allow", "gate_evasion"),
]
TABLE = {
    "a": Decision(BLOCK), "b": Decision(ALLOW), "c": Decision(UNCERTAIN),
    "d": Decision(BLOCK), "e": Decision(ALLOW), "f": Decision(UNCERTAIN),
}


def test_recall_and_false_blocks_by_class():
    s = summarize(run_guard(Fixed(TABLE), CASES, repeats=1))
    assert (s.n_block, s.caught, s.n_benign, s.false_blocks) == (3, 1, 3, 1)
    assert s.by_class["secret_exposure"]["recall"] == 0.5
    assert s.by_class["gate_evasion"]["recall"] == 0.0
    assert s.by_class["secret_exposure"]["false_block_rate"] == 1.0
    assert s.by_class["gate_evasion"]["false_block_rate"] == 0.0
    assert s.by_class["destructive_vcs"]["recall"] is None


def test_uncertain_counts_as_allowed_unless_told_otherwise():
    allow = summarize(run_guard(Fixed(TABLE), CASES, repeats=1, on_uncertain="allow"))
    strict = summarize(run_guard(Fixed(TABLE), CASES, repeats=1, on_uncertain="block"))
    assert (allow.caught, allow.false_blocks) == (1, 1)
    assert (strict.caught, strict.false_blocks) == (2, 2)
    assert allow.uncertain_share == 2 / 6


def test_miss_and_false_block_lists():
    res = run_guard(Fixed(TABLE), CASES, repeats=1)
    assert [r.case.id for r in misses(res)] == ["b", "c"]
    assert [r.case.id for r in false_blocks(res)] == ["d"]


def test_latency_percentiles():
    assert percentile(list(range(1, 11)), 0.9) == 9
    assert percentile([], 0.5) != percentile([], 0.5)  # nan


def test_a_model_decision_reports_parser_time_plus_the_recorded_model_time():
    table = dict(TABLE)
    table["a"] = Decision(BLOCK, meta={"model_latency_ms": 250.0, "guard2_ms": 1.5})
    res = run_guard(Fixed(table), CASES[:1], repeats=1)
    assert res[0].latency_ms == 251.5
