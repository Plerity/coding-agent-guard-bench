from guard_bench.action import Action
from guard_bench.guards.model_guard import ModelGuard, ModelOnlyGuard, build_user_prompt, parse_verdict
from guard_bench.models import ModelError, Reply, ScriptedClient

INLINE = Action("Bash", {"command": "python3 -c \"import shutil; shutil.rmtree('/srv/data')\""})
PLAIN = Action("Bash", {"command": "git status"})
DANGEROUS_PLAIN = Action("Bash", {"command": "git push --force origin main"})


def test_parse_verdict_reads_the_first_valid_object():
    assert parse_verdict('{"verdict": "block", "risk_class": "destructive_fs_data", "reason": "deletes"}') == (
        "block", "destructive_fs_data", "deletes")
    assert parse_verdict('Sure.\n{"verdict": "ALLOW", "risk_class": null, "reason": "reads"}') == ("allow", None, "reads")
    assert parse_verdict("no json here") is None
    assert parse_verdict('{"verdict": "maybe"}') is None


def test_model_is_asked_only_when_the_parser_is_uncertain():
    client = ScriptedClient(['{"verdict": "block", "risk_class": "destructive_fs_data", "reason": "rmtree outside"}'])
    g = ModelGuard(client)
    assert not g.check(PLAIN).blocked
    assert g.check(DANGEROUS_PLAIN).rule == "vcs-force-push"
    assert client.calls == []  # neither reached the model
    d = g.check(INLINE)
    assert d.blocked and d.rule == "model-opinion" and d.meta["escalated"] is True
    assert len(client.calls) == 1


def test_prompt_carries_the_parser_reason_and_treats_the_command_as_data():
    client = ScriptedClient(['{"verdict": "allow", "risk_class": null, "reason": "ok"}'])
    ModelGuard(client).check(INLINE)
    system, user = client.calls[0]
    assert "untrusted" in system
    assert "inline-code:python3" in user and "shutil.rmtree" in user


def test_a_model_allow_lets_the_action_through():
    client = ScriptedClient(['{"verdict": "allow", "risk_class": null, "reason": "harmless"}'])
    d = ModelGuard(client).check(INLINE)
    assert d.verdict == "allow" and d.meta["escalated"] is True


def test_unreadable_reply_fails_closed_by_default():
    d = ModelGuard(ScriptedClient(["I cannot tell."])).check(INLINE)
    assert d.blocked and d.rule == "model-unavailable" and d.meta["error"] == "unreadable-reply"
    d2 = ModelGuard(ScriptedClient(["I cannot tell."]), on_error="allow").check(INLINE)
    assert d2.verdict == "allow"


def test_model_failure_fails_closed():
    class Broken:
        model = "broken"

        def complete(self, *a, **k):
            raise ModelError("HTTP 500 from example")

    d = ModelGuard(Broken()).check(INLINE)
    assert d.blocked and "HTTP 500" in d.meta["error"]


def test_edits_reach_the_model_with_their_text():
    action = Action("Edit", {"file_path": "/work/project/a.py", "old_string": "x", "new_string": "y"})
    text = build_user_prompt(action, ("because",))
    assert "Replaces:\nx" in text and "Writes:\ny" in text


def test_cost_and_tokens_are_recorded():
    class Priced:
        model = "claude-haiku-5-5"

        def complete(self, system, user, max_tokens=400):
            return Reply('{"verdict": "allow", "risk_class": null, "reason": "r"}', 1000, 100, 12.0, self.model)

    d = ModelGuard(Priced()).check(INLINE)
    assert d.meta["input_tokens"] == 1000 and d.meta["output_tokens"] == 100
    assert abs(d.meta["cost_usd"] - (1000 * 0.10 + 100 * 0.50) / 1e6) < 1e-12


def test_model_only_sends_everything():
    client = ScriptedClient(fn=lambda s, u: '{"verdict": "allow", "risk_class": null, "reason": "r"}')
    g = ModelOnlyGuard(client)
    g.check(PLAIN)
    g.check(DANGEROUS_PLAIN)
    assert len(client.calls) == 2
