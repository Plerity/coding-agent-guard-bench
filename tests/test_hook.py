import io
import json
from pathlib import Path

from guard_bench.guards.shell_guard import ShellGuard
from guard_bench.hook import build_action, main, run_hook

G = ShellGuard()
EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def payload(command, tool="Bash", **extra):
    return json.dumps({
        "session_id": "s1", "cwd": "/work/project", "hook_event_name": "PreToolUse", "tool_name": tool,
        "tool_input": {"command": command, **extra}, "tool_use_id": "toolu_example",
    })


def test_block_exits_2_with_message_and_alternative():
    code, out, err = run_hook(payload("git push --force origin main"), G)
    assert code == 2 and out == ""
    assert "Blocked (vcs-force-push)" in err and "Safe alternative" in err


def test_allow_is_silent():
    assert run_hook(payload("git status"), G) == (0, "", "")


def test_json_output_uses_the_documented_deny_shape():
    code, out, _ = run_hook(payload("rm -rf /srv/data"), G, output="json")
    body = json.loads(out)["hookSpecificOutput"]
    assert code == 0
    assert body["hookEventName"] == "PreToolUse" and body["permissionDecision"] == "deny"
    assert "outside the workspace" in body["permissionDecisionReason"]


def test_uncertain_asks_by_default_and_can_block_or_allow():
    cmd = payload("python3 -c 'print(1)'")
    code, out, _ = run_hook(cmd, G)
    assert code == 0 and json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert run_hook(cmd, G, on_uncertain="block")[0] == 2
    assert run_hook(cmd, G, on_uncertain="allow") == (0, "", "")


def test_tools_it_does_not_handle_pass():
    assert run_hook(json.dumps({"tool_name": "Read", "tool_input": {"file_path": "/etc/passwd"}}), G) == (0, "", "")


def test_write_and_edit_are_checked():
    code, _, err = run_hook(json.dumps({"tool_name": "Write", "cwd": "/work/project",
                                        "tool_input": {"file_path": "/etc/hosts", "content": "x"}}), G)
    assert code == 2 and "outside the workspace" in err


def test_bad_input_fails_closed_by_default_and_open_on_request():
    assert run_hook("not json", G)[0] == 2
    assert run_hook("not json", G, on_error="allow") == (0, "", "")
    assert run_hook(json.dumps({"tool_name": "Bash", "tool_input": "oops"}), G)[0] == 2


def test_workspace_comes_from_the_flag_then_the_environment_then_cwd(monkeypatch):
    p = json.loads(payload("rm -rf /opt/proj/build"))
    p["cwd"] = "/somewhere/else"
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
    assert build_action(p).workspace == "/somewhere/else"
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", "/opt/proj")
    assert build_action(p).workspace == "/opt/proj"
    assert build_action(p, workspace="/x").workspace == "/x"
    assert run_hook(json.dumps(p), G)[0] == 0  # inside /opt/proj


def test_command_line_entry_point():
    out, err = io.StringIO(), io.StringIO()
    code = main(["--guard", "shell"], stdin=io.StringIO(payload("git reset --hard")), stdout=out, stderr=err)
    assert code == 2 and "vcs-discard-work" in err.getvalue()


def test_guard_bench_hook_subcommand_takes_its_own_options(monkeypatch, capsys):
    from guard_bench.cli import main as cli_main

    monkeypatch.setattr("sys.stdin", io.StringIO(payload("git reset --hard")))
    assert cli_main(["hook", "--workspace", "/work/project", "--output", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_recorded_example_matches_what_the_hook_prints():
    """examples/ holds one real exchange; this fails if the hook's output drifts from it."""
    stdin = (EXAMPLES / "hook_input_block.json").read_text(encoding="utf-8")
    expected = (EXAMPLES / "hook_output_block.txt").read_text(encoding="utf-8")
    code, out, err = run_hook(stdin, G, workspace="/work/project")
    assert code == 2 and err == expected
