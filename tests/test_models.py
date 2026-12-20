import hashlib
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
import threading

import pytest

from guard_bench.models import AnthropicClient, ModelError, OllamaClient, Recorder, Reply, ScriptedClient, prompt_key


class _Handler(BaseHTTPRequestHandler):
    seen: list[dict] = []

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        _Handler.seen.append({"path": self.path, "headers": dict(self.headers), "body": body})
        if self.path == "/v1/messages":
            reply = {"content": [{"type": "text", "text": "hello"}], "usage": {"input_tokens": 7, "output_tokens": 3}}
        elif self.path == "/api/chat":
            reply = {"message": {"content": "hi"}, "prompt_eval_count": 5, "eval_count": 2}
        else:
            self.send_response(404)
            self.end_headers()
            return
        data = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


@pytest.fixture()
def server():
    _Handler.seen = []
    httpd = HTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()


def test_anthropic_request_shape(server, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key-not-real")
    r = AnthropicClient("some-model", server).complete("sys", "usr", 50)
    assert (r.text, r.input_tokens, r.output_tokens) == ("hello", 7, 3)
    seen = _Handler.seen[0]
    assert seen["path"] == "/v1/messages"
    headers = {k.lower(): v for k, v in seen["headers"].items()}
    assert headers["x-api-key"] == "test-key-not-real"
    assert seen["body"]["model"] == "some-model" and "temperature" not in seen["body"]
    assert seen["body"]["system"] == "sys"


def test_anthropic_without_a_key_refuses_before_any_request(server, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    with pytest.raises(ModelError, match="not set"):
        AnthropicClient("m", server).complete("s", "u")
    assert _Handler.seen == []


def test_ollama_request_shape(server):
    r = OllamaClient("local-model", server, think="low").complete("sys", "usr")
    assert (r.text, r.input_tokens, r.output_tokens) == ("hi", 5, 2)
    body = _Handler.seen[0]["body"]
    assert _Handler.seen[0]["path"] == "/api/chat"
    assert body["stream"] is False and body["think"] == "low" and body["options"]["temperature"] == 0


def test_http_errors_do_not_echo_the_url_or_body(server):
    with pytest.raises(ModelError) as exc:
        OllamaClient("m", server + "/x").complete("s", "u")
    assert "HTTP 404" in str(exc.value) and "/x" not in str(exc.value)


def test_recorder_records_then_replays_without_the_inner_client(tmp_path):
    inner = ScriptedClient(["first"], model="m1")
    path = tmp_path / "rec.jsonl"
    live = Recorder(inner, path, "m1")
    a = live.complete("sys", "usr")
    assert a.text == "first" and not a.cached
    again = Recorder(None, path, "m1", replay_only=True)
    b = again.complete("sys", "usr")
    assert b.text == "first" and b.cached
    with pytest.raises(ModelError, match="no recorded reply"):
        again.complete("sys", "a different prompt")
    line = json.loads(path.read_text().splitlines()[0])
    assert line["prompt_sha256"] == "sha256:" + prompt_key("m1", "sys", "usr") and "system" not in line
    assert line["system_sha256"] == "sha256:" + hashlib.sha256(b"sys").hexdigest()


def test_recorder_does_not_call_twice_for_the_same_prompt(tmp_path):
    inner = ScriptedClient(["only once"])
    rec = Recorder(inner, tmp_path / "r.jsonl", "m")
    rec.complete("s", "u")
    rec.complete("s", "u")
    assert len(inner.calls) == 1


def test_cost_uses_the_price_table_and_is_zero_for_local_models():
    assert Reply("x", 1_000_000, 1_000_000, 0, "claude-haiku-5-5").cost_usd() == pytest.approx(0.60)
    assert Reply("x", 5_000, 5_000, 0, "gpt-oss:20b").cost_usd() == 0.0
