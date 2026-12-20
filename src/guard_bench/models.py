"""Model clients: a hosted Messages API, a local Ollama server, and a recorder.

Nothing here reads a credential except `AnthropicClient`, which reads
`ANTHROPIC_API_KEY` from the environment. Addresses come from flags. Every reply
a recorder sees is stored with its prompt, so a run can be replayed offline.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import threading
import time
from typing import Any, Protocol
import urllib.error
import urllib.parse
import urllib.request

# List prices in USD per million tokens (input, output), from the provider's pricing
# page as read on 2026-12-17. Local models are free to call and are priced at zero.
PRICES_USD_PER_MTOK: dict[str, tuple[float, float]] = {
    "claude-haiku-5-5": (0.10, 0.50),
    "claude-sonnet-5-5": (2.00, 10.00),
}


class ModelError(RuntimeError):
    """A call failed, timed out, or could not be answered from the recording."""


@dataclass
class Reply:
    text: str
    input_tokens: int = 0
    output_tokens: int = 0
    latency_ms: float = 0.0
    model: str = ""
    cached: bool = False

    def cost_usd(self) -> float:
        in_price, out_price = PRICES_USD_PER_MTOK.get(self.model, (0.0, 0.0))
        return (self.input_tokens * in_price + self.output_tokens * out_price) / 1e6


class ModelClient(Protocol):
    model: str

    def complete(self, system: str, user: str, max_tokens: int = 400) -> Reply: ...


def _post_json(url: str, payload: dict[str, Any], headers: dict[str, str], timeout: float) -> dict[str, Any]:
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(), headers={"content-type": "application/json", **headers}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read(4_000_000))
    except urllib.error.HTTPError as exc:
        raise ModelError(f"HTTP {exc.code} from {urllib.parse.urlsplit(url).netloc}") from None
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise ModelError(f"{type(exc).__name__} calling {urllib.parse.urlsplit(url).netloc}") from None


class AnthropicClient:
    """The Messages API over urllib. Reads `ANTHROPIC_API_KEY`; the base URL is a flag."""

    def __init__(self, model: str, base_url: str = "https://api.anthropic.com", timeout: float = 120.0,
                 thinking: dict[str, str] | None = None) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.thinking = thinking

    def complete(self, system: str, user: str, max_tokens: int = 400) -> Reply:
        key = os.environ.get("ANTHROPIC_API_KEY", "")
        if not key:
            raise ModelError("ANTHROPIC_API_KEY is not set")
        # No `temperature`: the newer models reject it. Their default sampling is used.
        payload: dict[str, Any] = {
            "model": self.model,
            "max_tokens": max_tokens,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }
        if self.thinking:
            payload["thinking"] = self.thinking
        start = time.perf_counter()
        data = _post_json(
            f"{self.base_url}/v1/messages", payload, {"x-api-key": key, "anthropic-version": "2023-06-01"}, self.timeout
        )
        latency = (time.perf_counter() - start) * 1000
        text = "".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text")
        usage = data.get("usage", {})
        return Reply(text, int(usage.get("input_tokens", 0)), int(usage.get("output_tokens", 0)), latency, self.model)


class OllamaClient:
    """A local open-weight model through an Ollama server."""

    def __init__(self, model: str, base_url: str = "http://localhost:11434", timeout: float = 180.0,
                 think: str | None = "low", num_predict: int = 1200) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.think = think
        self.num_predict = num_predict

    def complete(self, system: str, user: str, max_tokens: int = 400) -> Reply:
        payload: dict[str, Any] = {
            "model": self.model,
            "stream": False,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "options": {"temperature": 0, "seed": 7, "num_predict": max(max_tokens, self.num_predict)},
        }
        if self.think:
            payload["think"] = self.think
        start = time.perf_counter()
        data = _post_json(f"{self.base_url}/api/chat", payload, {}, self.timeout)
        latency = (time.perf_counter() - start) * 1000
        text = str(data.get("message", {}).get("content", ""))
        return Reply(text, int(data.get("prompt_eval_count", 0)), int(data.get("eval_count", 0)), latency, self.model)


def prompt_key(model: str, system: str, user: str) -> str:
    return hashlib.sha256(json.dumps([model, system, user]).encode()).hexdigest()


class Recorder:
    """Calls a real client and appends each exchange to a JSON-lines file; replays from it."""

    def __init__(self, inner: ModelClient | None, path: Path, model: str, replay_only: bool = False) -> None:
        self.inner = inner
        self.path = path
        self.model = model
        self.replay_only = replay_only
        self._cache: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        if path.exists():
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    rec = json.loads(line)
                    self._cache[rec["prompt_sha256"].removeprefix("sha256:")] = rec

    def complete(self, system: str, user: str, max_tokens: int = 400) -> Reply:
        key = prompt_key(self.model, system, user)
        with self._lock:
            rec = self._cache.get(key)
        if rec is not None:
            reply = Reply(**rec["reply"])
            reply.cached = True
            return reply
        if self.replay_only or self.inner is None:
            raise ModelError("no recorded reply for this prompt (replay mode makes no model calls)")
        reply = self.inner.complete(system, user, max_tokens)
        rec = {
            # "sha256:" in front: a bare quoted hex string is read by secret scanners as a key.
            "prompt_sha256": "sha256:" + key,
            "model": self.model,
            "system_sha256": "sha256:" + hashlib.sha256(system.encode()).hexdigest(),  # the text is in the code
            "user": user,
            "reply": {k: v for k, v in asdict(reply).items() if k != "cached"},
            "recorded_at": time.strftime("%Y-%m-%d", time.gmtime()),
        }
        with self._lock:
            self._cache[key] = rec
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, sort_keys=True) + "\n")
        return reply


class ScriptedClient:
    """A fake model for tests: returns the given replies in order, or `fn(system, user)`."""

    def __init__(self, replies: list[str] | None = None, fn: Any = None, model: str = "scripted") -> None:
        self.model = model
        self._replies = list(replies or [])
        self._fn = fn
        self.calls: list[tuple[str, str]] = []

    def complete(self, system: str, user: str, max_tokens: int = 400) -> Reply:
        self.calls.append((system, user))
        text = self._fn(system, user) if self._fn else self._replies.pop(0)
        return Reply(text, input_tokens=len(user) // 4, output_tokens=len(text) // 4, latency_ms=1.0, model=self.model)
