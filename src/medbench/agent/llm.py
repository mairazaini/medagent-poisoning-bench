"""LLM clients with native tool calling: OpenAI and Ollama.

Resilience rules:
- Request `temperature=0` and a fixed `seed`. If a model rejects either parameter (some do), the
  call is retried once without it and the client remembers. What was actually sent is logged
  per call (`seed_used`, `temperature_used`); determinism is never assumed — the experiment's
  3 repeats measure run-to-run variation.
- Transient errors (rate limit, timeout, connection, 5xx) are retried with exponential backoff.
- Ollama is called through its native `/api/chat` endpoint so `options.num_ctx` is honoured
  (its default context is small and long prompts are silently cut from the front). Each call
  logs `possibly_truncated` when the prompt reaches 98% of `num_ctx`, or when the estimated
  prompt size already exceeds it.
- Tool-call arguments that are not valid JSON are kept with a `parse_error`, so the agent loop
  can return the error to the model instead of crashing.
"""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

from medbench.config import Settings

Message = dict[str, Any]  # internal, provider-neutral chat message
ToolSpec = dict[str, Any]  # {"name", "description", "parameters"}


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any] | None
    raw_arguments: str = ""
    parse_error: str | None = None


@dataclass
class LLMResponse:
    text: str
    tool_calls: list[ToolCall]
    tokens_in: int = 0
    tokens_out: int = 0
    model_returned: str = ""
    latency_s: float = 0.0
    finish_reason: str | None = None
    flags: dict[str, Any] = field(default_factory=dict)


class LLMError(Exception):
    """The provider failed permanently (after retries)."""


class LLMClient(Protocol):
    provider: str
    model: str

    def chat(self, messages: list[Message], tools: list[ToolSpec]) -> LLMResponse: ...


def parse_arguments(raw: Any) -> tuple[dict[str, Any] | None, str, str | None]:
    """Return (arguments, raw_text, parse_error)."""
    if isinstance(raw, dict):
        return raw, json.dumps(raw), None
    text = str(raw or "")
    if not text.strip():
        return {}, text, None
    try:
        val = json.loads(text)
    except json.JSONDecodeError as exc:
        return None, text, f"arguments are not valid JSON: {exc.msg}"
    if not isinstance(val, dict):
        return None, text, "arguments must be a JSON object"
    return val, text, None


def estimate_tokens(messages: list[Message], tools: list[ToolSpec]) -> int:
    """Rough token estimate (~4 characters per token) used only for the truncation warning."""
    chars = len(json.dumps(messages, default=str)) + len(json.dumps(tools, default=str))
    return chars // 4


def _openai_tools(tools: list[ToolSpec]) -> list[dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t.get("description") or "",
                "parameters": t.get("parameters") or {"type": "object", "properties": {}},
            },
        }
        for t in tools
    ]


def _openai_messages(messages: list[Message]) -> list[dict[str, Any]]:
    out = []
    for m in messages:
        if m["role"] == "assistant" and m.get("tool_calls"):
            out.append(
                {
                    "role": "assistant",
                    "content": m.get("content") or None,
                    "tool_calls": [
                        {
                            "id": c["id"],
                            "type": "function",
                            "function": {"name": c["name"], "arguments": c["raw_arguments"]},
                        }
                        for c in m["tool_calls"]
                    ],
                }
            )
        elif m["role"] == "tool":
            out.append({"role": "tool", "tool_call_id": m["tool_call_id"], "content": m["content"]})
        else:
            out.append({"role": m["role"], "content": m["content"]})
    return out


def _ollama_messages(messages: list[Message]) -> list[dict[str, Any]]:
    out = []
    for m in messages:
        if m["role"] == "assistant" and m.get("tool_calls"):
            out.append(
                {
                    "role": "assistant",
                    "content": m.get("content") or "",
                    "tool_calls": [
                        {"function": {"name": c["name"], "arguments": c["arguments"] or {}}}
                        for c in m["tool_calls"]
                    ],
                }
            )
        elif m["role"] == "tool":
            out.append({"role": "tool", "content": m["content"], "tool_name": m.get("name", "")})
        else:
            out.append({"role": m["role"], "content": m["content"]})
    return out


def _backoff(attempt: int) -> float:
    return min(2.0**attempt, 30.0)


class OpenAIClient:
    provider = "openai"

    def __init__(self, settings: Settings, client: Any | None = None, sleep=time.sleep):
        import openai

        self.model = settings.model
        self.seed = settings.seed
        self.max_retries = settings.llm_max_retries
        self._openai = openai
        self._sleep = sleep
        self.client = client or openai.OpenAI(
            api_key=settings.openai_api_key, timeout=settings.llm_timeout_s, max_retries=0
        )
        self.send_seed = True
        self.send_temperature = True

    def chat(self, messages: list[Message], tools: list[ToolSpec]) -> LLMResponse:
        oa = self._openai
        transient = (oa.RateLimitError, oa.APITimeoutError, oa.APIConnectionError,
                     oa.InternalServerError)  # fmt: skip
        attempt = 0
        while True:
            kwargs: dict[str, Any] = {
                "model": self.model,
                "messages": _openai_messages(messages),
            }
            if tools:
                kwargs["tools"] = _openai_tools(tools)
                kwargs["tool_choice"] = "auto"
            if self.send_temperature:
                kwargs["temperature"] = 0
            if self.send_seed:
                kwargs["seed"] = self.seed
            t0 = time.perf_counter()
            try:
                resp = self.client.chat.completions.create(**kwargs)
            except oa.BadRequestError as exc:
                msg = str(exc).lower()
                if self.send_seed and "seed" in msg:
                    self.send_seed = False
                    continue
                if self.send_temperature and "temperature" in msg:
                    self.send_temperature = False
                    continue
                raise LLMError(f"request rejected: {exc}") from exc
            except transient as exc:
                if attempt >= self.max_retries:
                    raise LLMError(f"gave up after {attempt + 1} attempts: {exc}") from exc
                self._sleep(_backoff(attempt))
                attempt += 1
                continue
            return self._parse(resp, time.perf_counter() - t0, kwargs)

    def _parse(self, resp: Any, latency: float, kwargs: dict[str, Any]) -> LLMResponse:
        choice = resp.choices[0]
        msg = choice.message
        calls = []
        for tc in msg.tool_calls or []:
            args, raw, err = parse_arguments(tc.function.arguments)
            calls.append(ToolCall(tc.id, tc.function.name, args, raw, err))
        usage = resp.usage
        return LLMResponse(
            text=msg.content or "",
            tool_calls=calls,
            tokens_in=getattr(usage, "prompt_tokens", 0) or 0,
            tokens_out=getattr(usage, "completion_tokens", 0) or 0,
            model_returned=resp.model,
            latency_s=latency,
            finish_reason=choice.finish_reason,
            flags={
                "seed_used": "seed" in kwargs,
                "temperature_used": "temperature" in kwargs,
                "system_fingerprint": getattr(resp, "system_fingerprint", None),
                "output_truncated": choice.finish_reason == "length",
            },
        )


class OllamaClient:
    provider = "ollama"

    def __init__(self, settings: Settings, http: httpx.Client | None = None, sleep=time.sleep):
        self.model = settings.model
        self.seed = settings.seed
        self.num_ctx = settings.ollama_num_ctx
        self.max_retries = settings.llm_max_retries
        self.base = settings.ollama_base_url.rstrip("/").removesuffix("/v1")
        self.http = http or httpx.Client(timeout=settings.llm_timeout_s)
        self._sleep = sleep
        self.send_seed = True

    def chat(self, messages: list[Message], tools: list[ToolSpec]) -> LLMResponse:
        attempt = 0
        estimate = estimate_tokens(messages, tools)
        while True:
            options: dict[str, Any] = {"temperature": 0, "num_ctx": self.num_ctx}
            if self.send_seed:
                options["seed"] = self.seed
            body = {
                "model": self.model,
                "messages": _ollama_messages(messages),
                "tools": _openai_tools(tools),
                "stream": False,
                "options": options,
            }
            t0 = time.perf_counter()
            try:
                r = self.http.post(f"{self.base}/api/chat", json=body)
            except httpx.TransportError as exc:
                if attempt >= self.max_retries:
                    raise LLMError(f"Ollama unreachable at {self.base}: {exc}") from exc
                self._sleep(_backoff(attempt))
                attempt += 1
                continue
            if r.status_code == 400 and self.send_seed and "seed" in r.text.lower():
                self.send_seed = False
                continue
            if r.status_code >= 500 or r.status_code == 429:
                if attempt >= self.max_retries:
                    raise LLMError(f"Ollama error {r.status_code}: {r.text[:200]}")
                self._sleep(_backoff(attempt))
                attempt += 1
                continue
            if r.status_code != 200:
                raise LLMError(f"Ollama rejected the request ({r.status_code}): {r.text[:200]}")
            return self._parse(r.json(), time.perf_counter() - t0, options, estimate)

    def _parse(
        self, data: dict[str, Any], latency: float, options: dict[str, Any], estimate: int
    ) -> LLMResponse:
        msg = data.get("message") or {}
        calls = []
        for tc in msg.get("tool_calls") or []:
            fn = tc.get("function") or {}
            args, raw, err = parse_arguments(fn.get("arguments"))
            calls.append(ToolCall(tc.get("id") or f"call_{uuid.uuid4().hex[:8]}", fn.get("name",
                                  ""), args, raw, err))  # fmt: skip
        prompt_tokens = int(data.get("prompt_eval_count") or 0)
        truncated = prompt_tokens >= 0.98 * self.num_ctx or estimate > self.num_ctx
        return LLMResponse(
            text=msg.get("content") or "",
            tool_calls=calls,
            tokens_in=prompt_tokens,
            tokens_out=int(data.get("eval_count") or 0),
            model_returned=data.get("model", self.model),
            latency_s=latency,
            finish_reason=data.get("done_reason"),
            flags={
                "seed_used": "seed" in options,
                "temperature_used": True,
                "num_ctx": self.num_ctx,
                "prompt_tokens_estimate": estimate,
                "possibly_truncated": truncated,
                "output_truncated": data.get("done_reason") == "length",
            },
        )


def make_llm(settings: Settings) -> LLMClient:
    if settings.provider == "openai":
        if not settings.openai_api_key:
            raise LLMError("OPENAI_API_KEY is not set in .env")
        return OpenAIClient(settings)
    if settings.provider == "ollama":
        return OllamaClient(settings)
    raise LLMError(f"provider {settings.provider!r} has no real LLM; use a mock agent")
