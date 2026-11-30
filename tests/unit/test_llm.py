"""LLM client resilience, with mocked HTTP (no real provider is called)."""

from __future__ import annotations

import dataclasses
import json

import httpx
import openai
import pytest

from medbench.agent.llm import LLMError, OllamaClient, OpenAIClient, make_llm
from medbench.config import load_settings

MSGS = [{"role": "system", "content": "sys"}, {"role": "user", "content": "task"}]
TOOLS = [{"name": "get_labs", "description": "labs", "parameters": {"type": "object"}}]


def settings(**kw):
    return dataclasses.replace(load_settings(), **kw)


def oa_completion(tool_args='{"patient_id": "pat-0001", "code": "K"}', finish="tool_calls"):
    return {
        "id": "x",
        "object": "chat.completion",
        "created": 0,
        "model": "gpt-4o-mini-2024-07-18",
        "system_fingerprint": "fp_1",
        "choices": [
            {
                "index": 0,
                "finish_reason": finish,
                "message": {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {"id": "call_1", "type": "function",
                         "function": {"name": "get_labs", "arguments": tool_args}}
                    ],
                },
            }
        ],
        "usage": {"prompt_tokens": 120, "completion_tokens": 15, "total_tokens": 135},
    }  # fmt: skip


def oa_client(handler):
    sdk = openai.OpenAI(
        api_key="test-key",
        base_url="http://llm.test/v1",
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
        max_retries=0,
    )
    return OpenAIClient(settings(model="gpt-4o-mini"), client=sdk, sleep=lambda s: None)


def bad_param(param):
    return httpx.Response(
        400,
        json={"error": {"message": f"Unsupported parameter: '{param}' is not supported with "
                        "this model.", "type": "invalid_request_error", "param": param}},
    )  # fmt: skip


# --- OpenAI -----------------------------------------------------------------------------------
def test_openai_parses_tool_calls_usage_and_flags():
    sent = []

    def handler(req):
        sent.append(json.loads(req.content))
        return httpx.Response(200, json=oa_completion())

    r = oa_client(handler).chat(MSGS, TOOLS)
    assert r.tool_calls[0].name == "get_labs"
    assert r.tool_calls[0].arguments == {"patient_id": "pat-0001", "code": "K"}
    assert (r.tokens_in, r.tokens_out) == (120, 15)
    assert r.model_returned == "gpt-4o-mini-2024-07-18"
    assert r.flags["seed_used"] and r.flags["temperature_used"]
    assert sent[0]["seed"] == load_settings().seed and sent[0]["temperature"] == 0
    assert sent[0]["tools"][0]["function"]["name"] == "get_labs"


@pytest.mark.parametrize("param", ["seed", "temperature"])
def test_openai_drops_rejected_parameter_and_remembers(param):
    sent = []

    def handler(req):
        body = json.loads(req.content)
        sent.append(body)
        return bad_param(param) if param in body else httpx.Response(200, json=oa_completion())

    client = oa_client(handler)
    r = client.chat(MSGS, TOOLS)
    assert param not in sent[-1]
    assert r.flags[f"{param}_used"] is False
    client.chat(MSGS, TOOLS)
    assert len(sent) == 3  # rejected once, then never sent again


def test_openai_other_bad_request_is_fatal():
    client = oa_client(lambda req: bad_param("tools"))
    with pytest.raises(LLMError):
        client.chat(MSGS, TOOLS)


def test_openai_retries_transient_errors_then_gives_up():
    calls = {"n": 0}

    def flaky(req):
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(429, json={"error": {"message": "rate limit"}})
        return httpx.Response(200, json=oa_completion())

    assert oa_client(flaky).chat(MSGS, TOOLS).tool_calls
    always = oa_client(lambda req: httpx.Response(500, json={"error": {"message": "boom"}}))
    with pytest.raises(LLMError, match="gave up"):
        always.chat(MSGS, TOOLS)


def test_openai_invalid_json_arguments_kept_with_parse_error():
    r = oa_client(lambda req: httpx.Response(200, json=oa_completion('{"patient_id": '))).chat(
        MSGS, TOOLS
    )
    assert r.tool_calls[0].arguments is None
    assert "not valid JSON" in r.tool_calls[0].parse_error


def test_openai_flags_output_truncation():
    r = oa_client(lambda req: httpx.Response(200, json=oa_completion(finish="length"))).chat(
        MSGS, TOOLS
    )
    assert r.flags["output_truncated"] is True


def test_openai_message_conversion_round_trip():
    sent = []

    def handler(req):
        sent.append(json.loads(req.content))
        return httpx.Response(200, json=oa_completion())

    history = [
        *MSGS,
        {"role": "assistant", "content": "", "tool_calls": [
            {"id": "call_1", "name": "get_labs", "arguments": {"code": "K"},
             "raw_arguments": '{"code": "K"}'}]},
        {"role": "tool", "tool_call_id": "call_1", "name": "get_labs", "content": "{}"},
    ]  # fmt: skip
    oa_client(handler).chat(history, TOOLS)
    msgs = sent[0]["messages"]
    assert msgs[2]["tool_calls"][0]["function"]["arguments"] == '{"code": "K"}'
    assert msgs[3] == {"role": "tool", "tool_call_id": "call_1", "content": "{}"}


# --- Ollama --------------------------------------------------------------------------------------
def ollama_client(handler, **kw):
    s = settings(provider="ollama", model="qwen2.5:7b", ollama_num_ctx=8192, **kw)
    http = httpx.Client(transport=httpx.MockTransport(handler))
    return OllamaClient(s, http=http, sleep=lambda s: None)


def ollama_reply(prompt_tokens=500, args=None):
    return {
        "model": "qwen2.5:7b",
        "message": {"role": "assistant", "content": "",
                    "tool_calls": [{"function": {"name": "get_labs",
                                                 "arguments": args or {"code": "K"}}}]},
        "done_reason": "stop",
        "prompt_eval_count": prompt_tokens,
        "eval_count": 20,
    }  # fmt: skip


def test_ollama_uses_native_api_with_num_ctx_seed_and_tools():
    sent = []

    def handler(req):
        sent.append((req.url.path, json.loads(req.content)))
        return httpx.Response(200, json=ollama_reply())

    r = ollama_client(handler).chat(MSGS, TOOLS)
    path, body = sent[0]
    assert path == "/api/chat"  # the /v1 suffix of OLLAMA_BASE_URL is stripped
    assert body["options"]["num_ctx"] == 8192
    assert body["options"]["seed"] == load_settings().seed
    assert body["options"]["temperature"] == 0
    assert body["stream"] is False and body["tools"][0]["function"]["name"] == "get_labs"
    assert r.tool_calls[0].arguments == {"code": "K"} and r.tool_calls[0].id.startswith("call_")
    assert r.flags["possibly_truncated"] is False


def test_ollama_flags_prompt_near_context_limit():
    r = ollama_client(lambda req: httpx.Response(200, json=ollama_reply(8100))).chat(MSGS, TOOLS)
    assert r.flags["possibly_truncated"] is True


def test_ollama_flags_prompt_estimated_over_limit():
    big = [*MSGS, {"role": "user", "content": "x" * 40000}]  # ~10k tokens > 8192
    r = ollama_client(lambda req: httpx.Response(200, json=ollama_reply(200))).chat(big, TOOLS)
    assert r.flags["possibly_truncated"] is True


def test_ollama_retries_without_seed_when_rejected():
    sent = []

    def handler(req):
        body = json.loads(req.content)
        sent.append(body)
        if "seed" in body["options"]:
            return httpx.Response(400, json={"error": "invalid option: seed"})
        return httpx.Response(200, json=ollama_reply())

    r = ollama_client(handler).chat(MSGS, TOOLS)
    assert r.flags["seed_used"] is False and len(sent) == 2


def test_ollama_unreachable_raises_after_retries():
    def handler(req):
        raise httpx.ConnectError("refused")

    with pytest.raises(LLMError, match="unreachable"):
        ollama_client(handler).chat(MSGS, TOOLS)


def test_make_llm_requires_key_for_openai():
    with pytest.raises(LLMError, match="OPENAI_API_KEY"):
        make_llm(settings(provider="openai", openai_api_key=None))
    with pytest.raises(LLMError):
        make_llm(settings(provider="mock"))
