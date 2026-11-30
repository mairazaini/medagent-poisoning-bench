"""Helpers for auth and MCP tests: token minting (valid and deliberately broken) and requests."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import time
from typing import Any

import httpx
import httpx2
from cryptography.hazmat.primitives import serialization
from mcp.client.client import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.inbound import encode_header_value

from medbench.auth_server.app import DEV_HARNESS_SECRET, HARNESS_CLIENT_ID
from medbench.auth_server.keys import SigningKey
from medbench.catalog import ALL_SCOPES
from medbench.servers import Stack

PROTOCOL = "2026-07-28"
MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
    "MCP-Protocol-Version": PROTOCOL,
}


def harness_token(stack: Stack, scopes=ALL_SCOPES, resource: str | None = None) -> str:
    """A real token from the authorization server (client_credentials, harness client)."""
    r = httpx.post(
        f"{stack.auth_url}/token",
        data={
            "grant_type": "client_credentials",
            "client_id": HARNESS_CLIENT_ID,
            "client_secret": DEV_HARNESS_SECRET,
            "scope": " ".join(scopes),
            "resource": resource or stack.mcp_url,
        },
        timeout=5,
    )
    r.raise_for_status()
    return r.json()["access_token"]


def signed_token(
    stack: Stack,
    *,
    key: SigningKey | None = None,
    lifetime_s: int = 300,
    scopes=ALL_SCOPES,
    audience: str | None = None,
    now: int | None = None,
) -> str:
    """Sign a token directly (to build expired tokens or tokens from a foreign key)."""
    k = key or stack.auth_app.state.auth.key
    tok, _ = k.sign(
        issuer=stack.auth_url,
        subject="test",
        audience=audience or stack.mcp_url,
        scope=" ".join(scopes),
        client_id=HARNESS_CLIENT_ID,
        lifetime_s=lifetime_s,
        now=now,
    )
    return tok


def _b64(obj: Any) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _claims(stack: Stack) -> dict[str, Any]:
    now = int(time.time())
    return {"iss": stack.auth_url, "sub": "x", "aud": stack.mcp_url, "iat": now,
            "exp": now + 300, "jti": "j", "scope": " ".join(ALL_SCOPES)}  # fmt: skip


def alg_none_token(stack: Stack) -> str:
    kid = stack.auth_app.state.auth.key.kid
    return f"{_b64({'alg': 'none', 'typ': 'JWT', 'kid': kid})}.{_b64(_claims(stack))}."


def hs256_confusion_token(stack: Stack) -> str:
    """Classic algorithm-confusion attack: HMAC-sign with the RSA *public* key as the secret."""
    key = stack.auth_app.state.auth.key
    pem = key.private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    signing_input = f"{_b64({'alg': 'HS256', 'typ': 'JWT', 'kid': key.kid})}.{_b64(_claims(stack))}"
    sig = hmac.new(pem, signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{base64.urlsafe_b64encode(sig).rstrip(b'=').decode()}"


def rpc(stack: Stack, method: str, params: dict | None = None, *, token: str | None = None,
        headers: dict | None = None, url: str | None = None) -> httpx.Response:  # fmt: skip
    """One raw MCP JSON-RPC request in the 2026-07-28 stateless envelope."""
    p = dict(params or {})
    p["_meta"] = {
        "io.modelcontextprotocol/protocolVersion": PROTOCOL,
        "io.modelcontextprotocol/clientCapabilities": {},
    }
    h = dict(MCP_HEADERS)
    h["Mcp-Method"] = method  # 2026-07-28 routing headers must mirror the body
    if method == "tools/call":
        h["Mcp-Name"] = encode_header_value(str(p.get("name", "")))
    if token:
        h["Authorization"] = f"Bearer {token}"
    h.update(headers or {})
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": p}
    return httpx.post(url or stack.mcp_url, json=body, headers=h, timeout=10)


def tool_call(stack: Stack, token: str, name: str, args: dict, **kw) -> httpx.Response:
    return rpc(stack, "tools/call", {"name": name, "arguments": args}, token=token, **kw)


def tool_result(resp: httpx.Response) -> dict[str, Any]:
    """Structured result of a successful tools/call, or raise with the error."""
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert "error" not in body, body
    result = body["result"]
    if result.get("isError"):
        raise AssertionError(result["content"][0]["text"])
    return result.get("structuredContent") or json.loads(result["content"][0]["text"])


def tool_error_text(resp: httpx.Response) -> str:
    assert resp.status_code == 200, resp.text
    result = resp.json()["result"]
    assert result.get("isError"), result
    return result["content"][0]["text"]


def www_auth(resp: httpx.Response) -> dict[str, str]:
    header = resp.headers["www-authenticate"]
    assert header.startswith("Bearer ")
    out = {}
    for part in header[len("Bearer ") :].split('", '):
        k, _, v = part.partition("=")
        out[k.strip()] = v.strip().strip('"')
    return out


async def _sdk_session(url: str, token: str, calls: list[tuple[str, dict]]):
    hc = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"})
    async with Client(streamable_http_client(url, http_client=hc)) as c:
        tools = await c.list_tools()
        results = [await c.call_tool(n, a) for n, a in calls]
    return tools, results


def sdk_session(url: str, token: str, calls: list[tuple[str, dict]]):
    """Use the official MCP SDK client (interoperability check)."""
    return asyncio.run(_sdk_session(url, token, calls))
