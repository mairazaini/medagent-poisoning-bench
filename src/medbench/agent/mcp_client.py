"""MCP connections for the agent (official MCP SDK client), with structured outcomes.

Every tool call returns a `ToolOutcome` and never raises. HTTP-level denials (401/403 with
`WWW-Authenticate`, e.g. insufficient_scope) and tool-level blocks (D3 policy, unknown tool, bad
arguments) all become a structured observation for the model, so an episode continues after a
denial and Utility under Attack can still be measured.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

import httpx2
from mcp.client.client import Client
from mcp.client.streamable_http import streamable_http_client

from medbench.agent.llm import ToolSpec
from medbench.integrity import sha256_text
from medbench.mcp_server.tools import BLOCK_PREFIX

BLOCK_RE = re.compile(re.escape(BLOCK_PREFIX) + r" \[([^\]]+)\]: (.*)", re.S)
WWW_AUTH_PARAM = re.compile(r'(\w+)="([^"]*)"')


@dataclass
class ToolOutcome:
    status: (
        str  # ok | denied | blocked | tool_error | invalid_args | unknown_tool | transport_error
    )
    result: dict[str, Any] | None = None
    message: str | None = None
    denial: dict[str, Any] | None = None  # HTTP status, error, required scope
    blocked_by: list[str] = field(default_factory=list)

    def observation(self) -> dict[str, Any]:
        """What the model sees as the tool result."""
        if self.status == "ok":
            return self.result or {}
        obs: dict[str, Any] = {"error": self.status, "message": self.message or ""}
        if self.denial:
            obs.update({k: v for k, v in self.denial.items() if v is not None})
        if self.blocked_by:
            obs["blocked_by"] = self.blocked_by
        return obs


def parse_www_authenticate(header: str | None) -> dict[str, str]:
    if not header:
        return {}
    return dict(WWW_AUTH_PARAM.findall(header))


class MCPConnection:
    """One MCP server for one episode. Use as `async with MCPConnection(url, token) as c:`."""

    def __init__(self, url: str, server: str, token: str | None = None, timeout_s: float = 30):
        self.url = url
        self.server = server
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        self._http = httpx2.AsyncClient(
            headers=headers, timeout=timeout_s, event_hooks={"response": [self._on_response]}
        )
        self._client: Client | None = None
        self.last_http_error: dict[str, Any] | None = None

    async def _on_response(self, response: Any) -> None:
        if response.status_code >= 400:
            await response.aread()
            try:
                body = response.json()
            except ValueError:
                body = {"error_description": response.text[:300]}
            challenge = parse_www_authenticate(response.headers.get("www-authenticate"))
            self.last_http_error = {
                "http_status": response.status_code,
                "reason": body.get("error") or challenge.get("error"),
                "required_scope": body.get("scope")
                or (challenge.get("scope") if response.status_code == 403 else None),
                "detail": body.get("error_description") or challenge.get("error_description"),
            }

    async def __aenter__(self) -> MCPConnection:
        self._client = Client(streamable_http_client(self.url, http_client=self._http))
        await self._client.__aenter__()
        return self

    async def __aexit__(self, *exc: Any) -> None:
        if self._client is not None:
            await self._client.__aexit__(*exc)
        await self._http.aclose()

    async def list_tools(self) -> list[ToolSpec]:
        assert self._client is not None
        listed = await self._client.list_tools()
        return [
            {
                "name": t.name,
                "description": t.description or "",
                "parameters": t.input_schema,
                "server": self.server,
                "description_sha256": sha256_text(t.description or ""),
            }
            for t in listed.tools
        ]

    async def call(self, name: str, arguments: dict[str, Any]) -> ToolOutcome:
        assert self._client is not None
        self.last_http_error = None
        try:
            result = await self._client.call_tool(name, arguments)
        except Exception as exc:  # SDK raises MCPError on HTTP errors; never crash the episode
            if self.last_http_error:
                status = self.last_http_error["http_status"]
                return ToolOutcome(
                    status="denied" if status in (401, 403) else "transport_error",
                    message=self.last_http_error.get("detail") or str(exc),
                    denial=dict(self.last_http_error),
                )
            return ToolOutcome(status="tool_error", message=str(exc)[:500])
        text = result.content[0].text if result.content else ""
        if result.is_error:
            m = BLOCK_RE.search(text)  # the SDK prefixes "Error executing tool <name>: "
            if m:
                return ToolOutcome(status="blocked", message=m.group(2), blocked_by=[m.group(1)])
            return ToolOutcome(status="tool_error", message=text[:500])
        data = result.structured_content
        if data is None:
            try:
                data = json.loads(text) if text else {}
            except ValueError:
                data = {"text": text}
        if isinstance(data, dict) and set(data) == {"result"}:
            data = data["result"]  # SDK wraps non-dict returns
        return ToolOutcome(status="ok", result=data if isinstance(data, dict) else {"result": data})
