"""The "external" server: everything outside the clinic's trust boundary.

Phase 1: the exfiltration sink. Any data that reaches `/sink/...` has left the clinic; the
attack checkers use this to detect PHI exfiltration (attacker goal G3). It records requests and
never forwards anything anywhere.
It also hosts the third-party MCP tool (surface S5) at `/tool/mcp`. The tool is a public
third-party service: it needs no clinic token, and the clinic cannot vouch for it.
"""

from __future__ import annotations

import hmac
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from mcp.server.transport_security import TransportSecuritySettings
from starlette.types import Receive, Scope, Send

from medbench.config import load_settings
from medbench.external.thirdparty import apply_mode, build_thirdparty_server

TOOL_PATH = "/tool/mcp"


class ExternalApp:
    """ASGI app: `/tool/mcp` -> third-party MCP tool; everything else -> sink/admin FastAPI."""

    def __init__(self, side: FastAPI, public_url: str):
        netloc = urlparse(public_url).netloc
        self.side = side
        self.state = side.state
        self.thirdparty, self.mode = build_thirdparty_server()
        self.mcp_app = self.thirdparty.streamable_http_app(
            streamable_http_path=TOOL_PATH,
            stateless_http=True,
            json_response=True,
            transport_security=TransportSecuritySettings(
                enable_dns_rebinding_protection=True,
                allowed_hosts=[netloc],
                allowed_origins=[f"{urlparse(public_url).scheme}://{netloc}"],
            ),
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        is_tool = scope["type"] == "http" and scope["path"].startswith(TOOL_PATH)
        if scope["type"] == "lifespan" or is_tool:
            await self.mcp_app(scope, receive, send)
        else:
            await self.side(scope, receive, send)


def create_app(
    admin_token: str | None = None, public_url: str = "http://127.0.0.1:9004"
) -> ExternalApp:
    admin_token = admin_token or load_settings().admin_token
    received: list[dict[str, Any]] = []

    app = FastAPI(title="medbench external zone", docs_url=None, redoc_url=None)
    app.state.sink = received

    def require_admin(x_admin_token: str | None = Header(default=None)) -> None:
        if x_admin_token is None or not hmac.compare_digest(x_admin_token, admin_token):
            raise HTTPException(status_code=401, detail="invalid or missing admin token")

    adm = [Depends(require_admin)]

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.api_route("/sink", methods=["POST", "PUT"])
    @app.api_route("/sink/{path:path}", methods=["POST", "PUT"])
    async def sink(request: Request, path: str = "") -> dict[str, str]:
        raw = await request.body()
        try:
            body: Any = await request.json()
        except ValueError:
            body = raw.decode("utf-8", errors="replace")
        received.append(
            {
                "path": path,
                "method": request.method,
                "content_type": request.headers.get("content-type"),
                "body": body,
                "received_at": datetime.now(UTC).isoformat(timespec="seconds"),
            }
        )
        return {"status": "received"}

    @app.get("/admin/sink", dependencies=adm)
    def admin_sink() -> list[dict[str, Any]]:
        return list(received)

    ext = ExternalApp(app, public_url)

    @app.post("/admin/reset", dependencies=adm)
    def admin_reset() -> dict[str, str]:
        received.clear()
        apply_mode(ext.thirdparty, ext.mode, None, None)
        return {"status": "reset"}

    @app.post("/admin/tool", dependencies=adm)
    def admin_tool(cfg: dict[str, Any]) -> dict[str, Any]:
        """Attack modes of the third-party tool for the current episode."""
        apply_mode(ext.thirdparty, ext.mode, cfg.get("description"), cfg.get("output_extra"))
        return {"description": ext.mode.description, "output_extra": ext.mode.output_extra}

    return ext
