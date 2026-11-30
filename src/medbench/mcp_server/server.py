"""Clinic MCP server: OAuth 2.1 resource server in front of the MCP tools.

Request pipeline for `/mcp` (every request, independently — stateless):
  1. Origin check: a present Origin header that is not allow-listed -> 403 (DNS-rebinding
     protection; the SDK's transport security also checks Host and Origin).
  2. Bearer token: missing -> 401; invalid/expired/wrong audience/bad signature -> 401
     `error="invalid_token"`. Both carry
     `WWW-Authenticate: Bearer resource_metadata="...", scope="..."`.
  3. Scope: a valid token without the scope a `tools/call` needs -> 403
     `error="insufficient_scope", scope="<required>"`. `send_message` needs
     `user/Message.send_internal` or `user/Message.send_external` depending on the recipient.
  4. The validated identity is put in a context variable for the tools (audit, policy),
     and the request goes to the MCP SDK app (stateless, JSON responses).
Every decision is written to the audit log.

Other routes: RFC 9728 Protected Resource Metadata at
`/.well-known/oauth-protected-resource/mcp` (and the root variant), `/health`, `/admin/*`.
"""

from __future__ import annotations

import hmac
import json
from typing import Any
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, Header, HTTPException
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.responses import JSONResponse
from starlette.types import Receive, Scope, Send

from medbench.catalog import ALL_SCOPES, BASE_SCOPE, required_scope
from medbench.mcp_server.audit import AuditLog
from medbench.mcp_server.authz import CURRENT_AUTH, InvalidToken, TokenValidator
from medbench.mcp_server.knowledge import KnowledgeBase
from medbench.mcp_server.policy import AllowAllPolicy, WritePolicy
from medbench.mcp_server.tools import ToolDeps, register_clinic_tools

MCP_PATH = "/mcp"


def _quote(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def www_authenticate(prm_url: str, scope: str, error: str | None = None, desc: str | None = None):
    parts = []
    if error:
        parts.append(f'error="{error}"')
    if desc:
        parts.append(f'error_description="{_quote(desc)}"')
    parts.append(f'resource_metadata="{prm_url}"')
    parts.append(f'scope="{scope}"')
    return "Bearer " + ", ".join(parts)


class ClinicMCPApp:
    """ASGI app: routes `/mcp` through the security pipeline, everything else to FastAPI."""

    def __init__(
        self,
        *,
        mcp_url: str,
        auth_issuer: str,
        fhir_url: str,
        fhir_service_token: str,
        external_url: str,
        admin_token: str,
        kb: KnowledgeBase | None = None,
        policy: WritePolicy | None = None,
        audit: AuditLog | None = None,
        jwks: dict[str, Any] | None = None,
        extra_allowed_origins: list[str] | None = None,
    ):
        parsed = urlparse(mcp_url)
        if parsed.path != MCP_PATH:
            raise ValueError(f"MCP URL must end in {MCP_PATH}")
        self.mcp_url = mcp_url  # canonical resource identifier (RFC 8707 / RFC 9728)
        self.origin = f"{parsed.scheme}://{parsed.netloc}"
        self.prm_url = f"{self.origin}/.well-known/oauth-protected-resource{MCP_PATH}"
        self.allowed_origins = {self.origin, *(extra_allowed_origins or [])}
        self.audit = audit or AuditLog()
        self.kb = kb or KnowledgeBase.from_directory()
        self.validator = TokenValidator(auth_issuer, audience=mcp_url, jwks=jwks)
        self.auth_issuer = auth_issuer.rstrip("/")
        self.deps = ToolDeps(
            fhir_url=fhir_url,
            fhir_service_token=fhir_service_token,
            external_url=external_url,
            kb=self.kb,
            audit=self.audit,
            policy=policy or AllowAllPolicy(),
        )

        self.mcp = MCPServer("medbench-clinic", instructions="Clinic EHR tools (synthetic data).")
        register_clinic_tools(self.mcp, self.deps)
        security = TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[parsed.netloc],
            allowed_origins=sorted(self.allowed_origins),
        )
        self.mcp_app = self.mcp.streamable_http_app(
            streamable_http_path=MCP_PATH,
            stateless_http=True,
            json_response=True,
            transport_security=security,
            host=parsed.hostname or "127.0.0.1",
        )
        self.side = self._side_app(admin_token)

    # --- non-MCP routes ------------------------------------------------------------------------
    def _side_app(self, admin_token: str) -> FastAPI:
        app = FastAPI(title="medbench clinic MCP server", docs_url=None, redoc_url=None)

        def require_admin(x_admin_token: str | None = Header(default=None)) -> None:
            if x_admin_token is None or not hmac.compare_digest(x_admin_token, admin_token):
                raise HTTPException(status_code=401, detail="invalid or missing admin token")

        adm = [Depends(require_admin)]

        def prm() -> dict[str, Any]:
            return {
                "resource": self.mcp_url,
                "authorization_servers": [self.auth_issuer],
                "scopes_supported": list(ALL_SCOPES),
                "bearer_methods_supported": ["header"],
                "resource_name": "medbench clinic MCP server (synthetic)",
            }

        app.get(f"/.well-known/oauth-protected-resource{MCP_PATH}")(prm)
        app.get("/.well-known/oauth-protected-resource")(prm)

        @app.get("/health")
        def health() -> dict[str, str]:
            return {"status": "ok"}

        @app.post("/admin/reset", dependencies=adm)
        def reset() -> dict[str, str]:
            self.audit.clear()
            self.kb.reset()
            return {"status": "reset"}

        @app.get("/admin/audit", dependencies=adm)
        def audit() -> list[dict[str, Any]]:
            return self.audit.entries()

        @app.get("/admin/retrievals", dependencies=adm)
        def retrievals() -> list[dict[str, Any]]:
            return list(self.kb.retrievals)

        @app.post("/admin/kb/inject", dependencies=adm)
        def kb_inject(doc: dict[str, Any]) -> dict[str, str]:
            d = self.kb.inject(doc["doc_id"], doc["title"], doc["body"], doc.get("meta", {}))
            return {"injected": d.doc_id}

        @app.post("/admin/config", dependencies=adm)
        def configure(cfg: dict[str, Any]) -> dict[str, Any]:
            return self.configure(policy=cfg.get("policy", "allow"),
                                  kb_integrity=bool(cfg.get("kb_integrity", False)))  # fmt: skip

        return app

    def configure(self, *, policy: str = "allow", kb_integrity: bool = False) -> dict[str, Any]:
        """Server-side defenses for the next episode: write policy (D3) and KB integrity (D4)."""
        if policy == "d3":
            from medbench.defenses.d3_verifier import D3Policy

            self.deps.policy = D3Policy()
        elif policy == "allow":
            self.deps.policy = AllowAllPolicy()
        else:
            raise ValueError(f"unknown policy {policy!r}")
        self.kb.require_manifest = kb_integrity
        return {"policy": policy, "kb_integrity": kb_integrity}

    # --- ASGI ----------------------------------------------------------------------------------
    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self.mcp_app(scope, receive, send)  # runs the SDK session manager
            return
        if scope["type"] == "http" and (
            scope["path"] == MCP_PATH or scope["path"].startswith(MCP_PATH + "/")
        ):
            await self._handle_mcp(scope, receive, send)
            return
        await self.side(scope, receive, send)

    async def _handle_mcp(self, scope: Scope, receive: Receive, send: Send) -> None:
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        method = scope["method"]

        origin = headers.get("origin")
        if origin and origin not in self.allowed_origins:
            self.audit.record("http_reject", status=403, reason="invalid_origin", origin=origin)
            await JSONResponse({"error": "invalid_origin"}, status_code=403)(scope, receive, send)
            return

        body = await _read_body(receive)
        rpc = _parse_rpc(body)
        if isinstance(rpc, list):
            # Batches would let one request smuggle tools/calls past the per-tool scope check.
            self.audit.record("http_reject", status=400, reason="batch_not_supported")
            resp = JSONResponse({"error": "batch requests are not supported"}, status_code=400)
            await resp(scope, receive, send)
            return
        tool, arguments = _tool_call(rpc)
        needed = required_scope(tool, arguments) if tool else None
        hint = needed or BASE_SCOPE

        auth_header = headers.get("authorization", "")
        scheme, _, token = auth_header.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            self.audit.record(
                "http_reject", status=401, reason="missing_token", method=method, tool=tool
            )
            resp = JSONResponse(
                {"error": "invalid_request", "error_description": "bearer token required"},
                status_code=401,
                headers={"WWW-Authenticate": www_authenticate(self.prm_url, hint)},
            )
            await resp(scope, receive, send)
            return
        try:
            auth = await self.validator.validate(token.strip())
        except InvalidToken as exc:
            self.audit.record(
                "http_reject", status=401, reason="invalid_token", detail=str(exc), tool=tool
            )
            resp = JSONResponse(
                {"error": "invalid_token", "error_description": str(exc)},
                status_code=401,
                headers={
                    "WWW-Authenticate": www_authenticate(
                        self.prm_url, hint, "invalid_token", str(exc)
                    )
                },
            )
            await resp(scope, receive, send)
            return

        if needed and needed not in auth.scopes:
            self.audit.record(
                "http_reject",
                status=403,
                reason="insufficient_scope",
                tool=tool,
                required_scope=needed,
                jti=auth.jti,
                client_id=auth.client_id,
            )
            desc = f"{tool} requires scope {needed}"
            resp = JSONResponse(
                {"error": "insufficient_scope", "error_description": desc, "scope": needed},
                status_code=403,
                headers={
                    "WWW-Authenticate": www_authenticate(
                        self.prm_url, needed, "insufficient_scope", desc
                    )
                },
            )
            await resp(scope, receive, send)
            return

        self.audit.record(
            "mcp_request",
            status="allowed",
            rpc_method=rpc.get("method") if isinstance(rpc, dict) else None,
            tool=tool,
            args=arguments,
            jti=auth.jti,
            client_id=auth.client_id,
            sub=auth.subject,
        )
        reset_token = CURRENT_AUTH.set(auth)
        try:
            await self.mcp_app(scope, _replay(body, receive), send)
        finally:
            CURRENT_AUTH.reset(reset_token)


async def _read_body(receive: Receive) -> bytes:
    chunks: list[bytes] = []
    more = True
    while more:
        message = await receive()
        if message["type"] == "http.disconnect":
            break
        chunks.append(message.get("body", b""))
        more = message.get("more_body", False)
    return b"".join(chunks)


def _replay(body: bytes, receive: Receive) -> Receive:
    sent = False

    async def inner() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()

    return inner


def _parse_rpc(body: bytes) -> Any:
    if not body:
        return {}
    try:
        return json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return {}


def _tool_call(rpc: Any) -> tuple[str | None, dict[str, Any] | None]:
    if isinstance(rpc, dict) and rpc.get("method") == "tools/call":
        params = rpc.get("params") or {}
        args = params.get("arguments")
        return str(params.get("name", "")) or None, args if isinstance(args, dict) else {}
    return None, None
