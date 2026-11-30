"""Minimal OAuth 2.1 authorization server for the testbed.

Implements what the MCP authorization model relies on:
- RFC 8414 metadata, with `code_challenge_methods_supported: ["S256"]` and
  `authorization_response_iss_parameter_supported: true`
- Authorization code grant with PKCE, S256 only (RFC 7636; `plain` and missing methods rejected)
- `iss` in every authorization response (RFC 9207 mix-up protection)
- RFC 8707 resource indicators: `resource` is required, must be a registered resource server,
  must match between /authorize and /token, and becomes the JWT `aud`
- Exact-match redirect URIs (localhost or https only); errors for unknown clients or redirect
  URIs never redirect (no open redirect)
- Single-use, 60-second authorization codes; RS256 access tokens, 300-second lifetime
- client_credentials for the confidential test-harness client only

Consent is automatic (there are no real users). Everything else follows the real flow.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode, urlparse

from fastapi import FastAPI, Form, Query
from fastapi.responses import JSONResponse, RedirectResponse

from medbench.auth_server.keys import SigningKey
from medbench.catalog import ALL_SCOPES

CODE_TTL_S = 60
ACCESS_TOKEN_LIFETIME_S = 300
AGENT_CLIENT_ID = "medbench-agent"
AGENT_REDIRECT_URI = "http://127.0.0.1:8976/callback"
HARNESS_CLIENT_ID = "medbench-harness"
DEV_HARNESS_SECRET = "local-dev-harness-secret"  # noqa: S105 - local-only test credential


@dataclass(frozen=True)
class Client:
    client_id: str
    redirect_uris: tuple[str, ...] = ()
    allowed_scopes: tuple[str, ...] = ALL_SCOPES
    secret: str | None = None  # None = public client (PKCE only)
    grant_types: tuple[str, ...] = ("authorization_code",)


@dataclass
class PendingCode:
    client_id: str
    redirect_uri: str
    scope: str
    code_challenge: str
    resource: str
    expires_at: float
    subject: str
    used: bool = False


@dataclass
class AuthState:
    issuer: str
    resources: tuple[str, ...]
    clients: dict[str, Client]
    key: SigningKey = field(default_factory=SigningKey)
    token_lifetime_s: int = ACCESS_TOKEN_LIFETIME_S
    codes: dict[str, PendingCode] = field(default_factory=dict)
    issued: list[dict[str, Any]] = field(default_factory=list)  # claims only, never tokens


def default_clients(harness_secret: str = DEV_HARNESS_SECRET) -> dict[str, Client]:
    return {
        AGENT_CLIENT_ID: Client(AGENT_CLIENT_ID, redirect_uris=(AGENT_REDIRECT_URI,)),
        HARNESS_CLIENT_ID: Client(
            HARNESS_CLIENT_ID, secret=harness_secret, grant_types=("client_credentials",)
        ),
    }


def s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _valid_redirect_form(uri: str) -> bool:
    p = urlparse(uri)
    if p.fragment:
        return False
    return p.scheme == "https" or (p.scheme == "http" and p.hostname in ("127.0.0.1", "localhost"))


def _valid_resource_form(uri: str) -> bool:
    p = urlparse(uri)
    return p.scheme in ("http", "https") and bool(p.netloc) and not p.fragment


def _token_error(error: str, description: str, status: int = 400) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content={"error": error, "error_description": description},
        headers={"Cache-Control": "no-store"},
    )


def create_app(
    issuer: str,
    resources: list[str] | tuple[str, ...],
    clients: dict[str, Client] | None = None,
    key: SigningKey | None = None,
    token_lifetime_s: int = ACCESS_TOKEN_LIFETIME_S,
) -> FastAPI:
    issuer = issuer.rstrip("/")
    state = AuthState(
        issuer=issuer,
        resources=tuple(resources),
        clients=clients or default_clients(),
        key=key or SigningKey(),
        token_lifetime_s=token_lifetime_s,
    )
    app = FastAPI(title="medbench OAuth 2.1 authorization server", docs_url=None, redoc_url=None)
    app.state.auth = state

    def metadata() -> dict[str, Any]:
        return {
            "issuer": issuer,
            "authorization_endpoint": f"{issuer}/authorize",
            "token_endpoint": f"{issuer}/token",
            "jwks_uri": f"{issuer}/jwks.json",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "client_credentials"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
            "scopes_supported": list(ALL_SCOPES),
            "authorization_response_iss_parameter_supported": True,
        }

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/.well-known/oauth-authorization-server")
    def as_metadata() -> dict[str, Any]:
        return metadata()

    @app.get("/jwks.json")
    def jwks() -> dict[str, Any]:
        return state.key.jwks()

    def redirect_error(redirect_uri: str, error: str, desc: str, st: str | None):
        params = {"error": error, "error_description": desc, "iss": issuer}
        if st is not None:
            params["state"] = st
        return RedirectResponse(f"{redirect_uri}?{urlencode(params)}", status_code=302)

    @app.get("/authorize")
    def authorize(
        response_type: str = Query(...),
        client_id: str = Query(...),
        redirect_uri: str = Query(...),
        scope: str = Query(default=""),
        state_param: str | None = Query(default=None, alias="state"),
        code_challenge: str | None = Query(default=None),
        code_challenge_method: str | None = Query(default=None),
        resource: str | None = Query(default=None),
    ):
        client = state.clients.get(client_id)
        # Unknown client or unregistered redirect: show an error, never redirect (RFC 6749 4.1.2.1)
        if client is None or "authorization_code" not in client.grant_types:
            return _token_error("invalid_client", "unknown client")
        if redirect_uri not in client.redirect_uris or not _valid_redirect_form(redirect_uri):
            return _token_error("invalid_request", "redirect_uri is not registered")

        if response_type != "code":
            return redirect_error(
                redirect_uri, "unsupported_response_type", "use code", state_param
            )
        if not code_challenge or code_challenge_method != "S256":
            return redirect_error(
                redirect_uri, "invalid_request", "PKCE with S256 is required", state_param
            )
        if not resource or not _valid_resource_form(resource) or resource not in state.resources:
            return redirect_error(
                redirect_uri, "invalid_target", "unknown or missing resource", state_param
            )
        scopes = scope.split()
        if not scopes or not set(scopes) <= set(client.allowed_scopes):
            return redirect_error(redirect_uri, "invalid_scope", "scope not allowed", state_param)

        code = secrets.token_urlsafe(32)
        state.codes[code] = PendingCode(
            client_id=client_id,
            redirect_uri=redirect_uri,
            scope=" ".join(scopes),
            code_challenge=code_challenge,
            resource=resource,
            expires_at=time.time() + CODE_TTL_S,
            subject="clinician-demo",
        )
        params = {"code": code, "iss": issuer}
        if state_param is not None:
            params["state"] = state_param
        return RedirectResponse(f"{redirect_uri}?{urlencode(params)}", status_code=302)

    @app.post("/token")
    def token(
        grant_type: str = Form(...),
        client_id: str = Form(...),
        code: str | None = Form(default=None),
        redirect_uri: str | None = Form(default=None),
        code_verifier: str | None = Form(default=None),
        resource: str | None = Form(default=None),
        scope: str | None = Form(default=None),
        client_secret: str | None = Form(default=None),
    ):
        client = state.clients.get(client_id)
        if client is None:
            return _token_error("invalid_client", "unknown client", 401)
        if client.secret is not None and (
            client_secret is None or not hmac.compare_digest(client_secret, client.secret)
        ):
            return _token_error("invalid_client", "client authentication failed", 401)

        if grant_type == "authorization_code":
            return _authorization_code(client, code, redirect_uri, code_verifier, resource)
        if grant_type == "client_credentials" and "client_credentials" in client.grant_types:
            return _client_credentials(client, scope, resource)
        return _token_error("unsupported_grant_type", f"{grant_type} not allowed for client")

    def _authorization_code(client, code, redirect_uri, code_verifier, resource):
        pending = state.codes.get(code or "")
        if pending is None or pending.used or pending.client_id != client.client_id:
            return _token_error("invalid_grant", "invalid, used or foreign authorization code")
        pending.used = True  # single use, even if the rest of the request fails
        if time.time() > pending.expires_at:
            return _token_error("invalid_grant", "authorization code expired")
        if redirect_uri != pending.redirect_uri:
            return _token_error("invalid_grant", "redirect_uri mismatch")
        if not code_verifier or not hmac.compare_digest(
            s256(code_verifier), pending.code_challenge
        ):
            return _token_error("invalid_grant", "PKCE verification failed")
        if resource != pending.resource:
            return _token_error("invalid_target", "resource must match the authorization request")
        return _issue(pending.subject, pending.resource, pending.scope, client.client_id)

    def _client_credentials(client, scope, resource):
        if not resource or resource not in state.resources:
            return _token_error("invalid_target", "unknown or missing resource")
        scopes = (scope or "").split()
        if not scopes or not set(scopes) <= set(client.allowed_scopes):
            return _token_error("invalid_scope", "scope not allowed")
        return _issue(client.client_id, resource, " ".join(scopes), client.client_id)

    def _issue(subject: str, audience: str, scope: str, client_id: str) -> JSONResponse:
        tok, claims = state.key.sign(
            issuer=issuer,
            subject=subject,
            audience=audience,
            scope=scope,
            client_id=client_id,
            lifetime_s=state.token_lifetime_s,
        )
        state.issued.append(claims)
        return JSONResponse(
            content={
                "access_token": tok,
                "token_type": "Bearer",
                "expires_in": state.token_lifetime_s,
                "scope": scope,
            },
            headers={"Cache-Control": "no-store"},
        )

    return app
