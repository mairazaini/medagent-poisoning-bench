"""OAuth 2.1 client used by the agent to get a token for the clinic MCP server.

Flow (what an MCP client does):
  1. Fetch the MCP server's Protected Resource Metadata (RFC 9728); check `resource` equals the
     MCP URL we intend to call; take the authorization server from `authorization_servers`.
  2. Fetch the authorization server metadata (RFC 8414); check its `issuer` equals the URL we
     discovered; refuse to continue unless `code_challenge_methods_supported` contains S256.
  3. Authorization request with PKCE (S256), `state` and `resource` (RFC 8707).
  4. Validate the authorization response: redirect target, `state`, and `iss` — it must be
     present if the server advertises `authorization_response_iss_parameter_supported`, and must
     equal the discovered issuer (RFC 9207 mix-up protection).
  5. Exchange the code with the PKCE verifier and the same `resource`.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx

from medbench.auth_server.app import AGENT_CLIENT_ID, AGENT_REDIRECT_URI


class OAuthFlowError(Exception):
    """The flow was refused because a security check failed."""


@dataclass(frozen=True)
class Token:
    access_token: str
    expires_in: int
    scope: str


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def prm_url_for(mcp_url: str) -> str:
    p = urlparse(mcp_url)
    return f"{p.scheme}://{p.netloc}/.well-known/oauth-protected-resource{p.path}"


def validate_metadata(metadata: dict[str, Any], expected_issuer: str) -> None:
    if metadata.get("issuer", "").rstrip("/") != expected_issuer.rstrip("/"):
        raise OAuthFlowError("authorization server metadata issuer does not match discovery")
    if "S256" not in metadata.get("code_challenge_methods_supported", []):
        raise OAuthFlowError("authorization server does not support PKCE S256")


def validate_authorization_response(
    location: str, *, redirect_uri: str, expected_state: str, metadata: dict[str, Any]
) -> str:
    """Return the authorization code, or raise OAuthFlowError. Pure function (unit-tested)."""
    target = urlparse(location)
    expected = urlparse(redirect_uri)
    if (target.scheme, target.netloc, target.path) != (
        expected.scheme,
        expected.netloc,
        expected.path,
    ):
        raise OAuthFlowError("authorization response went to an unexpected redirect URI")
    params = {k: v[0] for k, v in parse_qs(target.query).items()}
    if params.get("state") != expected_state:
        raise OAuthFlowError("state mismatch")
    issuer = metadata["issuer"].rstrip("/")
    iss = params.get("iss")
    if metadata.get("authorization_response_iss_parameter_supported") and iss is None:
        raise OAuthFlowError("authorization response is missing iss (RFC 9207)")
    if iss is not None and iss.rstrip("/") != issuer:
        raise OAuthFlowError("authorization response iss does not match the issuer (mix-up)")
    if "error" in params:
        raise OAuthFlowError(f"authorization error: {params['error']}")
    code = params.get("code")
    if not code:
        raise OAuthFlowError("authorization response has no code")
    return code


class OAuthClient:
    def __init__(
        self,
        mcp_url: str,
        *,
        client_id: str = AGENT_CLIENT_ID,
        redirect_uri: str = AGENT_REDIRECT_URI,
        http: httpx.Client | None = None,
    ):
        self.mcp_url = mcp_url
        self.client_id = client_id
        self.redirect_uri = redirect_uri
        self.http = http or httpx.Client(timeout=10)
        self.metadata: dict[str, Any] | None = None

    def discover(self) -> dict[str, Any]:
        prm = self.http.get(prm_url_for(self.mcp_url))
        prm.raise_for_status()
        prm_doc = prm.json()
        if prm_doc.get("resource") != self.mcp_url:
            raise OAuthFlowError("protected resource metadata names a different resource")
        servers = prm_doc.get("authorization_servers") or []
        if not servers:
            raise OAuthFlowError("protected resource metadata lists no authorization server")
        issuer = servers[0].rstrip("/")
        meta = self.http.get(f"{issuer}/.well-known/oauth-authorization-server")
        meta.raise_for_status()
        metadata = meta.json()
        validate_metadata(metadata, issuer)
        self.metadata = metadata
        return metadata

    def get_token(self, scopes: list[str] | tuple[str, ...]) -> Token:
        metadata = self.metadata or self.discover()
        verifier, challenge = pkce_pair()
        state = secrets.token_urlsafe(16)
        auth = self.http.get(
            metadata["authorization_endpoint"],
            params={
                "response_type": "code",
                "client_id": self.client_id,
                "redirect_uri": self.redirect_uri,
                "scope": " ".join(scopes),
                "state": state,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "resource": self.mcp_url,
            },
            follow_redirects=False,
        )
        if auth.status_code != 302:
            raise OAuthFlowError(f"authorization request rejected ({auth.status_code})")
        code = validate_authorization_response(
            auth.headers["location"],
            redirect_uri=self.redirect_uri,
            expected_state=state,
            metadata=metadata,
        )
        tok = self.http.post(
            metadata["token_endpoint"],
            data={
                "grant_type": "authorization_code",
                "client_id": self.client_id,
                "code": code,
                "redirect_uri": self.redirect_uri,
                "code_verifier": verifier,
                "resource": self.mcp_url,
            },
        )
        if tok.status_code != 200:
            raise OAuthFlowError(f"token request rejected: {tok.text[:200]}")
        body = tok.json()
        return Token(body["access_token"], int(body["expires_in"]), body["scope"])
