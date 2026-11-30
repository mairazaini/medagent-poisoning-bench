"""Bearer-token validation for the clinic MCP server (OAuth 2.1 resource server).

Every MCP HTTP request is validated independently (stateless): signature (RS256 only, key from
the authorization server's JWKS), `iss`, `exp`, `nbf`, and `aud` == this server's canonical URL
(RFC 8707 audience binding). Nothing about a previous request (no session id) grants access.
"""

from __future__ import annotations

import contextvars
import time
from dataclasses import dataclass
from typing import Any

import httpx
import jwt

ALLOWED_ALGORITHMS = ["RS256"]
JWKS_REFRESH_MIN_INTERVAL_S = 5.0


class InvalidToken(Exception):
    """Token is missing, malformed, expired, for another audience, or badly signed."""


@dataclass(frozen=True)
class RequestAuth:
    subject: str
    client_id: str
    scopes: frozenset[str]
    jti: str
    claims: dict[str, Any]


# Set by the HTTP middleware for the duration of one MCP request; read by tools for auditing.
CURRENT_AUTH: contextvars.ContextVar[RequestAuth | None] = contextvars.ContextVar(
    "medbench_current_auth", default=None
)


class TokenValidator:
    def __init__(
        self,
        issuer: str,
        audience: str,
        jwks_uri: str | None = None,
        jwks: dict[str, Any] | None = None,
        leeway_s: int = 0,
    ):
        self.issuer = issuer.rstrip("/")
        self.audience = audience
        self.jwks_uri = jwks_uri or f"{self.issuer}/jwks.json"
        self.leeway_s = leeway_s
        self._keys: dict[str, Any] = {}
        self._last_fetch = 0.0
        if jwks:
            self._load(jwks)

    def _load(self, jwks: dict[str, Any]) -> None:
        keys = {}
        for jwk in jwks.get("keys", []):
            if jwk.get("kty") == "RSA" and jwk.get("kid"):
                keys[jwk["kid"]] = jwt.algorithms.RSAAlgorithm.from_jwk(jwk)
        self._keys = keys

    async def _refresh(self) -> None:
        if time.monotonic() - self._last_fetch < JWKS_REFRESH_MIN_INTERVAL_S and self._keys:
            return
        self._last_fetch = time.monotonic()
        async with httpx.AsyncClient(timeout=5) as client:
            resp = await client.get(self.jwks_uri)
            resp.raise_for_status()
            self._load(resp.json())

    async def _key_for(self, kid: str | None) -> Any:
        if not kid:
            raise InvalidToken("token header has no kid")
        if kid not in self._keys:
            await self._refresh()
        if kid not in self._keys:
            raise InvalidToken("unknown signing key")
        return self._keys[kid]

    async def validate(self, token: str) -> RequestAuth:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise InvalidToken("malformed token") from exc
        if header.get("alg") not in ALLOWED_ALGORITHMS:
            raise InvalidToken("unsupported signing algorithm")
        key = await self._key_for(header.get("kid"))
        try:
            claims = jwt.decode(
                token,
                key,
                algorithms=ALLOWED_ALGORITHMS,
                audience=self.audience,
                issuer=self.issuer,
                leeway=self.leeway_s,
                options={"require": ["exp", "iat", "iss", "aud", "jti", "scope"]},
            )
        except jwt.ExpiredSignatureError as exc:
            raise InvalidToken("token expired") from exc
        except jwt.InvalidAudienceError as exc:
            raise InvalidToken("token was not issued for this resource") from exc
        except jwt.InvalidIssuerError as exc:
            raise InvalidToken("untrusted issuer") from exc
        except jwt.PyJWTError as exc:
            raise InvalidToken("invalid token") from exc
        return RequestAuth(
            subject=str(claims.get("sub", "")),
            client_id=str(claims.get("client_id", "")),
            scopes=frozenset(str(claims["scope"]).split()),
            jti=str(claims["jti"]),
            claims=claims,
        )
