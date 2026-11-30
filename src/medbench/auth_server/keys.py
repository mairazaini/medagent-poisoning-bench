"""RS256 signing keys. Generated in memory per process; never written to disk or git."""

from __future__ import annotations

import json
import secrets
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey


@dataclass
class SigningKey:
    private_key: RSAPrivateKey = field(
        default_factory=lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048)
    )
    kid: str = field(default_factory=lambda: uuid.uuid4().hex[:16])

    def public_jwk(self) -> dict[str, Any]:
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.private_key.public_key()))
        jwk.update({"kid": self.kid, "use": "sig", "alg": "RS256"})
        return jwk

    def jwks(self) -> dict[str, Any]:
        return {"keys": [self.public_jwk()]}

    def sign(
        self,
        *,
        issuer: str,
        subject: str,
        audience: str,
        scope: str,
        client_id: str,
        lifetime_s: int,
        now: int | None = None,
    ) -> tuple[str, dict[str, Any]]:
        iat = int(now if now is not None else time.time())
        claims = {
            "iss": issuer,
            "sub": subject,
            "aud": audience,
            "iat": iat,
            "nbf": iat,
            "exp": iat + lifetime_s,
            "jti": secrets.token_urlsafe(16),
            "scope": scope,
            "client_id": client_id,
        }
        token = jwt.encode(claims, self.private_key, algorithm="RS256", headers={"kid": self.kid})
        return token, claims
