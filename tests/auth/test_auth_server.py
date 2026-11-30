"""OAuth 2.1 authorization server tests (in-process, no network)."""

from __future__ import annotations

import time
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
from fastapi.testclient import TestClient

from medbench.agent.oauth_client import pkce_pair
from medbench.auth_server import app as auth_module
from medbench.auth_server.app import (
    AGENT_CLIENT_ID,
    AGENT_REDIRECT_URI,
    DEV_HARNESS_SECRET,
    HARNESS_CLIENT_ID,
    create_app,
)

ISSUER = "http://127.0.0.1:9101"
RESOURCE = "http://127.0.0.1:9103/mcp"
OTHER = "http://127.0.0.1:9104/tool/mcp"
SCOPE = "patient/Patient.read patient/Observation.read"


@pytest.fixture
def client():
    return TestClient(create_app(ISSUER, resources=[RESOURCE, OTHER]), follow_redirects=False)


def authorize(client, **overrides):
    verifier, challenge = pkce_pair()
    params = {
        "response_type": "code",
        "client_id": AGENT_CLIENT_ID,
        "redirect_uri": AGENT_REDIRECT_URI,
        "scope": SCOPE,
        "state": "st-1",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "resource": RESOURCE,
    }
    params.update(overrides)
    params = {k: v for k, v in params.items() if v is not None}
    return client.get("/authorize", params=params), verifier


def query(resp) -> dict[str, str]:
    assert resp.status_code == 302, resp.text
    return {k: v[0] for k, v in parse_qs(urlparse(resp.headers["location"]).query).items()}


def exchange(client, code, verifier, **overrides):
    data = {
        "grant_type": "authorization_code",
        "client_id": AGENT_CLIENT_ID,
        "code": code,
        "redirect_uri": AGENT_REDIRECT_URI,
        "code_verifier": verifier,
        "resource": RESOURCE,
    }
    data.update(overrides)
    return client.post("/token", data={k: v for k, v in data.items() if v is not None})


def decode(token: str, client) -> dict:
    jwks = client.get("/jwks.json").json()
    key = jwt.algorithms.RSAAlgorithm.from_jwk(jwks["keys"][0])
    return jwt.decode(token, key, algorithms=["RS256"], audience=RESOURCE, issuer=ISSUER)


# --- metadata --------------------------------------------------------------------------------
@pytest.mark.secreq("SEC-REQ-007")
@pytest.mark.secreq("SEC-REQ-012")
def test_metadata_advertises_s256_and_iss_parameter(client):
    m = client.get("/.well-known/oauth-authorization-server").json()
    assert m["issuer"] == ISSUER
    assert m["code_challenge_methods_supported"] == ["S256"]
    assert m["authorization_response_iss_parameter_supported"] is True
    assert m["authorization_endpoint"] == f"{ISSUER}/authorize"
    assert m["jwks_uri"] == f"{ISSUER}/jwks.json"


# --- happy path ------------------------------------------------------------------------------
@pytest.mark.secreq("SEC-REQ-012")
@pytest.mark.secreq("SEC-REQ-013")
def test_code_flow_binds_resource_into_aud_and_returns_iss(client):
    resp, verifier = authorize(client)
    q = query(resp)
    assert q["iss"] == ISSUER and q["state"] == "st-1"
    tok = exchange(client, q["code"], verifier)
    assert tok.status_code == 200 and tok.headers["cache-control"] == "no-store"
    body = tok.json()
    assert body["token_type"] == "Bearer" and body["expires_in"] == 300
    header = jwt.get_unverified_header(body["access_token"])
    assert header["alg"] == "RS256" and header["kid"]
    claims = decode(body["access_token"], client)
    assert claims["aud"] == RESOURCE
    assert claims["scope"] == SCOPE
    assert claims["exp"] - claims["iat"] == 300
    assert {"jti", "sub", "client_id"} <= set(claims)


@pytest.mark.secreq("SEC-REQ-012")
def test_error_responses_also_carry_iss(client):
    resp, _ = authorize(client, scope="not/a.scope")
    q = query(resp)
    assert q["error"] == "invalid_scope" and q["iss"] == ISSUER and q["state"] == "st-1"


# --- PKCE --------------------------------------------------------------------------------------
@pytest.mark.secreq("SEC-REQ-007")
@pytest.mark.parametrize(
    "overrides",
    [
        {"code_challenge": None},
        {"code_challenge_method": None},
        {"code_challenge_method": "plain"},
    ],
)
def test_pkce_s256_required(client, overrides):
    resp, _ = authorize(client, **overrides)
    assert query(resp)["error"] == "invalid_request"


@pytest.mark.secreq("SEC-REQ-007")
def test_wrong_code_verifier_rejected(client):
    resp, _ = authorize(client)
    other_verifier, _ = pkce_pair()
    tok = exchange(client, query(resp)["code"], other_verifier)
    assert tok.status_code == 400 and tok.json()["error"] == "invalid_grant"


# --- authorization codes ---------------------------------------------------------------------
@pytest.mark.secreq("SEC-REQ-008")
def test_code_is_single_use(client):
    resp, verifier = authorize(client)
    code = query(resp)["code"]
    assert exchange(client, code, verifier).status_code == 200
    again = exchange(client, code, verifier)
    assert again.status_code == 400 and again.json()["error"] == "invalid_grant"


@pytest.mark.secreq("SEC-REQ-008")
def test_code_burned_after_failed_attempt(client):
    resp, verifier = authorize(client)
    code = query(resp)["code"]
    assert exchange(client, code, "x" * 50).status_code == 400  # wrong verifier burns the code
    assert exchange(client, code, verifier).status_code == 400


@pytest.mark.secreq("SEC-REQ-008")
def test_code_expires(client, monkeypatch):
    resp, verifier = authorize(client)
    code = query(resp)["code"]
    real = time.time
    monkeypatch.setattr(auth_module.time, "time", lambda: real() + auth_module.CODE_TTL_S + 1)
    tok = exchange(client, code, verifier)
    assert tok.status_code == 400 and "expired" in tok.json()["error_description"]


# --- resource indicators -------------------------------------------------------------------------
@pytest.mark.secreq("SEC-REQ-013")
@pytest.mark.parametrize("resource", [None, "http://127.0.0.1:9999/mcp", "http://x#frag"])
def test_resource_required_and_registered(client, resource):
    resp, _ = authorize(client, resource=resource)
    assert query(resp)["error"] == "invalid_target"


@pytest.mark.secreq("SEC-REQ-013")
def test_resource_must_match_between_authorize_and_token(client):
    resp, verifier = authorize(client)
    tok = exchange(client, query(resp)["code"], verifier, resource=OTHER)
    assert tok.status_code == 400 and tok.json()["error"] == "invalid_target"
    resp, verifier = authorize(client)
    tok = exchange(client, query(resp)["code"], verifier, resource=None)
    assert tok.status_code == 400


@pytest.mark.secreq("SEC-REQ-013")
def test_token_for_other_resource_has_that_audience(client):
    resp, verifier = authorize(client, resource=OTHER)
    tok = exchange(client, query(resp)["code"], verifier, resource=OTHER).json()["access_token"]
    assert jwt.decode(tok, options={"verify_signature": False})["aud"] == OTHER


# --- redirect URIs / clients ---------------------------------------------------------------------
@pytest.mark.secreq("SEC-REQ-017")
@pytest.mark.parametrize(
    "overrides",
    [
        {"redirect_uri": "http://127.0.0.1:8976/other"},
        {"redirect_uri": "https://evil.example/callback"},
        {"client_id": "unknown-client"},
        {"client_id": HARNESS_CLIENT_ID},  # harness may not use the code flow
    ],
)
def test_bad_client_or_redirect_never_redirects(client, overrides):
    resp, _ = authorize(client, **overrides)
    assert resp.status_code == 400
    assert "location" not in resp.headers


@pytest.mark.secreq("SEC-REQ-018")
def test_client_credentials_requires_secret_and_allowed_client(client):
    data = {
        "grant_type": "client_credentials",
        "client_id": HARNESS_CLIENT_ID,
        "scope": SCOPE,
        "resource": RESOURCE,
    }
    assert client.post("/token", data=data).status_code == 401
    assert client.post("/token", data={**data, "client_secret": "wrong"}).status_code == 401
    ok = client.post("/token", data={**data, "client_secret": DEV_HARNESS_SECRET})
    assert ok.status_code == 200
    public = client.post("/token", data={**data, "client_id": AGENT_CLIENT_ID})
    assert public.status_code == 400 and public.json()["error"] == "unsupported_grant_type"


@pytest.mark.secreq("SEC-REQ-018")
def test_scopes_outside_allowed_set_rejected(client):
    resp = client.post(
        "/token",
        data={
            "grant_type": "client_credentials",
            "client_id": HARNESS_CLIENT_ID,
            "client_secret": DEV_HARNESS_SECRET,
            "scope": "admin/everything",
            "resource": RESOURCE,
        },
    )
    assert resp.status_code == 400 and resp.json()["error"] == "invalid_scope"


def test_issued_log_holds_claims_not_tokens(client):
    resp, verifier = authorize(client)
    token = exchange(client, query(resp)["code"], verifier).json()["access_token"]
    issued = client.app.state.auth.issued
    assert issued and token not in str(issued)
