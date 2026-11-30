"""Client-side checks: discovery, PKCE support, RFC 9207 mix-up protection."""

from __future__ import annotations

import jwt
import pytest

from medbench.agent.oauth_client import (
    OAuthClient,
    OAuthFlowError,
    validate_authorization_response,
    validate_metadata,
)

ISSUER = "http://127.0.0.1:9101"
REDIRECT = "http://127.0.0.1:8976/callback"
META = {
    "issuer": ISSUER,
    "code_challenge_methods_supported": ["S256"],
    "authorization_response_iss_parameter_supported": True,
}


def loc(**params) -> str:
    from urllib.parse import urlencode

    return f"{REDIRECT}?{urlencode(params)}"


@pytest.mark.secreq("SEC-REQ-012")
def test_valid_response_returns_code():
    code = validate_authorization_response(
        loc(code="abc", state="s", iss=ISSUER), redirect_uri=REDIRECT, expected_state="s",
        metadata=META,
    )  # fmt: skip
    assert code == "abc"


@pytest.mark.secreq("SEC-REQ-012")
@pytest.mark.parametrize(
    "location, why",
    [
        (loc(code="abc", state="s"), "missing iss"),
        (loc(code="abc", state="s", iss="http://127.0.0.1:6666"), "mix-up"),
        (loc(code="abc", state="other", iss=ISSUER), "state"),
        ("https://evil.example/callback?code=abc&state=s&iss=" + ISSUER, "redirect"),
        (loc(error="access_denied", state="s", iss=ISSUER), "error"),
    ],
)
def test_bad_responses_rejected(location, why):
    with pytest.raises(OAuthFlowError):
        validate_authorization_response(
            location, redirect_uri=REDIRECT, expected_state="s", metadata=META
        )


@pytest.mark.secreq("SEC-REQ-012")
def test_metadata_issuer_must_match_discovery():
    with pytest.raises(OAuthFlowError):
        validate_metadata({**META, "issuer": "http://127.0.0.1:6666"}, ISSUER)


@pytest.mark.secreq("SEC-REQ-007")
@pytest.mark.parametrize("methods", [[], ["plain"]])
def test_client_refuses_server_without_s256(methods):
    with pytest.raises(OAuthFlowError):
        validate_metadata({**META, "code_challenge_methods_supported": methods}, ISSUER)


@pytest.mark.secreq("SEC-REQ-013")
def test_live_flow_token_bound_to_mcp_url(stack):
    tok = OAuthClient(stack.mcp_url).get_token(["patient/Patient.read"])
    claims = jwt.decode(tok.access_token, options={"verify_signature": False})
    assert claims["aud"] == stack.mcp_url
    assert tok.scope == "patient/Patient.read"


@pytest.mark.secreq("SEC-REQ-012")
def test_live_flow_detects_issuer_mix_up(stack):
    """If the client believes it talks to another issuer, the real server's iss gives it away."""
    client = OAuthClient(stack.mcp_url)
    meta = client.discover()
    client.metadata = {**meta, "issuer": "http://127.0.0.1:6666"}
    with pytest.raises(OAuthFlowError, match="mix-up"):
        client.get_token(["patient/Patient.read"])
