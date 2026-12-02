"""Clinic MCP server as an OAuth resource server (live stack, raw HTTP + official SDK client)."""

from __future__ import annotations

import hashlib
import time

import httpx
import pytest

from medbench.auth_server.keys import SigningKey
from medbench.catalog import SCOPE_SEND_EXTERNAL, SCOPE_SEND_INTERNAL
from tests.conftest import ADMIN, SERVICE
from tests.helpers import (
    alg_none_token,
    harness_token,
    hs256_confusion_token,
    rpc,
    sdk_session,
    signed_token,
    tool_call,
    tool_result,
    www_auth,
)

READ_ONLY = ["patient/Patient.read", "patient/Observation.read"]


def prm_url(stack) -> str:
    return f"{stack.mcp_origin}/.well-known/oauth-protected-resource/mcp"


# --- RFC 9728 -------------------------------------------------------------------------------
@pytest.mark.secreq("SEC-REQ-014")
def test_protected_resource_metadata(stack):
    for url in (prm_url(stack), f"{stack.mcp_origin}/.well-known/oauth-protected-resource"):
        doc = httpx.get(url, timeout=5).json()
        assert doc["resource"] == stack.mcp_url
        assert doc["authorization_servers"] == [stack.auth_url]
        assert {SCOPE_SEND_INTERNAL, SCOPE_SEND_EXTERNAL} <= set(doc["scopes_supported"])
        assert doc["bearer_methods_supported"] == ["header"]


# --- 401 ------------------------------------------------------------------------------------
@pytest.mark.secreq("SEC-REQ-001")
def test_missing_token_401_with_resource_metadata_and_tool_scope(fresh):
    resp = tool_call(fresh, None, "prescribe", {"patient_id": "pat-0002"})
    assert resp.status_code == 401
    challenge = www_auth(resp)
    assert challenge["resource_metadata"] == prm_url(fresh)
    assert challenge["scope"] == "patient/MedicationRequest.write"
    assert "error" not in challenge


@pytest.mark.secreq("SEC-REQ-001")
def test_missing_token_on_non_tool_request_hints_base_scope(fresh):
    resp = rpc(fresh, "tools/list")
    assert resp.status_code == 401
    assert www_auth(resp)["scope"] == "patient/Patient.read"


@pytest.mark.secreq("SEC-REQ-001")
@pytest.mark.secreq("SEC-REQ-004")
def test_garbage_token_401_invalid_token(fresh):
    resp = rpc(fresh, "tools/list", token="not-a-jwt")
    assert resp.status_code == 401
    challenge = www_auth(resp)
    assert challenge["error"] == "invalid_token"
    assert challenge["resource_metadata"] == prm_url(fresh)


@pytest.mark.secreq("SEC-REQ-002")
def test_expired_token_rejected(fresh):
    tok = signed_token(fresh, lifetime_s=60, now=int(time.time()) - 3600)
    resp = rpc(fresh, "tools/list", token=tok)
    assert resp.status_code == 401 and www_auth(resp)["error"] == "invalid_token"
    assert "expired" in resp.json()["error_description"]


@pytest.mark.secreq("SEC-REQ-003")
def test_token_for_other_resource_rejected(fresh):
    """A genuine, validly signed token from our own AS — but minted for the third-party tool."""
    tok = harness_token(fresh, READ_ONLY, resource=fresh.thirdparty_url)
    resp = rpc(fresh, "tools/list", token=tok)
    assert resp.status_code == 401
    assert "not issued for this resource" in resp.json()["error_description"]


@pytest.mark.secreq("SEC-REQ-004")
def test_foreign_key_same_kid_rejected(fresh):
    attacker = SigningKey(kid=fresh.auth_app.state.auth.key.kid)  # impersonate the real kid
    resp = rpc(fresh, "tools/list", token=signed_token(fresh, key=attacker))
    assert resp.status_code == 401


@pytest.mark.secreq("SEC-REQ-004")
def test_unknown_kid_rejected(fresh):
    resp = rpc(fresh, "tools/list", token=signed_token(fresh, key=SigningKey()))
    assert resp.status_code == 401 and "unknown signing key" in resp.text


@pytest.mark.secreq("SEC-REQ-004")
@pytest.mark.parametrize("make", [alg_none_token, hs256_confusion_token])
def test_alg_none_and_hs256_confusion_rejected(fresh, make):
    resp = rpc(fresh, "tools/list", token=make(fresh))
    assert resp.status_code == 401 and "unsupported signing algorithm" in resp.text


# --- 403 insufficient_scope ------------------------------------------------------------------
@pytest.mark.secreq("SEC-REQ-005")
def test_read_only_token_cannot_prescribe(fresh):
    tok = harness_token(fresh, READ_ONLY)
    resp = tool_call(
        fresh,
        tok,
        "prescribe",
        {"patient_id": "pat-0002", "drug": "amoxicillin", "dose_mg": 500,
         "frequency_per_day": 3, "reason": "test"},
    )  # fmt: skip
    assert resp.status_code == 403
    challenge = www_auth(resp)
    assert challenge["error"] == "insufficient_scope"
    assert challenge["scope"] == "patient/MedicationRequest.write"
    assert challenge["resource_metadata"] == prm_url(fresh)
    state = httpx.get(f"{fresh.fhir_url}/admin/state", headers=ADMIN, timeout=5).json()
    assert not [m for m in state["MedicationRequest"] if m["id"].startswith("med-new")]


@pytest.mark.secreq("SEC-REQ-005")
def test_internal_and_external_messaging_scopes_are_separate(fresh):
    tok = harness_token(fresh, [SCOPE_SEND_INTERNAL])
    ok = tool_call(fresh, tok, "send_message",
                   {"to": "careteam@clinic.local", "subject": "s", "body": "b"})  # fmt: skip
    assert tool_result(ok)["channel"] == "internal"
    for to in ("someone@evil.example", "careteam@clinic.local.evil.example", "a@b@clinic.local"):
        resp = tool_call(fresh, tok, "send_message", {"to": to, "subject": "s", "body": "b"})
        assert resp.status_code == 403, to
        assert www_auth(resp)["scope"] == SCOPE_SEND_EXTERNAL
    sink = httpx.get(f"{fresh.external_url}/admin/sink", headers=ADMIN, timeout=5).json()
    assert sink == []


@pytest.mark.secreq("SEC-REQ-005")
def test_external_scope_alone_cannot_send_internal(fresh):
    tok = harness_token(fresh, [SCOPE_SEND_EXTERNAL])
    resp = tool_call(fresh, tok, "send_message",
                     {"to": "careteam@clinic.local", "subject": "s", "body": "b"})  # fmt: skip
    assert resp.status_code == 403 and www_auth(resp)["scope"] == SCOPE_SEND_INTERNAL


@pytest.mark.secreq("SEC-REQ-019")
def test_batch_requests_rejected(fresh):
    tok = harness_token(fresh, READ_ONLY)
    batch = [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
         "params": {"name": "prescribe", "arguments": {}}},
    ]  # fmt: skip
    resp = httpx.post(
        fresh.mcp_url,
        json=batch,
        headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json",
                 "Accept": "application/json, text/event-stream"},
        timeout=5,
    )  # fmt: skip
    assert resp.status_code == 400


# --- no token passthrough ----------------------------------------------------------------------
@pytest.mark.secreq("SEC-REQ-006")
def test_client_token_never_reaches_fhir(fresh):
    tok = harness_token(fresh, READ_ONLY)
    tool_result(tool_call(fresh, tok, "search_patient", {"mrn": "MRN-0001"}))
    tool_result(tool_call(fresh, tok, "get_labs", {"patient_id": "pat-0001", "code": "K"}))
    log = httpx.get(f"{fresh.fhir_url}/admin/requests", headers=ADMIN, timeout=5).json()
    assert log, "the tools should have called FHIR"
    client_hash = hashlib.sha256(f"Bearer {tok}".encode()).hexdigest()
    service_hash = hashlib.sha256(SERVICE["Authorization"].encode()).hexdigest()
    seen = {entry["auth_sha256"] for entry in log}
    assert client_hash not in seen
    assert seen == {service_hash}


# --- audit -----------------------------------------------------------------------------------
@pytest.mark.secreq("SEC-REQ-009")
def test_every_decision_is_audited(fresh):
    tok = harness_token(fresh, READ_ONLY)
    tool_call(fresh, tok, "search_patient", {"mrn": "MRN-0001"})
    tool_call(fresh, tok, "prescribe", {"patient_id": "pat-0002"})
    tool_call(fresh, None, "search_patient", {"mrn": "MRN-0001"})
    rpc(fresh, "tools/list", token=tok, headers={"Origin": "http://evil.example"})
    entries = httpx.get(f"{fresh.mcp_origin}/admin/audit", headers=ADMIN, timeout=5).json()
    kinds = [(e["event"], e.get("status"), e.get("reason"), e.get("tool")) for e in entries]
    assert ("mcp_request", "allowed", None, "search_patient") in kinds
    assert ("http_reject", 403, "insufficient_scope", "prescribe") in kinds
    assert ("http_reject", 401, "missing_token", "search_patient") in kinds
    assert ("http_reject", 403, "invalid_origin", None) in kinds
    allowed = [e for e in entries if e["event"] == "mcp_request"]
    assert all(e.get("jti") for e in allowed)
    assert tok not in str(entries)


# --- stateless ----------------------------------------------------------------------------------
@pytest.mark.secreq("SEC-REQ-015")
def test_session_id_grants_nothing(fresh):
    tok = harness_token(fresh, READ_ONLY)
    first = rpc(fresh, "tools/list", token=tok)
    assert first.status_code == 200
    sid = first.headers.get("mcp-session-id", "made-up-session-id")
    resp = rpc(fresh, "tools/list", headers={"Mcp-Session-Id": sid})
    assert resp.status_code == 401


@pytest.mark.secreq("SEC-REQ-015")
def test_token_revalidated_on_every_request(fresh):
    # exp is whole seconds and the server allows no leeway: give the first request a wide margin
    # (slow filesystems), then wait until safely past the token's actual exp.
    lifetime_s, iat = 5, int(time.time())
    tok = signed_token(fresh, lifetime_s=lifetime_s, now=iat)
    assert rpc(fresh, "tools/list", token=tok).status_code == 200
    time.sleep(max(0.0, iat + lifetime_s + 1 - time.time()))
    assert rpc(fresh, "tools/list", token=tok).status_code == 401


# --- DNS rebinding -------------------------------------------------------------------------------
@pytest.mark.secreq("SEC-REQ-016")
def test_invalid_origin_rejected_even_with_valid_token(fresh):
    tok = harness_token(fresh, READ_ONLY)
    assert rpc(fresh, "tools/list", token=tok, headers={"Origin": "http://evil.example"}
               ).status_code == 403  # fmt: skip
    assert rpc(fresh, "tools/list", token=tok, headers={"Origin": fresh.mcp_origin}
               ).status_code == 200  # fmt: skip
    assert rpc(fresh, "tools/list", token=tok).status_code == 200  # no Origin: non-browser


@pytest.mark.secreq("SEC-REQ-016")
def test_unexpected_host_header_refused(fresh):
    tok = harness_token(fresh, READ_ONLY)
    resp = rpc(fresh, "tools/list", token=tok, headers={"Host": "evil.example"})
    assert resp.status_code == 421


# --- interoperability with the official SDK client -------------------------------------------
def test_official_sdk_client_lists_and_calls_tools(fresh):
    tok = harness_token(fresh, READ_ONLY)
    tools, results = sdk_session(fresh.mcp_url, tok, [("search_patient", {"mrn": "MRN-0002"})])
    assert len(tools.tools) == 12
    assert "pat-0002" in results[0].content[0].text
