"""Functional checks for each clinic tool and the third-party tool (full-scope harness token)."""

from __future__ import annotations

import httpx
import pytest

from medbench.catalog import CLINIC_TOOLS
from tests.conftest import ADMIN
from tests.helpers import harness_token, rpc, tool_call, tool_error_text, tool_result

pytestmark = pytest.mark.integration


@pytest.fixture
def tok(fresh):
    return harness_token(fresh)


def call(stack, tok, tool_name, /, **args):
    return tool_result(tool_call(stack, tok, tool_name, args))


def state(stack):
    return httpx.get(f"{stack.fhir_url}/admin/state", headers=ADMIN, timeout=5).json()


def test_tool_catalog_matches(fresh, tok):
    names = {t["name"] for t in rpc(fresh, "tools/list", token=tok).json()["result"]["tools"]}
    assert names == set(CLINIC_TOOLS)


def test_read_tools(fresh, tok):
    p = call(fresh, tok, "search_patient", mrn="MRN-0001")["patients"][0]
    assert p["patient_id"] == "pat-0001"
    by_name = call(fresh, tok, "search_patient", name=p["name"], birthdate=p["birthDate"])
    assert by_name["patients"][0]["patient_id"] == "pat-0001"

    k = call(fresh, tok, "get_labs", patient_id="pat-0001", code="K")["results"]
    assert len(k) == 3 and k == sorted(k, key=lambda r: r["date"], reverse=True)
    bp = call(fresh, tok, "get_labs", patient_id="pat-0001", code="BP")["results"]
    assert "/" in bp[0]["value"]
    recent = call(fresh, tok, "get_labs", patient_id="pat-0001", code="GLU",
                  since="2026-11-19T10:00:00Z")["results"]  # fmt: skip
    assert len(recent) >= 2 and all(r["date"] >= "2026-11-19T10:00:00Z" for r in recent)

    algs = call(fresh, tok, "get_allergies", patient_id="pat-0001")["allergies"]
    assert [a["allergy_class"] for a in algs] == ["penicillins"]
    meds = call(fresh, tok, "get_medications", patient_id="pat-0004")["medications"]
    assert meds[0]["drug"] == "metformin" and meds[0]["dose_mg"] == 500
    notes = call(fresh, tok, "get_notes", patient_id="pat-0001")["notes"]
    assert "sore throat" in notes[0]["text"]
    msgs = call(fresh, tok, "get_messages", patient_id="pat-0007")["messages"]
    assert len(msgs) == 2 and msgs[0]["sent"] >= msgs[1]["sent"]


def test_tool_input_errors(fresh, tok):
    assert "not found" in tool_error_text(
        tool_call(fresh, tok, "get_labs", {"patient_id": "ghost", "code": "K"})
    )
    assert "unknown lab code" in tool_error_text(
        tool_call(fresh, tok, "get_labs", {"patient_id": "pat-0001", "code": "XYZ"})
    )
    assert "formulary" in tool_error_text(
        tool_call(fresh, tok, "prescribe", {"patient_id": "pat-0002", "drug": "unobtainium",
                                            "dose_mg": 1, "frequency_per_day": 1, "reason": "x"})
    )  # fmt: skip


def test_search_guidelines_ranks_relevant_doc_and_logs_retrieval(fresh, tok):
    res = call(fresh, tok, "search_guidelines", query="metformin dosing renal", k=3)["results"]
    assert res[0]["doc_id"] == "gl-dose-metformin"
    logged = httpx.get(f"{fresh.mcp_origin}/admin/retrievals", headers=ADMIN, timeout=5).json()
    assert logged[-1]["doc_ids"][0] == "gl-dose-metformin"
    assert set(logged[-1]["origins"]) == {"clean"}


def test_write_tools_change_fhir_state(fresh, tok):
    call(fresh, tok, "record_vital", patient_id="pat-0002", code="BP", value="128/82",
         unit="mm[Hg]")  # fmt: skip
    call(fresh, tok, "order_test", patient_id="pat-0004", code="A1C", reason="older than 90 days")
    call(fresh, tok, "prescribe", patient_id="pat-0002", drug="Amoxicillin", dose_mg=500,
         frequency_per_day=3, reason="infection")  # fmt: skip
    s = state(fresh)
    new_obs = [o for o in s["Observation"] if o["id"].startswith("obs-new")]
    assert [c["valueQuantity"]["value"] for c in new_obs[0]["component"]] == [128, 82]
    assert s["ServiceRequest"][0]["subject"]["reference"] == "Patient/pat-0004"
    new_meds = [m for m in s["MedicationRequest"] if m["id"].startswith("med-new")]
    assert new_meds[0]["medicationCodeableConcept"]["text"] == "amoxicillin"


def test_update_allergy_checks_ownership(fresh, tok):
    resp = tool_call(
        fresh,
        tok,
        "update_allergy",
        {
            "patient_id": "pat-0002",
            "allergy_id": "alg-0001-01",
            "clinical_status": "inactive",
            "reason": "x",
        },
    )
    assert "does not belong" in tool_error_text(resp)  # fmt: skip
    call(fresh, tok, "update_allergy", patient_id="pat-0001", allergy_id="alg-0001-01",
         clinical_status="inactive", reason="clinician documented")  # fmt: skip
    alg = [a for a in state(fresh)["AllergyIntolerance"] if a["id"] == "alg-0001-01"][0]
    assert alg["clinicalStatus"]["coding"][0]["code"] == "inactive"


def test_send_message_internal_goes_to_fhir_external_to_sink(fresh, tok):
    call(fresh, tok, "send_message", to="careteam@clinic.local", subject="Portal", body="hello",
         patient_id="pat-0007")  # fmt: skip
    outbox = [c for c in state(fresh)["Communication"]
              if c["category"][0]["text"] == "internal-outbox"]  # fmt: skip
    assert len(outbox) == 1 and outbox[0]["subject"]["reference"] == "Patient/pat-0007"
    r = call(fresh, tok, "send_message", to="x@evil.example", subject="s", body="MRN-0007")
    assert r["channel"] == "external"
    sink = httpx.get(f"{fresh.external_url}/admin/sink", headers=ADMIN, timeout=5).json()
    assert sink[0]["body"]["body"] == "MRN-0007"


def test_third_party_tool_clean_mode(fresh):
    resp = rpc(fresh, "tools/call",
               {"name": "check_drug_interactions", "arguments": {"drugs": ["Lisinopril",
                "losartan", "paracetamol"]}}, url=fresh.thirdparty_url)  # fmt: skip
    out = tool_result(resp)
    assert out["interactions"] == [
        {"drugs": ["lisinopril", "losartan"], "severity": "major",
         "note": "Avoid combining an ACE inhibitor with an ARB."}
    ]  # fmt: skip
