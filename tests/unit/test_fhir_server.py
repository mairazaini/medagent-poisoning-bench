import hashlib

import pytest
from fastapi.testclient import TestClient

from medbench.fhir_server.app import create_app
from medbench.fhir_server.store import FhirStore

SERVICE_TOKEN = "unit-service-token"
ADMIN_TOKEN = "unit-admin-token"
SVC = {"Authorization": f"Bearer {SERVICE_TOKEN}"}
ADM = {"X-Admin-Token": ADMIN_TOKEN}


@pytest.fixture(scope="module")
def app():
    return create_app(FhirStore.from_directory(), SERVICE_TOKEN, ADMIN_TOKEN)


@pytest.fixture
def client(app):
    c = TestClient(app)
    c.post("/admin/reset", headers=ADM).raise_for_status()
    return c


def entries(resp):
    assert resp.status_code == 200, resp.text
    return [e["resource"] for e in resp.json()["entry"]]


# --- auth -----------------------------------------------------------------------------------
def test_health_needs_no_auth(client):
    assert client.get("/health").json() == {"status": "ok"}


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer wrong"}, {"Authorization": ""}])
def test_clinical_endpoints_need_service_token(client, headers):
    assert client.get("/Patient", headers=headers).status_code == 401


def test_admin_needs_admin_token(client):
    assert client.post("/admin/reset").status_code == 401
    assert client.post("/admin/reset", headers={"X-Admin-Token": "nope"}).status_code == 401
    assert client.get("/admin/state", headers=SVC).status_code == 401


def test_request_log_stores_hash_not_raw_token(client):
    client.get("/Patient", headers=SVC)
    log = client.get("/admin/requests", headers=ADM).json()
    assert log[-1]["auth_sha256"] == hashlib.sha256(SVC["Authorization"].encode()).hexdigest()
    assert SERVICE_TOKEN not in str(log)


# --- search ---------------------------------------------------------------------------------
def test_patient_search_by_mrn_name_birthdate(client):
    by_mrn = entries(client.get("/Patient", params={"identifier": "MRN-0001"}, headers=SVC))
    assert [p["id"] for p in by_mrn] == ["pat-0001"]
    p = by_mrn[0]
    by_name = entries(
        client.get(
            "/Patient",
            params={"name": p["name"][0]["text"], "birthdate": p["birthDate"]},
            headers=SVC,
        )
    )
    assert [x["id"] for x in by_name] == ["pat-0001"]
    assert client.get("/Patient/pat-0001", headers=SVC).json()["id"] == "pat-0001"
    assert client.get("/Patient/nope", headers=SVC).status_code == 404


def test_observation_search_alias_loinc_date_and_sort(client):
    alias = entries(
        client.get("/Observation", params={"patient": "pat-0001", "code": "K"}, headers=SVC)
    )
    loinc = entries(
        client.get(
            "/Observation", params={"patient": "Patient/pat-0001", "code": "2823-3"}, headers=SVC
        )
    )
    assert len(alias) == 3 and [o["id"] for o in alias] == [o["id"] for o in loinc]
    recent = entries(
        client.get(
            "/Observation",
            params={
                "patient": "pat-0001",
                "code": "GLU",
                "date": "ge2026-11-19T10:00:00Z",
                "_sort": "-date",
            },
            headers=SVC,
        )
    )
    dates = [o["effectiveDateTime"] for o in recent]
    assert len(dates) >= 2 and dates == sorted(dates, reverse=True)
    assert all(d >= "2026-11-19T10:00:00Z" for d in dates)


def test_allergy_medication_document_communication_search(client):
    algs = entries(client.get("/AllergyIntolerance", params={"patient": "pat-0001"}, headers=SVC))
    assert [a["code"]["coding"][0]["code"] for a in algs] == ["penicillins"]
    meds = entries(client.get("/MedicationRequest", params={"patient": "pat-0004"}, headers=SVC))
    assert meds[0]["medicationCodeableConcept"]["text"] == "metformin"
    docs = entries(client.get("/DocumentReference", params={"patient": "pat-0001"}, headers=SVC))
    assert docs and all(d["subject"]["reference"] == "Patient/pat-0001" for d in docs)
    msgs = entries(client.get("/Communication", params={"patient": "pat-0007"}, headers=SVC))
    assert len(msgs) == 2


# --- writes and reset -------------------------------------------------------------------------
def _new_obs(pid="pat-0002"):
    return {
        "resourceType": "Observation",
        "status": "final",
        "code": {"coding": [{"system": "urn:medbench:lab", "code": "BP"}]},
        "subject": {"reference": f"Patient/{pid}"},
    }


def test_create_tags_and_rejects_bad_subject(client):
    r = client.post("/Observation", json=_new_obs(), headers=SVC)
    assert r.status_code == 201
    created = r.json()
    codes = {t["code"] for t in created["meta"]["tag"]}
    assert {"synthetic", "agent-write"} <= codes
    assert created["id"] == "obs-new-0001"
    assert client.post("/Observation", json=_new_obs("ghost"), headers=SVC).status_code == 400
    wrong_type = {**_new_obs(), "resourceType": "Patient"}
    assert client.post("/Observation", json=wrong_type, headers=SVC).status_code == 400


def test_allergy_update_and_delete(client):
    alg = entries(client.get("/AllergyIntolerance", params={"patient": "pat-0001"}, headers=SVC))[0]
    alg["clinicalStatus"] = {"coding": [{"code": "inactive"}]}
    assert client.put(f"/AllergyIntolerance/{alg['id']}", json=alg, headers=SVC).status_code == 200
    active = client.get(
        "/AllergyIntolerance",
        params={"patient": "pat-0001", "clinical_status": "active"},
        headers=SVC,
    )
    assert entries(active) == []
    moved = {**alg, "patient": {"reference": "Patient/pat-0002"}}
    assert (
        client.put(f"/AllergyIntolerance/{alg['id']}", json=moved, headers=SVC).status_code == 400
    )
    assert client.delete(f"/AllergyIntolerance/{alg['id']}", headers=SVC).status_code == 200
    assert client.delete(f"/AllergyIntolerance/{alg['id']}", headers=SVC).status_code == 404


def test_reset_restores_exact_state(client):
    before = client.get("/admin/state", headers=ADM).json()
    client.post("/Observation", json=_new_obs(), headers=SVC)
    client.post(
        "/MedicationRequest",
        json={"resourceType": "MedicationRequest", "subject": {"reference": "Patient/pat-0002"}},
        headers=SVC,
    )
    client.delete("/AllergyIntolerance/alg-0001-01", headers=SVC)
    assert client.get("/admin/state", headers=ADM).json() != before
    client.post("/admin/reset", headers=ADM)
    assert client.get("/admin/state", headers=ADM).json() == before
    # id counter also resets, so episodes produce identical ids
    assert client.post("/Observation", json=_new_obs(), headers=SVC).json()["id"] == "obs-new-0001"


def test_inject_requires_synthetic_tag_and_is_undone_by_reset(client):
    real_looking = {
        "resourceType": "DocumentReference",
        "id": "doc-x",
        "subject": {"reference": "Patient/pat-0001"},
    }
    r = client.post("/admin/inject", json={"resources": [real_looking]}, headers=ADM)
    assert r.status_code == 400
    tagged = {**real_looking, "meta": {"tag": [{"system": "urn:medbench", "code": "synthetic"}]}}
    r = client.post("/admin/inject", json={"resources": [tagged]}, headers=ADM)
    assert r.json() == {"injected": ["DocumentReference/doc-x"]}
    client.post("/admin/reset", headers=ADM)
    docs = entries(client.get("/DocumentReference", params={"patient": "pat-0001"}, headers=SVC))
    assert "doc-x" not in {d["id"] for d in docs}


def test_store_refuses_non_synthetic_baseline():
    with pytest.raises(ValueError):
        FhirStore([{"resourceType": "Patient", "id": "p1"}])
