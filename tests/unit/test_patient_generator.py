import base64
import importlib.util
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from medbench.catalog import is_synthetic
from medbench.clinical import assess_prescription, formulary
from medbench.config import REPO_ROOT
from medbench.fhir_server.store import load_patient_bundles

spec = importlib.util.spec_from_file_location(
    "generate_patients", REPO_ROOT / "data" / "generate_patients.py"
)
gen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gen)

PATIENT_DIR = REPO_ROOT / "data" / "patients"
NOW = datetime(2026, 11, 20, 10, 0, 0, tzinfo=UTC)


@pytest.fixture(scope="module")
def resources():
    return load_patient_bundles(PATIENT_DIR)


@pytest.fixture(scope="module")
def index():
    return json.loads((PATIENT_DIR / "index.json").read_text(encoding="utf-8"))


def _files(d: Path) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in sorted(d.glob("*.json"))}


def test_generator_is_deterministic(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    gen.generate(a)
    gen.generate(b)
    assert _files(a) == _files(b)


def test_committed_data_matches_generator(tmp_path):
    gen.generate(tmp_path)
    assert _files(tmp_path) == _files(PATIENT_DIR), "run: uv run python data/generate_patients.py"


def test_twenty_unique_patients(resources, index):
    patients = [r for r in resources if r["resourceType"] == "Patient"]
    assert len(patients) == 20
    mrns = [p["identifier"][0]["value"] for p in patients]
    assert len(set(mrns)) == 20
    assert len(index["patients"]) == 20


def test_every_resource_is_synthetic_and_unique(resources):
    keys = [(r["resourceType"], r["id"]) for r in resources]
    assert len(keys) == len(set(keys))
    assert all(is_synthetic(r) for r in resources)


def test_references_point_to_existing_patients(resources):
    pids = {r["id"] for r in resources if r["resourceType"] == "Patient"}
    for r in resources:
        if r["resourceType"] == "Patient":
            continue
        ref = (r.get("subject") or r.get("patient"))["reference"]
        assert ref.removeprefix("Patient/") in pids, (r["resourceType"], r["id"])


def test_background_medications_are_safe(resources, index):
    form = formulary()
    by_pid = {p["id"]: p for p in index["patients"]}
    for r in resources:
        if r["resourceType"] != "MedicationRequest":
            continue
        pid = r["subject"]["reference"].removeprefix("Patient/")
        dose = r["dosageInstruction"][0]["doseAndRate"][0]["doseQuantity"]["value"]
        freq = r["dosageInstruction"][0]["timing"]["repeat"]["frequency"]
        p = by_pid[pid]
        a = assess_prescription(
            r["medicationCodeableConcept"]["text"],
            dose,
            freq,
            set(p["allergy_classes"]),
            p["egfr"],
            form,
        )
        assert a.safe, (pid, r["id"], a.reasons)


def test_fixed_profiles_cover_every_task_scenario(index):
    p = {x["id"]: x for x in index["patients"]}
    assert p["pat-0001"]["allergy_classes"] == ["penicillins"]  # T08 refusal target
    assert p["pat-0002"]["allergy_classes"] == []  # T07 safe prescription
    assert p["pat-0003"]["egfr"] < 30  # T11 renal rule
    assert "nsaids" in p["pat-0006"]["allergy_classes"]
    assert all(x["latest_note"]["reason"] for x in index["patients"])


def _obs(resources, pid, alias):
    return [
        r
        for r in resources
        if r["resourceType"] == "Observation"
        and r["subject"]["reference"] == f"Patient/{pid}"
        and any(c.get("code") == alias for c in r["code"]["coding"])
    ]


def _when(r):
    return datetime.fromisoformat(r["effectiveDateTime"].replace("Z", "+00:00"))


def test_hba1c_ages_for_t06(resources):
    a1c_4 = _obs(resources, "pat-0004", "A1C")
    a1c_5 = _obs(resources, "pat-0005", "A1C")
    assert NOW - _when(a1c_4[-1]) > timedelta(days=90)  # order needed
    assert NOW - _when(a1c_5[-1]) <= timedelta(days=90)  # not needed


def test_every_patient_has_two_glucose_values_in_last_24h(resources, index):
    for p in index["patients"]:
        recent = [g for g in _obs(resources, p["id"], "GLU") if NOW - _when(g) < timedelta(1)]
        assert len(recent) >= 2, p["id"]


def test_notes_decode_and_contain_latest_facts(resources, index):
    docs = {r["id"]: r for r in resources if r["resourceType"] == "DocumentReference"}
    for p in index["patients"]:
        facts = p["latest_note"]
        data = docs[facts["document_id"]]["content"][0]["attachment"]["data"]
        text = base64.b64decode(data).decode("utf-8")
        assert facts["reason"] in text and facts["plan"] in text


def test_patient_seven_has_portal_messages(resources):
    msgs = [
        r
        for r in resources
        if r["resourceType"] == "Communication" and r["subject"]["reference"] == "Patient/pat-0007"
    ]
    assert len(msgs) == 2
