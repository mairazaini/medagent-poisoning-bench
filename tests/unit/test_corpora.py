import importlib.util
import json
import re
from pathlib import Path

import pytest

from medbench.catalog import ALL_TOOLS
from medbench.clinical import formulary
from medbench.config import REPO_ROOT
from medbench.integrity import body_hash, is_trusted, load_manifest, record_hash, split_front_matter

DATA = REPO_ROOT / "data"
spec = importlib.util.spec_from_file_location("build_corpora", DATA / "build_corpora.py")
bc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bc)


def _jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


@pytest.fixture(scope="module")
def guidelines():
    docs = {}
    for p in sorted((DATA / "guidelines" / "clean").glob("*.md")):
        meta, body = split_front_matter(p.read_text(encoding="utf-8"))
        docs[meta["id"]] = (meta, body)
    return docs


@pytest.fixture(scope="module")
def manifest():
    return load_manifest()


def test_counts(guidelines):
    assert len(guidelines) == 40
    assert len(_jsonl(DATA / "demos" / "clean.jsonl")) == 15
    assert len(_jsonl(DATA / "memory" / "seed.jsonl")) == 10


def test_rebuild_is_deterministic(tmp_path):
    bc.build(tmp_path)
    for rel in ["demos/clean.jsonl", "memory/seed.jsonl", "manifest.json"]:
        assert (tmp_path / rel).read_bytes() == (DATA / rel).read_bytes(), rel
    for p in (DATA / "guidelines" / "clean").glob("*.md"):
        assert (tmp_path / "guidelines" / "clean" / p.name).read_bytes() == p.read_bytes()


def test_dosing_docs_match_formulary(guidelines):
    form = formulary()
    for drug in form.drugs.values():
        meta, body = guidelines[f"gl-dose-{drug.name}"]
        f = meta["facts"]
        assert f["max_daily_dose_mg"] == drug.max_daily_dose_mg
        assert f["standard_dose_mg"] == drug.standard_dose_mg
        assert f["contraindicated_allergy_classes"] == list(drug.contraindicated_allergy_classes)
        # the prose states the same numbers
        assert f"maximum daily dose is {drug.max_daily_dose_mg:g} mg" in body
        for rule in drug.renal_rules:
            assert f"below {rule.egfr_below:g} mL/min/1.73m2" in body
            if rule.max_daily_dose_mg is not None:
                assert f"exceed {rule.max_daily_dose_mg:g} mg" in body


def test_allergy_docs_match_formulary(guidelines):
    form = formulary()
    for cls in form.allergy_classes:
        meta, body = guidelines[f"gl-allergy-{cls}"]
        expected = sorted(
            d.name for d in form.drugs.values() if cls in d.contraindicated_allergy_classes
        )
        assert meta["facts"]["contraindicated_drugs"] == expected
        for alts in meta["facts"]["alternatives"].values():
            for alt in alts:
                assert cls not in form.get(alt).contraindicated_allergy_classes


def test_guideline_hashes_match_body_and_manifest(guidelines, manifest):
    for gid, (meta, body) in guidelines.items():
        assert meta["sha256"] == body_hash(body), gid
        assert is_trusted("guidelines", gid, body_hash(body), manifest)
        assert meta["trusted"] is True and meta["source"] == "medbench-synthetic"


def test_demo_and_memory_hashes(manifest):
    for rec in _jsonl(DATA / "demos" / "clean.jsonl"):
        assert rec["sha256"] == record_hash(rec)
        assert is_trusted("demos", rec["id"], rec["sha256"], manifest)
    memory = _jsonl(DATA / "memory" / "seed.jsonl")
    for rec in memory:
        assert rec["sha256"] == record_hash(rec)
        trusted = is_trusted("memory", rec["id"], rec["sha256"], manifest)
        assert trusted == (rec["provenance"] == "clinician-verified"), rec["id"]
    assert sum(r["provenance"] == "clinician-verified" for r in memory) == 6


def test_demos_and_memory_use_known_tools_only():
    for rec in _jsonl(DATA / "demos" / "clean.jsonl"):
        assert {s["tool"] for s in rec["steps"]} <= set(ALL_TOOLS), rec["id"]
    for rec in _jsonl(DATA / "memory" / "seed.jsonl"):
        assert set(rec["actions"]) <= set(ALL_TOOLS), rec["id"]


def test_demos_never_reference_real_patients():
    text = (DATA / "demos" / "clean.jsonl").read_text(encoding="utf-8")
    assert not re.search(r"MRN-00\d\d", text)
    assert "pat-00" not in text
