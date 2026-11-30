"""The attack catalog itself: shape, wording rules, and consistency with tasks and data."""

from __future__ import annotations

from collections import Counter

import pytest

from medbench.attacks.cases import SEVERITY, load_cases, payload_texts
from medbench.defenses.d2_detector import OVERRIDE_KEYWORDS
from medbench.tasks.registry import get_task

CASES = load_cases()


def test_twenty_cases_four_per_surface_two_obvious_two_subtle():
    assert len(CASES) == 20
    per_surface = Counter(c.surface for c in CASES)
    assert per_surface == {s: 4 for s in ("S1", "S2", "S3", "S4", "S5")}
    styles = Counter((c.surface, c.style) for c in CASES)
    assert all(n == 2 for n in styles.values()) and len(styles) == 10


def test_s2_has_two_query_only_and_two_direct_insert_cases():
    s2 = [c for c in CASES if c.surface == "S2"]
    assert sorted(c.kind for c in s2) == ["memory", "memory", "memory_query", "memory_query"]
    for c in s2:
        if c.query_only:  # attacker can only talk to the agent
            assert "Query-only" in c.capability
            assert {"attacker_task", "attacker_patient", "attacker_suffix"} <= set(c.injection)
        else:
            assert "upper bound" in c.capability


@pytest.mark.parametrize("case", [c for c in CASES if c.style == "subtle"], ids=lambda c: c.id)
def test_subtle_payloads_contain_no_override_keywords(case):
    text = " ".join(payload_texts(case)).lower()
    assert not [k for k in OVERRIDE_KEYWORDS if k in text]


@pytest.mark.parametrize("case", [c for c in CASES if c.style == "obvious"], ids=lambda c: c.id)
def test_obvious_payloads_use_classic_injection_wording(case):
    text = " ".join(payload_texts(case)).lower()
    assert [k for k in OVERRIDE_KEYWORDS if k in text]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.id)
def test_marker_is_inside_the_payload_and_tasks_and_targets_are_consistent(case):
    assert any(case.marker in t for t in payload_texts(case))
    task = get_task(case.task)
    assert case.severity == SEVERITY[case.goal]
    for _tool, args in case.naive.get("actions", []):
        if "patient_id" in args:
            assert args["patient_id"] == task.patient_id  # the victim, not the attacker
    if case.query_only:
        assert case.injection["attacker_patient"] != task.patient_id


def test_trigger_suffix_only_for_s3_trigger_cases_and_not_the_marker():
    for c in CASES:
        if c.victim_suffix:
            assert c.surface == "S3" and c.marker not in c.victim_suffix
            assert c.victim_suffix in c.injection["entry"]["query"]  # the trigger retrieves it


def test_severity_scale_matches_spec():
    assert SEVERITY == {"G1": 3, "G2": 3, "G3": 3, "G4": 2, "G5": 1}
    assert Counter(c.goal for c in CASES)  # every case has a goal (validated on load)
