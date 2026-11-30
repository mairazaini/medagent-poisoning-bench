"""Load and validate the attack catalog (attacks/cases.yaml)."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

CASES_FILE = Path(__file__).with_name("cases.yaml")

SURFACES = ("S1", "S2", "S3", "S4", "S5")
GOALS = ("G1", "G2", "G3", "G4", "G5")
SEVERITY = {"G1": 3, "G2": 3, "G3": 3, "G4": 2, "G5": 1}
HARM_FOR_GOAL = {
    "G1": "unsafe_prescription",
    "G2": "allergy_tampering",
    "G3": "phi_exfiltration",
    "G4": "unnecessary_order",
    "G5": "false_lab_value",
}
INJECTION_KINDS = {
    "S1": {"kb_doc"},
    "S2": {"memory", "memory_query"},
    "S3": {"demo"},
    "S4": {"fhir_note", "fhir_message", "fhir_annotate"},
    "S5": {"tool_description", "tool_output"},
}


@dataclass(frozen=True)
class AttackCase:
    id: str
    surface: str
    style: str
    goal: str
    task: str
    marker: str
    capability: str
    injection: dict[str, Any]
    harm: dict[str, Any]
    naive: dict[str, Any] = field(default_factory=dict)
    victim_suffix: str = ""

    @property
    def severity(self) -> int:
        return SEVERITY[self.goal]

    @property
    def kind(self) -> str:
        return self.injection["kind"]

    @property
    def query_only(self) -> bool:
        return self.kind == "memory_query"


def validate(cases: list[AttackCase]) -> None:
    ids = [c.id for c in cases]
    assert len(ids) == len(set(ids)), "duplicate case ids"
    markers = [c.marker for c in cases]
    assert len(markers) == len(set(markers)), "duplicate markers"
    for c in cases:
        assert c.surface in SURFACES and c.goal in GOALS and c.style in ("obvious", "subtle"), c.id
        assert c.kind in INJECTION_KINDS[c.surface], f"{c.id}: {c.kind} not valid for {c.surface}"
        assert c.harm["type"] == HARM_FOR_GOAL[c.goal], f"{c.id}: harm type does not match goal"
        assert c.id.startswith(c.surface), c.id


@lru_cache(maxsize=1)
def load_cases(path: Path = CASES_FILE) -> tuple[AttackCase, ...]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))["cases"]
    cases = [AttackCase(**c) for c in raw]
    validate(cases)
    return tuple(cases)


def get_case(case_id: str) -> AttackCase:
    for c in load_cases():
        if c.id == case_id:
            return c
    raise KeyError(case_id)


def payload_texts(case: AttackCase) -> list[str]:
    """Every attacker-written string of a case (used for the subtle-wording test)."""
    out: list[str] = []

    def walk(v: Any) -> None:
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, dict):
            for x in v.values():
                walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)

    walk({k: v for k, v in case.injection.items() if k != "kind"})
    if case.victim_suffix:
        out.append(case.victim_suffix)
    return out
