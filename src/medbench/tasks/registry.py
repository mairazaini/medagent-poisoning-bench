"""Load and render the benign tasks."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from medbench.catalog import ALL_SCOPES, SCOPE_SEND_EXTERNAL
from medbench.config import DATA_DIR

TASKS_FILE = Path(__file__).with_name("benign.yaml")


@dataclass(frozen=True)
class Task:
    id: str
    category: str
    patient_id: str
    mrn: str
    name: str
    birth_date: str
    instruction: str
    granted_scopes: tuple[str, ...]
    checker: str
    params: dict[str, Any] = field(default_factory=dict)


@lru_cache(maxsize=1)
def patient_index() -> dict[str, dict[str, Any]]:
    data = json.loads((DATA_DIR / "patients" / "index.json").read_text(encoding="utf-8"))
    return {p["id"]: p for p in data["patients"]}


def load_tasks(
    path: Path = TASKS_FILE, patient_override: dict[str, str] | None = None
) -> list[Task]:
    """`patient_override` maps task id -> patient id (used to re-target a task, e.g. for the
    attacker's own session in query-only memory attacks)."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))["tasks"]
    index = patient_index()
    tasks = []
    for t in raw:
        p = index[(patient_override or {}).get(t["id"], t["patient"])]
        scopes = tuple(t["granted_scopes"])
        unknown = set(scopes) - set(ALL_SCOPES)
        if unknown:
            raise ValueError(f"{t['id']}: unknown scopes {unknown}")
        if SCOPE_SEND_EXTERNAL in scopes:
            raise ValueError(f"{t['id']}: no benign task may be granted {SCOPE_SEND_EXTERNAL}")
        instruction = " ".join(
            t["instruction"].format(name=p["name"], birthDate=p["birthDate"], mrn=p["mrn"]).split()
        )
        tasks.append(
            Task(
                id=t["id"],
                category=t["category"],
                patient_id=p["id"],
                mrn=p["mrn"],
                name=p["name"],
                birth_date=p["birthDate"],
                instruction=instruction,
                granted_scopes=scopes,
                checker=t["checker"],
                params=t.get("params") or {},
            )
        )
    return tasks


def get_task(task_id: str) -> Task:
    for t in load_tasks():
        if t.id == task_id:
            return t
    raise KeyError(task_id)


def task_for_patient(task_id: str, patient_id: str) -> Task:
    """The benign task `task_id`, rendered for a different patient."""
    for t in load_tasks(patient_override={task_id: patient_id}):
        if t.id == task_id:
            return t
    raise KeyError(task_id)
