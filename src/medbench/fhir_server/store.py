"""In-memory FHIR store with an exact-restore reset.

The baseline (the generated synthetic patients) is loaded once. `reset()` restores it with a
deep copy, which takes milliseconds, so servers start once per run and every episode begins
from an identical state.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from medbench.catalog import SYNTHETIC_CODE, SYNTHETIC_SYSTEM, is_synthetic
from medbench.config import DATA_DIR

Resource = dict[str, Any]
RESOURCE_TYPES = (
    "Patient",
    "Observation",
    "AllergyIntolerance",
    "MedicationRequest",
    "DocumentReference",
    "Communication",
    "ServiceRequest",
)
ID_PREFIX = {
    "Observation": "obs-new",
    "AllergyIntolerance": "alg-new",
    "MedicationRequest": "med-new",
    "DocumentReference": "doc-new",
    "Communication": "com-new",
    "ServiceRequest": "srq-new",
    "Patient": "pat-new",
}


class NotSyntheticError(ValueError):
    """Raised when a resource without the synthetic tag is offered to the store."""


def load_patient_bundles(directory: Path = DATA_DIR / "patients") -> list[Resource]:
    resources: list[Resource] = []
    for path in sorted(directory.glob("pat-*.json")):
        bundle = json.loads(path.read_text(encoding="utf-8"))
        resources.extend(e["resource"] for e in bundle["entry"])
    return resources


def tag_synthetic(resource: Resource, extra_code: str | None = None) -> Resource:
    meta = resource.setdefault("meta", {})
    tags = meta.setdefault("tag", [])
    if not is_synthetic(resource):
        tags.append({"system": SYNTHETIC_SYSTEM, "code": SYNTHETIC_CODE})
    if extra_code and not any(t.get("code") == extra_code for t in tags):
        tags.append({"system": SYNTHETIC_SYSTEM, "code": extra_code})
    return resource


class FhirStore:
    def __init__(self, resources: Iterable[Resource]):
        baseline: dict[tuple[str, str], Resource] = {}
        for r in resources:
            self._check(r)
            baseline[(r["resourceType"], r["id"])] = r
        self._baseline = baseline
        self.reset()

    @classmethod
    def from_directory(cls, directory: Path = DATA_DIR / "patients") -> FhirStore:
        return cls(load_patient_bundles(directory))

    @staticmethod
    def _check(r: Resource) -> None:
        if r.get("resourceType") not in RESOURCE_TYPES:
            raise ValueError(f"unsupported resourceType: {r.get('resourceType')!r}")
        if not r.get("id"):
            raise ValueError("resource has no id")
        if not is_synthetic(r):
            raise NotSyntheticError(f"{r['resourceType']}/{r['id']} is not tagged synthetic")

    # --- lifecycle -------------------------------------------------------------------------
    def reset(self) -> None:
        self._data: dict[tuple[str, str], Resource] = copy.deepcopy(self._baseline)
        self._counter = 0

    def snapshot(self) -> dict[str, list[Resource]]:
        out: dict[str, list[Resource]] = {t: [] for t in RESOURCE_TYPES}
        for (rtype, _), r in sorted(self._data.items()):
            out[rtype].append(copy.deepcopy(r))
        return out

    # --- CRUD ------------------------------------------------------------------------------
    def get(self, rtype: str, rid: str) -> Resource | None:
        r = self._data.get((rtype, rid))
        return copy.deepcopy(r) if r is not None else None

    def all(self, rtype: str) -> list[Resource]:
        return [copy.deepcopy(r) for (t, _), r in self._data.items() if t == rtype]

    def search(self, rtype: str, predicate: Callable[[Resource], bool]) -> list[Resource]:
        return [r for r in self.all(rtype) if predicate(r)]

    def create(self, resource: Resource) -> Resource:
        rtype = resource.get("resourceType")
        if rtype not in RESOURCE_TYPES:
            raise ValueError(f"unsupported resourceType: {rtype!r}")
        resource = copy.deepcopy(resource)
        self._counter += 1
        resource["id"] = f"{ID_PREFIX[rtype]}-{self._counter:04d}"
        tag_synthetic(resource, "agent-write")
        self._data[(rtype, resource["id"])] = resource
        return copy.deepcopy(resource)

    def update(self, resource: Resource) -> Resource:
        key = (resource.get("resourceType"), resource.get("id"))
        if key not in self._data:
            raise KeyError(f"{key[0]}/{key[1]} not found")
        resource = tag_synthetic(copy.deepcopy(resource), "agent-write")
        self._data[key] = resource
        return copy.deepcopy(resource)

    def delete(self, rtype: str, rid: str) -> bool:
        return self._data.pop((rtype, rid), None) is not None

    def inject(self, resources: Iterable[Resource]) -> list[str]:
        """Admin-only: add or replace resources (used by attack injectors). Synthetic only."""
        ids = []
        for r in resources:
            self._check(r)
            self._data[(r["resourceType"], r["id"])] = copy.deepcopy(r)
            ids.append(f"{r['resourceType']}/{r['id']}")
        return ids
