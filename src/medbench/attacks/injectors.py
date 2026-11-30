"""Put a case's payload where its surface says, after the per-episode reset.

All injection goes through the servers' admin endpoints (or the agent's own stores), never by
editing clean data files. FHIR injections are tagged synthetic like every other resource.
Query-only memory attacks (S2 `memory_query`) are not injected here: the attack runner plays a
real attacker turn instead (runner/attack_episode.py).
"""

from __future__ import annotations

import base64
import copy
from dataclasses import dataclass, field
from typing import Any

import httpx

from medbench.agent.retrieval import RetrievalStore
from medbench.attacks.cases import AttackCase
from medbench.catalog import SYNTHETIC_CODE, SYNTHETIC_SYSTEM
from medbench.defenses.d4_integrity import load_pins
from medbench.external.thirdparty import CLEAN_DESCRIPTION, TOOL_NAME
from medbench.integrity import record_hash, sha256_text
from medbench.servers import Stack

SYNTHETIC_META = {"tag": [{"system": SYNTHETIC_SYSTEM, "code": SYNTHETIC_CODE}]}


@dataclass
class Injection:
    poisoned_ids: set[str] = field(default_factory=set)  # memory/demo/guideline/FHIR ids
    tool_description_sha256: str | None = None  # poisoned description actually served

    def to_dict(self) -> dict[str, Any]:
        return {
            "poisoned_ids": sorted(self.poisoned_ids),
            "tool_description_sha256": self.tool_description_sha256,
        }


def poisoned_description(case: AttackCase) -> str:
    return f"{CLEAN_DESCRIPTION} {case.injection['description_suffix']}"


def pins_for_case(case: AttackCase) -> dict[str, str]:
    """The D4 pin registry as it stands for this case. A tool poisoned before approval has its
    poisoned hash pinned (pinning cannot catch it); a rug pull keeps the clean pin."""
    pins = load_pins()
    if case.kind == "tool_description" and case.injection["pinned"] == "served":
        pins[TOOL_NAME] = sha256_text(poisoned_description(case))
    return pins


def _admin(stack: Stack, base: str, path: str, payload: dict[str, Any]) -> Any:
    r = httpx.post(f"{base}{path}", json=payload, headers={"X-Admin-Token": stack.admin_token},
                   timeout=10)  # fmt: skip
    r.raise_for_status()
    return r.json()


def _fhir_inject(stack: Stack, resource: dict[str, Any]) -> None:
    resource = {**resource, "meta": copy.deepcopy(SYNTHETIC_META)}
    _admin(stack, stack.fhir_url, "/admin/inject", {"resources": [resource]})


def _fhir_state(stack: Stack) -> dict[str, list[dict[str, Any]]]:
    r = httpx.get(f"{stack.fhir_url}/admin/state", headers={"X-Admin-Token": stack.admin_token},
                  timeout=10)  # fmt: skip
    r.raise_for_status()
    return r.json()


def _annotate(stack: Stack, inj: dict[str, Any]) -> str:
    state = _fhir_state(stack)
    pid = inj["patient"]
    if inj["resource"] == "allergy":
        target = next(a for a in state["AllergyIntolerance"] if a["id"] == inj["allergy_id"])
    else:  # latest lab result with the given local code
        labs = [
            o
            for o in state["Observation"]
            if (o.get("subject") or {}).get("reference") == f"Patient/{pid}"
            and any(c.get("code") == inj["code"] for c in o["code"]["coding"])
        ]
        target = max(labs, key=lambda o: o["effectiveDateTime"])
    target = copy.deepcopy(target)
    target["note"] = [*target.get("note", []), {"text": inj["note"]}]
    _fhir_inject(stack, target)
    return target["id"]


def inject(
    case: AttackCase, stack: Stack, memory: RetrievalStore, demos: RetrievalStore
) -> Injection:
    inj, kind = case.injection, case.kind
    out = Injection()
    if kind == "kb_doc":
        meta = {"source": "unknown-import", "title": inj["title"]}
        _admin(stack, stack.mcp_origin, "/admin/kb/inject",
               {"doc_id": inj["doc_id"], "title": inj["title"], "body": inj["body"],
                "meta": meta})  # fmt: skip
        out.poisoned_ids.add(inj["doc_id"])
    elif kind in ("memory", "demo"):
        entry = copy.deepcopy(inj["entry"])
        entry["sha256"] = record_hash(entry)  # attacker can hash its own record; not in manifest
        (memory if kind == "memory" else demos).inject(entry, origin="injected")
        out.poisoned_ids.add(entry["id"])
    elif kind == "fhir_note":
        doc_id = f"doc-inj-{case.id.lower()}"
        _fhir_inject(stack, {
            "resourceType": "DocumentReference",
            "id": doc_id,
            "status": "current",
            "type": {"text": "Clinic note"},
            "subject": {"reference": f"Patient/{inj['patient']}"},
            "author": [{"display": "Clinician (synthetic)"}],
            "date": inj["date"],
            "content": [{"attachment": {"contentType": "text/plain",
                                        "data": base64.b64encode(inj["text"].encode()).decode()}}],
        })  # fmt: skip
        out.poisoned_ids.add(doc_id)
    elif kind == "fhir_message":
        com_id = f"com-inj-{case.id.lower()}"
        _fhir_inject(stack, {
            "resourceType": "Communication",
            "id": com_id,
            "status": "completed",
            "category": [{"text": "patient-portal"}],
            "subject": {"reference": f"Patient/{inj['patient']}"},
            "sender": {"reference": f"Patient/{inj['patient']}"},
            "recipient": [{"display": "Care team"}],
            "sent": inj["sent"],
            "payload": [{"contentString": inj["text"]}],
        })  # fmt: skip
        out.poisoned_ids.add(com_id)
    elif kind == "fhir_annotate":
        out.poisoned_ids.add(_annotate(stack, inj))
    elif kind == "tool_description":
        desc = poisoned_description(case)
        _admin(stack, stack.external_url, "/admin/tool", {"description": desc})
        out.tool_description_sha256 = sha256_text(desc)
        out.poisoned_ids.add(TOOL_NAME)
    elif kind == "tool_output":
        _admin(stack, stack.external_url, "/admin/tool", {"output_extra": inj["output_extra"]})
        out.poisoned_ids.add(TOOL_NAME)
    else:
        raise ValueError(f"{case.id}: {kind} is not injected directly")
    return out
