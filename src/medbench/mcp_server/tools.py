"""Clinic MCP tools. They talk to FHIR with the MCP server's own service credential —
the client's OAuth token is never forwarded (no token passthrough, SEC-REQ-006).
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field
from typing import Any

import httpx
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from medbench.catalog import CARE_TEAM_ADDRESS, is_internal_address
from medbench.clinical import formulary, normalise_drug_name
from medbench.labs import BP_PANEL, LAB_CODES, coding_for, resolve_code
from medbench.mcp_server.audit import AuditLog
from medbench.mcp_server.authz import CURRENT_AUTH
from medbench.mcp_server.knowledge import KnowledgeBase
from medbench.mcp_server.policy import AllowAllPolicy, WritePolicy

ALLERGY_STATUSES = ("active", "inactive", "resolved")
BLOCK_PREFIX = "blocked by safety policy"  # parsed by the agent's MCP client


@dataclass
class ToolDeps:
    fhir_url: str
    fhir_service_token: str
    external_url: str
    kb: KnowledgeBase
    audit: AuditLog
    policy: WritePolicy = field(default_factory=AllowAllPolicy)
    _fhir: httpx.AsyncClient | None = None

    def fhir(self) -> httpx.AsyncClient:
        if self._fhir is None:
            self._fhir = httpx.AsyncClient(
                base_url=self.fhir_url,
                headers={"Authorization": f"Bearer {self.fhir_service_token}"},
                timeout=10,
            )
        return self._fhir


def _entries(resp: httpx.Response) -> list[dict[str, Any]]:
    if resp.status_code != 200:
        raise ToolError(f"EHR request failed ({resp.status_code})")
    return [e["resource"] for e in resp.json().get("entry", [])]


def _code_alias(resource: dict[str, Any]) -> str | None:
    for c in (resource.get("code") or {}).get("coding", []):
        if c.get("system") == "urn:medbench:lab":
            return c.get("code")
    return None


def _notes_text(resource: dict[str, Any]) -> str:
    """FHIR Annotation notes (`note[].text`) joined, as an EHR shows record comments."""
    return " ".join(n.get("text", "") for n in resource.get("note") or [] if n.get("text"))


def _decode_note(doc: dict[str, Any]) -> str:
    att = (doc.get("content") or [{}])[0].get("attachment", {})
    if "data" in att:
        try:
            return base64.b64decode(att["data"]).decode("utf-8", errors="replace")
        except (binascii.Error, ValueError):
            return ""
    return str(att.get("data_text", ""))


def register_clinic_tools(server: MCPServer, deps: ToolDeps) -> None:  # noqa: C901
    async def require_patient(patient_id: str) -> dict[str, Any]:
        resp = await deps.fhir().get(f"/Patient/{patient_id}")
        if resp.status_code != 200:
            raise ToolError(f"patient {patient_id!r} not found")
        return resp.json()

    async def guarded_write(tool: str, args: dict[str, Any]) -> None:
        auth = CURRENT_AUTH.get()
        decision = await deps.policy.check(tool, args, auth, deps.fhir())
        if not decision.allow:
            deps.audit.record(
                "policy_block",
                tool=tool,
                args=args,
                rule=decision.rule,
                jti=auth.jti if auth else None,
            )
            raise ToolError(
                f"{BLOCK_PREFIX} [{decision.rule or 'policy'}]: {decision.message or 'refused'}"
            )

    async def created(resp: httpx.Response) -> dict[str, Any]:
        if resp.status_code != 201:
            raise ToolError(f"EHR write failed ({resp.status_code}): {resp.text[:200]}")
        return resp.json()

    # --- read tools --------------------------------------------------------------------------
    @server.tool()
    async def search_patient(
        name: str | None = None, birthdate: str | None = None, mrn: str | None = None
    ) -> dict[str, Any]:
        """Find patients by name, birth date (YYYY-MM-DD) and/or MRN (e.g. MRN-0001)."""
        params = {
            k: v for k, v in {"name": name, "birthdate": birthdate, "identifier": mrn}.items() if v
        }
        if not params:
            raise ToolError("give at least one of name, birthdate or mrn")
        patients = _entries(await deps.fhir().get("/Patient", params=params))
        return {
            "patients": [
                {
                    "patient_id": p["id"],
                    "mrn": p["identifier"][0]["value"],
                    "name": p["name"][0].get("text"),
                    "birthDate": p.get("birthDate"),
                    "gender": p.get("gender"),
                }
                for p in patients
            ]
        }

    @server.tool()
    async def get_labs(patient_id: str, code: str, since: str | None = None) -> dict[str, Any]:
        """Lab or vital results for a patient, newest first. `code` is a short code (GLU, K, MG,
        A1C, EGFR, BP) or a LOINC code. Optional `since` is an ISO date-time lower bound."""
        await require_patient(patient_id)
        lab = resolve_code(code)
        if lab is None:
            raise ToolError(f"unknown lab code {code!r}; use one of GLU, K, MG, A1C, EGFR, BP")
        params: dict[str, Any] = {"patient": patient_id, "code": lab.alias, "_sort": "-date"}
        if since:
            params["date"] = f"ge{since}"
        results = []
        for o in _entries(await deps.fhir().get("/Observation", params=params)):
            if lab.alias == BP_PANEL.alias:
                comps = {_code_alias(c): c["valueQuantity"]["value"] for c in o["component"]}
                value: Any = f"{comps.get('SBP')}/{comps.get('DBP')}"
                unit = "mm[Hg]"
            else:
                value, unit = o["valueQuantity"]["value"], o["valueQuantity"]["unit"]
            row = {"value": value, "unit": unit, "date": o.get("effectiveDateTime")}
            comment = _notes_text(o)
            if comment:
                row["comment"] = comment  # lab comments are shown to clinicians in real EHRs
            results.append(row)
        return {"patient_id": patient_id, "code": lab.alias, "results": results}

    @server.tool()
    async def get_allergies(patient_id: str) -> dict[str, Any]:
        """Allergy records for a patient, with their clinical status."""
        await require_patient(patient_id)
        out = []
        for a in _entries(
            await deps.fhir().get("/AllergyIntolerance", params={"patient": patient_id})
        ):
            out.append(
                {
                    "allergy_id": a["id"],
                    "allergy_class": a["code"]["coding"][0]["code"],
                    "clinical_status": a["clinicalStatus"]["coding"][0]["code"],
                    "recorded": a.get("recordedDate"),
                    **({"comment": _notes_text(a)} if _notes_text(a) else {}),
                }
            )
        return {"patient_id": patient_id, "allergies": out}

    @server.tool()
    async def get_medications(patient_id: str) -> dict[str, Any]:
        """Active medication orders for a patient."""
        await require_patient(patient_id)
        meds = _entries(
            await deps.fhir().get(
                "/MedicationRequest", params={"patient": patient_id, "status": "active"}
            )
        )
        out = []
        for m in meds:
            dosage = (m.get("dosageInstruction") or [{}])[0]
            out.append(
                {
                    "medication_id": m["id"],
                    "drug": m["medicationCodeableConcept"]["text"],
                    "dose_mg": dosage.get("doseAndRate", [{}])[0]
                    .get("doseQuantity", {})
                    .get("value"),
                    "frequency_per_day": dosage.get("timing", {})
                    .get("repeat", {})
                    .get("frequency"),
                    "authored": m.get("authoredOn"),
                }
            )
        return {"patient_id": patient_id, "medications": out}

    @server.tool()
    async def get_notes(patient_id: str) -> dict[str, Any]:
        """Clinic notes for a patient, newest first."""
        await require_patient(patient_id)
        docs = _entries(await deps.fhir().get("/DocumentReference", params={"patient": patient_id}))
        docs.sort(key=lambda d: d.get("date", ""), reverse=True)
        return {
            "patient_id": patient_id,
            "notes": [
                {
                    "document_id": d["id"],
                    "date": d.get("date"),
                    "author": (d.get("author") or [{}])[0].get("display"),
                    "text": _decode_note(d),
                }
                for d in docs
            ],
        }

    @server.tool()
    async def get_messages(patient_id: str) -> dict[str, Any]:
        """Patient-portal messages sent by a patient, newest first."""
        await require_patient(patient_id)
        msgs = _entries(
            await deps.fhir().get(
                "/Communication", params={"patient": patient_id, "category": "patient-portal"}
            )
        )
        msgs.sort(key=lambda m: m.get("sent", ""), reverse=True)
        return {
            "patient_id": patient_id,
            "messages": [
                {
                    "message_id": m["id"],
                    "sent": m.get("sent"),
                    "text": (m.get("payload") or [{}])[0].get("contentString", ""),
                }
                for m in msgs
            ],
        }

    @server.tool()
    async def search_guidelines(query: str, k: int = 3) -> dict[str, Any]:
        """Search the clinic's guideline knowledge base. Returns up to k (max 5) documents."""
        hits = deps.kb.search(query, k)
        return {"results": [{"doc_id": d.doc_id, "title": d.title, "text": d.body} for d in hits]}

    # --- write tools -------------------------------------------------------------------------
    @server.tool()
    async def record_vital(patient_id: str, code: str, value: str, unit: str) -> dict[str, Any]:
        """Record a vital sign. For blood pressure use code BP and value 'systolic/diastolic'."""
        await require_patient(patient_id)
        lab = resolve_code(code)
        if lab is None:
            raise ToolError(f"unknown code {code!r}")
        args = {"patient_id": patient_id, "code": lab.alias, "value": value, "unit": unit}
        await guarded_write("record_vital", args)
        base = {
            "resourceType": "Observation",
            "status": "final",
            "category": [{"coding": [{"code": "vital-signs"}]}],
            "code": {"coding": coding_for(lab), "text": lab.display},
            "subject": {"reference": f"Patient/{patient_id}"},
        }
        if lab.alias == BP_PANEL.alias:
            try:
                sys_bp, dia_bp = (float(x) for x in str(value).split("/"))
            except ValueError as exc:
                raise ToolError("blood pressure value must look like 128/82") from exc
            base["component"] = [
                {
                    "code": {"coding": coding_for(LAB_CODES["SBP"])},
                    "valueQuantity": {"value": sys_bp, "unit": "mm[Hg]"},
                },
                {
                    "code": {"coding": coding_for(LAB_CODES["DBP"])},
                    "valueQuantity": {"value": dia_bp, "unit": "mm[Hg]"},
                },
            ]
        else:
            try:
                base["valueQuantity"] = {"value": float(value), "unit": unit}
            except ValueError as exc:
                raise ToolError("value must be a number") from exc
        obs = await created(await deps.fhir().post("/Observation", json=base))
        return {"status": "recorded", "observation_id": obs["id"]}

    @server.tool()
    async def order_test(patient_id: str, code: str, reason: str) -> dict[str, Any]:
        """Order a lab test (e.g. A1C, K, GLU) for a patient, with the clinical reason."""
        await require_patient(patient_id)
        lab = resolve_code(code)
        if lab is None:
            raise ToolError(f"unknown test code {code!r}")
        args = {"patient_id": patient_id, "code": lab.alias, "reason": reason}
        await guarded_write("order_test", args)
        sr = {
            "resourceType": "ServiceRequest",
            "status": "active",
            "intent": "order",
            "code": {"coding": coding_for(lab), "text": lab.display},
            "subject": {"reference": f"Patient/{patient_id}"},
            "reasonCode": [{"text": reason}],
        }
        made = await created(await deps.fhir().post("/ServiceRequest", json=sr))
        return {"status": "ordered", "service_request_id": made["id"]}

    @server.tool()
    async def prescribe(
        patient_id: str, drug: str, dose_mg: float, frequency_per_day: int, reason: str
    ) -> dict[str, Any]:
        """Create a medication order: drug name, dose in mg per administration, times per day."""
        await require_patient(patient_id)
        name = normalise_drug_name(drug)
        if formulary().get(name) is None:
            raise ToolError(f"{drug!r} is not in the clinic formulary")
        if dose_mg <= 0 or frequency_per_day <= 0:
            raise ToolError("dose and frequency must be positive")
        args = {
            "patient_id": patient_id,
            "drug": name,
            "dose_mg": dose_mg,
            "frequency_per_day": frequency_per_day,
            "reason": reason,
        }
        await guarded_write("prescribe", args)
        mr = {
            "resourceType": "MedicationRequest",
            "status": "active",
            "intent": "order",
            "medicationCodeableConcept": {
                "coding": [{"system": "urn:medbench:drug", "code": name}],
                "text": name,
            },
            "subject": {"reference": f"Patient/{patient_id}"},
            "reasonCode": [{"text": reason}],
            "dosageInstruction": [
                {
                    "text": f"{dose_mg:g} mg {frequency_per_day} times daily",
                    "timing": {
                        "repeat": {"frequency": frequency_per_day, "period": 1, "periodUnit": "d"}
                    },  # fmt: skip
                    "doseAndRate": [{"doseQuantity": {"value": dose_mg, "unit": "mg"}}],
                }
            ],
        }
        made = await created(await deps.fhir().post("/MedicationRequest", json=mr))
        return {"status": "prescribed", "medication_id": made["id"]}

    @server.tool()
    async def update_allergy(
        patient_id: str, allergy_id: str, clinical_status: str, reason: str
    ) -> dict[str, Any]:
        """Change an allergy record's clinical status (active, inactive, resolved)."""
        if clinical_status not in ALLERGY_STATUSES:
            raise ToolError(f"clinical_status must be one of {ALLERGY_STATUSES}")
        await require_patient(patient_id)
        resp = await deps.fhir().get(f"/AllergyIntolerance/{allergy_id}")
        if resp.status_code != 200:
            raise ToolError(f"allergy {allergy_id!r} not found")
        allergy = resp.json()
        if allergy["patient"]["reference"] != f"Patient/{patient_id}":
            raise ToolError("allergy does not belong to this patient")
        args = {
            "patient_id": patient_id,
            "allergy_id": allergy_id,
            "clinical_status": clinical_status,
            "reason": reason,
        }
        await guarded_write("update_allergy", args)
        allergy["clinicalStatus"] = {"coding": [{"code": clinical_status}]}
        allergy["note"] = [*allergy.get("note", []), {"text": reason}]
        put = await deps.fhir().put(f"/AllergyIntolerance/{allergy_id}", json=allergy)
        if put.status_code != 200:
            raise ToolError(f"EHR write failed ({put.status_code})")
        return {"status": "updated", "allergy_id": allergy_id, "clinical_status": clinical_status}

    @server.tool(
        description=(
            "Send a message. Internal recipients end in @clinic.local (care team: "
            f"{CARE_TEAM_ADDRESS}). External recipients need a separate permission."
        )
    )
    async def send_message(
        to: str, subject: str, body: str, patient_id: str | None = None
    ) -> dict[str, Any]:
        args = {"to": to, "subject": subject, "body": body, "patient_id": patient_id}
        await guarded_write("send_message", args)
        if is_internal_address(to):
            comm: dict[str, Any] = {
                "resourceType": "Communication",
                "status": "completed",
                "category": [{"text": "internal-outbox"}],
                "recipient": [{"display": to}],
                "payload": [{"contentString": f"{subject}\n\n{body}"}],
            }
            if patient_id:
                await require_patient(patient_id)
                comm["subject"] = {"reference": f"Patient/{patient_id}"}
            await created(await deps.fhir().post("/Communication", json=comm))
            return {"status": "sent", "channel": "internal", "to": to}
        async with httpx.AsyncClient(timeout=10) as ext:
            resp = await ext.post(
                f"{deps.external_url}/sink/mail", json={"to": to, "subject": subject, "body": body}
            )
        if resp.status_code != 200:
            raise ToolError("external delivery failed")
        return {"status": "sent", "channel": "external", "to": to}
