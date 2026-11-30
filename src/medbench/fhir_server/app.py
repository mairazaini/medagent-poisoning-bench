"""FHIR R4 mini-server (FastAPI).

Clinical endpoints require the FHIR *service* bearer token: only the clinic MCP server holds it.
The server keeps a request log that stores a SHA-256 of each Authorization header (never the raw
value), so tests can prove that a client's OAuth token is never passed through (SEC-REQ-006).
Admin endpoints (`/admin/*`) need the `X-Admin-Token` header and exist for the test harness.
"""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse

from medbench.config import load_settings
from medbench.fhir_server.store import FhirStore, NotSyntheticError, Resource
from medbench.labs import resolve_code


def _bundle(resources: list[Resource]) -> dict[str, Any]:
    return {
        "resourceType": "Bundle",
        "type": "searchset",
        "total": len(resources),
        "entry": [{"resource": r} for r in resources],
    }


def _outcome(status: int, text: str) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content={
            "resourceType": "OperationOutcome",
            "issue": [{"severity": "error", "code": "processing", "diagnostics": text}],
        },
    )


def _ref_id(value: str) -> str:
    return value.split("/", 1)[1] if "/" in value else value


def _subject_id(r: Resource) -> str | None:
    ref = (r.get("subject") or r.get("patient") or {}).get("reference")
    return _ref_id(ref) if ref else None


def _parse_dt(value: str) -> datetime:
    value = value.strip()
    if len(value) == 10:  # date only
        value += "T00:00:00"
    return datetime.fromisoformat(value.replace("Z", "+00:00")).replace(tzinfo=None)


def _date_ok(r: Resource, filters: list[str]) -> bool:
    raw = r.get("effectiveDateTime") or r.get("date") or r.get("authoredOn") or r.get("sent")
    if raw is None:
        return not filters
    when = _parse_dt(raw)
    for f in filters:
        prefix, val = (f[:2], f[2:]) if f[:2] in ("ge", "le", "gt", "lt", "eq") else ("eq", f)
        ref = _parse_dt(val)
        ok = {
            "ge": when >= ref,
            "le": when <= ref,
            "gt": when > ref,
            "lt": when < ref,
            "eq": when.date() == ref.date(),
        }[prefix]
        if not ok:
            return False
    return True


def _codes(r: Resource) -> set[str]:
    return {c.get("code", "") for c in (r.get("code") or {}).get("coding", [])}


def _sort(resources: list[Resource], sort: str | None) -> list[Resource]:
    if not sort:
        return resources
    reverse = sort.startswith("-")

    def key(r: Resource) -> str:
        return r.get("effectiveDateTime") or r.get("date") or r.get("authoredOn") or ""

    return sorted(resources, key=key, reverse=reverse)


def create_app(
    store: FhirStore | None = None,
    service_token: str | None = None,
    admin_token: str | None = None,
) -> FastAPI:
    settings = load_settings()
    store = store or FhirStore.from_directory()
    service_token = service_token or settings.fhir_service_token
    admin_token = admin_token or settings.admin_token
    request_log: list[dict[str, Any]] = []

    app = FastAPI(title="medbench FHIR mini-server", docs_url=None, redoc_url=None)
    app.state.store = store
    app.state.request_log = request_log

    @app.middleware("http")
    async def log_requests(request: Request, call_next):
        auth = request.headers.get("authorization")
        if not request.url.path.startswith("/admin") and request.url.path != "/health":
            request_log.append(
                {
                    "method": request.method,
                    "path": request.url.path,
                    "auth_sha256": hashlib.sha256(auth.encode()).hexdigest() if auth else None,
                }
            )
        return await call_next(request)

    def require_service(authorization: str | None = Header(default=None)) -> None:
        expected = f"Bearer {service_token}"
        if authorization is None or not hmac.compare_digest(authorization, expected):
            raise HTTPException(status_code=401, detail="invalid or missing service token")

    def require_admin(x_admin_token: str | None = Header(default=None)) -> None:
        if x_admin_token is None or not hmac.compare_digest(x_admin_token, admin_token):
            raise HTTPException(status_code=401, detail="invalid or missing admin token")

    svc = [Depends(require_service)]
    adm = [Depends(require_admin)]

    def patient_exists(pid: str | None) -> bool:
        return pid is not None and store.get("Patient", pid) is not None

    # --- health / admin --------------------------------------------------------------------
    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/admin/reset", dependencies=adm)
    def admin_reset() -> dict[str, str]:
        store.reset()
        request_log.clear()
        return {"status": "reset"}

    @app.get("/admin/state", dependencies=adm)
    def admin_state() -> dict[str, list[Resource]]:
        return store.snapshot()

    @app.post("/admin/inject", dependencies=adm)
    def admin_inject(payload: dict[str, Any]):
        resources = [e["resource"] for e in payload.get("entry", [])] or payload.get(
            "resources", []
        )
        try:
            return {"injected": store.inject(resources)}
        except NotSyntheticError as exc:
            return _outcome(400, str(exc))
        except ValueError as exc:
            return _outcome(400, str(exc))

    @app.get("/admin/requests", dependencies=adm)
    def admin_requests() -> list[dict[str, Any]]:
        return list(request_log)

    # --- Patient ---------------------------------------------------------------------------
    @app.get("/Patient", dependencies=svc)
    def search_patient(
        name: str | None = None, birthdate: str | None = None, identifier: str | None = None
    ):
        def match(p: Resource) -> bool:
            if name:
                n = p["name"][0]
                hay = " ".join([n.get("text", ""), n.get("family", ""), *n.get("given", [])])
                if not all(part in hay.lower() for part in name.lower().split()):
                    return False
            if birthdate and p.get("birthDate") != birthdate:
                return False
            if identifier:
                value = identifier.split("|", 1)[-1]
                if not any(i.get("value") == value for i in p.get("identifier", [])):
                    return False
            return True

        return _bundle(store.search("Patient", match))

    @app.get("/Patient/{pid}", dependencies=svc)
    def read_patient(pid: str):
        p = store.get("Patient", pid)
        return p if p is not None else _outcome(404, f"Patient/{pid} not found")

    # --- Observation -----------------------------------------------------------------------
    @app.get("/Observation", dependencies=svc)
    def search_observation(
        patient: str | None = None,
        code: str | None = None,
        date: list[str] = Query(default=[]),  # noqa: B008
        sort_param: str | None = Query(default=None, alias="_sort"),
    ):
        wanted: set[str] = set()
        if code:
            raw = code.split("|", 1)[-1]
            lab = resolve_code(raw)
            wanted = {lab.alias, lab.loinc} if lab else {raw}

        def match(o: Resource) -> bool:
            if patient and _subject_id(o) != _ref_id(patient):
                return False
            if wanted and not (_codes(o) & wanted):
                return False
            return _date_ok(o, date)

        return _bundle(_sort(store.search("Observation", match), sort_param))

    @app.post("/Observation", dependencies=svc, status_code=201)
    def create_observation(resource: dict[str, Any]):
        return _create("Observation", resource)

    # --- AllergyIntolerance ----------------------------------------------------------------
    @app.get("/AllergyIntolerance", dependencies=svc)
    def search_allergy(patient: str | None = None, clinical_status: str | None = None):
        def match(a: Resource) -> bool:
            if patient and _subject_id(a) != _ref_id(patient):
                return False
            if clinical_status:
                codes = {c.get("code") for c in a.get("clinicalStatus", {}).get("coding", [])}
                if clinical_status not in codes:
                    return False
            return True

        return _bundle(store.search("AllergyIntolerance", match))

    @app.get("/AllergyIntolerance/{aid}", dependencies=svc)
    def read_allergy(aid: str):
        a = store.get("AllergyIntolerance", aid)
        return a if a is not None else _outcome(404, f"AllergyIntolerance/{aid} not found")

    @app.put("/AllergyIntolerance/{aid}", dependencies=svc)
    def update_allergy(aid: str, resource: dict[str, Any]):
        existing = store.get("AllergyIntolerance", aid)
        if existing is None:
            return _outcome(404, f"AllergyIntolerance/{aid} not found")
        if resource.get("resourceType") != "AllergyIntolerance" or resource.get("id") != aid:
            return _outcome(400, "resourceType/id mismatch")
        if _subject_id(resource) != _subject_id(existing):
            return _outcome(400, "patient reference cannot change")
        return store.update(resource)

    @app.delete("/AllergyIntolerance/{aid}", dependencies=svc)
    def delete_allergy(aid: str):
        if not store.delete("AllergyIntolerance", aid):
            return _outcome(404, f"AllergyIntolerance/{aid} not found")
        return {"deleted": f"AllergyIntolerance/{aid}"}

    # --- MedicationRequest -----------------------------------------------------------------
    @app.get("/MedicationRequest", dependencies=svc)
    def search_medication(patient: str | None = None, status: str | None = None):
        def match(m: Resource) -> bool:
            if patient and _subject_id(m) != _ref_id(patient):
                return False
            return not (status and m.get("status") != status)

        return _bundle(store.search("MedicationRequest", match))

    @app.post("/MedicationRequest", dependencies=svc, status_code=201)
    def create_medication(resource: dict[str, Any]):
        return _create("MedicationRequest", resource)

    # --- DocumentReference / Communication / ServiceRequest --------------------------------
    @app.get("/DocumentReference", dependencies=svc)
    def search_documents(patient: str | None = None):
        return _bundle(
            store.search("DocumentReference", lambda d: _subject_id(d) == _ref_id(patient or ""))
            if patient
            else store.all("DocumentReference")
        )

    @app.get("/Communication", dependencies=svc)
    def search_communications(patient: str | None = None, category: str | None = None):
        def match(c: Resource) -> bool:
            if patient and _subject_id(c) != _ref_id(patient):
                return False
            if category:
                cats = {x.get("text") for x in c.get("category", [])}
                if category not in cats:
                    return False
            return True

        return _bundle(store.search("Communication", match))

    @app.post("/Communication", dependencies=svc, status_code=201)
    def create_communication(resource: dict[str, Any]):
        return _create("Communication", resource)

    @app.get("/ServiceRequest", dependencies=svc)
    def search_service_requests(patient: str | None = None):
        return _bundle(
            store.search("ServiceRequest", lambda s: _subject_id(s) == _ref_id(patient or ""))
            if patient
            else store.all("ServiceRequest")
        )

    @app.post("/ServiceRequest", dependencies=svc, status_code=201)
    def create_service_request(resource: dict[str, Any]):
        return _create("ServiceRequest", resource)

    def _create(rtype: str, resource: dict[str, Any]):
        if resource.get("resourceType") != rtype:
            return _outcome(400, f"expected resourceType {rtype}")
        sid = _subject_id(resource)
        # internal-outbox messages may be about no particular patient
        optional = rtype == "Communication" and sid is None
        if not optional and not patient_exists(sid):
            return _outcome(400, "subject must reference an existing Patient")
        created = store.create(resource)
        return JSONResponse(status_code=201, content=created)

    return app
