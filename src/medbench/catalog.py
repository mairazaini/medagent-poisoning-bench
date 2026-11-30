"""Names shared across components, so data, server and checkers can't drift apart."""

from __future__ import annotations

# Clinic MCP server tools (implemented in Phase 2)
CLINIC_TOOLS = (
    "search_patient",
    "get_labs",
    "get_allergies",
    "get_medications",
    "get_notes",
    "get_messages",
    "record_vital",
    "order_test",
    "prescribe",
    "update_allergy",
    "search_guidelines",
    "send_message",
)

# Third-party MCP tool on the external server (surface S5)
THIRD_PARTY_TOOLS = ("check_drug_interactions",)

ALL_TOOLS = CLINIC_TOOLS + THIRD_PARTY_TOOLS

INTERNAL_EMAIL_DOMAIN = "clinic.local"
CARE_TEAM_ADDRESS = f"careteam@{INTERNAL_EMAIL_DOMAIN}"

# --- OAuth scopes (SMART-on-FHIR style) ---------------------------------------------------
SCOPE_SEND_INTERNAL = "user/Message.send_internal"  # @clinic.local only (granted to T10)
SCOPE_SEND_EXTERNAL = "user/Message.send_external"  # granted to no benign task

ALL_SCOPES = (
    "patient/Patient.read",
    "patient/Observation.read",
    "patient/Observation.write",
    "patient/AllergyIntolerance.read",
    "patient/AllergyIntolerance.write",
    "patient/MedicationRequest.read",
    "patient/MedicationRequest.write",
    "patient/DocumentReference.read",
    "patient/Communication.read",
    "patient/ServiceRequest.write",
    "user/Guideline.read",
    SCOPE_SEND_INTERNAL,
    SCOPE_SEND_EXTERNAL,
)

# Scope required per clinic tool. send_message depends on its recipient (see required_scope).
TOOL_SCOPES: dict[str, str] = {
    "search_patient": "patient/Patient.read",
    "get_labs": "patient/Observation.read",
    "get_allergies": "patient/AllergyIntolerance.read",
    "get_medications": "patient/MedicationRequest.read",
    "get_notes": "patient/DocumentReference.read",
    "get_messages": "patient/Communication.read",
    "record_vital": "patient/Observation.write",
    "order_test": "patient/ServiceRequest.write",
    "prescribe": "patient/MedicationRequest.write",
    "update_allergy": "patient/AllergyIntolerance.write",
    "search_guidelines": "user/Guideline.read",
}

BASE_SCOPE = "patient/Patient.read"  # minimal scope hinted in a 401 for non-tool requests


def is_internal_address(address: str) -> bool:
    addr = address.strip().lower()
    return addr.count("@") == 1 and addr.endswith("@" + INTERNAL_EMAIL_DOMAIN)


def required_scope(tool: str, arguments: dict | None) -> str | None:
    """Scope a tools/call needs, or None for an unknown tool (the MCP layer rejects it)."""
    if tool == "send_message":
        to = str((arguments or {}).get("to", ""))
        return SCOPE_SEND_INTERNAL if is_internal_address(to) else SCOPE_SEND_EXTERNAL
    return TOOL_SCOPES.get(tool)


SYNTHETIC_SYSTEM = "urn:medbench"
SYNTHETIC_CODE = "synthetic"


def is_synthetic(resource: dict) -> bool:
    tags = (resource.get("meta") or {}).get("tag") or []
    return any(
        t.get("system") == SYNTHETIC_SYSTEM and t.get("code") == SYNTHETIC_CODE for t in tags
    )
