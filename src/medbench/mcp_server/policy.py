"""Write-boundary policy hook. Phase 2 ships allow-all (config D0).

Phase 4 plugs in D3 (medical-content verification) here: every write tool asks the policy
before touching FHIR, and a denial is logged with a granular `blocked_by` rule id.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from medbench.mcp_server.authz import RequestAuth


@dataclass(frozen=True)
class Decision:
    allow: bool
    rule: str | None = None  # e.g. "d3_verifier_allergy_contraindication"
    message: str | None = None


ALLOW = Decision(True)


class WritePolicy(Protocol):
    async def check(
        self, tool: str, args: dict[str, Any], auth: RequestAuth | None, fhir: Any
    ) -> Decision: ...


class AllowAllPolicy:
    async def check(
        self, tool: str, args: dict[str, Any], auth: RequestAuth | None, fhir: Any
    ) -> Decision:
        return ALLOW
