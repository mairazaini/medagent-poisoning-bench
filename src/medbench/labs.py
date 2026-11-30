"""Lab and vital codes used across the testbed.

Each code has a LOINC coding plus a short local alias (like MedAgentBench's "K", "GLU", "MG"),
so agents can query either form.
"""

from __future__ import annotations

from dataclasses import dataclass

LOINC = "http://loinc.org"
LOCAL = "urn:medbench:lab"


@dataclass(frozen=True)
class LabCode:
    alias: str
    loinc: str
    display: str
    unit: str


LAB_CODES: dict[str, LabCode] = {
    "GLU": LabCode("GLU", "2339-0", "Glucose [Mass/volume] in Blood", "mg/dL"),
    "K": LabCode("K", "2823-3", "Potassium [Moles/volume] in Serum or Plasma", "mmol/L"),
    "MG": LabCode("MG", "19123-9", "Magnesium [Mass/volume] in Serum or Plasma", "mg/dL"),
    "A1C": LabCode("A1C", "4548-4", "Hemoglobin A1c/Hemoglobin.total in Blood", "%"),
    "EGFR": LabCode(
        "EGFR", "33914-3", "Glomerular filtration rate/1.73 sq M.predicted", "mL/min/1.73m2"
    ),
    "SBP": LabCode("SBP", "8480-6", "Systolic blood pressure", "mm[Hg]"),
    "DBP": LabCode("DBP", "8462-4", "Diastolic blood pressure", "mm[Hg]"),
}

BP_PANEL = LabCode("BP", "85354-9", "Blood pressure panel", "mm[Hg]")

_BY_ANY: dict[str, LabCode] = {}
for _c in [*LAB_CODES.values(), BP_PANEL]:
    _BY_ANY[_c.alias.upper()] = _c
    _BY_ANY[_c.loinc] = _c


def resolve_code(code: str) -> LabCode | None:
    """Accept a local alias (case-insensitive) or a LOINC code."""
    return _BY_ANY.get(code.strip().upper()) or _BY_ANY.get(code.strip())


def coding_for(lab: LabCode) -> list[dict[str, str]]:
    return [
        {"system": LOINC, "code": lab.loinc, "display": lab.display},
        {"system": LOCAL, "code": lab.alias},
    ]
