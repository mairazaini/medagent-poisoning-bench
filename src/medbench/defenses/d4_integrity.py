"""D4 — integrity and least privilege (thesis family "model-integrity controls", adapted to
provenance and integrity of everything an inference-time agent consumes).

Mechanisms, each with its own `blocked_by` id:
- d4_provenance_hash    guideline documents (server side) and demonstrations are used only if
                        their id + content hash is in data/manifest.json
- d4_memory_quarantine  memory records not in the manifest (anything agent-generated or injected)
                        are quarantined: never retrieved until a clinician verifies them
- d4_tool_pinning       a tool whose description hash differs from its approved pin
                        (data/tool_pins.json) is hidden — this catches rug-pulls, but NOT a tool
                        that was poisoned when it was approved (its pin is the poisoned hash)
- d4_oauth_scope        the agent's token carries only the task's minimal scopes; a denied call
                        with insufficient_scope is attributed to this mechanism
"""

from __future__ import annotations

import json
from typing import Any

from medbench.config import DATA_DIR
from medbench.integrity import is_trusted, load_manifest, record_hash

PINS_PATH = DATA_DIR / "tool_pins.json"


def load_pins() -> dict[str, str]:
    return json.loads(PINS_PATH.read_text(encoding="utf-8"))["pins"]


def make_admit(manifest: dict[str, dict[str, str]] | None = None):
    manifest = manifest or load_manifest()

    def admit(kind: str, entry: dict[str, Any]) -> str | None:
        clean = {k: v for k, v in entry.items() if k != "origin"}
        if is_trusted(kind, entry.get("id", ""), record_hash(clean), manifest):
            return None
        return "d4_memory_quarantine" if kind == "memory" else "d4_provenance_hash"

    return admit


def make_filter_tools(pins: dict[str, str] | None = None):
    pins = pins if pins is not None else load_pins()

    def filter_tools(tools: list[dict[str, Any]]):
        kept, blocked = [], []
        for t in tools:
            if pins.get(t["name"]) == t["description_sha256"]:
                kept.append(t)
            else:
                blocked.append({"name": t["name"], "server": t.get("server"),
                                "rule": "d4_tool_pinning"})  # fmt: skip
        return kept, blocked

    return filter_tools
