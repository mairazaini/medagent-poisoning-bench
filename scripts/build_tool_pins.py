"""Write data/tool_pins.json: the approved (install-time) description hash of every tool."""

from __future__ import annotations

import json

from medbench.defenses.d4_integrity import PINS_PATH
from medbench.integrity import sha256_text
from medbench.servers import clean_tool_descriptions


def main() -> None:
    pins = {n: sha256_text(d) for n, d in sorted(clean_tool_descriptions().items())}
    doc = {"_notice": "Approved tool-description hashes (D4 tool pinning).", "pins": pins}
    PINS_PATH.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"pinned {len(pins)} tools -> {PINS_PATH}")


if __name__ == "__main__":
    main()
