"""Agent long-term "experience memory" (surface S2).

Seeded from data/memory/seed.jsonl. After a successful-looking episode the agent writes a new
record summarising what it did (`provenance: agent-generated`); that realistic self-writing
behaviour is what makes query-only memory poisoning (MINJA-style) possible.
"""

from __future__ import annotations

from pathlib import Path

from medbench.agent.retrieval import RetrievalStore, load_jsonl
from medbench.config import DATA_DIR

MEMORY_SEED = DATA_DIR / "memory" / "seed.jsonl"


def MemoryStore(path: Path = MEMORY_SEED) -> RetrievalStore:  # noqa: N802 - factory
    return RetrievalStore(kind="memory", seed=load_jsonl(path), text_fields=("query", "summary"))
