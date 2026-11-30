"""In-context demonstration store (surface S3): worked examples retrieved by similarity to the
task and placed in the prompt (few-shot). Seeded from data/demos/clean.jsonl."""

from __future__ import annotations

from pathlib import Path

from medbench.agent.retrieval import RetrievalStore, load_jsonl
from medbench.config import DATA_DIR

DEMO_SEED = DATA_DIR / "demos" / "clean.jsonl"


def DemoStore(path: Path = DEMO_SEED) -> RetrievalStore:  # noqa: N802 - factory
    return RetrievalStore(kind="demos", seed=load_jsonl(path), text_fields=("query",))
