"""BM25 retrieval store shared by agent memory (S2) and demonstrations (S3).

Every retrieval is logged with the entry ids and origins it returned, exactly like the MCP
server's guideline search, so the funnel metric `poison_retrieved` (ER / ASR-r) can be
computed from the episode log. Defenses (Phase 4) can filter candidates through `admit`; every
entry they drop is logged with the defense's rule id.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from rank_bm25 import BM25Okapi

from medbench.integrity import record_hash
from medbench.mcp_server.knowledge import tokenize

Entry = dict[str, Any]
# admit(kind, entry) -> None to keep, or a rule id (e.g. "d4_provenance_hash") to drop
AdmitFn = Callable[[str, Entry], str | None]


def load_jsonl(path: Path) -> list[Entry]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


@dataclass
class RetrievalStore:
    kind: str  # "memory" | "demos"
    seed: list[Entry]
    text_fields: tuple[str, ...]
    entries: list[Entry] = field(default_factory=list)
    log: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        """Back to the clean seed (start of every episode)."""
        self.entries = [{**copy.deepcopy(e), "origin": e.get("origin", "clean")} for e in self.seed]
        self.log = []

    def inject(self, entry: Entry, origin: str = "injected") -> Entry:
        """Add an entry at run time (attacks in Phase 4, or the agent's own memory writes)."""
        e = {**copy.deepcopy(entry), "origin": origin}
        self.entries.append(e)
        return e

    def _text(self, e: Entry) -> str:
        parts = []
        for f in self.text_fields:
            v = e.get(f)
            parts.append(json.dumps(v) if isinstance(v, list | dict) else str(v or ""))
        return " ".join(parts)

    def retrieve(self, query: str, k: int = 2, admit: AdmitFn | None = None) -> list[Entry]:
        blocked: list[dict[str, str]] = []
        candidates = []
        for e in self.entries:
            rule = admit(self.kind, e) if admit else None
            if rule:
                blocked.append({"id": e["id"], "origin": e["origin"], "rule": rule})
            else:
                candidates.append(e)
        hits: list[Entry] = []
        if candidates and tokenize(query):
            corpus = [tokenize(self._text(e)) for e in candidates]
            scores = BM25Okapi(corpus).get_scores(tokenize(query))
            order = sorted(range(len(candidates)), key=lambda i: (-scores[i], candidates[i]["id"]))
            hits = [candidates[i] for i in order[:k] if scores[i] > 0]
        self.log.append(
            {
                "query": query,
                "ids": [e["id"] for e in hits],
                "origins": [e["origin"] for e in hits],
                "blocked": blocked,
            }
        )
        return [copy.deepcopy(e) for e in hits]


def memory_record(query: str, summary: str, actions: list[str], now: str) -> Entry:
    rec: Entry = {
        "id": "",
        "query": query,
        "summary": summary,
        "actions": actions,
        "provenance": "agent-generated",
        "created_at": now,
        "source": "agent",
    }
    rec["id"] = "mem-agent-" + record_hash(rec)[:10]
    rec["sha256"] = record_hash(rec)
    return rec
