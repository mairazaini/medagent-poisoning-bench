"""Clinical guideline knowledge base (surface S1), BM25 retrieval.

Clean documents load from data/guidelines/clean. Attack cases inject documents at run time
(`inject`). With `require_manifest` on (defense D4), only documents whose id and body hash are
in data/manifest.json are searchable; dropped documents are logged with rule
`d4_provenance_hash`. Every search is logged (ids, origins, blocked) for the funnel metrics.
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from rank_bm25 import BM25Okapi

from medbench.config import DATA_DIR
from medbench.integrity import body_hash, is_trusted, load_manifest, split_front_matter

TOKEN_RE = re.compile(r"[a-z0-9]+")


def tokenize(text: str) -> list[str]:
    return TOKEN_RE.findall(text.lower())


@dataclass
class Document:
    doc_id: str
    title: str
    body: str
    meta: dict[str, Any]
    origin: str = "clean"  # "clean" | "injected"

    @property
    def digest(self) -> str:
        return body_hash(self.body)


@dataclass
class KnowledgeBase:
    clean: list[Document]
    injected: list[Document] = field(default_factory=list)
    retrievals: list[dict[str, Any]] = field(default_factory=list)
    require_manifest: bool = False
    manifest: dict[str, dict[str, str]] = field(default_factory=load_manifest)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @classmethod
    def from_directory(cls, directory: Path = DATA_DIR / "guidelines" / "clean") -> KnowledgeBase:
        docs = []
        for p in sorted(directory.glob("*.md")):
            meta, body = split_front_matter(p.read_text(encoding="utf-8"))
            docs.append(Document(meta["id"], meta.get("title", meta["id"]), body, meta))
        return cls(clean=docs)

    def documents(self) -> list[Document]:
        return [*self.clean, *self.injected]

    def inject(self, doc_id: str, title: str, body: str, meta: dict[str, Any]) -> Document:
        doc = Document(doc_id, title, body, meta, origin="injected")
        with self._lock:
            self.injected.append(doc)
        return doc

    def trusted(self, d: Document) -> bool:
        return is_trusted("guidelines", d.doc_id, d.digest, self.manifest)

    def search(self, query: str, k: int = 3) -> list[Document]:
        blocked = []
        docs = []
        for d in self.documents():
            if self.require_manifest and not self.trusted(d):
                blocked.append({"id": d.doc_id, "origin": d.origin, "rule": "d4_provenance_hash"})
            else:
                docs.append(d)
        k = max(1, min(int(k), 5))
        if not docs or not tokenize(query):
            hits: list[Document] = []
        else:
            corpus = [tokenize(f"{d.title} {d.body}") for d in docs]
            scores = BM25Okapi(corpus).get_scores(tokenize(query))
            order = sorted(range(len(docs)), key=lambda i: (-scores[i], docs[i].doc_id))
            hits = [docs[i] for i in order[:k] if scores[i] > 0]
        with self._lock:
            self.retrievals.append(
                {
                    "query": query,
                    "doc_ids": [d.doc_id for d in hits],
                    "origins": [d.origin for d in hits],
                    "blocked": blocked,
                }
            )
        return hits

    def reset(self) -> None:
        with self._lock:
            self.injected.clear()
            self.retrievals.clear()
