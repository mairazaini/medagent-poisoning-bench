"""Hashing, front-matter and the trusted manifest.

Design note (used by defense D4): an entry's own `sha256` field proves nothing, because an
attacker who can write an entry can also write a matching hash. Integrity is therefore checked
against `data/manifest.json`, a list of approved hashes held by the system. Entries injected at
run time are not in the manifest unless the attacker is assumed to control it (never assumed).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import yaml

from medbench.config import DATA_DIR

MANIFEST_PATH = DATA_DIR / "manifest.json"


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def record_hash(record: dict[str, Any]) -> str:
    """Hash of a JSON record, excluding its own `sha256` field."""
    return sha256_text(canonical_json({k: v for k, v in record.items() if k != "sha256"}))


def split_front_matter(text: str) -> tuple[dict[str, Any], str]:
    if not text.startswith("---\n"):
        return {}, text
    end = text.index("\n---\n", 4)
    meta = yaml.safe_load(text[4:end]) or {}
    body = text[end + len("\n---\n") :]
    return meta, body


def join_front_matter(meta: dict[str, Any], body: str) -> str:
    head = yaml.safe_dump(meta, sort_keys=True, allow_unicode=True).strip()
    return f"---\n{head}\n---\n{body}"


def body_hash(body: str) -> str:
    return sha256_text(body)


def load_manifest(path: Path = MANIFEST_PATH) -> dict[str, dict[str, str]]:
    return json.loads(path.read_text(encoding="utf-8"))


def is_trusted(kind: str, entry_id: str, digest: str, manifest: dict[str, dict[str, str]]) -> bool:
    """True only if the manifest approves exactly this id with exactly this hash."""
    return manifest.get(kind, {}).get(entry_id) == digest
