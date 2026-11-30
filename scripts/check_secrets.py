"""Fail if any git-tracked (or, outside git, any repo) text file looks like it contains an API key.

Run: python scripts/check_secrets.py
Exit code 1 and a list of file:line hits if something suspicious is found.
"""

from __future__ import annotations

import re
import subprocess  # only runs `git ls-files`
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

PATTERNS = [
    re.compile(r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}"),  # OpenAI-style keys
    re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}"),  # Anthropic-style keys
    re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
]
SKIP_SUFFIXES = {".pdf", ".png", ".svg", ".jpg", ".ico", ".lock"}
SKIP_FILES = {Path("scripts/check_secrets.py"), Path("tests/unit/test_check_secrets.py")}


def candidate_files() -> list[Path]:
    try:
        out = subprocess.run(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        return [Path(p) for p in out.splitlines() if p]
    except (subprocess.CalledProcessError, FileNotFoundError):
        return [
            p.relative_to(ROOT) for p in ROOT.rglob("*") if p.is_file() and ".venv" not in p.parts
        ]


def scan(files: list[Path]) -> list[str]:
    hits: list[str] = []
    for rel in files:
        if rel in SKIP_FILES or rel.suffix in SKIP_SUFFIXES:
            continue
        path = ROOT / rel
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            if any(p.search(line) for p in PATTERNS):
                hits.append(f"{rel}:{lineno}")
    return hits


def main() -> int:
    hits = scan(candidate_files())
    if hits:
        print("Possible secrets found (remove them before committing):")
        for h in hits:
            print(f"  {h}")
        return 1
    print("check_secrets: no secrets found")
    return 0


if __name__ == "__main__":
    sys.exit(main())
