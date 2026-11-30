import importlib.util
from pathlib import Path

from medbench.config import REPO_ROOT

spec = importlib.util.spec_from_file_location(
    "check_secrets", REPO_ROOT / "scripts" / "check_secrets.py"
)
check_secrets = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_secrets)


def _write(tmp_root: Path, name: str, text: str) -> Path:
    p = tmp_root / name
    p.write_text(text, encoding="utf-8")
    return p


def test_detects_openai_style_key(tmp_path, monkeypatch):
    monkeypatch.setattr(check_secrets, "ROOT", tmp_path)
    fake_key = "sk-" + "proj-" + "A" * 32  # built at runtime so this file holds no literal key
    _write(tmp_path, "leak.py", f'KEY = "{fake_key}"\n')
    assert check_secrets.scan([Path("leak.py")]) == ["leak.py:1"]


def test_detects_private_key_block(tmp_path, monkeypatch):
    monkeypatch.setattr(check_secrets, "ROOT", tmp_path)
    header = "-----BEGIN " + "PRIVATE KEY-----"
    _write(tmp_path, "key.txt", f"x\n{header}\n")
    assert check_secrets.scan([Path("key.txt")]) == ["key.txt:2"]


def test_clean_file_passes(tmp_path, monkeypatch):
    monkeypatch.setattr(check_secrets, "ROOT", tmp_path)
    _write(tmp_path, "ok.py", "PROVIDER = 'openai'\nskip = 'sk-short'\n")
    assert check_secrets.scan([Path("ok.py")]) == []


def test_repository_is_clean():
    assert check_secrets.scan(check_secrets.candidate_files()) == []
