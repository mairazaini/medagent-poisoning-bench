from pathlib import Path

import pytest

from medbench.config import REPO_ROOT, load_settings, parse_env_file

ENV_KEYS = [
    "PROVIDER",
    "MODEL",
    "OPENAI_API_KEY",
    "BUDGET_EUR",
    "PRICE_IN_EUR_PER_1M",
    "PRICE_OUT_EUR_PER_1M",
    "REPEATS",
    "MCP_PORT",
]


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for key in ENV_KEYS:
        monkeypatch.delenv(key, raising=False)


def test_defaults_without_env_file(tmp_path: Path):
    s = load_settings(tmp_path / "missing.env")
    assert s.provider == "mock"
    assert s.model == "gpt-4o-mini"
    assert s.openai_api_key is None
    assert s.repeats == 3
    assert s.price_in_eur_per_1m is None
    assert s.mcp_url == "http://127.0.0.1:9003/mcp"


def test_env_file_is_parsed(tmp_path: Path):
    f = tmp_path / ".env"
    f.write_text(
        "# comment\nPROVIDER=ollama\nMODEL='qwen2.5:7b'\nBUDGET_EUR=1.5  # cap\n"
        "PRICE_IN_EUR_PER_1M=0\nPRICE_OUT_EUR_PER_1M=0\n\nnot a line\n",
        encoding="utf-8",
    )
    s = load_settings(f)
    assert s.provider == "ollama"
    assert s.model == "qwen2.5:7b"
    assert s.budget_eur == 1.5
    assert s.price_in_eur_per_1m == 0.0


def test_real_env_overrides_file(tmp_path: Path, monkeypatch):
    f = tmp_path / ".env"
    f.write_text("PROVIDER=ollama\n", encoding="utf-8")
    monkeypatch.setenv("PROVIDER", "openai")
    assert load_settings(f).provider == "openai"


def test_invalid_provider_rejected(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("PROVIDER", "gemini")
    with pytest.raises(ValueError):
        load_settings(tmp_path / "missing.env")


def test_redacted_never_contains_key(tmp_path: Path, monkeypatch):
    fake = "test-key-" + "x" * 30
    monkeypatch.setenv("OPENAI_API_KEY", fake)
    s = load_settings(tmp_path / "missing.env")
    shown = s.redacted()
    assert shown["openai_api_key"] == "set"
    assert fake not in repr(shown)


def test_env_example_has_no_values_for_secrets():
    values = parse_env_file(REPO_ROOT / ".env.example")
    assert values["OPENAI_API_KEY"] == ""
    # prices must be filled in by the user from the provider's pricing page
    assert values["PRICE_IN_EUR_PER_1M"] == ""
    assert values["PRICE_OUT_EUR_PER_1M"] == ""
