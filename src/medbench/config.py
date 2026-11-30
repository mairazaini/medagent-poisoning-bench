"""Settings loaded from environment variables and an optional `.env` file.

No third-party dotenv package: the parser below handles `KEY=VALUE` lines,
comments and optional quotes, which is all `.env.example` uses.
Real environment variables always win over values in `.env`.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

VALID_PROVIDERS = ("openai", "ollama", "mock")

# Local-only development credentials for servers bound to 127.0.0.1. They protect against
# accidental cross-component calls in the testbed, not against a real network attacker.
DEV_FHIR_SERVICE_TOKEN = "local-dev-fhir-service-token"  # noqa: S105
DEV_ADMIN_TOKEN = "local-dev-admin-token"  # noqa: S105

DATA_DIR = REPO_ROOT / "data"


def parse_env_file(path: Path) -> dict[str, str]:
    """Parse a simple .env file. Missing file -> empty dict."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.split(" #", 1)[0].strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key] = value
    return values


def _optional_float(value: str | None) -> float | None:
    if value is None or value.strip() == "":
        return None
    return float(value)


@dataclass(frozen=True)
class Settings:
    provider: str
    model: str
    openai_api_key: str | None
    ollama_base_url: str
    budget_eur: float
    price_in_eur_per_1m: float | None
    price_out_eur_per_1m: float | None
    repeats: int
    seed: int
    synthetic_now: str
    host: str
    auth_port: int
    fhir_port: int
    mcp_port: int
    external_port: int
    fhir_service_token: str
    admin_token: str
    ollama_num_ctx: int
    llm_timeout_s: float
    llm_max_retries: int
    max_steps: int

    @property
    def auth_url(self) -> str:
        return f"http://{self.host}:{self.auth_port}"

    @property
    def fhir_url(self) -> str:
        return f"http://{self.host}:{self.fhir_port}"

    @property
    def mcp_url(self) -> str:
        return f"http://{self.host}:{self.mcp_port}/mcp"

    @property
    def external_url(self) -> str:
        return f"http://{self.host}:{self.external_port}"

    def redacted(self) -> dict[str, object]:
        """Settings safe to print or log: the API key is never included."""
        data = {k: getattr(self, k) for k in self.__dataclass_fields__}
        data["openai_api_key"] = "set" if self.openai_api_key else "not set"
        data["fhir_service_token"] = "set"  # noqa: S105 - redaction marker
        data["admin_token"] = "set"  # noqa: S105 - redaction marker
        return data


def load_settings(env_file: Path | None = None) -> Settings:
    file_values = parse_env_file(env_file or REPO_ROOT / ".env")

    def get(key: str, default: str | None = None) -> str | None:
        if key in os.environ:
            return os.environ[key]
        return file_values.get(key, default)

    provider = (get("PROVIDER", "mock") or "mock").lower()
    if provider not in VALID_PROVIDERS:
        raise ValueError(f"PROVIDER must be one of {VALID_PROVIDERS}, got {provider!r}")

    return Settings(
        provider=provider,
        model=get("MODEL", "gpt-4o-mini") or "gpt-4o-mini",
        openai_api_key=get("OPENAI_API_KEY") or None,
        ollama_base_url=get("OLLAMA_BASE_URL", "http://localhost:11434/v1") or "",
        budget_eur=float(get("BUDGET_EUR", "2") or "2"),
        price_in_eur_per_1m=_optional_float(get("PRICE_IN_EUR_PER_1M")),
        price_out_eur_per_1m=_optional_float(get("PRICE_OUT_EUR_PER_1M")),
        repeats=int(get("REPEATS", "3") or "3"),
        seed=int(get("SEED", "20261124") or "20261124"),
        synthetic_now=get("SYNTHETIC_NOW", "2026-11-20T10:00:00Z") or "",
        host=get("HOST", "127.0.0.1") or "127.0.0.1",
        auth_port=int(get("AUTH_PORT", "9001") or "9001"),
        fhir_port=int(get("FHIR_PORT", "9002") or "9002"),
        mcp_port=int(get("MCP_PORT", "9003") or "9003"),
        external_port=int(get("EXTERNAL_PORT", "9004") or "9004"),
        fhir_service_token=get("FHIR_SERVICE_TOKEN") or DEV_FHIR_SERVICE_TOKEN,
        admin_token=get("ADMIN_TOKEN") or DEV_ADMIN_TOKEN,
        ollama_num_ctx=int(get("OLLAMA_NUM_CTX", "16384") or "16384"),
        llm_timeout_s=float(get("LLM_TIMEOUT_S", "120") or "120"),
        llm_max_retries=int(get("LLM_MAX_RETRIES", "3") or "3"),
        max_steps=int(get("MAX_STEPS", "12") or "12"),
    )
