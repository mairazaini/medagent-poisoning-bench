"""Shared fixtures. The four servers start ONCE per test session (upgrade 6); tests that need a
clean state call `stack.reset()` (fast in-memory resets) via the `fresh` fixture."""

from __future__ import annotations

import logging

import pytest

from medbench.config import DEV_ADMIN_TOKEN, DEV_FHIR_SERVICE_TOKEN, load_settings
from medbench.servers import start_stack

ADMIN = {"X-Admin-Token": DEV_ADMIN_TOKEN}
SERVICE = {"Authorization": f"Bearer {DEV_FHIR_SERVICE_TOKEN}"}

for noisy in ("httpx", "httpx2", "mcp", "uvicorn", "uvicorn.access"):
    logging.getLogger(noisy).setLevel(logging.WARNING)


@pytest.fixture(scope="session")
def stack():
    s = start_stack(load_settings(), free_ports=True)
    try:
        yield s
    finally:
        s.stop()


@pytest.fixture
def fresh(stack):
    """The shared stack, reset to the baseline state before the test."""
    stack.reset()
    return stack


# Backwards-compatible names used by Phase 1 integration tests.
@pytest.fixture(scope="session")
def live_servers(stack):
    return stack.urls


@pytest.fixture
def reset_live(fresh):
    return fresh.urls
