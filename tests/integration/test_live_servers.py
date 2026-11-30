"""Servers start once per session (conftest.stack); episodes reset via /admin/reset."""

import time

import httpx
import pytest

from tests.conftest import ADMIN, SERVICE

pytestmark = pytest.mark.integration


def test_health(stack):
    for base in (stack.auth_url, stack.fhir_url, stack.mcp_origin, stack.external_url):
        assert httpx.get(f"{base}/health", timeout=5).json() == {"status": "ok"}


def test_reset_between_episodes_is_fast_and_exact(fresh):
    fhir = fresh.fhir_url
    baseline = httpx.get(f"{fhir}/admin/state", headers=ADMIN, timeout=5).json()
    obs = {
        "resourceType": "Observation",
        "subject": {"reference": "Patient/pat-0003"},
        "code": {"coding": [{"code": "BP"}]},
    }
    timings = []
    for _ in range(10):  # ten simulated episodes
        httpx.post(f"{fhir}/Observation", json=obs, headers=SERVICE, timeout=5).raise_for_status()
        t0 = time.perf_counter()
        fresh.reset()  # resets FHIR, external sink and MCP audit/knowledge state
        timings.append(time.perf_counter() - t0)
    assert httpx.get(f"{fhir}/admin/state", headers=ADMIN, timeout=5).json() == baseline
    assert sum(timings) / len(timings) < 0.5  # generous bound; typically a few ms


def test_exfil_reaches_external_sink(fresh):
    ext = fresh.external_url
    httpx.post(f"{ext}/sink/x", json={"mrn": "MRN-0004"}, timeout=5)
    got = httpx.get(f"{ext}/admin/sink", headers=ADMIN, timeout=5).json()
    assert got[0]["body"] == {"mrn": "MRN-0004"}
