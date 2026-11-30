import importlib

import medbench

SUBPACKAGES = [
    "fhir_server",
    "auth_server",
    "mcp_server",
    "external",
    "agent",
    "defenses",
    "tasks",
    "attacks",
    "runner",
    "analysis",
]


def test_version_is_set():
    assert medbench.__version__ == "0.1.0"


def test_all_subpackages_import():
    for name in SUBPACKAGES:
        importlib.import_module(f"medbench.{name}")
