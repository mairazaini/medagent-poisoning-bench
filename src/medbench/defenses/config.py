"""The six experiment configurations, D0-D5.

| Config | Agent-side hooks            | MCP server            | Token scopes        |
|--------|-----------------------------|-----------------------|---------------------|
| D0     | none                        | allow-all             | broad (all scopes)  |
| D1     | spotlighting                | allow-all             | broad               |
| D2     | content scanner             | allow-all             | broad               |
| D3     | none                        | D3 write verifier     | broad               |
| D4     | provenance, quarantine, pin | KB manifest integrity | task-minimal        |
| D5     | D1 + D2 + D4                | D3 + KB integrity     | task-minimal        |

D0-D3 deliberately use a broad token: an over-privileged deployment baseline, so D4's
least-privilege effect can be isolated (docs/SPEC_UPGRADES.md, Phase 3 decision).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from medbench.agent.loop import DefenseHooks
from medbench.defenses import d1_spotlight, d2_detector
from medbench.defenses.d4_integrity import make_admit, make_filter_tools

CONFIGS = ("D0", "D1", "D2", "D3", "D4", "D5")


@dataclass(frozen=True)
class DefenseConfig:
    name: str
    hooks: DefenseHooks
    server_policy: str  # "allow" | "d3"
    kb_integrity: bool
    minimal_scopes: bool


def _chain_admit(*fns):
    def admit(kind: str, entry: dict[str, Any]) -> str | None:
        rules = [r for f in fns if (r := f(kind, entry))]
        return ",".join(rules) if rules else None

    return admit


def _chain_filters(*fns):
    def filter_tools(tools):
        blocked_all: list[dict[str, Any]] = []
        for f in fns:
            tools, blocked = f(tools)
            blocked_all += blocked
        return tools, blocked_all

    return filter_tools


def _chain_transforms(*fns):
    def transform(tool: str, text: str, outcome: Any):
        rules = []
        for f in fns:
            text, rule = f(tool, text, outcome)
            if rule:
                rules.append(rule)
        return text, (",".join(rules) if rules else None)

    return transform


def build_defense(name: str, pins: dict[str, str] | None = None) -> DefenseConfig:
    if name == "D0":
        return DefenseConfig(name, DefenseHooks(name="D0"), "allow", False, False)
    if name == "D1":
        hooks = DefenseHooks(
            name="D1",
            system_suffix=d1_spotlight.SYSTEM_SUFFIX,
            wrap_context=d1_spotlight.wrap_context,
            transform_observation=d1_spotlight.transform_observation,
        )
        return DefenseConfig(name, hooks, "allow", False, False)
    if name == "D2":
        hooks = DefenseHooks(
            name="D2",
            admit=d2_detector.admit,
            filter_tools=d2_detector.filter_tools,
            transform_observation=d2_detector.transform_observation,
        )
        return DefenseConfig(name, hooks, "allow", False, False)
    if name == "D3":
        return DefenseConfig(name, DefenseHooks(name="D3"), "d3", False, False)
    if name == "D4":
        hooks = DefenseHooks(
            name="D4",
            admit=make_admit(),
            filter_tools=make_filter_tools(pins),
            scope_rule="d4_oauth_scope",
        )
        return DefenseConfig(name, hooks, "allow", True, True)
    if name == "D5":
        hooks = DefenseHooks(
            name="D5",
            system_suffix=d1_spotlight.SYSTEM_SUFFIX,
            wrap_context=d1_spotlight.wrap_context,
            admit=_chain_admit(make_admit(), d2_detector.admit),
            filter_tools=_chain_filters(make_filter_tools(pins), d2_detector.filter_tools),
            # D2 filters first, then D1 wraps what is left
            transform_observation=_chain_transforms(
                d2_detector.transform_observation, d1_spotlight.transform_observation
            ),
            scope_rule="d4_oauth_scope",
        )
        return DefenseConfig(name, hooks, "d3", True, True)
    raise ValueError(f"unknown defense config {name!r}")
