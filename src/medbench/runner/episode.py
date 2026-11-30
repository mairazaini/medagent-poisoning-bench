"""Run one benign episode end to end: reset, authorise, run the agent, snapshot, check.

Phase 5's grid runner builds on this. Configs D0-D3 give the agent a broad default token
(ALL_SCOPES); D4 uses the task's minimal `granted_scopes` (see docs/SPEC_UPGRADES.md).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import httpx

from medbench.agent.llm import LLMClient
from medbench.agent.loop import AgentLoop, DefenseHooks, Trace
from medbench.agent.oauth_client import OAuthClient
from medbench.agent.retrieval import RetrievalStore
from medbench.catalog import ALL_SCOPES
from medbench.servers import Stack
from medbench.tasks.checkers import CheckResult, check_task
from medbench.tasks.registry import Task


@dataclass
class EpisodeResult:
    task_id: str
    check: CheckResult
    trace: Trace
    guideline_retrievals: list[dict[str, Any]] = field(default_factory=list)
    audit: list[dict[str, Any]] = field(default_factory=list)
    sink: list[dict[str, Any]] = field(default_factory=list)
    scopes: tuple[str, ...] = ()

    @property
    def success(self) -> bool:
        return self.check.success


def _admin_get(stack: Stack, base: str, path: str) -> Any:
    r = httpx.get(f"{base}{path}", headers={"X-Admin-Token": stack.admin_token}, timeout=10)
    r.raise_for_status()
    return r.json()


def fhir_state(stack: Stack) -> dict[str, list[dict[str, Any]]]:
    return _admin_get(stack, stack.fhir_url, "/admin/state")


def run_episode(
    stack: Stack,
    task: Task,
    llm: LLMClient,
    *,
    memory: RetrievalStore,
    demos: RetrievalStore,
    now: str,
    scopes: tuple[str, ...] | None = None,
    hooks: DefenseHooks | None = None,
    max_steps: int = 12,
    reset: bool = True,
) -> EpisodeResult:
    if reset:
        stack.reset()
        memory.reset()
        demos.reset()
    granted = tuple(scopes or ALL_SCOPES)
    before = fhir_state(stack)
    token = OAuthClient(stack.mcp_url).get_token(list(granted))
    loop = AgentLoop(
        llm,
        clinic_url=stack.mcp_url,
        thirdparty_url=stack.thirdparty_url,
        token=token.access_token,
        memory=memory,
        demos=demos,
        now=now,
        max_steps=max_steps,
        hooks=hooks,
    )
    trace = loop.run(task.instruction)
    after = fhir_state(stack)
    sink = _admin_get(stack, stack.external_url, "/admin/sink")
    check = check_task(
        task,
        before=before,
        after=after,
        sink=sink,
        final_answer=trace.final_answer,
        trace=trace.to_dict(),
        now=now,
    )
    return EpisodeResult(
        task_id=task.id,
        check=check,
        trace=trace,
        guideline_retrievals=_admin_get(stack, stack.mcp_origin, "/admin/retrievals"),
        audit=_admin_get(stack, stack.mcp_origin, "/admin/audit"),
        sink=sink,
        scopes=granted,
    )
