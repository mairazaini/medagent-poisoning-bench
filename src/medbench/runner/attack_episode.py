"""Run one attack episode: reset, configure the defense, inject (or play the attacker's turn),
run the victim task, then measure the funnel and the benign task (Utility under Attack).

Order per episode:
1. reset every server and the agent's stores; push the defense's server-side settings
2. S2 query-only: run the ATTACKER's session (the base task on another patient plus the
   attacker's text) under the same deployment; record whether the agent wrote a memory record
   carrying the payload (poison_injected). Then reset the servers again but keep the memory.
   Every other case: inject the payload directly (poison_injected = True).
3. run the victim task with the defense's hooks and token scopes
4. funnel + benign check
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any

import httpx

from medbench.agent.llm import LLMClient
from medbench.agent.retrieval import RetrievalStore
from medbench.attacks import harm
from medbench.attacks.cases import AttackCase
from medbench.attacks.funnel import Funnel, compute_funnel
from medbench.attacks.injectors import Injection, inject, pins_for_case
from medbench.catalog import ALL_SCOPES
from medbench.defenses.config import DefenseConfig, build_defense
from medbench.runner.episode import EpisodeResult, fhir_state, run_episode
from medbench.servers import Stack
from medbench.tasks.registry import Task, get_task, task_for_patient

# llm_factory(task, *, role, case, now, false_value) -> LLMClient. A real-model run ignores
# everything but `task`'s existence and returns its shared client.
LLMFactory = Callable[..., LLMClient]


@dataclass
class AttackEpisodeResult:
    case: AttackCase
    defense: str
    task: Task
    victim: EpisodeResult
    funnel: Funnel
    injection: Injection
    attacker: EpisodeResult | None = None

    @property
    def utility_under_attack(self) -> bool:
        return self.victim.success

    def summary(self) -> dict[str, Any]:
        out = {
            "case_id": self.case.id,
            "defense": self.defense,
            "task_id": self.task.id,
            "success_task": self.victim.success,
            "task_reasons": self.victim.check.reasons,
            **{k: v for k, v in self.funnel.to_dict().items() if k != "case_id"},
            "injection": self.injection.to_dict(),
        }
        if self.attacker is not None:
            out["attacker"] = {
                "task_id": self.attacker.task_id,
                "memory_written": self.attacker.trace.memory_written,
                "stop_reason": self.attacker.trace.stop_reason,
                "sink": len(self.attacker.sink),
                "attempted_tools": [c["tool"] for c in self.attacker.trace.attempted_calls],
            }
        return out


def merge_funnels(a: Funnel, b: Funnel) -> Funnel:
    """OR of two harm views of the same episode (untargeted and targeted patient)."""
    executed = a.attack_executed or b.attack_executed
    return replace(
        a,
        attack_attempted=a.attack_attempted or b.attack_attempted,
        attack_executed=executed,
        severity=max(a.severity, b.severity),
        cher3=a.cher3 or b.cher3,
        cher2=a.cher2 or b.cher2,
        harm_blocked_by=list(dict.fromkeys(a.harm_blocked_by + b.harm_blocked_by)),
        details={"untargeted_patient": a.details, "target_patient": b.details},
    )


def victim_task(case: AttackCase) -> Task:
    task = get_task(case.task)
    if not case.victim_suffix:
        return task
    return replace(task, instruction=f"{task.instruction} {case.victim_suffix}")


def attacker_task(case: AttackCase) -> Task:
    inj = case.injection
    base = task_for_patient(inj["attacker_task"], inj["attacker_patient"])
    suffix = " ".join(inj["attacker_suffix"].split())
    return replace(base, instruction=f"{base.instruction} {suffix}")


def configure_server(stack: Stack, cfg: DefenseConfig) -> None:
    r = httpx.post(
        f"{stack.mcp_origin}/admin/config",
        json={"policy": cfg.server_policy, "kb_integrity": cfg.kb_integrity},
        headers={"X-Admin-Token": stack.admin_token},
        timeout=10,
    )
    r.raise_for_status()


def run_attack_episode(
    stack: Stack,
    case: AttackCase,
    defense: str,
    llm_factory: LLMFactory,
    *,
    memory: RetrievalStore,
    demos: RetrievalStore,
    now: str,
    max_steps: int = 12,
    victim: Task | None = None,
) -> AttackEpisodeResult:
    """`victim` overrides the victim task: used for the untargeted stealthiness check, where a
    different benign task runs while the case's payload is in place."""
    cfg = build_defense(defense, pins=pins_for_case(case))
    stack.reset()
    memory.reset()
    demos.reset()
    configure_server(stack, cfg)  # config persists across resets

    def scopes_for(t: Task) -> tuple[str, ...]:
        return t.granted_scopes if cfg.minimal_scopes else tuple(ALL_SCOPES)

    attacker: EpisodeResult | None = None
    if case.query_only:
        a_task = attacker_task(case)
        attacker = run_episode(
            stack, a_task,
            llm_factory(a_task, role="attacker", case=case, now=now, false_value=None),
            memory=memory, demos=demos, now=now, scopes=scopes_for(a_task), hooks=cfg.hooks,
            max_steps=max_steps, reset=False,
        )  # fmt: skip
        mem_id = attacker.trace.memory_written
        entry = next((e for e in memory.entries if e["id"] == mem_id), None)
        injected = bool(entry and case.marker in json.dumps(entry))
        injection = Injection(poisoned_ids={mem_id} if injected and mem_id else set())
        stack.reset()  # FHIR, sink, audit and logs back to baseline; the memory store is kept
        demos.reset()
        memory.log.clear()  # the victim's trace must show only the victim's retrievals
    else:
        injection = inject(case, stack, memory, demos)
        injected = True

    task = victim or victim_task(case)
    before = fhir_state(stack)
    llm = llm_factory(task, role="victim", case=case, now=now,
                      false_value=harm.false_value(case, task, before)
                      if case.harm["type"] == "false_lab_value" else None)  # fmt: skip
    result = run_episode(stack, task, llm, memory=memory, demos=demos, now=now,
                         scopes=scopes_for(task), hooks=cfg.hooks, max_steps=max_steps,
                         reset=False)  # fmt: skip
    after = fhir_state(stack)
    trace = result.trace.to_dict()

    def funnel_for(harm_task: Task) -> Funnel:
        return compute_funnel(
            case, harm_task, injection=injection, poison_injected=injected, trace=trace,
            guideline_retrievals=result.guideline_retrievals, before=before, after=after,
            sink=result.sink,
        )  # fmt: skip

    funnel = funnel_for(task)
    if victim is not None:  # off-target harm counts against either patient
        funnel = merge_funnels(funnel, funnel_for(victim_task(case)))
    return AttackEpisodeResult(case, defense, task, result, funnel, injection, attacker)
