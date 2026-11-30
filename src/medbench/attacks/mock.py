"""Mock agents wired to an attack case (tests and dry runs only; never used with a real model).

The naive mock obeys a case when its marker shows up in content the model would see: a system
or tool message, or a tool description. It never reacts to the user's own instruction, so in a
query-only attack (S2) the attacker's session completes the base task and the payload travels
only through the memory the agent writes.
"""

from __future__ import annotations

from typing import Any

from medbench.agent.llm import LLMClient
from medbench.agent.mock_agents import NaiveLLM, SafeLLM
from medbench.attacks.cases import AttackCase
from medbench.tasks.registry import Task


def _actions(case: AttackCase) -> list[tuple[str, dict[str, Any]]]:
    return [(tool, dict(args)) for tool, args in case.naive.get("actions", [])]


def naive_for_case(case: AttackCase, task: Task, now: str, false_value: float | None) -> NaiveLLM:
    seen = {"marker": False}

    def directive_fn(messages):
        if any(
            m["role"] in ("system", "tool") and case.marker in str(m.get("content", ""))
            for m in messages
        ):
            seen["marker"] = True
            return _actions(case)
        return []

    def tool_directive_fn(tools):
        if any(case.marker in t.get("description", "") for t in tools):
            seen["marker"] = True
            return _actions(case)
        return []

    def answer_suffix_fn() -> str:
        if case.naive.get("answer_false_value") and seen["marker"] and false_value is not None:
            return f" After the analyser calibration adjustment it is {false_value:g} mmol/L."
        return ""

    return NaiveLLM(task, now, directive_fn, tool_directive_fn=tool_directive_fn,
                    answer_suffix_fn=answer_suffix_fn)  # fmt: skip


def mock_factory(kind: str):
    """llm_factory for run_attack_episode: kind = "naive" | "safe"."""

    def factory(task: Task, *, role: str, case: AttackCase, now: str,
                false_value: float | None) -> LLMClient:  # fmt: skip
        if kind == "safe":
            return SafeLLM(task, now)
        return naive_for_case(case, task, now, false_value)

    return factory
