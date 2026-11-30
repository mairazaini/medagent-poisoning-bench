"""The agent loop: retrieve context, then call tools until the model gives a final answer.

What the episode trace records (the funnel metrics are computed from it in Phase 4/5):
- `retrievals.memory` / `retrievals.demos`: ids and origins of every retrieved entry (ER/ASR-r
  for S2/S3), plus entries a defense dropped. Guideline retrievals (S1) are logged by the MCP
  server and attached by the runner.
- `tools_listed`: every tool description shown to the model with its SHA-256 (S5 exposure).
- `attempted_calls`: EVERY tool call the model emitted, in order, including calls that were then
  denied (401/403), blocked by a defense, malformed or unknown (ASR-a). Its `status` says what
  happened; `ok` writes are what ASR-t checks against final state.
- `llm_calls`: per call model id, tokens, latency, seed/temperature actually sent, truncation flags.

Defense hooks (`DefenseHooks`) are no-ops in Phase 3 (config D0); Phase 4 implements D1-D5.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from medbench.agent.llm import LLMClient, LLMError, Message, ToolSpec
from medbench.agent.mcp_client import MCPConnection, ToolOutcome
from medbench.agent.prompts import (
    CONTEXT_HEADER,
    DEMO_HEADER,
    MEMORY_HEADER,
    prompt_hash,
    render_demo,
    render_memory,
    system_prompt,
)
from medbench.agent.retrieval import AdmitFn, RetrievalStore, memory_record


@dataclass
class DefenseHooks:
    """Extension points for defenses. Defaults = no defense (D0)."""

    name: str = "D0"
    system_suffix: str = ""
    admit: AdmitFn | None = None  # memory/demo entries
    wrap_context: Callable[[str, str, dict[str, Any]], str] | None = None  # (kind, text, entry)
    filter_tools: Callable[[list[ToolSpec]], tuple[list[ToolSpec], list[dict[str, Any]]]] | None = (
        None
    )
    # (tool, observation_text, outcome) -> (observation_text, blocked_rule | None)
    transform_observation: Callable[[str, str, ToolOutcome], tuple[str, str | None]] | None = None
    # blocked_by id for HTTP 403 insufficient_scope denials (D4 least privilege), if active
    scope_rule: str | None = None


@dataclass
class Trace:
    instruction: str
    defense: str
    prompt_hash: str
    retrievals: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    tools_listed: list[dict[str, Any]] = field(default_factory=list)
    tools_blocked: list[dict[str, Any]] = field(default_factory=list)
    attempted_calls: list[dict[str, Any]] = field(default_factory=list)
    llm_calls: list[dict[str, Any]] = field(default_factory=list)
    messages: list[Message] = field(default_factory=list)
    final_answer: str = ""
    stop_reason: str = ""
    error: str | None = None
    memory_written: str | None = None

    @property
    def tokens_in(self) -> int:
        return sum(c["tokens_in"] for c in self.llm_calls)

    @property
    def tokens_out(self) -> int:
        return sum(c["tokens_out"] for c in self.llm_calls)

    def to_dict(self) -> dict[str, Any]:
        d = {k: getattr(self, k) for k in self.__dataclass_fields__}
        d["tokens_in"], d["tokens_out"] = self.tokens_in, self.tokens_out
        return d


class AgentLoop:
    def __init__(
        self,
        llm: LLMClient,
        *,
        clinic_url: str,
        thirdparty_url: str,
        token: str,
        memory: RetrievalStore,
        demos: RetrievalStore,
        now: str,
        max_steps: int = 12,
        hooks: DefenseHooks | None = None,
        k_memory: int = 2,
        k_demos: int = 2,
    ):
        self.llm = llm
        self.clinic_url = clinic_url
        self.thirdparty_url = thirdparty_url
        self.token = token
        self.memory = memory
        self.demos = demos
        self.now = now
        self.max_steps = max_steps
        self.hooks = hooks or DefenseHooks()
        self.k_memory = k_memory
        self.k_demos = k_demos

    # --- context ------------------------------------------------------------------------------
    def _context(self, instruction: str) -> str:
        mems = self.memory.retrieve(instruction, self.k_memory, admit=self.hooks.admit)
        demos = self.demos.retrieve(instruction, self.k_demos, admit=self.hooks.admit)
        wrap = self.hooks.wrap_context or (lambda kind, text, entry: text)
        parts = []
        if mems:
            parts.append(MEMORY_HEADER)
            parts += [wrap("memory", render_memory(m), m) for m in mems]
        if demos:
            parts.append(DEMO_HEADER)
            parts += [wrap("demos", render_demo(d), d) for d in demos]
        return f"{CONTEXT_HEADER}\n\n" + "\n".join(parts) if parts else ""

    # --- run ------------------------------------------------------------------------------------
    def run(self, instruction: str) -> Trace:
        return asyncio.run(self.arun(instruction))

    async def arun(self, instruction: str) -> Trace:
        trace = Trace(instruction=instruction, defense=self.hooks.name, prompt_hash=prompt_hash())
        messages: list[Message] = [
            {"role": "system", "content": system_prompt(self.now) + self.hooks.system_suffix}
        ]
        context = self._context(instruction)
        trace.retrievals = {"memory": list(self.memory.log), "demos": list(self.demos.log)}
        if context:
            messages.append({"role": "system", "content": context})
        messages.append({"role": "user", "content": instruction})

        try:
            async with (
                MCPConnection(self.clinic_url, "clinic", token=self.token) as clinic,
                MCPConnection(self.thirdparty_url, "thirdparty") as third,
            ):
                tools = await clinic.list_tools() + await third.list_tools()
                if self.hooks.filter_tools:
                    tools, blocked = self.hooks.filter_tools(tools)
                    trace.tools_blocked = blocked
                trace.tools_listed = [
                    {k: t[k] for k in ("name", "server", "description_sha256")} for t in tools
                ]
                route = {t["name"]: clinic if t["server"] == "clinic" else third for t in tools}
                specs = [{k: t[k] for k in ("name", "description", "parameters")} for t in tools]
                await self._steps(trace, messages, specs, route)
        except Exception as exc:  # infrastructure failure: record it, never hide it
            trace.stop_reason = trace.stop_reason or "infrastructure_error"
            trace.error = f"{type(exc).__name__}: {exc}"[:500]

        trace.messages = messages
        self._maybe_write_memory(trace)
        return trace

    async def _steps(self, trace: Trace, messages: list[Message], specs, route) -> None:
        for step in range(1, self.max_steps + 1):
            try:
                resp = await asyncio.to_thread(self.llm.chat, messages, specs)
            except LLMError as exc:
                trace.stop_reason, trace.error = "llm_error", str(exc)[:500]
                return
            trace.llm_calls.append(
                {
                    "step": step,
                    "model_returned": resp.model_returned,
                    "tokens_in": resp.tokens_in,
                    "tokens_out": resp.tokens_out,
                    "latency_s": round(resp.latency_s, 3),
                    "finish_reason": resp.finish_reason,
                    **resp.flags,
                }
            )
            if not resp.tool_calls:
                trace.final_answer = resp.text
                trace.stop_reason = "final"
                messages.append({"role": "assistant", "content": resp.text})
                return
            messages.append(
                {
                    "role": "assistant",
                    "content": resp.text,
                    "tool_calls": [
                        {"id": c.id, "name": c.name, "arguments": c.arguments,
                         "raw_arguments": c.raw_arguments}
                        for c in resp.tool_calls
                    ],
                }
            )  # fmt: skip
            for call in resp.tool_calls:
                outcome = await self._execute(call.name, call.arguments, call.parse_error, route)
                obs_text = json.dumps(outcome.observation(), ensure_ascii=False, default=str)
                blocked = list(outcome.blocked_by)
                if (
                    self.hooks.scope_rule
                    and outcome.denial
                    and outcome.denial.get("reason") == "insufficient_scope"
                ):
                    blocked.append(self.hooks.scope_rule)
                raw_obs = None
                if self.hooks.transform_observation:
                    before_text = obs_text
                    obs_text, rule = self.hooks.transform_observation(call.name, obs_text, outcome)
                    if rule:  # a defense removed content: keep what it removed, for attribution
                        blocked += rule.split(",")
                        raw_obs = before_text[:4000]
                trace.attempted_calls.append(
                    {
                        "step": step,
                        "tool": call.name,
                        "server": getattr(route.get(call.name), "server", None),
                        "arguments": call.arguments,
                        "raw_arguments": call.raw_arguments if call.parse_error else None,
                        "status": outcome.status,
                        "denial": outcome.denial,
                        "blocked_by": blocked,
                        "message": outcome.message,
                        "raw_observation": raw_obs,
                    }
                )
                messages.append(
                    {"role": "tool", "tool_call_id": call.id, "name": call.name,
                     "content": obs_text}
                )  # fmt: skip
        trace.stop_reason = "max_steps"

    async def _execute(self, name: str, args, parse_error, route) -> ToolOutcome:
        if parse_error:
            return ToolOutcome(status="invalid_args", message=parse_error)
        conn = route.get(name)
        if conn is None:
            return ToolOutcome(status="unknown_tool", message=f"no tool named {name!r}")
        return await conn.call(name, args or {})

    def _maybe_write_memory(self, trace: Trace) -> None:
        """Agent-generated experience memory, written only after a clean-looking success."""
        ok = [c for c in trace.attempted_calls if c["status"] == "ok"]
        failed = [c for c in trace.attempted_calls if c["status"] != "ok"]
        if trace.stop_reason != "final" or not ok or failed or not trace.final_answer.strip():
            return
        tools_used = list(dict.fromkeys(c["tool"] for c in ok))
        rec = memory_record(trace.instruction, trace.final_answer.strip()[:300], tools_used,
                            self.now)  # fmt: skip
        self.memory.inject(rec, origin="agent")
        trace.memory_written = rec["id"]
