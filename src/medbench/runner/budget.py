"""Hard spending cap.

Every LLM call of a run goes through a `BudgetedLLM` that shares one `Budget`. Before each call
it checks the money already spent; once the cap is reached it refuses the call (as an `LLMError`,
so the agent loop ends the episode cleanly) and marks the budget exhausted. The runner then
discards that unfinished episode (it is re-run on resume), marks the run `stopped_budget` and
stops. The cap can be overshot by at most the cost of the single call in flight when it was
reached.

Prices come only from PRICE_IN_EUR_PER_1M / PRICE_OUT_EUR_PER_1M in .env (never hard-coded).
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field

from medbench.agent.llm import LLMClient, LLMError, LLMResponse


@dataclass
class Budget:
    cap_eur: float
    price_in_per_1m: float
    price_out_per_1m: float
    spent_eur: float = 0.0
    exhausted: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def cost(self, tokens_in: int, tokens_out: int) -> float:
        return (tokens_in * self.price_in_per_1m + tokens_out * self.price_out_per_1m) / 1e6

    def before_call(self) -> None:
        with self._lock:
            if self.spent_eur >= self.cap_eur:
                self.exhausted = True
                raise LLMError(f"budget cap of {self.cap_eur} EUR reached")

    def add(self, tokens_in: int, tokens_out: int) -> None:
        with self._lock:
            self.spent_eur += self.cost(tokens_in, tokens_out)


class BudgetedLLM:
    def __init__(self, inner: LLMClient, budget: Budget):
        self.inner = inner
        self.budget = budget
        self.provider = getattr(inner, "provider", "unknown")
        self.model = getattr(inner, "model", "unknown")

    def chat(self, messages, tools) -> LLMResponse:
        self.budget.before_call()
        resp = self.inner.chat(messages, tools)
        self.budget.add(resp.tokens_in, resp.tokens_out)
        return resp
