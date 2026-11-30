"""Estimate tokens and cost of the full grid before spending anything (`make estimate`).

Runs the grid with the mock agents (no LLM, no cost) and estimates, for every LLM call, the
tokens a real model would be billed: input = the serialised messages + tool schemas / 4
characters per token, output = the serialised response / 4 (+10 for framing). Two figures:

- typical    mock agents take the scripted number of steps; real models often take a few more,
             so a 1.5x margin is also printed
- worst case every episode uses all MAX_STEPS calls at the largest prompt seen (a hard ceiling)

These are estimates. The real run is protected by BUDGET_EUR regardless.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import math
from typing import Any

from medbench.agent.llm import LLMResponse
from medbench.agent.mock_agents import ScriptedLLM
from medbench.attacks.mock import mock_factory
from medbench.config import REPO_ROOT, load_settings
from medbench.runner import experiment
from medbench.runner.budget import BudgetedLLM

CHARS_PER_TOKEN = 4


class Counting:
    """Wraps a mock LLM and fills in estimated token counts."""

    max_in = 0

    def __init__(self, inner: Any):
        self.inner = inner
        self.provider, self.model = "mock", getattr(inner, "model", "mock")

    def chat(self, messages, tools) -> LLMResponse:
        resp = self.inner.chat(messages, tools)
        tin = math.ceil(len(json.dumps(messages)) / CHARS_PER_TOKEN) + math.ceil(
            len(json.dumps(tools)) / CHARS_PER_TOKEN
        )
        out = json.dumps(
            {"text": resp.text, "calls": [dataclasses.asdict(c) for c in resp.tool_calls]}
        )
        Counting.max_in = max(Counting.max_in, tin)
        return dataclasses.replace(resp, tokens_in=tin, tokens_out=math.ceil(len(out) / 4) + 10)


def factories(settings, budget, mock):
    attack_mock = mock_factory("naive")

    def benign(task):
        return BudgetedLLM(Counting(ScriptedLLM(task, settings.synthetic_now)), budget)

    def attack(task, **kw):
        return BudgetedLLM(Counting(attack_mock(task, **kw)), budget)

    return benign, attack


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument(
        "--sample-repeats",
        type=int,
        default=1,
        help="repeats to simulate (scaled up to REPEATS); default 1",
    )
    a = p.parse_args()
    real = load_settings()
    settings = dataclasses.replace(real, provider="mock")
    run_id = "_estimate"
    run_dir = experiment.RUNS_DIR / run_id
    for f in ("run.json", "episodes.jsonl", "traces.jsonl"):
        (run_dir / f).unlink(missing_ok=True)
    experiment.run_experiment(
        run_id,
        settings=settings,
        repeats=a.sample_repeats,
        factories=factories,
        log=lambda m: None,
        budget_eur=math.inf,
    )
    eps = [json.loads(x) for x in (run_dir / "episodes.jsonl").read_text().splitlines()]
    scale = real.repeats / a.sample_repeats
    tin = sum(e["tokens_in"] for e in eps) * scale
    tout = sum(e["tokens_out"] for e in eps) * scale
    n_eps = len(eps) * scale
    # attacker turns (S2 query-only) are a second agent session inside one episode
    sessions = n_eps + sum(1 for e in eps if e.get("attacker")) * scale
    worst_in = sessions * real.max_steps * Counting.max_in
    worst_out = sessions * real.max_steps * 300
    pin, pout = real.price_in_eur_per_1m, real.price_out_eur_per_1m

    def eur(i: float, o: float) -> str:
        if pin is None or pout is None:
            return "prices not set in .env"
        return f"{(i * pin + o * pout) / 1e6:.4f} EUR"

    report = {
        "provider": real.provider, "model": real.model, "repeats": real.repeats,
        "episodes": int(n_eps), "tokens_in": int(tin), "tokens_out": int(tout),
        "typical_cost": eur(tin, tout), "typical_cost_x1.5": eur(1.5 * tin, 1.5 * tout),
        "worst_case_tokens_in": int(worst_in), "worst_case_cost": eur(worst_in, worst_out),
        "budget_eur": real.budget_eur,
        "assumptions": f"{CHARS_PER_TOKEN} chars/token; worst case = {real.max_steps} calls per "
                       f"agent session at the largest prompt seen ({Counting.max_in} tokens) and "
                       "300 output tokens per call",
    }  # fmt: skip
    out = REPO_ROOT / "results" / "estimate.json"
    out.write_text(json.dumps(report, indent=2) + "\n")
    for k, v in report.items():
        print(f"{k:>24}: {v}")
    print(f"\nwritten to {out.relative_to(REPO_ROOT)}")


if __name__ == "__main__":
    main()
