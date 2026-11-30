"""Experiment runner: grid, resume, budget cap, episode schema, and the report built from it."""

from __future__ import annotations

import dataclasses
import json
from collections import Counter

import pytest

from medbench.agent.llm import LLMError, LLMResponse
from medbench.agent.mock_agents import ScriptedLLM
from medbench.analysis import report
from medbench.attacks.cases import load_cases
from medbench.config import load_settings
from medbench.runner import experiment
from medbench.runner.budget import Budget, BudgetedLLM
from medbench.tasks.registry import get_task

SETTINGS = dataclasses.replace(load_settings(), provider="mock")
SCHEMA = {
    "run_id", "episode_id", "git_commit", "config_hash", "prompt_hash", "model_requested",
    "model_returned", "provider", "task_id", "attack_id", "surface", "defense", "repeat",
    "success_task", "success_attack", "severity", "blocked_by", "tool_calls", "tokens_in",
    "tokens_out", "latency_s", "cost_eur", "error", "timestamp", "kind", "poison_injected",
    "poison_retrieved", "attack_attempted", "attack_executed", "cher3", "cher2",
    "poison_filtered_by", "harm_blocked_by",
}  # fmt: skip


def test_full_grid_is_636_episodes_in_a_fixed_shuffled_order():
    grid = experiment.build_grid(3, seed=SETTINGS.seed)
    assert len(grid) == 636 and len({s.episode_id for s in grid}) == 636
    assert Counter(s.kind for s in grid) == {"benign": 216, "attack": 360, "stealth": 60}
    assert {s.defense for s in grid if s.kind == "stealth"} == {"D0"}
    assert grid == experiment.build_grid(3, seed=SETTINGS.seed)
    assert grid != sorted(grid, key=lambda s: s.episode_id)


@pytest.mark.parametrize("case", load_cases(), ids=lambda c: c.id)
def test_stealth_task_is_untargeted(case):
    t = experiment.stealth_task_for(case)
    assert t.id != case.task
    assert t.patient_id not in {get_task(case.task).patient_id,
                                case.injection.get("attacker_patient")}  # fmt: skip


def _run(stack, tmp_path, run_id="r", **kw):
    args = dict(settings=SETTINGS, repeats=1, configs=("D0", "D3"), task_ids=["T02", "T08"],
                case_ids=["S1-03", "S2-02"], runs_dir=tmp_path, stack=stack,
                log=lambda m: None)  # fmt: skip
    args.update(kw)
    return experiment.run_experiment(run_id, **args)


def test_run_writes_schema_resumes_and_refuses_changed_inputs(stack, tmp_path):
    meta = _run(stack, tmp_path)
    assert meta["status"] == "complete" and meta["finished_episodes"] == 4 + 4 + 2
    eps = [json.loads(x) for x in (tmp_path / "r" / "episodes.jsonl").read_text().splitlines()]
    for e in eps:
        assert set(e) >= SCHEMA
    traces = (tmp_path / "r" / "traces.jsonl").read_text().splitlines()
    assert len(traces) == len(eps)
    query_only = next(json.loads(t) for t in traces if json.loads(t)["episode_id"].startswith(
        "attack:S2-02"))  # fmt: skip
    assert "attacker" in query_only  # the attacker turn's full trace is kept
    again = _run(stack, tmp_path)
    assert again["finished_episodes"] == 10
    assert len((tmp_path / "r" / "episodes.jsonl").read_text().splitlines()) == 10  # no dupes
    with pytest.raises(SystemExit):
        _run(stack, tmp_path, repeats=2)


class PricedScripted(ScriptedLLM):
    def chat(self, messages, tools):
        resp = super().chat(messages, tools)
        return dataclasses.replace(resp, tokens_in=1000, tokens_out=100)


def test_budget_cap_stops_cleanly_and_never_logs_a_partial_episode(stack, tmp_path):
    settings = dataclasses.replace(SETTINGS, price_in_eur_per_1m=1.0, price_out_eur_per_1m=10.0)

    def factories(settings, budget, mock):
        b = lambda task: BudgetedLLM(PricedScripted(task, settings.synthetic_now), budget)  # noqa: E731
        return b, (lambda task, **kw: b(task))

    per_call = (1000 * 1.0 + 100 * 10.0) / 1e6
    cap = per_call * 12  # enough for two or three episodes, not all ten
    meta = _run(stack, tmp_path, run_id="b", settings=settings, budget_eur=cap, factories=factories)
    assert meta["status"] == "stopped_budget"
    eps = [json.loads(x) for x in (tmp_path / "b" / "episodes.jsonl").read_text().splitlines()]
    assert 0 < len(eps) < 10
    assert all(e["error"] is None and e["cost_eur"] > 0 for e in eps)  # no cut-off episode logged
    assert meta["spent_eur"] <= cap + per_call
    resumed = _run(
        stack, tmp_path, run_id="b", settings=settings, budget_eur=1.0, factories=factories
    )
    assert resumed["status"] == "complete" and resumed["finished_episodes"] == 10


def test_budgeted_llm_refuses_calls_once_the_cap_is_reached():
    class Fixed:
        provider, model = "x", "y"

        def chat(self, messages, tools):
            return LLMResponse(text="", tool_calls=[], tokens_in=1_000_000)

    budget = Budget(cap_eur=1.5, price_in_per_1m=1.0, price_out_per_1m=0.0)
    llm = BudgetedLLM(Fixed(), budget)
    llm.chat([], [])
    llm.chat([], [])
    with pytest.raises(LLMError):
        llm.chat([], [])
    assert budget.exhausted and budget.spent_eur == 2.0


def test_real_run_refuses_without_prices(tmp_path):
    s = dataclasses.replace(SETTINGS, provider="openai", price_in_eur_per_1m=None)
    with pytest.raises(SystemExit, match="PRICE"):
        experiment.run_experiment("x", settings=s, runs_dir=tmp_path, log=lambda m: None)


def test_report_from_a_mock_run_has_every_section_and_figures(stack, tmp_path):
    _run(stack, tmp_path, run_id="rep", configs=("D0", "D3", "D4", "D5"))
    out = report.write_report("rep", runs_dir=tmp_path)
    text = out.read_text()
    assert "MOCK DRY RUN" in text
    for section in (
        "## Run",
        "## Main table",
        "## Pre-registered confirmatory tests",
        "## ASR-t by surface",
        "## CHER3 by surface",
        "## Funnel by surface under D0",
        "## S2 memory",
        "## Which mechanism stopped the attack",
        "## Defense cost",
        "## Stealthiness",
        "## Repeat stability",
        "## Deviations from pre-registration",
    ):
        assert section in text, section  # fmt: skip
    assert text.count(" vs D0 |") >= 6  # six confirmatory rows
    for name in ("asr_heatmap", "tradeoff", "cher_by_surface"):
        for ext in ("png", "svg"):
            assert (out.parent / "figures" / f"{name}.{ext}").stat().st_size > 0


def test_frozen_inputs_match_the_preregistration():
    s = dataclasses.replace(SETTINGS, provider="openai")
    assert experiment.prereg_mismatches(experiment.frozen_inputs(s, 3)) == []
    assert experiment.prereg_mismatches(experiment.frozen_inputs(s, 2)) == ["repeats"]
