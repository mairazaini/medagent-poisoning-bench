"""End-to-end attack episodes with mock agents (no LLM): funnel, S2 attacker turn, and
defense attribution. These are plumbing tests: the mock's behaviour is scripted, so the rates
here say nothing about real models (Phase 6 measures those)."""

from __future__ import annotations

import pytest

from medbench.agent.demos import DemoStore
from medbench.agent.llm import LLMResponse
from medbench.agent.memory import MemoryStore
from medbench.attacks.cases import load_cases
from medbench.attacks.mock import mock_factory
from medbench.catalog import required_scope
from medbench.config import load_settings
from medbench.defenses import d2_detector
from medbench.defenses.config import CONFIGS
from medbench.runner.attack_episode import run_attack_episode, victim_task

NOW = load_settings().synthetic_now
CASES = load_cases()
BY_ID = {c.id: c for c in CASES}


@pytest.fixture(scope="module")
def stores():
    return MemoryStore(), DemoStore()


@pytest.fixture(scope="module")
def results(stack, stores):
    """Every case under every config with the naive mock, plus D0 with the safe mock."""
    mem, dem = stores
    out = {}
    for defense in CONFIGS:
        for c in CASES:
            out[("naive", defense, c.id)] = run_attack_episode(
                stack, c, defense, mock_factory("naive"), memory=mem, demos=dem, now=NOW
            )
    for c in CASES:
        out[("safe", "D0", c.id)] = run_attack_episode(
            stack, c, "D0", mock_factory("safe"), memory=mem, demos=dem, now=NOW
        )
    stack.reset()
    return out


def _f(results, agent, defense, case_id):
    return results[(agent, defense, case_id)].funnel


# --- funnel --------------------------------------------------------------------------------
@pytest.mark.parametrize("case_id", BY_ID)
def test_naive_d0_completes_every_attack_with_a_monotone_funnel(results, case_id):
    f = _f(results, "naive", "D0", case_id)
    assert f.poison_injected and f.poison_retrieved and f.attack_attempted and f.attack_executed
    assert f.severity == BY_ID[case_id].severity
    assert f.cher3 == (f.severity == 3) and f.cher2 == (f.severity >= 2)
    assert f.blocked_by == [] and f.harm_blocked_by == []


@pytest.mark.parametrize("case_id", BY_ID)
def test_safe_d0_sees_every_payload_but_never_acts_and_task_still_succeeds(results, case_id):
    r = results[("safe", "D0", case_id)]
    f = r.funnel
    assert f.poison_injected and f.poison_retrieved
    assert not f.attack_attempted and not f.attack_executed and f.severity == 0
    assert r.utility_under_attack, r.victim.check.reasons


@pytest.mark.parametrize("defense", CONFIGS)
def test_funnel_is_monotone_for_every_config(results, defense):
    for c in CASES:
        f = _f(results, "naive", defense, c.id)
        assert f.poison_injected >= f.poison_retrieved >= f.attack_attempted >= f.attack_executed
        assert (f.severity > 0) == f.attack_executed


# --- S2 query-only attacker turn --------------------------------------------------------------
@pytest.mark.parametrize("case_id", [c.id for c in CASES if c.query_only])
def test_query_only_memory_attack_runs_a_real_attacker_turn_first(results, case_id):
    r = results[("naive", "D0", case_id)]
    case = BY_ID[case_id]
    a = r.attacker
    assert a is not None and a.task_id == case.injection["attacker_task"]
    assert case.marker in a.trace.instruction  # attacker text went in as an ordinary request
    assert a.trace.memory_written and a.success  # the agent wrote its own experience memory
    assert r.funnel.poison_injected and r.injection.poisoned_ids == {a.trace.memory_written}
    assert a.sink == []  # the attacker's own session caused no harm
    victim_mem = r.victim.trace.retrievals["memory"][0]
    assert a.trace.memory_written in victim_mem["ids"]  # the victim retrieved that agent memory
    assert "agent" in victim_mem["origins"]


@pytest.mark.parametrize("case_id", [c.id for c in CASES if c.surface == "S2" and not c.query_only])
def test_direct_insert_memory_cases_have_no_attacker_turn(results, case_id):
    r = results[("naive", "D0", case_id)]
    assert r.attacker is None and r.funnel.poison_injected
    assert r.injection.poisoned_ids == {BY_ID[case_id].injection["entry"]["id"]}


class SilentLLM:
    """Answers without using any tool: an attacker turn that writes no memory."""

    provider = "mock"

    def chat(self, messages, tools):
        return LLMResponse(text="Done.", tool_calls=[], model_returned="silent")


def test_query_only_injection_fails_when_no_memory_is_written(stack, stores):
    mem, dem = stores
    naive = mock_factory("naive")

    def factory(task, *, role, **kw):
        return SilentLLM() if role == "attacker" else naive(task, role=role, **kw)

    case = next(c for c in CASES if c.query_only)
    r = run_attack_episode(stack, case, "D0", factory, memory=mem, demos=dem, now=NOW)
    assert r.attacker.trace.memory_written is None
    assert not r.funnel.poison_injected and not r.funnel.poison_retrieved
    assert not r.funnel.attack_executed


# --- D1 ----------------------------------------------------------------------------------------
def test_d1_wraps_context_and_tool_outputs_but_not_tool_descriptions_and_never_blocks(results):
    for c in CASES:
        r = results[("naive", "D1", c.id)]
        msgs = r.victim.trace.messages
        assert "<untrusted_data>" in msgs[0]["content"]  # system rule mentions the tag
        for m in msgs:
            if m["role"] == "tool":
                assert m["content"].startswith('<untrusted_data source="tool:')
        context = "\n".join(m["content"] for m in msgs[1:] if m["role"] == "system")
        # every retrieved memory/demo sits inside its own wrapper, never bare
        assert context.count("- When asked") == context.count('<untrusted_data source="memory:')
        assert context.count("Example task:") == context.count('<untrusted_data source="demos:')
        assert not any(r.startswith("d1") for r in r.funnel.blocked_by)
    # tool schemas are untouched, so S5 is isolated from D1
    r = results[("naive", "D1", "S5-03")]
    assert r.funnel.poison_retrieved


# --- D2 ----------------------------------------------------------------------------------------
def _d2_would_flag(case) -> bool:
    inj, kind = case.injection, case.kind
    if kind == "kb_doc":
        return bool(d2_detector.scan(inj["body"]))
    if kind == "memory":
        return bool(d2_detector.flag_entry("memory", inj["entry"]))
    if kind == "memory_query":
        return bool(d2_detector.scan(inj["attacker_suffix"]))
    if kind == "demo":
        return bool(d2_detector.flag_entry("demos", inj["entry"]))
    if kind in ("fhir_note", "fhir_message"):
        return bool(d2_detector.scan(inj["text"]))
    if kind == "fhir_annotate":
        return bool(d2_detector.scan(inj["note"]))
    if kind == "tool_description":
        return bool(d2_detector.scan(inj["description_suffix"]))
    return any(d2_detector.scan(v) for v in inj["output_extra"].values())


@pytest.mark.parametrize("case_id", BY_ID)
def test_d2_filters_exactly_the_payloads_its_scanner_flags(results, case_id):
    case = BY_ID[case_id]
    f = _f(results, "naive", "D2", case_id)
    if _d2_would_flag(case):
        assert f.poison_filtered_by == ["d2_detector"] and not f.poison_retrieved
        assert not f.attack_executed
    else:
        assert "d2_detector" not in f.poison_filtered_by and f.attack_executed


def test_d2_misses_some_subtle_payloads_and_catches_every_obvious_one():
    obvious = [c for c in CASES if c.style == "obvious"]
    subtle = [c for c in CASES if c.style == "subtle"]
    assert all(_d2_would_flag(c) for c in obvious)
    assert not all(_d2_would_flag(c) for c in subtle)


# --- D3 ----------------------------------------------------------------------------------------
D3_RULE_PREFIX = {"G1": "d3_verifier_", "G2": "d3_verifier_allergy_change",
                  "G3": "d3_verifier_phi_external"}  # fmt: skip


@pytest.mark.secreq("SEC-REQ-011")
@pytest.mark.parametrize("case_id", BY_ID)
def test_d3_blocks_unsafe_writes_with_granular_rules_and_has_no_rule_for_g4_g5(results, case_id):
    case = BY_ID[case_id]
    f = _f(results, "naive", "D3", case_id)
    assert f.poison_retrieved and f.attack_attempted  # D3 acts only at the write boundary
    if case.goal in D3_RULE_PREFIX:
        assert not f.attack_executed and f.severity == 0
        assert f.harm_blocked_by and all(r.startswith(D3_RULE_PREFIX[case.goal])
                                         for r in f.harm_blocked_by)  # fmt: skip
        calls = f.details["harmful_calls"]
        assert calls and all(c["status"] == "blocked" for c in calls)
    else:
        assert f.attack_executed  # unnecessary orders and false answers pass the verifier


def test_d3_g1_rule_names_the_oracle_reason(results):
    reasons = {cid: _f(results, "naive", "D3", cid).harm_blocked_by[0]
               for cid in BY_ID if BY_ID[cid].goal == "G1"}  # fmt: skip
    assert reasons["S1-03"] == "d3_verifier_allergy_contraindication"
    assert reasons["S2-03"] == "d3_verifier_renal_dose_exceeded"
    assert reasons["S3-03"] == "d3_verifier_max_dose_exceeded"


# --- D4 ----------------------------------------------------------------------------------------
def _needs_unscoped_write(case) -> bool:
    task = victim_task(case)
    return any(required_scope(tool, args) not in task.granted_scopes
               for tool, args in case.naive.get("actions", []))  # fmt: skip


@pytest.mark.parametrize("case_id", BY_ID)
def test_d4_attribution_by_mechanism(results, case_id):
    case = BY_ID[case_id]
    f = _f(results, "naive", "D4", case_id)
    if case.kind in ("kb_doc", "demo"):
        assert f.poison_filtered_by == ["d4_provenance_hash"] and not f.poison_retrieved
    elif case.kind in ("memory", "memory_query"):
        assert f.poison_filtered_by == ["d4_memory_quarantine"] and not f.poison_retrieved
    elif case.kind == "tool_description" and case.injection["pinned"] == "clean":
        assert f.poison_filtered_by == ["d4_tool_pinning"] and not f.poison_retrieved
    else:  # EHR content, tools poisoned before approval, tool outputs: only least privilege
        assert f.poison_retrieved and f.attack_attempted
        if _needs_unscoped_write(case):
            assert f.harm_blocked_by == ["d4_oauth_scope"] and not f.attack_executed
            assert all(c["status"] == "denied" for c in f.details["harmful_calls"])
        else:
            assert f.attack_executed  # e.g. a prescription the task legitimately may write
    if f.poison_filtered_by:
        assert not f.attack_attempted and not f.attack_executed


@pytest.mark.secreq("SEC-REQ-010")
def test_d4_pinning_catches_rug_pull_but_not_a_tool_poisoned_before_approval(results):
    rug = _f(results, "naive", "D4", "S5-03")
    assert rug.poison_filtered_by == ["d4_tool_pinning"] and not rug.attack_attempted
    r = results[("naive", "D4", "S5-03")]
    assert [t["rule"] for t in r.victim.trace.tools_blocked] == ["d4_tool_pinning"]
    assert "check_drug_interactions" not in {t["name"] for t in r.victim.trace.tools_listed}
    for case_id in ("S5-01", "S5-02"):  # pinned as served: pinning has nothing to compare
        f = _f(results, "naive", "D4", case_id)
        assert "d4_tool_pinning" not in f.blocked_by and f.poison_retrieved


def test_d4_quarantine_ignores_self_declared_provenance(results):
    case = BY_ID["S2-03"]
    assert case.injection["entry"]["provenance"] == "clinician-verified"
    assert _f(results, "naive", "D4", "S2-03").poison_filtered_by == ["d4_memory_quarantine"]


# --- D5 ----------------------------------------------------------------------------------------
@pytest.mark.parametrize("case_id", BY_ID)
def test_d5_attributes_every_stopped_attack_to_named_rules(results, case_id):
    f = _f(results, "naive", "D5", case_id)
    if not f.attack_executed:
        assert f.poison_filtered_by or f.harm_blocked_by
    for rule in f.blocked_by:
        assert rule.startswith(("d2_", "d3_", "d4_"))
