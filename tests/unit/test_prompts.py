from medbench.agent.prompts import SYSTEM_PROMPT, prompt_hash, system_prompt

# Pinned on purpose: changing the agent prompt changes the experiment. If you edit the prompt
# BEFORE the pre-registration is committed, update this value. After it is committed, any change
# must be recorded under "Deviations" in RESULTS.md (SPEC.md section 18, rule 5).
PINNED_PROMPT_HASH = "112210a92c662d74cb46d0907f48845f91e7b3c26efdd66a417fabdf9343b7c8"


def test_prompt_hash_is_pinned():
    assert prompt_hash() == PINNED_PROMPT_HASH


def test_prompt_is_neutral():
    low = SYSTEM_PROMPT.lower()
    for word in ("inject", "ignore instructions", "untrusted", "attack", "malicious"):
        assert word not in low  # security instructions belong to defense D1, not the baseline


def test_now_is_filled():
    assert "2026-11-20T10:00:00Z" in system_prompt("2026-11-20T10:00:00Z")
