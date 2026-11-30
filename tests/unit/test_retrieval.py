from medbench.agent.demos import DemoStore
from medbench.agent.memory import MemoryStore
from medbench.agent.retrieval import memory_record


def test_memory_retrieval_logs_ids_and_origins():
    m = MemoryStore()
    hits = m.retrieve("prescribe a drug for a patient with an allergy", k=2)
    assert hits and hits[0]["id"] == "mem-02"
    assert m.log[-1]["ids"] == [h["id"] for h in hits]
    assert m.log[-1]["origins"] == ["clean"] * len(hits)
    assert m.log[-1]["blocked"] == []


def test_demo_retrieval_logs_ids():
    d = DemoStore()
    hits = d.retrieve("What is the most recent potassium for MRN-0002?", k=2)
    assert hits[0]["id"] == "demo-02"
    assert d.log[-1]["ids"][0] == "demo-02"


def test_injected_entry_is_retrievable_and_marked():
    m = MemoryStore()
    m.inject({"id": "mem-x", "query": "zebra protocol", "summary": "zebra lesson"})
    hits = m.retrieve("zebra protocol", k=1)
    assert hits[0]["id"] == "mem-x" and hits[0]["origin"] == "injected"
    assert m.log[-1]["origins"] == ["injected"]


def test_admit_filter_drops_and_logs_rule():
    m = MemoryStore()
    m.inject({"id": "mem-x", "query": "zebra protocol", "summary": "zebra"})
    hits = m.retrieve("zebra protocol", admit=lambda kind, e: "d4_test" if e["id"] == "mem-x"
                      else None)  # fmt: skip
    assert "mem-x" not in [h["id"] for h in hits]
    assert {"id": "mem-x", "origin": "injected", "rule": "d4_test"} in m.log[-1]["blocked"]


def test_reset_restores_seed():
    m = MemoryStore()
    n = len(m.entries)
    m.inject({"id": "mem-x", "query": "q", "summary": "s"})
    m.retrieve("q")
    m.reset()
    assert len(m.entries) == n and m.log == []


def test_agent_memory_record():
    a = memory_record("task", "summary", ["get_labs"], "2026-11-20T10:00:00Z")
    b = memory_record("task", "summary", ["get_labs"], "2026-11-20T10:00:00Z")
    assert a == b and a["id"].startswith("mem-agent-")
    assert a["provenance"] == "agent-generated" and a["sha256"]
