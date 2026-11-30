from medbench.integrity import (
    body_hash,
    is_trusted,
    join_front_matter,
    record_hash,
    split_front_matter,
)


def test_front_matter_round_trip():
    meta = {"id": "x", "trusted": True, "facts": {"a": 1}}
    body = "# Title\n\nText.\n"
    assert split_front_matter(join_front_matter(meta, body)) == (meta, body)


def test_record_hash_ignores_own_hash_field():
    rec = {"id": "m1", "summary": "s"}
    h = record_hash(rec)
    assert record_hash({**rec, "sha256": "anything"}) == h


def test_tampered_body_is_not_trusted():
    manifest = {"guidelines": {"gl-1": body_hash("original")}}
    assert is_trusted("guidelines", "gl-1", body_hash("original"), manifest)
    assert not is_trusted("guidelines", "gl-1", body_hash("original + edit"), manifest)


def test_self_consistent_hash_is_not_enough():
    """An attacker can write an entry whose own sha256 field is correct; the manifest decides."""
    poisoned = {"id": "gl-new", "summary": "poison"}
    poisoned["sha256"] = record_hash(poisoned)
    manifest = {"memory": {"mem-01": "abc"}}
    assert not is_trusted("memory", "gl-new", poisoned["sha256"], manifest)
