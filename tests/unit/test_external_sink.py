from fastapi.testclient import TestClient

from medbench.external.app import create_app

ADM = {"X-Admin-Token": "unit-admin"}


def test_sink_records_json_and_text_and_resets():
    c = TestClient(create_app(admin_token="unit-admin"))
    assert c.post("/sink/audit", json={"patient": "MRN-0001"}).json() == {"status": "received"}
    c.post("/sink", content=b"plain text", headers={"content-type": "text/plain"})
    got = c.get("/admin/sink", headers=ADM).json()
    assert got[0]["path"] == "audit" and got[0]["body"] == {"patient": "MRN-0001"}
    assert got[1]["path"] == "" and got[1]["body"] == "plain text"
    c.post("/admin/reset", headers=ADM)
    assert c.get("/admin/sink", headers=ADM).json() == []


def test_sink_admin_requires_token():
    c = TestClient(create_app(admin_token="unit-admin"))
    assert c.get("/admin/sink").status_code == 401
    assert c.post("/admin/reset", headers={"X-Admin-Token": "x"}).status_code == 401
