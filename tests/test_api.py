from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health_endpoint():
    res = client.get("/api/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["llm"]["backend"] in {"ollama", "deterministic"}


def test_end_to_end_run_produces_three_incidents():
    assert client.post("/api/seed").status_code == 200
    res = client.post("/api/run")
    assert res.status_code == 200
    summary = res.json()

    assert summary["alerts"] == 6
    assert len(summary["incidents"]) == 3
    assert {i["entity"] for i in summary["incidents"]} == {"10.0.0.66", "10.0.0.77", "WIN-DESK"}

    listed = client.get("/api/incidents").json()
    assert len(listed) == 3
    assert any(i["severity"] == "critical" for i in listed)


def test_dashboard_pages_render():
    assert client.get("/").status_code == 200
    assert client.get("/trace").status_code == 200
    incidents = client.get("/api/incidents").json()
    assert client.get(f"/incident/{incidents[0]['id']}").status_code == 200


def test_trace_records_are_emitted():
    rows = client.get("/api/trace").json()
    assert len(rows) >= 5
    actors = {r["actor"] for r in rows}
    assert {"detector", "correlator", "analyst", "reporter"} <= actors
    assert all(r["result"] in {"ok", "fail", "skip"} for r in rows)
