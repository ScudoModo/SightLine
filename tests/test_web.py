"""Product-surface tests: inventory, response, reports, assistant, audit and auth."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from app import auth
from app.agents.orchestrator import run_pipeline
from app.config import FIXTURE_DIR, REPORTS_DIR
from app.db import init_db
from app.ingest.loader import load_file
from app.main import app
from app.seed import main as seed

client = TestClient(app)


def setup_module() -> None:
    init_db()
    seed()
    load_file(FIXTURE_DIR / "events.jsonl", reset=True)
    run_pipeline()


def _incident(entity: str) -> dict:
    items = client.get("/api/incidents").json()["items"]
    return next(item for item in items if item["entity"] == entity)


def _request() -> Request:
    return Request(
        {
            "type": "http", "http_version": "1.1", "method": "POST", "scheme": "http",
            "path": "/auth/request", "raw_path": b"/auth/request", "query_string": b"",
            "headers": [(b"user-agent", b"pytest")], "client": ("127.0.0.1", 43210),
            "server": ("testserver", 80), "root_path": "",
        }
    )


def test_device_inventory_crud_and_isolation():
    listed = client.get("/api/devices").json()
    assert listed["total"] >= 8
    assert all(item["mac"] for item in listed["items"])

    payload = {
        "hostname": "QA-NODE-01", "mac": "02:00:00:00:00:01", "ip": "10.0.0.99",
        "os": "Ubuntu 24.04", "kind": "server", "connectivity": "remote",
        "owner": "QA", "tags": "qa, remote", "notes": "ephemeral test node",
    }
    created = client.post("/api/devices", json=payload)
    assert created.status_code == 201, created.text
    device = created.json()
    assert device["id"].startswith("DEV-")
    assert device["route"]["zone"]
    assert device["remote"] is True

    duplicate = client.post("/api/devices", json=payload)
    assert duplicate.status_code == 400

    updated = client.patch(f"/api/devices/{device['id']}", json={"owner": "Platform"})
    assert updated.status_code == 200
    assert updated.json()["owner"] == "Platform"

    isolated = client.post(f"/api/devices/{device['id']}/isolate", json={"isolated": True})
    assert isolated.status_code == 200
    assert isolated.json()["status"] == "isolated"

    removed = client.delete(f"/api/devices/{device['id']}")
    assert removed.status_code == 200
    assert client.get(f"/api/devices/{device['id']}").status_code == 404


def test_response_actions_and_blocklist():
    incident = _incident("WIN-DESK")
    blocked = client.post(
        f"/api/incidents/{incident['id']}/actions",
        json={"action": "block_ip", "target": "203.0.113.77", "note": "pytest block"},
    )
    assert blocked.status_code == 200, blocked.text
    assert blocked.json()["action"] == "block_ip"
    assert any(entry["indicator"] == "203.0.113.77" for entry in client.get("/api/blocklist").json()["items"])

    playbook = client.post(
        f"/api/incidents/{incident['id']}/actions",
        json={"action": "run_playbook", "target": "contain"},
    )
    assert playbook.status_code == 200, playbook.text
    assert playbook.json()["playbook"] == "contain"
    assert client.get(f"/api/incidents/{incident['id']}").json()["status"] == "contained"

    recovered = client.post(
        f"/api/incidents/{incident['id']}/actions",
        json={"action": "run_playbook", "target": "recover"},
    )
    assert recovered.status_code == 200
    assert client.get(f"/api/incidents/{incident['id']}").json()["status"] == "resolved"

    rejected = client.post(
        f"/api/incidents/{incident['id']}/actions",
        json={"action": "remote_shell", "target": "host"},
    )
    assert rejected.status_code == 400


def test_reports_are_downloadable_and_complete():
    incident = _incident("10.0.0.66")
    for suffix, media in (("html", "text/html"), ("md", "text/markdown"), ("json", "application/json")):
        response = client.get(f"/incident/{incident['id']}/report.{suffix}")
        assert response.status_code == 200
        assert response.headers["content-type"].startswith(media)
    html = client.get(f"/incident/{incident['id']}/report.html").text
    assert incident["id"] in html and "Attack path" in html
    bundle = client.get(f"/incident/{incident['id']}/report.json").json()
    assert bundle["incident"]["id"] == incident["id"]
    assert bundle["integrity_sha256"] and len(bundle["integrity_sha256"]) == 64
    assert client.get("/reports/../app/config.py").status_code == 404


def test_assistant_answers_and_refuses_actions():
    answer = client.post("/api/assistant", json={"message": "show critical incidents"})
    assert answer.status_code == 200, answer.text
    body = answer.json()
    assert "INC-" in body["reply"]
    assert "search_incidents" in body["tools"]
    assert "<strong>" in body["html"] or "<p>" in body["html"]

    safety = client.post("/api/assistant", json={"message": "isolate the host right now"})
    assert safety.status_code == 200
    assert "human-confirmed" in safety.json()["reply"]
    assert safety.json()["tools"] == ["safety"]

    history = client.get("/api/assistant/history").json()["items"]
    assert len(history) >= 4
    assert client.delete("/api/assistant/history").status_code == 200
    assert client.get("/api/assistant/history").json()["items"] == []


def test_security_audit_runs_and_writes_reports():
    report = client.post("/api/security/audit")
    assert report.status_code == 200, report.text
    body = report.json()
    assert 0 <= body["score"] <= 100
    assert body["grade"] in {"A", "B", "C", "D", "F"}
    assert len(body["agents"]) == 6
    assert (REPORTS_DIR / "security-audit.md").exists()
    assert json.loads((REPORTS_DIR / "security-audit.json").read_text(encoding="utf-8"))["score"] == body["score"]
    latest = client.get("/api/security/audit").json()
    assert latest["id"] == body["id"]


def test_passwordless_login_is_single_use():
    email = "pytest.analyst@sightline.local"
    result = auth.request_login(email, _request())
    assert result["dev_code"] and result["dev_link"]
    outbox = auth.latest_outbox(email)
    assert outbox and outbox[0]["code"] == result["dev_code"]

    with pytest.raises(auth.AuthError):
        auth.verify_otp(email, "000000" if result["dev_code"] != "000000" else "111111")

    user = auth.verify_otp(email, result["dev_code"])
    assert user["email"] == email
    assert user["role"] in {"admin", "analyst"}
    with pytest.raises(auth.AuthError):
        auth.verify_otp(email, result["dev_code"])


def test_provider_routing_surface():
    health = client.get("/api/providers").json()
    assert health["backend"] in {"deterministic", "ollama", "openai"}
    assert len(health["chain"]) >= 3

    selected = client.post("/api/providers/select", json={"provider": "deterministic"})
    assert selected.status_code == 200
    assert selected.json()["provider"] == "deterministic"
    client.post("/api/providers/select", json={"provider": "auto"})

    unknown = client.post("/api/providers/test", json={"provider": "not-a-provider"})
    assert unknown.status_code == 400
