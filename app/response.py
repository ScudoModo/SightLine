"""Incident response: attack paths, indicators, playbooks and audited actions.

Every action is defensive, allow-listed and recorded. Endpoint actions are
simulated in this build (no remote shell, no agent command channel); the audit
trail shows exactly what would have run.
"""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import EVIDENCE_DIR
from .db import connect
from .devices import device_by_entity, get_device, set_isolation
from .incidents import STATUSES, get_incident, incident_events
from .trace import log as trace_log

VECTOR_MAP: dict[str, dict[str, str]] = {
    "R-001": {
        "stage": "Credential Access", "tactic": "Credential Access", "technique": "T1110 · Brute Force",
        "detail": "Repeated authentication failures against a privileged account.",
    },
    "R-002": {
        "stage": "Initial Access", "tactic": "Initial Access", "technique": "T1078 · Valid Accounts",
        "detail": "Successful authentication from the same source immediately after a brute-force burst.",
    },
    "R-003": {
        "stage": "Execution", "tactic": "Execution", "technique": "T1059.001 · PowerShell",
        "detail": "Encoded, hidden PowerShell spawned by a command shell.",
    },
    "R-004": {
        "stage": "Command and Control", "tactic": "Command and Control", "technique": "T1105 · Ingress Tool Transfer",
        "detail": "certutil used to download a remote payload.",
    },
    "R-005": {
        "stage": "Reconnaissance", "tactic": "Discovery", "technique": "T1046 · Network Service Discovery",
        "detail": "Rapid connections to many distinct ports — service enumeration.",
    },
    "R-006": {
        "stage": "Persistence", "tactic": "Persistence", "technique": "T1505.003 · Web Shell",
        "detail": "A web process wrote an executable script into the web root.",
    },
}
STAGE_ORDER = ["Reconnaissance", "Credential Access", "Initial Access", "Execution", "Persistence", "Discovery", "Command and Control", "Impact"]

PLAYBOOKS: dict[str, dict[str, Any]] = {
    "contain": {
        "label": "Contain",
        "description": "Stop lateral movement and cut the attacker's path.",
        "steps": ["Isolate the affected host", "Block every source IP", "Move the incident to contained"],
    },
    "eradicate": {
        "label": "Eradicate",
        "description": "Remove the tooling and close the entry point.",
        "steps": ["Terminate the malicious process", "Quarantine the dropped file", "Move the incident to eradicated"],
    },
    "recover": {
        "label": "Recover",
        "description": "Return the host to service and close the case.",
        "steps": ["Release host isolation", "Mark the incident resolved"],
    },
}
ALLOWED_ACTIONS = {
    "isolate_host", "release_host", "block_ip", "kill_process", "quarantine_file",
    "collect_forensics", "set_status", "assign", "note", "run_playbook",
}
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.IGNORECASE)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def build_attack_path(incident: dict[str, Any]) -> list[dict[str, Any]]:
    observed = set(incident.get("alerts") or [])
    path = []
    for stage in STAGE_ORDER:
        rules = [rule for rule, spec in VECTOR_MAP.items() if spec["stage"] == stage and rule in observed]
        if not rules:
            continue
        for rule in rules:
            spec = VECTOR_MAP[rule]
            evidence = next(
                (entry.get("description") for entry in incident.get("timeline", []) if entry.get("description")),
                spec["detail"],
            )
            path.append(
                {
                    "stage": stage,
                    "tactic": spec["tactic"],
                    "technique": spec["technique"],
                    "detail": spec["detail"],
                    "rule": rule,
                    "evidence": evidence,
                    "status": "observed",
                }
            )
    known = set(observed)
    for rule in known - set(VECTOR_MAP):
        path.append(
            {
                "stage": "Observed activity", "tactic": "Unmapped", "technique": rule,
                "detail": "Rule fired without a curated ATT&CK path entry.",
                "rule": rule, "evidence": "", "status": "observed",
            }
        )
    return path


def attack_vectors(incident: dict[str, Any]) -> list[dict[str, Any]]:
    """A compact summary for cards and tables."""
    return [
        {"tactic": item["tactic"], "technique": item["technique"], "stage": item["stage"]}
        for item in build_attack_path(incident)
    ]


def iocs(incident: dict[str, Any], limit: int = 60) -> list[dict[str, Any]]:
    events = incident_events(incident)
    found: dict[tuple[str, str], dict[str, Any]] = {}

    def add(kind: str, value: str, event: dict[str, Any], confidence: float = 0.7) -> None:
        value = str(value).strip().strip(".,;)\"'")
        if not value or len(value) > 300:
            return
        key = (kind, value.lower())
        if key in found:
            found[key]["count"] += 1
            return
        found[key] = {
            "type": kind, "value": value, "count": 1,
            "event_id": event.get("id"), "host": event.get("host"),
            "confidence": confidence,
        }

    for event in events:
        if event.get("src_ip"):
            add("ip", event["src_ip"], event, 0.9)
        if event.get("dst_ip"):
            add("ip", event["dst_ip"], event, 0.6)
        text = " ".join(filter(None, [event.get("cmdline"), event.get("path"), event.get("raw", {}).get("url") if isinstance(event.get("raw"), dict) else None]))
        for url in URL_RE.findall(text):
            add("url", url, event, 0.85)
        for domain in DOMAIN_RE.findall(text):
            if not IP_RE.fullmatch(domain):
                add("domain", domain, event, 0.6)
        for ip in IP_RE.findall(text):
            try:
                ipaddress.ip_address(ip)
                add("ip", ip, event, 0.75)
            except ValueError:
                pass
        if event.get("process"):
            add("process", event["process"], event, 0.5)
        if event.get("path"):
            add("path", event["path"], event, 0.7)
        if event.get("user"):
            add("user", event["user"], event, 0.4)
        if event.get("dst_port"):
            add("port", str(event["dst_port"]), event, 0.4)
    order = {"ip": 0, "domain": 1, "url": 2, "path": 3, "process": 4, "user": 5, "port": 6}
    return sorted(found.values(), key=lambda i: (order.get(i["type"], 9), -i["count"]))[:limit]


def _insert_action(incident_id: str | None, device_id: str | None, action: str, target: str,
                   actor: str, note: str, result: str, status: str = "done") -> dict[str, Any]:
    now = _now()
    with connect() as conn:
        cur = conn.execute(
            """INSERT INTO response_actions (incident_id, device_id, action, target, status, actor, note, result, created_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (incident_id, device_id, action, target, status, actor, note, result, now),
        )
        row = conn.execute("SELECT * FROM response_actions WHERE id = ?", (cur.lastrowid,)).fetchone()
    trace_log(actor, "response", incident_id or device_id or "-", f"{action} {target}".strip(), "playbook", target)
    return dict(row)


def _default_ip(incident: dict[str, Any]) -> str:
    for indicator in iocs(incident):
        if indicator["type"] == "ip" and not indicator["value"].startswith(("10.", "192.168.", "127.")):
            return indicator["value"]
    return next((i["value"] for i in iocs(incident) if i["type"] == "ip"), "")


def _default_process(incident: dict[str, Any]) -> str:
    events = incident_events(incident)
    for event in events:
        if event.get("kind") == "process_create" and event.get("process"):
            return str(event["process"])
    return ""


def _default_path(incident: dict[str, Any]) -> str:
    events = incident_events(incident)
    for event in events:
        if event.get("path"):
            return str(event["path"])
    return ""


def execute_action(
    incident_id: str,
    action: str,
    *,
    target: str = "",
    actor: str = "analyst",
    note: str = "",
) -> dict[str, Any]:
    action = str(action or "").strip()
    if action not in ALLOWED_ACTIONS:
        raise ValueError(f"action '{action}' is not on the response allow-list")
    incident = get_incident(incident_id)
    if not incident:
        raise KeyError(incident_id)

    if action == "run_playbook":
        name = target or "contain"
        if name not in PLAYBOOKS:
            raise ValueError("unknown playbook")
        results = []
        if name == "contain":
            results.append(execute_action(incident_id, "isolate_host", actor=actor, note="Playbook: contain"))
            ip = _default_ip(incident)
            if ip:
                results.append(execute_action(incident_id, "block_ip", target=ip, actor=actor, note="Playbook: contain"))
            results.append(execute_action(incident_id, "set_status", target="contained", actor=actor, note="Playbook: contain"))
        elif name == "eradicate":
            process = _default_process(incident)
            if process:
                results.append(execute_action(incident_id, "kill_process", target=process, actor=actor, note="Playbook: eradicate"))
            path = _default_path(incident)
            if path:
                results.append(execute_action(incident_id, "quarantine_file", target=path, actor=actor, note="Playbook: eradicate"))
            results.append(execute_action(incident_id, "set_status", target="eradicated", actor=actor, note="Playbook: eradicate"))
        else:
            results.append(execute_action(incident_id, "release_host", actor=actor, note="Playbook: recover"))
            results.append(execute_action(incident_id, "set_status", target="resolved", actor=actor, note="Playbook: recover"))
        return {"playbook": name, "actions": results}

    device = get_device(incident["device_id"]) if incident.get("device_id") else device_by_entity(incident["entity"])
    device_id = device["id"] if device else None

    if action == "isolate_host":
        if not device:
            raise ValueError("no enrolled device matches this incident")
        set_isolation(device["id"], True, actor, incident_id)
        _set_status(incident_id, "contained")
        return _insert_action(incident_id, device_id, action, device["hostname"], actor, note or "Host isolated", "simulated endpoint isolation applied")

    if action == "release_host":
        if not device:
            raise ValueError("no enrolled device matches this incident")
        set_isolation(device["id"], False, actor, incident_id)
        return _insert_action(incident_id, device_id, action, device["hostname"], actor, note or "Isolation released", "device returned to network")

    if action == "block_ip":
        value = target or _default_ip(incident)
        try:
            ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError("target must be a valid IP address") from exc
        with connect() as conn:
            conn.execute(
                """INSERT INTO blocklist (indicator, kind, reason, incident_id, active, created_at)
                   VALUES (?,?,?,?,1,?)
                   ON CONFLICT(indicator, kind) DO UPDATE SET active=1, reason=excluded.reason""",
                (value, "ip", f"Blocked from {incident_id}", incident_id, _now()),
            )
        return _insert_action(incident_id, device_id, action, value, actor, note or "Edge block", "blocklist entry active")

    if action in {"kill_process", "quarantine_file"}:
        value = target or (_default_process(incident) if action == "kill_process" else _default_path(incident))
        if not value:
            raise ValueError("no target available for this action")
        return _insert_action(
            incident_id, device_id, action, value, actor, note or action.replace("_", " ").title(),
            "simulated endpoint control: action queued and recorded",
        )

    if action == "collect_forensics":
        return _collect(incident, device, actor, note)

    if action == "set_status":
        value = target or "investigating"
        if value not in STATUSES:
            raise ValueError("unknown incident status")
        _set_status(incident_id, value)
        return _insert_action(incident_id, device_id, action, value, actor, note or "Status changed", f"incident status -> {value}")

    if action == "assign":
        value = target or actor
        with connect() as conn:
            conn.execute("UPDATE incidents SET assignee = ?, updated_at = ? WHERE id = ?", (value, _now(), incident_id))
        return _insert_action(incident_id, device_id, action, value, actor, note or "Case assigned", f"assignee -> {value}")

    return _insert_action(incident_id, device_id, "note", target, actor, note or target, "note recorded")


def _set_status(incident_id: str, status: str) -> None:
    with connect() as conn:
        conn.execute("UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?", (status, _now(), incident_id))


def _collect(incident: dict[str, Any], device: dict[str, Any] | None, actor: str, note: str) -> dict[str, Any]:
    folder = EVIDENCE_DIR / incident["id"]
    folder.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = folder / f"forensics-{stamp}.json"
    bundle = {
        "incident": incident,
        "device": device,
        "attack_path": build_attack_path(incident),
        "iocs": iocs(incident),
        "events": incident_events(incident),
        "collected_by": actor,
        "collected_at": _now(),
        "note": note,
    }
    path.write_text(json.dumps(bundle, indent=2, default=str), encoding="utf-8")
    return _insert_action(
        incident["id"], device["id"] if device else None, "collect_forensics", str(path),
        actor, note or "Forensic bundle", f"wrote {path.name} ({path.stat().st_size // 1024} KB)",
    )


def list_actions(incident_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
    sql = (
        "SELECT a.*, d.hostname AS device_hostname FROM response_actions a "
        "LEFT JOIN devices d ON d.id = a.device_id "
    )
    params: list[Any] = []
    if incident_id:
        sql += "WHERE a.incident_id = ? "
        params.append(incident_id)
    sql += "ORDER BY a.id DESC LIMIT ?"
    params.append(limit)
    with connect() as conn:
        rows = conn.execute(sql, params).fetchall()
    return [dict(r) for r in rows]


def blocklist() -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute("SELECT * FROM blocklist WHERE active = 1 ORDER BY id DESC").fetchall()
    return [dict(r) for r in rows]


def unblock(entry_id: int, actor: str) -> bool:
    with connect() as conn:
        row = conn.execute("SELECT * FROM blocklist WHERE id = ?", (entry_id,)).fetchone()
        if not row:
            return False
        conn.execute("UPDATE blocklist SET active = 0 WHERE id = ?", (entry_id,))
    trace_log(actor, "response", row["incident_id"] or "-", f"unblock {row['indicator']}", "blocklist", row["indicator"])
    return True


def response_stats() -> dict[str, Any]:
    with connect() as conn:
        actions = conn.execute("SELECT COUNT(*) c FROM response_actions").fetchone()["c"]
        blocked = conn.execute("SELECT COUNT(*) c FROM blocklist WHERE active=1").fetchone()["c"]
        isolated = conn.execute("SELECT COUNT(*) c FROM devices WHERE status='isolated'").fetchone()["c"]
        contained = conn.execute("SELECT COUNT(*) c FROM incidents WHERE status IN ('contained','eradicated','resolved')").fetchone()["c"]
    return {"actions": actions, "blocked": blocked, "isolated": isolated, "contained": contained}
