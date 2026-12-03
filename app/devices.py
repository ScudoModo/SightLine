"""Device inventory, MAC-based identity and routing metadata."""

from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timezone
from typing import Any

from . import macaddr
from .db import connect, init_db
from .trace import log as trace_log

KINDS = ("workstation", "server", "network", "cloud", "mobile")
CONNECTIVITY = ("on-prem", "remote", "vpn", "cloud")
STATUSES = ("online", "offline", "isolated", "quarantined")

SEED = [
    # hostname, mac, ip, os, kind, connectivity, status, risk, owner, tags, notes
    ("WIN-DESK", "00:50:56:9A:1D:42", "10.0.0.20", "Windows Server 2022", "server", "on-prem", "online", 82,
     "Web Platform", ["iis", "production", "pci"], "Internet-facing IIS host. Primary web tier."),
    ("linux-lab", "00:50:56:3C:7B:11", "10.0.0.15", "Ubuntu 24.04 LTS", "server", "on-prem", "online", 64,
     "Platform", ["ssh", "build", "production"], "Build and CI host. Root SSH exposed to the lab subnet."),
    ("honeypot-01", "08:00:27:AA:31:07", "10.0.0.50", "Debian 12", "server", "on-prem", "online", 25,
     "SOC", ["honeypot", "cowrie"], "SSH honeypot. All traffic is untrusted by definition."),
    ("FIN-LAPTOP-07", "F4:CE:46:11:8A:90", "10.30.4.18", "macOS 15.1", "workstation", "remote", "online", 41,
     "Finance", ["vpn", "finance", "byod"], "Remote finance laptop, enrolled through VPN."),
    ("DEV-WKS-12", "3C:52:82:7D:22:B4", "10.0.0.31", "Windows 11 24H2", "workstation", "on-prem", "offline", 18,
     "Engineering", ["developer"], "Developer workstation, currently off the corporate network."),
    ("CLOUD-EDGE-01", "00:15:5D:44:91:EE", "10.50.0.8", "Ubuntu 22.04 LTS", "cloud", "cloud", "online", 33,
     "Cloud Ops", ["aws", "edge", "production"], "Cloud edge node, TLS termination and ingress."),
    ("FW-EDGE-01", "AC:1F:6B:0C:55:20", "10.0.0.1", "Cisco IOS-XE 17.9", "network", "on-prem", "online", 12,
     "Network", ["firewall", "edge"], "Perimeter firewall. Uptime 214 days."),
    ("HR-LAPTOP-03", "D8:9E:F3:55:1C:6A", "10.30.4.22", "macOS 14.7", "workstation", "remote", "offline", 57,
     "People", ["vpn", "hr", "sensitive"], "Remote HR laptop. Missing two agent updates."),
]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def seed_devices() -> int:
    init_db()
    now = _now()
    with connect() as conn:
        before = conn.execute("SELECT COUNT(*) c FROM devices").fetchone()["c"]
        for hostname, mac, ip, os_name, kind, connectivity, status, risk, owner, tags, notes in SEED:
            conn.execute(
                """INSERT OR IGNORE INTO devices
                   (id, hostname, mac, ip, os, kind, connectivity, status, risk, agent,
                    owner, tags, notes, last_seen, created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    macaddr.device_id(mac), hostname, macaddr.normalize(mac), ip, os_name, kind,
                    connectivity, status, risk, "4.2.1", owner, json.dumps(tags), notes, now, now,
                ),
            )
        after = conn.execute("SELECT COUNT(*) c FROM devices").fetchone()["c"]
    return after - before


def _decorate(row: Any) -> dict[str, Any]:
    item = dict(row)
    item["tags"] = json.loads(item.get("tags") or "[]")
    item["vendor"] = macaddr.vendor(item["mac"])
    item["route"] = macaddr.route(item)
    item["remote"] = macaddr.is_remote(item["connectivity"])
    item["initials"] = "".join(part[:1] for part in item["hostname"].replace("_", "-").split("-")[:2]).upper()
    return item


def list_devices(
    q: str = "",
    status: str = "",
    connectivity: str = "",
    kind: str = "",
    limit: int = 200,
) -> list[dict[str, Any]]:
    clauses, params = [], []
    if q:
        clauses.append("(hostname LIKE ? OR mac LIKE ? OR ip LIKE ? OR owner LIKE ? OR os LIKE ?)")
        like = f"%{q}%"
        params.extend([like] * 5)
    if status:
        clauses.append("status = ?")
        params.append(status)
    if connectivity:
        clauses.append("connectivity = ?")
        params.append(connectivity)
    if kind:
        clauses.append("kind = ?")
        params.append(kind)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with connect() as conn:
        rows = conn.execute(
            f"SELECT * FROM devices {where} ORDER BY risk DESC, hostname LIMIT ?",
            (*params, limit),
        ).fetchall()
        incident_rows = conn.execute(
            "SELECT device_id, COUNT(*) c, MAX(severity) sev FROM incidents WHERE device_id IS NOT NULL GROUP BY device_id"
        ).fetchall()
    incident_map = {r["device_id"]: {"count": r["c"], "severity": r["sev"]} for r in incident_rows}
    items = []
    for row in rows:
        item = _decorate(row)
        item.update(incident_map.get(item["id"], {"count": 0, "severity": None}))
        items.append(item)
    return items


def get_device(device_id: str) -> dict[str, Any] | None:
    with connect() as conn:
        row = conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
    return _decorate(row) if row else None


def device_by_entity(entity: str) -> dict[str, Any] | None:
    if not entity:
        return None
    with connect() as conn:
        row = conn.execute(
            "SELECT * FROM devices WHERE hostname = ? OR ip = ? OR mac = ? LIMIT 1",
            (entity, entity, macaddr.normalize(entity)),
        ).fetchone()
    return _decorate(row) if row else None


def device_for_event(event: dict[str, Any]) -> dict[str, Any] | None:
    if event.get("mac"):
        with connect() as conn:
            row = conn.execute("SELECT * FROM devices WHERE mac = ?", (macaddr.normalize(event["mac"]),)).fetchone()
        if row:
            return _decorate(row)
    return device_by_entity(str(event.get("host") or "")) or device_by_entity(str(event.get("src_ip") or ""))


def _validate(payload: dict[str, Any]) -> dict[str, Any]:
    hostname = str(payload.get("hostname", "")).strip()[:120]
    mac = macaddr.normalize(str(payload.get("mac", "")))
    if not hostname:
        raise ValueError("hostname is required")
    if not mac:
        raise ValueError("a valid MAC address is required (aa:bb:cc:dd:ee:ff)")
    ip = str(payload.get("ip", "")).strip()
    if ip:
        try:
            ipaddress.ip_address(ip)
        except ValueError as exc:
            raise ValueError("IP address is not valid") from exc
    kind = str(payload.get("kind", "workstation")).lower()
    connectivity = str(payload.get("connectivity", "on-prem")).lower()
    status = str(payload.get("status", "online")).lower()
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {', '.join(KINDS)}")
    if connectivity not in CONNECTIVITY:
        raise ValueError(f"connectivity must be one of {', '.join(CONNECTIVITY)}")
    if status not in STATUSES:
        raise ValueError(f"status must be one of {', '.join(STATUSES)}")
    tags = payload.get("tags") or []
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(",") if t.strip()]
    return {
        "hostname": hostname,
        "mac": mac,
        "ip": ip,
        "os": str(payload.get("os", "")).strip()[:120],
        "kind": kind,
        "connectivity": connectivity,
        "status": status,
        "agent": str(payload.get("agent", "4.2.1")).strip()[:32],
        "owner": str(payload.get("owner", "")).strip()[:120],
        "tags": [str(t)[:32] for t in tags][:12],
        "notes": str(payload.get("notes", "")).strip()[:1000],
    }


def create_device(payload: dict[str, Any], actor: str = "analyst") -> dict[str, Any]:
    data = _validate(payload)
    device_id = macaddr.device_id(data["mac"])
    now = _now()
    try:
        with connect() as conn:
            conn.execute(
                """INSERT INTO devices
                   (id, hostname, mac, ip, os, kind, connectivity, status, risk, agent,
                    owner, tags, notes, last_seen, created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    device_id, data["hostname"], data["mac"], data["ip"], data["os"], data["kind"],
                    data["connectivity"], data["status"], 10, data["agent"], data["owner"],
                    json.dumps(data["tags"]), data["notes"], now, now,
                ),
            )
    except Exception as exc:  # sqlite unique constraint
        if "UNIQUE" in str(exc).upper():
            raise ValueError("a device with that hostname or MAC already exists") from exc
        raise
    trace_log(actor, "inventory", device_id, f"enrolled device {data['hostname']}", "device", data["mac"])
    return get_device(device_id) or {}


def update_device(device_id: str, payload: dict[str, Any], actor: str = "analyst") -> dict[str, Any]:
    current = get_device(device_id)
    if not current:
        raise KeyError(device_id)
    merged = {**current, **payload}
    data = _validate(merged)
    with connect() as conn:
        conn.execute(
            """UPDATE devices SET hostname=?, mac=?, ip=?, os=?, kind=?, connectivity=?,
               status=?, agent=?, owner=?, tags=?, notes=?, last_seen=? WHERE id=?""",
            (
                data["hostname"], data["mac"], data["ip"], data["os"], data["kind"],
                data["connectivity"], data["status"], data["agent"], data["owner"],
                json.dumps(data["tags"]), data["notes"], _now(), device_id,
            ),
        )
    trace_log(actor, "inventory", device_id, f"updated device {data['hostname']}", "device", data["mac"])
    return get_device(device_id) or {}


def delete_device(device_id: str, actor: str = "analyst") -> bool:
    device = get_device(device_id)
    if not device:
        return False
    with connect() as conn:
        conn.execute("UPDATE incidents SET device_id = NULL WHERE device_id = ?", (device_id,))
        conn.execute("DELETE FROM devices WHERE id = ?", (device_id,))
    trace_log(actor, "inventory", device_id, f"removed device {device['hostname']}", "device", device["mac"])
    return True


def set_isolation(device_id: str, isolated: bool, actor: str, incident_id: str | None = None) -> dict[str, Any]:
    device = get_device(device_id)
    if not device:
        raise KeyError(device_id)
    status = "isolated" if isolated else "online"
    with connect() as conn:
        conn.execute("UPDATE devices SET status = ?, last_seen = ? WHERE id = ?", (status, _now(), device_id))
        conn.execute(
            """INSERT INTO response_actions (incident_id, device_id, action, target, status, actor, note, result, created_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (
                incident_id, device_id, "isolate_host" if isolated else "release_host",
                device["hostname"], "done", actor,
                "Network isolation applied (simulated endpoint control)" if isolated else "Isolation released",
                "device status -> " + status, _now(),
            ),
        )
    trace_log(actor, "response", incident_id or device_id,
              f"{'isolated' if isolated else 'released'} {device['hostname']}", "endpoint", device["mac"])
    return get_device(device_id) or device


def refresh_risk() -> None:
    """Recalculate device risk from linked incidents. Cheap, called after a run."""
    weights = {"critical": 22, "high": 14, "medium": 7, "low": 2}
    with connect() as conn:
        devices = conn.execute("SELECT id, status FROM devices").fetchall()
        for device in devices:
            rows = conn.execute(
                "SELECT severity, COUNT(*) c FROM incidents WHERE device_id = ? GROUP BY severity",
                (device["id"],),
            ).fetchall()
            risk = 8 + (25 if device["status"] == "isolated" else 0)
            for row in rows:
                risk += weights.get(row["severity"], 0) * int(row["c"])
            conn.execute("UPDATE devices SET risk = ? WHERE id = ?", (min(99, risk), device["id"]))


def link_incidents() -> None:
    """Attach each incident to the device that owns its entity."""
    with connect() as conn:
        incidents = conn.execute("SELECT id, entity FROM incidents WHERE device_id IS NULL").fetchall()
        for incident in incidents:
            row = conn.execute(
                "SELECT id FROM devices WHERE hostname = ? OR ip = ? LIMIT 1",
                (incident["entity"], incident["entity"]),
            ).fetchone()
            if row:
                conn.execute("UPDATE incidents SET device_id = ? WHERE id = ?", (row["id"], incident["id"]))


def device_events(device: dict[str, Any], limit: int = 25) -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute(
            """SELECT id, ts, host, source, kind, user, process, src_ip, dst_ip, dst_port, path, cmdline
               FROM events WHERE host = ? OR src_ip = ? OR dst_ip = ? OR mac = ?
               ORDER BY ts DESC LIMIT ?""",
            (device["hostname"], device["ip"], device["ip"], device["mac"], limit),
        ).fetchall()
    return [dict(r) for r in rows]


def device_incidents(device: dict[str, Any]) -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute(
            "SELECT id, title, severity, status, created_at, confidence FROM incidents "
            "WHERE device_id = ? OR entity IN (?, ?) ORDER BY created_at DESC",
            (device["id"], device["hostname"], device["ip"]),
        ).fetchall()
    return [dict(r) for r in rows]


def stats() -> dict[str, Any]:
    with connect() as conn:
        total = conn.execute("SELECT COUNT(*) c FROM devices").fetchone()["c"]
        online = conn.execute("SELECT COUNT(*) c FROM devices WHERE status='online'").fetchone()["c"]
        isolated = conn.execute("SELECT COUNT(*) c FROM devices WHERE status='isolated'").fetchone()["c"]
        remote = conn.execute("SELECT COUNT(*) c FROM devices WHERE connectivity IN ('remote','vpn','cloud')").fetchone()["c"]
        risky = conn.execute("SELECT COUNT(*) c FROM devices WHERE risk >= 60").fetchone()["c"]
    return {
        "total": total, "online": online, "isolated": isolated, "remote": remote,
        "risky": risky, "coverage": round(online / total * 100) if total else 0,
    }
