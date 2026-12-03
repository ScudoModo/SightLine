"""Format-specific parsers. Each returns a plain dict of normalized fields.

Supported inputs:
  * auditd  - key=value lines (``type=USER_AUTH ...``)
  * cowrie  - newline-delimited JSON events
  * sysmon  - JSON exports (EventID/UtcTime/Image/...) and, when the optional
              ``python-evtx`` package is installed, raw .evtx files.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

KV_RE = re.compile(r'(\w+)=(?:"([^"]*)"|(\S+))')


def _iso(value: str | None) -> str:
    if not value:
        return datetime.now(timezone.utc).isoformat()
    value = value.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f", "%m/%d/%Y %I:%M:%S %p"):
            try:
                dt = datetime.strptime(value, fmt)
                break
            except ValueError:
                continue
        else:
            dt = datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def _int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse_auditd(line: str, *, host: str = "linux-lab") -> dict[str, Any]:
    """Parse one auditd record. ``line`` is ``type=... msg=audit(...): k=v k=v``."""
    line = line.strip()
    if not line:
        raise ValueError("empty auditd line")
    if line.startswith("{"):
        return parse_auditd_json(json.loads(line), host=host)

    kv: dict[str, str] = {}
    for key, quoted, bare in KV_RE.findall(line):
        kv[key] = quoted or bare

    rec_type = ""
    type_match = re.search(r"type=(\w+)", line)
    if type_match:
        rec_type = type_match.group(1)

    res = (kv.get("res") or "").lower()
    if rec_type in {"USER_AUTH", "USER_LOGIN", "USER_ACCT"} or "ssh" in kv.get("key", ""):
        kind = "auth_success" if res == "success" else "auth_fail"
    elif rec_type in {"EXECVE"}:
        kind = "process_create"
    else:
        kind = "other"

    ts = kv.get("timestamp") or kv.get("time") or ""
    if not ts:
        epoch = re.search(r"audit\((\d{9,11})(?::\d+)?\)", line)
        if epoch:
            ts = datetime.fromtimestamp(int(epoch.group(1)), timezone.utc).isoformat()
        else:
            stamp = re.search(r"audit\(([^)]+)\)", line)
            if stamp:
                ts = stamp.group(1)
    if ts.isdigit():
        ts = datetime.fromtimestamp(int(ts), timezone.utc).isoformat()

    return {
        "ts": _iso(ts),
        "host": kv.get("hostname", host),
        "source": "auditd",
        "kind": kind,
        "user": kv.get("acct") or kv.get("user") or kv.get("auid"),
        "process": kv.get("exe") or kv.get("comm"),
        "parent": None,
        "src_ip": kv.get("addr") or kv.get("src"),
        "dst_ip": None,
        "dst_port": _int(kv.get("port")),
        "cmdline": None,
        "mac": kv.get("mac"),
        "raw": {"type": rec_type, **kv},
    }


def parse_auditd_json(obj: dict[str, Any], *, host: str = "linux-lab") -> dict[str, Any]:
    res = str(obj.get("res", "")).lower()
    event_type = str(obj.get("type", ""))
    kind = "auth_success" if res == "success" else "auth_fail"
    if event_type.upper() == "EXECVE":
        kind = "process_create"
    return {
        "ts": _iso(obj.get("timestamp")),
        "host": obj.get("hostname", host),
        "source": "auditd",
        "kind": kind,
        "user": obj.get("acct") or obj.get("user"),
        "process": obj.get("exe") or obj.get("comm"),
        "parent": None,
        "src_ip": obj.get("addr") or obj.get("src_ip"),
        "dst_ip": None,
        "dst_port": _int(obj.get("port")),
        "cmdline": obj.get("cmdline"),
        "mac": obj.get("mac"),
        "raw": obj,
    }


def parse_cowrie(obj: dict[str, Any] | str) -> dict[str, Any]:
    if isinstance(obj, str):
        obj = json.loads(obj)
    eventid = str(obj.get("eventid", ""))
    kind = {
        "cowrie.login.failed": "auth_fail",
        "cowrie.login.success": "auth_success",
        "cowrie.command.input": "process_create",
        "cowrie.session.connect": "network",
        "cowrie.session.file_download": "file",
        "cowrie.session.file_upload": "file",
    }.get(eventid, "other")

    return {
        "ts": _iso(obj.get("timestamp")),
        "host": obj.get("sensor", "honeypot-01"),
        "source": "cowrie",
        "kind": kind,
        "user": obj.get("username"),
        "process": "sshd" if "login" in eventid else None,
        "parent": None,
        "src_ip": obj.get("src_ip"),
        "dst_ip": None,
        "dst_port": _int(obj.get("dst_port")),
        "cmdline": obj.get("input"),
        "path": obj.get("url") or obj.get("outfile"),
        "mac": obj.get("mac"),
        "raw": obj,
    }


_SYSMON_KIND = {1: "process_create", 3: "network", 11: "file", 22: "network", 8: "process_create"}


def parse_sysmon(obj: dict[str, Any]) -> dict[str, Any]:
    event_id = _int(obj.get("EventID") or obj.get("event_id") or 0) or 0
    return {
        "ts": _iso(obj.get("UtcTime") or obj.get("timestamp")),
        "host": obj.get("Computer") or obj.get("host") or "win-lab",
        "source": "sysmon",
        "kind": _SYSMON_KIND.get(event_id, "other"),
        "user": obj.get("User"),
        "process": _basename(obj.get("Image") or obj.get("process")),
        "parent": _basename(obj.get("ParentImage")),
        "src_ip": obj.get("SourceIp"),
        "dst_ip": obj.get("DestinationIp"),
        "dst_port": _int(obj.get("DestinationPort")),
        "path": obj.get("TargetFilename"),
        "cmdline": obj.get("CommandLine"),
        "mac": obj.get("MACAddress") or obj.get("MacAddress") or obj.get("SourceMac"),
        "raw": {**obj, "EventID": event_id},
    }


def _basename(value: str | None) -> str | None:
    if not value:
        return None
    return value.replace("/", "\\").rsplit("\\", 1)[-1]


def parse_file(path: Path) -> list[dict[str, Any]]:
    """Parse a mixed fixture file: JSON lines or auditd text lines."""
    records: list[dict[str, Any]] = []
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("{"):
            obj = json.loads(line)
            if "eventid" in obj and str(obj.get("eventid", "")).startswith("cowrie"):
                records.append(parse_cowrie(obj))
            elif "EventID" in obj or "event_id" in obj:
                records.append(parse_sysmon(obj))
            elif obj.get("source") in {"sysmon", "auditd", "cowrie"}:
                records.append(obj)
            else:
                records.append(parse_auditd_json(obj))
        else:
            records.append(parse_auditd(line))
    return records


def parse_evtx(path: Path) -> list[dict[str, Any]]:
    """Parse a raw Sysmon .evtx export. Requires the optional ``python-evtx``."""
    try:
        from Evtx.Evtx import Evtx  # type: ignore
        from xml.etree import ElementTree as ET
    except ImportError as exc:  # pragma: no cover - optional dependency
        raise RuntimeError(
            "python-evtx is not installed. Export Sysmon to JSON, or run: pip install python-evtx"
        ) from exc

    records: list[dict[str, Any]] = []
    with Evtx(str(path)) as log:
        for xml_record in log.records():
            root = ET.fromstring(xml_record.xml())
            data: dict[str, Any] = {}
            for node in root.iter():
                if node.tag.endswith("Data") and node.get("Name"):
                    data[node.get("Name", "")] = (node.text or "").strip()
                elif node.tag.endswith("TimeCreated"):
                    data["UtcTime"] = node.get("SystemTime")
            if data:
                records.append(parse_sysmon(data))
    return records
