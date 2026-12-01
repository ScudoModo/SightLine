from datetime import datetime

from app.ingest.normalize import normalize
from app.ingest.parsers import parse_auditd, parse_cowrie, parse_sysmon


def test_auditd_line_is_parsed_with_timestamp():
    line = (
        'type=USER_AUTH msg=audit(2026-11-30T10:05:00+00:00): pid=2314 uid=0 auid=0 '
        'acct="root" exe="/usr/sbin/sshd" addr=10.0.0.66 res=failed hostname=linux-lab key="sshd"'
    )
    rec = parse_auditd(line)
    assert rec["kind"] == "auth_fail"
    assert rec["src_ip"] == "10.0.0.66"
    assert rec["user"] == "root"
    assert rec["ts"].startswith("2026-11-30T10:05:00")


def test_auditd_epoch_timestamp():
    line = 'type=USER_AUTH msg=audit(1733000000:123): acct="root" addr=10.0.0.5 res=success'
    rec = parse_auditd(line)
    assert rec["ts"].startswith("2024-11-30")


def test_cowrie_events_map_to_kinds():
    failed = parse_cowrie({"eventid": "cowrie.login.failed", "timestamp": "2026-11-30T10:05:00+00:00",
                           "src_ip": "10.0.0.66", "username": "root"})
    assert failed["kind"] == "auth_fail"
    assert failed["source"] == "cowrie"

    command = parse_cowrie({"eventid": "cowrie.command.input", "timestamp": "2026-11-30T10:05:00+00:00",
                            "input": "uname -a", "src_ip": "10.0.0.66"})
    assert command["kind"] == "process_create"


def test_sysmon_basenames_image():
    rec = parse_sysmon({
        "EventID": 1, "UtcTime": "2026-11-30T10:07:00+00:00", "Computer": "WIN-DESK",
        "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "ParentImage": r"C:\Windows\System32\cmd.exe",
        "CommandLine": "powershell -enc AAAA",
    })
    assert rec["process"] == "powershell.exe"
    assert rec["parent"] == "cmd.exe"
    assert rec["kind"] == "process_create"


def test_normalize_requires_tz_aware_timestamp():
    event = normalize({
        "ts": "2026-11-30T10:05:00+00:00", "host": "h", "source": "auditd", "kind": "auth_fail",
    })
    assert isinstance(event.ts, datetime)
    assert event.ts.tzinfo is not None
    assert event.entity == "h"
