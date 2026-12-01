"""Local MITRE ATT&CK subset.

A compact, offline slice of enterprise techniques used by the shipped rules.
Unknown IDs are rejected rather than invented, so the mapping stage can never
hallucinate a technique.
"""

from __future__ import annotations

import re

from ..models import MitreHit

TECHNIQUES: dict[str, tuple[str, str]] = {
    "T1110": ("Credential Access", "Brute Force"),
    "T1078": ("Defense Evasion", "Valid Accounts"),
    "T1059": ("Execution", "Command and Scripting Interpreter"),
    "T1059.001": ("Execution", "PowerShell"),
    "T1105": ("Command and Control", "Ingress Tool Transfer"),
    "T1046": ("Discovery", "Network Service Discovery"),
    "T1505": ("Persistence", "Server Software Component"),
    "T1505.003": ("Persistence", "Web Shell"),
    "T1021": ("Lateral Movement", "Remote Services"),
    "T1071": ("Command and Control", "Application Layer Protocol"),
    "T1566": ("Initial Access", "Phishing"),
    "T1003": ("Credential Access", "OS Credential Dumping"),
    "T1055": ("Defense Evasion", "Process Injection"),
    "T1543": ("Persistence", "Create or Modify System Process"),
}

_PATTERN = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def lookup(technique: str) -> MitreHit | None:
    key = (technique or "").strip().upper()
    found = _PATTERN.findall(key)
    if not found:
        return None
    tid = found[0]
    if tid not in TECHNIQUES:
        return None
    tactic, name = TECHNIQUES[tid]
    return MitreHit(id=tid, tactic=tactic, technique=name)


def from_ids(ids: list[str]) -> list[MitreHit]:
    hits: list[MitreHit] = []
    for tid in ids:
        hit = lookup(tid)
        if hit and hit.id not in {h.id for h in hits}:
            hits.append(hit)
    return hits[:8]


def validate(hits: list[MitreHit]) -> list[MitreHit]:
    """Drop anything not in the local dataset; dedupe by id."""
    seen: dict[str, MitreHit] = {}
    for hit in hits:
        real = lookup(hit.id)
        if real and real.id not in seen:
            seen[real.id] = real
    return list(seen.values())[:8]


def mentioned(text: str) -> list[MitreHit]:
    return from_ids(_PATTERN.findall(text or ""))
