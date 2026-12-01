"""Stage 3: the analyst agent. LLM first, deterministic fallback second."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from ..models import AnalystVerdict, MitreHit, Severity
from . import guard, mitre
from .llm import LLM, extract_json

PROMPT_PATH = Path(__file__).parent / "prompts" / "analyst.md"
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def build_user_prompt(context: dict[str, Any]) -> str:
    rules = context.get("rule_ids", [])
    events = context.get("events", [])
    lines = [
        f"Incident: {context['incident_id']}",
        f"Entity: {context['entity']}",
        f"Asset: {json.dumps(context.get('asset', {}))}",
        f"Rules fired: {', '.join(rules)}",
        f"Window: {context['first_seen']} .. {context['last_seen']}",
        "",
        "Alerts:",
        guard.wrap_untrusted(json.dumps(context.get("alerts", []), default=str), source="alerts"),
        "",
        "Events:",
    ]
    for e in events:
        lines.append(
            f"- event {e['id']} {e['ts']} {e['kind']} on {e['host']} "
            f"user={guard.sanitize(e.get('user'))} process={guard.sanitize(e.get('process'))} "
            f"src={e.get('src_ip')} dport={e.get('dst_port')}"
        )
        if e.get("cmdline"):
            lines.append(guard.wrap_untrusted(e["cmdline"], source=f"cmdline:{e['id']}"))
        if e.get("path"):
            lines.append(guard.wrap_untrusted(e["path"], source=f"path:{e['id']}"))
    if context.get("process_chain"):
        lines.append("")
        lines.append("Process chain:")
        lines.append(guard.wrap_untrusted(json.dumps(context["process_chain"], default=str), source="process_chain"))
    return "\n".join(lines)


def _deterministic(context: dict[str, Any]) -> AnalystVerdict:
    severity: Severity = context.get("severity_hint", "medium")  # type: ignore[assignment]
    rules = context.get("rule_ids", [])
    events = context.get("events", [])
    ids = [e["id"] for e in events[:5]]
    cited = ", ".join(f"event {i}" for i in ids) or "no events"

    steps = {
        "R-001": "Block the source IP at the perimeter and force a password reset for the targeted account.",
        "R-002": "Treat the account as compromised: revoke sessions and review what it accessed.",
        "R-003": "Capture the PowerShell command line and hunt for the same encoded pattern on other hosts.",
        "R-004": "Retrieve the downloaded binary hash and block it across the estate.",
        "R-005": "Confirm the scan source is not an approved scanner, then block it on the honeypot.",
        "R-006": "Remove the web shell, compare the web root against a known-good baseline, and rotate app pool credentials.",
    }
    next_steps = [steps[r] for r in rules if r in steps][:5] or ["Review the cited events and confirm the activity."]

    verdict = "malicious" if SEVERITY_RANK[severity] >= 3 else "suspicious"
    techniques = mitre.from_ids(_rule_mitre_ids(rules))
    narrative = (
        f"Deterministic triage: rules {', '.join(rules)} fired for {context['entity']} between "
        f"{context['first_seen']} and {context['last_seen']}, covering {len(events)} events "
        f"({cited}). The combination is consistent with an intrusion and warrants containment."
    )
    return AnalystVerdict(
        verdict=verdict,
        severity=severity,
        confidence=0.6,
        mitre=techniques,
        narrative=narrative,
        next_steps=next_steps,
    )


def _rule_mitre_ids(rule_ids: list[str]) -> list[str]:
    from ..detect.engine import load_rules
    from ..config import RULES_PATH

    mapping = {str(r["id"]): r.get("mitre", []) for r in load_rules(RULES_PATH)}
    out: list[str] = []
    for rid in rule_ids:
        out.extend(mapping.get(rid, []))
    return out


def analyze(context: dict[str, Any], llm: LLM, *, max_retries: int = 2) -> tuple[AnalystVerdict, str]:
    """Return (verdict, model_label)."""

    if llm.backend != "ollama":
        return _deterministic(context), "deterministic-rules"

    system = PROMPT_PATH.read_text(encoding="utf-8")
    prompt = build_user_prompt(context)
    last_error = ""

    for _ in range(max_retries + 1):
        attempt_prompt = prompt if not last_error else f"{prompt}\n\nYour previous answer was invalid: {last_error}\nReturn the JSON object again."
        try:
            result = llm.generate(system, attempt_prompt)
            guard.assert_safe(result.text)
            verdict = AnalystVerdict.model_validate(extract_json(result.text))
            verdict.mitre = mitre.validate(verdict.mitre)
            if not verdict.mitre:
                verdict.mitre = mitre.from_ids(_rule_mitre_ids(context.get("rule_ids", [])))
            return verdict, result.model
        except (ValueError, ValidationError, guard.GuardViolation) as exc:
            last_error = str(exc)[:300]

    verdict = _deterministic(context)
    return verdict, f"{llm.model_name} (fallback: {last_error[:80]})"
