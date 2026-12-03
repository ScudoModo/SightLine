"""Pipeline orchestration: detect -> correlate -> enrich -> analyse -> report.

Every stage writes an evidence record, so the dashboard's Trace page shows the
same steps the terminal prints.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from typing import Any

from ..config import ANSWER_KEY_PATH, RULES_PATH
from ..db import connect, init_db
from ..devices import link_incidents, refresh_risk
from ..models import Incident, TimelineEntry
from ..trace import log as trace_log
from ..ingest import loader
from ..detect.engine import detect, load_rules
from . import guard, reporter
from .analyst import analyze
from .correlator import correlate
from .enricher import enrich
from .llm import LLM
from .mitre import validate
from .tools import ToolBox

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def run_pipeline(*, llm: LLM | None = None) -> dict[str, Any]:
    init_db()
    llm = llm or LLM()

    events = loader.all_events()
    if not events:
        raise RuntimeError("no events in the database - seed the fixture first")

    rules = load_rules(RULES_PATH)
    trace_log("detector", "runtime", "-", "load rules", "file", str(RULES_PATH), payload=json.dumps(len(rules)))

    alerts = detect(events, rules)
    trace_log("detector", "runtime", "-", f"detect {len(alerts)} alerts", "engine", "rules.yaml",
              artifacts=[a.rule_id for a in alerts], payload=json.dumps([a.model_dump(mode="json") for a in alerts]))

    groups = correlate(alerts)
    _persist_alerts(alerts)
    trace_log("correlator", "runtime", "-", f"correlate {len(groups)} incidents", "correlator", "alerts",
              artifacts=[g["id"] for g in groups])

    summary: dict[str, Any] = {
        "events": len(events),
        "alerts": len(alerts),
        "incidents": [],
        "backend": llm.backend,
        "model": llm.model_name,
    }

    with connect() as conn:
        conn.execute("DELETE FROM incidents")

    for group in groups:
        started = time.perf_counter()
        context = enrich(group, ToolBox)
        trace_log("enricher", "runtime", group["id"],
                  f"attach {context['event_count']} events, asset {context['asset'].get('role')}",
                  "enricher", group["entity"])

        raw_text = " ".join(
            filter(None, [e.get("cmdline") for e in context["events"]] + [e.get("path") for e in context["events"]])
        )
        injection_hits = guard.find_injections(raw_text)
        if injection_hits:
            trace_log("guard", "runtime", group["id"], "blocked prompt injection in log data",
                      "guard", "untrusted-input", artifacts=injection_hits)

        verdict, model_label = analyze(context, llm)
        trace_log("analyst", "runtime", group["id"], f"triage verdict={verdict.verdict} severity={verdict.severity}",
                  "agent", model_label, artifacts=[h.id for h in verdict.mitre])

        severity = max(
            [verdict.severity, context["severity_hint"]], key=lambda s: SEVERITY_RANK.get(s, 0)
        )
        incident = _build_incident(context, verdict, severity, model_label)
        incident.injection_hits = injection_hits
        incident.duration_ms = round((time.perf_counter() - started) * 1000, 1)
        _persist(incident)

        path = reporter.write_report(incident, backend=model_label, injection_hits=injection_hits)
        trace_log("reporter", "runtime", group["id"], "write incident report", "file", str(path),
                  payload=incident.model_dump_json())
        try:
            from .. import reporting

            reporting.write_bundle(incident.id)
        except Exception:  # a report must never break detection
            trace_log("reporter", "runtime", group["id"], "HTML bundle deferred", "file", "reports/",
                      result="skip")

        summary["incidents"].append(
            {
                "id": incident.id,
                "entity": incident.entity,
                "severity": incident.severity,
                "rules": incident.alerts,
                "confidence": incident.confidence,
                "model": model_label,
                "report": str(path),
                "injection_hits": injection_hits,
            }
        )

    link_incidents()
    refresh_risk()
    return summary


def _build_incident(context: dict[str, Any], verdict, severity: str, model_label: str) -> Incident:
    titles = {a["rule_id"]: a["title"] for a in context["alerts"]}
    top = sorted(context["rule_ids"])
    title = " + ".join(titles.get(r, r) for r in top[:2])
    if len(top) > 2:
        title += f" (+{len(top) - 2} more)"

    timeline = [
        TimelineEntry(
            ts=datetime.fromisoformat(e["ts"]),
            description=_describe(e),
            event_id=e["id"],
        )
        for e in context["events"][:25]
    ]

    return Incident(
        id=context["incident_id"],
        title=title,
        severity=severity,  # type: ignore[arg-type]
        alerts=context["rule_ids"],
        entity=context["entity"],
        timeline=timeline,
        mitre=validate(verdict.mitre),
        narrative=verdict.narrative,
        recommendations=verdict.next_steps,
        confidence=verdict.confidence,
        model=model_label,
        created_at=datetime.now(timezone.utc),
    )


def _describe(event: dict[str, Any]) -> str:
    if event.get("kind") == "auth_fail":
        return f"Failed authentication for '{event.get('user')}' from {event.get('src_ip')}"
    if event.get("kind") == "auth_success":
        return f"Successful authentication for '{event.get('user')}' from {event.get('src_ip')}"
    if event.get("kind") == "process_create":
        cmd = (event.get("cmdline") or event.get("process") or "")[:90]
        return f"Process created: {cmd}"
    if event.get("kind") == "file":
        return f"File written: {event.get('path')}"
    if event.get("kind") == "network":
        return f"Network connection to port {event.get('dst_port')} from {event.get('src_ip')}"
    return f"{event.get('kind')} on {event.get('host')}"


def _persist_alerts(alerts: list) -> None:
    with connect() as conn:
        conn.execute("DELETE FROM alerts")
        conn.execute("DELETE FROM sqlite_sequence WHERE name='alerts'")
        for alert in alerts:
            conn.execute(
                """INSERT INTO alerts (rule_id, title, severity, entity, ts, event_ids, confidence)
                   VALUES (?,?,?,?,?,?,?)""",
                (
                    alert.rule_id,
                    alert.title,
                    alert.severity,
                    alert.entity,
                    alert.ts.isoformat(),
                    json.dumps(alert.event_ids),
                    alert.confidence,
                ),
            )


def _persist(incident: Incident) -> None:
    with connect() as conn:
        conn.execute(
            """INSERT OR REPLACE INTO incidents
               (id, title, severity, entity, alerts, timeline, mitre, narrative,
                recommendations, confidence, model, created_at, injection_hits, duration_ms,
                status, assignee, device_id, updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                incident.id,
                incident.title,
                incident.severity,
                incident.entity,
                json.dumps(incident.alerts),
                json.dumps([t.model_dump(mode="json") for t in incident.timeline]),
                json.dumps([m.model_dump() for m in incident.mitre]),
                incident.narrative,
                json.dumps(incident.recommendations),
                incident.confidence,
                incident.model,
                incident.created_at.isoformat(),
                json.dumps(incident.injection_hits),
                incident.duration_ms,
                incident.status,
                incident.assignee,
                incident.device_id,
                datetime.now(timezone.utc).isoformat(),
            ),
        )


def main() -> int:
    summary = run_pipeline()
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
