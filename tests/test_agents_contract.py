from app.agents.correlator import correlate
from app.agents.enricher import enrich
from app.agents.llm import LLM
from app.agents.analyst import analyze
from app.agents.reporter import render_markdown
from app.config import RULES_PATH
from app.detect.engine import detect, load_rules
from app.ingest import loader
from app.models import Incident, TimelineEntry, MitreHit
from datetime import datetime, timezone


def _groups(seeded):
    alerts = detect(loader.all_events(), load_rules(RULES_PATH))
    return correlate(alerts)


def test_correlation_groups_by_entity(seeded):
    groups = _groups(seeded)
    assert len(groups) == 3
    assert {g["entity"] for g in groups} == {"10.0.0.66", "10.0.0.77", "WIN-DESK"}
    win = next(g for g in groups if g["entity"] == "WIN-DESK")
    assert win["rule_ids"] == ["R-003", "R-004", "R-006"]


def test_incident_ids_are_stable(seeded):
    first = {g["id"] for g in _groups(seeded)}
    second = {g["id"] for g in _groups(seeded)}
    assert first == second


def test_enrichment_has_asset_and_events(seeded):
    from app.agents.tools import ToolBox

    group = next(g for g in _groups(seeded) if g["entity"] == "WIN-DESK")
    context = enrich(group, ToolBox)
    assert context["asset"]["role"] == "IIS web server"
    assert context["event_count"] >= 3
    assert any(e["process"] == "certutil.exe" for e in context["events"])


def test_analyst_returns_valid_schema(seeded):
    from app.agents.tools import ToolBox

    group = _groups(seeded)[0]
    context = enrich(group, ToolBox)
    verdict, model = analyze(context, LLM("deterministic"))
    assert 0.0 <= verdict.confidence <= 1.0
    assert verdict.verdict in {"benign", "suspicious", "malicious"}
    assert verdict.next_steps
    assert model


def test_report_renders_core_sections():
    incident = Incident(
        id="INC-TEST", title="SSH brute force", severity="critical", alerts=["R-001"],
        entity="10.0.0.66", timeline=[TimelineEntry(ts=datetime.now(timezone.utc), description="Failed login", event_id=1)],
        mitre=[MitreHit(id="T1110", tactic="Credential Access", technique="Brute Force")],
        narrative="Ten failed logins followed by a success.", recommendations=["Block the IP"],
        confidence=0.9, model="deterministic-rules", created_at=datetime.now(timezone.utc),
    )
    md = render_markdown(incident, backend="deterministic-rules")
    assert "## Timeline" in md
    assert "T1110" in md
    assert "Block the IP" in md
