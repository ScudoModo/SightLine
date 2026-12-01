from app.config import RULES_PATH
from app.detect.engine import detect, load_rules
from app.ingest import loader


def test_fixture_triggers_every_rule(seeded):
    events = loader.all_events()
    alerts = detect(events, load_rules(RULES_PATH))

    assert len(events) == 48
    found = {a.rule_id for a in alerts}
    assert found == {"R-001", "R-002", "R-003", "R-004", "R-005", "R-006"}

    entities = {a.entity for a in alerts}
    assert entities == {"10.0.0.66", "10.0.0.77", "WIN-DESK"}

    brute = next(a for a in alerts if a.rule_id == "R-001")
    assert len(brute.event_ids) == 10
    assert brute.severity == "high"


def test_benign_traffic_does_not_alert(seeded):
    events = [e for e in loader.all_events() if e.src_ip in {"10.0.0.10", "203.0.113.9"}]
    alerts = detect(events, load_rules(RULES_PATH))
    assert alerts == []


def test_rule_any_of_is_applied(seeded):
    """R-004 must only fire for certutil/bitsadmin/certreq."""
    events = loader.all_events()
    rules = [r for r in load_rules(RULES_PATH) if r["id"] == "R-004"]
    alerts = detect(events, rules)
    assert len(alerts) == 1
    assert alerts[0].entity == "WIN-DESK"
