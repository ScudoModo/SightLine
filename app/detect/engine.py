"""Rule-based detection engine (Sigma-lite subset).

A rule has a ``match`` block; an optional rule-level ``any_of`` adds alternative
clauses that all imply the rule's match is complete. Conditions then aggregate
the matched events per entity:

    {count:    {gte: N}, within: S}
    {distinct: {field: F, gte: N}, within: S}
    {sequence: {after: RULE_ID, within: S}}

Field specs accepted inside ``match`` and ``any_of``:

    value            exact (case-insensitive) match
    [a, b]           membership
    {regex: "..."}   regular expression search
    {in: [a, b]}     membership
    {not: value}     negation
"""

from __future__ import annotations

import re
from collections import defaultdict
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from ..models import Alert, Event


@lru_cache(maxsize=8)
def _load_cached(path: str, mtime: float) -> tuple[dict[str, Any], ...]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return tuple(data.get("rules", []))


def load_rules(path: Path | str) -> list[dict[str, Any]]:
    """Parse rules once per file version; the file is re-read when it changes."""
    p = Path(path)
    return list(_load_cached(str(p), p.stat().st_mtime))


def _value(event: Event, name: str) -> Any:
    if name == "entity":
        return event.entity
    return getattr(event, name, None)


def _matches(spec: Any, value: Any) -> bool:
    text = "" if value is None else str(value)

    if isinstance(spec, dict):
        if "regex" in spec:
            return re.search(str(spec["regex"]), text, re.IGNORECASE) is not None
        if "in" in spec:
            return text.lower() in {str(v).lower() for v in spec["in"]}
        if "not" in spec:
            return text.lower() != str(spec["not"]).lower()
        return False

    if isinstance(spec, list):
        return text.lower() in {str(v).lower() for v in spec}

    return text.lower() == str(spec).lower()


def clause_matches(clause: dict[str, Any], event: Event) -> bool:
    return all(_matches(spec, _value(event, field)) for field, spec in clause.items())


def event_matches(rule: dict[str, Any], event: Event) -> bool:
    if not clause_matches(rule.get("match", {}), event):
        return False
    alternatives = rule.get("any_of")
    if alternatives and not any(clause_matches(c, event) for c in alternatives):
        return False
    return True


def _group_key(event: Event, rule: dict[str, Any]) -> str:
    fields = rule.get("group_by") or ["entity"]
    return "|".join(str(_value(event, f) or "-") for f in fields)


def _largest_window(sorted_events: list[Event], seconds: int) -> list[Event]:
    if seconds <= 0 or len(sorted_events) < 2:
        return sorted_events
    best: list[Event] = []
    left = 0
    for right in range(len(sorted_events)):
        while (sorted_events[right].ts - sorted_events[left].ts).total_seconds() > seconds:
            left += 1
        window = sorted_events[left : right + 1]
        if len(window) > len(best):
            best = window
    return best


def detect(events: list[Event], rules: list[dict[str, Any]]) -> list[Alert]:
    ordered = sorted(events, key=lambda e: (e.ts, e.id or 0))
    alerts: list[Alert] = []

    for rule in rules:
        matched = [e for e in ordered if event_matches(rule, e)]
        if not matched:
            continue

        cond = rule.get("condition") or {}
        grouped: dict[str, list[Event]] = defaultdict(list)
        for event in matched:
            grouped[_group_key(event, rule)].append(event)

        if "count" in cond:
            need = int(cond["count"].get("gte", 1))
            window = int(cond.get("within", 0))
            for key, group in grouped.items():
                window_events = _largest_window(group, window)
                if len(window_events) >= need:
                    alerts.append(
                        _alert(rule, key, window_events, min(0.99, 0.6 + 0.04 * len(window_events)))
                    )

        elif "distinct" in cond:
            spec = cond["distinct"]
            field = str(spec.get("field", "dst_port"))
            need = int(spec.get("gte", 1))
            window = int(cond.get("within", 0))
            for key, group in grouped.items():
                window_events = _largest_window(group, window)
                values = {_value(e, field) for e in window_events if _value(e, field) is not None}
                if len(values) >= need:
                    alerts.append(
                        _alert(rule, key, window_events, min(0.95, 0.55 + 0.02 * len(values)))
                    )

        elif "sequence" in cond:
            spec = cond["sequence"]
            after_rule = str(spec.get("after"))
            window = int(spec.get("within", 300))
            prior = [a for a in alerts if a.rule_id == after_rule]
            for key, group in grouped.items():
                for event in group:
                    trigger = next(
                        (
                            a
                            for a in prior
                            if a.entity == event.entity
                            and 0 <= (event.ts - a.ts).total_seconds() <= window
                        ),
                        None,
                    )
                    if trigger is not None:
                        ids = sorted({*(event.id and [event.id] or []), *trigger.event_ids})
                        alerts.append(
                            Alert(
                                rule_id=str(rule["id"]),
                                title=str(rule["title"]),
                                severity=rule.get("severity", "medium"),
                                entity=event.entity,
                                ts=trigger.ts,
                                event_ids=ids,
                                confidence=0.9,
                            )
                        )
                        break

        else:
            for key, group in grouped.items():
                alerts.append(_alert(rule, key, group, 0.5))

    return sorted(alerts, key=lambda a: (a.ts, a.rule_id))


def _alert(rule: dict[str, Any], key: str, events: list[Event], confidence: float) -> Alert:
    return Alert(
        rule_id=str(rule["id"]),
        title=str(rule["title"]),
        severity=rule.get("severity", "medium"),
        entity=key.split("|")[0] or "unknown",
        ts=min(e.ts for e in events),
        event_ids=[e.id for e in events if e.id is not None],
        confidence=round(confidence, 2),
    )
