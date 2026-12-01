"""Evaluate triage quality against the labeled answer key.

Metrics
  precision  - incidents produced that correspond to a real attack
  recall     - labeled attacks that produced an incident
  rule_exact - matched incidents whose rule set matches the key exactly
  severity   - matched incidents with the expected severity
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from .config import ANSWER_KEY_PATH, BASE_DIR
from .db import connect


def _key() -> list[dict[str, Any]]:
    return yaml.safe_load(Path(ANSWER_KEY_PATH).read_text(encoding="utf-8"))["incidents"]


def _incidents() -> list[dict[str, Any]]:
    with connect() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM incidents").fetchall()]
    for row in rows:
        row["alerts"] = json.loads(row["alerts"] or "[]")
    return rows


def evaluate() -> dict[str, Any]:
    key = {item["entity"]: item for item in _key()}
    produced = _incidents()

    matched = [i for i in produced if i["entity"] in key]
    true_positives = len(matched)

    precision = true_positives / len(produced) if produced else 0.0
    recall = true_positives / len(key) if key else 0.0
    rule_exact = sum(1 for i in matched if sorted(i["alerts"]) == sorted(key[i["entity"]]["rules"]))
    severity_ok = sum(1 for i in matched if i["severity"] == key[i["entity"]]["severity"])

    report = {
        "produced": len(produced),
        "expected": len(key),
        "matched": true_positives,
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "rule_exact": f"{rule_exact}/{true_positives}",
        "severity_match": f"{severity_ok}/{true_positives}",
        "incidents": [
            {
                "id": i["id"],
                "entity": i["entity"],
                "severity": i["severity"],
                "rules": i["alerts"],
                "confidence": i["confidence"],
                "model": i["model"],
            }
            for i in produced
        ],
    }
    return report


def main() -> int:
    result = evaluate()
    print(json.dumps(result, indent=2))
    return 0 if result["precision"] == 1.0 and result["recall"] == 1.0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
