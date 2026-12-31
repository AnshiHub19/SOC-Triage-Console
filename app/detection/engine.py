"""Detection engine that runs registered rules and persists alerts."""

from __future__ import annotations

from typing import Dict
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from app.models import Alert
from app.detection.rules import RULES


def run_detection(db: Session) -> Dict:
    """
    Execute all detection rules.
    Skips creating alerts that would violate the unique (rule_name, event_id) constraint.
    """
    created = 0
    by_rule: Dict[str, int] = {}

    for rule in RULES:
        findings = rule.evaluate(db)
        rule_count = 0
        for finding in findings:
            evidence_str = ",".join(str(i) for i in finding["evidence_event_ids"])
            # Check for existing alert with same rule + primary event
            existing = (
                db.query(Alert)
                .filter(Alert.rule_name == finding["rule_name"])
                .filter(Alert.event_id == finding["event_id"])
                .first()
            )
            if existing:
                continue

            alert = Alert(
                event_id=finding["event_id"],
                rule_name=finding["rule_name"],
                title=finding["title"],
                description=finding["description"],
                severity=finding.get("severity", "high"),
                status="open",
                evidence_event_ids=evidence_str,
            )
            db.add(alert)
            try:
                db.commit()
                created += 1
                rule_count += 1
            except IntegrityError:
                db.rollback()
        by_rule[rule.name] = rule_count

    return {
        "status": "ok",
        "alerts_created": created,
        "alerts_by_rule": by_rule,
        "message": f"Detection complete. {created} new alert(s) created.",
    }
