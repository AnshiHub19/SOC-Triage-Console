"""Alert query helpers."""

from __future__ import annotations

from typing import List, Optional
from sqlalchemy.orm import Session, joinedload

from app.models import Alert, Event, Case


def get_stats(db: Session) -> dict:
    total_events = db.query(Event).count()
    total_alerts = db.query(Alert).count()
    high = db.query(Alert).filter(Alert.severity == "high").count()
    open_cases = db.query(Case).filter(Case.status == "open").count()
    return {
        "total_events": total_events,
        "total_alerts": total_alerts,
        "high_severity_alerts": high,
        "open_cases": open_cases,
    }


def list_alerts(db: Session, limit: int = 100) -> List[Alert]:
    return (
        db.query(Alert)
        .order_by(Alert.created_at.desc())
        .limit(limit)
        .all()
    )


def get_alert_detail(db: Session, alert_id: int) -> Optional[dict]:
    alert = (
        db.query(Alert)
        .options(joinedload(Alert.event))
        .filter(Alert.id == alert_id)
        .first()
    )
    if not alert:
        return None

    evidence_ids = []
    if alert.evidence_event_ids:
        evidence_ids = [int(x) for x in alert.evidence_event_ids.split(",") if x.strip().isdigit()]

    evidence_events = []
    if evidence_ids:
        evidence_events = (
            db.query(Event)
            .filter(Event.id.in_(evidence_ids))
            .order_by(Event.timestamp)
            .all()
        )

    return {
        "id": alert.id,
        "title": alert.title,
        "description": alert.description,
        "rule_name": alert.rule_name,
        "severity": alert.severity,
        "status": alert.status,
        "created_at": alert.created_at,
        "event_id": alert.event_id,
        "evidence_event_ids": evidence_ids,
        "evidence_events": evidence_events,
    }
