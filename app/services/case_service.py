"""Thin case and agent-run helpers using existing ORM fields only."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.models import Alert, AgentRun, Case


# Active case statuses that block creating another open investigation case
ACTIVE_CASE_STATUSES = frozenset({"open", "investigating"})


def get_active_case_for_alert(db: Session, alert_id: int) -> Optional[Case]:
    """Return the most recent active case for an alert, if any."""
    return (
        db.query(Case)
        .filter(Case.alert_id == alert_id)
        .filter(Case.status.in_(list(ACTIVE_CASE_STATUSES)))
        .order_by(Case.created_at.desc())
        .first()
    )


def create_case(
    db: Session,
    *,
    alert_id: int,
    assigned_to: Optional[str] = "agent",
    verdict: Optional[str] = None,
    status: str = "open",
    closing_reason: Optional[str] = None,
    allow_duplicate_active: bool = False,
) -> Case:
    """
    Create a Case row.

    By default refuses a second active (open/investigating) case for the same
    alert. Never forces status to closed — callers must pass status explicitly;
    Day 2 agent path always uses status='open' for analyst review.
    """
    if status in ACTIVE_CASE_STATUSES and not allow_duplicate_active:
        existing = get_active_case_for_alert(db, alert_id)
        if existing is not None:
            raise ValueError(
                f"active_case_exists: case_id={existing.id} alert_id={alert_id} "
                f"status={existing.status}"
            )

    case = Case(
        alert_id=alert_id,
        assigned_to=assigned_to,
        verdict=verdict,
        status=status,
        closing_reason=closing_reason,
    )
    db.add(case)
    db.commit()
    db.refresh(case)
    return case


def create_agent_run(
    db: Session,
    *,
    alert_id: int,
    model_name: Optional[str],
    trace: Dict[str, Any] | List[Any] | str,
    token_count: Optional[int] = None,
    duration_ms: Optional[int] = None,
) -> AgentRun:
    """Persist an AgentRun. Trace is stored as JSON text in the existing column."""
    if isinstance(trace, (dict, list)):
        trace_text = json.dumps(trace, ensure_ascii=False, default=str)
    else:
        trace_text = str(trace)

    run = AgentRun(
        alert_id=alert_id,
        model_name=model_name,
        trace=trace_text,
        token_count=token_count,
        duration=duration_ms,
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return run


def list_cases(db: Session, limit: int = 100) -> List[Case]:
    return (
        db.query(Case)
        .order_by(Case.created_at.desc())
        .limit(limit)
        .all()
    )


def get_case(db: Session, case_id: int) -> Optional[Case]:
    return db.query(Case).filter(Case.id == case_id).first()


def list_agent_runs_for_alert(db: Session, alert_id: int) -> List[AgentRun]:
    return (
        db.query(AgentRun)
        .filter(AgentRun.alert_id == alert_id)
        .order_by(AgentRun.created_at.desc())
        .all()
    )


def get_agent_run(db: Session, run_id: int) -> Optional[AgentRun]:
    return db.query(AgentRun).filter(AgentRun.id == run_id).first()


def parse_trace(run: AgentRun) -> Any:
    """Best-effort JSON parse of AgentRun.trace."""
    if not run.trace:
        return None
    try:
        return json.loads(run.trace)
    except (json.JSONDecodeError, TypeError):
        return run.trace
