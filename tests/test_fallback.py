"""Stage 2: case service + fallback investigator tests."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database import Base
from app.models import Source, Event, Alert, Case, AgentRun
from app.services.case_service import (
    create_case,
    create_agent_run,
    get_active_case_for_alert,
    list_agent_runs_for_alert,
    parse_trace,
)
from app.agent.fallback import run_fallback_investigation, PLAYBOOKS


@pytest.fixture
def db():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    session = Session()
    yield session
    session.close()


def _source(db, hostname="web-01", os_name="linux"):
    s = Source(source_name=f"{os_name}:{hostname}", operating_system=os_name, hostname=hostname)
    db.add(s)
    db.flush()
    return s


def _event(db, source, **kwargs):
    defaults = {
        "timestamp": datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc),
        "operating_system": source.operating_system,
        "event_type": "syslog",
        "raw_log": "sample",
        "severity": "info",
    }
    defaults.update(kwargs)
    if "event_id" not in defaults:
        defaults["event_id"] = f"E-{source.id}-{defaults['event_type']}-{id(kwargs)}"
    e = Event(source_id=source.id, **defaults)
    db.add(e)
    db.flush()
    return e


def _alert(db, primary: Event, rule_name: str, evidence: list[Event], title: str = "Test"):
    a = Alert(
        event_id=primary.id,
        rule_name=rule_name,
        title=title,
        description=f"test {rule_name}",
        severity="high",
        status="open",
        evidence_event_ids=",".join(str(e.id) for e in evidence),
    )
    db.add(a)
    db.commit()
    db.refresh(a)
    return a


# ---------- case_service ----------

def test_create_case_open_for_review(db):
    src = _source(db)
    ev = _event(db, src, event_id="C1")
    alert = _alert(db, ev, "brute_force_login", [ev])
    case = create_case(
        db,
        alert_id=alert.id,
        assigned_to="agent-fallback",
        verdict="true_positive",
        status="open",
        closing_reason=None,
    )
    assert case.id is not None
    assert case.status == "open"
    assert case.verdict == "true_positive"
    assert case.closing_reason is None


def test_prevent_duplicate_active_case(db):
    src = _source(db)
    ev = _event(db, src, event_id="C2")
    alert = _alert(db, ev, "brute_force_login", [ev])
    create_case(db, alert_id=alert.id, status="open", verdict="unknown")
    with pytest.raises(ValueError, match="active_case_exists"):
        create_case(db, alert_id=alert.id, status="open", verdict="true_positive")


def test_create_agent_run_json_trace(db):
    src = _source(db)
    ev = _event(db, src, event_id="C3")
    alert = _alert(db, ev, "brute_force_login", [ev])
    trace = {"mode": "fallback", "steps": [{"type": "thought", "content": "hi"}]}
    run = create_agent_run(
        db,
        alert_id=alert.id,
        model_name="fallback",
        trace=trace,
        token_count=0,
        duration_ms=12,
    )
    assert run.id is not None
    parsed = parse_trace(run)
    assert parsed["mode"] == "fallback"
    assert parsed["steps"][0]["type"] == "thought"


# ---------- playbooks ----------

def test_fallback_brute_force_playbook(db):
    src = _source(db, hostname="web-01")
    base = datetime(2026, 12, 29, 18, 0, 0, tzinfo=timezone.utc)
    user, ip = "alice", "203.0.113.45"
    fails = []
    for i in range(6):
        fails.append(
            _event(
                db, src,
                timestamp=base + timedelta(seconds=i * 20),
                event_type="auth_failure",
                username=user,
                source_ip=ip,
                event_id=f"BF-F-{i}",
                raw_log=f"Failed password for {user} from {ip}",
                severity="medium",
            )
        )
    success = _event(
        db, src,
        timestamp=base + timedelta(seconds=150),
        event_type="auth_success",
        username=user,
        source_ip=ip,
        event_id="BF-OK",
        raw_log=f"Accepted password for {user} from {ip}",
    )
    alert = _alert(db, success, "brute_force_login", fails + [success], title="Brute Force")

    result = run_fallback_investigation(db, alert.id)
    assert result["status"] == "ok"
    assert result["suggested_verdict"] == "true_positive"
    assert result["case_id"] is not None
    assert result["agent_run_id"] is not None
    assert len(result["evidence_event_ids"]) >= 1

    case = db.query(Case).filter(Case.id == result["case_id"]).one()
    assert case.status == "open"
    assert case.verdict == "true_positive"
    assert case.closing_reason is None

    run = db.query(AgentRun).filter(AgentRun.id == result["agent_run_id"]).one()
    assert run.model_name == "fallback"
    trace = json.loads(run.trace)
    assert trace["mode"] == "fallback"
    assert any(s.get("type") == "tool_call" for s in trace["steps"])
    assert any(s.get("type") == "final" for s in trace["steps"])
    tool_names = [s["name"] for s in trace["steps"] if s.get("type") == "tool_call"]
    assert "search_logs" in tool_names
    assert "ip_reputation" in tool_names

    # Alert moved to investigating, not closed
    db.refresh(alert)
    assert alert.status == "investigating"


def test_fallback_new_admin_playbook(db):
    src = _source(db, hostname="SRV-DC-01", os_name="windows")
    base = datetime(2026, 12, 30, 6, 0, 0, tzinfo=timezone.utc)
    create = _event(
        db, src,
        timestamp=base,
        event_type="account_management",
        username="admin",
        event_id="ADM-C",
        raw_log='{"EventID": 4720, "TargetUserName": "svc_temp_admin"}',
        severity="high",
    )
    group = _event(
        db, src,
        timestamp=base + timedelta(minutes=1),
        event_type="account_management",
        username="admin",
        event_id="ADM-G",
        raw_log='{"EventID": 4732, "TargetUserName": "svc_temp_admin", "GroupName": "Administrators"}',
        severity="high",
    )
    alert = _alert(db, group, "new_admin_account", [create, group], title="New Admin")

    result = run_fallback_investigation(db, alert.id)
    assert result["status"] == "ok"
    assert result["suggested_verdict"] == "true_positive"
    case = db.query(Case).get(result["case_id"])
    assert case.status == "open"
    trace = json.loads(db.query(AgentRun).get(result["agent_run_id"]).trace)
    assert any(
        s.get("type") == "tool_call" and s.get("name") == "search_logs"
        for s in trace["steps"]
    )


def test_fallback_suspicious_powershell_playbook(db):
    src = _source(db, hostname="WS-DEV-03", os_name="windows")
    ts = datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc)
    payload = {
        "EventID": 4688,
        "CommandLine": "powershell.exe -NoP -EncodedCommand JABzAD0A",
        "ParentProcessName": "cmd.exe",
        "SubjectUserName": "tnguyen",
    }
    ev = _event(
        db, src,
        timestamp=ts,
        event_type="suspicious_process",
        username="tnguyen",
        process_name="powershell.exe",
        event_id="PS-1",
        raw_log=json.dumps(payload),
        severity="high",
    )
    alert = _alert(db, ev, "suspicious_powershell", [ev], title="Suspicious PS")

    result = run_fallback_investigation(db, alert.id)
    assert result["status"] == "ok"
    assert result["suggested_verdict"] == "true_positive"
    case = db.query(Case).get(result["case_id"])
    assert case.status == "open"
    assert case.verdict == "true_positive"
    trace = json.loads(db.query(AgentRun).get(result["agent_run_id"]).trace)
    tool_names = [s["name"] for s in trace["steps"] if s.get("type") == "tool_call"]
    assert "process_tree" in tool_names


def test_fallback_missing_alert(db):
    result = run_fallback_investigation(db, 99999)
    assert result["status"] == "error"
    assert result["error"] == "alert_not_found"


def test_fallback_skips_duplicate_active_case(db):
    src = _source(db)
    ev = _event(db, src, event_id="DUP-1", event_type="auth_failure", username="alice", source_ip="1.1.1.1")
    alert = _alert(db, ev, "brute_force_login", [ev])
    first = run_fallback_investigation(db, alert.id)
    assert first["status"] == "ok"
    second = run_fallback_investigation(db, alert.id)
    assert second["status"] == "skipped"
    assert second["reason"] == "active_case_exists"
    assert db.query(Case).filter(Case.alert_id == alert.id).count() == 1


def test_fallback_never_closes_case(db):
    src = _source(db)
    ev = _event(
        db, src,
        event_id="NC-1",
        event_type="auth_failure",
        username="alice",
        source_ip="203.0.113.45",
        raw_log="Failed password",
    )
    # Not enough failures -> still creates open case
    alert = _alert(db, ev, "brute_force_login", [ev])
    result = run_fallback_investigation(db, alert.id)
    assert result["status"] == "ok"
    case = db.query(Case).get(result["case_id"])
    assert case.status == "open"
    # No case in DB is closed by the agent
    assert db.query(Case).filter(Case.status == "closed").count() == 0


def test_fallback_unknown_rule(db):
    src = _source(db)
    ev = _event(db, src, event_id="UR-1")
    alert = _alert(db, ev, "some_future_rule", [ev])
    result = run_fallback_investigation(db, alert.id)
    assert result["status"] == "ok"
    assert result["suggested_verdict"] == "unknown"
    assert result["case_id"] is not None
    case = db.query(Case).get(result["case_id"])
    assert case.status == "open"


def test_all_three_playbooks_registered():
    assert set(PLAYBOOKS.keys()) == {
        "brute_force_login",
        "new_admin_account",
        "suspicious_powershell",
    }


def test_evidence_ids_are_integers_and_reference_events(db):
    src = _source(db)
    base = datetime(2026, 12, 29, 18, 0, 0, tzinfo=timezone.utc)
    fails = [
        _event(
            db, src,
            timestamp=base + timedelta(seconds=i * 15),
            event_type="auth_failure",
            username="alice",
            source_ip="203.0.113.45",
            event_id=f"EV-{i}",
            raw_log="Failed password for alice",
        )
        for i in range(5)
    ]
    ok = _event(
        db, src,
        timestamp=base + timedelta(seconds=100),
        event_type="auth_success",
        username="alice",
        source_ip="203.0.113.45",
        event_id="EV-OK",
        raw_log="Accepted password for alice",
    )
    alert = _alert(db, ok, "brute_force_login", fails + [ok])
    result = run_fallback_investigation(db, alert.id)
    for eid in result["evidence_event_ids"]:
        assert isinstance(eid, int)
        assert db.query(Event).get(eid) is not None
