"""Tests for detection rules and engine."""

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database import Base
from app.models import Source, Event, Alert
from app.detection.rules import BruteForceRule, NewAdminAccountRule, SuspiciousPowerShellRule
from app.detection.engine import run_detection


@pytest.fixture
def db():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    session = Session()
    yield session
    session.close()


def _add_source(db, hostname, os_name):
    s = Source(source_name=f"{os_name}:{hostname}", operating_system=os_name, hostname=hostname)
    db.add(s)
    db.flush()
    return s


def _add_event(db, source, **kwargs):
    defaults = {
        "timestamp": datetime.now(timezone.utc),
        "operating_system": source.operating_system,
        "event_id": f"E-{id(kwargs)}-{kwargs.get('event_type', 'x')}",
        "event_type": "unknown",
        "raw_log": "",
        "severity": "info",
    }
    defaults.update(kwargs)
    # ensure unique event_id
    defaults["event_id"] = kwargs.get("event_id") or f"E-{source.id}-{defaults['event_type']}-{defaults['timestamp'].isoformat()}"
    e = Event(source_id=source.id, **defaults)
    db.add(e)
    db.flush()
    return e


def test_brute_force_rule(db):
    src = _add_source(db, "web-01", "linux")
    base = datetime(2026, 12, 30, 0, 0, 0, tzinfo=timezone.utc)
    user, ip = "alice", "203.0.113.45"
    for i in range(6):
        _add_event(
            db, src,
            timestamp=base + timedelta(seconds=i * 20),
            event_type="auth_failure",
            username=user,
            source_ip=ip,
            event_id=f"BF-FAIL-{i}",
            raw_log=f"Failed password for {user}",
            severity="medium",
        )
    success = _add_event(
        db, src,
        timestamp=base + timedelta(seconds=150),
        event_type="auth_success",
        username=user,
        source_ip=ip,
        event_id="BF-OK",
        raw_log=f"Accepted password for {user}",
    )
    db.commit()

    findings = BruteForceRule().evaluate(db)
    assert len(findings) >= 1
    f = findings[0]
    assert f["rule_name"] == "brute_force_login"
    assert success.id in f["evidence_event_ids"]
    assert len(f["evidence_event_ids"]) >= 6


def test_new_admin_rule(db):
    src = _add_source(db, "SRV-DC-01", "windows")
    base = datetime(2026, 12, 30, 6, 0, 0, tzinfo=timezone.utc)
    create = _add_event(
        db, src,
        timestamp=base,
        event_type="account_management",
        username="admin",
        event_id="ADM-CREATE",
        raw_log='{"EventID": 4720, "TargetUserName": "svc_temp_admin"}',
        severity="high",
    )
    group = _add_event(
        db, src,
        timestamp=base + timedelta(minutes=1),
        event_type="account_management",
        username="admin",
        event_id="ADM-GROUP",
        raw_log='{"EventID": 4732, "TargetUserName": "svc_temp_admin", "GroupName": "Administrators"}',
        severity="high",
    )
    db.commit()

    findings = NewAdminAccountRule().evaluate(db)
    assert len(findings) >= 1
    f = findings[0]
    assert f["rule_name"] == "new_admin_account"
    assert create.id in f["evidence_event_ids"]
    assert group.id in f["evidence_event_ids"]


def test_suspicious_powershell_rule(db):
    src = _add_source(db, "WS-DEV-03", "windows")
    ev = _add_event(
        db, src,
        timestamp=datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc),
        event_type="suspicious_process",
        username="tnguyen",
        process_name="powershell.exe",
        event_id="PS-1",
        raw_log='{"EventID": 4688, "CommandLine": "powershell.exe -EncodedCommand JABzAD0A"}',
        severity="high",
    )
    db.commit()

    findings = SuspiciousPowerShellRule().evaluate(db)
    assert len(findings) >= 1
    assert findings[0]["rule_name"] == "suspicious_powershell"
    assert ev.id in findings[0]["evidence_event_ids"]


def test_no_duplicate_alerts(db):
    src = _add_source(db, "WS-DEV-03", "windows")
    _add_event(
        db, src,
        timestamp=datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc),
        event_type="suspicious_process",
        username="tnguyen",
        process_name="powershell.exe",
        event_id="PS-DUP",
        raw_log='powershell.exe -EncodedCommand AAA',
        severity="high",
    )
    db.commit()

    r1 = run_detection(db)
    assert r1["alerts_created"] >= 1
    count1 = db.query(Alert).count()

    r2 = run_detection(db)
    assert r2["alerts_created"] == 0
    assert db.query(Alert).count() == count1
