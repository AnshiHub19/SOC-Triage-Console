"""Stage 4: investigation API endpoint tests (no Ollama required)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.models import Source, Event, Alert, Case, AgentRun
from app.main import app
from app.agent import llm as llm_mod


@pytest.fixture
def client():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)

    def _override():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override

    # Ensure LLM path is not required — is_available returns False
    original = llm_mod.LLMClient.is_available

    def _unavailable(self):
        return False

    llm_mod.LLMClient.is_available = _unavailable

    with TestClient(app) as c:
        c._session_factory = Session  # type: ignore[attr-defined]
        yield c

    llm_mod.LLMClient.is_available = original
    app.dependency_overrides.clear()


def _seed_alert(Session):
    db = Session()
    src = Source(source_name="linux:web-01", operating_system="linux", hostname="web-01")
    db.add(src)
    db.flush()
    base = datetime(2026, 12, 29, 18, 0, 0, tzinfo=timezone.utc)
    fails = []
    for i in range(6):
        e = Event(
            source_id=src.id,
            timestamp=base + timedelta(seconds=i * 20),
            operating_system="linux",
            event_id=f"API-BF-{i}",
            event_type="auth_failure",
            username="alice",
            source_ip="203.0.113.45",
            process_name="sshd",
            raw_log=f"Failed password for alice from 203.0.113.45",
            severity="medium",
        )
        db.add(e)
        fails.append(e)
    ok = Event(
        source_id=src.id,
        timestamp=base + timedelta(seconds=150),
        operating_system="linux",
        event_id="API-BF-OK",
        event_type="auth_success",
        username="alice",
        source_ip="203.0.113.45",
        process_name="sshd",
        raw_log="Accepted password for alice",
        severity="info",
    )
    db.add(ok)
    db.flush()
    alert = Alert(
        event_id=ok.id,
        rule_name="brute_force_login",
        title="Brute Force Login Detected",
        description="test api",
        severity="high",
        status="open",
        evidence_event_ids=",".join(str(e.id) for e in fails + [ok]),
    )
    db.add(alert)
    db.commit()
    alert_id = alert.id
    db.close()
    return alert_id


def test_health_includes_llm(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    data = r.json()
    assert "database" in data
    assert data["llm"] in ("ok", "unavailable", "unknown")
    # With our patch, should be unavailable
    assert data["llm"] == "unavailable"


def test_investigate_success(client):
    alert_id = _seed_alert(client._session_factory)
    r = client.post(f"/api/alerts/{alert_id}/investigate")
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "ok"
    assert data["alert_id"] == alert_id
    assert data["mode"] == "fallback"
    assert data["agent_run_id"] is not None
    assert data["case_id"] is not None
    assert data["suggested_verdict"] in ("true_positive", "false_positive", "unknown")
    assert data["summary"]


def test_investigate_not_found(client):
    r = client.post("/api/alerts/99999/investigate")
    assert r.status_code == 404
    assert "not found" in r.json()["detail"].lower()


def test_investigate_duplicate_skipped(client):
    alert_id = _seed_alert(client._session_factory)
    r1 = client.post(f"/api/alerts/{alert_id}/investigate")
    assert r1.status_code == 200
    assert r1.json()["status"] == "ok"
    r2 = client.post(f"/api/alerts/{alert_id}/investigate")
    assert r2.status_code == 200
    assert r2.json()["status"] == "skipped"
    assert r2.json()["reason"] == "active_case_exists"


def test_list_runs(client):
    alert_id = _seed_alert(client._session_factory)
    client.post(f"/api/alerts/{alert_id}/investigate")
    r = client.get(f"/api/alerts/{alert_id}/runs")
    assert r.status_code == 200
    runs = r.json()
    assert len(runs) >= 1
    assert runs[0]["alert_id"] == alert_id
    assert "model_name" in runs[0]


def test_list_runs_alert_not_found(client):
    r = client.get("/api/alerts/99999/runs")
    assert r.status_code == 404


def test_get_run_trace(client):
    alert_id = _seed_alert(client._session_factory)
    inv = client.post(f"/api/alerts/{alert_id}/investigate").json()
    run_id = inv["agent_run_id"]
    r = client.get(f"/api/runs/{run_id}")
    assert r.status_code == 200
    data = r.json()
    assert data["id"] == run_id
    assert data["trace"] is not None
    assert data["trace"]["mode"] == "fallback"
    assert isinstance(data["trace"]["steps"], list)


def test_get_run_not_found(client):
    r = client.get("/api/runs/99999")
    assert r.status_code == 404


def test_list_and_get_cases(client):
    alert_id = _seed_alert(client._session_factory)
    inv = client.post(f"/api/alerts/{alert_id}/investigate").json()
    case_id = inv["case_id"]

    r = client.get("/api/cases")
    assert r.status_code == 200
    cases = r.json()
    assert any(c["id"] == case_id for c in cases)
    found = next(c for c in cases if c["id"] == case_id)
    assert found["status"] == "open"

    r2 = client.get(f"/api/cases/{case_id}")
    assert r2.status_code == 200
    detail = r2.json()
    assert detail["id"] == case_id
    assert detail["alert_id"] == alert_id
    assert detail["status"] == "open"
    assert detail["alert_rule_name"] == "brute_force_login"


def test_get_case_not_found(client):
    r = client.get("/api/cases/99999")
    assert r.status_code == 404


def test_day1_endpoints_still_work(client):
    r = client.get("/api/stats")
    assert r.status_code == 200
    assert "total_events" in r.json()
    r2 = client.get("/api/alerts")
    assert r2.status_code == 200
