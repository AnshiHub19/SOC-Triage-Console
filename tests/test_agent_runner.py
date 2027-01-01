"""Stage 3: LLM client + agent runner tests (mocked HTTP, no real model)."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database import Base
from app.models import Source, Event, Alert, Case, AgentRun
from app.agent.llm import LLMClient, parse_agent_action, get_llm_config
from app.agent.runner import investigate_alert, MAX_TOOL_CALLS, MAX_STEPS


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


def _bf_alert(db):
    src = _source(db)
    base = datetime(2026, 12, 29, 18, 0, 0, tzinfo=timezone.utc)
    fails = [
        _event(
            db, src,
            timestamp=base + timedelta(seconds=i * 20),
            event_type="auth_failure",
            username="alice",
            source_ip="203.0.113.45",
            event_id=f"BF-{i}",
            raw_log="Failed password for alice from 203.0.113.45",
            severity="medium",
        )
        for i in range(6)
    ]
    ok = _event(
        db, src,
        timestamp=base + timedelta(seconds=150),
        event_type="auth_success",
        username="alice",
        source_ip="203.0.113.45",
        event_id="BF-OK",
        raw_log="Accepted password for alice",
    )
    alert = Alert(
        event_id=ok.id,
        rule_name="brute_force_login",
        title="Brute Force",
        description="test",
        severity="high",
        status="open",
        evidence_event_ids=",".join(str(e.id) for e in fails + [ok]),
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert


class ScriptedTransport(httpx.BaseTransport):
    """Return scripted responses for /models and /chat/completions."""

    def __init__(self, chat_replies: List[Any], models_ok: bool = True):
        self.chat_replies = list(chat_replies)
        self.models_ok = models_ok
        self.chat_calls = 0

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/models"):
            if self.models_ok:
                return httpx.Response(200, json={"data": [{"id": "qwen2.5:1.5b"}]})
            return httpx.Response(503, json={"error": "down"})

        if path.endswith("/chat/completions"):
            self.chat_calls += 1
            if not self.chat_replies:
                return httpx.Response(500, json={"error": "no scripted reply"})
            reply = self.chat_replies.pop(0)
            if isinstance(reply, Exception):
                raise reply
            if isinstance(reply, dict) and "status_code" in reply:
                return httpx.Response(
                    reply["status_code"],
                    json=reply.get("json", {}),
                )
            content = reply if isinstance(reply, str) else json.dumps(reply)
            body = {
                "model": "qwen2.5:1.5b",
                "choices": [{"message": {"role": "assistant", "content": content}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 20, "total_tokens": 30},
            }
            return httpx.Response(200, json=body)

        return httpx.Response(404, json={"error": "not found"})


# ---------- parse_agent_action ----------

def test_parse_call_tool():
    raw = json.dumps({
        "action": "call_tool",
        "tool": "search_logs",
        "args": {"username": "alice"},
    })
    a = parse_agent_action(raw)
    assert a["action"] == "call_tool"
    assert a["tool"] == "search_logs"
    assert a["args"]["username"] == "alice"


def test_parse_finish_with_fence():
    raw = """Here is my answer:
```json
{"action":"finish","suggested_verdict":"true_positive","summary":"Brute force confirmed","evidence_event_ids":[1,2],"confidence":"high"}
```
"""
    a = parse_agent_action(raw)
    assert a["action"] == "finish"
    assert a["suggested_verdict"] == "true_positive"
    assert a["evidence_event_ids"] == [1, 2]


def test_parse_invalid():
    with pytest.raises(ValueError):
        parse_agent_action("not json at all")


# ---------- LLM client ----------

def test_llm_is_available_true():
    transport = ScriptedTransport([], models_ok=True)
    client = LLMClient(transport=transport, timeout_s=5)
    assert client.is_available() is True


def test_llm_is_available_false():
    transport = ScriptedTransport([], models_ok=False)
    client = LLMClient(transport=transport, timeout_s=5)
    # 503 still returns status < ... wait, our is_available checks status < 500
    # 503 is not < 500, so False
    assert client.is_available() is False


def test_llm_chat_returns_content_and_tokens():
    transport = ScriptedTransport([
        {"action": "finish", "suggested_verdict": "unknown", "summary": "x", "evidence_event_ids": []}
    ])
    client = LLMClient(transport=transport, timeout_s=5)
    resp = client.chat([{"role": "user", "content": "hi"}])
    assert "finish" in resp["content"] or "unknown" in resp["content"]
    assert resp["token_count"] == 30


def test_get_llm_config_defaults(monkeypatch):
    monkeypatch.delenv("SOC_LLM_BASE_URL", raising=False)
    monkeypatch.delenv("SOC_LLM_MODEL", raising=False)
    monkeypatch.delenv("SOC_LLM_TIMEOUT_S", raising=False)
    cfg = get_llm_config()
    assert "11434" in cfg["base_url"]
    assert cfg["model"]
    assert cfg["timeout_s"] > 0


# ---------- runner ----------

def test_investigate_llm_success_path(db):
    alert = _bf_alert(db)
    # One-shot finish from model
    finish = {
        "action": "finish",
        "suggested_verdict": "true_positive",
        "summary": "Multiple failures then success from planted test IP.",
        "evidence_event_ids": [int(x) for x in alert.evidence_event_ids.split(",")],
        "confidence": "high",
    }
    transport = ScriptedTransport([finish], models_ok=True)
    client = LLMClient(transport=transport, model="qwen2.5:1.5b", timeout_s=5)

    result = investigate_alert(db, alert.id, client=client)
    assert result["status"] == "ok"
    assert result["mode"] == "llm"
    assert result["suggested_verdict"] == "true_positive"
    assert result["case_id"] is not None
    assert result["agent_run_id"] is not None
    assert result.get("token_count") == 30

    case = db.query(Case).filter(Case.id == result["case_id"]).one()
    assert case.status == "open"
    assert case.closing_reason is None

    run = db.query(AgentRun).filter(AgentRun.id == result["agent_run_id"]).one()
    assert run.model_name == "qwen2.5:1.5b"
    trace = json.loads(run.trace)
    assert trace["mode"] == "llm"
    assert any(s.get("type") == "final" for s in trace["steps"])


def test_investigate_llm_tool_then_finish(db):
    alert = _bf_alert(db)
    replies = [
        {
            "action": "call_tool",
            "tool": "ip_reputation",
            "args": {"ip": "203.0.113.45"},
        },
        {
            "action": "finish",
            "suggested_verdict": "true_positive",
            "summary": "IP is planted test indicator; failures present.",
            "evidence_event_ids": [],
            "confidence": "high",
        },
    ]
    transport = ScriptedTransport(replies, models_ok=True)
    client = LLMClient(transport=transport, timeout_s=5)
    result = investigate_alert(db, alert.id, client=client)
    assert result["status"] == "ok"
    assert result["mode"] == "llm"
    trace = result["trace"]
    tool_steps = [s for s in trace["steps"] if s.get("type") == "tool_call"]
    assert len(tool_steps) == 1
    assert tool_steps[0]["name"] == "ip_reputation"


def test_investigate_falls_back_when_llm_down(db):
    alert = _bf_alert(db)
    transport = ScriptedTransport([], models_ok=False)
    client = LLMClient(transport=transport, timeout_s=5)
    result = investigate_alert(db, alert.id, client=client)
    assert result["status"] == "ok"
    assert result.get("mode") == "fallback"
    assert result.get("llm_error") == "llm_unavailable"
    case = db.query(Case).filter(Case.id == result["case_id"]).one()
    assert case.status == "open"


def test_investigate_falls_back_on_invalid_json(db):
    alert = _bf_alert(db)
    transport = ScriptedTransport(["this is not valid agent json"], models_ok=True)
    client = LLMClient(transport=transport, timeout_s=5)
    result = investigate_alert(db, alert.id, client=client)
    assert result["status"] == "ok"
    assert result.get("mode") == "fallback"
    assert "invalid_model_output" in (result.get("llm_error") or "")


def test_investigate_force_fallback(db):
    alert = _bf_alert(db)
    result = investigate_alert(db, alert.id, force_fallback=True)
    assert result["status"] == "ok"
    assert result.get("mode") == "fallback"
    run = db.query(AgentRun).filter(AgentRun.id == result["agent_run_id"]).one()
    assert run.model_name == "fallback"


def test_investigate_skips_duplicate_case(db):
    alert = _bf_alert(db)
    first = investigate_alert(db, alert.id, force_fallback=True)
    assert first["status"] == "ok"
    second = investigate_alert(db, alert.id, force_fallback=True)
    assert second["status"] == "skipped"
    assert db.query(Case).filter(Case.alert_id == alert.id).count() == 1


def test_investigate_missing_alert(db):
    result = investigate_alert(db, 99999, force_fallback=True)
    assert result["status"] == "error"


def test_limits_constants():
    assert MAX_TOOL_CALLS == 6
    assert MAX_STEPS == 8
