"""FastAPI application entry point for SOC Triage Console."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Depends, Request, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session
from sqlalchemy import text

from app.database import get_db, init_db
from app.schemas import (
    HealthResponse,
    StatsResponse,
    AlertSummary,
    AlertDetail,
    EventBrief,
    IngestResponse,
    DetectResponse,
    InvestigateResponse,
    AgentRunSummary,
    AgentRunDetail,
    CaseSummary,
    CaseDetail,
)
from app.services.alert_service import get_stats, list_alerts, get_alert_detail
from app.services.case_service import (
    list_cases,
    get_case,
    list_agent_runs_for_alert,
    get_agent_run,
    parse_trace,
)
from app.ingestion.ingest import run_ingest
from app.detection.engine import run_detection
from app.agent.runner import investigate_alert
from app.agent.llm import LLMClient

BASE_DIR = Path(__file__).resolve().parent

app = FastAPI(
    title="SOC Triage Console",
    description="SOC triage platform with rule detection and agentic investigation",
    version="0.2.0",
)

app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


@app.on_event("startup")
def on_startup():
    init_db()


# ---------- HTML ----------

@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request, db: Session = Depends(get_db)):
    stats = get_stats(db)
    alerts = list_alerts(db, limit=50)
    return templates.TemplateResponse(
        "alerts.html",
        {
            "request": request,
            "stats": stats,
            "alerts": alerts,
            "now": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        },
    )


# ---------- API ----------

@app.get("/api/health", response_model=HealthResponse)
def health(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
        db_status = "ok"
    except Exception as exc:
        db_status = f"error: {exc}"

    llm_status = "unknown"
    try:
        llm_status = "ok" if LLMClient().is_available() else "unavailable"
    except Exception:
        llm_status = "unavailable"

    overall = "ok" if db_status == "ok" else "degraded"
    return HealthResponse(
        status=overall,
        database=db_status,
        timestamp=datetime.now(timezone.utc),
        llm=llm_status,
    )


@app.get("/api/stats", response_model=StatsResponse)
def stats(db: Session = Depends(get_db)):
    return StatsResponse(**get_stats(db))


@app.get("/api/alerts", response_model=list[AlertSummary])
def api_list_alerts(db: Session = Depends(get_db)):
    return list_alerts(db)


@app.get("/api/alerts/{alert_id}", response_model=AlertDetail)
def api_alert_detail(alert_id: int, db: Session = Depends(get_db)):
    detail = get_alert_detail(db, alert_id)
    if not detail:
        raise HTTPException(status_code=404, detail="Alert not found")
    detail["evidence_events"] = [
        EventBrief.model_validate(e) for e in detail["evidence_events"]
    ]
    return AlertDetail(**detail)


@app.post("/api/alerts/{alert_id}/investigate", response_model=InvestigateResponse)
def api_investigate(alert_id: int, db: Session = Depends(get_db)):
    """
    Trigger investigation via agent runner (LLM if available, else fallback).
    Never requires Ollama for success — fallback always works.
    """
    try:
        result = investigate_alert(db, alert_id)
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Investigation failed: {type(exc).__name__}: {exc}",
        ) from exc

    if result.get("status") == "error":
        err = result.get("error") or "unknown_error"
        if err == "alert_not_found":
            raise HTTPException(status_code=404, detail="Alert not found")
        raise HTTPException(status_code=400, detail=str(err))

    if result.get("status") == "skipped":
        return InvestigateResponse(
            status="skipped",
            alert_id=alert_id,
            case_id=result.get("case_id"),
            reason=result.get("reason"),
            message=result.get("message"),
        )

    return InvestigateResponse(
        status=result.get("status", "ok"),
        alert_id=alert_id,
        mode=result.get("mode"),
        agent_run_id=result.get("agent_run_id"),
        case_id=result.get("case_id"),
        suggested_verdict=result.get("suggested_verdict"),
        summary=result.get("summary"),
        confidence=result.get("confidence"),
        evidence_event_ids=result.get("evidence_event_ids") or [],
        duration_ms=result.get("duration_ms"),
        model_name=result.get("model_name"),
        token_count=result.get("token_count"),
        message=result.get("message"),
        llm_error=result.get("llm_error"),
        case_error=result.get("case_error"),
    )


@app.get("/api/alerts/{alert_id}/runs", response_model=list[AgentRunSummary])
def api_list_runs(alert_id: int, db: Session = Depends(get_db)):
    detail = get_alert_detail(db, alert_id)
    if not detail:
        raise HTTPException(status_code=404, detail="Alert not found")
    return list_agent_runs_for_alert(db, alert_id)


@app.get("/api/runs/{run_id}", response_model=AgentRunDetail)
def api_get_run(run_id: int, db: Session = Depends(get_db)):
    run = get_agent_run(db, run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Agent run not found")
    return AgentRunDetail(
        id=run.id,
        alert_id=run.alert_id,
        model_name=run.model_name,
        token_count=run.token_count,
        duration=run.duration,
        created_at=run.created_at,
        trace=parse_trace(run),
    )


@app.get("/api/cases", response_model=list[CaseSummary])
def api_list_cases(db: Session = Depends(get_db)):
    return list_cases(db)


@app.get("/api/cases/{case_id}", response_model=CaseDetail)
def api_get_case(case_id: int, db: Session = Depends(get_db)):
    case = get_case(db, case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    alert_title = None
    alert_rule = None
    if case.alert is not None:
        alert_title = case.alert.title
        alert_rule = case.alert.rule_name
    return CaseDetail(
        id=case.id,
        alert_id=case.alert_id,
        assigned_to=case.assigned_to,
        verdict=case.verdict,
        status=case.status,
        closing_reason=case.closing_reason,
        created_at=case.created_at,
        updated_at=case.updated_at,
        alert_title=alert_title,
        alert_rule_name=alert_rule,
    )


@app.post("/api/ingest", response_model=IngestResponse)
def api_ingest(db: Session = Depends(get_db)):
    result = run_ingest()
    if result["status"] != "ok":
        raise HTTPException(status_code=400, detail=result["message"])
    return IngestResponse(
        status=result["status"],
        events_ingested=result["events_ingested"],
        sources_created=result.get("sources_created", 0),
        message=result["message"],
    )


@app.post("/api/detect", response_model=DetectResponse)
def api_detect(db: Session = Depends(get_db)):
    result = run_detection(db)
    return DetectResponse(**result)
