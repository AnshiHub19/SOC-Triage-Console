"""FastAPI application entry point for SOC Triage Console."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Depends, Request, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session
from sqlalchemy import text

from app.database import get_db, init_db, engine
from app.schemas import (
    HealthResponse,
    StatsResponse,
    AlertSummary,
    AlertDetail,
    EventBrief,
    IngestResponse,
    DetectResponse,
)
from app.services.alert_service import get_stats, list_alerts, get_alert_detail
from app.ingestion.ingest import run_ingest
from app.detection.engine import run_detection

BASE_DIR = Path(__file__).resolve().parent

app = FastAPI(
    title="SOC Triage Console",
    description="Day 1 foundation – rule-based SOC triage platform",
    version="0.1.0",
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
    return HealthResponse(
        status="ok" if db_status == "ok" else "degraded",
        database=db_status,
        timestamp=datetime.now(timezone.utc),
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
    # Convert evidence events
    detail["evidence_events"] = [
        EventBrief.model_validate(e) for e in detail["evidence_events"]
    ]
    return AlertDetail(**detail)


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
