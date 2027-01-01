"""Pydantic schemas for request/response validation."""

from datetime import datetime
from typing import Optional, List, Any
from pydantic import BaseModel, Field, ConfigDict


class HealthResponse(BaseModel):
    status: str
    database: str
    timestamp: datetime
    llm: str = "unknown"  # ok | unavailable | unknown


class StatsResponse(BaseModel):
    total_events: int
    total_alerts: int
    high_severity_alerts: int
    open_cases: int


class AlertSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    rule_name: str
    severity: str
    status: str
    created_at: datetime
    event_id: int


class EventBrief(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_id: str
    timestamp: datetime
    operating_system: str
    event_type: str
    username: Optional[str] = None
    source_ip: Optional[str] = None
    process_name: Optional[str] = None
    severity: str
    raw_log: str


class AlertDetail(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    description: str
    rule_name: str
    severity: str
    status: str
    created_at: datetime
    event_id: int
    evidence_event_ids: List[int]
    evidence_events: List[EventBrief] = []


class IngestResponse(BaseModel):
    status: str
    events_ingested: int
    sources_created: int
    message: str


class DetectResponse(BaseModel):
    status: str
    alerts_created: int
    alerts_by_rule: dict
    message: str


class InvestigateResponse(BaseModel):
    status: str
    alert_id: int
    mode: Optional[str] = None
    agent_run_id: Optional[int] = None
    case_id: Optional[int] = None
    suggested_verdict: Optional[str] = None
    summary: Optional[str] = None
    confidence: Optional[str] = None
    evidence_event_ids: List[int] = []
    duration_ms: Optional[int] = None
    model_name: Optional[str] = None
    token_count: Optional[int] = None
    message: Optional[str] = None
    reason: Optional[str] = None
    llm_error: Optional[str] = None
    case_error: Optional[str] = None


class AgentRunSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    alert_id: int
    model_name: Optional[str] = None
    token_count: Optional[int] = None
    duration: Optional[int] = None
    created_at: datetime


class AgentRunDetail(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    alert_id: int
    model_name: Optional[str] = None
    token_count: Optional[int] = None
    duration: Optional[int] = None
    created_at: datetime
    trace: Optional[Any] = None


class CaseSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    alert_id: int
    assigned_to: Optional[str] = None
    verdict: Optional[str] = None
    status: str
    closing_reason: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class CaseDetail(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    alert_id: int
    assigned_to: Optional[str] = None
    verdict: Optional[str] = None
    status: str
    closing_reason: Optional[str] = None
    created_at: datetime
    updated_at: datetime
    alert_title: Optional[str] = None
    alert_rule_name: Optional[str] = None
