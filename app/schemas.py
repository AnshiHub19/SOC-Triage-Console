"""Pydantic schemas for request/response validation."""

from datetime import datetime
from typing import Optional, List
from pydantic import BaseModel, Field, ConfigDict


class HealthResponse(BaseModel):
    status: str
    database: str
    timestamp: datetime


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
