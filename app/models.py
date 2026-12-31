"""SQLAlchemy ORM models for SOC Triage Console."""

from datetime import datetime, timezone
from sqlalchemy import (
    Column,
    Integer,
    String,
    Text,
    DateTime,
    ForeignKey,
    Index,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship
from app.database import Base


def utcnow():
    return datetime.now(timezone.utc)


class Source(Base):
    __tablename__ = "sources"

    id = Column(Integer, primary_key=True, index=True)
    source_name = Column(String(128), nullable=False)
    operating_system = Column(String(32), nullable=False)  # linux | windows
    hostname = Column(String(128), nullable=False)
    created_at = Column(DateTime, default=utcnow, nullable=False)

    events = relationship("Event", back_populates="source")

    __table_args__ = (
        UniqueConstraint("hostname", "operating_system", name="uq_source_host_os"),
        Index("ix_sources_hostname", "hostname"),
    )


class Event(Base):
    __tablename__ = "events"

    id = Column(Integer, primary_key=True, index=True)
    source_id = Column(Integer, ForeignKey("sources.id"), nullable=False)
    timestamp = Column(DateTime, nullable=False, index=True)
    operating_system = Column(String(32), nullable=False)
    event_id = Column(String(64), nullable=False, unique=True, index=True)
    event_type = Column(String(64), nullable=False, index=True)
    username = Column(String(128), nullable=True, index=True)
    source_ip = Column(String(45), nullable=True, index=True)
    process_name = Column(String(256), nullable=True)
    raw_log = Column(Text, nullable=False)
    severity = Column(String(16), nullable=False, default="info")

    source = relationship("Source", back_populates="events")
    alerts = relationship("Alert", back_populates="event")

    __table_args__ = (
        Index("ix_events_user_ip_time", "username", "source_ip", "timestamp"),
        Index("ix_events_type_time", "event_type", "timestamp"),
    )


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(Integer, ForeignKey("events.id"), nullable=False)
    rule_name = Column(String(128), nullable=False, index=True)
    title = Column(String(256), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(16), nullable=False, default="high")
    status = Column(String(32), nullable=False, default="open")  # open | investigating | closed
    created_at = Column(DateTime, default=utcnow, nullable=False)
    evidence_event_ids = Column(Text, nullable=False)  # comma-separated event.id values

    event = relationship("Event", back_populates="alerts")
    cases = relationship("Case", back_populates="alert")
    agent_runs = relationship("AgentRun", back_populates="alert")

    __table_args__ = (
        UniqueConstraint("rule_name", "event_id", name="uq_alert_rule_event"),
        Index("ix_alerts_status_severity", "status", "severity"),
    )


class Case(Base):
    __tablename__ = "cases"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, ForeignKey("alerts.id"), nullable=False)
    assigned_to = Column(String(128), nullable=True)
    verdict = Column(String(64), nullable=True)  # true_positive | false_positive | unknown
    status = Column(String(32), nullable=False, default="open")
    closing_reason = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utcnow, nullable=False)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)

    alert = relationship("Alert", back_populates="cases")


class AgentRun(Base):
    """Schema foundation for Day 2 agentic analysis. Not used on Day 1."""

    __tablename__ = "agent_runs"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, ForeignKey("alerts.id"), nullable=False)
    model_name = Column(String(128), nullable=True)
    trace = Column(Text, nullable=True)
    token_count = Column(Integer, nullable=True)
    duration = Column(Integer, nullable=True)  # milliseconds
    created_at = Column(DateTime, default=utcnow, nullable=False)

    alert = relationship("Alert", back_populates="agent_runs")
