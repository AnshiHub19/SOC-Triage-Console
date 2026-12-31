"""Parser for Linux authentication and syslog events."""

from __future__ import annotations

from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field, ValidationError


class NormalizedEvent(BaseModel):
    event_id: str
    timestamp: datetime
    operating_system: str
    hostname: str
    username: Optional[str] = None
    source_ip: Optional[str] = None
    event_type: str
    process_name: Optional[str] = None
    severity: str = "info"
    raw_log: str


def parse_linux_event(raw: dict) -> Optional[NormalizedEvent]:
    """
    Normalize a Linux event dict into the common schema.
    Returns None if the record is malformed.
    """
    try:
        if raw.get("operating_system") != "linux":
            return None

        ts = raw.get("timestamp")
        if isinstance(ts, str):
            ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))

        return NormalizedEvent(
            event_id=str(raw["event_id"]),
            timestamp=ts,
            operating_system="linux",
            hostname=str(raw.get("hostname", "unknown")),
            username=raw.get("username"),
            source_ip=raw.get("source_ip"),
            event_type=str(raw.get("event_type", "unknown")),
            process_name=raw.get("process_name"),
            severity=str(raw.get("severity", "info")),
            raw_log=str(raw.get("raw") or raw.get("message") or ""),
        )
    except (KeyError, ValueError, TypeError, ValidationError):
        return None
