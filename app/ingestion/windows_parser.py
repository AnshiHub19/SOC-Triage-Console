"""Parser for Windows Security events (JSON representation)."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Optional
from pydantic import BaseModel, ValidationError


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


def parse_windows_event(raw: dict) -> Optional[NormalizedEvent]:
    """
    Normalize a Windows event dict into the common schema.
    Returns None if the record is malformed.
    """
    try:
        if raw.get("operating_system") != "windows":
            return None

        ts = raw.get("timestamp")
        if isinstance(ts, str):
            ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))

        # Prefer already-normalized fields; fall back to nested JSON raw
        hostname = raw.get("hostname")
        username = raw.get("username")
        source_ip = raw.get("source_ip")
        process_name = raw.get("process_name")
        event_type = raw.get("event_type", "unknown")
        severity = raw.get("severity", "info")
        raw_log = raw.get("raw") or raw.get("message") or ""

        # Enrich from nested Windows payload if present
        if isinstance(raw_log, str) and raw_log.startswith("{"):
            try:
                payload = json.loads(raw_log)
                hostname = hostname or payload.get("Computer")
                username = username or payload.get("SubjectUserName") or payload.get("TargetUserName")
                source_ip = source_ip or payload.get("IpAddress")
                process_name = process_name or payload.get("ProcessName") or payload.get("NewProcessName")
            except json.JSONDecodeError:
                pass

        return NormalizedEvent(
            event_id=str(raw["event_id"]),
            timestamp=ts,
            operating_system="windows",
            hostname=str(hostname or "unknown"),
            username=username,
            source_ip=source_ip,
            event_type=str(event_type),
            process_name=process_name,
            severity=str(severity),
            raw_log=str(raw_log),
        )
    except (KeyError, ValueError, TypeError, ValidationError):
        return None
