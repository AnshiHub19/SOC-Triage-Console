"""Tests for parsers and ingestion."""

import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database import Base
from app.models import Event, Source
from app.ingestion.linux_parser import parse_linux_event
from app.ingestion.windows_parser import parse_windows_event
from app.ingestion.ingest import ingest_file


@pytest.fixture
def db_session():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    session = Session()
    yield session
    session.close()


def test_linux_parser_valid():
    raw = {
        "event_id": "LNX-000001-abc",
        "timestamp": "2026-12-30T10:00:00+00:00",
        "operating_system": "linux",
        "hostname": "web-01",
        "username": "alice",
        "source_ip": "10.0.0.1",
        "event_type": "auth_failure",
        "process_name": "sshd",
        "severity": "medium",
        "raw": "Failed password for alice",
    }
    norm = parse_linux_event(raw)
    assert norm is not None
    assert norm.event_id == "LNX-000001-abc"
    assert norm.username == "alice"
    assert norm.operating_system == "linux"


def test_linux_parser_malformed():
    assert parse_linux_event({"operating_system": "linux"}) is None
    assert parse_linux_event({"operating_system": "windows", "event_id": "x"}) is None


def test_windows_parser_valid():
    payload = {
        "EventID": 4688,
        "Computer": "WS-DEV-03",
        "SubjectUserName": "tnguyen",
        "ProcessName": "powershell.exe",
        "CommandLine": "powershell.exe -EncodedCommand AAA",
    }
    raw = {
        "event_id": "WIN-000001-def",
        "timestamp": "2026-12-30T12:00:00+00:00",
        "operating_system": "windows",
        "hostname": "WS-DEV-03",
        "username": "tnguyen",
        "source_ip": "10.0.2.8",
        "event_type": "suspicious_process",
        "process_name": "powershell.exe",
        "severity": "high",
        "raw": json.dumps(payload),
    }
    norm = parse_windows_event(raw)
    assert norm is not None
    assert norm.event_id == "WIN-000001-def"
    assert norm.process_name == "powershell.exe"


def test_windows_parser_malformed():
    assert parse_windows_event({"operating_system": "windows"}) is None


def test_ingest_and_duplicate_prevention(db_session, tmp_path):
    events = [
        {
            "event_id": "TEST-001",
            "timestamp": "2026-12-30T10:00:00+00:00",
            "operating_system": "linux",
            "hostname": "host-a",
            "username": "u1",
            "source_ip": "1.1.1.1",
            "event_type": "auth_failure",
            "process_name": "sshd",
            "severity": "medium",
            "raw": "fail 1",
        },
        {
            "event_id": "TEST-002",
            "timestamp": "2026-12-30T10:01:00+00:00",
            "operating_system": "windows",
            "hostname": "host-b",
            "username": "u2",
            "source_ip": "2.2.2.2",
            "event_type": "auth_success",
            "process_name": "lsass.exe",
            "severity": "info",
            "raw": '{"EventID": 4624}',
        },
        # malformed
        {"bad": True},
    ]

    path = tmp_path / "test.jsonl"
    with open(path, "w") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")

    inserted, sources, skipped = ingest_file(path, db=db_session)
    assert inserted == 2
    assert sources >= 1
    assert db_session.query(Event).count() == 2

    # second ingest – duplicates skipped
    inserted2, _, skipped2 = ingest_file(path, db=db_session)
    assert inserted2 == 0
    assert db_session.query(Event).count() == 2
