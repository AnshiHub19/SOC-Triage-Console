"""Tests for synthetic event generator."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data" / "events.jsonl"
GEN = ROOT / "scripts" / "generate_events.py"


@pytest.fixture(scope="module")
def events():
    if not DATA.exists():
        subprocess.run([sys.executable, str(GEN)], check=True, cwd=str(ROOT))
    assert DATA.exists()
    rows = []
    with open(DATA, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def test_exactly_20000_events(events):
    assert len(events) == 20_000


def test_unique_event_ids(events):
    ids = [e["event_id"] for e in events]
    assert len(ids) == len(set(ids))


def test_planted_brute_force(events):
    fails = [
        e for e in events
        if e.get("username") == "alice"
        and e.get("source_ip") == "203.0.113.45"
        and e.get("event_type") == "auth_failure"
    ]
    success = [
        e for e in events
        if e.get("username") == "alice"
        and e.get("source_ip") == "203.0.113.45"
        and e.get("event_type") == "auth_success"
    ]
    assert len(fails) >= 5
    assert len(success) >= 1


def test_planted_new_admin(events):
    creates = [
        e for e in events
        if e.get("windows_event_id") == 4720 and "svc_temp_admin" in e.get("raw", "")
    ]
    group = [
        e for e in events
        if e.get("windows_event_id") == 4732 and "Administrators" in e.get("raw", "")
    ]
    assert len(creates) >= 1
    assert len(group) >= 1


def test_planted_suspicious_powershell(events):
    ps = [
        e for e in events
        if (e.get("command_line") and "-EncodedCommand" in e["command_line"])
        or e.get("event_type") == "suspicious_process"
    ]
    assert len(ps) >= 1


def test_both_os_present(events):
    os_set = {e["operating_system"] for e in events}
    assert "linux" in os_set
    assert "windows" in os_set
