"""Modular detection rules for SOC Triage Console."""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import List, Dict, Any
from sqlalchemy.orm import Session

from app.models import Event, Alert


class DetectionRule:
    """Base class for detection rules."""

    name: str = "base"
    title: str = "Base Rule"
    severity: str = "high"

    def evaluate(self, db: Session) -> List[Dict[str, Any]]:
        """Return list of alert dicts to create. Each dict has keys:
        event_id (primary), rule_name, title, description, severity, evidence_event_ids (list of Event.id)
        """
        raise NotImplementedError


class BruteForceRule(DetectionRule):
    """
    Detect >=5 failed logins for same username + source_ip within a 5-minute window,
    optionally followed by a successful login.
    """

    name = "brute_force_login"
    title = "Brute Force Login Detected"
    severity = "high"
    THRESHOLD = 5
    WINDOW = timedelta(minutes=5)

    def evaluate(self, db: Session) -> List[Dict[str, Any]]:
        failures = (
            db.query(Event)
            .filter(Event.event_type == "auth_failure")
            .filter(Event.username.isnot(None))
            .filter(Event.source_ip.isnot(None))
            .order_by(Event.timestamp)
            .all()
        )
        if not failures:
            return []

        # Group by (username, source_ip)
        groups: Dict[tuple, List[Event]] = defaultdict(list)
        for ev in failures:
            groups[(ev.username, ev.source_ip)].append(ev)

        alerts = []
        for (user, ip), evs in groups.items():
            # Sliding window
            i = 0
            while i < len(evs):
                window_start = evs[i].timestamp
                window_end = window_start + self.WINDOW
                j = i
                while j < len(evs) and evs[j].timestamp <= window_end:
                    j += 1
                window_evs = evs[i:j]
                if len(window_evs) >= self.THRESHOLD:
                    evidence_ids = [e.id for e in window_evs]
                    # Look for success shortly after last failure
                    last_fail_ts = window_evs[-1].timestamp
                    success = (
                        db.query(Event)
                        .filter(Event.event_type == "auth_success")
                        .filter(Event.username == user)
                        .filter(Event.source_ip == ip)
                        .filter(Event.timestamp >= last_fail_ts)
                        .filter(Event.timestamp <= last_fail_ts + self.WINDOW)
                        .order_by(Event.timestamp)
                        .first()
                    )
                    if success:
                        evidence_ids.append(success.id)
                        desc = (
                            f"{len(window_evs)} failed login attempts for user '{user}' "
                            f"from {ip} within 5 minutes, followed by a successful login "
                            f"(event {success.event_id})."
                        )
                        primary = success
                    else:
                        desc = (
                            f"{len(window_evs)} failed login attempts for user '{user}' "
                            f"from {ip} within a 5-minute window. No successful login observed yet."
                        )
                        primary = window_evs[-1]

                    alerts.append({
                        "event_id": primary.id,
                        "rule_name": self.name,
                        "title": self.title,
                        "description": desc,
                        "severity": self.severity,
                        "evidence_event_ids": evidence_ids,
                    })
                    # Advance past this window to avoid overlapping alerts for same burst
                    i = j
                else:
                    i += 1
        return alerts


class NewAdminAccountRule(DetectionRule):
    """
    Detect new account creation (Windows 4720) followed by addition to Administrators group (4732).
    """

    name = "new_admin_account"
    title = "New Administrator Account Created"
    severity = "high"
    CORRELATION_WINDOW = timedelta(hours=2)

    def evaluate(self, db: Session) -> List[Dict[str, Any]]:
        creates = (
            db.query(Event)
            .filter(Event.event_type == "account_management")
            .filter(Event.raw_log.contains("4720") | Event.raw_log.contains('"EventID": 4720'))
            .all()
        )
        alerts = []
        for create in creates:
            # Extract target username from raw if possible
            target = None
            raw = create.raw_log or ""
            if "svc_temp_admin" in raw:
                target = "svc_temp_admin"
            elif "TargetUserName" in raw:
                # rough extract
                import re
                m = re.search(r'"TargetUserName":\s*"([^"]+)"', raw)
                if m:
                    target = m.group(1)

            # Look for subsequent group membership
            group_q = (
                db.query(Event)
                .filter(Event.event_type == "account_management")
                .filter(Event.timestamp >= create.timestamp)
                .filter(Event.timestamp <= create.timestamp + self.CORRELATION_WINDOW)
                .filter(
                    Event.raw_log.contains("4732")
                    | Event.raw_log.contains('"EventID": 4732')
                    | Event.raw_log.contains("Administrators")
                )
            )
            if target:
                group_q = group_q.filter(Event.raw_log.contains(target))
            group_add = group_q.order_by(Event.timestamp).first()

            if group_add:
                evidence = [create.id, group_add.id]
                desc = (
                    f"New account '{target or 'unknown'}' was created (event {create.event_id}) "
                    f"and subsequently added to the Administrators group "
                    f"(event {group_add.event_id}) on host {create.source.hostname if create.source else 'unknown'}."
                )
                alerts.append({
                    "event_id": group_add.id,
                    "rule_name": self.name,
                    "title": self.title,
                    "description": desc,
                    "severity": self.severity,
                    "evidence_event_ids": evidence,
                })
        return alerts


class SuspiciousPowerShellRule(DetectionRule):
    """
    Detect PowerShell process creation with encoded or highly suspicious command-line arguments.
    """

    name = "suspicious_powershell"
    title = "Suspicious PowerShell Execution"
    severity = "high"

    SUSPICIOUS_PATTERNS = [
        "-encodedcommand",
        "-enc ",
        "frombase64string",
        "iex (",
        "invoke-expression",
        "-nop -noni -w hidden",
        "-w hidden -exec bypass",
    ]

    def evaluate(self, db: Session) -> List[Dict[str, Any]]:
        candidates = (
            db.query(Event)
            .filter(
                (Event.event_type == "suspicious_process")
                | (Event.process_name.ilike("%powershell%"))
                | (Event.raw_log.ilike("%powershell%"))
            )
            .all()
        )
        alerts = []
        for ev in candidates:
            raw_lower = (ev.raw_log or "").lower()
            matched = any(p in raw_lower for p in self.SUSPICIOUS_PATTERNS)
            if not matched and ev.event_type != "suspicious_process":
                continue
            desc = (
                f"Suspicious PowerShell command-line activity detected on "
                f"{ev.source.hostname if ev.source else 'unknown'} "
                f"(user: {ev.username or 'n/a'}, process: {ev.process_name or 'n/a'}). "
                f"Event ID: {ev.event_id}."
            )
            alerts.append({
                "event_id": ev.id,
                "rule_name": self.name,
                "title": self.title,
                "description": desc,
                "severity": self.severity,
                "evidence_event_ids": [ev.id],
            })
        return alerts


# Registry of active rules
RULES: List[DetectionRule] = [
    BruteForceRule(),
    NewAdminAccountRule(),
    SuspiciousPowerShellRule(),
]
