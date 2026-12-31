#!/usr/bin/env python3
"""
Synthetic security event generator for SOC Triage Console.

Produces exactly 20,000 events (JSONL) including three planted incidents:
1. Brute-force login followed by successful login
2. New administrator account creation
3. Suspicious PowerShell execution
"""

from __future__ import annotations

import json
import random
import string
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Fixed seed for reproducibility
SEED = 42
random.seed(SEED)

OUTPUT_PATH = Path(__file__).resolve().parent.parent / "data" / "events.jsonl"
TOTAL_EVENTS = 20_000

# Hostnames and users for realistic background noise
LINUX_HOSTS = ["web-01", "db-02", "app-03", "mail-04", "proxy-05"]
WINDOWS_HOSTS = ["WS-FINANCE-01", "WS-HR-02", "SRV-DC-01", "WS-DEV-03", "SRV-FILE-02"]
LINUX_USERS = ["alice", "bob", "charlie", "dave", "eve", "frank", "grace", "root"]
WINDOWS_USERS = ["jsmith", "mjones", "admin", "svc_backup", "rwilliams", "klee", "tnguyen"]
COMMON_IPS = [
    "10.0.1.15", "10.0.1.22", "10.0.2.8", "192.168.10.5", "192.168.10.12",
    "172.16.0.50", "172.16.1.100", "10.10.5.20",
]
EXTERNAL_IPS = [
    "203.0.113.45", "198.51.100.23", "192.0.2.88", "45.33.32.156",
    "104.21.12.34", "185.199.108.153",
]

LINUX_AUTH_TYPES = ["Failed password", "Accepted password", "session opened", "session closed"]
LINUX_SYSLOG_MSGS = [
    "systemd[1]: Started Session {sid} of user {user}.",
    "CRON[{pid}]: ({user}) CMD (/usr/bin/backup.sh)",
    "sshd[{pid}]: Connection from {ip} port {port}",
    "kernel: [UFW BLOCK] IN=eth0 OUT= SRC={ip} DST=10.0.0.1",
    "sudo: {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND=/bin/ls",
    "systemd[1]: Reloading.",
    "dhclient[{pid}]: DHCPACK from 10.0.0.1",
]

WINDOWS_EVENT_TYPES = {
    4624: "An account was successfully logged on",
    4625: "An account failed to log on",
    4720: "A user account was created",
    4732: "A member was added to a security-enabled local group",
    4688: "A new process has been created",
    4634: "An account was logged off",
    4672: "Special privileges assigned to new logon",
}


def rand_ts(start: datetime, end: datetime) -> datetime:
    delta = end - start
    offset = random.random() * delta.total_seconds()
    return start + timedelta(seconds=offset)


def rand_hex(n: int = 8) -> str:
    return "".join(random.choices("0123456789abcdef", k=n))


def make_event_id(prefix: str, idx: int) -> str:
    return f"{prefix}-{idx:06d}-{rand_hex(6)}"


def generate_linux_auth(idx: int, ts: datetime, host: str, user: str, ip: str,
                        success: bool, process: str = "sshd") -> dict:
    if success:
        msg = f"{ts.strftime('%b %d %H:%M:%S')} {host} sshd[{random.randint(1000,9999)}]: Accepted password for {user} from {ip} port {random.randint(40000,60000)} ssh2"
        etype = "auth_success"
        sev = "info"
    else:
        msg = f"{ts.strftime('%b %d %H:%M:%S')} {host} sshd[{random.randint(1000,9999)}]: Failed password for {user} from {ip} port {random.randint(40000,60000)} ssh2"
        etype = "auth_failure"
        sev = "medium"
    return {
        "event_id": make_event_id("LNX", idx),
        "timestamp": ts.isoformat(),
        "operating_system": "linux",
        "hostname": host,
        "username": user,
        "source_ip": ip,
        "event_type": etype,
        "process_name": process,
        "severity": sev,
        "message": msg,
        "raw": msg,
    }


def generate_linux_syslog(idx: int, ts: datetime, host: str) -> dict:
    user = random.choice(LINUX_USERS)
    ip = random.choice(COMMON_IPS + EXTERNAL_IPS)
    tmpl = random.choice(LINUX_SYSLOG_MSGS)
    msg = tmpl.format(
        sid=random.randint(100, 999),
        user=user,
        pid=random.randint(1000, 9999),
        ip=ip,
        port=random.randint(1024, 65535),
    )
    full = f"{ts.strftime('%b %d %H:%M:%S')} {host} {msg}"
    return {
        "event_id": make_event_id("LNX", idx),
        "timestamp": ts.isoformat(),
        "operating_system": "linux",
        "hostname": host,
        "username": user if "{user}" in tmpl else None,
        "source_ip": ip if "{ip}" in tmpl else None,
        "event_type": "syslog",
        "process_name": "systemd" if "systemd" in msg else "syslog",
        "severity": "info",
        "message": full,
        "raw": full,
    }


def generate_windows_event(idx: int, ts: datetime, host: str, event_code: int,
                           user: str = None, ip: str = None,
                           process: str = None, cmdline: str = None,
                           parent: str = None, extra: dict = None) -> dict:
    user = user or random.choice(WINDOWS_USERS)
    ip = ip or random.choice(COMMON_IPS)
    process = process or random.choice(["explorer.exe", "svchost.exe", "chrome.exe", "powershell.exe", "cmd.exe"])
    desc = WINDOWS_EVENT_TYPES.get(event_code, "Unknown event")
    payload = {
        "EventID": event_code,
        "TimeCreated": ts.isoformat(),
        "Computer": host,
        "Channel": "Security",
        "SubjectUserName": user,
        "IpAddress": ip,
        "ProcessName": process,
        "Message": desc,
    }
    if cmdline:
        payload["CommandLine"] = cmdline
    if parent:
        payload["ParentProcessName"] = parent
    if extra:
        payload.update(extra)

    sev = "info"
    etype = f"win_{event_code}"
    if event_code == 4625:
        sev = "medium"
        etype = "auth_failure"
    elif event_code == 4624:
        etype = "auth_success"
    elif event_code in (4720, 4732):
        sev = "high"
        etype = "account_management"
    elif event_code == 4688 and cmdline and ("-enc" in cmdline.lower() or "encodedcommand" in cmdline.lower() or "frombase64" in cmdline.lower()):
        sev = "high"
        etype = "suspicious_process"

    return {
        "event_id": make_event_id("WIN", idx),
        "timestamp": ts.isoformat(),
        "operating_system": "windows",
        "hostname": host,
        "username": user,
        "source_ip": ip,
        "event_type": etype,
        "process_name": process,
        "severity": sev,
        "message": desc,
        "raw": json.dumps(payload),
        "windows_event_id": event_code,
        "command_line": cmdline,
        "parent_process": parent,
    }


def plant_brute_force(events: list, start_idx: int, base_time: datetime) -> int:
    """Plant Incident 1: multiple failed logins then success, same user+IP within 5 min."""
    host = "web-01"
    user = "alice"
    attacker_ip = "203.0.113.45"
    idx = start_idx
    # 7 failed attempts over ~3 minutes
    for i in range(7):
        ts = base_time + timedelta(seconds=i * 25 + random.randint(0, 5))
        events.append(generate_linux_auth(idx, ts, host, user, attacker_ip, success=False))
        idx += 1
    # Successful login shortly after
    success_ts = base_time + timedelta(seconds=7 * 25 + 15)
    events.append(generate_linux_auth(idx, success_ts, host, user, attacker_ip, success=True))
    idx += 1
    return idx


def plant_new_admin(events: list, start_idx: int, base_time: datetime) -> int:
    """Plant Incident 2: new user created then added to Administrators group."""
    host = "SRV-DC-01"
    new_user = "svc_temp_admin"
    creator = "admin"
    idx = start_idx
    # Account creation (Event 4720)
    ts1 = base_time
    events.append(generate_windows_event(
        idx, ts1, host, 4720, user=creator, ip="10.0.1.15",
        process="lsass.exe",
        extra={"TargetUserName": new_user, "TargetDomainName": "CORP"},
    ))
    idx += 1
    # Added to Administrators (Event 4732) a minute later
    ts2 = base_time + timedelta(seconds=65)
    events.append(generate_windows_event(
        idx, ts2, host, 4732, user=creator, ip="10.0.1.15",
        process="lsass.exe",
        extra={
            "TargetUserName": new_user,
            "MemberName": f"CORP\\{new_user}",
            "GroupName": "Administrators",
            "TargetSid": "S-1-5-32-544",
        },
    ))
    idx += 1
    return idx


def plant_suspicious_powershell(events: list, start_idx: int, base_time: datetime) -> int:
    """Plant Incident 3: PowerShell with encoded / unusual command line."""
    host = "WS-DEV-03"
    user = "tnguyen"
    # Synthetic encoded-looking payload (not real malware)
    encoded = "JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAEkATwAuAE0AZQBtAG8AcgB5AFMAdAByAGUAYQBtAA=="
    cmdline = f'powershell.exe -NoP -NonI -W Hidden -Exec Bypass -EncodedCommand {encoded}'
    idx = start_idx
    events.append(generate_windows_event(
        idx, base_time, host, 4688, user=user, ip="10.0.2.8",
        process="powershell.exe",
        cmdline=cmdline,
        parent="cmd.exe",
        extra={"NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"},
    ))
    idx += 1
    return idx


def generate_background(events: list, start_idx: int, count: int,
                        time_start: datetime, time_end: datetime) -> int:
    """Fill remaining slots with realistic background noise."""
    idx = start_idx
    for _ in range(count):
        ts = rand_ts(time_start, time_end)
        if random.random() < 0.45:
            # Linux
            host = random.choice(LINUX_HOSTS)
            if random.random() < 0.35:
                user = random.choice(LINUX_USERS)
                ip = random.choice(COMMON_IPS + EXTERNAL_IPS)
                success = random.random() > 0.25
                events.append(generate_linux_auth(idx, ts, host, user, ip, success))
            else:
                events.append(generate_linux_syslog(idx, ts, host))
        else:
            # Windows
            host = random.choice(WINDOWS_HOSTS)
            code = random.choices(
                [4624, 4625, 4634, 4672, 4688, 4720],
                weights=[40, 15, 20, 5, 15, 5],
            )[0]
            # Avoid accidentally planting extra high-signal events that match rules
            if code == 4720:
                # random account create, not the planted one
                user = random.choice(WINDOWS_USERS)
                events.append(generate_windows_event(idx, ts, host, code, user=user))
            elif code == 4688:
                # benign process
                proc = random.choice(["chrome.exe", "notepad.exe", "explorer.exe", "svchost.exe"])
                events.append(generate_windows_event(idx, ts, host, code, process=proc))
            else:
                events.append(generate_windows_event(idx, ts, host, code))
        idx += 1
    return idx


def validate_events(events: list) -> dict:
    """Basic validation and incident presence checks."""
    assert len(events) == TOTAL_EVENTS, f"Expected {TOTAL_EVENTS}, got {len(events)}"
    ids = [e["event_id"] for e in events]
    assert len(ids) == len(set(ids)), "Duplicate event_ids found"

    # Incident 1: brute force
    bf_fails = [e for e in events if e.get("username") == "alice" and e.get("source_ip") == "203.0.113.45" and e.get("event_type") == "auth_failure"]
    bf_success = [e for e in events if e.get("username") == "alice" and e.get("source_ip") == "203.0.113.45" and e.get("event_type") == "auth_success"]
    assert len(bf_fails) >= 5, f"Brute-force fails missing: {len(bf_fails)}"
    assert len(bf_success) >= 1, "Brute-force success missing"

    # Incident 2: new admin
    creates = [e for e in events if e.get("event_type") == "account_management" and e.get("windows_event_id") == 4720 and "svc_temp_admin" in e.get("raw", "")]
    group_adds = [e for e in events if e.get("event_type") == "account_management" and e.get("windows_event_id") == 4732 and "Administrators" in e.get("raw", "")]
    assert len(creates) >= 1, "New account creation missing"
    assert len(group_adds) >= 1, "Admin group add missing"

    # Incident 3: suspicious PS
    ps = [e for e in events if e.get("event_type") == "suspicious_process" or (e.get("command_line") and "-EncodedCommand" in (e.get("command_line") or ""))]
    assert len(ps) >= 1, "Suspicious PowerShell missing"

    return {
        "total": len(events),
        "linux": sum(1 for e in events if e["operating_system"] == "linux"),
        "windows": sum(1 for e in events if e["operating_system"] == "windows"),
        "brute_force_fails": len(bf_fails),
        "brute_force_success": len(bf_success),
        "admin_creates": len(creates),
        "admin_group_adds": len(group_adds),
        "suspicious_ps": len(ps),
    }


def main():
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)

    # Time window: last 7 days relative to a fixed anchor for reproducibility
    anchor = datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc)
    time_start = anchor - timedelta(days=6)
    time_end = anchor

    events: list[dict] = []
    idx = 1

    # Plant incidents at specific times inside the window
    idx = plant_brute_force(events, idx, anchor - timedelta(hours=18))
    idx = plant_new_admin(events, idx, anchor - timedelta(hours=12))
    idx = plant_suspicious_powershell(events, idx, anchor - timedelta(hours=6))

    remaining = TOTAL_EVENTS - len(events)
    idx = generate_background(events, idx, remaining, time_start, time_end)

    # Shuffle so planted events are not clustered at the start
    random.shuffle(events)

    # Re-assign sequential-looking indices only for display; event_ids already unique
    stats = validate_events(events)

    with open(OUTPUT_PATH, "w", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")

    print("=" * 60)
    print("Synthetic event generation complete")
    print("=" * 60)
    print(f"Output file      : {OUTPUT_PATH}")
    print(f"Total events     : {stats['total']}")
    print(f"  Linux          : {stats['linux']}")
    print(f"  Windows        : {stats['windows']}")
    print(f"Brute-force fails: {stats['brute_force_fails']}")
    print(f"Brute-force ok   : {stats['brute_force_success']}")
    print(f"Admin creates    : {stats['admin_creates']}")
    print(f"Admin group adds : {stats['admin_group_adds']}")
    print(f"Suspicious PS    : {stats['suspicious_ps']}")
    print(f"Random seed      : {SEED}")
    print("=" * 60)


if __name__ == "__main__":
    main()
