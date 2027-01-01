"""
Deterministic no-model investigation playbooks.

Uses Stage 1 read-only tools only. Suggests a verdict and summary for analyst
review; never closes a case. Safe against missing evidence and tool errors.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Set

from sqlalchemy.orm import Session

from app.agent.tools import call_tool
from app.models import Alert, Event
from app.services.alert_service import get_alert_detail
from app.services.case_service import (
    create_agent_run,
    create_case,
    get_active_case_for_alert,
)

MODEL_NAME = "fallback"
MAX_TOOL_CALLS = 6


def _step_thought(content: str) -> Dict[str, Any]:
    return {"type": "thought", "content": content}


def _step_tool(
    name: str,
    args: Dict[str, Any],
    result: Dict[str, Any],
) -> Dict[str, Any]:
    evidence = result.get("evidence_event_ids") or []
    # Compact result for trace (drop bulky event lists; keep counts + evidence ids)
    summary = {
        k: v
        for k, v in result.items()
        if k not in ("events", "nodes", "sample_failures", "sample_successes")
    }
    if "events" in result:
        summary["events_returned"] = len(result.get("events") or [])
    if "nodes" in result:
        summary["nodes_returned"] = len(result.get("nodes") or [])
    return {
        "type": "tool_call",
        "name": name,
        "args": args,
        "result_summary": summary,
        "evidence_event_ids": list(evidence),
    }


def _step_final(
    *,
    suggested_verdict: str,
    summary: str,
    evidence_event_ids: List[int],
    confidence: str,
    notes: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "type": "final",
        "suggested_verdict": suggested_verdict,
        "summary": summary,
        "evidence_event_ids": evidence_event_ids,
        "confidence": confidence,
        "notes": notes or (
            "Suggested for analyst review only. Case remains open; "
            "agent does not close cases or make final decisions."
        ),
    }


def _safe_tool(
    db: Session,
    steps: List[Dict[str, Any]],
    evidence_acc: Set[int],
    name: str,
    args: Dict[str, Any],
    tool_calls: List[int],
) -> Dict[str, Any]:
    """Execute a tool, record a trace step, accumulate evidence; never raises."""
    if tool_calls[0] >= MAX_TOOL_CALLS:
        steps.append(_step_thought(f"Tool-call limit ({MAX_TOOL_CALLS}) reached; skipping {name}."))
        return {"error": "tool_call_limit", "tool": name}
    tool_calls[0] += 1
    try:
        result = call_tool(db, name, args)
    except Exception as exc:  # pragma: no cover - call_tool already guards
        result = {"tool": name, "error": f"{type(exc).__name__}: {exc}"}
    steps.append(_step_tool(name, args, result))
    for eid in result.get("evidence_event_ids") or []:
        try:
            evidence_acc.add(int(eid))
        except (TypeError, ValueError):
            pass
    return result


def _seed_evidence_from_alert(detail: Dict[str, Any], evidence_acc: Set[int]) -> None:
    for eid in detail.get("evidence_event_ids") or []:
        try:
            evidence_acc.add(int(eid))
        except (TypeError, ValueError):
            pass


def _playbook_brute_force(
    db: Session,
    detail: Dict[str, Any],
    steps: List[Dict[str, Any]],
    evidence_acc: Set[int],
    tool_calls: List[int],
) -> Dict[str, Any]:
    steps.append(_step_thought(
        "Playbook brute_force_login: correlate failed/successful logins and local IP classification."
    ))

    # Derive user/ip from primary evidence events
    username = None
    source_ip = None
    for ev in detail.get("evidence_events") or []:
        username = username or getattr(ev, "username", None) or (ev.get("username") if isinstance(ev, dict) else None)
        source_ip = source_ip or getattr(ev, "source_ip", None) or (ev.get("source_ip") if isinstance(ev, dict) else None)

    if not username and not source_ip:
        steps.append(_step_thought("Missing username/source_ip on evidence; limited investigation."))
        return {
            "suggested_verdict": "unknown",
            "summary": (
                "Brute-force alert lacks username or source IP on evidence events; "
                "unable to fully correlate. Analyst review required."
            ),
            "confidence": "low",
        }

    search_args: Dict[str, Any] = {"limit": 30}
    if username:
        search_args["username"] = username
    if source_ip:
        search_args["source_ip"] = source_ip
    search = _safe_tool(db, steps, evidence_acc, "search_logs", search_args, tool_calls)

    fail_n = 0
    ok_n = 0
    for ev in search.get("events") or []:
        et = ev.get("event_type")
        if et == "auth_failure":
            fail_n += 1
        elif et == "auth_success":
            ok_n += 1

    rep = {}
    if source_ip:
        rep = _safe_tool(db, steps, evidence_acc, "ip_reputation", {"ip": source_ip}, tool_calls)

    _safe_tool(
        db, steps, evidence_acc, "past_cases",
        {"rule_name": "brute_force_login", "username": username, "source_ip": source_ip},
        tool_calls,
    )

    planted = bool(rep.get("is_planted_test_indicator"))
    rep_label = rep.get("reputation", "unknown")

    if fail_n >= 5 and ok_n >= 1:
        verdict = "true_positive"
        confidence = "high"
        summary = (
            f"Observed {fail_n} auth failures and {ok_n} success(es) for "
            f"user={username!r} ip={source_ip!r}. Local IP class={rep_label}. "
            f"{'Matches synthetic lab denylist (not real-world TI). ' if planted else ''}"
            "Pattern is consistent with brute force followed by successful login."
        )
    elif fail_n >= 5:
        verdict = "true_positive"
        confidence = "medium"
        summary = (
            f"Observed {fail_n} auth failures for user={username!r} ip={source_ip!r} "
            f"without a correlated success in the search window. Local IP class={rep_label}. "
            "Consistent with a brute-force attempt; success not confirmed in tool results."
        )
    elif fail_n > 0:
        verdict = "unknown"
        confidence = "low"
        summary = (
            f"Only {fail_n} auth failure(s) found for user={username!r} ip={source_ip!r}; "
            "below typical brute-force threshold. Analyst review recommended."
        )
    else:
        verdict = "unknown"
        confidence = "low"
        summary = (
            "Brute-force alert could not be corroborated with auth_failure events "
            "via search_logs. Evidence may be incomplete."
        )

    return {
        "suggested_verdict": verdict,
        "summary": summary,
        "confidence": confidence,
    }


def _playbook_new_admin(
    db: Session,
    detail: Dict[str, Any],
    steps: List[Dict[str, Any]],
    evidence_acc: Set[int],
    tool_calls: List[int],
) -> Dict[str, Any]:
    steps.append(_step_thought(
        "Playbook new_admin_account: look for account creation and Administrators group add."
    ))

    search = _safe_tool(
        db, steps, evidence_acc, "search_logs",
        {"event_type": "account_management", "limit": 40},
        tool_calls,
    )

    has_create = False
    has_group = False
    target_hints = []
    for ev in search.get("events") or []:
        raw = str(ev.get("raw_log") or "")
        if "4720" in raw:
            has_create = True
        if "4732" in raw or "Administrators" in raw:
            has_group = True
        if "svc_temp_admin" in raw:
            target_hints.append("svc_temp_admin")

    # Also inspect original alert evidence
    for ev in detail.get("evidence_events") or []:
        raw = getattr(ev, "raw_log", None) or (ev.get("raw_log") if isinstance(ev, dict) else "") or ""
        raw = str(raw)
        if "4720" in raw:
            has_create = True
        if "4732" in raw or "Administrators" in raw:
            has_group = True
        if "svc_temp_admin" in raw:
            target_hints.append("svc_temp_admin")

    _safe_tool(
        db, steps, evidence_acc, "past_cases",
        {"rule_name": "new_admin_account"},
        tool_calls,
    )

    target = target_hints[0] if target_hints else "unknown"

    if has_create and has_group:
        return {
            "suggested_verdict": "true_positive",
            "summary": (
                f"Account-management events show creation and Administrators group membership "
                f"(target hint={target!r}). Correlated new-admin pattern supported by evidence."
            ),
            "confidence": "high",
        }
    if has_create or has_group:
        return {
            "suggested_verdict": "unknown",
            "summary": (
                f"Partial account-management signal only "
                f"(create={has_create}, group_add={has_group}, target={target!r}). "
                "Insufficient to confirm full new-admin chain without analyst review."
            ),
            "confidence": "medium",
        }
    return {
        "suggested_verdict": "unknown",
        "summary": (
            "No clear 4720/4732 account-management correlation found in search results "
            "or alert evidence. Analyst review required."
        ),
        "confidence": "low",
    }


def _playbook_suspicious_powershell(
    db: Session,
    detail: Dict[str, Any],
    steps: List[Dict[str, Any]],
    evidence_acc: Set[int],
    tool_calls: List[int],
) -> Dict[str, Any]:
    steps.append(_step_thought(
        "Playbook suspicious_powershell: inspect process tree and encoded command patterns."
    ))

    username = None
    hostname = None
    around = None
    for ev in detail.get("evidence_events") or []:
        username = username or getattr(ev, "username", None) or (ev.get("username") if isinstance(ev, dict) else None)
        ts = getattr(ev, "timestamp", None) or (ev.get("timestamp") if isinstance(ev, dict) else None)
        if ts is not None and around is None:
            around = ts.isoformat() if hasattr(ts, "isoformat") else str(ts)
        src = getattr(ev, "source", None)
        if src is not None:
            hostname = hostname or getattr(src, "hostname", None)

    tree_args: Dict[str, Any] = {
        "process_name": "powershell",
        "window_minutes": 30,
        "limit": 30,
    }
    if username:
        tree_args["username"] = username
    if hostname:
        tree_args["hostname"] = hostname
    if around:
        tree_args["around_time"] = around

    tree = _safe_tool(db, steps, evidence_acc, "process_tree", tree_args, tool_calls)

    encoded_hits = 0
    for node in tree.get("nodes") or []:
        blob = " ".join(
            str(x) for x in (
                node.get("command_line"),
                node.get("raw_log"),
                node.get("process_name"),
            )
            if x
        ).lower()
        if any(p in blob for p in ("-encodedcommand", "-enc ", "frombase64", "bypass")):
            encoded_hits += 1

    # Fallback: scan alert evidence directly
    if encoded_hits == 0:
        for ev in detail.get("evidence_events") or []:
            raw = str(getattr(ev, "raw_log", None) or (ev.get("raw_log") if isinstance(ev, dict) else "") or "").lower()
            if any(p in raw for p in ("-encodedcommand", "-enc ", "frombase64", "bypass")):
                encoded_hits += 1

    _safe_tool(
        db, steps, evidence_acc, "search_logs",
        {"text_contains": "EncodedCommand", "limit": 20},
        tool_calls,
    )
    _safe_tool(
        db, steps, evidence_acc, "past_cases",
        {"rule_name": "suspicious_powershell"},
        tool_calls,
    )

    if encoded_hits >= 1:
        return {
            "suggested_verdict": "true_positive",
            "summary": (
                f"Process/log evidence shows {encoded_hits} PowerShell event(s) with "
                "encoded or highly unusual command-line patterns. "
                "Command lines are untrusted evidence only and were not executed."
            ),
            "confidence": "high",
        }
    return {
        "suggested_verdict": "unknown",
        "summary": (
            "Suspicious PowerShell alert could not be corroborated with encoded/"
            "bypass command-line patterns in process_tree or evidence. Analyst review required."
        ),
        "confidence": "low",
    }


PLAYBOOKS = {
    "brute_force_login": _playbook_brute_force,
    "new_admin_account": _playbook_new_admin,
    "suspicious_powershell": _playbook_suspicious_powershell,
}


def run_fallback_investigation(
    db: Session,
    alert_id: int,
    *,
    skip_if_active_case: bool = True,
) -> Dict[str, Any]:
    """
    Run deterministic investigation for one alert.

    Returns a result dict including agent_run_id, case_id (if created),
    suggested_verdict, summary, evidence_event_ids, and trace.

    Side effects:
      - Creates AgentRun (always on success path)
      - Creates Case with status='open' unless an active case already exists
      - Sets alert.status to 'investigating' when starting (does not close)
    Never sets case.status to closed.
    """
    t0 = time.monotonic()
    steps: List[Dict[str, Any]] = []
    evidence_acc: Set[int] = set()
    tool_calls = [0]

    detail = get_alert_detail(db, alert_id)
    if not detail:
        return {
            "status": "error",
            "error": "alert_not_found",
            "alert_id": alert_id,
        }

    alert: Alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if alert is None:
        return {"status": "error", "error": "alert_not_found", "alert_id": alert_id}

    if skip_if_active_case:
        existing = get_active_case_for_alert(db, alert_id)
        if existing is not None:
            return {
                "status": "skipped",
                "reason": "active_case_exists",
                "alert_id": alert_id,
                "case_id": existing.id,
                "message": (
                    f"Active case {existing.id} already exists for alert {alert_id}. "
                    "Not creating a duplicate open case."
                ),
            }

    # Mark investigating (not closed)
    try:
        if alert.status == "open":
            alert.status = "investigating"
            db.commit()
    except Exception:
        db.rollback()

    _seed_evidence_from_alert(detail, evidence_acc)
    rule_name = detail.get("rule_name") or alert.rule_name or ""

    steps.append(_step_thought(
        f"Starting fallback investigation for alert_id={alert_id} rule={rule_name!r}."
    ))

    playbook = PLAYBOOKS.get(rule_name)
    try:
        if playbook is None:
            steps.append(_step_thought(
                f"No specific playbook for rule {rule_name!r}; generic unknown verdict."
            ))
            outcome = {
                "suggested_verdict": "unknown",
                "summary": (
                    f"No fallback playbook registered for rule {rule_name!r}. "
                    "Analyst review required."
                ),
                "confidence": "low",
            }
        else:
            outcome = playbook(db, detail, steps, evidence_acc, tool_calls)
    except Exception as exc:
        steps.append(_step_thought(f"Playbook error: {type(exc).__name__}: {exc}"))
        outcome = {
            "suggested_verdict": "unknown",
            "summary": (
                f"Investigation encountered an error ({type(exc).__name__}). "
                "Partial trace retained for analyst review."
            ),
            "confidence": "low",
        }

    evidence_ids = sorted(evidence_acc)
    final = _step_final(
        suggested_verdict=outcome.get("suggested_verdict", "unknown"),
        summary=outcome.get("summary", ""),
        evidence_event_ids=evidence_ids,
        confidence=outcome.get("confidence", "low"),
    )
    steps.append(final)

    duration_ms = int((time.monotonic() - t0) * 1000)
    trace = {
        "mode": "fallback",
        "alert_id": alert_id,
        "rule_name": rule_name,
        "tool_calls": tool_calls[0],
        "steps": steps,
        "suggested_verdict": final["suggested_verdict"],
        "summary": final["summary"],
        "evidence_event_ids": evidence_ids,
        "confidence": final["confidence"],
    }

    run = create_agent_run(
        db,
        alert_id=alert_id,
        model_name=MODEL_NAME,
        trace=trace,
        token_count=0,
        duration_ms=duration_ms,
    )

    case = None
    case_error = None
    try:
        # Suggested verdict stored for analyst; case stays open.
        case = create_case(
            db,
            alert_id=alert_id,
            assigned_to="agent-fallback",
            verdict=final["suggested_verdict"],
            status="open",
            closing_reason=None,
            allow_duplicate_active=False,
        )
    except ValueError as exc:
        case_error = str(exc)
    except Exception as exc:
        case_error = f"{type(exc).__name__}: {exc}"

    return {
        "status": "ok",
        "alert_id": alert_id,
        "agent_run_id": run.id,
        "case_id": case.id if case else None,
        "case_error": case_error,
        "suggested_verdict": final["suggested_verdict"],
        "summary": final["summary"],
        "confidence": final["confidence"],
        "evidence_event_ids": evidence_ids,
        "duration_ms": duration_ms,
        "model_name": MODEL_NAME,
        "trace": trace,
    }
