"""
Agent runner: LLM-driven investigation with automatic fallback.

Limits:
  - max 6 tool calls
  - max 8 loop steps
  - 60s wall-clock budget

Never closes cases. Suggests verdict only. Falls back to Stage 2 playbooks
when the local model is unavailable or fails.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Set

from sqlalchemy.orm import Session

from app.agent.fallback import run_fallback_investigation
from app.agent.llm import LLMClient, parse_agent_action
from app.agent.prompts import build_initial_messages, build_tool_result_message
from app.agent.tools import TOOL_REGISTRY, call_tool
from app.models import Alert
from app.services.alert_service import get_alert_detail
from app.services.case_service import (
    create_agent_run,
    create_case,
    get_active_case_for_alert,
)

MAX_TOOL_CALLS = 6
MAX_STEPS = 8
MAX_DURATION_S = 60.0


def _compact_tool_result(result: Dict[str, Any]) -> Dict[str, Any]:
    summary = {
        k: v
        for k, v in result.items()
        if k not in ("events", "nodes", "sample_failures", "sample_successes", "raw")
    }
    if "events" in result:
        summary["events_returned"] = len(result.get("events") or [])
    if "nodes" in result:
        summary["nodes_returned"] = len(result.get("nodes") or [])
    return summary


def _run_llm_investigation(
    db: Session,
    alert_id: int,
    detail: Dict[str, Any],
    client: LLMClient,
) -> Dict[str, Any]:
    """
    LLM agent loop. Raises on hard failure so caller can fall back.
    Does not create Case/AgentRun — caller persists after success.
    """
    t0 = time.monotonic()
    steps: List[Dict[str, Any]] = []
    evidence_acc: Set[int] = set()
    for eid in detail.get("evidence_event_ids") or []:
        try:
            evidence_acc.add(int(eid))
        except (TypeError, ValueError):
            pass

    messages = build_initial_messages(detail)
    tool_calls = 0
    token_total = 0
    model_name = client.model

    steps.append({
        "type": "action",
        "content": f"LLM investigation started model={client.model}",
    })

    for step_idx in range(MAX_STEPS):
        elapsed = time.monotonic() - t0
        if elapsed >= MAX_DURATION_S:
            raise TimeoutError(f"agent_wall_clock_exceeded:{elapsed:.1f}s")

        remaining = max(1.0, MAX_DURATION_S - elapsed)
        # Bound per-call timeout to remaining budget
        call_client = client
        if client.timeout_s > remaining:
            call_client = LLMClient(
                base_url=client.base_url,
                model=client.model,
                timeout_s=remaining,
                transport=getattr(client, "_transport", None),
            )

        try:
            resp = call_client.chat(messages)
        except Exception as exc:
            raise RuntimeError(f"llm_call_failed:{type(exc).__name__}:{exc}") from exc

        model_name = resp.get("model") or model_name
        if resp.get("token_count"):
            token_total += int(resp["token_count"])

        content = resp.get("content") or ""
        steps.append({
            "type": "model_action",
            "content": content[:2000],  # store reply, not private CoT beyond model output
        })

        try:
            action = parse_agent_action(content)
        except ValueError as exc:
            steps.append({
                "type": "action",
                "content": f"Unparseable model output ({exc}); aborting LLM path.",
            })
            raise RuntimeError(f"invalid_model_output:{exc}") from exc

        if action["action"] == "call_tool":
            if tool_calls >= MAX_TOOL_CALLS:
                steps.append({
                    "type": "action",
                    "content": f"Tool-call limit ({MAX_TOOL_CALLS}) reached.",
                })
                break

            tool_name = action["tool"]
            args = action.get("args") or {}
            if tool_name not in TOOL_REGISTRY:
                tool_result = {
                    "error": f"unknown_tool:{tool_name}",
                    "available": list(TOOL_REGISTRY.keys()),
                }
            else:
                tool_result = call_tool(db, tool_name, args)
            tool_calls += 1

            for eid in tool_result.get("evidence_event_ids") or []:
                try:
                    evidence_acc.add(int(eid))
                except (TypeError, ValueError):
                    pass

            steps.append({
                "type": "tool_call",
                "name": tool_name,
                "args": args,
                "result_summary": _compact_tool_result(tool_result),
                "evidence_event_ids": list(tool_result.get("evidence_event_ids") or []),
            })

            # Feed result back (assistant message + tool result as user)
            messages.append({"role": "assistant", "content": content})
            messages.append(build_tool_result_message(tool_name, tool_result))
            continue

        if action["action"] == "finish":
            evidence_ids = list(action.get("evidence_event_ids") or [])
            for eid in evidence_ids:
                evidence_acc.add(int(eid))
            # Always include alert seed evidence
            evidence_ids = sorted(evidence_acc)
            final = {
                "type": "final",
                "suggested_verdict": action.get("suggested_verdict", "unknown"),
                "summary": action.get("summary") or "No summary provided by model.",
                "evidence_event_ids": evidence_ids,
                "confidence": action.get("confidence", "medium"),
                "notes": (
                    "Suggested for analyst review only. Case remains open; "
                    "agent does not close cases or make final decisions."
                ),
            }
            steps.append(final)
            duration_ms = int((time.monotonic() - t0) * 1000)
            return {
                "mode": "llm",
                "model_name": model_name,
                "token_count": token_total or None,
                "duration_ms": duration_ms,
                "tool_calls": tool_calls,
                "steps": steps,
                "suggested_verdict": final["suggested_verdict"],
                "summary": final["summary"],
                "confidence": final["confidence"],
                "evidence_event_ids": evidence_ids,
            }

        raise RuntimeError(f"unexpected_action:{action.get('action')}")

    # Exhausted steps without finish
    raise RuntimeError("agent_step_limit_without_finish")


def investigate_alert(
    db: Session,
    alert_id: int,
    *,
    client: Optional[LLMClient] = None,
    force_fallback: bool = False,
) -> Dict[str, Any]:
    """
    Investigate an alert with local LLM when available; otherwise fallback.

    Always:
      - keeps cases status='open'
      - skips if an active case already exists
      - persists AgentRun (+ Case when created)
    """
    detail = get_alert_detail(db, alert_id)
    if not detail:
        return {"status": "error", "error": "alert_not_found", "alert_id": alert_id}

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

    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if alert and alert.status == "open":
        try:
            alert.status = "investigating"
            db.commit()
        except Exception:
            db.rollback()

    llm = client or LLMClient()
    use_fallback = force_fallback
    llm_error = None

    if not use_fallback:
        if not llm.is_available():
            use_fallback = True
            llm_error = "llm_unavailable"
        else:
            try:
                outcome = _run_llm_investigation(db, alert_id, detail, llm)
            except Exception as exc:
                use_fallback = True
                llm_error = f"{type(exc).__name__}:{exc}"
                outcome = None
            else:
                # Persist LLM success path
                trace = {
                    "mode": "llm",
                    "alert_id": alert_id,
                    "rule_name": detail.get("rule_name"),
                    "tool_calls": outcome["tool_calls"],
                    "steps": outcome["steps"],
                    "suggested_verdict": outcome["suggested_verdict"],
                    "summary": outcome["summary"],
                    "evidence_event_ids": outcome["evidence_event_ids"],
                    "confidence": outcome.get("confidence"),
                }
                run = create_agent_run(
                    db,
                    alert_id=alert_id,
                    model_name=outcome.get("model_name") or llm.model,
                    trace=trace,
                    token_count=outcome.get("token_count"),
                    duration_ms=outcome.get("duration_ms"),
                )
                case = None
                case_error = None
                try:
                    case = create_case(
                        db,
                        alert_id=alert_id,
                        assigned_to="agent-llm",
                        verdict=outcome["suggested_verdict"],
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
                    "mode": "llm",
                    "alert_id": alert_id,
                    "agent_run_id": run.id,
                    "case_id": case.id if case else None,
                    "case_error": case_error,
                    "suggested_verdict": outcome["suggested_verdict"],
                    "summary": outcome["summary"],
                    "confidence": outcome.get("confidence"),
                    "evidence_event_ids": outcome["evidence_event_ids"],
                    "duration_ms": outcome.get("duration_ms"),
                    "model_name": outcome.get("model_name") or llm.model,
                    "token_count": outcome.get("token_count"),
                    "trace": trace,
                }

    # Fallback path (Stage 2). It creates its own AgentRun + Case.
    # Note: alert may already be "investigating"; fallback handles duplicate case.
    result = run_fallback_investigation(db, alert_id, skip_if_active_case=True)
    if result.get("status") == "ok":
        result["mode"] = "fallback"
        if llm_error:
            result["llm_error"] = llm_error
    elif result.get("status") == "skipped" and llm_error:
        result["llm_error"] = llm_error
    return result
