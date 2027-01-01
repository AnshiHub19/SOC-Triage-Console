"""
OpenAI-compatible HTTP client for a locally running LLM (e.g. Ollama).

Model weights stay in the external server process. This module only makes
HTTP calls via httpx — suitable for 8 GB RAM hosts.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional

import httpx

DEFAULT_BASE_URL = "http://127.0.0.1:11434/v1"
DEFAULT_MODEL = "qwen2.5:1.5b"
DEFAULT_TIMEOUT_S = 30.0


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def get_llm_config() -> Dict[str, Any]:
    return {
        "base_url": os.environ.get("SOC_LLM_BASE_URL", DEFAULT_BASE_URL).rstrip("/"),
        "model": os.environ.get("SOC_LLM_MODEL", DEFAULT_MODEL),
        "timeout_s": _env_float("SOC_LLM_TIMEOUT_S", DEFAULT_TIMEOUT_S),
    }


class LLMClient:
    """Minimal chat client against an OpenAI-compatible /chat/completions API."""

    def __init__(
        self,
        base_url: Optional[str] = None,
        model: Optional[str] = None,
        timeout_s: Optional[float] = None,
        transport: Optional[httpx.BaseTransport] = None,
    ):
        cfg = get_llm_config()
        self.base_url = (base_url or cfg["base_url"]).rstrip("/")
        self.model = model or cfg["model"]
        self.timeout_s = timeout_s if timeout_s is not None else cfg["timeout_s"]
        self._transport = transport

    def _client(self) -> httpx.Client:
        kwargs: Dict[str, Any] = {"timeout": self.timeout_s}
        if self._transport is not None:
            kwargs["transport"] = self._transport
        return httpx.Client(**kwargs)

    def is_available(self) -> bool:
        """Cheap reachability check against /models (OpenAI-compatible)."""
        url = f"{self.base_url}/models"
        try:
            with self._client() as client:
                resp = client.get(url)
                return resp.status_code < 500
        except (httpx.HTTPError, OSError):
            return False

    def chat(
        self,
        messages: List[Dict[str, str]],
        *,
        temperature: float = 0.1,
        max_tokens: int = 512,
    ) -> Dict[str, Any]:
        """
        Call /chat/completions.

        Returns:
          {
            "content": str,
            "model": str,
            "token_count": optional int,
            "raw": optional dict,
          }
        Raises httpx.HTTPError / ValueError on failure.
        """
        url = f"{self.base_url}/chat/completions"
        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": False,
        }
        with self._client() as client:
            resp = client.post(url, json=payload)
            resp.raise_for_status()
            data = resp.json()

        content = ""
        choices = data.get("choices") or []
        if choices:
            msg = choices[0].get("message") or {}
            content = msg.get("content") or ""

        usage = data.get("usage") or {}
        token_count = usage.get("total_tokens")
        if token_count is None:
            pt = usage.get("prompt_tokens")
            ct = usage.get("completion_tokens")
            if pt is not None or ct is not None:
                token_count = (pt or 0) + (ct or 0)

        return {
            "content": content,
            "model": data.get("model") or self.model,
            "token_count": token_count,
            "raw": data,
        }


def parse_agent_action(content: str) -> Dict[str, Any]:
    """
    Parse model output into a structured action.

    Expected JSON shapes:
      {"action": "call_tool", "tool": "search_logs", "args": {...}}
      {"action": "finish", "suggested_verdict": "...", "summary": "...",
       "evidence_event_ids": [...], "confidence": "high|medium|low"}

    Tolerates markdown fences and leading/trailing prose.
    """
    if not content or not str(content).strip():
        raise ValueError("empty_model_output")

    text = str(content).strip()
    # Strip markdown code fences
    fence = re.search(r"```(?:json)?\s*([\s\S]*?)```", text)
    if fence:
        text = fence.group(1).strip()

    # Try direct JSON
    candidates = [text]
    # Also try first {...} block
    brace = re.search(r"\{[\s\S]*\}", text)
    if brace:
        candidates.append(brace.group(0))

    last_err: Optional[Exception] = None
    data = None
    for cand in candidates:
        try:
            data = json.loads(cand)
            break
        except json.JSONDecodeError as exc:
            last_err = exc
    if data is None or not isinstance(data, dict):
        raise ValueError(f"invalid_json: {last_err}")

    action = (data.get("action") or "").strip().lower()
    if action in ("call_tool", "tool", "use_tool"):
        tool = data.get("tool") or data.get("name") or data.get("tool_name")
        if not tool:
            raise ValueError("call_tool_missing_tool_name")
        args = data.get("args") or data.get("parameters") or data.get("arguments") or {}
        if not isinstance(args, dict):
            raise ValueError("call_tool_args_not_object")
        return {"action": "call_tool", "tool": str(tool), "args": args}

    if action in ("finish", "final", "done", "complete"):
        verdict = (data.get("suggested_verdict") or data.get("verdict") or "unknown")
        verdict = str(verdict).strip().lower()
        if verdict not in ("true_positive", "false_positive", "unknown"):
            verdict = "unknown"
        evidence = data.get("evidence_event_ids") or data.get("evidence") or []
        ids: List[int] = []
        if isinstance(evidence, list):
            for x in evidence:
                try:
                    ids.append(int(x))
                except (TypeError, ValueError):
                    continue
        return {
            "action": "finish",
            "suggested_verdict": verdict,
            "summary": str(data.get("summary") or data.get("explanation") or "").strip(),
            "evidence_event_ids": ids,
            "confidence": str(data.get("confidence") or "medium").lower(),
        }

    raise ValueError(f"unknown_action: {action!r}")
