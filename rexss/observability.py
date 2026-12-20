"""Structured JSON logging, in-process metrics, and optional LangFuse tracing."""

from __future__ import annotations

import json
import logging
import os
import threading
from datetime import datetime, timezone
from typing import Any


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        extra_fields = getattr(record, "fields", None)
        if isinstance(extra_fields, dict):
            payload.update(extra_fields)
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload)


def configure_logging(level: str = "INFO") -> logging.Logger:
    logger = logging.getLogger("rexss")
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonFormatter())
        logger.addHandler(handler)
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False
    return logger


class MetricsRegistry:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.scans_total = 0
        self.scans_blocked = 0
        self.scans_failed = 0
        self.cache_hits = 0
        self.findings_verified = 0
        self.findings_rejected = 0
        self.prompt_injections_detected = 0
        self._total_latency_ms = 0.0

    def record_scan(self, result: dict[str, Any]) -> None:
        with self._lock:
            self.scans_total += 1
            status = result.get("status")
            if status == "blocked":
                self.scans_blocked += 1
            elif status == "failed":
                self.scans_failed += 1
            if result.get("cached"):
                self.cache_hits += 1
            audit = result.get("guardrail_audit") or {}
            self.findings_verified += int(audit.get("findings_verified", 0))
            self.findings_rejected += int(audit.get("findings_rejected", 0))
            if audit.get("prompt_injection_detected"):
                self.prompt_injections_detected += 1
            self._total_latency_ms += float(result.get("latency_ms", 0.0))

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            avg_latency = (self._total_latency_ms / self.scans_total) if self.scans_total else 0.0
            return {
                "scans_total": self.scans_total,
                "scans_blocked": self.scans_blocked,
                "scans_failed": self.scans_failed,
                "cache_hits": self.cache_hits,
                "findings_verified": self.findings_verified,
                "findings_rejected_by_guardrail": self.findings_rejected,
                "prompt_injections_detected": self.prompt_injections_detected,
                "avg_latency_ms": round(avg_latency, 2),
            }


METRICS = MetricsRegistry()


def get_langfuse_callback(trace_name: str = "rexss_scan") -> Any | None:
    """Return a LangFuse callback handler when credentials & package are configured."""
    public_key = os.getenv("LANGFUSE_PUBLIC_KEY", "").strip()
    secret_key = os.getenv("LANGFUSE_SECRET_KEY", "").strip()
    if not (public_key and secret_key):
        return None
    try:
        from langfuse.langchain import CallbackHandler  # type: ignore[import-not-found]

        return CallbackHandler(trace_name=trace_name)
    except Exception:
        try:
            from langfuse.callback import CallbackHandler  # type: ignore[import-not-found]

            return CallbackHandler(
                public_key=public_key,
                secret_key=secret_key,
                host=os.getenv("LANGFUSE_HOST", "https://cloud.langfuse.com"),
                trace_name=trace_name,
            )
        except Exception:
            return None
