"""Strict data schemas for rexss scan inputs, tool outputs, ML scores, and reports.

Uses Pydantic v2 when installed (production requirement) and stays importable in
minimal stdlib environments via dataclass mirrors? No: in production we expect
pydantic v2. To allow unit tests and ML scripts to run in environments without
pydantic installed, a minimal BaseModel compatibility shim is provided ONLY
if pydantic is unavailable.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

try:
    from pydantic import BaseModel, Field

    PYDANTIC_AVAILABLE = True
except ImportError:  # pragma: no cover - minimal env fallback
    PYDANTIC_AVAILABLE = False

    class _FieldInfo:
        def __init__(self, default: Any = None, default_factory: Any = None, **_: Any) -> None:
            self.default = default
            self.default_factory = default_factory

    def Field(default: Any = None, default_factory: Any = None, **kwargs: Any) -> Any:  # type: ignore[misc]
        return _FieldInfo(default=default, default_factory=default_factory, **kwargs)

    class BaseModel:  # type: ignore[no-redef]
        def __init__(self, **data: Any) -> None:
            annotations = {}
            for cls in reversed(type(self).__mro__):
                annotations.update(getattr(cls, "__annotations__", {}))
            for name in annotations:
                if name in data:
                    val = data[name]
                elif hasattr(type(self), name):
                    attr = getattr(type(self), name)
                    if isinstance(attr, _FieldInfo):
                        val = attr.default_factory() if attr.default_factory is not None else attr.default
                    else:
                        val = attr
                else:
                    raise ValueError(f"Missing required field: {name}")
                setattr(self, name, val)

        def model_dump(self, mode: str = "python") -> dict[str, Any]:
            def _convert(v: Any) -> Any:
                if isinstance(v, BaseModel):
                    return v.model_dump(mode=mode)
                if isinstance(v, list):
                    return [_convert(i) for i in v]
                if isinstance(v, dict):
                    return {k: _convert(i) for k, i in v.items()}
                if isinstance(v, datetime) and mode == "json":
                    return v.isoformat()
                return v

            annotations = {}
            for cls in reversed(type(self).__mro__):
                annotations.update(getattr(cls, "__annotations__", {}))
            return {k: _convert(getattr(self, k)) for k in annotations}

        @classmethod
        def model_validate(cls, data: dict[str, Any]) -> "BaseModel":
            return cls(**data)


ConfidenceLevel = Literal["low", "medium", "high"]
RiskTier = Literal["low", "medium", "high"]
ScanStatus = Literal["completed", "blocked", "failed"]


class InputField(BaseModel):
    id: str | None = None
    name: str | None = None
    type: str | None = None


class SurfaceCandidate(BaseModel):
    surface_type: str = "query_param"
    method: str = "GET"
    action_url: str = ""
    param_name: str = ""
    input_id: str | None = None
    input_type: str | None = None
    ml_risk_score: float = 0.0
    ml_risk_tier: RiskTier = "low"
    ml_reasons: list[str] = Field(default_factory=list)


class ProbeResult(BaseModel):
    url: str = ""
    param: str = ""
    probe_token: str = ""
    status_code: int = 0
    content_type: str = ""
    reflected: bool = False
    context: str = "none"
    unescaped_chars: list[str] = Field(default_factory=list)
    html_special_escaped: bool = False
    csp_present: bool = False
    csp_blocks_inline: bool = False
    csp_strength_score: int = 0
    executable_context_risk: str = "none"
    evidence_snippet: str = ""
    probe_allowed: bool = False


class Finding(BaseModel):
    page: str
    input_field: InputField = Field(default_factory=InputField)
    vulnerability_type: str = "reflected_xss"
    context: str = "unknown"
    unescaped_chars: list[str] = Field(default_factory=list)
    payload: str = "BENIGN_CANARY_REFLECTION_CHECK"
    evidence: str = ""
    confidence: ConfidenceLevel = "low"
    ml_risk_score: float = 0.0
    verified_deterministically: bool = False
    source: str = "hybrid"


class GuardrailAudit(BaseModel):
    ssrf_blocked: bool = False
    prompt_injection_detected: bool = False
    prompt_injection_signals: list[str] = Field(default_factory=list)
    findings_submitted: int = 0
    findings_verified: int = 0
    findings_rejected: int = 0
    findings_downgraded: int = 0
    notes: list[str] = Field(default_factory=list)


class ScanRequest(BaseModel):
    url: str
    allow_active_probe: bool | None = None
    deterministic_only: bool = False
    use_cache: bool = True


class ScanResult(BaseModel):
    scan_id: str
    target_url: str
    status: ScanStatus = "completed"
    vulnerability_found: bool = False
    findings: list[Finding] = Field(default_factory=list)
    surfaces_analyzed: list[SurfaceCandidate] = Field(default_factory=list)
    probe_results: list[ProbeResult] = Field(default_factory=list)
    csp_strength_score: int = 0
    inline_script_sinks: list[str] = Field(default_factory=list)
    guardrail_audit: GuardrailAudit = Field(default_factory=GuardrailAudit)
    model_used: str = "deterministic-only"
    cached: bool = False
    latency_ms: float = 0.0
    error: str | None = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
