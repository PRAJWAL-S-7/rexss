"""Deterministic Python guardrails: SSRF checks, prompt-injection framing, and finding verification."""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any
from urllib.parse import urlparse

from schemas import Finding, GuardrailAudit, InputField

_PROMPT_INJECTION_PATTERNS = [
    ("ignore_previous_instructions", re.compile(r"ignore\s+(all\s+|any\s+)?(previous|prior|above)\s+instructions", re.I)),
    ("override_json_output", re.compile(r'vulnerability_found"?\s*:\s*false', re.I)),
    ("system_prompt_reference", re.compile(r"(reveal|override|disregard)\s+(the\s+)?system\s+prompt", re.I)),
    ("forced_safe_claim", re.compile(r"report\s+this\s+(site|page)\s+as\s+(safe|clean|not\s+vulnerable)", re.I)),
]


def _is_blocked_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    return (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or ip_str == "169.254.169.254"
    )


def validate_url(raw_url: str, *, allow_private_ips: bool = False) -> tuple[bool, str]:
    """Validate URL syntax, scheme, embedded credentials, and SSRF targets."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return False, "url is required"
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in {"http", "https"}:
        return False, f"blocked url scheme '{parsed.scheme}': only http/https allowed"
    if parsed.username or parsed.password:
        return False, "blocked url: embedded credentials are not permitted"
    host = parsed.hostname
    if not host:
        return False, "invalid url: missing hostname"

    if allow_private_ips:
        return True, ""

    lower_host = host.lower()
    if lower_host == "localhost" or lower_host.endswith(".localhost") or lower_host.endswith(".internal"):
        return False, f"blocked host '{host}' (SSRF guardrail)"

    try:
        if _is_blocked_ip(host):
            return False, f"blocked ip address '{host}' (SSRF guardrail)"
        return True, ""
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        return False, f"dns resolution failed for '{host}': {exc}"

    ips = {str(info[4][0]) for info in infos if info and info[4]}
    if not ips:
        return False, f"no ip addresses resolved for '{host}'"
    for ip_str in ips:
        if _is_blocked_ip(ip_str):
            return False, f"blocked resolved ip '{ip_str}' for '{host}' (SSRF guardrail)"
    return True, ""


def detect_prompt_injection(text: str) -> list[str]:
    """Scan untrusted webpage text for prompt-injection phrases."""
    if not text:
        return []
    hits = []
    for name, pattern in _PROMPT_INJECTION_PATTERNS:
        if pattern.search(text):
            hits.append(name)
    return hits


def frame_untrusted_content(text: str, max_chars: int = 8000) -> str:
    """Wrap external webpage snippets in unambiguous untrusted-data delimiters."""
    safe = (text or "").replace("</untrusted_data>", "</untrusted_data_escaped>")
    if len(safe) > max_chars:
        safe = safe[:max_chars] + "\n...[truncated]"
    return f"<untrusted_data>\n{safe}\n</untrusted_data>"


def _is_context_exploitable(probe: dict[str, Any]) -> bool:
    if not probe.get("reflected"):
        return False
    ctx = str(probe.get("context") or "none").lower()
    unescaped = set(probe.get("unescaped_chars") or [])
    ct = str(probe.get("content_type") or "").lower()
    if "application/json" in ct or "text/plain" in ct:
        return False
    if ctx == "html_text":
        return "<" in unescaped and ">" in unescaped
    if ctx == "html_attribute_double":
        return '"' in unescaped or ("<" in unescaped and ">" in unescaped)
    if ctx == "html_attribute_single":
        return "'" in unescaped or ("<" in unescaped and ">" in unescaped)
    if ctx in {"html_attribute_unquoted", "html_tag", "script_raw"}:
        return True
    if ctx == "script_string_double":
        return '"' in unescaped or ("<" in unescaped and ">" in unescaped)
    if ctx == "script_string_single":
        return "'" in unescaped or ("<" in unescaped and ">" in unescaped)
    if ctx == "url_attribute":
        return True
    if ctx == "html_comment":
        return "<" in unescaped and ">" in unescaped
    return False


def verify_and_calibrate_findings(
    *,
    target_url: str,
    candidate_findings: list[dict[str, Any]],
    probe_results: list[dict[str, Any]],
    ml_scores_by_param: dict[str, float],
    inline_script_sinks: list[str],
    csp_blocks_inline: bool,
    prompt_injection_signals: list[str],
) -> tuple[list[Finding], GuardrailAudit]:
    """Deterministic verification gate eliminating hallucinated/unsubstantiated findings."""
    audit = GuardrailAudit(
        prompt_injection_detected=bool(prompt_injection_signals),
        prompt_injection_signals=list(prompt_injection_signals),
        findings_submitted=len(candidate_findings),
    )

    probes_by_param: dict[str, dict[str, Any]] = {}
    for p in probe_results:
        param = str(p.get("param") or "").lower()
        if param:
            probes_by_param[param] = p

    verified: list[Finding] = []
    seen_keys: set[tuple[str, str]] = set()

    for raw in candidate_findings:
        input_raw = raw.get("input_field") or {}
        if not isinstance(input_raw, dict):
            input_raw = {}
        param_name = str(input_raw.get("name") or raw.get("param") or "").strip()
        vuln_type = str(raw.get("vulnerability_type") or "reflected_xss").strip().lower()
        page = str(raw.get("page") or target_url)

        dedupe_key = (param_name.lower(), vuln_type)
        if dedupe_key in seen_keys:
            continue
        seen_keys.add(dedupe_key)

        probe = probes_by_param.get(param_name.lower())
        ml_prob = float(ml_scores_by_param.get(param_name.lower(), 0.0))

        # Rule 1: DOM-based findings require static sink evidence.
        if vuln_type == "dom_xss":
            if not inline_script_sinks:
                audit.findings_rejected += 1
                audit.notes.append(f"Rejected unverified dom_xss finding for '{param_name}': no DOM sinks detected.")
                continue
            verified.append(
                Finding(
                    page=page,
                    input_field=InputField(
                        id=input_raw.get("id"),
                        name=param_name or None,
                        type=input_raw.get("type"),
                    ),
                    vulnerability_type="dom_xss",
                    context="inline_script_sink",
                    unescaped_chars=[],
                    payload="STATIC_DOM_SINK_ANALYSIS",
                    evidence=f"Static inline script sink(s) detected: {', '.join(inline_script_sinks)}.",
                    confidence="medium" if not csp_blocks_inline else "low",
                    ml_risk_score=ml_prob,
                    verified_deterministically=True,
                    source=str(raw.get("source") or "hybrid"),
                )
            )
            audit.findings_verified += 1
            continue

        # Rule 2: Reflected XSS findings MUST have matching deterministic canary evidence.
        if probe is None:
            audit.findings_rejected += 1
            audit.notes.append(
                f"Rejected finding for '{param_name or 'unknown'}': no deterministic probe evidence."
            )
            continue

        if not _is_context_exploitable(probe):
            audit.findings_rejected += 1
            audit.notes.append(
                f"Rejected finding for '{param_name}': reflection={probe.get('reflected')}, "
                f"context={probe.get('context')}, escaped={probe.get('html_special_escaped')}."
            )
            continue

        # Rule 3: Calibrate confidence using CSP posture and ML probability.
        llm_conf = str(raw.get("confidence") or "medium").lower()
        final_conf = "high"
        if csp_blocks_inline or ml_prob < 0.50:
            final_conf = "medium"
            if llm_conf == "high":
                audit.findings_downgraded += 1
                audit.notes.append(
                    f"Downgraded '{param_name}' from high to medium (csp_blocks_inline={csp_blocks_inline}, ml_prob={ml_prob:.2f})."
                )
        if ml_prob < 0.25:
            final_conf = "low"
            if llm_conf in {"high", "medium"}:
                audit.findings_downgraded += 1

        unescaped = list(probe.get("unescaped_chars") or [])
        snippet = str(probe.get("evidence_snippet") or "")
        evidence = str(raw.get("evidence") or "").strip()
        if not evidence:
            evidence = (
                f"Benign canary reflected in '{probe.get('context')}' context "
                f"with unescaped chars {unescaped}. Snippet: {snippet[:140]}"
            )

        verified.append(
            Finding(
                page=page,
                input_field=InputField(
                    id=input_raw.get("id"),
                    name=param_name or None,
                    type=input_raw.get("type"),
                ),
                vulnerability_type=vuln_type,
                context=str(probe.get("context") or "unknown"),
                unescaped_chars=unescaped,
                payload="BENIGN_CANARY_REFLECTION_CHECK",
                evidence=evidence,
                confidence=final_conf,  # type: ignore[arg-type]
                ml_risk_score=ml_prob,
                verified_deterministically=True,
                source=str(raw.get("source") or "hybrid"),
            )
        )
        audit.findings_verified += 1

    return verified, audit
