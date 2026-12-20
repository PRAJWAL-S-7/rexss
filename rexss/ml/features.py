"""Deterministic feature extraction shared by ML training and runtime triage."""

from __future__ import annotations

from typing import Any

HIGH_RISK_PARAM_NAMES = {
    "q",
    "query",
    "search",
    "s",
    "keyword",
    "term",
    "msg",
    "message",
    "comment",
    "name",
    "username",
    "title",
    "desc",
    "description",
    "body",
    "html",
    "text",
    "content",
    "callback",
    "redirect",
    "next",
    "return",
    "url",
    "err",
    "error",
    "note",
    "bio",
    "feedback",
}

MEDIUM_RISK_PARAM_NAMES = {
    "id",
    "lang",
    "page",
    "tab",
    "view",
    "mode",
    "filter",
    "sort",
    "cat",
    "category",
    "ref",
    "src",
    "label",
    "tag",
    "input",
}

CONTEXT_SEVERITY = {
    "none": 0.0,
    "non_html_response": 0.0,
    "html_comment": 0.35,
    "html_text": 0.65,
    "url_attribute": 0.70,
    "html_attribute_double": 0.80,
    "html_attribute_single": 0.80,
    "html_attribute_unquoted": 0.95,
    "html_tag": 0.95,
    "script_string_double": 0.90,
    "script_string_single": 0.90,
    "script_raw": 1.0,
    "unknown": 0.30,
}

FEATURE_NAMES = [
    "is_query_param",
    "is_get_method",
    "param_name_high_risk",
    "param_name_medium_risk",
    "param_name_length",
    "is_text_like_input",
    "csp_strength_norm",
    "csp_blocks_inline",
    "dom_sink_count_norm",
    "has_probe_data",
    "reflected",
    "context_severity",
    "unescaped_lt_gt",
    "unescaped_double_quote",
    "unescaped_single_quote",
    "unescaped_count_norm",
    "is_html_content_type",
]


def extract_feature_vector(
    surface: dict[str, Any],
    *,
    csp_strength_score: int = 0,
    csp_blocks_inline: bool = False,
    dom_sink_count: int = 0,
    probe: dict[str, Any] | None = None,
) -> list[float]:
    """Convert surface metadata, header posture, and optional probe data into ML features."""
    param = str(surface.get("param_name") or "").strip().lower()
    surface_type = str(surface.get("surface_type") or "query_param").lower()
    method = str(surface.get("method") or "GET").upper()
    input_type = str(surface.get("input_type") or "text").lower()

    is_query_param = 1.0 if surface_type == "query_param" else 0.0
    is_get = 1.0 if method == "GET" else 0.0
    high_risk_name = 1.0 if param in HIGH_RISK_PARAM_NAMES else 0.0
    med_risk_name = 1.0 if param in MEDIUM_RISK_PARAM_NAMES else 0.0
    name_len = min(len(param), 30) / 30.0
    text_like = 1.0 if input_type in {"text", "search", "textarea", "url", "email", ""} else 0.0

    csp_norm = max(0.0, min(float(csp_strength_score), 100.0)) / 100.0
    csp_inline = 1.0 if csp_blocks_inline else 0.0
    sink_norm = min(float(dom_sink_count), 5.0) / 5.0

    has_probe = 1.0 if probe is not None else 0.0
    reflected = 0.0
    ctx_sev = 0.0
    u_lt_gt = 0.0
    u_dquote = 0.0
    u_squote = 0.0
    u_count = 0.0
    is_html_ct = 1.0

    if probe is not None:
        reflected = 1.0 if probe.get("reflected") else 0.0
        ctx = str(probe.get("context") or "none").lower()
        ctx_sev = CONTEXT_SEVERITY.get(ctx, 0.2)
        unescaped = set(probe.get("unescaped_chars") or [])
        u_lt_gt = 1.0 if ("<" in unescaped and ">" in unescaped) else (0.5 if ("<" in unescaped or ">" in unescaped) else 0.0)
        u_dquote = 1.0 if '"' in unescaped else 0.0
        u_squote = 1.0 if "'" in unescaped else 0.0
        u_count = min(len(unescaped), 4) / 4.0
        ct = str(probe.get("content_type") or "").lower()
        is_html_ct = 1.0 if ("html" in ct or "xml" in ct or ct == "") else 0.0
        if "csp_strength_score" in probe:
            csp_norm = max(0.0, min(float(probe["csp_strength_score"]), 100.0)) / 100.0
        if "csp_blocks_inline" in probe:
            csp_inline = 1.0 if probe["csp_blocks_inline"] else 0.0

    return [
        is_query_param,
        is_get,
        high_risk_name,
        med_risk_name,
        name_len,
        text_like,
        csp_norm,
        csp_inline,
        sink_norm,
        has_probe,
        reflected,
        ctx_sev,
        u_lt_gt,
        u_dquote,
        u_squote,
        u_count,
        is_html_ct,
    ]
