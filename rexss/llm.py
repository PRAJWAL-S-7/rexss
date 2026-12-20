"""Multi-provider LLM factory supporting Gemini (default), OpenAI, and Anthropic."""

from __future__ import annotations

import os
from typing import Any

from globals.consts import LLM_PROVIDER, MODEL_NAME


def resolve_model_spec(model_override: str | None = None) -> tuple[str, str]:
    """Return (provider, full_model_name)."""
    raw = (model_override or MODEL_NAME).strip()
    if ":" in raw:
        provider, _ = raw.split(":", 1)
        return provider.lower(), raw
    provider = (LLM_PROVIDER or "google_genai").lower()
    return provider, f"{provider}:{raw}"


def has_provider_api_key(provider: str) -> bool:
    key_map = {
        "google_genai": ("GOOGLE_API_KEY", "GEMINI_API_KEY"),
        "openai": ("OPENAI_API_KEY",),
        "anthropic": ("ANTHROPIC_API_KEY",),
    }
    env_vars = key_map.get(provider, ())
    return any(bool(os.getenv(v, "").strip()) for v in env_vars)


def build_chat_model(model_override: str | None = None) -> tuple[Any | None, str]:
    """Instantiate a LangChain chat model if credentials & package exist, else return (None, reason)."""
    provider, spec = resolve_model_spec(model_override)
    if not has_provider_api_key(provider):
        return None, f"deterministic-only (missing API key for {provider})"
    try:
        from langchain.chat_models import init_chat_model

        kwargs: dict[str, Any] = {}
        # Models like gemini-3.5-flash-lite enforce fixed sampling defaults and warn if temperature is passed.
        if not (provider == "google_genai" and "gemini-3.5" in spec.lower()):
            kwargs["temperature"] = 0
        llm = init_chat_model(spec, **kwargs)
        return llm, spec
    except Exception as exc:
        return None, f"deterministic-only (LLM init skipped: {exc})"
