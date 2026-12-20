"""Runtime ML risk scorer for prioritizing surfaces and calibrating finding confidence."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ml.features import HIGH_RISK_PARAM_NAMES, extract_feature_vector

MODEL_DIR = Path(__file__).resolve().parent
MODEL_PATH = MODEL_DIR / "risk_model.joblib"
METRICS_PATH = MODEL_DIR / "model_metrics.json"


def _tier_from_prob(prob: float) -> str:
    if prob >= 0.70:
        return "high"
    if prob >= 0.35:
        return "medium"
    return "low"


def _explain(
    surface: dict[str, Any],
    *,
    csp_strength_score: int,
    csp_blocks_inline: bool,
    dom_sink_count: int,
    probe: dict[str, Any] | None,
) -> list[str]:
    reasons: list[str] = []
    param = str(surface.get("param_name") or "").lower()
    if param in HIGH_RISK_PARAM_NAMES:
        reasons.append(f"high-risk param name '{param}'")
    if dom_sink_count > 0:
        reasons.append(f"{dom_sink_count} DOM sink(s) detected")
    if csp_strength_score == 0:
        reasons.append("missing CSP")
    elif csp_blocks_inline:
        reasons.append("CSP blocks inline scripts")
    if probe:
        if probe.get("reflected"):
            reasons.append(f"reflected in {probe.get('context', 'unknown')}")
        unescaped = probe.get("unescaped_chars") or []
        if unescaped:
            reasons.append(f"unescaped chars: {''.join(unescaped)}")
        elif probe.get("reflected"):
            reasons.append("HTML metacharacters escaped")
    return reasons


class RiskScorer:
    """Loads the trained scikit-learn risk classifier with a deterministic heuristic fallback."""

    def __init__(self, model_path: Path = MODEL_PATH) -> None:
        self.model_path = model_path
        self.model = None
        self.model_name = "heuristic-fallback"
        self.loaded = False
        self._load()

    def _load(self) -> None:
        if not self.model_path.exists():
            return
        try:
            import joblib

            artifact = joblib.load(self.model_path)
            self.model = artifact["model"]
            self.model_name = str(artifact.get("model_name", "sklearn-model"))
            self.loaded = True
        except Exception:
            self.model = None
            self.loaded = False

    def score(
        self,
        surface: dict[str, Any],
        *,
        csp_strength_score: int = 0,
        csp_blocks_inline: bool = False,
        dom_sink_count: int = 0,
        probe: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        vec = extract_feature_vector(
            surface,
            csp_strength_score=csp_strength_score,
            csp_blocks_inline=csp_blocks_inline,
            dom_sink_count=dom_sink_count,
            probe=probe,
        )
        reasons = _explain(
            surface,
            csp_strength_score=csp_strength_score,
            csp_blocks_inline=csp_blocks_inline,
            dom_sink_count=dom_sink_count,
            probe=probe,
        )

        if self.model is not None:
            prob = float(self.model.predict_proba([vec])[0][1])
        else:
            # Deterministic fallback formula if artifact has not been trained yet.
            if probe is not None:
                base = 0.05
                if probe.get("reflected"):
                    base += 0.30 * vec[11]
                    base += 0.55 * vec[15]
                if csp_blocks_inline:
                    base *= 0.45
                prob = max(0.0, min(1.0, base))
            else:
                prob = max(
                    0.0,
                    min(
                        1.0,
                        0.35 * vec[2] + 0.15 * vec[3] + 0.20 * vec[8] + 0.20 * (1.0 - vec[6]) + 0.10 * vec[5],
                    ),
                )

        prob = round(prob, 4)
        return {
            "risk_probability": prob,
            "tier": _tier_from_prob(prob),
            "reasons": reasons,
            "model": self.model_name,
        }

    def get_model_info(self) -> dict[str, Any]:
        if METRICS_PATH.exists():
            try:
                data = json.loads(METRICS_PATH.read_text(encoding="utf-8"))
                data["artifact_loaded"] = self.loaded
                return data
            except Exception:
                pass
        return {
            "selected_model": self.model_name,
            "artifact_loaded": self.loaded,
        }
