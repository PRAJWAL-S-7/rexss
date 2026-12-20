"""Reproducible ML training pipeline for rexss surface/reflection risk scoring.

Trains and compares two scikit-learn models on a deterministic synthetic seed dataset
modeling realistic XSS reflection contexts, escaping behaviors, CSP postures, and
parameter signals.

NOTE: The dataset is synthetic (seeded for reproducibility) so the pipeline demonstrates
proper ML discipline (train/test split, stratified CV, model comparison, calibration,
and serialized artifacts) without fabricating real-world benchmark claims.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ml.features import (
    FEATURE_NAMES,
    HIGH_RISK_PARAM_NAMES,
    MEDIUM_RISK_PARAM_NAMES,
    extract_feature_vector,
)

MODEL_DIR = Path(__file__).resolve().parent
MODEL_PATH = MODEL_DIR / "risk_model.joblib"
METRICS_PATH = MODEL_DIR / "model_metrics.json"


def generate_synthetic_dataset(n_samples: int = 1200, seed: int = 42) -> tuple[np.ndarray, np.ndarray]:
    """Generate labeled feature vectors covering safe, escaped, CSP-hardened, and vulnerable cases."""
    rng = np.random.default_rng(seed)
    high_names = sorted(HIGH_RISK_PARAM_NAMES)
    med_names = sorted(MEDIUM_RISK_PARAM_NAMES)
    benign_names = ["csrf_token", "page_num", "offset", "limit", "theme", "nonce", "session_ref", "tz"]
    contexts = [
        "none",
        "non_html_response",
        "html_comment",
        "html_text",
        "url_attribute",
        "html_attribute_double",
        "html_attribute_single",
        "html_attribute_unquoted",
        "script_string_double",
        "script_string_single",
        "script_raw",
    ]

    X: list[list[float]] = []
    y: list[int] = []

    for _ in range(n_samples):
        name_bucket = rng.random()
        if name_bucket < 0.45:
            param = high_names[int(rng.integers(0, len(high_names)))]
        elif name_bucket < 0.75:
            param = med_names[int(rng.integers(0, len(med_names)))]
        else:
            param = benign_names[int(rng.integers(0, len(benign_names)))]

        surface_type = "query_param" if rng.random() < 0.6 else "form_input"
        method = "GET" if surface_type == "query_param" or rng.random() < 0.5 else "POST"
        input_type = str(rng.choice(["text", "search", "textarea", "hidden", "number", "url"]))
        csp_score = int(rng.choice([0, 15, 35, 60, 85, 95], p=[0.40, 0.15, 0.15, 0.10, 0.10, 0.10]))
        csp_blocks = csp_score >= 80
        dom_sinks = int(rng.choice([0, 0, 1, 2, 3]))

        surface = {
            "param_name": param,
            "surface_type": surface_type,
            "method": method,
            "input_type": input_type,
        }

        has_probe = rng.random() < 0.78
        probe: dict[str, Any] | None = None
        if has_probe:
            ctx = str(rng.choice(contexts, p=[0.20, 0.08, 0.05, 0.18, 0.06, 0.12, 0.08, 0.05, 0.07, 0.06, 0.05]))
            reflected = ctx != "none"
            ct = "application/json" if ctx == "non_html_response" else "text/html; charset=utf-8"

            # Realistic escaping probabilities with mild noise so the model learns soft boundaries.
            unescaped: list[str] = []
            if reflected and ctx != "non_html_response":
                escape_mode = rng.random()
                if escape_mode < 0.35:
                    unescaped = []
                elif escape_mode < 0.60:
                    unescaped = list(rng.choice(['"', "'"], size=1, replace=False))
                else:
                    all_chars = ["<", ">", '"', "'"]
                    k = int(rng.integers(2, 5))
                    unescaped = list(rng.choice(all_chars, size=k, replace=False))

            probe = {
                "reflected": reflected,
                "context": ctx,
                "unescaped_chars": unescaped,
                "content_type": ct,
                "csp_strength_score": csp_score,
                "csp_blocks_inline": csp_blocks,
            }

            # Ground-truth risk label with small realistic label noise (3%).
            u = set(unescaped)
            vulnerable = False
            if reflected and ct.startswith("text/html"):
                if ctx == "html_text" and "<" in u and ">" in u:
                    vulnerable = True
                elif ctx == "html_attribute_double" and '"' in u:
                    vulnerable = True
                elif ctx == "html_attribute_single" and "'" in u:
                    vulnerable = True
                elif ctx in {"html_attribute_unquoted", "script_raw"}:
                    vulnerable = True
                elif ctx == "script_string_double" and ('"' in u or ("<" in u and ">" in u)):
                    vulnerable = True
                elif ctx == "script_string_single" and ("'" in u or ("<" in u and ">" in u)):
                    vulnerable = True
                elif ctx == "url_attribute":
                    vulnerable = rng.random() < 0.6
                elif ctx == "html_comment" and "<" in u and ">" in u:
                    vulnerable = rng.random() < 0.45

            if vulnerable and csp_blocks:
                # Strong CSP reduces exploitability significantly.
                vulnerable = rng.random() < 0.30
        else:
            # Unprobed triage label: prioritize risky param names, text inputs, DOM sinks, weak CSP.
            score = (
                (0.45 if param in HIGH_RISK_PARAM_NAMES else 0.15 if param in MEDIUM_RISK_PARAM_NAMES else 0.0)
                + (0.25 if dom_sinks >= 1 else 0.0)
                + (0.20 if input_type in {"text", "search", "textarea", "url"} else 0.0)
                + (0.15 if csp_score < 40 else -0.20)
            )
            vulnerable = score >= 0.65

        label = int(vulnerable)
        if rng.random() < 0.03:
            label = 1 - label

        X.append(
            extract_feature_vector(
                surface,
                csp_strength_score=csp_score,
                csp_blocks_inline=csp_blocks,
                dom_sink_count=dom_sinks,
                probe=probe,
            )
        )
        y.append(label)

    return np.asarray(X, dtype=np.float64), np.asarray(y, dtype=np.int64)


def train_and_evaluate(seed: int = 42) -> dict[str, Any]:
    X, y = generate_synthetic_dataset(n_samples=1200, seed=seed)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, stratify=y, random_state=seed
    )

    candidates = {
        "logistic_regression": Pipeline(
            [
                ("scaler", StandardScaler()),
                ("clf", LogisticRegression(max_iter=1000, C=1.5, random_state=seed)),
            ]
        ),
        "random_forest": RandomForestClassifier(
            n_estimators=160,
            max_depth=8,
            min_samples_leaf=4,
            random_state=seed,
        ),
    }

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=seed)
    comparison: dict[str, dict[str, float]] = {}
    best_name = ""
    best_f1 = -1.0
    best_model = None

    for name, model in candidates.items():
        cv_scores = cross_val_score(model, X_train, y_train, cv=cv, scoring="f1")
        model.fit(X_train, y_train)
        preds = model.predict(X_test)
        probs = model.predict_proba(X_test)[:, 1]
        metrics = {
            "cv_f1_mean": round(float(cv_scores.mean()), 4),
            "cv_f1_std": round(float(cv_scores.std()), 4),
            "test_precision": round(float(precision_score(y_test, preds)), 4),
            "test_recall": round(float(recall_score(y_test, preds)), 4),
            "test_f1": round(float(f1_score(y_test, preds)), 4),
            "test_roc_auc": round(float(roc_auc_score(y_test, probs)), 4),
        }
        comparison[name] = metrics
        if metrics["cv_f1_mean"] > best_f1:
            best_f1 = metrics["cv_f1_mean"]
            best_name = name
            best_model = model

    artifact = {
        "model_name": best_name,
        "feature_names": FEATURE_NAMES,
        "model": best_model,
        "dataset_note": "synthetic_seed_dataset_v1 (1200 samples, 3% label noise)",
    }
    joblib.dump(artifact, MODEL_PATH)

    summary = {
        "selected_model": best_name,
        "feature_count": len(FEATURE_NAMES),
        "dataset_samples": int(len(y)),
        "positive_rate": round(float(y.mean()), 4),
        "dataset_note": artifact["dataset_note"],
        "models": comparison,
    }
    METRICS_PATH.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


if __name__ == "__main__":
    report = train_and_evaluate()
    print(json.dumps(report, indent=2))
