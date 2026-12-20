import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ml.features import FEATURE_NAMES, extract_feature_vector
from ml.scorer import RiskScorer


def test_feature_vector_length_matches_schema():
    vec = extract_feature_vector({"param_name": "q", "surface_type": "query_param", "method": "GET"})
    assert len(vec) == len(FEATURE_NAMES)


def test_ml_scorer_ranks_unescaped_reflection_above_escaped():
    scorer = RiskScorer()
    assert scorer.loaded is True

    high = scorer.score(
        {"param_name": "q", "surface_type": "query_param", "method": "GET", "input_type": "text"},
        csp_strength_score=0,
        csp_blocks_inline=False,
        probe={
            "reflected": True,
            "context": "html_text",
            "unescaped_chars": ["<", ">", '"', "'"],
            "content_type": "text/html",
            "csp_strength_score": 0,
            "csp_blocks_inline": False,
        },
    )
    low = scorer.score(
        {"param_name": "theme", "surface_type": "query_param", "method": "GET", "input_type": "text"},
        csp_strength_score=95,
        csp_blocks_inline=True,
        probe={
            "reflected": True,
            "context": "html_text",
            "unescaped_chars": [],
            "content_type": "text/html",
            "csp_strength_score": 95,
            "csp_blocks_inline": True,
        },
    )
    assert high["risk_probability"] > low["risk_probability"]
    assert high["tier"] == "high"
    assert low["tier"] == "low"
