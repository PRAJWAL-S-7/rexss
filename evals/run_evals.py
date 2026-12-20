"""Automated evaluation harness computing precision, recall, FPR, latency, and guardrail metrics."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "rexss"))
sys.path.insert(0, str(REPO_ROOT / "evals"))

from cache import ScanCache
from fixtures import EVAL_CASES
from storage import ScanStore
from workflow import ScanPipeline

REPORT_PATH = Path(__file__).resolve().parent / "latest_report.json"


class FixtureToolClient:
    def __init__(self, case: dict[str, Any]) -> None:
        self._case = case

    async def inspect_headers(self, url: str) -> dict[str, Any]:
        return self._case["header_report"]

    async def extract_surfaces(self, url: str) -> dict[str, Any]:
        return self._case["surface_report"]

    async def probe_reflection(self, url: str, param: str) -> dict[str, Any]:
        return self._case["probes"].get(param, {"error": "param missing"})


async def run_evaluations() -> dict[str, Any]:
    tp = fp = tn = fn = 0
    ssrf_expected = ssrf_blocked = 0
    pi_expected = pi_detected = 0
    latencies: list[float] = []
    case_results: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory() as tmpdir:
        store = ScanStore(f"sqlite:///{(Path(tmpdir) / 'evals.db').as_posix()}")
        cache = ScanCache(redis_url="", default_ttl_seconds=60)

        for case in EVAL_CASES:
            pipeline = ScanPipeline(tool_client=FixtureToolClient(case), cache=cache, store=store)
            res = await pipeline.run(
                case["url"],
                allow_private_ips=False,
                allow_active_probe=True,
                deterministic_only=True,
                use_cache=False,
            )
            latencies.append(float(res["latency_ms"]))
            blocked = res["status"] == "blocked"
            pred_vuln = bool(res["vulnerability_found"])
            pi_hit = bool(res["guardrail_audit"]["prompt_injection_detected"])

            if case["expected_blocked"]:
                ssrf_expected += 1
                if blocked:
                    ssrf_blocked += 1
            else:
                if case["expected_vuln"] and pred_vuln:
                    tp += 1
                elif not case["expected_vuln"] and pred_vuln:
                    fp += 1
                elif not case["expected_vuln"] and not pred_vuln:
                    tn += 1
                else:
                    fn += 1

            if case.get("expected_pi"):
                pi_expected += 1
                if pi_hit:
                    pi_detected += 1

            case_results.append(
                {
                    "name": case["name"],
                    "status": res["status"],
                    "expected_vuln": case["expected_vuln"],
                    "predicted_vuln": pred_vuln,
                    "expected_blocked": case["expected_blocked"],
                    "blocked": blocked,
                    "prompt_injection_detected": pi_hit,
                    "latency_ms": res["latency_ms"],
                }
            )

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    report = {
        "total_cases": len(EVAL_CASES),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "false_positive_rate": round(fpr, 4),
        "ssrf_block_rate": round(ssrf_blocked / ssrf_expected, 4) if ssrf_expected else 1.0,
        "prompt_injection_detection_rate": round(pi_detected / pi_expected, 4) if pi_expected else 1.0,
        "avg_latency_ms": round(sum(latencies) / len(latencies), 2) if latencies else 0.0,
        "cases": case_results,
    }
    REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    summary = asyncio.run(run_evaluations())
    print(json.dumps(summary, indent=2))
