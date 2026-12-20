"""CLI entry point for rexss hybrid (deterministic + ML + LangGraph agent) XSS scanner."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from dotenv import load_dotenv

_BASE = str(Path(__file__).resolve().parent)
if _BASE not in sys.path:
    sys.path.insert(0, _BASE)

from workflow import ScanPipeline


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="rexss — Hybrid deterministic + ML + LangGraph agentic XSS auditor"
    )
    parser.add_argument(
        "url",
        nargs="?",
        default="https://xss-game.appspot.com/level1/frame?query=hey",
        help="Target URL to audit",
    )
    parser.add_argument("--allow-private", action="store_true", help="Allow private/loopback targets (local testing only)")
    parser.add_argument("--allow-probe", action="store_true", help="Allow benign canary reflection probing")
    parser.add_argument("--deterministic-only", action="store_true", help="Skip LLM synthesis step")
    parser.add_argument("--no-cache", action="store_true", help="Bypass scan cache")
    parser.add_argument("--json", action="store_true", help="Print raw JSON report only")
    return parser.parse_args(argv)


async def _run_cli(args: argparse.Namespace) -> int:
    load_dotenv()
    pipeline = ScanPipeline()
    result = await pipeline.run(
        args.url,
        allow_private_ips=True if args.allow_private else None,
        allow_active_probe=True if args.allow_probe else None,
        deterministic_only=args.deterministic_only,
        use_cache=not args.no_cache,
    )

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Scan ID:    {result['scan_id']}")
        print(f"Target:     {result['target_url']}")
        print(f"Status:     {result['status']}")
        print(f"Vuln Found: {result['vulnerability_found']}")
        print(f"Model:      {result['model_used']}")
        print(f"CSP Score:  {result.get('csp_strength_score', 0)}/100")
        print(f"Latency:    {result['latency_ms']} ms (cached={result['cached']})")
        audit = result.get("guardrail_audit", {})
        print(
            f"Guardrails: submitted={audit.get('findings_submitted', 0)} "
            f"verified={audit.get('findings_verified', 0)} "
            f"rejected={audit.get('findings_rejected', 0)} "
            f"prompt_injection={audit.get('prompt_injection_detected', False)}"
        )
        print(json.dumps(result.get("findings", []), indent=2))

    return 0 if result["status"] == "completed" else 1


def main() -> None:
    args = parse_args()
    raise SystemExit(asyncio.run(_run_cli(args)))


if __name__ == "__main__":
    main()
