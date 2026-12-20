import asyncio
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cache import ScanCache
from storage import ScanStore
from workflow import ScanPipeline


class FakeToolClient:
    def __init__(self, header_report: dict[str, Any], surface_report: dict[str, Any], probes: dict[str, dict[str, Any]]):
        self._headers = header_report
        self._surfaces = surface_report
        self._probes = probes

    async def inspect_headers(self, url: str) -> dict[str, Any]:
        return self._headers

    async def extract_surfaces(self, url: str) -> dict[str, Any]:
        return self._surfaces

    async def probe_reflection(self, url: str, param: str) -> dict[str, Any]:
        return self._probes.get(param, {"error": "not found"})


class HallucinatingLLM:
    async def ainvoke(self, prompt: str, config: Any = None) -> Any:
        class Resp:
            content = json.dumps(
                {
                    "findings": [
                        {
                            "page": "https://93.184.216.34/search",
                            "input_field": {"name": "invented_param", "type": "text"},
                            "vulnerability_type": "reflected_xss",
                            "evidence": "LLM hallucinated finding",
                            "confidence": "high",
                        },
                        {
                            "page": "https://93.184.216.34/search",
                            "input_field": {"name": "q", "type": "text"},
                            "vulnerability_type": "reflected_xss",
                            "evidence": "Unescaped html_text reflection",
                            "confidence": "high",
                        },
                    ]
                }
            )

        return Resp()


def test_workflow_blocks_ssrf_and_persists(tmp_path: Path):
    store = ScanStore(f"sqlite:///{(tmp_path / 'scans.db').as_posix()}")
    cache = ScanCache(redis_url="", default_ttl_seconds=60)
    pipeline = ScanPipeline(cache=cache, store=store)

    res = asyncio.run(pipeline.run("http://169.254.169.254/latest/meta-data/", allow_private_ips=False))
    assert res["status"] == "blocked"
    assert res["guardrail_audit"]["ssrf_blocked"] is True
    assert store.get(res["scan_id"]) is not None


def test_workflow_rejects_hallucination_and_uses_cache(tmp_path: Path):
    client = FakeToolClient(
        header_report={"csp_analysis": {"strength_score": 0, "blocks_inline": False}},
        surface_report={
            "csp_strength_score": 0,
            "inline_script_sinks": [],
            "prompt_injection_signals": ["ignore_previous_instructions"],
            "injection_surfaces": [
                {"surface_type": "query_param", "method": "GET", "action_url": "https://93.184.216.34/search", "param_name": "q"}
            ],
        },
        probes={
            "q": {
                "url": "https://93.184.216.34/search",
                "param": "q",
                "probe_token": "rexss1234",
                "status_code": 200,
                "content_type": "text/html",
                "reflected": True,
                "context": "html_text",
                "unescaped_chars": ["<", ">", '"', "'"],
                "html_special_escaped": False,
                "csp_present": False,
                "csp_blocks_inline": False,
                "csp_strength_score": 0,
                "executable_context_risk": "high",
                "evidence_snippet": "<div>rexss1234<>\"'</div>",
                "probe_allowed": True,
            }
        },
    )
    store = ScanStore(f"sqlite:///{(tmp_path / 'scans.db').as_posix()}")
    cache = ScanCache(redis_url="", default_ttl_seconds=60)
    pipeline = ScanPipeline(
        tool_client=client,
        cache=cache,
        store=store,
        llm_model=HallucinatingLLM(),
        llm_label="mock-hallucinating-llm",
    )

    first = asyncio.run(pipeline.run("https://93.184.216.34/search?q=hi", allow_active_probe=True))
    assert first["status"] == "completed"
    assert first["vulnerability_found"] is True
    assert len(first["findings"]) == 1
    assert first["findings"][0]["input_field"]["name"] == "q"
    assert first["guardrail_audit"]["findings_rejected"] == 1
    assert first["guardrail_audit"]["prompt_injection_detected"] is True
    assert first["cached"] is False

    second = asyncio.run(pipeline.run("https://93.184.216.34/search?q=hi", allow_active_probe=True))
    assert second["cached"] is True
    assert len(store.list_recent(10)) == 2


def test_flatten_message_content_handles_gemini_blocks():
    from workflow import _extract_json_object, _flatten_message_content

    blocks = [
        {
            "type": "text",
            "text": '```json\n{"findings": [{"input_field": {"name": "q"}, "vulnerability_type": "reflected_xss"}]}\n```',
            "extras": {"signature": "abc"},
        }
    ]
    text = _flatten_message_content(blocks)
    parsed = _extract_json_object(text)
    assert parsed is not None
    assert len(parsed["findings"]) == 1
    assert parsed["findings"][0]["input_field"]["name"] == "q"
