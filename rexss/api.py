"""Production Starlette async API for rexss."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

# Ensure local imports work whether invoked as `uvicorn api:app` or `uvicorn rexss.api:app`.
_BASE = str(Path(__file__).resolve().parent)
if _BASE not in sys.path:
    sys.path.insert(0, _BASE)

from dotenv import load_dotenv

load_dotenv()

from globals.consts import CORS_ALLOWED_ORIGINS, resolve_mcp_binary
from observability import METRICS
from schemas import ScanRequest
from workflow import LANGGRAPH_AVAILABLE, ScanPipeline

PIPELINE = ScanPipeline()


async def health(request: Request) -> JSONResponse:
    mcp_bin = resolve_mcp_binary()
    return JSONResponse(
        {
            "status": "ok",
            "langgraph_enabled": LANGGRAPH_AVAILABLE,
            "db_backend": PIPELINE.store.backend,
            "cache_backend": PIPELINE.cache.backend,
            "cache_healthy": PIPELINE.cache.ping(),
            "ml_model_loaded": PIPELINE.risk_scorer.loaded,
            "ml_model_name": PIPELINE.risk_scorer.model_name,
            "mcp_binary_path": mcp_bin,
            "mcp_binary_exists": os.path.exists(mcp_bin),
        }
    )


async def metrics(request: Request) -> JSONResponse:
    return JSONResponse(METRICS.snapshot())


async def model_info(request: Request) -> JSONResponse:
    return JSONResponse(PIPELINE.risk_scorer.get_model_info())


async def list_scans(request: Request) -> JSONResponse:
    limit_raw = request.query_params.get("limit", "25")
    try:
        limit = int(limit_raw)
    except ValueError:
        limit = 25
    scans = PIPELINE.store.list_recent(limit=limit)
    return JSONResponse({"scans": scans, "count": len(scans)})


async def get_scan(request: Request) -> JSONResponse:
    scan_id = request.path_params["scan_id"]
    record = PIPELINE.store.get(scan_id)
    if record is None:
        return JSONResponse({"error": "scan not found"}, status_code=404)
    return JSONResponse(record)


async def create_scan(request: Request) -> JSONResponse:
    try:
        body = await request.json()
        req = ScanRequest.model_validate(body)
    except Exception as exc:
        return JSONResponse({"error": f"invalid request payload: {exc}"}, status_code=400)

    result = await PIPELINE.run(
        req.url,
        allow_active_probe=req.allow_active_probe,
        deterministic_only=req.deterministic_only,
        use_cache=req.use_cache,
    )
    status_code = 403 if result.get("status") == "blocked" else 200
    return JSONResponse(result, status_code=status_code)


routes = [
    Route("/health", health, methods=["GET"]),
    Route("/metrics", metrics, methods=["GET"]),
    Route("/model-info", model_info, methods=["GET"]),
    Route("/scans", list_scans, methods=["GET"]),
    Route("/scans/{scan_id}", get_scan, methods=["GET"]),
    Route("/scan", create_scan, methods=["POST"]),
]

middleware = [
    Middleware(
        CORSMiddleware,
        allow_origins=CORS_ALLOWED_ORIGINS,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["*"],
    )
]

app = Starlette(debug=False, routes=routes, middleware=middleware)
