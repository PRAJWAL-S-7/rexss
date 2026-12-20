import os
import platform
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = BASE_DIR.parent

MODEL_NAME = os.getenv("MODEL_NAME", "google_genai:gemini-3.5-flash-lite")
LLM_PROVIDER = os.getenv("LLM_PROVIDER", "")

MAX_AGENT_STEPS = int(os.getenv("MAX_AGENT_STEPS", "6"))
MAX_PROBE_CANDIDATES = int(os.getenv("MAX_PROBE_CANDIDATES", "8"))
SCAN_TIMEOUT_SECONDS = int(os.getenv("SCAN_TIMEOUT_SECONDS", "60"))

ALLOW_PRIVATE_IPS = os.getenv("REXSS_ALLOW_PRIVATE_IPS", "false").lower() in ("1", "true", "yes", "on")
ALLOW_ACTIVE_PROBE = os.getenv("REXSS_ALLOW_ACTIVE_PROBE", "false").lower() in ("1", "true", "yes", "on")
ALLOWED_HOSTS = [
    h.strip().lower()
    for h in os.getenv("REXSS_ALLOWED_HOSTS", "").split(",")
    if h.strip()
]

_DEFAULT_SQLITE = os.getenv("REXSS_DEFAULT_SQLITE_PATH") or (BASE_DIR / "data" / "scans.db").as_posix()
DATABASE_URL = (
    os.getenv("DATABASE_URL")
    or os.getenv("DATABASE_URL_POOLED")
    or os.getenv("POSTGRES_URL")
    or f"sqlite:///{_DEFAULT_SQLITE}"
)
REDIS_URL = os.getenv("REDIS_URL", "")
CACHE_TTL_SECONDS = int(os.getenv("CACHE_TTL_SECONDS", "300"))

CORS_ALLOWED_ORIGINS = [
    o.strip()
    for o in os.getenv("CORS_ALLOWED_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",")
    if o.strip()
]


def resolve_mcp_binary() -> str:
    """Resolve the Go MCP server binary path in an OS-aware, configurable way."""
    env_override = os.getenv("REXSS_MCP_BINARY", "").strip()
    if env_override:
        return env_override

    exe_name = "mcpserver.exe" if platform.system() == "Windows" else "mcpserver"
    candidates = [
        REPO_ROOT / "rexss-mcp" / exe_name,
        REPO_ROOT / "rexss-mcp" / "bin" / exe_name,
        Path("/usr/local/bin") / exe_name,
    ]
    for path in candidates:
        if path.exists():
            return str(path)
    return str(candidates[0])
