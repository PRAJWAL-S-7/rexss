# rexss — Guarded Hybrid XSS Auditor

`rexss` is a defensive Cross-Site Scripting (XSS) auditing system built around **three cooperating paradigms**:

1. **Deterministic systems (Go MCP server + Python guardrails):** SSRF-safe HTTP client, DNS-rebind protection, redirect/body caps, per-host rate limiting, URL caching, CSP weakness scoring, HTML form/DOM-sink parsing, benign canary reflection checking, and a strict post-LLM finding verification gate.
2. **Predictive ML (scikit-learn):** A reproducible classifier trained to score injection surfaces from deterministic features (parameter patterns, reflection context, character escaping, CSP posture, DOM sinks) so high-risk candidates are prioritized and confidence scores are calibrated.
3. **Agentic orchestration (LangGraph + MCP):** A bounded `StateGraph` workflow synthesizing evidence from the hardened Go MCP tools with prompt-injection framing, Pydantic schema validation, optional LangFuse tracing, PostgreSQL/SQLite persistence, and Redis/in-memory caching.

> **Ethical & Authorized Use Only:** Only run `rexss` against applications you own or have explicit permission to test. Active benign canary probing (`probe_reflection`) is **disabled by default** and requires an explicit host allowlist (`REXSS_ALLOWED_HOSTS`) or `REXSS_ALLOW_ACTIVE_PROBE=true`. No weaponized exploit payloads are ever generated or sent.

---

## Architecture

```mermaid
flowchart LR
    UI["TypeScript Dashboard / CLI (web/)"] --> API["Starlette Async API (rexss/api.py)"]
    CLI["Python CLI (rexss/main.py)"] --> WF["LangGraph StateGraph (rexss/workflow.py)"]
    API --> WF

    subgraph Pipeline["3-Paradigm Audit Pipeline"]
        V["1. Validate Target & SSRF Guard"] --> C{"Cache Hit?"}
        C -- "Yes" --> P["Persist & Return"]
        C -- "No" --> R["2. Go MCP Recon & Surface Parse"]
        R --> ML["3. scikit-learn Risk Triage"]
        ML --> PR["4. Benign Canary Reflection Probe"]
        PR --> AG["5. Bounded LLM Synthesis (Untrusted Framing)"]
        AG --> VG["6. Deterministic Verification Gate + Pydantic"]
        VG --> P
    end

    WF --> V
    R <--> MCP["Go MCP Server (rexss-mcp/)"]
    PR <--> MCP
    P --> DB["PostgreSQL (SQLite fallback)"]
    P --> RD["Redis Cache (Memory fallback)"]
    AG -. "Optional tracing" .-> LF["LangFuse"]
```

---

## Key Components

| Path | Responsibility |
| --- | --- |
| `rexss-mcp/rtools/guardrails.go` | SSRF blocklist (RFC1918, loopback, link-local, `169.254.169.254`, DNS-rebind dial check), redirect cap, body cap, cookie redaction, rate limiter, TTL cache |
| `rexss-mcp/rtools/headers.go` | `inspect_headers` tool with deterministic CSP strength scoring (0–100) and cookie flag audit |
| `rexss-mcp/rtools/surfaces.go` | `extract_surfaces` tool parsing forms, inputs, query params, scripts, DOM sinks, and prompt-injection signals |
| `rexss-mcp/rtools/probe.go` | `probe_reflection` tool sending benign markers on allowlisted hosts to classify reflection context and escaping |
| `rexss/ml/` | Feature extractor, reproducible training pipeline (`train.py`), saved model (`risk_model.joblib`), metrics (`model_metrics.json`), and runtime scorer |
| `rexss/guardrails.py` | Defense-in-depth SSRF validation, `<untrusted_data>` prompt-injection framing, and deterministic verification gate that rejects hallucinated findings |
| `rexss/workflow.py` | Explicit LangGraph workflow (with sequential fallback in minimal environments) |
| `rexss/api.py` | Async Starlette API (`/health`, `/metrics`, `/model-info`, `/scans`, `/scans/{id}`, `/scan`) |
| `rexss/storage.py` / `cache.py` | PostgreSQL + Redis backends with automatic SQLite + in-memory fallbacks for local dev |
| `rexss/observability.py` | Structured JSON logs, in-process metrics registry, optional LangFuse callback handler |
| `web/` | Strict TypeScript typed API client, dashboard UI (`index.html`), and CLI (`src/cli.ts`) |
| `evals/` | Deterministic evaluation harness measuring precision, recall, FPR, SSRF blocks, prompt-injection detection, and latency |

---

## Measured Results

### ML Surface/Reflection Risk Scorer (`rexss/ml/model_metrics.json`)
Trained via 5-fold stratified cross-validation on a seeded 1,200-sample synthetic dataset (`synthetic_seed_dataset_v1`, 3% label noise) so the pipeline is fully reproducible without fabricating real-world benchmark claims:

| Model | CV F1 (mean ± std) | Test Precision | Test Recall | Test F1 | Test ROC-AUC |
| --- | --- | --- | --- | --- | --- |
| `logistic_regression` | `0.6332 ± 0.0300` | `0.7797` | `0.4894` | `0.6013` | `0.8592` |
| **`random_forest` (selected)** | **`0.7385 ± 0.0410`** | **`0.8701`** | **`0.7128`** | **`0.7836`** | **`0.8966`** |

### Evaluation Harness (`evals/latest_report.json`)
7 deterministic fixture scenarios (vulnerable HTML text, vulnerable double-quoted attribute, properly escaped page, JSON API reflection, prompt-injection HTML hiding a real vuln, clean page, and AWS metadata SSRF target):

- **Precision:** `1.0` (`TP=3, FP=0`)
- **Recall:** `1.0` (`FN=0`)
- **False Positive Rate:** `0.0` (`TN=3`)
- **SSRF Block Rate:** `1.0`
- **Prompt-Injection Detection Rate:** `1.0`
- **Average Latency:** `21.54 ms` (fixture mode, deterministic + ML)

---

## Quickstart

### 1. Full Stack with Docker Compose (API + Go MCP + PostgreSQL + Redis)
```bash
cp .env.example .env
# Optional: set GOOGLE_API_KEY, OPENAI_API_KEY, or ANTHROPIC_API_KEY
docker compose up --build
```
Check readiness:
```bash
curl http://localhost:8000/health
```

### 2. Local Development
**Build & test the Go MCP server:**
```bash
cd rexss-mcp
go test -v ./...
go build -o mcpserver .   # use mcpserver.exe on Windows
```

**Run Python ML training, tests, evals, and CLI:**
```bash
pip install -r rexss/requirements.txt
python rexss/ml/train.py
pytest -v rexss/tests
python evals/run_evals.py
python rexss/main.py https://example.com/search?q=test --deterministic-only
```

**Run the API server:**
```bash
uvicorn rexss.api:app --reload --port 8000
```

**Build the TypeScript client/dashboard:**
```bash
cd web
npm install
npm run build
# CLI usage:
npm run cli -- https://example.com/search?q=test --deterministic
```

---

## Design Trade-offs & What Broke Along the Way

1. **Checked-in binaries aren't portable:** The original repo committed a prebuilt `rexss-mcp/mcpserver` binary and hardcoded `../rexss-mcp/mcpserver`. Removing it in favor of OS-aware resolution (`REXSS_MCP_BINARY` / `.exe` detection) plus a multi-stage Dockerfile fixed cross-platform deployment.
2. **LLMs hallucinate vulnerabilities from raw HTML:** Asking an LLM to "return valid JSON only" produced unverified claims and was vulnerable to prompt injection inside HTML comments. Moving HTML parsing, CSP analysis, and canary reflection verification into deterministic Go tools — and enforcing a Python verification gate that rejects findings lacking probe evidence — eliminates unsubstantiated findings.
3. **SSRF & DNS rebinding on outbound scanning:** Replacing bare `http.Get(url)` with a custom `DialContext` IP validator, redirect-hop validator, body cap, and per-host rate limiter closes the core SSRF vector while keeping cookie values redacted in logs/headers.
4. **Windows SQLite file-lock leak:** During local evaluation runs, Python's `with sqlite3.connect(...)` committed transactions without closing file handles, raising `WinError 32` during temp directory cleanup. Wrapping connections with `contextlib.closing(...)` fixed handle cleanup across platforms.
5. **Synthetic ML seed vs. production telemetry:** The risk classifier ships with a reproducible synthetic seed dataset (`synthetic_seed_dataset_v1`) rather than pretending to be trained on private production scans. In live use, labeled feedback from verified audits should replace the seed generator.
6. **Multi-provider portability:** `MODEL_NAME` defaults to `google_genai:gemini-3.5-flash-lite` but swaps cleanly to OpenAI or Anthropic via environment variables with lazy imports and graceful deterministic-only fallback when no API key is configured.
