export interface InputField {
  id: string | null;
  name: string | null;
  type: string | null;
}

export interface Finding {
  page: string;
  input_field: InputField;
  vulnerability_type: string;
  context: string;
  unescaped_chars: string[];
  payload: string;
  evidence: string;
  confidence: "low" | "medium" | "high";
  ml_risk_score: number;
  verified_deterministically: boolean;
  source: string;
}

export interface SurfaceCandidate {
  surface_type: string;
  method: string;
  action_url: string;
  param_name: string;
  input_id: string | null;
  input_type: string | null;
  ml_risk_score: number;
  ml_risk_tier: "low" | "medium" | "high";
  ml_reasons: string[];
}

export interface GuardrailAudit {
  ssrf_blocked: boolean;
  prompt_injection_detected: boolean;
  prompt_injection_signals: string[];
  findings_submitted: number;
  findings_verified: number;
  findings_rejected: number;
  findings_downgraded: number;
  notes: string[];
}

export interface ScanResult {
  scan_id: string;
  target_url: string;
  status: "completed" | "blocked" | "failed";
  vulnerability_found: boolean;
  findings: Finding[];
  surfaces_analyzed: SurfaceCandidate[];
  csp_strength_score: number;
  inline_script_sinks: string[];
  guardrail_audit: GuardrailAudit;
  model_used: string;
  cached: boolean;
  latency_ms: number;
  error: string | null;
  created_at: string;
}

export interface ScanRequest {
  url: string;
  allow_active_probe?: boolean;
  deterministic_only?: boolean;
  use_cache?: boolean;
}

export interface HealthResponse {
  status: string;
  langgraph_enabled: boolean;
  db_backend: string;
  cache_backend: string;
  ml_model_loaded: boolean;
  ml_model_name: string;
  mcp_binary_exists: boolean;
}

export class RexssClient {
  constructor(private readonly baseUrl: string = "http://127.0.0.1:8000") {}

  async health(): Promise<HealthResponse> {
    const res = await fetch(`${this.baseUrl}/health`);
    if (!res.ok) throw new Error(`health check failed: HTTP ${res.status}`);
    return (await res.json()) as HealthResponse;
  }

  async runScan(payload: ScanRequest): Promise<ScanResult> {
    const res = await fetch(`${this.baseUrl}/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = (await res.json()) as ScanResult;
    if (!res.ok && res.status !== 403) {
      throw new Error(data.error ?? `scan failed: HTTP ${res.status}`);
    }
    return data;
  }

  async listScans(limit = 20): Promise<ScanResult[]> {
    const res = await fetch(`${this.baseUrl}/scans?limit=${encodeURIComponent(limit)}`);
    if (!res.ok) throw new Error(`list scans failed: HTTP ${res.status}`);
    const data = (await res.json()) as { scans: ScanResult[] };
    return data.scans;
  }
}
