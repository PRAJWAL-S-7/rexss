import { RexssClient } from "./api.js";

function mustEl<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing element #${id}`);
  return el as T;
}

function escapeHtml(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

const apiInput = mustEl<HTMLInputElement>("api-url");
const targetInput = mustEl<HTMLInputElement>("target-url");
const probeToggle = mustEl<HTMLInputElement>("allow-probe");
const detToggle = mustEl<HTMLInputElement>("det-only");
const form = mustEl<HTMLFormElement>("scan-form");
const statusBadge = mustEl<HTMLSpanElement>("status-badge");
const output = mustEl<HTMLDivElement>("result");
const historyList = mustEl<HTMLUListElement>("history");

// Use local API port when previewing locally via http.server; use same-origin /api on Vercel.
const isLocalStatic =
  (window.location.hostname === "127.0.0.1" || window.location.hostname === "localhost") &&
  window.location.port === "5173";
apiInput.value = isLocalStatic ? "http://127.0.0.1:8000" : "/api";

function getClient(): RexssClient {
  return new RexssClient(apiInput.value.trim().replace(/\/$/, ""));
}

async function refreshHealth(): Promise<void> {
  try {
    const h = await getClient().health();
    statusBadge.textContent = `API OK · ${h.db_backend} / ${h.cache_backend} · ML: ${h.ml_model_name}`;
    statusBadge.className = "badge ok";
  } catch {
    statusBadge.textContent = "API unreachable";
    statusBadge.className = "badge err";
  }
}

async function refreshHistory(): Promise<void> {
  try {
    const scans = await getClient().listScans(10);
    if (scans.length === 0) {
      historyList.innerHTML = `<li class="muted">No scans yet.</li>`;
      return;
    }
    historyList.innerHTML = scans
      .map(
        (s) => `
      <li>
        <span class="pill ${s.status === "blocked" ? "warn" : s.vulnerability_found ? "vuln" : "safe"}">
          ${s.status === "blocked" ? "BLOCKED" : s.vulnerability_found ? "FINDING" : "CLEAN"}
        </span>
        <strong>${escapeHtml(s.target_url)}</strong>
        <span class="muted">${s.latency_ms.toFixed(0)} ms · CSP ${s.csp_strength_score}/100</span>
      </li>`
      )
      .join("");
  } catch {
    historyList.innerHTML = `<li class="muted">Start the API server to view scan history.</li>`;
  }
}

document.querySelectorAll<HTMLButtonElement>("[data-demo-url]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const demoUrl = btn.getAttribute("data-demo-url");
    if (!demoUrl) return;
    targetInput.value = demoUrl;
    form.requestSubmit();
  });
});

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  const url = targetInput.value.trim();
  if (!url) return;
  output.innerHTML = `<p class="muted">Running deterministic + ML + agent scan…</p>`;
  try {
    const result = await getClient().runScan({
      url,
      allow_active_probe: probeToggle.checked,
      deterministic_only: detToggle.checked,
    });
    const findingsHtml =
      result.findings.length === 0
        ? `<p class="${result.status === "blocked" ? "muted" : "safe-text"}">${
            result.status === "blocked" ? "Request blocked before fetch by guardrails." : "No verified XSS findings."
          }</p>`
        : result.findings
            .map(
              (f) => `
          <div class="finding">
            <div class="finding-head">
              <strong>${escapeHtml(f.vulnerability_type)}</strong>
              <span class="pill vuln">${escapeHtml(f.confidence.toUpperCase())}</span>
              <span class="muted">ML ${(f.ml_risk_score * 100).toFixed(1)}%</span>
            </div>
            <div>Param: <code>${escapeHtml(f.input_field.name ?? "n/a")}</code> · Context: <code>${escapeHtml(f.context)}</code></div>
            <div class="muted">${escapeHtml(f.evidence)}</div>
          </div>`
            )
            .join("");

    output.innerHTML = `
      <div class="summary-grid">
        <div><span class="label">Status</span><strong>${escapeHtml(result.status)}</strong></div>
        <div><span class="label">CSP Score</span><strong>${result.csp_strength_score}/100</strong></div>
        <div><span class="label">Latency</span><strong>${result.latency_ms.toFixed(1)} ms</strong></div>
        <div><span class="label">Model</span><strong style="font-size:0.8rem;">${escapeHtml(result.model_used)}</strong></div>
      </div>
      ${result.error ? `<p class="err-text">${escapeHtml(result.error)}</p>` : ""}
      ${findingsHtml}
    `;
    await refreshHistory();
  } catch (err) {
    output.innerHTML = `<p class="err-text">${escapeHtml(err instanceof Error ? err.message : String(err))}</p>`;
  }
});

void refreshHealth();
void refreshHistory();
