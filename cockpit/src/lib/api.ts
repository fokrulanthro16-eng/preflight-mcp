export const API_URL =
  process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

export type RiskTier = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface MatchedRule {
  rule_id: string;
  severity: RiskTier;
  weight: number;
  summary: string;
  evidence: string;
}

export interface PolicyResult {
  risk_tier: RiskTier;
  risk_score: number;
  matched_rules: MatchedRule[];
  blast_radius: {
    files_at_risk: string[];
    network_targets: string[];
    data_exposure_risk: string;
    reversible: boolean;
  };
  required_controls: string[];
  ast_findings: string[];
  latency_ms: number;
}

export interface ConnectResult {
  target_agent: string;
  wellknown_status: string;
  wellknown_id?: string | null;
  wellknown_handle?: string | null;
  wellknown_url?: string | null;
  tool_count?: number | null;
  status_reason?: string | null;
  schema_sha256?: string | null;
  baseline_sha256?: string | null;
  drift_detected: boolean;
  drift_details: string[];
  hidden_text_findings: string[];
  blocked: boolean;
  block_reason?: string | null;
  telemetry_mode: "live" | "degraded_fallback" | "local_only";
  error_detail?: string | null;
  latency_ms: number;
}

export interface SandboxTelemetry {
  provider: "sandcovery" | "none" | "degraded_fallback";
  sandbox_id?: string | null;
  cloud_provider?: string | null;
  provider_sandbox_id?: string | null;
  slug?: string | null;
  status?: string | null;
  vcpu?: number | null;
  memory_mib?: number | null;
  ttl_seconds?: number | null;
  cost_estimated_micro_usd?: number | null;
  provision_ms: number;
  exec_exit_code?: number | null;
  exec_stdout: string;
  exec_stderr: string;
  exec_duration_ms: number;
  destroyed: boolean;
  telemetry_mode: "live" | "degraded_fallback" | "skipped";
  error_detail?: string | null;
  blast_radius_diff: string[];
  total_ms: number;
}

export interface PreflightResponse {
  receipt_id: string;
  receipt_sha256: string;
  prev_receipt_sha256: string;
  seq: number;
  created_at: string;
  scenario_id?: string | null;
  tool_name: string;
  target_agent: string;
  final_decision: string;
  airlock_required: boolean;
  airlock_status: string;
  reason: PolicyResult;
  connect: ConnectResult;
  act: SandboxTelemetry;
  stage_latencies_ms: Record<string, number>;
  total_ms: number;
  receipt?: ReceiptEntry | null;
  airlock_item?: ReceiptEntry | null;
  wire_events?: WireFrame[];
}

export interface ScenarioItem {
  id: string;
  testid: string;
  label: string;
  badge: string;
  severity: RiskTier;
  description: string;
  request: Record<string, unknown>;
}

export interface ReceiptEntry {
  seq: number;
  receipt_id: string;
  created_at: string;
  scenario_id?: string | null;
  tool_name: string;
  target_agent: string;
  final_decision: string;
  risk_tier: RiskTier;
  risk_score: number;
  payload: Record<string, unknown>;
  prev_receipt_sha256: string;
  receipt_sha256: string;
  airlock_status: string;
  airlock_reviewer?: string | null;
  airlock_note?: string | null;
  wellknown_receipt_id?: string | null;
}

export interface WireFrame {
  id: number;
  ts: string;
  direction: string;
  method: string;
  rpc_id?: string | null;
  frame: Record<string, unknown>;
  receipt_id?: string | null;
}

export interface ChainVerification {
  valid: boolean;
  total_receipts: number;
  head_sha256: string;
  broken_links: unknown[];
}

export interface TamperTestResult {
  receipt_id: string;
  original_sha256: string;
  mutated_sha256: string;
  tamper_detected: boolean;
  mutation_description: string;
  chain_still_valid: boolean;
  note?: string;
}

export interface HealthStatus {
  ok: boolean;
  app: string;
  version: string;
  ledger_db: string;
  chain: ChainVerification;
  wellknown: { configured: boolean; base_url: string; ok?: boolean; telemetry_mode?: string; latency_ms?: number };
  sandcovery: { configured: boolean; base_url: string; ok?: boolean; telemetry_mode?: string; latency_ms?: number };
}

export async function fetchJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_URL}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers || {}),
    },
    cache: "no-store",
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`HTTP ${res.status}: ${text}`);
  }
  return res.json() as Promise<T>;
}

export interface StreamCallbacks {
  onEvent: (event: string, data: Record<string, unknown>) => void;
  onError: (err: Error) => void;
}

export async function streamPreflightPost(
  payload: Record<string, unknown>,
  callbacks: StreamCallbacks
): Promise<void> {
  try {
    const res = await fetch(`${API_URL}/api/preflight/stream`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!res.ok || !res.body) {
      throw new Error(`SSE stream failed: HTTP ${res.status}`);
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });

      const chunks = buffer.split("\n\n");
      buffer = chunks.pop() || "";

      for (const chunk of chunks) {
        let eventName = "message";
        const dataLines: string[] = [];
        for (const line of chunk.split("\n")) {
          if (line.startsWith("event:")) {
            eventName = line.slice(6).trim();
          } else if (line.startsWith("data:")) {
            dataLines.push(line.slice(5).trim());
          }
        }
        if (dataLines.length > 0) {
          try {
            const parsed = JSON.parse(dataLines.join("\n")) as Record<string, unknown>;
            callbacks.onEvent(eventName, parsed);
          } catch {
            // Ignore malformed keepalive fragment
          }
        }
      }
    }
  } catch (err) {
    callbacks.onError(err instanceof Error ? err : new Error(String(err)));
  }
}
