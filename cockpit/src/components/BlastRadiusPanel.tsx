"use client";

import React, { useState } from "react";
import { Terminal, ShieldAlert, Box, Code2, Globe, Check, X, ExternalLink } from "lucide-react";
import { PreflightResponse, WireFrame } from "@/lib/api";

interface BlastRadiusPanelProps {
  activeResult: PreflightResponse | null;
  wireFrames: WireFrame[];
}

function executionModeLabel(res: PreflightResponse): { label: string; tone: string } {
  if (res.act.provider === "sandcovery") {
    return { label: "sandcovery_cloud_vm", tone: "text-[#09090B]" };
  }
  if (res.connect.blocked) {
    return { label: "blocked_pre_act", tone: "text-red-700" };
  }
  if (res.airlock_required) {
    return { label: "frozen_airlock", tone: "text-amber-800" };
  }
  if (res.act.telemetry_mode === "degraded_fallback") {
    return { label: "degraded_fallback", tone: "text-amber-800" };
  }
  return { label: "policy_allow_fastpath", tone: "text-emerald-700" };
}

export function BlastRadiusPanel({ activeResult, wireFrames }: BlastRadiusPanelProps) {
  const [showWire, setShowWire] = useState(false);

  const previewFrames = activeResult
    ? wireFrames.filter((wf) => wf.receipt_id === activeResult.receipt_id).slice(0, 2)
    : wireFrames.slice(0, 2);

  const effectivePreview = previewFrames.length > 0 ? previewFrames : wireFrames.slice(0, 2);

  const policyChecks = activeResult
    ? [
        {
          name: "Python AST",
          hit: activeResult.reason.matched_rules.some((r) => r.rule_id.startsWith("RULE_AST")),
        },
        {
          name: "Shell Guard",
          hit: activeResult.reason.matched_rules.some((r) =>
            ["RULE_FS_DESTRUCTIVE", "RULE_RCE_PIPE", "RULE_PRIV_ESC", "RULE_WORKSPACE_MUTATION"].includes(r.rule_id)
          ),
        },
        {
          name: "SQL Guard",
          hit: activeResult.reason.matched_rules.some((r) => r.rule_id.startsWith("RULE_SQL")),
        },
        {
          name: "Secret Exfil",
          hit: activeResult.reason.matched_rules.some((r) =>
            ["RULE_SECRET_EXFIL", "RULE_SENSITIVE_PATH_ACCESS", "RULE_NETWORK_EGRESS"].includes(r.rule_id)
          ),
        },
        {
          name: "Surface Drift",
          hit: activeResult.connect.drift_detected,
        },
      ]
    : [];

  return (
    <div className="flex min-w-0 flex-col rounded-md border border-[#E4E4E7] bg-white p-2.5">
      <div className="mb-1.5 flex min-w-0 items-center justify-between gap-2">
        <div className="flex items-center gap-1.5">
          {showWire ? (
            <Code2 className="h-3.5 w-3.5 text-[#52525B]" />
          ) : (
            <ShieldAlert className="h-3.5 w-3.5 text-[#52525B]" />
          )}
          <span className="text-xs font-semibold tracking-[-0.015em] text-[#09090B]">
            {showWire ? "JSON-RPC 2.0 MCP Wire Inspector" : "Inspection Breakdown & Sandbox Diff"}
          </span>
        </div>

        <button
          type="button"
          data-testid="wire-inspector-toggle"
          onClick={() => setShowWire((v) => !v)}
          className={`rounded-md border px-2.5 py-1 text-[11px] font-medium transition ${
            showWire
              ? "border-[#09090B] bg-[#09090B] text-white"
              : "border-[#E4E4E7] bg-white text-[#52525B] hover:bg-[#F4F4F5] hover:text-[#09090B]"
          }`}
        >
          {showWire ? "View Breakdown" : `Wire Inspector (${wireFrames.length})`}
        </button>
      </div>

      {showWire ? (
        <div className="flex max-h-[275px] min-w-0 flex-col gap-2 overflow-y-auto pr-1">
          {wireFrames.length === 0 ? (
            <div className="rounded-md border border-dashed border-[#E4E4E7] bg-[#FAFAFA] p-4 text-center text-xs text-[#71717A]">
              No MCP JSON-RPC 2.0 frames captured yet. Run any scenario, Custom Playground, or{" "}
              <code className="font-mono text-[#09090B]">scripts/live_agent_attack.py</code>.
            </div>
          ) : (
            wireFrames.map((wf) => (
              <div
                key={wf.id}
                className="rounded-md border border-[#27272A] bg-[#111113] p-2 font-mono text-[11px] text-zinc-100"
              >
                <div className="mb-1 flex items-center justify-between text-[10px]">
                  <span
                    className={`rounded px-1.5 py-0.5 font-semibold ${
                      wf.direction === "inbound"
                        ? "bg-zinc-800 text-zinc-200"
                        : "bg-emerald-950 text-emerald-300"
                    }`}
                  >
                    {wf.direction.toUpperCase()} · {wf.method}
                  </span>
                  <span className="text-zinc-400">{wf.rpc_id || wf.ts.slice(11, 19)}</span>
                </div>
                <pre className="overflow-x-auto text-[10px] leading-relaxed text-zinc-200">
                  {JSON.stringify(wf.frame, null, 2)}
                </pre>
              </div>
            ))
          )}
        </div>
      ) : !activeResult ? (
        <div className="flex h-[250px] flex-col items-center justify-center rounded-md border border-dashed border-[#E4E4E7] bg-[#FAFAFA] p-4 text-center">
          <Terminal className="mb-2 h-5 w-5 text-[#71717A]" />
          <p className="max-w-sm text-xs text-[#52525B]">
            Select a scenario or submit a custom payload to inspect AST rules, Wellknown surface fingerprints, Sandcovery VM diffs, and live JSON-RPC 2.0 frames.
          </p>
        </div>
      ) : (
        <div className="flex max-h-[275px] min-w-0 flex-col gap-1.5 overflow-y-auto pr-1">
          {/* Top 3 telemetry cells */}
          <div className="grid min-w-0 grid-cols-3 gap-1.5">
            <div className="min-w-0 rounded-md border border-[#E4E4E7] bg-[#FAFAFA] px-2.5 py-1.5">
              <div className="text-[10px] font-medium uppercase tracking-wider text-[#71717A]">
                Risk Score
              </div>
              <div className="mt-0.5 truncate font-mono text-xs font-semibold text-[#09090B]">
                {activeResult.reason.risk_score}/100{" "}
                <span className="text-[10px] text-[#52525B]">({activeResult.reason.risk_tier})</span>
              </div>
            </div>
            <div className="min-w-0 rounded-md border border-[#E4E4E7] bg-[#FAFAFA] px-2.5 py-1.5">
              <div className="text-[10px] font-medium uppercase tracking-wider text-[#71717A]">
                Reversible
              </div>
              <div className="mt-0.5 truncate font-mono text-xs font-semibold text-[#09090B]">
                {activeResult.reason.blast_radius.reversible ? "YES (ISOLATED)" : "NO (BLOCKED)"}
              </div>
            </div>
            <div className="min-w-0 rounded-md border border-[#E4E4E7] bg-[#FAFAFA] px-2.5 py-1.5">
              <div className="text-[10px] font-medium uppercase tracking-wider text-[#71717A]">
                Execution Mode
              </div>
              <div className={`mt-0.5 truncate font-mono text-[11px] font-semibold ${executionModeLabel(activeResult).tone}`}>
                {executionModeLabel(activeResult).label}
              </div>
            </div>
          </div>

          {/* Full-width Wellknown Target & Surface Fingerprint */}
          <div className="rounded-md border border-[#E4E4E7] bg-[#FAFAFA] px-2.5 py-1.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5">
                <Globe className="h-3.5 w-3.5 shrink-0 text-[#52525B]" />
                <span className="text-[10px] font-semibold uppercase tracking-wider text-[#71717A]">
                  Wellknown Status
                </span>
                <span
                  className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                    activeResult.connect.blocked
                      ? "bg-red-50 text-red-700 border-red-200"
                      : activeResult.connect.telemetry_mode === "live"
                      ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                      : "bg-amber-50 text-amber-800 border-amber-200"
                  }`}
                >
                  {activeResult.connect.wellknown_handle || activeResult.connect.target_agent} ·{" "}
                  {activeResult.connect.wellknown_status.toUpperCase()}
                  {activeResult.connect.telemetry_mode === "degraded_fallback" &&
                  activeResult.connect.wellknown_status.toUpperCase() !== "DEGRADED"
                    ? " (DEGRADED)"
                    : ""}
                </span>
              </div>
              {activeResult.connect.wellknown_url && (
                <a
                  href={activeResult.connect.wellknown_url}
                  target="_blank"
                  rel="noreferrer"
                  className="flex items-center gap-1 font-mono text-[10px] text-[#52525B] hover:text-[#09090B] hover:underline"
                >
                  <span>{activeResult.connect.wellknown_url.replace("https://", "")}</span>
                  <ExternalLink className="h-2.5 w-2.5" />
                </a>
              )}
            </div>
            <div className="mt-1 flex flex-wrap items-center justify-between gap-2 text-[10px] text-[#71717A]">
              <span className="break-all">
                SHA-256:{" "}
                <code className="font-mono text-[#09090B]">
                  {activeResult.connect.schema_sha256 ||
                    activeResult.connect.baseline_sha256 ||
                    activeResult.receipt_sha256}
                </code>
              </span>
              {typeof activeResult.connect.tool_count === "number" && (
                <span className="font-mono text-[#52525B]">Tools: {activeResult.connect.tool_count}</span>
              )}
            </div>
          </div>

          {/* (a) Deterministic Policy & AST Checks Evaluated */}
          <div className="rounded-md border border-[#E4E4E7] bg-white px-2.5 py-1.5">
            <div className="mb-1 flex items-center justify-between text-[10px] font-semibold uppercase tracking-wider text-[#71717A]">
              <span>
                AST & Policy Checks{" "}
                <span className="font-mono font-normal">
                  ({activeResult.reason.latency_ms.toFixed(2)} ms)
                </span>
              </span>
              <span className="font-mono">{activeResult.reason.matched_rules.length} triggered</span>
            </div>
            <div className="flex flex-wrap gap-1">
              {policyChecks.map((chk) => (
                <span
                  key={chk.name}
                  className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-medium ${
                    chk.hit
                      ? "bg-red-50 text-red-700 border-red-200"
                      : "bg-emerald-50 text-emerald-700 border-emerald-200"
                  }`}
                >
                  {chk.hit ? <X className="h-2.5 w-2.5" /> : <Check className="h-2.5 w-2.5" />}
                  {chk.name}: {chk.hit ? "TRIGGERED" : "PASS"}
                </span>
              ))}
            </div>

            {activeResult.reason.matched_rules.length > 0 && (
              <div className="mt-1.5 flex flex-col gap-1">
                {activeResult.reason.matched_rules.map((rule) => (
                  <div
                    key={rule.rule_id}
                    className="flex items-start justify-between gap-2 rounded border border-red-200 bg-red-50/60 px-2 py-1 text-[11px]"
                  >
                    <div>
                      <span className="font-mono font-semibold text-red-700">{rule.rule_id}</span>
                      <p className="text-[#52525B]">{rule.summary}</p>
                    </div>
                    <span className="shrink-0 rounded border border-red-200 bg-white px-1.5 py-0.5 font-mono text-[10px] font-medium text-red-700">
                      +{rule.weight}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Wellknown Drift Alert */}
          {activeResult.connect.drift_detected && (
            <div className="rounded-md border border-red-200 bg-red-50 px-2.5 py-1.5 text-[11px] text-red-700">
              <div className="font-semibold">SURFACE DRIFT DETECTED (RUG-PULL GUARD)</div>
              {activeResult.connect.drift_details.map((d, i) => (
                <div key={i} className="mt-0.5 font-mono text-[10px]">
                  · {d}
                </div>
              ))}
            </div>
          )}

          {/* (c) Sandcovery Telemetry (dark #111113 recessed terminal for stdout/diff) */}
          {activeResult.act.provider === "sandcovery" ? (
            <div className="rounded-md border border-[#E4E4E7] bg-[#FAFAFA] p-2">
              <div className="mb-1 flex flex-wrap items-center justify-between gap-1 text-[11px]">
                <span className="flex items-center gap-1.5 font-mono font-semibold text-[#09090B]">
                  <Box className="h-3.5 w-3.5 text-[#52525B]" />
                  Sandcovery VM: {activeResult.act.sandbox_id}
                </span>
                <span className="rounded border border-emerald-200 bg-emerald-50 px-1.5 py-0.5 font-mono text-[10px] font-medium text-emerald-700">
                  {activeResult.act.slug || "sandcovery/2x4:cheapest"} ({activeResult.act.cloud_provider}) ·{" "}
                  {activeResult.act.destroyed ? "DESTROYED" : activeResult.act.status}
                </span>
              </div>
              <div className="mb-1 font-mono text-[10px] text-[#52525B]">
                Provision: {activeResult.act.provision_ms}ms | Exec exit={activeResult.act.exec_exit_code} (
                {activeResult.act.exec_duration_ms}ms) | Est. cost: {activeResult.act.cost_estimated_micro_usd ?? 0} µUSD
              </div>
              {activeResult.act.exec_stdout && (
                <pre className="max-h-20 overflow-auto rounded border border-[#27272A] bg-[#111113] p-2 font-mono text-[10px] text-zinc-100">
                  {activeResult.act.exec_stdout}
                </pre>
              )}
            </div>
          ) : (
            <div className="flex items-center justify-between rounded-md border border-[#E4E4E7] bg-[#FAFAFA] px-2.5 py-1.5 text-[11px] text-[#52525B]">
              <span className="flex items-center gap-1.5">
                <Box className="h-3 w-3 text-[#71717A]" />
                Sandcovery VM:{" "}
                <strong className="font-mono font-medium text-[#09090B]">
                  {activeResult.act.status || "skipped"}
                </strong>
              </span>
              <span className="truncate pl-2 text-[10px] text-[#71717A]">
                {activeResult.act.error_detail || "Low-risk read verified without VM provisioning"}
              </span>
            </div>
          )}

          {/* (d) High-Contrast Recessed JSON-RPC 2.0 MCP Wire Preview */}
          {effectivePreview.length > 0 && (() => {
            const inboundFrame =
              effectivePreview.find((f) => f.direction === "inbound") || effectivePreview[0];
            return (
              <div className="rounded-md border border-[#27272A] bg-[#111113] p-2 font-mono text-[10px] text-zinc-100">
                <div className="mb-1 flex items-center justify-between text-zinc-400">
                  <span className="flex items-center gap-1 font-semibold uppercase tracking-wider text-zinc-200">
                    <Code2 className="h-3 w-3 text-emerald-400" />
                    Live JSON-RPC 2.0 MCP Wire Preview
                  </span>
                  <span>
                    {inboundFrame.direction.toUpperCase()} · {inboundFrame.rpc_id}
                  </span>
                </div>
                <pre className="max-h-24 overflow-auto text-[10px] leading-snug text-zinc-200">
                  {JSON.stringify(inboundFrame.frame, null, 2)}
                </pre>
              </div>
            );
          })()}
        </div>
      )}
    </div>
  );
}
