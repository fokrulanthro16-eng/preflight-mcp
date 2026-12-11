"use client";

import React, { useState } from "react";
import { ShieldCheck, Terminal, X, Copy, Check, Activity, RotateCcw } from "lucide-react";
import { API_URL, ChainVerification, HealthStatus } from "@/lib/api";

interface TopTelemetryBarProps {
  health: HealthStatus | null;
  chain: ChainVerification | null;
  onProbeCloud: () => void;
  probingCloud: boolean;
  onResetDemo: () => void;
  resettingDemo: boolean;
}

export function TopTelemetryBar({
  health,
  chain,
  onProbeCloud,
  probingCloud,
  onResetDemo,
  resettingDemo,
}: TopTelemetryBarProps) {
  const [modalOpen, setModalOpen] = useState(false);
  const [copied, setCopied] = useState(false);

  const mcpSnippet = JSON.stringify(
    {
      mcpServers: {
        "preflight-mcp": {
          url: `${API_URL}/mcp`,
          transport: "streamable-http",
        },
        "preflight-mcp-stdio": {
          command: "python",
          args: ["-m", "backend.mcp_server"],
        },
      },
    },
    null,
    2
  );

  const copyConfig = async () => {
    await navigator.clipboard.writeText(mcpSnippet);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const wkLive = health?.wellknown?.ok ?? health?.wellknown?.configured ?? false;
  const scLive = health?.sandcovery?.ok ?? health?.sandcovery?.configured ?? false;
  const chainValid = chain?.valid ?? true;

  return (
    <>
      <header className="w-full border-b border-[#E4E4E7] bg-white">
        <div className="mx-auto flex h-12 w-full max-w-[1600px] items-center justify-between gap-2 px-4">
          <div className="flex min-w-0 items-center gap-2.5">
            <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-[#E4E4E7] bg-[#F4F4F5] text-[#09090B]">
              <ShieldCheck className="h-4 w-4" />
            </div>
            <div className="flex min-w-0 items-baseline gap-2">
              <span className="shrink-0 text-sm font-semibold tracking-[-0.015em] text-[#09090B]">
                preflight-mcp
              </span>
              <span className="shrink-0 rounded border border-[#E4E4E7] bg-[#F4F4F5] px-1.5 py-0.5 font-mono text-[10px] font-medium text-[#52525B]">
                v1.0
              </span>
              <span className="hidden truncate text-xs text-[#71717A] xl:inline">
                MCP Safety Firewall · Sandcovery Dry-Run · SHA-256 Flight Recorder
              </span>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-1.5">
          <button
            type="button"
            data-testid="reset-demo-btn"
            onClick={onResetDemo}
            disabled={resettingDemo}
            className="flex items-center gap-1.5 rounded-md border border-[#E4E4E7] bg-white px-2.5 py-1 text-xs font-medium text-[#52525B] transition hover:bg-[#F4F4F5] hover:text-[#09090B] disabled:opacity-50"
            title="Clear receipts, pending Airlock queue, and reset demo slate"
          >
            <RotateCcw className={`h-3 w-3 ${resettingDemo ? "animate-spin" : ""}`} />
            <span>{resettingDemo ? "Resetting..." : "Reset Demo"}</span>
          </button>

          <button
            type="button"
            onClick={onProbeCloud}
            disabled={probingCloud}
            className="flex items-center gap-1.5 rounded-md border border-[#E4E4E7] bg-white px-2.5 py-1 text-xs font-medium text-[#52525B] transition hover:bg-[#F4F4F5] hover:text-[#09090B] disabled:opacity-50"
            title="Probe live Wellknown & Sandcovery health"
          >
            <Activity className={`h-3 w-3 ${probingCloud ? "animate-spin text-[#09090B]" : ""}`} />
            <span>{probingCloud ? "Probing..." : "Cloud Ping"}</span>
          </button>

          <div className="flex items-center gap-3 rounded-md border border-[#E4E4E7] bg-[#FAFAFA] px-2.5 py-1 text-xs text-[#52525B]">
            <span className="flex items-center gap-1.5">
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  wkLive ? "bg-emerald-500" : "bg-amber-500"
                }`}
              />
              <span>Wellknown</span>
            </span>
            <span className="text-[#E4E4E7]">|</span>
            <span className="flex items-center gap-1.5">
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  scLive ? "bg-emerald-500" : "bg-amber-500"
                }`}
              />
              <span>Sandcovery</span>
            </span>
            <span className="text-[#E4E4E7]">|</span>
            <span className="flex items-center gap-1.5">
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  chainValid ? "bg-emerald-500" : "bg-red-600"
                }`}
              />
              <span>
                Chain <span className="font-mono text-[#09090B]">({chain?.total_receipts ?? 0})</span>
              </span>
            </span>
          </div>

          <button
            type="button"
            data-testid="mcp-config-btn"
            onClick={() => setModalOpen(true)}
            className="flex items-center gap-1.5 rounded-md bg-[#09090B] px-2.5 py-1 text-xs font-medium text-white transition hover:bg-[#27272A]"
          >
            <Terminal className="h-3.5 w-3.5" />
            <span>MCP Config</span>
          </button>
          </div>
        </div>
      </header>

      {modalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4 backdrop-blur-[2px]">
          <div className="w-full max-w-xl rounded-md border border-[#E4E4E7] bg-white p-5">
            <div className="mb-3 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Terminal className="h-4 w-4 text-[#09090B]" />
                <h2 className="text-sm font-semibold tracking-[-0.015em] text-[#09090B]">
                  Connect Any AI Agent to preflight-mcp
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="rounded-md p-1 text-[#71717A] hover:bg-[#F4F4F5] hover:text-[#09090B]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="mb-3 text-xs text-[#52525B]">
              Add this to <code className="rounded bg-[#F4F4F5] px-1 py-0.5 font-mono text-[#09090B]">claude_desktop_config.json</code> or
              connect via Streamable HTTP at{" "}
              <code className="rounded bg-[#F4F4F5] px-1 py-0.5 font-mono text-[#09090B]">{API_URL}/mcp</code>.
            </p>
            <pre className="max-h-64 overflow-auto rounded-md border border-[#27272A] bg-[#111113] p-3 font-mono text-xs text-zinc-100">
              {mcpSnippet}
            </pre>
            <div className="mt-4 flex items-center justify-between gap-2">
              <span className="font-mono text-[11px] text-[#71717A]">
                Tools: preflight_inspect, preflight_check, inspect_policy, probe_wellknown_agent, verify_audit_ledger
              </span>
              <button
                type="button"
                onClick={copyConfig}
                className="flex shrink-0 items-center gap-1.5 rounded-md bg-[#09090B] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#27272A]"
              >
                {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                <span>{copied ? "Copied" : "Copy JSON"}</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
