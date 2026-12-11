"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  ChainVerification,
  HealthStatus,
  PreflightResponse,
  ReceiptEntry,
  ScenarioItem,
  WireFrame,
  fetchJson,
  streamPreflightPost,
} from "@/lib/api";
import { TopTelemetryBar } from "@/components/TopTelemetryBar";
import { PipelineStageUI, PipelineTracer, StageKey } from "@/components/PipelineTracer";
import { ScenarioDock } from "@/components/ScenarioDock";
import { BlastRadiusPanel } from "@/components/BlastRadiusPanel";
import { HumanAirlock } from "@/components/HumanAirlock";
import { CryptoLedger } from "@/components/CryptoLedger";
import { WellknownProbe } from "@/components/WellknownProbe";

const INITIAL_STAGES: Record<StageKey, PipelineStageUI> = {
  REASON: { status: "idle", summary: "Awaiting payload" },
  CONNECT: { status: "idle", summary: "Awaiting handshake" },
  ACT: { status: "idle", summary: "Awaiting policy gate" },
  PROVE: { status: "idle", summary: "Awaiting receipt seal" },
};

export default function CockpitPage() {
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [probingCloud, setProbingCloud] = useState(false);
  const [scenarios, setScenarios] = useState<ScenarioItem[]>([]);
  const [receipts, setReceipts] = useState<ReceiptEntry[]>([]);
  const [pendingAirlock, setPendingAirlock] = useState<ReceiptEntry[]>([]);
  const [chain, setChain] = useState<ChainVerification | null>(null);
  const [wireFrames, setWireFrames] = useState<WireFrame[]>([]);
  const [stages, setStages] = useState<Record<StageKey, PipelineStageUI>>(INITIAL_STAGES);
  const [activeResult, setActiveResult] = useState<PreflightResponse | null>(null);
  const [runningScenarioId, setRunningScenarioId] = useState<string | null>(null);
  const [activeScenarioId, setActiveScenarioId] = useState<string | null>(null);
  const [liveMessage, setLiveMessage] = useState("");
  const [rightTab, setRightTab] = useState<"ledger" | "wellknown">("ledger");
  const [resettingDemo, setResettingDemo] = useState(false);
  const [resetTick, setResetTick] = useState(0);

  const refreshAll = useCallback(async () => {
    const results = await Promise.allSettled([
      fetchJson<HealthStatus>("/api/health"),
      fetchJson<{ scenarios: ScenarioItem[] }>("/api/scenarios"),
      fetchJson<{ receipts: ReceiptEntry[]; chain: ChainVerification }>("/api/ledger?limit=30"),
      fetchJson<{ pending: ReceiptEntry[] }>("/api/airlock/pending"),
      fetchJson<{ frames: WireFrame[] }>("/api/wire-frames?limit=30"),
    ]);
    if (results[0].status === "fulfilled") {
      setHealth(results[0].value);
      setChain(results[0].value.chain);
    }
    if (results[1].status === "fulfilled") setScenarios(results[1].value.scenarios || []);
    if (results[2].status === "fulfilled") {
      setReceipts(results[2].value.receipts || []);
      setChain(results[2].value.chain);
    }
    if (results[3].status === "fulfilled") setPendingAirlock(results[3].value.pending || []);
    if (results[4].status === "fulfilled") setWireFrames(results[4].value.frames || []);
  }, []);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  const handleProbeCloud = async () => {
    setProbingCloud(true);
    try {
      const h = await fetchJson<HealthStatus>("/api/health?probe_cloud=true");
      setHealth(h);
    } finally {
      setProbingCloud(false);
    }
  };

  const handleResetDemo = async () => {
    setResettingDemo(true);
    try {
      await fetchJson("/api/ledger/reset", { method: "POST" });
      setStages(INITIAL_STAGES);
      setActiveResult(null);
      setActiveScenarioId(null);
      setLiveMessage("Demo slate reset cleanly (0 pending, clean WAL genesis).");
      setResetTick((t) => t + 1);
      await refreshAll();
    } finally {
      setResettingDemo(false);
    }
  };

  const executePipeline = async (runKey: string, payload: Record<string, unknown>) => {
    setRunningScenarioId(runKey);
    setActiveScenarioId(runKey);
    setLiveMessage("Starting preflight firewall...");
    setStages({
      REASON: { status: "running", summary: "Inspecting AST, shell, SQL & exfil..." },
      CONNECT: { status: "idle", summary: "Queued" },
      ACT: { status: "idle", summary: "Queued" },
      PROVE: { status: "idle", summary: "Queued" },
    });

    await streamPreflightPost(payload, {
      onEvent: (evtName, data) => {
        if (evtName === "stage_start") {
          const st = data.stage as StageKey;
          const msg = String(data.message || "");
          setLiveMessage(msg);
          setStages((prev) => ({
            ...prev,
            [st]: { status: "running", summary: msg },
          }));
        } else if (evtName === "keepalive") {
          setLiveMessage(String(data.message || "Streaming keepalive..."));
        } else if (evtName === "stage_complete") {
          const st = data.stage as StageKey;
          const latencyMs = typeof data.latency_ms === "number" ? data.latency_ms : undefined;
          const res = (data.result || {}) as Record<string, unknown>;

          setStages((prev) => {
            let status: PipelineStageUI["status"] = "done";
            let summary = "Completed";
            if (st === "REASON") {
              const tier = String(res.risk_tier || "LOW");
              const score = res.risk_score ?? 0;
              status = tier === "CRITICAL" ? "airlock" : "done";
              summary = `${tier} (${score}/100)`;
            } else if (st === "CONNECT") {
              const blocked = Boolean(res.blocked);
              const mode = String(res.telemetry_mode || "live");
              const targetLabel = String(res.wellknown_handle || res.target_agent || "").trim();
              const wkStatus = String(res.wellknown_status || "live").toUpperCase();
              status = blocked ? "blocked" : mode === "degraded_fallback" ? "airlock" : "done";
              summary = blocked
                ? String(res.block_reason || "BLOCKED")
                : `${targetLabel ? `${targetLabel} · ` : ""}${wkStatus}${mode === "degraded_fallback" && wkStatus !== "DEGRADED" ? " (DEGRADED)" : ""}`;
            } else if (st === "ACT") {
              const s = String(res.status || "skipped");
              if (s === "frozen_airlock") {
                status = "airlock";
                summary = "Frozen in Human Airlock";
              } else if (s === "blocked_pre_act") {
                status = "blocked";
                summary = "Short-circuited in CONNECT";
              } else if (s === "not_required_low_risk") {
                status = "skipped";
                summary = "Skipped (LOW risk)";
              } else {
                status = "done";
                summary = res.sandbox_id
                  ? `${String(res.sandbox_id).slice(0, 14)}.. (${res.destroyed ? "destroyed" : s})`
                  : s;
              }
            } else if (st === "PROVE") {
              summary = `SHA-256 ${String(res.receipt_sha256 || "").slice(0, 14)}..`;
            }
            return { ...prev, [st]: { status, latencyMs, summary } };
          });
        } else if (evtName === "complete") {
          const full = data as unknown as PreflightResponse;
          setActiveResult(full);
          setLiveMessage(`Sealed receipt ${full.receipt_id} (${full.final_decision})`);
        }
      },
      onError: (err) => {
        setLiveMessage(`Stream error: ${err.message}`);
      },
    });

    setRunningScenarioId(null);
    await refreshAll();
  };

  const handleResolveAirlock = async (
    receiptId: string,
    decision: "DENY" | "APPROVE",
    note: string
  ) => {
    await fetchJson(`/api/approvals/${receiptId}`, {
      method: "POST",
      body: JSON.stringify({ decision, reviewer: "soc-operator", note }),
    });
    setLiveMessage(
      decision === "DENY"
        ? `Receipt ${receiptId} DENIED & QUARANTINED in ledger`
        : `Receipt ${receiptId} APPROVED (BREAK-GLASS)`
    );
    await refreshAll();
  };

  return (
    <div className="flex min-h-screen w-full flex-col overflow-x-hidden bg-[#F7F7F8] text-[#09090B]">
      <TopTelemetryBar
        health={health}
        chain={chain}
        onProbeCloud={handleProbeCloud}
        probingCloud={probingCloud}
        onResetDemo={handleResetDemo}
        resettingDemo={resettingDemo}
      />

      <main className="mx-auto flex w-full max-w-[1600px] flex-1 flex-col gap-2.5 overflow-x-hidden px-4 py-2.5">
        <PipelineTracer
          stages={stages}
          activeResult={activeResult}
          liveMessage={liveMessage}
        />

        <div className="grid w-full min-w-0 flex-1 grid-cols-1 gap-2.5 lg:grid-cols-12">
          <div className="min-w-0 lg:col-span-3">
            <ScenarioDock
              scenarios={scenarios}
              runningScenarioId={runningScenarioId}
              activeScenarioId={activeScenarioId}
              onRunScenario={(sc) => executePipeline(sc.id, sc.request)}
              onRunCustom={(payload) => executePipeline("custom", payload)}
            />
          </div>

          <div className="flex min-w-0 flex-col gap-2.5 lg:col-span-5">
            <BlastRadiusPanel activeResult={activeResult} wireFrames={wireFrames} />
            <HumanAirlock pending={pendingAirlock} onResolve={handleResolveAirlock} />
          </div>

          <div className="flex min-w-0 flex-col rounded-md border border-[#E4E4E7] bg-white p-2.5 lg:col-span-4">
            <div className="mb-2 flex items-center gap-1 rounded-md border border-[#E4E4E7] bg-[#F4F4F5] p-0.5">
              <button
                type="button"
                data-testid="tab-ledger"
                onClick={() => setRightTab("ledger")}
                className={`flex-1 rounded px-2.5 py-1 text-xs font-medium transition ${
                  rightTab === "ledger"
                    ? "bg-white text-[#09090B] border border-[#E4E4E7]"
                    : "text-[#52525B] hover:text-[#09090B]"
                }`}
              >
                SHA-256 Flight Recorder
              </button>
              <button
                type="button"
                data-testid="tab-wellknown"
                onClick={() => setRightTab("wellknown")}
                className={`flex-1 rounded px-2.5 py-1 text-xs font-medium transition ${
                  rightTab === "wellknown"
                    ? "bg-white text-[#09090B] border border-[#E4E4E7]"
                    : "text-[#52525B] hover:text-[#09090B]"
                }`}
              >
                Wellknown Live Probe
              </button>
            </div>

            <div className="min-w-0 flex-1">
              {rightTab === "ledger" ? (
                <CryptoLedger
                  receipts={receipts}
                  chain={chain}
                  onRefreshLedger={refreshAll}
                  resetTick={resetTick}
                />
              ) : (
                <WellknownProbe />
              )}
            </div>
          </div>
        </div>
      </main>
    </div>
  );
}
