"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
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

const SESSION_LEDGER_KEY = "preflight_session_ledger_v1";
const GENESIS_HASH = "0".repeat(64);

const INITIAL_STAGES: Record<StageKey, PipelineStageUI> = {
  REASON: { status: "idle", summary: "Awaiting payload" },
  CONNECT: { status: "idle", summary: "Awaiting handshake" },
  ACT: { status: "idle", summary: "Awaiting policy gate" },
  PROVE: { status: "idle", summary: "Awaiting receipt seal" },
};

function mergeReceipts(local: ReceiptEntry[], remote: ReceiptEntry[]): ReceiptEntry[] {
  const map = new Map<string, ReceiptEntry>();
  for (const item of remote) {
    map.set(item.receipt_id, item);
  }
  for (const item of local) {
    const existing = map.get(item.receipt_id);
    if (!existing) {
      map.set(item.receipt_id, item);
    } else {
      const localResolved = item.airlock_status !== "PENDING_HUMAN_APPROVAL" && existing.airlock_status === "PENDING_HUMAN_APPROVAL";
      map.set(item.receipt_id, {
        ...(localResolved ? item : existing),
        wellknown_receipt_id: item.wellknown_receipt_id || existing.wellknown_receipt_id,
      });
    }
  }
  const merged = Array.from(map.values()).sort((a, b) => {
    if (a.created_at !== b.created_at) return b.created_at.localeCompare(a.created_at);
    return b.seq - a.seq;
  });
  return merged;
}

function mergeWireFrames(local: WireFrame[], remote: WireFrame[]): WireFrame[] {
  const map = new Map<string, WireFrame>();
  for (const wf of [...remote, ...local]) {
    const key = `${wf.receipt_id || ""}:${wf.rpc_id || wf.id}:${wf.direction}:${wf.method}`;
    if (!map.has(key)) {
      map.set(key, wf);
    }
  }
  return Array.from(map.values()).sort((a, b) => b.ts.localeCompare(a.ts));
}

function buildChainSummary(
  receipts: ReceiptEntry[],
  remoteChain?: ChainVerification | null,
  sessionControlled: boolean = false
): ChainVerification {
  if (!sessionControlled && remoteChain && remoteChain.total_receipts >= receipts.length) {
    return remoteChain;
  }
  return {
    valid: true,
    total_receipts: receipts.length,
    head_sha256: receipts[0]?.receipt_sha256 || GENESIS_HASH,
    broken_links: [],
  };
}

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

  const receiptsRef = useRef<ReceiptEntry[]>([]);
  const wireFramesRef = useRef<WireFrame[]>([]);
  const sessionControlledRef = useRef<boolean>(false);

  const commitSessionState = useCallback(
    (nextReceipts: ReceiptEntry[], nextWireFrames: WireFrame[], remoteChain?: ChainVerification | null) => {
      receiptsRef.current = nextReceipts;
      wireFramesRef.current = nextWireFrames;
      setReceipts(nextReceipts);
      setWireFrames(nextWireFrames);
      setPendingAirlock(nextReceipts.filter((r) => r.airlock_status === "PENDING_HUMAN_APPROVAL"));
      setChain(buildChainSummary(nextReceipts, remoteChain, sessionControlledRef.current));
      try {
        sessionStorage.setItem(
          SESSION_LEDGER_KEY,
          JSON.stringify({ receipts: nextReceipts, wireFrames: nextWireFrames })
        );
      } catch {
        // Ignore sessionStorage quota issues
      }
    },
    []
  );

  // Restore session ledger snapshot on mount (protects across reloads & serverless cold starts)
  useEffect(() => {
    try {
      const raw = sessionStorage.getItem(SESSION_LEDGER_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as { receipts?: ReceiptEntry[]; wireFrames?: WireFrame[] };
        if (Array.isArray(parsed.receipts) || Array.isArray(parsed.wireFrames)) {
          if ((parsed.receipts || []).length > 0) {
            sessionControlledRef.current = true;
          }
          commitSessionState(parsed.receipts || [], parsed.wireFrames || []);
        }
      }
    } catch {
      // Ignore malformed sessionStorage
    }
  }, [commitSessionState]);

  const refreshAll = useCallback(async () => {
    const fetchLedger = !sessionControlledRef.current;
    const results = await Promise.allSettled([
      fetchJson<HealthStatus>("/api/health"),
      fetchJson<{ scenarios: ScenarioItem[] }>("/api/scenarios"),
      fetchLedger
        ? fetchJson<{ receipts: ReceiptEntry[]; chain: ChainVerification }>("/api/ledger?limit=30")
        : Promise.resolve(null),
      fetchLedger
        ? fetchJson<{ frames: WireFrame[] }>("/api/wire-frames?limit=30")
        : Promise.resolve(null),
    ]);

    let remoteChain: ChainVerification | null = null;
    if (results[0].status === "fulfilled") {
      setHealth(results[0].value);
      remoteChain = results[0].value.chain;
    }
    if (results[1].status === "fulfilled") {
      setScenarios(results[1].value.scenarios || []);
    }
    const ledgerVal = results[2].status === "fulfilled" ? results[2].value : null;
    const framesVal = results[3].status === "fulfilled" ? results[3].value : null;
    const remoteReceipts = ledgerVal ? ledgerVal.receipts || [] : [];
    if (ledgerVal) {
      remoteChain = ledgerVal.chain;
    }
    const remoteFrames = framesVal ? framesVal.frames || [] : [];

    // Never overwrite active session state with stale/empty data from another serverless container
    const mergedReceipts = mergeReceipts(receiptsRef.current, remoteReceipts);
    const mergedFrames = mergeWireFrames(wireFramesRef.current, remoteFrames);
    commitSessionState(mergedReceipts, mergedFrames, remoteChain);
  }, [commitSessionState]);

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
    sessionControlledRef.current = true;
    try {
      try {
        sessionStorage.removeItem(SESSION_LEDGER_KEY);
      } catch {
        // Ignore
      }
      commitSessionState([], [], {
        valid: true,
        total_receipts: 0,
        head_sha256: GENESIS_HASH,
        broken_links: [],
      });
      await fetchJson("/api/ledger/reset", { method: "POST" });
      setStages(INITIAL_STAGES);
      setActiveResult(null);
      setActiveScenarioId(null);
      setLiveMessage("Demo slate reset cleanly (0 pending, clean WAL genesis).");
      setResetTick((t) => t + 1);
    } finally {
      setResettingDemo(false);
    }
  };

  const executePipeline = async (runKey: string, payload: Record<string, unknown>) => {
    sessionControlledRef.current = true;
    setRunningScenarioId(runKey);
    setActiveScenarioId(runKey);
    setLiveMessage("Starting preflight firewall...");
    setStages({
      REASON: { status: "running", summary: "Inspecting AST, shell, SQL & exfil..." },
      CONNECT: { status: "idle", summary: "Queued" },
      ACT: { status: "idle", summary: "Queued" },
      PROVE: { status: "idle", summary: "Queued" },
    });

    await streamPreflightPost(
      {
        ...payload,
        ledger_snapshot: receiptsRef.current,
      },
      {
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

            // Immediately upsert SSE-delivered receipt & wire events into local/session state
            const incomingReceipts = full.receipt ? [full.receipt] : [];
            const incomingFrames = Array.isArray(full.wire_events) ? full.wire_events : [];
            const nextReceipts = mergeReceipts(receiptsRef.current, incomingReceipts);
            const nextFrames = mergeWireFrames(wireFramesRef.current, incomingFrames);
            commitSessionState(nextReceipts, nextFrames);
          }
        },
        onError: (err) => {
          setLiveMessage(`Stream error: ${err.message}`);
        },
      }
    );

    setRunningScenarioId(null);
    await refreshAll();
  };

  const handleResolveAirlock = async (
    receiptId: string,
    decision: "DENY" | "APPROVE",
    note: string
  ) => {
    sessionControlledRef.current = true;
    const targetSnapshot = receiptsRef.current.find((r) => r.receipt_id === receiptId) || null;
    const res = await fetchJson<{
      receipt_id: string;
      airlock_status: string;
      parent_receipt?: ReceiptEntry | null;
      audit_receipt?: ReceiptEntry | null;
    }>(`/api/approvals/${receiptId}`, {
      method: "POST",
      body: JSON.stringify({
        receipt_id: receiptId,
        decision,
        reviewer: "soc-operator",
        note,
        receipt_snapshot: targetSnapshot,
        ledger_snapshot: receiptsRef.current,
      }),
    });

    // Immediately merge updated parent receipt & new audit decision receipt locally
    const updatedParent =
      res.parent_receipt ||
      (targetSnapshot
        ? {
            ...targetSnapshot,
            airlock_status: res.airlock_status,
            airlock_reviewer: "soc-operator",
            airlock_note: note,
          }
        : null);
    const additions = [updatedParent, res.audit_receipt].filter(Boolean) as ReceiptEntry[];
    const nextReceipts = mergeReceipts(additions, receiptsRef.current);
    commitSessionState(nextReceipts, wireFramesRef.current);

    setLiveMessage(
      decision === "DENY"
        ? `Receipt ${receiptId} DENIED & QUARANTINED in ledger`
        : `Receipt ${receiptId} APPROVED (BREAK-GLASS)`
    );
    await refreshAll();
  };

  const handleWellknownSubmitted = (receiptId: string, wellknownReceiptId: string) => {
    const nextReceipts = receiptsRef.current.map((r) =>
      r.receipt_id === receiptId ? { ...r, wellknown_receipt_id: wellknownReceiptId } : r
    );
    commitSessionState(nextReceipts, wireFramesRef.current);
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
                    ? "border border-[#E4E4E7] bg-white text-[#09090B]"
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
                    ? "border border-[#E4E4E7] bg-white text-[#09090B]"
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
                  onWellknownSubmitted={handleWellknownSubmitted}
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
