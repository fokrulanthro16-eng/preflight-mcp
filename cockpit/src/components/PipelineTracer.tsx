"use client";

import React from "react";
import { Loader2, Check, AlertCircle, ShieldAlert } from "lucide-react";
import { PreflightResponse } from "@/lib/api";

export type StageKey = "REASON" | "CONNECT" | "ACT" | "PROVE";
export type StageState = "idle" | "running" | "done" | "blocked" | "airlock" | "skipped";

export interface PipelineStageUI {
  status: StageState;
  latencyMs?: number;
  summary: string;
}

interface PipelineTracerProps {
  stages: Record<StageKey, PipelineStageUI>;
  activeResult: PreflightResponse | null;
  liveMessage: string;
}

const STAGE_META: { key: StageKey; title: string; subtitle: string }[] = [
  { key: "REASON", title: "1. REASON", subtitle: "AST / Shell / Exfil" },
  { key: "CONNECT", title: "2. CONNECT", subtitle: "Wellknown & Drift" },
  { key: "ACT", title: "3. ACT", subtitle: "Sandcovery / Airlock" },
  { key: "PROVE", title: "4. PROVE", subtitle: "SHA-256 Ledger" },
];

function decisionBadge(decision?: string): string {
  switch (decision) {
    case "ALLOW":
    case "SANDBOX_VERIFIED":
    case "APPROVED_BREAK_GLASS":
      return "bg-emerald-50 text-emerald-700 border-emerald-200";
    case "PENDING_HUMAN_APPROVAL":
      return "bg-amber-50 text-amber-800 border-amber-200";
    case "BLOCKED_SURFACE_DRIFT":
    case "BLOCKED_OFFLINE":
    case "DENIED_AND_QUARANTINED":
      return "bg-red-50 text-red-700 border-red-200";
    default:
      return "bg-[#F4F4F5] text-[#52525B] border-[#E4E4E7]";
  }
}

function StepIcon({ status }: { status: StageState }) {
  if (status === "running") {
    return <Loader2 className="h-3.5 w-3.5 animate-spin text-[#09090B]" />;
  }
  if (status === "done") {
    return (
      <span className="flex h-4 w-4 items-center justify-center rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200">
        <Check className="h-2.5 w-2.5" />
      </span>
    );
  }
  if (status === "blocked") {
    return (
      <span className="flex h-4 w-4 items-center justify-center rounded-full bg-red-50 text-red-700 border border-red-200">
        <ShieldAlert className="h-2.5 w-2.5" />
      </span>
    );
  }
  if (status === "airlock") {
    return (
      <span className="flex h-4 w-4 items-center justify-center rounded-full bg-amber-50 text-amber-800 border border-amber-200">
        <AlertCircle className="h-2.5 w-2.5" />
      </span>
    );
  }
  return <span className="h-1.5 w-1.5 rounded-full bg-[#D4D4D8]" />;
}

export function PipelineTracer({ stages, activeResult, liveMessage }: PipelineTracerProps) {
  return (
    <section className="w-full min-w-0 overflow-hidden rounded-md border border-[#E4E4E7] bg-white">
      <div className="flex min-w-0 items-center justify-between gap-3 px-3 py-1.5">
        <div className="flex min-w-0 items-center gap-2">
          <span className="text-[11px] font-semibold uppercase tracking-[0.04em] text-[#52525B]">
            Pipeline
          </span>
          {liveMessage && (
            <span className="truncate text-xs text-[#71717A]">
              · {liveMessage}
            </span>
          )}
        </div>
        {activeResult && (
          <div className="flex shrink-0 items-center gap-2">
            <span className="text-xs text-[#71717A]">
              Total{" "}
              <strong className="font-mono font-medium text-[#09090B]">
                {activeResult.total_ms.toFixed(1)} ms
              </strong>
            </span>
            <span
              className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold ${decisionBadge(
                activeResult.final_decision
              )}`}
            >
              {activeResult.final_decision}
            </span>
          </div>
        )}
      </div>

      <div className="grid w-full min-w-0 grid-cols-1 divide-y divide-[#E4E4E7] border-t border-[#E4E4E7] md:grid-cols-4 md:divide-x md:divide-y-0">
        {STAGE_META.map(({ key, title, subtitle }) => {
          const st = stages[key];
          const isRunning = st.status === "running";
          return (
            <div
              key={key}
              className={`min-w-0 px-3 py-2 transition-colors ${
                isRunning ? "bg-[#FAFAFA]" : "bg-white"
              }`}
            >
              <div className="flex min-w-0 items-center justify-between gap-2">
                <div className="flex min-w-0 items-center gap-2">
                  <StepIcon status={st.status} />
                  <span className="truncate text-xs font-semibold tracking-[-0.01em] text-[#09090B]">
                    {title}
                  </span>
                </div>
                <span className="shrink-0 font-mono text-[11px] text-[#71717A]">
                  {st.latencyMs !== undefined ? `${st.latencyMs.toFixed(1)} ms` : subtitle}
                </span>
              </div>
              <p
                className={`mt-1 truncate font-mono text-[11px] ${
                  st.status === "blocked"
                    ? "text-red-700"
                    : st.status === "airlock"
                    ? "text-amber-800"
                    : st.status === "done"
                    ? "text-[#09090B]"
                    : "text-[#71717A]"
                }`}
                title={st.summary}
              >
                {st.summary}
              </p>
            </div>
          );
        })}
      </div>
    </section>
  );
}
