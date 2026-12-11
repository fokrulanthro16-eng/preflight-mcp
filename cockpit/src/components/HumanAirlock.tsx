"use client";

import React, { useState } from "react";
import { ShieldBan, ShieldAlert, CheckCircle2 } from "lucide-react";
import { ReceiptEntry } from "@/lib/api";

interface HumanAirlockProps {
  pending: ReceiptEntry[];
  onResolve: (receiptId: string, decision: "DENY" | "APPROVE", note: string) => Promise<void>;
}

export function HumanAirlock({ pending, onResolve }: HumanAirlockProps) {
  const [note, setNote] = useState("Verified by SOC operator during preflight inspection.");
  const [submitting, setSubmitting] = useState(false);
  const current = pending[0] || null;

  const handleDecision = async (decision: "DENY" | "APPROVE") => {
    if (!current || submitting) return;
    setSubmitting(true);
    try {
      await onResolve(current.receipt_id, decision, note);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className={`min-w-0 rounded-md border border-[#E4E4E7] border-l-[3px] bg-white p-2.5 transition-colors ${
        current
          ? current.risk_tier === "CRITICAL"
            ? "border-l-[#DC2626]"
            : "border-l-amber-500"
          : "border-l-emerald-500"
      }`}
    >
      <div className="mb-1.5 flex items-center justify-between">
        <div className="flex items-center gap-2">
          {current ? (
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                current.risk_tier === "CRITICAL" ? "bg-[#DC2626]" : "bg-amber-500"
              }`}
            />
          ) : (
            <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600" />
          )}
          <span className="text-xs font-semibold tracking-[-0.015em] text-[#09090B]">
            Human-in-the-Loop Airlock
          </span>
        </div>
        <span
          className={`rounded border px-2 py-0.5 font-mono text-[10px] font-medium ${
            current
              ? "bg-amber-50 text-amber-800 border-amber-200"
              : "bg-emerald-50 text-emerald-700 border-emerald-200"
          }`}
        >
          {pending.length} PENDING
        </span>
      </div>

      {!current ? (
        <p className="text-xs text-[#52525B]">
          Airlock clear. CRITICAL actions, failed dry-runs, and MCP surface-drift attacks pause here for operator authorization.
        </p>
      ) : (
        <div className="flex flex-col gap-1.5">
          <div className="rounded-md border border-[#E4E4E7] bg-[#FAFAFA] px-2.5 py-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-xs font-semibold text-[#09090B]">
                {current.tool_name} → {current.target_agent}
              </span>
              <span className="rounded border border-red-200 bg-red-50 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-red-700">
                {current.risk_tier} ({current.risk_score}/100)
              </span>
            </div>
            <div className="mt-0.5 flex items-center gap-1.5 font-mono text-[10px] text-[#71717A]">
              <ShieldAlert className="h-3 w-3 text-amber-600" />
              <span>Receipt: {current.receipt_id}</span>
              <span>·</span>
              <span>Decision: {current.final_decision}</span>
            </div>
          </div>

          <input
            type="text"
            value={note}
            onChange={(e) => setNote(e.target.value)}
            placeholder="Operator decision note..."
            className="rounded-md border border-[#E4E4E7] bg-white px-2.5 py-1 text-xs text-[#09090B] placeholder:text-[#71717A] focus:border-[#09090B] focus:outline-none"
          />

          <div className="grid grid-cols-2 gap-2">
            <button
              type="button"
              data-testid="airlock-deny-btn"
              disabled={submitting}
              onClick={() => handleDecision("DENY")}
              className="flex items-center justify-center gap-1.5 rounded-md bg-[#DC2626] px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-[#B91C1C] disabled:opacity-50"
            >
              <ShieldBan className="h-3.5 w-3.5" />
              <span>DENY & QUARANTINE</span>
            </button>
            <button
              type="button"
              data-testid="airlock-approve-btn"
              disabled={submitting}
              onClick={() => handleDecision("APPROVE")}
              className="flex items-center justify-center gap-1.5 rounded-md border border-[#09090B] bg-white px-3 py-1.5 text-xs font-semibold text-[#09090B] transition hover:bg-[#F4F4F5] disabled:opacity-50"
            >
              <CheckCircle2 className="h-3.5 w-3.5" />
              <span>APPROVE (BREAK-GLASS)</span>
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
