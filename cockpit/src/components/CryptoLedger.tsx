"use client";

import React, { useEffect, useState } from "react";
import { ShieldCheck, AlertOctagon, UploadCloud, Lock } from "lucide-react";
import { ChainVerification, ReceiptEntry, TamperTestResult, fetchJson } from "@/lib/api";

interface CryptoLedgerProps {
  receipts: ReceiptEntry[];
  chain: ChainVerification | null;
  onRefreshLedger: () => Promise<void>;
  onWellknownSubmitted: (receiptId: string, wellknownReceiptId: string) => void;
  resetTick: number;
}

export function CryptoLedger({
  receipts,
  chain,
  onRefreshLedger,
  onWellknownSubmitted,
  resetTick,
}: CryptoLedgerProps) {
  const [tamperResult, setTamperResult] = useState<TamperTestResult | null>(null);
  const [chainMsg, setChainMsg] = useState<string>("");
  const [submittingId, setSubmittingId] = useState<string | null>(null);
  const [wkFeedback, setWkFeedback] = useState<{ ok: boolean; text: string } | null>(null);

  useEffect(() => {
    setTamperResult(null);
    setChainMsg("");
    setWkFeedback(null);
  }, [resetTick]);

  const handleVerifyChain = async () => {
    const res = await fetchJson<ChainVerification>("/api/ledger/verify-chain", {
      method: "POST",
      body: JSON.stringify({ ledger_snapshot: receipts }),
    });
    setChainMsg(
      res.valid
        ? `CHAIN INTACT: ${res.total_receipts} receipts verified · Head ${res.head_sha256.slice(0, 12)}..`
        : `CHAIN BROKEN: ${res.broken_links.length} invalid link(s)!`
    );
    await onRefreshLedger();
  };

  const handleTamperTest = async () => {
    const latest = receipts[0] || null;
    const res = await fetchJson<TamperTestResult>("/api/ledger/tamper-test", {
      method: "POST",
      body: JSON.stringify({
        receipt_id: latest?.receipt_id || null,
        receipt_snapshot: latest,
        ledger_snapshot: receipts,
      }),
    });
    setTamperResult(res);
  };

  const handleSubmitWellknown = async (receiptId: string) => {
    setSubmittingId(receiptId);
    setWkFeedback(null);
    try {
      const target = receipts.find((r) => r.receipt_id === receiptId) || null;
      const res = await fetchJson<{
        wellknown_submission: {
          ok: boolean;
          status_code: number;
          latency_ms?: number;
          response?: { id?: string; note?: string };
          error?: unknown;
        };
      }>(`/api/receipts/${receiptId}/submit-wellknown`, {
        method: "POST",
        body: JSON.stringify({
          receipt_snapshot: target,
          ledger_snapshot: receipts,
        }),
      });
      if (res.wellknown_submission.ok) {
        const wkId = res.wellknown_submission.response?.id || "ok";
        onWellknownSubmitted(receiptId, wkId);
        setWkFeedback({
          ok: true,
          text: `Stored on Wellknown: ${wkId} (HTTP ${res.wellknown_submission.status_code} in ${res.wellknown_submission.latency_ms ?? 0}ms)`,
        });
      } else {
        setWkFeedback({
          ok: false,
          text: `Wellknown HTTP ${res.wellknown_submission.status_code}: ${JSON.stringify(
            res.wellknown_submission.error
          ).slice(0, 140)}`,
        });
      }
      await onRefreshLedger();
    } catch (err) {
      setWkFeedback({
        ok: false,
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setSubmittingId(null);
    }
  };

  return (
    <div className="flex h-full min-w-0 flex-col gap-2">
      <div className="grid grid-cols-2 gap-1.5">
        <button
          type="button"
          data-testid="verify-chain-btn"
          onClick={handleVerifyChain}
          className="flex items-center justify-center gap-1.5 rounded-md border border-[#E4E4E7] bg-white px-2.5 py-1.5 text-xs font-medium text-[#09090B] transition hover:bg-[#F4F4F5]"
        >
          <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" />
          <span>Verify Chain</span>
        </button>
        <button
          type="button"
          data-testid="tamper-test-btn"
          onClick={handleTamperTest}
          className="flex items-center justify-center gap-1.5 rounded-md border border-[#E4E4E7] bg-white px-2.5 py-1.5 text-xs font-medium text-[#09090B] transition hover:border-red-200 hover:bg-red-50 hover:text-red-700"
        >
          <AlertOctagon className="h-3.5 w-3.5 text-red-600" />
          <span>Tamper Test</span>
        </button>
      </div>

      {chainMsg && (
        <div className="rounded-md border border-emerald-200 bg-emerald-50 px-2.5 py-1.5 font-mono text-[10px] text-emerald-800">
          {chainMsg}
        </div>
      )}

      {tamperResult && (
        <div className="rounded-md border border-red-200 bg-red-50 p-2 font-mono text-[10px]">
          <div className="font-semibold text-red-700">
            TAMPER PROOF: {tamperResult.tamper_detected ? "REJECTED (1-BYTE MUTATION CAUGHT)" : "OK"}
          </div>
          <div className="mt-0.5 text-[#52525B]">{tamperResult.mutation_description}</div>
          <div className="mt-1 truncate text-emerald-700">orig: {tamperResult.original_sha256}</div>
          <div className="truncate text-red-700">mutated: {tamperResult.mutated_sha256}</div>
        </div>
      )}

      {wkFeedback && (
        <div
          data-testid="wellknown-receipt-feedback"
          className={`rounded-md border px-2.5 py-1.5 font-mono text-[10px] ${
            wkFeedback.ok
              ? "border-emerald-200 bg-emerald-50 text-emerald-800"
              : "border-amber-200 bg-amber-50 text-amber-800"
          }`}
        >
          {wkFeedback.text}
        </div>
      )}

      <div className="flex max-h-[340px] min-w-0 flex-col gap-1.5 overflow-y-auto pr-1">
        {receipts.length === 0 ? (
          <div className="rounded-md border border-dashed border-[#E4E4E7] bg-[#FAFAFA] p-4 text-center text-xs text-[#71717A]">
            Flight recorder empty. Execute a scenario to seal the first SHA-256 receipt.
          </div>
        ) : (
          receipts.map((r, idx) => (
            <div
              key={r.receipt_id}
              className="rounded-md border border-[#E4E4E7] bg-[#FAFAFA] p-2 text-[11px]"
            >
              <div className="flex items-center justify-between gap-1">
                <span className="flex items-center gap-1 font-mono font-semibold text-[#09090B]">
                  <Lock className="h-3 w-3 text-[#52525B]" />#{r.seq} {r.tool_name}
                </span>
                <span
                  className={`rounded border px-1.5 py-0.5 font-mono text-[9px] font-semibold ${
                    r.final_decision.includes("ALLOW") || r.final_decision.includes("VERIFIED")
                      ? "border-emerald-200 bg-emerald-50 text-emerald-700"
                      : r.final_decision.includes("PENDING")
                      ? "border-amber-200 bg-amber-50 text-amber-800"
                      : "border-red-200 bg-red-50 text-red-700"
                  }`}
                >
                  {r.final_decision}
                </span>
              </div>
              <div className="mt-1 truncate font-mono text-[10px] text-[#09090B]">
                sha256: {r.receipt_sha256}
              </div>
              <div className="truncate font-mono text-[10px] text-[#71717A]">
                prev: {r.prev_receipt_sha256}
              </div>
              <div className="mt-1 flex items-center justify-between gap-1 font-mono text-[9px] text-[#71717A]">
                <span className="truncate">
                  {r.receipt_id} · {r.risk_tier} ({r.risk_score})
                  {r.wellknown_receipt_id ? ` · WK: ${r.wellknown_receipt_id}` : ""}
                </span>
                <button
                  type="button"
                  data-testid={idx === 0 ? "wellknown-receipt-btn" : undefined}
                  disabled={submittingId === r.receipt_id}
                  onClick={() => handleSubmitWellknown(r.receipt_id)}
                  className="flex shrink-0 items-center gap-1 rounded border border-[#E4E4E7] bg-white px-1.5 py-0.5 font-sans text-[10px] font-medium text-[#09090B] transition hover:bg-[#F4F4F5] disabled:opacity-50"
                >
                  <UploadCloud className="h-2.5 w-2.5 text-[#52525B]" />
                  <span>
                    {submittingId === r.receipt_id
                      ? "Sending..."
                      : r.wellknown_receipt_id
                      ? "Submitted"
                      : "Wellknown Receipt"}
                  </span>
                </button>
              </div>
            </div>
          ))
        )}
      </div>

      {chain && (
        <div className="mt-auto flex items-center justify-between border-t border-[#E4E4E7] pt-2 text-[11px] text-[#71717A]">
          <span className="font-mono">Receipts: {chain.total_receipts}</span>
          <span className={`font-mono font-medium ${chain.valid ? "text-emerald-700" : "text-red-700"}`}>
            {chain.valid ? "WAL CHAIN VERIFIED" : "CHAIN ERROR"}
          </span>
        </div>
      )}
    </div>
  );
}
