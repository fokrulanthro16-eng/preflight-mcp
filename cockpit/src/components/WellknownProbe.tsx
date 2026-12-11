"use client";

import React, { useState } from "react";
import { Search, Globe, Loader2, ShieldCheck } from "lucide-react";
import { fetchJson } from "@/lib/api";

interface SearchHit {
  id: string;
  handle: string;
  name: string;
  status: string;
  statusReason?: string;
  primaryEndpointUrl?: string;
}

interface ProbeResponse {
  telemetry_mode: string;
  found: boolean;
  handle: string;
  status: string;
  status_reason?: string;
  schema_sha256?: string;
  tool_count?: number;
  latency_ms?: number;
  error?: string;
}

export function WellknownProbe() {
  const [query, setQuery] = useState("mcp");
  const [searching, setSearching] = useState(false);
  const [results, setResults] = useState<SearchHit[]>([]);
  const [probeResult, setProbeResult] = useState<ProbeResponse | null>(null);
  const [probingHandle, setProbingHandle] = useState<string | null>(null);

  const runSearch = async (e: React.FormEvent) => {
    e.preventDefault();
    setSearching(true);
    try {
      const res = await fetchJson<{ results: SearchHit[] }>(
        `/api/wellknown/search?q=${encodeURIComponent(query)}&status=live&limit=6`
      );
      setResults(res.results || []);
    } finally {
      setSearching(false);
    }
  };

  const runProbe = async (handle: string) => {
    setProbingHandle(handle);
    try {
      const res = await fetchJson<ProbeResponse>(
        `/api/wellknown/probe/${encodeURIComponent(handle)}`
      );
      setProbeResult(res);
    } finally {
      setProbingHandle(null);
    }
  };

  return (
    <div className="flex h-full flex-col gap-2.5">
      <form onSubmit={runSearch} className="flex gap-1.5">
        <input
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search Wellknown live MCP index..."
          className="flex-1 rounded-md border border-[#E4E4E7] bg-white px-2.5 py-1.5 text-xs text-[#09090B] placeholder:text-[#71717A] focus:border-[#09090B] focus:outline-none"
        />
        <button
          type="submit"
          disabled={searching}
          className="flex items-center gap-1 rounded-md bg-[#09090B] px-2.5 py-1.5 text-xs font-medium text-white hover:bg-[#27272A] disabled:opacity-50"
        >
          {searching ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Search className="h-3.5 w-3.5" />}
          <span>Search</span>
        </button>
      </form>

      {probeResult && (
        <div className="rounded-md border border-emerald-200 bg-emerald-50/70 p-2 font-mono text-[11px]">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-1.5 font-semibold text-[#09090B]">
              <ShieldCheck className="h-3.5 w-3.5 text-emerald-700" />
              {probeResult.handle}
            </span>
            <span className="text-[10px] text-emerald-700">
              {probeResult.status.toUpperCase()} · {probeResult.latency_ms}ms
            </span>
          </div>
          {probeResult.schema_sha256 && (
            <div className="mt-1 truncate text-[10px] text-[#52525B]">
              Surface SHA-256: {probeResult.schema_sha256}
            </div>
          )}
          <div className="mt-0.5 text-[10px] text-[#71717A]">
            Tools observed: {probeResult.tool_count ?? 0} · Mode: {probeResult.telemetry_mode}
          </div>
        </div>
      )}

      <div className="flex max-h-[340px] flex-col gap-1.5 overflow-y-auto pr-1">
        {results.length === 0 ? (
          <div className="rounded-md border border-dashed border-[#E4E4E7] bg-[#FAFAFA] p-4 text-center text-xs text-[#71717A]">
            Search Wellknown or click <strong className="font-mono text-[#09090B]">Probe popcorn-mcp</strong> below.
            <div className="mt-2">
              <button
                type="button"
                onClick={() => runProbe("popcorn-mcp")}
                className="rounded-md border border-[#E4E4E7] bg-white px-2.5 py-1 font-mono text-[11px] text-[#09090B] hover:bg-[#F4F4F5]"
              >
                Probe popcorn-mcp
              </button>
            </div>
          </div>
        ) : (
          results.map((hit) => (
            <div
              key={hit.id}
              className="flex items-center justify-between gap-2 rounded-md border border-[#E4E4E7] bg-[#FAFAFA] p-2 text-xs"
            >
              <div className="min-w-0">
                <div className="flex items-center gap-1.5">
                  <Globe className="h-3 w-3 shrink-0 text-emerald-600" />
                  <span className="truncate font-mono font-semibold text-[#09090B]">{hit.handle}</span>
                </div>
                <div className="truncate text-[10px] text-[#71717A]">{hit.statusReason || hit.name}</div>
              </div>
              <button
                type="button"
                disabled={probingHandle === hit.handle}
                onClick={() => runProbe(hit.handle)}
                className="shrink-0 rounded-md border border-[#E4E4E7] bg-white px-2 py-1 text-[11px] font-medium text-[#09090B] hover:bg-[#F4F4F5]"
              >
                {probingHandle === hit.handle ? "..." : "Probe"}
              </button>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
