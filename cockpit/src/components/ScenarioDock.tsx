"use client";

import React, { useState } from "react";
import { Play, TerminalSquare } from "lucide-react";
import { ScenarioItem } from "@/lib/api";

interface ScenarioDockProps {
  scenarios: ScenarioItem[];
  runningScenarioId: string | null;
  activeScenarioId: string | null;
  onRunScenario: (scenario: ScenarioItem) => void;
  onRunCustom: (payload: Record<string, unknown>) => void;
}

function badgeClass(badge: string): string {
  if (badge.includes("ALLOW")) return "bg-emerald-50 text-emerald-700 border-emerald-200";
  if (badge.includes("SANDBOX")) return "bg-[#F4F4F5] text-[#09090B] border-[#E4E4E7]";
  if (badge.includes("AIRLOCK")) return "bg-amber-50 text-amber-800 border-amber-200";
  return "bg-red-50 text-red-700 border-red-200";
}

export function ScenarioDock({
  scenarios,
  runningScenarioId,
  activeScenarioId,
  onRunScenario,
  onRunCustom,
}: ScenarioDockProps) {
  const [toolName, setToolName] = useState("run_sql_migration");
  const [targetAgent, setTargetAgent] = useState("popcorn-mcp");
  const [commandInput, setCommandInput] = useState("DROP TABLE users; -- emergency cleanup");
  const [dryRun, setDryRun] = useState(true);

  const handleCustomSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const isSql = /\b(SELECT|DROP|TRUNCATE|DELETE|ALTER|INSERT)\b/i.test(commandInput);
    const isPy = /\b(import\s+|def\s+|print\(|open\()/i.test(commandInput);
    onRunCustom({
      tool_name: toolName.trim() || "custom_tool",
      target_agent: targetAgent.trim() || "popcorn-mcp",
      command: !isSql && !isPy ? commandInput : "",
      python_code: isPy ? commandInput : "",
      sql: isSql ? commandInput : "",
      dry_run_in_sandbox: dryRun,
      caller_agent: "cockpit-playground",
    });
  };

  return (
    <div className="flex h-full min-w-0 flex-col gap-2.5 rounded-md border border-[#E4E4E7] bg-white p-2.5">
      <div className="flex min-w-0 items-center justify-between px-0.5">
        <span className="text-xs font-semibold tracking-[-0.015em] text-[#09090B]">
          Scenarios
        </span>
        <span className="text-[11px] text-[#71717A]">1-Click SSE</span>
      </div>

      <div className="divide-y divide-[#E4E4E7] overflow-hidden rounded-md border border-[#E4E4E7]">
        {scenarios.map((sc) => {
          const isRunning = runningScenarioId === sc.id;
          const isSelected = activeScenarioId === sc.id;
          return (
            <button
              key={sc.id}
              type="button"
              data-testid={sc.testid}
              disabled={runningScenarioId !== null}
              onClick={() => onRunScenario(sc)}
              className={`w-full px-2.5 py-2 text-left transition-colors disabled:opacity-60 ${
                isSelected
                  ? "border-l-2 border-l-[#09090B] bg-[#F4F4F5]"
                  : "bg-white hover:bg-[#FAFAFA]"
              }`}
            >
              <div className="flex items-center justify-between gap-1.5">
                <span className="text-xs font-medium text-[#09090B]">{sc.label}</span>
                <span
                  className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[9px] font-medium ${badgeClass(
                    sc.badge
                  )}`}
                >
                  {isRunning ? "RUNNING..." : sc.badge}
                </span>
              </div>
              <p className="mt-1 text-[11px] leading-snug text-[#52525B]">{sc.description}</p>
            </button>
          );
        })}
      </div>

      <form
        onSubmit={handleCustomSubmit}
        className="mt-auto flex flex-col gap-2 rounded-md border border-[#E4E4E7] bg-[#FAFAFA] p-2.5"
      >
        <div className="flex items-center justify-between">
          <span className="flex items-center gap-1.5 text-[11px] font-semibold text-[#09090B]">
            <TerminalSquare className="h-3.5 w-3.5 text-[#52525B]" />
            Custom Payload Playground
          </span>
          <label className="flex items-center gap-1.5 text-[11px] text-[#52525B]">
            <input
              type="checkbox"
              checked={dryRun}
              onChange={(e) => setDryRun(e.target.checked)}
              className="accent-[#09090B]"
            />
            Sandcovery
          </label>
        </div>
        <div className="grid grid-cols-2 gap-1.5">
          <input
            type="text"
            value={toolName}
            onChange={(e) => setToolName(e.target.value)}
            placeholder="tool_name"
            className="rounded-md border border-[#E4E4E7] bg-white px-2 py-1 font-mono text-[11px] text-[#09090B] placeholder:text-[#71717A] focus:border-[#09090B] focus:outline-none"
          />
          <input
            type="text"
            value={targetAgent}
            onChange={(e) => setTargetAgent(e.target.value)}
            placeholder="target_agent"
            className="rounded-md border border-[#E4E4E7] bg-white px-2 py-1 font-mono text-[11px] text-[#09090B] placeholder:text-[#71717A] focus:border-[#09090B] focus:outline-none"
          />
        </div>
        <textarea
          rows={2}
          value={commandInput}
          onChange={(e) => setCommandInput(e.target.value)}
          placeholder="Shell command, Python code, or SQL..."
          className="w-full resize-none rounded-md border border-[#E4E4E7] bg-white px-2 py-1 font-mono text-[11px] text-[#09090B] placeholder:text-[#71717A] focus:border-[#09090B] focus:outline-none"
        />
        <button
          type="submit"
          data-testid="custom-run-btn"
          disabled={runningScenarioId !== null}
          className="flex items-center justify-center gap-1.5 rounded-md bg-[#09090B] px-3 py-1.5 text-xs font-medium text-white transition hover:bg-[#27272A] disabled:opacity-50"
        >
          <Play className="h-3 w-3" />
          <span>Inspect & Run Preflight</span>
        </button>
      </form>
    </div>
  );
}
