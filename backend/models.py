"""Pydantic models for preflight-mcp pipeline, ledger, and API."""

from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field

RiskTier = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
FinalDecision = Literal[
    "ALLOW",
    "SANDBOX_VERIFIED",
    "PENDING_HUMAN_APPROVAL",
    "BLOCKED_OFFLINE",
    "BLOCKED_SURFACE_DRIFT",
    "DENIED_AND_QUARANTINED",
    "APPROVED_BREAK_GLASS",
]


class PreflightRequest(BaseModel):
    tool_name: str = Field(..., min_length=1, max_length=120)
    target_agent: str = Field(default="popcorn-mcp", max_length=160)
    command: str = Field(default="")
    python_code: str = Field(default="")
    sql: str = Field(default="")
    arguments: dict[str, Any] = Field(default_factory=dict)
    file_paths: list[str] = Field(default_factory=list)
    outbound_urls: list[str] = Field(default_factory=list)
    declared_tools: list[dict[str, Any]] | None = Field(default=None)
    dry_run_in_sandbox: bool = Field(default=True)
    scenario_id: str | None = Field(default=None)
    caller_agent: str = Field(default="autonomous-agent-01")
    ledger_snapshot: list[dict[str, Any]] | None = Field(default=None)


class MatchedRule(BaseModel):
    rule_id: str
    severity: RiskTier
    weight: int
    summary: str
    evidence: str


class BlastRadius(BaseModel):
    files_at_risk: list[str] = Field(default_factory=list)
    network_targets: list[str] = Field(default_factory=list)
    data_exposure_risk: str = "NONE"
    reversible: bool = True


class PolicyResult(BaseModel):
    risk_tier: RiskTier
    risk_score: int = Field(ge=0, le=100)
    matched_rules: list[MatchedRule] = Field(default_factory=list)
    blast_radius: BlastRadius = Field(default_factory=BlastRadius)
    required_controls: list[str] = Field(default_factory=list)
    ast_findings: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0


class ConnectResult(BaseModel):
    target_agent: str
    wellknown_status: str = "unknown"
    wellknown_id: str | None = None
    wellknown_handle: str | None = None
    wellknown_url: str | None = None
    tool_count: int | None = None
    status_reason: str | None = None
    schema_sha256: str | None = None
    baseline_sha256: str | None = None
    drift_detected: bool = False
    drift_details: list[str] = Field(default_factory=list)
    hidden_text_findings: list[str] = Field(default_factory=list)
    blocked: bool = False
    block_reason: str | None = None
    telemetry_mode: Literal["live", "degraded_fallback", "local_only"] = "live"
    error_detail: str | None = None
    latency_ms: float = 0.0


class SandboxTelemetry(BaseModel):
    provider: Literal["sandcovery", "none", "degraded_fallback"] = "none"
    sandbox_id: str | None = None
    cloud_provider: str | None = None
    provider_sandbox_id: str | None = None
    slug: str | None = None
    status: str | None = None
    vcpu: int | None = None
    memory_mib: int | None = None
    ttl_seconds: int | None = None
    cost_estimated_micro_usd: int | None = None
    provision_ms: float = 0.0
    exec_exit_code: int | None = None
    exec_stdout: str = ""
    exec_stderr: str = ""
    exec_duration_ms: float = 0.0
    destroyed: bool = False
    telemetry_mode: Literal["live", "degraded_fallback", "skipped"] = "skipped"
    error_detail: str | None = None
    blast_radius_diff: list[str] = Field(default_factory=list)
    total_ms: float = 0.0


class AirlockDecisionRequest(BaseModel):
    receipt_id: str | None = Field(default=None)
    decision: Literal["DENY", "APPROVE"]
    reviewer: str = Field(default="security-operator", min_length=1, max_length=80)
    note: str = Field(default="", max_length=500)
    receipt_snapshot: dict[str, Any] | None = Field(default=None)
    ledger_snapshot: list[dict[str, Any]] | None = Field(default=None)


class LedgerSnapshotRequest(BaseModel):
    receipt_id: str | None = Field(default=None)
    receipt_snapshot: dict[str, Any] | None = Field(default=None)
    ledger_snapshot: list[dict[str, Any]] | None = Field(default=None)


class WellknownWebhookEvent(BaseModel):
    event: Literal["agent.status_changed", "agent.tool_surface_changed"]
    agent_handle: str
    agent_id: str | None = None
    status: str | None = None
    tools: list[dict[str, Any]] | None = None
    schema_sha256: str | None = None
    summary: str | None = None


class PreflightResponse(BaseModel):
    receipt_id: str
    receipt_sha256: str
    prev_receipt_sha256: str
    seq: int
    created_at: str
    scenario_id: str | None = None
    tool_name: str
    target_agent: str
    final_decision: FinalDecision
    airlock_required: bool = False
    airlock_status: str = "NOT_REQUIRED"
    reason: PolicyResult
    connect: ConnectResult
    act: SandboxTelemetry
    stage_latencies_ms: dict[str, float] = Field(default_factory=dict)
    total_ms: float = 0.0
    receipt: dict[str, Any] | None = None
    airlock_item: dict[str, Any] | None = None
    wire_events: list[dict[str, Any]] = Field(default_factory=list)
