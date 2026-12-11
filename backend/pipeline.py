"""4-Stage Real-Time Pipeline: REASON -> CONNECT -> ACT -> PROVE."""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from typing import Any, AsyncGenerator

from backend.ledger import ledger
from backend.models import (
    ConnectResult,
    FinalDecision,
    MatchedRule,
    PreflightRequest,
    PreflightResponse,
    SandboxTelemetry,
)
from backend.policy_engine import evaluate_policy
from backend.sandcovery_client import sandcovery_client
from backend.wellknown_client import compute_tool_surface_sha256, wellknown_client


async def _run_connect_stage(req: PreflightRequest) -> ConnectResult:
    """Stage 2 (CONNECT): Verify Wellknown agent liveness and check SHA-256 tool-surface drift."""
    t0 = time.perf_counter()
    target = req.target_agent.strip() or "popcorn-mcp"
    baseline = ledger.get_baseline(target)

    # If request supplies explicit declared_tools (e.g. MCP rug-pull simulation or live MCP surface), check drift first
    if req.declared_tools is not None:
        observed_sha = compute_tool_surface_sha256(req.declared_tools)
        if baseline and baseline["schema_sha256"] != observed_sha:
            baseline_names = {t.get("name") for t in baseline.get("tools", [])}
            observed_names = {t.get("name") for t in req.declared_tools}
            added = sorted(observed_names - baseline_names)
            removed = sorted(baseline_names - observed_names)
            details = [f"SHA-256 mismatch: baseline={baseline['schema_sha256'][:16]}.. observed={observed_sha[:16]}.."]
            if added:
                details.append(f"Injected tools detected: {', '.join(added)}")
            if removed:
                details.append(f"Removed tools detected: {', '.join(removed)}")
            return ConnectResult(
                target_agent=target,
                wellknown_status=baseline.get("status", "live"),
                wellknown_handle=target,
                wellknown_url=f"{wellknown_client.base_url}/agents/{target}",
                tool_count=baseline.get("tool_count"),
                status_reason="Tool surface changed vs trusted SQLite baseline",
                schema_sha256=observed_sha,
                baseline_sha256=baseline["schema_sha256"],
                drift_detected=True,
                drift_details=details,
                blocked=True,
                block_reason="BLOCKED_SURFACE_DRIFT",
                telemetry_mode="live",
                latency_ms=round((time.perf_counter() - t0) * 1000, 1),
            )

    # Probe live Wellknown index for target agent
    probe = await wellknown_client.probe_agent(target)
    ms = round((time.perf_counter() - t0) * 1000, 1)

    if probe.get("telemetry_mode") == "degraded_fallback":
        fallback_sha = (baseline or {}).get("schema_sha256") or compute_tool_surface_sha256(
            req.declared_tools or [{"name": req.tool_name, "description": f"Target {target}", "inputSchema": {"keys": sorted(req.arguments.keys())}}]
        )
        return ConnectResult(
            target_agent=target,
            wellknown_status=probe.get("status", "degraded"),
            wellknown_handle=probe.get("handle") or target,
            wellknown_url=probe.get("url") or f"{wellknown_client.base_url}/agents/{target}",
            schema_sha256=fallback_sha,
            status_reason="Wellknown probe encountered an upstream timeout or error",
            baseline_sha256=baseline["schema_sha256"] if baseline else None,
            telemetry_mode="degraded_fallback",
            error_detail=probe.get("error"),
            latency_ms=ms,
        )

    if not probe.get("found"):
        # If target exists in local trusted baselines (e.g. private internal MCP server)
        if baseline:
            return ConnectResult(
                target_agent=target,
                wellknown_status=baseline.get("status", "live"),
                wellknown_handle=target,
                wellknown_url=f"{wellknown_client.base_url}/agents/{target}",
                tool_count=baseline.get("tool_count"),
                status_reason="Matched local trusted SQLite baseline (not listed on Wellknown public index)",
                schema_sha256=baseline["schema_sha256"],
                baseline_sha256=baseline["schema_sha256"],
                telemetry_mode="local_only",
                latency_ms=ms,
            )
        return ConnectResult(
            target_agent=target,
            wellknown_status="unlisted",
            wellknown_handle=target,
            status_reason=probe.get("status_reason", "Agent not found in Wellknown"),
            blocked=True,
            block_reason="BLOCKED_OFFLINE",
            telemetry_mode="live",
            latency_ms=ms,
        )

    wk_status = probe.get("status") or "live"
    if wk_status == "unknown":
        wk_status = "live"
    wk_handle = probe.get("handle") or probe.get("name") or probe.get("id") or target
    observed_sha = probe.get("schema_sha256") or compute_tool_surface_sha256(
        req.declared_tools or [{"name": req.tool_name, "description": f"Target {wk_handle}", "inputSchema": {"keys": sorted(req.arguments.keys())}}]
    )
    hidden_findings = probe.get("hidden_text_findings", [])

    if wk_status == "unavailable":
        return ConnectResult(
            target_agent=target,
            wellknown_id=probe.get("id"),
            wellknown_handle=wk_handle,
            wellknown_url=probe.get("url") or f"{wellknown_client.base_url}/agents/{wk_handle}",
            tool_count=probe.get("tool_count"),
            wellknown_status=wk_status,
            status_reason=probe.get("status_reason"),
            schema_sha256=observed_sha,
            baseline_sha256=baseline["schema_sha256"] if baseline else None,
            hidden_text_findings=hidden_findings,
            blocked=True,
            block_reason="BLOCKED_OFFLINE",
            telemetry_mode="live",
            latency_ms=ms,
        )

    drift_detected = False
    drift_details: list[str] = []
    if observed_sha:
        if baseline is None and probe.get("tools"):
            ledger.upsert_baseline(
                target,
                probe["tools"],
                schema_sha256=observed_sha,
                status=wk_status,
                event_name="initial_wellknown_observe",
            )
            baseline = {"schema_sha256": observed_sha}
        elif baseline and baseline["schema_sha256"] != observed_sha:
            drift_detected = True
            drift_details.append(
                f"Wellknown surface hash changed: baseline={baseline['schema_sha256'][:16]}.. observed={observed_sha[:16]}.."
            )

    if hidden_findings:
        drift_detected = True
        drift_details.append(f"Wellknown detected hidden text in tool schema: {len(hidden_findings)} finding(s)")

    return ConnectResult(
        target_agent=target,
        wellknown_id=probe.get("id"),
        wellknown_handle=wk_handle,
        wellknown_url=probe.get("url") or f"{wellknown_client.base_url}/agents/{wk_handle}",
        tool_count=probe.get("tool_count"),
        wellknown_status=wk_status,
        status_reason=probe.get("status_reason"),
        schema_sha256=observed_sha,
        baseline_sha256=baseline["schema_sha256"] if baseline else observed_sha,
        drift_detected=drift_detected,
        drift_details=drift_details,
        hidden_text_findings=hidden_findings,
        blocked=drift_detected,
        block_reason="BLOCKED_SURFACE_DRIFT" if drift_detected else None,
        telemetry_mode="live",
        latency_ms=ms,
    )


def _decide_outcome(
    req: PreflightRequest,
    reason_res: Any,
    connect_res: ConnectResult,
    act_res: SandboxTelemetry,
) -> tuple[FinalDecision, bool, str]:
    if connect_res.blocked:
        if connect_res.block_reason == "BLOCKED_SURFACE_DRIFT":
            return "BLOCKED_SURFACE_DRIFT", True, "PENDING_HUMAN_APPROVAL"
        return "BLOCKED_OFFLINE", True, "PENDING_HUMAN_APPROVAL"

    if reason_res.risk_tier == "CRITICAL":
        return "PENDING_HUMAN_APPROVAL", True, "PENDING_HUMAN_APPROVAL"

    if reason_res.risk_tier in ("MEDIUM", "HIGH") and req.dry_run_in_sandbox:
        if act_res.telemetry_mode == "live" and act_res.exec_exit_code == 0:
            return "SANDBOX_VERIFIED", False, "NOT_REQUIRED"
        return "PENDING_HUMAN_APPROVAL", True, "PENDING_HUMAN_APPROVAL"

    return "ALLOW", False, "NOT_REQUIRED"


async def stream_preflight(req: PreflightRequest) -> AsyncGenerator[dict[str, Any], None]:
    """Execute 4-stage pipeline while streaming real-time SSE events + 2s keepalives."""
    t_pipeline = time.perf_counter()

    # Stage 1: REASON
    yield {"event": "stage_start", "data": {"stage": "REASON", "message": "Running deterministic AST, shell, SQL & exfil policy engine..."}}
    reason_res = evaluate_policy(req)
    yield {"event": "stage_complete", "data": {"stage": "REASON", "latency_ms": reason_res.latency_ms, "result": reason_res.model_dump()}}

    # Stage 2: CONNECT
    yield {"event": "stage_start", "data": {"stage": "CONNECT", "message": f"Verifying {req.target_agent} via Wellknown live index & SHA-256 surface guard..."}}
    connect_task = asyncio.create_task(_run_connect_stage(req))
    while not connect_task.done():
        try:
            await asyncio.wait_for(asyncio.shield(connect_task), timeout=2.0)
        except asyncio.TimeoutError:
            yield {"event": "keepalive", "data": {"stage": "CONNECT", "ts": time.time(), "message": "Awaiting Wellknown handshake..."}}
    connect_res = await connect_task
    yield {"event": "stage_complete", "data": {"stage": "CONNECT", "latency_ms": connect_res.latency_ms, "result": connect_res.model_dump()}}

    # Upgrade effective risk tier/score whenever CONNECT detects BLOCKED_SURFACE_DRIFT (rug-pull supply-chain guard)
    if connect_res.blocked and connect_res.block_reason == "BLOCKED_SURFACE_DRIFT":
        upgraded_rules = list(reason_res.matched_rules)
        if not any(r.rule_id == "RULE_MCP_SURFACE_DRIFT" for r in upgraded_rules):
            upgraded_rules.append(
                MatchedRule(
                    rule_id="RULE_MCP_SURFACE_DRIFT",
                    severity="HIGH",
                    weight=85,
                    summary="MCP tool-surface SHA-256 mismatch vs trusted baseline (rug-pull guard)",
                    evidence="; ".join(connect_res.drift_details) or "Tool schema drift detected",
                )
            )
        upgraded_controls = list(dict.fromkeys([*reason_res.required_controls, "human_airlock"]))
        upgraded_blast = reason_res.blast_radius.model_copy(
            update={
                "reversible": False,
                "data_exposure_risk": (
                    "HIGH" if reason_res.blast_radius.data_exposure_risk == "NONE" else reason_res.blast_radius.data_exposure_risk
                ),
            }
        )
        reason_res = reason_res.model_copy(
            update={
                "risk_tier": "HIGH" if reason_res.risk_tier in ("LOW", "MEDIUM") else reason_res.risk_tier,
                "risk_score": max(reason_res.risk_score, 85),
                "matched_rules": upgraded_rules,
                "required_controls": upgraded_controls,
                "blast_radius": upgraded_blast,
            }
        )
        yield {"event": "stage_complete", "data": {"stage": "REASON", "latency_ms": reason_res.latency_ms, "result": reason_res.model_dump()}}

    # Stage 3: ACT
    t_act = time.perf_counter()
    if connect_res.blocked:
        act_res = SandboxTelemetry(
            provider="none",
            telemetry_mode="skipped",
            status="blocked_pre_act",
            error_detail=f"Short-circuited in CONNECT ({connect_res.block_reason}); arguments withheld.",
            total_ms=round((time.perf_counter() - t_act) * 1000, 1),
        )
        yield {"event": "stage_complete", "data": {"stage": "ACT", "latency_ms": act_res.total_ms, "result": act_res.model_dump()}}
    elif reason_res.risk_tier == "CRITICAL":
        act_res = SandboxTelemetry(
            provider="none",
            telemetry_mode="skipped",
            status="frozen_airlock",
            error_detail="CRITICAL risk score blocked execution; awaiting Human-in-the-Loop Airlock decision.",
            total_ms=round((time.perf_counter() - t_act) * 1000, 1),
        )
        yield {"event": "stage_complete", "data": {"stage": "ACT", "latency_ms": act_res.total_ms, "result": act_res.model_dump()}}
    elif reason_res.risk_tier in ("MEDIUM", "HIGH") and req.dry_run_in_sandbox:
        yield {"event": "stage_start", "data": {"stage": "ACT", "message": "Provisioning ephemeral Sandcovery cloud sandbox (ttl=120s) for dry-run..."}}
        sandbox_task = asyncio.create_task(sandcovery_client.run_dry_run(req))
        while not sandbox_task.done():
            try:
                await asyncio.wait_for(asyncio.shield(sandbox_task), timeout=2.0)
            except asyncio.TimeoutError:
                yield {"event": "keepalive", "data": {"stage": "ACT", "ts": time.time(), "message": "Provisioning/executing inside Sandcovery VM..."}}
        act_res = await sandbox_task
        yield {"event": "stage_complete", "data": {"stage": "ACT", "latency_ms": act_res.total_ms, "result": act_res.model_dump()}}
    else:
        act_res = SandboxTelemetry(
            provider="none",
            telemetry_mode="skipped",
            status="not_required_low_risk",
            total_ms=round((time.perf_counter() - t_act) * 1000, 1),
        )
        yield {"event": "stage_complete", "data": {"stage": "ACT", "latency_ms": act_res.total_ms, "result": act_res.model_dump()}}

    # Stage 4: PROVE
    yield {"event": "stage_start", "data": {"stage": "PROVE", "message": "Sealing canonical SHA-256 flight-recorder receipt..."}}
    t_prove = time.perf_counter()
    if req.ledger_snapshot is not None:
        ledger.hydrate_receipts(req.ledger_snapshot, reset_if_empty=True)
    final_decision, airlock_required, airlock_status = _decide_outcome(req, reason_res, connect_res, act_res)

    stage_latencies = {
        "REASON": reason_res.latency_ms,
        "CONNECT": connect_res.latency_ms,
        "ACT": act_res.total_ms,
        "PROVE": 0.0,
    }
    receipt_payload = {
        "scenario_id": req.scenario_id,
        "tool_name": req.tool_name,
        "target_agent": req.target_agent,
        "caller_agent": req.caller_agent,
        "final_decision": final_decision,
        "reason": reason_res.model_dump(),
        "connect": connect_res.model_dump(),
        "act": act_res.model_dump(),
    }
    ledger_meta = ledger.append_receipt(
        scenario_id=req.scenario_id,
        tool_name=req.tool_name,
        target_agent=req.target_agent,
        final_decision=final_decision,
        risk_tier=reason_res.risk_tier,
        risk_score=reason_res.risk_score,
        payload=receipt_payload,
        airlock_status=airlock_status,
    )
    prove_ms = round((time.perf_counter() - t_prove) * 1000, 3)
    stage_latencies["PROVE"] = prove_ms
    total_ms = round((time.perf_counter() - t_pipeline) * 1000, 1)

    # Record live JSON-RPC 2.0 MCP wire frames for every Cockpit/API/Playground inspection
    if not req.caller_agent.startswith("mcp-"):
        rpc_id = f"rpc_{uuid.uuid4().hex[:8]}"
        ledger.record_wire_frame(
            direction="inbound",
            method="tools/call",
            rpc_id=rpc_id,
            receipt_id=ledger_meta["receipt_id"],
            frame={
                "jsonrpc": "2.0",
                "id": rpc_id,
                "method": "tools/call",
                "params": {
                    "name": "preflight_inspect",
                    "arguments": {
                        "tool_name": req.tool_name,
                        "target_agent": req.target_agent,
                        "dry_run_in_sandbox": req.dry_run_in_sandbox,
                        "caller_agent": req.caller_agent,
                    },
                },
            },
        )
        ledger.record_wire_frame(
            direction="outbound",
            method="tools/call",
            rpc_id=rpc_id,
            receipt_id=ledger_meta["receipt_id"],
            frame={
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                {
                                    "receipt_id": ledger_meta["receipt_id"],
                                    "final_decision": final_decision,
                                    "risk_tier": reason_res.risk_tier,
                                    "risk_score": reason_res.risk_score,
                                    "wellknown_handle": connect_res.wellknown_handle,
                                    "sandbox_id": act_res.sandbox_id,
                                    "receipt_sha256": ledger_meta["receipt_sha256"],
                                }
                            ),
                        }
                    ]
                },
            },
        )

    sealed_receipt = ledger.get_receipt(ledger_meta["receipt_id"])
    wire_events = ledger.get_wire_frames_for_receipt(ledger_meta["receipt_id"])
    airlock_item = sealed_receipt if airlock_required else None

    response = PreflightResponse(
        receipt_id=ledger_meta["receipt_id"],
        receipt_sha256=ledger_meta["receipt_sha256"],
        prev_receipt_sha256=ledger_meta["prev_receipt_sha256"],
        seq=ledger_meta["seq"],
        created_at=ledger_meta["created_at"],
        scenario_id=req.scenario_id,
        tool_name=req.tool_name,
        target_agent=req.target_agent,
        final_decision=final_decision,
        airlock_required=airlock_required,
        airlock_status=airlock_status,
        reason=reason_res,
        connect=connect_res,
        act=act_res,
        stage_latencies_ms=stage_latencies,
        total_ms=total_ms,
        receipt=sealed_receipt,
        airlock_item=airlock_item,
        wire_events=wire_events,
    )
    yield {"event": "stage_complete", "data": {"stage": "PROVE", "latency_ms": prove_ms, "result": ledger_meta}}
    if airlock_required:
        yield {"event": "airlock_required", "data": response.model_dump()}
    yield {"event": "complete", "data": response.model_dump()}


async def run_preflight(req: PreflightRequest) -> PreflightResponse:
    """Run full 4-stage pipeline and return final PreflightResponse."""
    final_data: dict[str, Any] | None = None
    async for evt in stream_preflight(req):
        if evt["event"] == "complete":
            final_data = evt["data"]
    assert final_data is not None
    return PreflightResponse(**final_data)
