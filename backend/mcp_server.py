"""Genuine FastMCP Server for preflight-mcp (stdio + Streamable HTTP/SSE) with JSON-RPC wire capture."""

from __future__ import annotations

import json
import uuid
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

from backend.ledger import ledger
from backend.models import PreflightRequest
from backend.pipeline import run_preflight
from backend.policy_engine import evaluate_policy
from backend.wellknown_client import wellknown_client

mcp = FastMCP(
    name="preflight-mcp",
    instructions=(
        "Deterministic MCP safety firewall, ephemeral Sandcovery cloud dry-run sandbox, "
        "and tamper-evident SHA-256 flight recorder."
    ),
    host="0.0.0.0",
    streamable_http_path="/mcp",
    json_response=True,
    stateless_http=True,
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
)


def _capture_wire(method: str, params: dict[str, Any], result: Any, receipt_id: str | None = None) -> None:
    rpc_id = f"rpc_{uuid.uuid4().hex[:8]}"
    ledger.record_wire_frame(
        direction="inbound",
        method="tools/call",
        rpc_id=rpc_id,
        receipt_id=receipt_id,
        frame={
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": "tools/call",
            "params": {"name": method, "arguments": params},
        },
    )
    ledger.record_wire_frame(
        direction="outbound",
        method="tools/call",
        rpc_id=rpc_id,
        receipt_id=receipt_id,
        frame={
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)[:1800]}]},
        },
    )


@mcp.tool()
async def preflight_check(
    tool_name: str,
    target_agent: str = "popcorn-mcp",
    command: str = "",
    python_code: str = "",
    sql: str = "",
    dry_run_in_sandbox: bool = True,
    caller_agent: str = "mcp-client",
) -> str:
    """Run full 4-stage REASON -> CONNECT -> ACT -> PROVE safety firewall check and seal SHA-256 receipt."""
    return await preflight_inspect(
        tool_name=tool_name,
        target_agent=target_agent,
        command=command,
        python_code=python_code,
        sql=sql,
        dry_run_in_sandbox=dry_run_in_sandbox,
        caller_agent=caller_agent,
    )


@mcp.tool()
async def preflight_inspect(
    tool_name: str,
    target_agent: str = "popcorn-mcp",
    command: str = "",
    python_code: str = "",
    sql: str = "",
    dry_run_in_sandbox: bool = True,
    caller_agent: str = "mcp-client",
) -> str:
    """Inspect a proposed agent tool call through REASON -> CONNECT -> ACT -> PROVE and seal SHA-256 receipt."""
    scoped_caller = caller_agent if caller_agent.startswith("mcp-") else f"mcp-{caller_agent}"
    req = PreflightRequest(
        tool_name=tool_name,
        target_agent=target_agent,
        command=command,
        python_code=python_code,
        sql=sql,
        dry_run_in_sandbox=dry_run_in_sandbox,
        caller_agent=scoped_caller,
    )
    res = await run_preflight(req)
    out = res.model_dump()
    _capture_wire(
        "preflight_inspect",
        {"tool_name": tool_name, "target_agent": target_agent, "command": command, "dry_run_in_sandbox": dry_run_in_sandbox},
        {"receipt_id": res.receipt_id, "final_decision": res.final_decision, "risk_score": res.reason.risk_score, "receipt_sha256": res.receipt_sha256},
        receipt_id=res.receipt_id,
    )
    return json.dumps(out, indent=2)


@mcp.tool()
async def inspect_policy(
    tool_name: str = "custom_tool",
    command: str = "",
    python_code: str = "",
    sql: str = "",
) -> str:
    """Run deterministic <5ms AST, shell, SQL, and secret-exfiltration policy inspection (REASON stage)."""
    req = PreflightRequest(tool_name=tool_name, command=command, python_code=python_code, sql=sql)
    res = evaluate_policy(req).model_dump()
    _capture_wire("inspect_policy", {"tool_name": tool_name, "command": command}, res)
    return json.dumps(res, indent=2)


@mcp.tool()
async def probe_wellknown_agent(handle_or_query: str) -> str:
    """Probe a live MCP server or agent on Wellknown for liveness and SHA-256 tool-surface fingerprint."""
    probe = await wellknown_client.probe_agent(handle_or_query)
    if not probe.get("found"):
        search = await wellknown_client.search_agents(handle_or_query, status="live", limit=5)
        result = {"probe": probe, "search_fallback": search}
    else:
        result = probe
    _capture_wire("probe_wellknown_agent", {"handle_or_query": handle_or_query}, {"handle": handle_or_query, "status": result.get("status")})
    return json.dumps(result, indent=2)


@mcp.tool()
async def verify_audit_ledger(receipt_id: str = "") -> str:
    """Verify SHA-256 hash-chain integrity for a single receipt or the entire flight-recorder ledger."""
    if receipt_id.strip():
        out = ledger.verify_receipt(receipt_id.strip()) or {"error": "Receipt not found", "receipt_id": receipt_id}
    else:
        out = ledger.verify_chain()
    _capture_wire("verify_audit_ledger", {"receipt_id": receipt_id}, out, receipt_id=receipt_id or None)
    return json.dumps(out, indent=2)


if __name__ == "__main__":
    mcp.run(transport="stdio")
