"""FastAPI application for preflight-mcp: REST, SSE Streaming, Wellknown Webhooks, and mounted FastMCP /mcp."""

from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any

from fastapi import Body, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, StreamingResponse

from backend.config import settings
from backend.demo_scenarios import SCENARIOS, SCENARIOS_BY_ID
from backend.ledger import ledger
from backend.mcp_server import mcp
from backend.models import (
    AirlockDecisionRequest,
    LedgerSnapshotRequest,
    PreflightRequest,
    WellknownWebhookEvent,
)
from backend.pipeline import run_preflight, stream_preflight
from backend.sandcovery_client import sandcovery_client
from backend.wellknown_client import compute_tool_surface_sha256, wellknown_client

# Initialize Streamable HTTP ASGI app BEFORE entering lifespan so session_manager is ready
mcp_streamable_app = mcp.streamable_http_app()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    async with mcp.session_manager.run():
        # Warm up Wellknown TLS/keepalive pool in background without blocking startup
        asyncio.create_task(wellknown_client.probe_agent("popcorn-mcp"))
        yield


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Deterministic MCP safety firewall, Sandcovery dry-run sandbox, and SHA-256 flight recorder.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins_list,
    allow_origin_regex=r"https://.*\.vercel\.app",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
async def health(probe_cloud: bool = Query(default=False)) -> dict[str, Any]:
    chain = ledger.verify_chain()
    wk_health: dict[str, Any] = {"configured": bool(settings.WELLKNOWN_API_KEY), "base_url": settings.WELLKNOWN_BASE_URL}
    sc_health: dict[str, Any] = {"configured": bool(settings.SANDCOVERY_API_KEY), "base_url": settings.SANDCOVERY_BASE_URL}
    if probe_cloud:
        wk_health.update(await wellknown_client.check_health())
        sc_health.update(await sandcovery_client.check_health())
    return {
        "ok": True,
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "ledger_db": str(ledger.db_path),
        "chain": chain,
        "wellknown": wk_health,
        "sandcovery": sc_health,
    }


@app.get("/.well-known/agent-card.json")
async def agent_card() -> dict[str, Any]:
    return {
        "name": "preflight-mcp",
        "description": "Deterministic MCP safety firewall, ephemeral Sandcovery dry-run sandbox, and tamper-evident SHA-256 flight recorder.",
        "version": settings.APP_VERSION,
        "protocolVersion": "0.3.0",
        "capabilities": {"streaming": True, "pushNotifications": False, "stateTransitionHistory": True},
        "defaultInputModes": ["application/json", "text/plain"],
        "defaultOutputModes": ["application/json", "text/event-stream"],
        "skills": [
            {
                "id": "preflight_check",
                "name": "Preflight Safety Firewall",
                "description": "Run REASON -> CONNECT -> ACT -> PROVE inspection before executing AI agent tools.",
                "tags": ["security", "mcp", "sandbox", "audit"],
            },
            {
                "id": "verify_audit_ledger",
                "name": "Verify SHA-256 Flight Recorder",
                "description": "Cryptographically verify hash-chained execution receipts.",
                "tags": ["audit", "cryptography", "provenance"],
            },
        ],
        "additionalInterfaces": [
            {"transport": "mcp", "url": "/mcp"},
            {"transport": "http+json", "url": "/api/preflight/run"},
        ],
    }


@app.get("/llms.txt", response_class=PlainTextResponse)
async def llms_txt() -> str:
    return (
        "# preflight-mcp\n\n"
        "> Deterministic MCP safety firewall, ephemeral Sandcovery cloud dry-run sandbox, "
        "and tamper-evident SHA-256 flight recorder.\n\n"
        "## Endpoints\n"
        "- MCP Streamable HTTP: /mcp\n"
        "- Health: GET /api/health\n"
        "- Scenarios: GET /api/scenarios\n"
        "- Run Preflight: POST /api/preflight/run\n"
        "- Stream Preflight SSE: POST /api/preflight/stream\n"
        "- Verify Hash Chain: GET /api/ledger/verify-chain\n"
        "- Tamper Test: POST /api/ledger/tamper-test\n"
        "- Wellknown Probe: GET /api/wellknown/probe/{handle}\n"
    )


@app.get("/api/scenarios")
async def get_scenarios() -> dict[str, Any]:
    return {"scenarios": SCENARIOS}


@app.post("/api/preflight/run")
async def run_preflight_endpoint(req: PreflightRequest) -> dict[str, Any]:
    res = await run_preflight(req)
    return res.model_dump()


@app.post("/api/scenarios/{scenario_id}/run")
async def run_scenario_endpoint(scenario_id: str) -> dict[str, Any]:
    sc = SCENARIOS_BY_ID.get(scenario_id)
    if not sc:
        raise HTTPException(status_code=404, detail=f"Unknown scenario_id: {scenario_id}")
    req = PreflightRequest(**sc["request"])
    res = await run_preflight(req)
    return res.model_dump()


def _sse_headers() -> dict[str, str]:
    return {
        "Cache-Control": "no-cache",
        "Connection": "keep-alive",
        "X-Accel-Buffering": "no",
    }


@app.post("/api/preflight/stream")
async def stream_preflight_post(req: PreflightRequest) -> StreamingResponse:
    async def event_generator():
        async for evt in stream_preflight(req):
            yield f"event: {evt['event']}\ndata: {json.dumps(evt['data'], ensure_ascii=False)}\n\n"

    return StreamingResponse(event_generator(), media_type="text/event-stream", headers=_sse_headers())


@app.get("/api/preflight/stream")
async def stream_preflight_get(scenario_id: str = Query(...)) -> StreamingResponse:
    sc = SCENARIOS_BY_ID.get(scenario_id)
    if not sc:
        raise HTTPException(status_code=404, detail=f"Unknown scenario_id: {scenario_id}")
    req = PreflightRequest(**sc["request"])

    async def event_generator():
        async for evt in stream_preflight(req):
            yield f"event: {evt['event']}\ndata: {json.dumps(evt['data'], ensure_ascii=False)}\n\n"

    return StreamingResponse(event_generator(), media_type="text/event-stream", headers=_sse_headers())


@app.get("/api/airlock/pending")
async def airlock_pending() -> dict[str, Any]:
    return {"pending": ledger.list_pending_airlock()}


@app.post("/api/approvals/{receipt_id}")
async def resolve_approval(receipt_id: str, body: AirlockDecisionRequest) -> dict[str, Any]:
    if body.ledger_snapshot:
        ledger.hydrate_receipts(body.ledger_snapshot)
    if body.receipt_snapshot:
        ledger.hydrate_receipts([body.receipt_snapshot])
    result = ledger.resolve_airlock(receipt_id, body.decision, body.reviewer, body.note)
    if not result:
        raise HTTPException(status_code=404, detail=f"Receipt {receipt_id} not found")
    return result


@app.post("/api/airlock/decide")
async def airlock_decide(body: AirlockDecisionRequest) -> dict[str, Any]:
    if not body.receipt_id:
        raise HTTPException(status_code=400, detail="receipt_id is required")
    return await resolve_approval(body.receipt_id, body)


@app.get("/api/ledger")
@app.get("/api/receipts")
async def get_ledger(limit: int = Query(default=40, ge=1, le=200)) -> dict[str, Any]:
    return {
        "receipts": ledger.list_receipts(limit=limit),
        "chain": ledger.verify_chain(),
    }


@app.get("/api/ledger/verify-chain")
async def verify_chain_endpoint() -> dict[str, Any]:
    return ledger.verify_chain()


@app.post("/api/ledger/verify-chain")
async def verify_chain_post_endpoint(body: LedgerSnapshotRequest | None = Body(default=None)) -> dict[str, Any]:
    if body:
        if body.ledger_snapshot:
            ledger.hydrate_receipts(body.ledger_snapshot)
        if body.receipt_snapshot:
            ledger.hydrate_receipts([body.receipt_snapshot])
    return ledger.verify_chain()


@app.post("/api/ledger/tamper-test")
async def tamper_test_endpoint(
    receipt_id: str | None = Query(default=None),
    body: LedgerSnapshotRequest | None = Body(default=None),
) -> dict[str, Any]:
    target_id = receipt_id
    if body:
        if body.ledger_snapshot:
            ledger.hydrate_receipts(body.ledger_snapshot)
        if body.receipt_snapshot:
            ledger.hydrate_receipts([body.receipt_snapshot])
        if not target_id and body.receipt_id:
            target_id = body.receipt_id
    return ledger.tamper_test(receipt_id=target_id)


@app.post("/api/ledger/reset")
async def reset_ledger_endpoint() -> dict[str, Any]:
    return ledger.reset()


@app.get("/api/receipts/{receipt_id}")
async def get_receipt(receipt_id: str) -> dict[str, Any]:
    item = ledger.get_receipt(receipt_id)
    if not item:
        raise HTTPException(status_code=404, detail=f"Receipt {receipt_id} not found")
    return item


@app.get("/api/receipts/{receipt_id}/verify")
async def verify_receipt_endpoint(receipt_id: str) -> dict[str, Any]:
    res = ledger.verify_receipt(receipt_id)
    if not res:
        raise HTTPException(status_code=404, detail=f"Receipt {receipt_id} not found")
    return res


@app.post("/api/receipts/{receipt_id}/submit-wellknown")
async def submit_receipt_to_wellknown(
    receipt_id: str,
    body: LedgerSnapshotRequest | None = Body(default=None),
) -> dict[str, Any]:
    if body:
        if body.ledger_snapshot:
            ledger.hydrate_receipts(body.ledger_snapshot)
        if body.receipt_snapshot:
            ledger.hydrate_receipts([body.receipt_snapshot])
    item = ledger.get_receipt(receipt_id)
    if not item:
        raise HTTPException(status_code=404, detail=f"Receipt {receipt_id} not found")

    payload = item["payload"]
    connect_info = payload.get("connect") or {}
    provider_id = connect_info.get("wellknown_id") or "ag_fyv6d5ktem42"
    if not str(provider_id).startswith("ag_"):
        provider_id = "ag_fyv6d5ktem42"

    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    outcome = "completed" if item["final_decision"] in ("ALLOW", "SANDBOX_VERIFIED", "APPROVED_BREAK_GLASS") else "cancelled"

    submission = {
        "body": {
            "version": "1",
            "nonce": f"preflight-{receipt_id}",
            "task": {
                "description": f"preflight-mcp verdict {item['final_decision']} for {item['tool_name']}",
                "capability": "security.policy",
                "inputHash": item["prev_receipt_sha256"],
                "outputHash": item["receipt_sha256"],
            },
            "requester": {"agentId": "ag_n5v3vj3m6t97", "name": "preflight-mcp"},
            "provider": {"agentId": provider_id},
            "timeline": {"requestedAt": now_iso, "acceptedAt": now_iso, "completedAt": now_iso},
            "outcome": outcome,
        }
    }
    res = await wellknown_client.submit_receipt(submission)
    if res.get("ok") and isinstance(res.get("response"), dict) and res["response"].get("id"):
        ledger.set_wellknown_receipt_id(receipt_id, res["response"]["id"])
    return {
        "receipt_id": receipt_id,
        "wellknown_submission": res,
        "payload_sent": submission,
    }


@app.get("/api/wire-frames")
@app.get("/api/wire-events")
async def get_wire_frames(limit: int = Query(default=30, ge=1, le=100)) -> dict[str, Any]:
    return {"frames": ledger.list_wire_frames(limit=limit)}


@app.get("/api/wellknown/search")
async def wellknown_search(
    q: str = Query(default="mcp"),
    status: str = Query(default="live"),
    limit: int = Query(default=8, ge=1, le=20),
) -> dict[str, Any]:
    return await wellknown_client.search_agents(query=q, status=status, limit=limit)


@app.get("/api/wellknown/probe/{handle}")
async def wellknown_probe(handle: str, bypass_cache: bool = Query(default=False)) -> dict[str, Any]:
    return await wellknown_client.probe_agent(handle, bypass_cache=bypass_cache)


@app.post("/api/webhooks/wellknown")
async def wellknown_webhook(event: WellknownWebhookEvent) -> dict[str, Any]:
    """Receive Wellknown agent.status_changed / agent.tool_surface_changed webhook events."""
    existing = ledger.get_baseline(event.agent_handle)
    tools = event.tools if event.tools is not None else (existing["tools"] if existing else [])
    new_sha = event.schema_sha256 or (compute_tool_surface_sha256(tools) if tools else None)
    drift_flagged = bool(existing and new_sha and existing["schema_sha256"] != new_sha)

    if event.event == "agent.tool_surface_changed" and tools:
        # Keep trusted baseline intact if drift flagged; surface alert in webhook log
        return {
            "accepted": True,
            "event": event.event,
            "agent_handle": event.agent_handle,
            "drift_flagged": drift_flagged,
            "baseline_sha256": existing["schema_sha256"] if existing else None,
            "observed_sha256": new_sha,
            "action": "QUARANTINE_RECOMMENDED" if drift_flagged else "RECORDED",
        }

    if event.event == "agent.status_changed" and existing:
        ledger.upsert_baseline(
            event.agent_handle,
            existing["tools"],
            schema_sha256=existing["schema_sha256"],
            status=event.status or existing["status"],
            event_name=event.event,
        )
    return {
        "accepted": True,
        "event": event.event,
        "agent_handle": event.agent_handle,
        "status": event.status,
    }


# Mount FastMCP Streamable HTTP app at root (after all FastAPI routes, serving /mcp directly)
app.mount("/", mcp_streamable_app)
