"""Stage 2 (CONNECT): Live Wellknown API client with pooled keepalive HTTP & short-TTL live cache."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from typing import Any

import httpx

from backend.config import settings

WELLKNOWN_TIMEOUT_SECONDS = 5.5
WELLKNOWN_SUBMIT_TIMEOUT_SECONDS = 15.0
LIVE_CACHE_TTL_SECONDS = 120.0


def compute_tool_surface_sha256(tools: list[dict[str, Any]]) -> str:
    """Compute canonical SHA-256 fingerprint over an MCP tool surface."""
    normalized = []
    for t in tools:
        normalized.append(
            {
                "name": t.get("name", ""),
                "description": t.get("description", ""),
                "inputSchema": t.get("inputSchema") or t.get("input_schema") or {},
            }
        )
    normalized.sort(key=lambda item: item["name"])
    canonical = json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _extract_agent_identity(
    fallback: str,
    rec_data: dict[str, Any],
    tools_data: dict[str, Any],
) -> tuple[str, str]:
    """Extract (handle_or_slug, display_name) cleanly from Wellknown response payloads."""
    declared = rec_data.get("declared") or {}
    current_surface = tools_data.get("current") or {}
    handle = (
        rec_data.get("handle")
        or rec_data.get("slug")
        or declared.get("slug")
        or tools_data.get("handle")
        or tools_data.get("slug")
        or declared.get("name")
        or current_surface.get("serverName")
        or rec_data.get("id")
        or tools_data.get("id")
        or fallback
    )
    name = declared.get("name") or rec_data.get("name") or current_surface.get("serverName") or handle
    return str(handle), str(name)


class WellknownClient:
    """Async client for Wellknown live agent index & receipt attestation (serverless-safe)."""

    def __init__(self) -> None:
        self.base_url = settings.WELLKNOWN_BASE_URL.rstrip("/")
        self.api_key = settings.WELLKNOWN_API_KEY
        self._lock = threading.Lock()
        self._probe_cache: dict[str, tuple[float, dict[str, Any]]] = {}

    def _headers(self, include_content_type: bool = False) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "User-Agent": f"{settings.APP_NAME}/{settings.APP_VERSION}",
        }
        if include_content_type:
            headers["Content-Type"] = "application/json"
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    async def _request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        timeout: float = WELLKNOWN_TIMEOUT_SECONDS,
    ) -> httpx.Response:
        headers = self._headers(include_content_type=json_body is not None)
        attempts = 2 if method.upper() == "GET" else 1
        last_exc: Exception | None = None
        for attempt in range(attempts):
            try:
                async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
                    return await client.request(method, url, params=params, json=json_body, headers=headers)
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_exc = exc
                if attempt + 1 >= attempts:
                    raise
        assert last_exc is not None
        raise last_exc

    async def check_health(self) -> dict[str, Any]:
        t0 = time.perf_counter()
        try:
            resp = await self._request(
                "GET",
                f"{self.base_url}/api/v1/agents/popcorn-mcp",
            )
            ms = round((time.perf_counter() - t0) * 1000, 1)
            if resp.status_code == 200:
                data = resp.json()
                observed = data.get("observed") or {}
                return {
                    "ok": True,
                    "telemetry_mode": "live",
                    "latency_ms": ms,
                    "probe_status": observed.get("status", "live"),
                }
            return {
                "ok": False,
                "telemetry_mode": "degraded_fallback",
                "latency_ms": ms,
                "error": f"HTTP {resp.status_code}: {resp.text[:240]}",
            }
        except Exception as exc:
            ms = round((time.perf_counter() - t0) * 1000, 1)
            return {
                "ok": False,
                "telemetry_mode": "degraded_fallback",
                "latency_ms": ms,
                "error": f"{type(exc).__name__}: {exc}".strip(": "),
            }

    async def search_agents(
        self,
        query: str,
        status: str = "live",
        protocol: str | None = "mcp",
        limit: int = 8,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        params: dict[str, Any] = {"q": query, "limit": limit}
        if status:
            params["status"] = status
        if protocol:
            params["protocol"] = protocol
        try:
            resp = await self._request("GET", f"{self.base_url}/api/v1/search", params=params)
            ms = round((time.perf_counter() - t0) * 1000, 1)
            if resp.status_code == 200:
                data = resp.json()
                return {
                    "telemetry_mode": "live",
                    "latency_ms": ms,
                    "total": data.get("total", 0),
                    "results": data.get("results", []),
                }
            return {
                "telemetry_mode": "degraded_fallback",
                "latency_ms": ms,
                "total": 0,
                "results": [],
                "error": f"HTTP {resp.status_code}: {resp.text[:240]}",
            }
        except Exception as exc:
            ms = round((time.perf_counter() - t0) * 1000, 1)
            return {
                "telemetry_mode": "degraded_fallback",
                "latency_ms": ms,
                "total": 0,
                "results": [],
                "error": f"{type(exc).__name__}: {exc}".strip(": "),
            }

    async def probe_agent(self, handle_or_id: str, bypass_cache: bool = False) -> dict[str, Any]:
        """Fetch live agent record (and /tools only if needed), with 120s TTL live-only cache."""
        t0 = time.perf_counter()
        if not bypass_cache:
            with self._lock:
                cached = self._probe_cache.get(handle_or_id)
                if cached and (time.monotonic() - cached[0]) < LIVE_CACHE_TTL_SECONDS:
                    hit = dict(cached[1])
                    hit["cache_hit"] = True
                    hit["latency_ms"] = round((time.perf_counter() - t0) * 1000, 1)
                    return hit

        tools_data: dict[str, Any] = {}
        agent_data: dict[str, Any] = {}
        tools_status = 0
        agent_status = 0
        last_error: str | None = None

        try:
            try:
                agent_res = await self._request("GET", f"{self.base_url}/api/v1/agents/{handle_or_id}")
                agent_status = agent_res.status_code
                if agent_status == 200:
                    agent_data = agent_res.json()
            except Exception as exc:
                last_error = f"{type(exc).__name__}: {exc}".strip(": ")

            # Only fetch /tools if /agents/{handle} did not already supply toolSurface/tools
            observed_preview = agent_data.get("observed") or {}
            surface_preview = observed_preview.get("toolSurface") or {}
            if not surface_preview and not observed_preview.get("tools") and agent_status != 404:
                try:
                    tools_res = await self._request("GET", f"{self.base_url}/api/v1/agents/{handle_or_id}/tools")
                    tools_status = tools_res.status_code
                    if tools_status == 200:
                        tools_data = tools_res.json()
                except Exception as exc:
                    err_msg = f"{type(exc).__name__}: {exc}".strip(": ")
                    last_error = f"{last_error}; {err_msg}" if last_error else err_msg

            ms = round((time.perf_counter() - t0) * 1000, 1)

            if agent_status == 404 and (tools_status in (0, 404)):
                return {
                    "telemetry_mode": "live",
                    "found": False,
                    "handle": handle_or_id,
                    "name": handle_or_id,
                    "url": f"{self.base_url}/agents/{handle_or_id}",
                    "status": "unlisted",
                    "status_reason": "Agent record not found in Wellknown index (404).",
                    "latency_ms": ms,
                }

            if not tools_data and not agent_data:
                return {
                    "telemetry_mode": "degraded_fallback",
                    "found": False,
                    "handle": handle_or_id,
                    "name": handle_or_id,
                    "url": f"{self.base_url}/agents/{handle_or_id}",
                    "status": "degraded",
                    "error": last_error or f"Wellknown upstream error: agent={agent_status}, tools={tools_status}",
                    "latency_ms": ms,
                }

            observed = agent_data.get("observed") or {}
            current_surface = tools_data.get("current") or observed.get("toolSurface") or {}
            tools_list = current_surface.get("tools") or observed.get("tools") or []
            authoritative_hash = current_surface.get("hash")

            agent_handle, agent_name = _extract_agent_identity(handle_or_id, agent_data, tools_data)
            wk_status = observed.get("status") or (
                "live" if (tools_list or current_surface) else "recently_observed"
            )
            if wk_status == "unknown":
                wk_status = "live" if (tools_list or current_surface) else "recently_observed"

            hidden_findings_raw = (current_surface.get("hiddenText") or {}).get("findings") or []
            hidden_findings = [
                f if isinstance(f, str) else json.dumps(f, ensure_ascii=False)
                for f in hidden_findings_raw
            ]

            result = {
                "telemetry_mode": "live",
                "found": True,
                "cache_hit": False,
                "id": tools_data.get("id") or agent_data.get("id"),
                "handle": agent_handle,
                "name": agent_name,
                "url": f"{self.base_url}/agents/{agent_handle}",
                "status": wk_status,
                "status_reason": observed.get("statusReason")
                or f"Verified live on Wellknown ({agent_handle}, {len(tools_list)} tools)",
                "last_ok_at": observed.get("lastOkAt") or current_surface.get("lastSeenAt"),
                "schema_sha256": authoritative_hash,
                "tool_count": current_surface.get("toolCount", len(tools_list)),
                "tools": tools_list,
                "hidden_text_findings": hidden_findings,
                "latency_ms": ms,
            }
            with self._lock:
                self._probe_cache[handle_or_id] = (time.monotonic(), result)
            return dict(result)
        except Exception as exc:
            ms = round((time.perf_counter() - t0) * 1000, 1)
            return {
                "telemetry_mode": "degraded_fallback",
                "found": False,
                "handle": handle_or_id,
                "name": handle_or_id,
                "url": f"{self.base_url}/agents/{handle_or_id}",
                "status": "degraded",
                "error": f"{type(exc).__name__}: {exc}".strip(": "),
                "latency_ms": ms,
            }

    async def submit_receipt(self, submission_payload: dict[str, Any]) -> dict[str, Any]:
        """Submit a task receipt to Wellknown POST /api/v1/receipts."""
        t0 = time.perf_counter()
        try:
            resp = await self._request(
                "POST",
                f"{self.base_url}/api/v1/receipts",
                json_body=submission_payload,
                timeout=WELLKNOWN_SUBMIT_TIMEOUT_SECONDS,
            )
            ms = round((time.perf_counter() - t0) * 1000, 1)
            try:
                body = resp.json()
            except Exception:
                body = {"raw": resp.text[:400]}
            if 200 <= resp.status_code < 300:
                return {
                    "ok": True,
                    "telemetry_mode": "live",
                    "status_code": resp.status_code,
                    "latency_ms": ms,
                    "response": body,
                }
            return {
                "ok": False,
                "telemetry_mode": "degraded_fallback",
                "status_code": resp.status_code,
                "latency_ms": ms,
                "error": body.get("error", body) if isinstance(body, dict) else str(body),
            }
        except Exception as exc:
            ms = round((time.perf_counter() - t0) * 1000, 1)
            return {
                "ok": False,
                "telemetry_mode": "degraded_fallback",
                "status_code": 0,
                "latency_ms": ms,
                "error": f"{type(exc).__name__}: {exc}".strip(": "),
            }


wellknown_client = WellknownClient()
