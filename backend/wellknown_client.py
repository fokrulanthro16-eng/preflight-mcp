"""Stage 2 (CONNECT): Live Wellknown API client with pooled keepalive HTTP & short-TTL live cache."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from typing import Any

import anyio
import httpx

from backend.config import settings

WELLKNOWN_TIMEOUT_SECONDS = 6.0
WELLKNOWN_SUBMIT_TIMEOUT_SECONDS = 25.0
LIVE_CACHE_TTL_SECONDS = 45.0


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
    """Thread-safe pooled client for Wellknown live agent index & receipt attestation."""

    def __init__(self) -> None:
        self.base_url = settings.WELLKNOWN_BASE_URL.rstrip("/")
        self.api_key = settings.WELLKNOWN_API_KEY
        self._lock = threading.Lock()
        self._client: httpx.Client | None = None
        self._probe_cache: dict[str, tuple[float, dict[str, Any]]] = {}

    def _get_client(self) -> httpx.Client:
        with self._lock:
            if self._client is None or self._client.is_closed:
                self._client = httpx.Client(
                    timeout=WELLKNOWN_TIMEOUT_SECONDS,
                    follow_redirects=True,
                    limits=httpx.Limits(max_keepalive_connections=10, max_connections=20),
                )
            return self._client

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
        client = self._get_client()
        headers = self._headers(include_content_type=json_body is not None)

        def _do() -> httpx.Response:
            return client.request(method, url, params=params, json=json_body, headers=headers, timeout=timeout)

        return await anyio.to_thread.run_sync(_do)

    async def check_health(self) -> dict[str, Any]:
        t0 = time.perf_counter()
        try:
            resp = await self._request(
                "GET",
                f"{self.base_url}/api/v1/search",
                params={"q": "mcp", "status": "live", "limit": 1},
            )
            ms = round((time.perf_counter() - t0) * 1000, 1)
            if resp.status_code == 200:
                data = resp.json()
                return {
                    "ok": True,
                    "telemetry_mode": "live",
                    "latency_ms": ms,
                    "live_total": data.get("total"),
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
        """Fetch live agent tool surface via pooled HTTP keepalive, with 45s TTL live-only cache."""
        t0 = time.perf_counter()
        if not bypass_cache:
            cached = self._probe_cache.get(handle_or_id)
            if cached and (time.monotonic() - cached[0]) < LIVE_CACHE_TTL_SECONDS:
                hit = dict(cached[1])
                hit["cache_hit"] = True
                hit["latency_ms"] = round((time.perf_counter() - t0) * 1000, 1)
                return hit

        tools_data: dict[str, Any] = {}
        search_hit: dict[str, Any] = {}
        tools_status = 0
        search_status = 0
        last_error: str | None = None

        try:
            try:
                tools_resp = await self._request("GET", f"{self.base_url}/api/v1/agents/{handle_or_id}/tools")
                tools_status = tools_resp.status_code
                if tools_status == 200:
                    tools_data = tools_resp.json()
            except Exception as exc:
                last_error = f"{type(exc).__name__}: {exc}".strip(": ")

            # Fast fallback to /api/v1/search if /tools didn't return 200
            if tools_status != 200:
                try:
                    search_resp = await self._request(
                        "GET",
                        f"{self.base_url}/api/v1/search",
                        params={"q": handle_or_id, "limit": 3},
                    )
                    search_status = search_resp.status_code
                    if search_status == 200:
                        for candidate in search_resp.json().get("results") or []:
                            if candidate.get("handle") == handle_or_id or candidate.get("id") == handle_or_id:
                                search_hit = candidate
                                break
                        if not search_hit and (search_resp.json().get("results") or []):
                            first = search_resp.json()["results"][0]
                            if handle_or_id.lower() in str(first.get("handle", "")).lower():
                                search_hit = first
                except Exception as exc:
                    err_msg = f"{type(exc).__name__}: {exc}".strip(": ")
                    last_error = f"{last_error}; {err_msg}" if last_error else err_msg

            ms = round((time.perf_counter() - t0) * 1000, 1)

            if tools_status == 404 and not search_hit:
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

            if not tools_data and not search_hit:
                return {
                    "telemetry_mode": "degraded_fallback",
                    "found": False,
                    "handle": handle_or_id,
                    "name": handle_or_id,
                    "url": f"{self.base_url}/agents/{handle_or_id}",
                    "status": "degraded",
                    "error": last_error or f"Wellknown upstream error: tools={tools_status}, search={search_status}",
                    "latency_ms": ms,
                }

            current_surface = tools_data.get("current") or {}
            tools_list = current_surface.get("tools") or []
            authoritative_hash = current_surface.get("hash")

            agent_handle, agent_name = _extract_agent_identity(handle_or_id, search_hit, tools_data)
            wk_status = search_hit.get("status") or (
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
                "id": tools_data.get("id") or search_hit.get("id"),
                "handle": agent_handle,
                "name": agent_name,
                "url": f"{self.base_url}/agents/{agent_handle}",
                "status": wk_status,
                "status_reason": search_hit.get("statusReason")
                or f"Verified live on Wellknown ({agent_handle}, {len(tools_list)} tools)",
                "last_ok_at": search_hit.get("lastObservedOkAt") or current_surface.get("lastSeenAt"),
                "schema_sha256": authoritative_hash,
                "tool_count": current_surface.get("toolCount", len(tools_list)),
                "tools": tools_list,
                "hidden_text_findings": hidden_findings,
                "latency_ms": ms,
            }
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
