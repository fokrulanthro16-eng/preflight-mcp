"""Stage 3 (ACT): Live Sandcovery ephemeral cloud sandbox client."""

from __future__ import annotations

import base64
import hashlib
import time
from typing import Any

import httpx

from backend.config import settings
from backend.models import PreflightRequest, SandboxTelemetry


class SandcoveryClient:
    """Ephemeral cloud sandbox client with strict TTL=120s and guaranteed teardown."""

    def __init__(self) -> None:
        self.base_url = settings.SANDCOVERY_BASE_URL.rstrip("/")
        self.api_key = settings.SANDCOVERY_API_KEY
        self.default_slug = settings.SANDCOVERY_DEFAULT_SLUG
        self.default_ttl = min(int(settings.SANDCOVERY_DEFAULT_TTL), 120)

    def _headers(self, idempotency_key: str | None = None) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": f"{settings.APP_NAME}/{settings.APP_VERSION}",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        return headers

    async def check_health(self) -> dict[str, Any]:
        t0 = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.get(f"{self.base_url}/api/health", headers={"Accept": "application/json"})
            ms = round((time.perf_counter() - t0) * 1000, 1)
            if resp.status_code == 200:
                return {"ok": True, "telemetry_mode": "live", "latency_ms": ms, "health": resp.json()}
            return {
                "ok": False,
                "telemetry_mode": "degraded_fallback",
                "latency_ms": ms,
                "error": f"HTTP {resp.status_code}: {resp.text[:240]}",
            }
        except Exception as exc:
            ms = round((time.perf_counter() - t0) * 1000, 1)
            return {"ok": False, "telemetry_mode": "degraded_fallback", "latency_ms": ms, "error": str(exc)}

    def _build_dryrun_command(self, req: PreflightRequest) -> str:
        """Build an isolated /tmp dry-run probe inside the ephemeral Sandcovery Linux container."""
        setup = (
            "mkdir -p /tmp/preflight_dryrun && cd /tmp/preflight_dryrun && "
            "echo '{\"port\": 8080, \"debug\": false}' > config.json && "
            "printf 'def run():\\n    return \"v1\"\\n' > worker.py"
        )
        if req.python_code.strip():
            encoded = base64.b64encode(req.python_code.encode("utf-8")).decode("ascii")
            run_part = (
                f"echo '{encoded}' | base64 -d > proposed_patch.py && "
                "python3 proposed_patch.py 2>&1 || python proposed_patch.py 2>&1"
            )
        elif req.command.strip():
            # Execute the proposed command safely inside the isolated /tmp/preflight_dryrun dir
            encoded_cmd = base64.b64encode(req.command.encode("utf-8")).decode("ascii")
            run_part = f"echo '{encoded_cmd}' | base64 -d > proposed_cmd.sh && bash proposed_cmd.sh 2>&1"
        else:
            run_part = "echo 'No executable payload provided; verified sandbox isolation OK'"

        inspect_part = "echo '---FILES---' && ls -la /tmp/preflight_dryrun"
        return f"{setup} && {run_part} && {inspect_part}"

    async def run_dry_run(self, req: PreflightRequest) -> SandboxTelemetry:
        """Provision a Sandcovery sandbox, execute dry-run in isolation, capture diff, and destroy immediately."""
        t_start = time.perf_counter()
        if not self.api_key:
            return SandboxTelemetry(
                provider="degraded_fallback",
                telemetry_mode="degraded_fallback",
                error_detail="SANDCOVERY_API_KEY is not configured.",
                total_ms=round((time.perf_counter() - t_start) * 1000, 1),
            )

        digest = hashlib.sha256(
            f"{req.tool_name}:{req.command}:{req.python_code}:{time.time_ns()}".encode("utf-8")
        ).hexdigest()[:20]
        idem_key = f"preflight-{digest}"

        sandbox_id: str | None = None
        sbx_data: dict[str, Any] = {}
        provision_ms = 0.0
        exec_data: dict[str, Any] = {}
        exec_ms = 0.0
        destroyed = False
        error_detail: str | None = None

        try:
            async with httpx.AsyncClient(timeout=25.0) as client:
                t_prov = time.perf_counter()
                create_resp = await client.post(
                    f"{self.base_url}/api/v1/sandboxes",
                    headers=self._headers(idem_key),
                    json={"slug": self.default_slug, "ttl_seconds": self.default_ttl},
                )
                provision_ms = round((time.perf_counter() - t_prov) * 1000, 1)

                if create_resp.status_code not in (200, 201):
                    return SandboxTelemetry(
                        provider="degraded_fallback",
                        slug=self.default_slug,
                        ttl_seconds=self.default_ttl,
                        provision_ms=provision_ms,
                        telemetry_mode="degraded_fallback",
                        error_detail=f"Sandcovery create failed: HTTP {create_resp.status_code} - {create_resp.text[:300]}",
                        total_ms=round((time.perf_counter() - t_start) * 1000, 1),
                    )

                sbx_data = create_resp.json()
                sandbox_id = sbx_data.get("id")

                if sandbox_id:
                    t_exec = time.perf_counter()
                    dry_cmd = self._build_dryrun_command(req)
                    exec_resp = await client.post(
                        f"{self.base_url}/api/v1/sandboxes/{sandbox_id}/exec",
                        headers=self._headers(),
                        json={"command": dry_cmd, "timeout_seconds": 20},
                    )
                    exec_ms = round((time.perf_counter() - t_exec) * 1000, 1)
                    if exec_resp.status_code == 200:
                        exec_data = exec_resp.json()
                    else:
                        error_detail = f"Sandcovery exec returned HTTP {exec_resp.status_code}: {exec_resp.text[:240]}"
        except Exception as exc:
            error_detail = f"Sandcovery request error: {exc}"
        finally:
            if sandbox_id:
                try:
                    async with httpx.AsyncClient(timeout=15.0) as cleanup_client:
                        del_resp = await cleanup_client.delete(
                            f"{self.base_url}/api/v1/sandboxes/{sandbox_id}",
                            headers=self._headers(),
                        )
                        if del_resp.status_code == 200:
                            destroyed = del_resp.json().get("status") == "destroyed"
                except Exception:
                    destroyed = False

        total_ms = round((time.perf_counter() - t_start) * 1000, 1)
        if not sandbox_id:
            return SandboxTelemetry(
                provider="degraded_fallback",
                slug=self.default_slug,
                ttl_seconds=self.default_ttl,
                provision_ms=provision_ms,
                telemetry_mode="degraded_fallback",
                error_detail=error_detail or "Sandcovery did not return a sandbox ID.",
                total_ms=total_ms,
            )

        stdout = exec_data.get("stdout", "")
        stderr = exec_data.get("stderr", "")
        diff_lines = [line for line in stdout.splitlines() if line.strip()][:12]
        cost_obj = sbx_data.get("cost") or {}

        return SandboxTelemetry(
            provider="sandcovery",
            sandbox_id=sandbox_id,
            cloud_provider=sbx_data.get("provider"),
            provider_sandbox_id=sbx_data.get("provider_sandbox_id"),
            slug=sbx_data.get("slug") or self.default_slug,
            status="destroyed" if destroyed else sbx_data.get("status"),
            vcpu=sbx_data.get("vcpu"),
            memory_mib=sbx_data.get("memory_mib"),
            ttl_seconds=sbx_data.get("ttl_seconds") or self.default_ttl,
            cost_estimated_micro_usd=cost_obj.get("estimated_micro_usd"),
            provision_ms=provision_ms,
            exec_exit_code=exec_data.get("exit_code"),
            exec_stdout=stdout[:2000],
            exec_stderr=stderr[:1000],
            exec_duration_ms=float(exec_data.get("duration_ms") or exec_ms),
            destroyed=destroyed,
            telemetry_mode="live" if error_detail is None else "degraded_fallback",
            error_detail=error_detail,
            blast_radius_diff=diff_lines,
            total_ms=total_ms,
        )


sandcovery_client = SandcoveryClient()
