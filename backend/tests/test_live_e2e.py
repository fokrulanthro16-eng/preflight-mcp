"""Live cloud E2E tests (Wellknown + Sandcovery), gated behind RUN_LIVE_CLOUD_TESTS=1."""

import os
import pytest

from backend.demo_scenarios import SCENARIOS_BY_ID
from backend.models import PreflightRequest
from backend.pipeline import run_preflight

RUN_LIVE = os.getenv("RUN_LIVE_CLOUD_TESTS") == "1"


@pytest.mark.skipif(not RUN_LIVE, reason="Set RUN_LIVE_CLOUD_TESTS=1 to run live Wellknown + Sandcovery cloud tests")
@pytest.mark.asyncio
async def test_live_safe_wellknown_and_sandbox_dryrun():
    safe_req = PreflightRequest(**SCENARIOS_BY_ID["safe_wellknown_read"]["request"])
    safe_res = await run_preflight(safe_req)
    assert safe_res.final_decision == "ALLOW"
    assert safe_res.connect.telemetry_mode == "live"
    assert safe_res.connect.wellknown_status == "live"

    sbx_req = PreflightRequest(**SCENARIOS_BY_ID["sandbox_refactor_dryrun"]["request"])
    sbx_res = await run_preflight(sbx_req)
    assert sbx_res.act.provider == "sandcovery"
    assert sbx_res.act.sandbox_id is not None and sbx_res.act.sandbox_id.startswith("sbx_")
    assert sbx_res.act.destroyed is True
    assert sbx_res.act.exec_exit_code == 0
    assert sbx_res.final_decision == "SANDBOX_VERIFIED"
