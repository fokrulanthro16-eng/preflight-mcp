# BUILD CHECKPOINT — `preflight-mcp`

## Phase 0 — Bootstrap & Live Discovery [DONE]
- Created `./preflight-mcp`, `.gitignore` (before `.env`), `.env`, `.env.example`, and initialized git (`git init`).
- Probed live Wellknown & Sandcovery endpoints; documented verified schemas in `backend/API_DISCOVERY_NOTES.md`.

## Phase 1 — Backend + Genuine FastMCP Server [DONE]
- **Gate 1 Passed:** Offline pytest (`6 passed`), `verify_mcp_protocol.py` (`stdio` + Streamable HTTP `/mcp` passed), `RUN_LIVE_CLOUD_TESTS=1 pytest backend/tests/test_live_e2e.py` (`1 passed`).

## Phase 2 — Mission Control Cockpit [DONE]
- Built Next.js 15 App Router + TypeScript + Tailwind v4 Obsidian Aerospace SOC Cockpit with all 13 `data-testid` hooks.
- **Gate 2 Passed:** `npm run build` exited 0 with zero errors and zero warnings.

## Phase 3 — Full-Stack Live & Visual Playwright QA [DONE]
- Created `start.ps1` and `Dockerfile`.
- Verified `GET /api/health`, `GET /.well-known/agent-card.json`, `GET /llms.txt`, and `scripts/live_agent_attack.py`.
- Verified Playwright `1440×900` across all 4 scenarios (`safe_wellknown_read`, `mcp_rugpull_drift`, `prompt_injection_exfil` + Airlock Deny, `sandbox_refactor_dryrun` via real Sandcovery VM), Verify Chain, Tamper Test, Wire Inspector, and Wellknown Probe with 0 console/page/network errors and 0 horizontal overflow (`screenshots/cockpit_qa.png` inspected).

## Phase 4 — Anti-Shortcut Audit, README & Zero-Leak Check [DONE]
- Authored judge-ready `README.md` with Mermaid diagram, MCP config JSON, and deployment guide.
- Re-verified post-final-edit test suites, build, and secret/anti-shortcut audit.
