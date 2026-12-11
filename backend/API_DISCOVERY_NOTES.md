# Phase 0 Live API Discovery Notes (`preflight-mcp`)

Discovered on 2026-12-11 against live production endpoints.

## 1. Wellknown (`https://wellknown.network`)
- **Verified Discovery Docs:**
  - `GET /llms.txt` -> `200 OK` (~369ms): Live index stats (`120679` records, `43352` live), endpoint docs.
  - `GET /.well-known/agent-card.json` -> `200 OK` (~296ms): A2A card (`Wellknown Index`, MCP interface `https://wellknown.network/mcp`). (Note: `/agent-card.json` returns `404`.)
  - `GET /openapi.json` -> `200 OK` (~346ms): OpenAPI spec (`Wellknown API` v1.0.0).
- **Verified API Endpoints (`Authorization: Bearer $WELLKNOWN_API_KEY`):**
  - `GET /api/v1/search?q=<query>&status=live` -> `200 OK` (~13s observed). Returns `{query, interpretation, total, count, offset, facets, results[]}`. Each hit includes `{id, handle, name, kind, summary, publisherName, protocols, categories, status, statusReason, lastObservedOkAt, claimVerified, primaryEndpointUrl, capabilities, packageFacts, score, signals}`.
  - `GET /api/v1/agents/{handle}/status` -> `200 OK` (~19.6s observed). Returns `{id, handle, status, statusReason, lastOkAt, lastProbedAt, computedAt, reliability: {windowDays, probes, okCount, successRate, p50Ms, days}, receipts, observations}`.
  - `GET /api/v1/agents/{handle}/tools` -> `200 OK` (~790ms observed!). Returns `{id, handle, current: {id, endpointId, hash, toolCount, serverName, serverVersion, protocolVersion, firstSeenAt, lastSeenAt, observations, hiddenText: {level, total, tools, kinds, findings}, capabilities, tools[]}}`.
  - `POST /api/v1/resolve` -> Accepts `{need, protocols, requireLive, limit}` (timed out at 30s on initial probe; client must enforce timeout and surface `degraded_fallback` transparently on timeout).
  - `POST /api/v1/receipts` -> Present in OpenAPI (`createReceipt`, `tags: ["submit"]`). Requires `ReceiptSubmission` `{body: {version: "1", nonce, task: {description, capability, inputHash, outputHash}, requester: {agentId: "ag_...", name}, provider: {agentId: "ag_..."}, timeline: {requestedAt, acceptedAt, completedAt}, outcome: "completed"|"failed"|"cancelled"|"disputed"}}`. Tested with non-`ag_` requester ID -> `400 invalid_request` (`body.requester.agentId` must start with `"ag_"`), confirming key authentication passes and endpoint enforces schema validation. Wired in backend (`POST /api/receipts/{id}/submit-wellknown`) with transparent status/error reporting.
  - `GET /api/v1/agents/{handle}/history` -> Append-only event ledger (status transitions, tool-surface changes with diffs, hidden text appearances).
  - Webhook events documented: `agent.status_changed`, `agent.tool_surface_changed`.

## 2. Sandcovery (`https://www.sandcovery.com`)
- **Verified Discovery Docs:**
  - `GET /llms.txt` -> `200 OK` (~2.7s).
  - `GET /openapi.json` -> `200 OK` (~193ms): OpenAPI 3.1.0 (`Sandcovery API` v1).
- **Verified Sandbox Lifecycle & Exec Endpoints (`Authorization: Bearer $SANDCOVERY_API_KEY`):**
  - `POST /api/v1/sandboxes` (with `Idempotency-Key` header, payload `{"slug": "sandcovery/2x4:cheapest", "ttl_seconds": 120}`) -> `201 Created` (~7.2s–23.5s observed).
    - Verified response fields: `id` (`sbx_...`), `status` (`running`), `provider` (`ec2`), `provider_sandbox_id`, `slug` (`ec2/2x4`), `vcpu` (`2`), `memory_mib` (`4096`), `egress` (`{"mode": "allow_all"}`), `cost` (`{"estimated_micro_usd": 1488, "hourly_micro_usd": 89248, "rate_card_version": "..."}`), `attempts[]`, `created_at`, `started_at`, `expires_at`, `ttl_seconds`.
  - `GET /api/v1/sandboxes/{sandbox_id}` -> `200 OK` (~560ms). Returns full Sandbox object.
  - `POST /api/v1/sandboxes/{sandbox_id}/exec` -> **Supported!** Payload: `{"command": "...", "cwd": null, "env": null, "timeout_seconds": 25}`. Returns `200 OK` (~1.7s): `{"duration_ms": int, "exit_code": int, "stdout": str, "stderr": str}`. Verified real Linux EC2 execution (`Amazon Linux 2023`, `Python 3.9.25`).
  - `DELETE /api/v1/sandboxes/{sandbox_id}` -> `200 OK` (~1.6s–1.8s). Returns Sandbox object with `status: "destroyed"`, `end_reason: "destroyed"`, `ended_at`.
- **Operational Takeaways:**
  - Sandcovery supports real remote command execution via `/exec`! We can upload/run dry-run tests inside a real ephemeral cloud VM and capture actual `exit_code`, `stdout`, `stderr`, `duration_ms`, and `cost.estimated_micro_usd`, then immediately `DELETE` the sandbox.
  - Because `POST /api/v1/sandboxes` can take up to ~24s, SSE pipelines MUST emit 2-second keepalive heartbeats and set a clean timeout (`25s`–`30s`) with `degraded_fallback` transparency if Sandcovery exceeds timeout or returns an error.
