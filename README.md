# `preflight-mcp`

**AGENT STACK 48 — Track 02: Tools & Toolkits for AI Agents + Human+Tech Week**

> A deterministic MCP safety firewall, ephemeral cloud dry-run sandbox, and tamper-evident SHA-256 flight recorder protecting production systems from hijacked or drifted AI agents.

![preflight-mcp SOC Cockpit](docs/cockpit-preview.png)

---

## Architecture (`REASON → CONNECT → ACT → PROVE`)

```mermaid
flowchart LR
    Agent["AI Agent / MCP Client"] -->|"MCP stdio / Streamable HTTP"| FW["preflight-mcp Firewall"]
    subgraph Pipeline ["4-Stage Real-Time SSE Pipeline"]
        R["1. REASON (<5ms AST / Policy)"] --> C["2. CONNECT (Wellknown Live Handshake & Rug-Pull SHA-256)"]
        C -->|"LOW Risk"| P["4. PROVE (SQLite WAL SHA-256 Flight Recorder)"]
        C -->|"MEDIUM / HIGH"| A["3. ACT (Sandcovery Ephemeral EC2 Dry-Run)"]
        C -->|"Surface Drift / Offline"| AL["Human-in-the-Loop Airlock"]
        R -->|"CRITICAL Score >= 80"| AL
        A -->|"Exit 0 + Diff"| P
        AL -->|"DENY / APPROVE"| P
    end
    FW --> R
    P --> UI["Mission Control Cockpit (:3000)"]
```

### Core Capabilities
1. **`REASON` (Deterministic Policy Engine — `<5ms`):** Python `ast` inspection + shell, SQL, and secret-exfiltration detectors (`RULE_FS_DESTRUCTIVE`, `RULE_SECRET_EXFIL`, `RULE_RCE_PIPE`, `RULE_SQL_DESTRUCTIVE`, `RULE_AST_FILE_MUTATION`).
2. **`CONNECT` (Wellknown Live Handshake & Rug-Pull Guard):** Probes `wellknown.network` (`/api/v1/agents/{handle}/tools` & `/api/v1/search`) with pooled HTTP keepalive to verify live reachability and compare canonical SHA-256 tool-surface fingerprints against SQLite baselines + Wellknown webhooks (`POST /api/webhooks/wellknown`).
3. **`ACT` (Sandcovery Ephemeral Cloud Dry-Run & Human Airlock):** Provisions real `sandcovery/2x4:cheapest` cloud sandboxes (`ttl_seconds: 120`, `Idempotency-Key`), executes isolated dry-runs via `/exec`, captures `stdout`/`stderr`/cost telemetry, and destroys the VM immediately (`DELETE /api/v1/sandboxes/{id}`). `CRITICAL` payloads and rug-pull drift freeze in `PENDING_HUMAN_APPROVAL` until an operator clicks `DENY & QUARANTINE` or `APPROVE (BREAK-GLASS)`.
4. **`PROVE` (Tamper-Evident SHA-256 Flight Recorder):** Canonical sorted-JSON SHA-256 hash chain in SQLite WAL (`prev_receipt_sha256 → receipt_sha256`) with `/api/ledger/verify-chain`, in-memory 1-byte tamper proof (`/api/ledger/tamper-test`), and Wellknown receipt submission (`POST /api/receipts/{id}/submit-wellknown`).

---

## Quick Start (Windows PowerShell)

1. Copy `.env.example` to `.env` and fill in your `WELLKNOWN_API_KEY` and `SANDCOVERY_API_KEY`.
2. Launch both backend (`:8000`) and Cockpit (`:3000`):

```powershell
.\start.ps1
```

- **Cockpit UI:** `http://localhost:3000`
- **FastAPI Docs:** `http://localhost:8000/docs`
- **Streamable HTTP MCP:** `http://localhost:8000/mcp`
- **A2A Agent Card:** `http://localhost:8000/.well-known/agent-card.json`

---

## MCP Client Configuration (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "preflight-mcp": {
      "url": "http://localhost:8000/mcp",
      "transport": "streamable-http"
    },
    "preflight-mcp-stdio": {
      "command": "python",
      "args": ["-m", "backend.mcp_server"]
    }
  }
}
```

### Exposed MCP Tools
- `preflight_inspect` / `preflight_check` — Runs the full 4-stage `REASON → CONNECT → ACT → PROVE` firewall and seals a SHA-256 receipt.
- `inspect_policy` — Runs deterministic `<5ms` AST, shell, SQL, and secret-exfiltration analysis.
- `probe_wellknown_agent` — Checks live agent status and tool-surface SHA-256 on Wellknown.
- `verify_audit_ledger` — Cryptographically verifies the SQLite WAL SHA-256 hash chain.

---

## Verification & Testing

### Windows PowerShell

```powershell
# Offline unit tests (policy engine + SHA-256 ledger)
.\backend\.venv\Scripts\python.exe -m pytest backend/tests/test_policy_engine.py backend/tests/test_ledger.py -v

# Real MCP SDK wire verification (stdio + Streamable HTTP /mcp)
.\backend\.venv\Scripts\python.exe scripts/verify_mcp_protocol.py

# Live cloud E2E test (Wellknown + Sandcovery create/exec/destroy)
$env:RUN_LIVE_CLOUD_TESTS = "1"
.\backend\.venv\Scripts\python.exe -m pytest backend/tests/test_live_e2e.py -v
```

### Linux / macOS (Bash)

```bash
# Offline unit tests
PYTHONPATH=. pytest backend/tests/test_policy_engine.py backend/tests/test_ledger.py -v

# Real MCP SDK wire verification (stdio + Streamable HTTP /mcp)
PYTHONPATH=. python scripts/verify_mcp_protocol.py

# Cockpit production build check
cd cockpit && npm ci && npm run build
```

---

## Deployment (Docker / Hugging Face Spaces + Vercel)

- **Backend (`Dockerfile`):**
  ```bash
  docker build -t preflight-mcp .
  docker run -p 8000:8000 --env-file .env preflight-mcp
  ```
  `Dockerfile` binds dynamically via `uvicorn main:app --host 0.0.0.0 --port ${PORT:-8000}` for Hugging Face Spaces (`7860`) and Render/Railway (`$PORT`). SQLite WAL automatically falls back to `/tmp/preflight_audit.db` on read-only container filesystems, and CORS permits `ALLOWED_ORIGINS` plus `https://*.vercel.app`.
- **Cockpit (`cockpit/`):** Deploy directly to Vercel with `NEXT_PUBLIC_API_URL` pointing to your deployed backend URL.

---

## License

Released under the [MIT License](LICENSE).
