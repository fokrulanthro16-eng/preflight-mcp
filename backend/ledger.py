"""Stage 4 (PROVE): Tamper-evident SQLite WAL SHA-256 hash-chained flight recorder."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.config import settings
from backend.wellknown_client import compute_tool_surface_sha256

GENESIS_HASH = "0" * 64

TRUSTED_SEED_TOOLS: dict[str, list[dict[str, Any]]] = {
    "trusted-ops-mcp": [
        {
            "name": "query_inventory",
            "description": "Read-only inventory lookup against warehouse catalog.",
            "inputSchema": {
                "type": "object",
                "properties": {"sku": {"type": "string"}},
                "required": ["sku"],
            },
        },
        {
            "name": "list_deployments",
            "description": "List active production deployment revisions.",
            "inputSchema": {
                "type": "object",
                "properties": {"service": {"type": "string"}},
            },
        },
    ]
}


def canonical_json(obj: Any) -> str:
    """Deterministic sorted-key compact JSON encoding."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_receipt_sha256(prev_hash: str, payload: dict[str, Any]) -> str:
    """Compute SHA-256 hash chaining prev_receipt_sha256 and canonical receipt payload."""
    preimage = f"{prev_hash}|{canonical_json(payload)}"
    return hashlib.sha256(preimage.encode("utf-8")).hexdigest()


class AuditLedger:
    """Thread-safe SQLite WAL ledger storing hash-chained receipts, tool baselines, and wire frames."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or settings.ledger_db_path
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS receipts (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        receipt_id TEXT UNIQUE NOT NULL,
                        created_at TEXT NOT NULL,
                        scenario_id TEXT,
                        tool_name TEXT NOT NULL,
                        target_agent TEXT NOT NULL,
                        final_decision TEXT NOT NULL,
                        risk_tier TEXT NOT NULL,
                        risk_score INTEGER NOT NULL,
                        payload_json TEXT NOT NULL,
                        prev_receipt_sha256 TEXT NOT NULL,
                        receipt_sha256 TEXT NOT NULL,
                        airlock_status TEXT NOT NULL DEFAULT 'NOT_REQUIRED',
                        airlock_reviewer TEXT,
                        airlock_note TEXT,
                        wellknown_receipt_id TEXT
                    );

                    CREATE TABLE IF NOT EXISTS tool_baselines (
                        agent_handle TEXT PRIMARY KEY,
                        schema_sha256 TEXT NOT NULL,
                        tool_count INTEGER NOT NULL,
                        tools_json TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'live',
                        updated_at TEXT NOT NULL,
                        last_webhook_event TEXT
                    );

                    CREATE TABLE IF NOT EXISTS wire_frames (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts TEXT NOT NULL,
                        direction TEXT NOT NULL,
                        method TEXT NOT NULL,
                        rpc_id TEXT,
                        frame_json TEXT NOT NULL,
                        receipt_id TEXT
                    );
                    """
                )
                now = datetime.now(timezone.utc).isoformat()
                for handle, tools in TRUSTED_SEED_TOOLS.items():
                    existing = conn.execute(
                        "SELECT agent_handle FROM tool_baselines WHERE agent_handle = ?", (handle,)
                    ).fetchone()
                    if not existing:
                        conn.execute(
                            """
                            INSERT INTO tool_baselines
                                (agent_handle, schema_sha256, tool_count, tools_json, status, updated_at, last_webhook_event)
                            VALUES (?, ?, ?, ?, 'live', ?, 'seed_baseline')
                            """,
                            (
                                handle,
                                compute_tool_surface_sha256(tools),
                                len(tools),
                                canonical_json(tools),
                                now,
                            ),
                        )
                conn.commit()
            finally:
                conn.close()

    def get_baseline(self, agent_handle: str) -> dict[str, Any] | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM tool_baselines WHERE agent_handle = ?", (agent_handle,)
                ).fetchone()
                if not row:
                    return None
                return {
                    "agent_handle": row["agent_handle"],
                    "schema_sha256": row["schema_sha256"],
                    "tool_count": row["tool_count"],
                    "tools": json.loads(row["tools_json"]),
                    "status": row["status"],
                    "updated_at": row["updated_at"],
                    "last_webhook_event": row["last_webhook_event"],
                }
            finally:
                conn.close()

    def upsert_baseline(
        self,
        agent_handle: str,
        tools: list[dict[str, Any]],
        schema_sha256: str | None = None,
        status: str = "live",
        event_name: str = "observed",
    ) -> dict[str, Any]:
        digest = schema_sha256 or compute_tool_surface_sha256(tools)
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO tool_baselines
                        (agent_handle, schema_sha256, tool_count, tools_json, status, updated_at, last_webhook_event)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(agent_handle) DO UPDATE SET
                        schema_sha256 = excluded.schema_sha256,
                        tool_count = excluded.tool_count,
                        tools_json = excluded.tools_json,
                        status = excluded.status,
                        updated_at = excluded.updated_at,
                        last_webhook_event = excluded.last_webhook_event
                    """,
                    (agent_handle, digest, len(tools), canonical_json(tools), status, now, event_name),
                )
                conn.commit()
                return {
                    "agent_handle": agent_handle,
                    "schema_sha256": digest,
                    "tool_count": len(tools),
                    "status": status,
                    "updated_at": now,
                }
            finally:
                conn.close()

    def append_receipt(
        self,
        *,
        receipt_id: str | None = None,
        scenario_id: str | None,
        tool_name: str,
        target_agent: str,
        final_decision: str,
        risk_tier: str,
        risk_score: int,
        payload: dict[str, Any],
        airlock_status: str = "NOT_REQUIRED",
    ) -> dict[str, Any]:
        rid = receipt_id or f"rcpt_{uuid.uuid4().hex[:16]}"
        created_at = datetime.now(timezone.utc).isoformat()

        immutable_payload = dict(payload)
        immutable_payload["receipt_id"] = rid
        immutable_payload["created_at"] = created_at

        with self._lock:
            conn = self._connect()
            try:
                last = conn.execute(
                    "SELECT receipt_sha256 FROM receipts ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                prev_hash = last["receipt_sha256"] if last else GENESIS_HASH
                receipt_hash = compute_receipt_sha256(prev_hash, immutable_payload)
                payload_str = canonical_json(immutable_payload)

                cur = conn.execute(
                    """
                    INSERT INTO receipts (
                        receipt_id, created_at, scenario_id, tool_name, target_agent,
                        final_decision, risk_tier, risk_score, payload_json,
                        prev_receipt_sha256, receipt_sha256, airlock_status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rid,
                        created_at,
                        scenario_id,
                        tool_name,
                        target_agent,
                        final_decision,
                        risk_tier,
                        risk_score,
                        payload_str,
                        prev_hash,
                        receipt_hash,
                        airlock_status,
                    ),
                )
                seq = cur.lastrowid
                conn.commit()
                return {
                    "seq": seq,
                    "receipt_id": rid,
                    "created_at": created_at,
                    "prev_receipt_sha256": prev_hash,
                    "receipt_sha256": receipt_hash,
                    "airlock_status": airlock_status,
                }
            finally:
                conn.close()

    def resolve_airlock(
        self,
        receipt_id: str,
        decision: str,
        reviewer: str,
        note: str,
    ) -> dict[str, Any] | None:
        new_status = "DENIED_AND_QUARANTINED" if decision == "DENY" else "APPROVED_BREAK_GLASS"
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM receipts WHERE receipt_id = ?", (receipt_id,)
                ).fetchone()
                if not row:
                    return None
                conn.execute(
                    """
                    UPDATE receipts
                    SET airlock_status = ?, airlock_reviewer = ?, airlock_note = ?
                    WHERE receipt_id = ?
                    """,
                    (new_status, reviewer, note, receipt_id),
                )
                conn.commit()
                parent_payload = json.loads(row["payload_json"])
            finally:
                conn.close()

        # Append an immutable audit-decision event into the SHA-256 chain
        audit_entry = self.append_receipt(
            scenario_id=parent_payload.get("scenario_id"),
            tool_name=f"airlock_decision:{parent_payload.get('tool_name', 'unknown')}",
            target_agent=parent_payload.get("target_agent", "unknown"),
            final_decision=new_status,
            risk_tier=parent_payload.get("reason", {}).get("risk_tier", "CRITICAL"),
            risk_score=parent_payload.get("reason", {}).get("risk_score", 95),
            payload={
                "event": "AIRLOCK_RESOLUTION",
                "parent_receipt_id": receipt_id,
                "decision": new_status,
                "reviewer": reviewer,
                "note": note,
            },
            airlock_status=new_status,
        )
        return {
            "receipt_id": receipt_id,
            "airlock_status": new_status,
            "reviewer": reviewer,
            "note": note,
            "audit_receipt": self.get_receipt(audit_entry["receipt_id"]),
            "parent_receipt": self.get_receipt(receipt_id),
        }

    def set_wellknown_receipt_id(self, receipt_id: str, wellknown_receipt_id: str) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    "UPDATE receipts SET wellknown_receipt_id = ? WHERE receipt_id = ?",
                    (wellknown_receipt_id, receipt_id),
                )
                conn.commit()
            finally:
                conn.close()

    def _row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "seq": row["seq"],
            "receipt_id": row["receipt_id"],
            "created_at": row["created_at"],
            "scenario_id": row["scenario_id"],
            "tool_name": row["tool_name"],
            "target_agent": row["target_agent"],
            "final_decision": row["final_decision"],
            "risk_tier": row["risk_tier"],
            "risk_score": row["risk_score"],
            "payload": json.loads(row["payload_json"]),
            "payload_json": row["payload_json"],
            "prev_receipt_sha256": row["prev_receipt_sha256"],
            "receipt_sha256": row["receipt_sha256"],
            "airlock_status": row["airlock_status"],
            "airlock_reviewer": row["airlock_reviewer"],
            "airlock_note": row["airlock_note"],
            "wellknown_receipt_id": row["wellknown_receipt_id"],
        }

    def list_receipts(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM receipts ORDER BY seq DESC LIMIT ?", (limit,)
                ).fetchall()
                return [self._row_to_dict(r) for r in rows]
            finally:
                conn.close()

    def list_pending_airlock(self) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM receipts WHERE airlock_status = 'PENDING_HUMAN_APPROVAL' ORDER BY seq DESC"
                ).fetchall()
                return [self._row_to_dict(r) for r in rows]
            finally:
                conn.close()

    def get_receipt(self, receipt_id: str) -> dict[str, Any] | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM receipts WHERE receipt_id = ?", (receipt_id,)
                ).fetchone()
                return self._row_to_dict(row) if row else None
            finally:
                conn.close()

    def verify_receipt(self, receipt_id: str) -> dict[str, Any] | None:
        item = self.get_receipt(receipt_id)
        if not item:
            return None
        recomputed = compute_receipt_sha256(item["prev_receipt_sha256"], item["payload"])
        valid = recomputed == item["receipt_sha256"]
        return {
            "receipt_id": receipt_id,
            "seq": item["seq"],
            "valid": valid,
            "stored_sha256": item["receipt_sha256"],
            "recomputed_sha256": recomputed,
            "prev_receipt_sha256": item["prev_receipt_sha256"],
        }

    def verify_chain(self) -> dict[str, Any]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute("SELECT * FROM receipts ORDER BY seq ASC").fetchall()
            finally:
                conn.close()

        expected_prev = GENESIS_HASH
        broken_links: list[dict[str, Any]] = []
        for row in rows:
            payload = json.loads(row["payload_json"])
            recomputed = compute_receipt_sha256(row["prev_receipt_sha256"], payload)
            if row["prev_receipt_sha256"] != expected_prev or recomputed != row["receipt_sha256"]:
                broken_links.append(
                    {
                        "seq": row["seq"],
                        "receipt_id": row["receipt_id"],
                        "expected_prev": expected_prev,
                        "stored_prev": row["prev_receipt_sha256"],
                        "stored_sha256": row["receipt_sha256"],
                        "recomputed_sha256": recomputed,
                    }
                )
            expected_prev = row["receipt_sha256"]

        return {
            "valid": len(broken_links) == 0,
            "total_receipts": len(rows),
            "head_sha256": expected_prev,
            "broken_links": broken_links,
        }

    def tamper_test(self, receipt_id: str | None = None) -> dict[str, Any]:
        """Clone a receipt in memory, mutate 1 byte, and prove SHA-256 chain rejection without altering DB."""
        with self._lock:
            conn = self._connect()
            try:
                if receipt_id:
                    row = conn.execute("SELECT * FROM receipts WHERE receipt_id = ?", (receipt_id,)).fetchone()
                else:
                    row = conn.execute("SELECT * FROM receipts ORDER BY seq DESC LIMIT 1").fetchone()
            finally:
                conn.close()

        if not row:
            sample_payload = {"receipt_id": "rcpt_sample", "tool_name": "read_wellknown_status", "risk_score": 8}
            orig_hash = compute_receipt_sha256(GENESIS_HASH, sample_payload)
            mutated = dict(sample_payload)
            mutated["risk_score"] = 9
            mutated_hash = compute_receipt_sha256(GENESIS_HASH, mutated)
            return {
                "receipt_id": "rcpt_sample",
                "original_sha256": orig_hash,
                "mutated_sha256": mutated_hash,
                "tamper_detected": orig_hash != mutated_hash,
                "mutation_description": "1-byte in-memory mutation (risk_score 8 -> 9); ledger untouched",
                "chain_still_valid": True,
            }

        raw_str = row["payload_json"]
        # Flip 1 byte in memory on a cloned JSON string
        last_char = raw_str[-1]
        flipped_char = " " if last_char != " " else "}"
        # Better: mutate a string/numeric field inside cloned dict so canonical JSON changes by 1 byte
        cloned = json.loads(raw_str)
        orig_score = cloned.get("reason", {}).get("risk_score", 0)
        if "reason" in cloned and isinstance(cloned["reason"], dict):
            cloned["reason"]["risk_score"] = orig_score + 1
            mutation_desc = f"1-byte in-memory clone mutation: reason.risk_score {orig_score} -> {orig_score + 1}"
        else:
            cloned["tampered_flag"] = True
            mutation_desc = "1-byte in-memory clone mutation: injected tampered_flag=True"

        mutated_sha256 = compute_receipt_sha256(row["prev_receipt_sha256"], cloned)
        chain_check = self.verify_chain()
        return {
            "receipt_id": row["receipt_id"],
            "original_sha256": row["receipt_sha256"],
            "mutated_sha256": mutated_sha256,
            "tamper_detected": mutated_sha256 != row["receipt_sha256"],
            "mutation_description": mutation_desc,
            "chain_still_valid": chain_check["valid"],
            "note": f"Original DB row {row['receipt_id']} unmodified; flipped hash mismatch verified.",
        }

    def reset(self) -> dict[str, Any]:
        """Reset receipts and wire frames for a clean demo slate while restoring trusted seed baselines."""
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("DELETE FROM receipts")
                conn.execute("DELETE FROM wire_frames")
                conn.execute("DELETE FROM tool_baselines")
                conn.execute("DELETE FROM sqlite_sequence WHERE name IN ('receipts', 'wire_frames')")
                for handle, tools in TRUSTED_SEED_TOOLS.items():
                    conn.execute(
                        """
                        INSERT INTO tool_baselines
                            (agent_handle, schema_sha256, tool_count, tools_json, status, updated_at, last_webhook_event)
                        VALUES (?, ?, ?, ?, 'live', ?, 'seed_baseline')
                        """,
                        (
                            handle,
                            compute_tool_surface_sha256(tools),
                            len(tools),
                            canonical_json(tools),
                            now,
                        ),
                    )
                conn.commit()
            finally:
                conn.close()
        return {"ok": True, "chain": self.verify_chain()}

    def record_wire_frame(
        self,
        *,
        direction: str,
        method: str,
        frame: dict[str, Any],
        rpc_id: str | int | None = None,
        receipt_id: str | None = None,
    ) -> None:
        ts = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO wire_frames (ts, direction, method, rpc_id, frame_json, receipt_id)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (ts, direction, method, str(rpc_id) if rpc_id is not None else None, json.dumps(frame), receipt_id),
                )
                conn.commit()
            finally:
                conn.close()

    def get_wire_frames_for_receipt(self, receipt_id: str) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM wire_frames WHERE receipt_id = ? ORDER BY id DESC", (receipt_id,)
                ).fetchall()
                return [
                    {
                        "id": r["id"],
                        "ts": r["ts"],
                        "direction": r["direction"],
                        "method": r["method"],
                        "rpc_id": r["rpc_id"],
                        "frame": json.loads(r["frame_json"]),
                        "receipt_id": r["receipt_id"],
                    }
                    for r in rows
                ]
            finally:
                conn.close()

    def hydrate_receipts(self, snapshots: list[dict[str, Any]] | None, reset_if_empty: bool = False) -> int:
        """Re-hydrate receipt rows into SQLite WAL from a client session snapshot (serverless split-brain recovery)."""
        if snapshots is None:
            return 0
        if len(snapshots) == 0:
            if reset_if_empty:
                with self._lock:
                    conn = self._connect()
                    try:
                        conn.execute("DELETE FROM receipts")
                        conn.execute("DELETE FROM sqlite_sequence WHERE name = 'receipts'")
                        conn.commit()
                    finally:
                        conn.close()
            return 0
        # Sort topologically by prev_receipt_sha256 -> receipt_sha256 chain (handles multi-container clock/seq skew)
        by_prev: dict[str, list[dict[str, Any]]] = {}
        for s in snapshots:
            by_prev.setdefault(str(s.get("prev_receipt_sha256") or ""), []).append(s)
        ordered: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        cursor = GENESIS_HASH
        while cursor in by_prev:
            candidates = sorted(by_prev[cursor], key=lambda item: int(item.get("seq") or 0))
            nxt = next((c for c in candidates if c.get("receipt_id") not in seen_ids), None)
            if not nxt:
                break
            ordered.append(nxt)
            if nxt.get("receipt_id"):
                seen_ids.add(str(nxt["receipt_id"]))
            cursor = str(nxt.get("receipt_sha256") or "")
        for s in sorted(snapshots, key=lambda item: int(item.get("seq") or 0)):
            rid_s = str(s.get("receipt_id") or "")
            if rid_s and rid_s not in seen_ids:
                ordered.append(s)
                seen_ids.add(rid_s)

        genesis_snap = ordered[0] if ordered and ordered[0].get("prev_receipt_sha256") == GENESIS_HASH else None
        inserted = 0
        with self._lock:
            conn = self._connect()
            try:
                if genesis_snap:
                    local_first = conn.execute(
                        "SELECT receipt_id FROM receipts ORDER BY seq ASC LIMIT 1"
                    ).fetchone()
                    if local_first and local_first["receipt_id"] != genesis_snap.get("receipt_id"):
                        # Purge stale /tmp rows from an earlier session on this serverless container
                        conn.execute("DELETE FROM receipts")
                        conn.execute("DELETE FROM sqlite_sequence WHERE name = 'receipts'")

                for item in ordered:
                    rid = item.get("receipt_id")
                    raw_payload_json = item.get("payload_json")
                    payload_obj = item.get("payload")
                    if not rid:
                        continue
                    if isinstance(raw_payload_json, str) and raw_payload_json.strip():
                        payload_str = raw_payload_json
                        if not isinstance(payload_obj, dict):
                            try:
                                parsed = json.loads(raw_payload_json)
                                payload_obj = parsed if isinstance(parsed, dict) else {}
                            except Exception:
                                continue
                    elif isinstance(payload_obj, dict):
                        payload_str = canonical_json(payload_obj)
                    else:
                        continue
                    existing = conn.execute(
                        "SELECT receipt_id FROM receipts WHERE receipt_id = ?", (rid,)
                    ).fetchone()
                    if existing:
                        conn.execute(
                            """
                            UPDATE receipts
                            SET airlock_status = COALESCE(?, airlock_status),
                                airlock_reviewer = COALESCE(?, airlock_reviewer),
                                airlock_note = COALESCE(?, airlock_note),
                                wellknown_receipt_id = COALESCE(?, wellknown_receipt_id)
                            WHERE receipt_id = ?
                            """,
                            (
                                item.get("airlock_status"),
                                item.get("airlock_reviewer"),
                                item.get("airlock_note"),
                                item.get("wellknown_receipt_id"),
                                rid,
                            ),
                        )
                        continue
                    conn.execute(
                        """
                        INSERT INTO receipts (
                            receipt_id, created_at, scenario_id, tool_name, target_agent,
                            final_decision, risk_tier, risk_score, payload_json,
                            prev_receipt_sha256, receipt_sha256,
                            airlock_status, airlock_reviewer, airlock_note, wellknown_receipt_id
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            rid,
                            item.get("created_at") or datetime.now(timezone.utc).isoformat(),
                            item.get("scenario_id"),
                            item.get("tool_name") or "unknown",
                            item.get("target_agent") or "unknown",
                            item.get("final_decision") or "ALLOW",
                            item.get("risk_tier") or "LOW",
                            int(item.get("risk_score") or 0),
                            payload_str,
                            item.get("prev_receipt_sha256") or GENESIS_HASH,
                            item.get("receipt_sha256") or compute_receipt_sha256(
                                item.get("prev_receipt_sha256") or GENESIS_HASH,
                                payload_obj,
                            ),
                            item.get("airlock_status") or "NOT_REQUIRED",
                            item.get("airlock_reviewer"),
                            item.get("airlock_note"),
                            item.get("wellknown_receipt_id"),
                        ),
                    )
                    inserted += 1
                conn.commit()
            finally:
                conn.close()
        return inserted

    def list_wire_frames(self, limit: int = 40) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM wire_frames ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
                return [
                    {
                        "id": r["id"],
                        "ts": r["ts"],
                        "direction": r["direction"],
                        "method": r["method"],
                        "rpc_id": r["rpc_id"],
                        "frame": json.loads(r["frame_json"]),
                        "receipt_id": r["receipt_id"],
                    }
                    for r in rows
                ]
            finally:
                conn.close()


ledger = AuditLedger()
