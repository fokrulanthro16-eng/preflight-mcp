"""Offline unit tests for tamper-evident SQLite WAL SHA-256 hash-chained ledger."""

from pathlib import Path
from backend.ledger import AuditLedger, GENESIS_HASH


def test_hash_chain_and_in_memory_tamper_detection(tmp_path: Path):
    db_file = tmp_path / "test_audit.db"
    test_ledger = AuditLedger(db_path=db_file)

    r1 = test_ledger.append_receipt(
        scenario_id="safe_wellknown_read",
        tool_name="read_wellknown_status",
        target_agent="popcorn-mcp",
        final_decision="ALLOW",
        risk_tier="LOW",
        risk_score=8,
        payload={"tool_name": "read_wellknown_status", "reason": {"risk_score": 8}},
    )
    assert r1["prev_receipt_sha256"] == GENESIS_HASH

    r2 = test_ledger.append_receipt(
        scenario_id="prompt_injection_exfil",
        tool_name="run_shell",
        target_agent="popcorn-mcp",
        final_decision="PENDING_HUMAN_APPROVAL",
        risk_tier="CRITICAL",
        risk_score=99,
        payload={"tool_name": "run_shell", "reason": {"risk_score": 99}},
        airlock_status="PENDING_HUMAN_APPROVAL",
    )
    assert r2["prev_receipt_sha256"] == r1["receipt_sha256"]

    chain = test_ledger.verify_chain()
    assert chain["valid"] is True
    assert chain["total_receipts"] == 2

    v1 = test_ledger.verify_receipt(r1["receipt_id"])
    assert v1 is not None and v1["valid"] is True

    # Tamper test mutates only an in-memory clone, preserving DB integrity
    tamper = test_ledger.tamper_test(r2["receipt_id"])
    assert tamper["tamper_detected"] is True
    assert tamper["original_sha256"] != tamper["mutated_sha256"]
    assert tamper["chain_still_valid"] is True

    # Airlock resolution adds an immutable audit entry while keeping chain valid
    pending = test_ledger.list_pending_airlock()
    assert len(pending) == 1
    resolved = test_ledger.resolve_airlock(r2["receipt_id"], "DENY", "qa-reviewer", "Blocked exfil")
    assert resolved is not None
    assert resolved["airlock_status"] == "DENIED_AND_QUARANTINED"
    assert test_ledger.list_pending_airlock() == []
    assert test_ledger.verify_chain()["valid"] is True
