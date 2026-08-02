from __future__ import annotations

from ksecproof.audit import AuditLog


def test_audit_hash_chain_and_checkpoint() -> None:
    log = AuditLog()
    first = log.append("ONE", "u1", {"safe": True})
    second = log.append("TWO", "u1", {"safe": False})
    assert first.event_id != second.event_id
    assert log.verify()
    checkpoint = log.checkpoint()
    assert checkpoint["event_count"] == 2
    assert checkpoint["tip"] == second.event_hash
    assert AuditLog.verify_checkpoint(checkpoint)
    checkpoint["tip"] = "f" * 64
    assert not AuditLog.verify_checkpoint(checkpoint)


def test_checkpoint_is_checked_against_current_chain() -> None:
    log = AuditLog()
    log.append("UPLOAD", "owner", {"sha256": "a" * 64})
    checkpoint = log.checkpoint()
    log.append("RUN", "owner", {"state": "SUCCEEDED"})
    assert log.verify_checkpoint_against_chain(checkpoint)

    log.events[0].payload["sha256"] = "b" * 64
    assert not log.verify_checkpoint_against_chain(checkpoint)
