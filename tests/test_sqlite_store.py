from __future__ import annotations

import base64

from ksecproof.domain import (
    AssessmentPeriod,
    DestructionRequest,
    Project,
    RetentionPolicy,
    UserAccount,
)
from ksecproof.sqlite_store import SQLiteStore


def test_sqlite_store_restores_project_object_and_audit(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("KSECPROOF_OBJECT_KEY_B64", base64.b64encode(b"k" * 32).decode())
    database = tmp_path / "ksecproof.sqlite3"
    objects = tmp_path / "objects"
    first = SQLiteStore(database, object_root=objects, load=False, require_encryption=True)
    project = Project(
        name="local project",
        owner_user_id="operator",
        assessment_period=AssessmentPeriod(start="2026-01-01", end="2026-01-31"),
    )
    first.add_project(project)
    first.users["reviewer"] = UserAccount(
        user_id="reviewer",
        password_hash="pbkdf2_sha256$test",
        roles=["reviewer"],
    )
    first.retention_policies["pilot"] = RetentionPolicy(
        policy_id="pilot",
        name="Pilot",
        retention_days=30,
        created_by="operator",
    )
    destruction = DestructionRequest(
        project_id=project.project_id,
        requested_by="operator",
        reason="test",
    )
    first.destruction_requests[destruction.request_id] = destruction
    object_id = first.objects.put(b"confidential evidence")
    first.audit.append("PROJECT_CREATED", "operator", {"project_id": str(project.project_id)})
    first.flush()

    second = SQLiteStore(database, object_root=objects, load=True, require_encryption=True)

    assert second.get_project(project.project_id).name == "local project"
    assert second.objects.read(object_id) == b"confidential evidence"
    assert second.users["reviewer"].roles == ["reviewer"]
    assert second.retention_policies["pilot"].retention_days == 30
    assert second.destruction_requests[destruction.request_id].state == "REQUESTED"
    assert [event.event_type for event in second.audit.events] == ["PROJECT_CREATED"]
    assert second.health_check() is True
