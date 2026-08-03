from __future__ import annotations

import base64

from ksecproof.domain import AssessmentPeriod, Project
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
    object_id = first.objects.put(b"confidential evidence")
    first.audit.append("PROJECT_CREATED", "operator", {"project_id": str(project.project_id)})
    first.flush()

    second = SQLiteStore(database, object_root=objects, load=True, require_encryption=True)

    assert second.get_project(project.project_id).name == "local project"
    assert second.objects.read(object_id) == b"confidential evidence"
    assert [event.event_type for event in second.audit.events] == ["PROJECT_CREATED"]
    assert second.health_check() is True
