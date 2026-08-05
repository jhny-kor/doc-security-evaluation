from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from ksecproof.api import create_app
from ksecproof.criteria import default_pack_path
from ksecproof.service import KSecProofService
from ksecproof.sqlite_store import SQLiteStore
from ksecproof.storage import MemoryStore

from .helpers import hwpx_bytes

ROOT = Path(__file__).resolve().parents[1]


def _client(tmp_path: Path) -> TestClient:
    app = create_app()
    app.state.service.store.objects.root = tmp_path / "objects"
    app.state.service.store.objects.root.mkdir()
    return TestClient(app)


def test_api_errors_follow_prd_contract() -> None:
    response = TestClient(create_app()).post(
        "/api/v1/projects",
        headers={"X-KSecProof-User": "owner", "Idempotency-Key": "not valid"},
        json={
            "name": "invalid-key",
            "assessment_period_start": "2025-01-01",
            "assessment_period_end": "2025-12-31",
        },
    )

    assert response.status_code == 400
    error = response.json()["error"]
    assert error["code"] == "INVALID_IDEMPOTENCY_KEY"
    assert error["retryable"] is False
    assert error["details"] == {}
    assert response.headers["X-Correlation-ID"] == error["correlation_id"]


def test_rules_mvp_requires_idempotency_key_for_writes(monkeypatch) -> None:
    monkeypatch.setenv("KSECPROOF_REPORT_STAGE", "RULES_MVP")
    response = TestClient(create_app()).post(
        "/api/v1/projects",
        headers={"X-KSecProof-User": "owner"},
        json={
            "name": "missing-key",
            "assessment_period_start": "2025-01-01",
            "assessment_period_end": "2025-12-31",
        },
    )

    assert response.status_code == 428
    error = response.json()["error"]
    assert error["code"] == "IDEMPOTENCY_KEY_REQUIRED"
    assert error["retryable"] is False


def test_parser_registry_and_report_revision_endpoints(tmp_path: Path) -> None:
    client = _client(tmp_path)
    headers = {"X-KSecProof-User": "owner"}
    parsers = client.get("/api/v1/parsers", headers=headers)
    assert parsers.status_code == 200, parsers.text
    assert parsers.json()["format"] == "ksecproof-parser-registry-v1"
    assert {item["adapter_id"] for item in parsers.json()["adapters"]} >= {
        "native-hwp5-ole",
        "native-hwpx-xml",
        "pypdf-text",
    }
    project = client.post(
        "/api/v1/projects",
        headers=headers,
        json={
            "name": "revision-list",
            "assessment_period_start": "2025-01-01",
            "assessment_period_end": "2025-12-31",
        },
    )
    assert project.status_code == 201, project.text
    project_id = project.json()["project_id"]
    upload = client.post(
        f"/api/v1/projects/{project_id}/evidence",
        headers=headers,
        files={"file": ("policy.hwpx", hwpx_bytes("문서 유형: policy", "버전 1.0"))},
    )
    assert upload.status_code == 201, upload.text
    run = client.post(f"/api/v1/projects/{project_id}/runs", headers=headers)
    assert run.status_code == 201, run.text
    report = client.post(
        f"/api/v1/projects/{project_id}/reports?run_id={run.json()['run_id']}",
        headers=headers,
    )
    assert report.status_code == 201, report.text
    reports = client.get(f"/api/v1/projects/{project_id}/reports", headers=headers)
    assert reports.status_code == 200, reports.text
    assert reports.json()["items"][0]["revision"] == 1


def test_mvp_workflow_links_remediation_selected_rerun_and_archive(tmp_path: Path) -> None:
    client = _client(tmp_path)
    owner = {"X-KSecProof-User": "owner"}
    reviewer = {"X-KSecProof-User": "reviewer", "X-KSecProof-Role": "reviewer"}
    project = client.post(
        "/api/v1/projects",
        headers=owner,
        json={
            "name": "workflow",
            "reviewer_user_ids": ["reviewer"],
            "retention_policy_id": "institution-policy-2026",
            "assets": ["문서관리시스템"],
            "assessment_period_start": "2025-01-01",
            "assessment_period_end": "2025-12-31",
        },
    )
    assert project.status_code == 201, project.text
    project_id = project.json()["project_id"]
    upload = client.post(
        f"/api/v1/projects/{project_id}/evidence",
        headers=owner,
        files={"file": ("policy.hwpx", hwpx_bytes("문서 유형: policy", "버전 1.0"))},
    )
    assert upload.status_code == 201, upload.text
    version_id = upload.json()["evidence_version_id"]
    first_run = client.post(f"/api/v1/projects/{project_id}/runs", headers=owner)
    assert first_run.status_code == 201, first_run.text
    first_payload = first_run.json()
    assert first_payload["rule_trace"]
    assessment_id = first_payload["assessment_ids"][0]
    assessment = client.get(f"/api/v1/control-assessments/{assessment_id}", headers=owner)
    assert assessment.status_code == 200, assessment.text
    viewer = client.get(f"/api/v1/evidence-versions/{version_id}/viewer", headers=owner)
    assert viewer.status_code == 200, viewer.text
    block = next(item for item in viewer.json()["blocks"] if item["raw_text"])
    link = client.post(
        f"/api/v1/control-assessments/{assessment_id}/evidence-links",
        headers=reviewer,
        json={
            "evidence_version_id": version_id,
            "locator": block["locator"],
            "quote": block["raw_text"],
        },
    )
    assert link.status_code == 201, link.text
    link_id = link.json()["link_id"]
    forged = client.post(
        f"/api/v1/control-assessments/{assessment_id}/evidence-links",
        headers=reviewer,
        json={
            "evidence_version_id": version_id,
            "locator": block["locator"],
            "quote": "원문에 없는 위조 인용",
        },
    )
    assert forged.status_code == 409
    assert forged.json()["error"]["code"] == "INVALID_QUOTE"
    forged_update = client.patch(
        f"/api/v1/evidence-links/{link_id}",
        headers=reviewer,
        json={"quote": "원문에 없는 위조 인용"},
    )
    assert forged_update.status_code == 409
    assert forged_update.json()["error"]["code"] == "INVALID_QUOTE"
    locked = client.patch(
        f"/api/v1/evidence-links/{link_id}", headers=reviewer, json={"locked": True}
    )
    assert locked.status_code == 200, locked.text
    blocked = client.patch(
        f"/api/v1/evidence-links/{link_id}", headers=reviewer, json={"quote": "변경"}
    )
    assert blocked.status_code == 409
    finding_id = next(item for item in assessment.json()["finding_ids"])
    remediation = client.post(
        f"/api/v1/findings/{finding_id}/remediation-requests",
        headers=reviewer,
        json={"assignee_id": "owner", "request_text": "보완 증적을 제출하세요."},
    )
    assert remediation.status_code == 201, remediation.text
    remediation_id = remediation.json()["remediation_id"]
    response = client.patch(
        f"/api/v1/remediations/{remediation_id}",
        headers=owner,
        json={"response_text": "보완 증적을 제출했습니다."},
    )
    assert response.status_code == 200, response.text
    resolved = client.patch(
        f"/api/v1/remediations/{remediation_id}",
        headers=reviewer,
        json={"state": "RESOLVED", "resolution_reason": "검토 완료"},
    )
    assert resolved.status_code == 200, resolved.text
    control_id = assessment.json()["control_id"]
    rerun = client.post(
        f"/api/v1/projects/{project_id}/runs?control_ids={control_id}&parent_run_id={first_payload['run_id']}",
        headers=owner,
    )
    assert rerun.status_code == 201, rerun.text
    assert rerun.json()["selected_control_ids"] == [control_id]
    archived = client.post(f"/api/v1/projects/{project_id}/archive", headers=owner)
    assert archived.status_code == 200, archived.text
    blocked_run = client.post(f"/api/v1/projects/{project_id}/runs", headers=owner)
    assert blocked_run.status_code == 409
    assert blocked_run.json()["error"]["code"] == "PROJECT_ARCHIVED"


def test_rules_mvp_execution_requires_reviewer_and_retention(tmp_path: Path, monkeypatch) -> None:
    app = create_app()
    app.state.service.store.objects.root = tmp_path / "objects"
    app.state.service.store.objects.root.mkdir()
    monkeypatch.setattr(app.state.service, "report_stage", lambda: "RULES_MVP")
    client = TestClient(app)
    project = client.post(
        "/api/v1/projects",
        headers={"X-KSecProof-User": "owner"},
        json={
            "name": "release-gated-project",
            "assessment_period_start": "2025-01-01",
            "assessment_period_end": "2025-12-31",
        },
    )
    assert project.status_code == 201, project.text
    run = client.post(
        f"/api/v1/projects/{project.json()['project_id']}/runs",
        headers={"X-KSecProof-User": "owner"},
    )
    assert run.status_code == 409
    assert run.json()["error"]["code"] == "PROJECT_REVIEWER_REQUIRED"


def test_rules_mvp_execution_requires_isolated_parser_and_encryption(
    tmp_path: Path, monkeypatch
) -> None:
    app = create_app()
    service = app.state.service
    service.store.objects.root = tmp_path / "objects"
    service.store.objects.root.mkdir()
    service.create_retention_policy(
        "admin",
        role="admin",
        policy_id="pilot-policy",
        name="Pilot retention",
        retention_days=365,
    )
    monkeypatch.setattr(service, "report_stage", lambda: "RULES_MVP")
    monkeypatch.delenv("KSECPROOF_PARSER_MODE", raising=False)
    monkeypatch.delenv("KSECPROOF_PARSER_QUEUE_ROOT", raising=False)
    monkeypatch.delenv("KSECPROOF_PARSER_COMMAND", raising=False)
    client = TestClient(app)
    project = client.post(
        "/api/v1/projects",
        headers={"X-KSecProof-User": "owner"},
        json={
            "name": "strict-runtime-gates",
            "reviewer_user_ids": ["reviewer"],
            "retention_policy_id": "pilot-policy",
            "assessment_period_start": "2025-01-01",
            "assessment_period_end": "2025-12-31",
        },
    )
    assert project.status_code == 201, project.text
    run = client.post(
        f"/api/v1/projects/{project.json()['project_id']}/runs",
        headers={"X-KSecProof-User": "owner"},
    )
    assert run.status_code == 503
    assert run.json()["error"]["code"] == "PARSER_ISOLATION_REQUIRED"

    monkeypatch.setenv("KSECPROOF_PARSER_MODE", "isolated")
    monkeypatch.setenv("KSECPROOF_PARSER_QUEUE_ROOT", str(tmp_path / "parser-queue"))
    run = client.post(
        f"/api/v1/projects/{project.json()['project_id']}/runs",
        headers={"X-KSecProof-User": "owner"},
    )
    assert run.status_code == 503
    assert run.json()["error"]["code"] == "OBJECT_ENCRYPTION_REQUIRED"


def test_compliant_review_requires_supporting_evidence_relation(tmp_path: Path) -> None:
    client = _client(tmp_path)
    owner = {"X-KSecProof-User": "owner"}
    reviewer = {"X-KSecProof-User": "reviewer", "X-KSecProof-Role": "reviewer"}
    project = client.post(
        "/api/v1/projects",
        headers=owner,
        json={
            "name": "relation-gate",
            "reviewer_user_ids": ["reviewer"],
            "retention_policy_id": "institution-policy-2026",
            "assessment_period_start": "2025-01-01",
            "assessment_period_end": "2025-12-31",
        },
    )
    assert project.status_code == 201, project.text
    project_id = project.json()["project_id"]
    upload = client.post(
        f"/api/v1/projects/{project_id}/evidence",
        headers=owner,
        files={"file": ("policy.hwpx", hwpx_bytes("문서 유형: policy", "버전 1.0"))},
    )
    assert upload.status_code == 201, upload.text
    run = client.post(f"/api/v1/projects/{project_id}/runs", headers=owner)
    assert run.status_code == 201, run.text
    controls = client.get(f"/api/v1/projects/{project_id}/controls", headers=owner)
    item = next(item for item in controls.json()["items"] if item["evidence_link_ids"])
    for link_id in item["evidence_link_ids"]:
        changed = client.patch(
            f"/api/v1/evidence-links/{link_id}",
            headers=reviewer,
            json={"relation": "CONTRADICTS"},
        )
        assert changed.status_code == 200, changed.text

    response = client.post(
        f"/api/v1/control-assessments/{item['assessment_id']}/review-decisions",
        headers=reviewer,
        json={"action": "OVERRIDE", "final_verdict": "COMPLIANT", "reason": "manual"},
    )
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "COMPLIANT_EVIDENCE_REQUIRED"


def test_criteria_pack_lifecycle_is_registered_and_immutable(tmp_path: Path) -> None:
    client = _client(tmp_path)
    headers = {"X-KSecProof-User": "admin", "X-KSecProof-Role": "admin"}

    catalog = client.get("/api/v1/criteria-packs", headers=headers)
    assert catalog.status_code == 200
    assert {item["pack_id"] for item in catalog.json()["items"]} >= {
        "org.ksecproof.dev-document-control",
        "org.ksecproof.nis-cybersecurity-2026",
        "org.ksecproof.isms-p-latest",
    }
    assert all(item["lifecycle_state"] == "REGISTERED" for item in catalog.json()["items"])

    manifest = json.loads(default_pack_path().read_text(encoding="utf-8"))
    imported = client.post(
        "/api/v1/criteria-packs/import",
        headers={**headers, "Idempotency-Key": "criteria-import-1"},
        json={"manifest": manifest},
    )
    assert imported.status_code == 201, imported.text
    assert imported.json()["governance"]["activation_allowed"] is True
    replay = client.post(
        "/api/v1/criteria-packs/import",
        headers={**headers, "Idempotency-Key": "criteria-import-1"},
        json={"manifest": manifest},
    )
    assert replay.status_code == 201
    assert replay.json() == imported.json()

    validated = client.post(
        "/api/v1/criteria-packs/org.ksecproof.dev-document-control/validate?version=0.1.0",
        headers=headers,
    )
    assert validated.status_code == 200
    activated = client.post(
        "/api/v1/criteria-packs/org.ksecproof.dev-document-control/activate?version=0.1.0",
        headers=headers,
    )
    assert activated.status_code == 200
    assert activated.json()["active"] is True
    assert activated.json()["lifecycle_state"] == "ACTIVE"
    project = client.post(
        "/api/v1/projects",
        headers={"X-KSecProof-User": "owner"},
        json={
            "name": "retired-pack-run",
            "assessment_period_start": "2025-01-01",
            "assessment_period_end": "2025-12-31",
        },
    )
    assert project.status_code == 201, project.text
    retired = client.post(
        "/api/v1/criteria-packs/org.ksecproof.dev-document-control/retire?version=0.1.0",
        headers=headers,
    )
    assert retired.status_code == 200
    assert retired.json()["active"] is False
    assert retired.json()["lifecycle_state"] == "RETIRED"
    blocked_run = client.post(
        f"/api/v1/projects/{project.json()['project_id']}/runs",
        headers={"X-KSecProof-User": "owner"},
    )
    assert blocked_run.status_code == 409
    assert blocked_run.json()["error"]["code"] == "CRITERIA_NOT_EXECUTABLE"
    blocked = client.post(
        "/api/v1/criteria-packs/org.ksecproof.dev-document-control/submit-review?version=0.1.0",
        headers={"X-KSecProof-User": "reviewer", "X-KSecProof-Role": "reviewer"},
    )
    assert blocked.status_code == 409
    assert blocked.json()["error"]["code"] == "CRITERIA_RETIRED"

    changed = json.loads(json.dumps(manifest))
    changed["rules"][0]["version"] = "9.9.9"
    conflict = client.post(
        "/api/v1/criteria-packs/import",
        headers=headers,
        json={"manifest": changed},
    )
    assert conflict.status_code == 400
    assert conflict.json()["error"]["code"] == "CRITERIA_VERSION_IMMUTABLE"


def test_expired_criteria_approval_blocks_new_project_run(tmp_path: Path) -> None:
    app = create_app()
    app.state.service.store.objects.root = tmp_path / "objects"
    app.state.service.store.objects.root.mkdir()
    client = TestClient(app)
    project = client.post(
        "/api/v1/projects",
        headers={"X-KSecProof-User": "owner"},
        json={
            "name": "expired-pack-run",
            "assessment_period_start": "2025-01-01",
            "assessment_period_end": "2025-12-31",
        },
    )
    assert project.status_code == 201, project.text

    official_key = "org.ksecproof.nis-cybersecurity-2026@0.1.0"
    app.state.service.criteria_registry.packs[official_key]["rights"]["approval"] = {
        "status": "APPROVED",
        "approver": "reviewer",
        "approved_at": "2025-01-01",
        "expires_at": "2025-12-31",
    }
    blocked_run = client.post(
        f"/api/v1/projects/{project.json()['project_id']}/runs",
        headers={"X-KSecProof-User": "owner"},
    )

    assert blocked_run.status_code == 409
    assert blocked_run.json()["error"]["code"] == "CRITERIA_NOT_EXECUTABLE"
    assert "approval has expired" in str(blocked_run.json()["error"]["details"])


def test_sensitive_exports_require_review_acknowledgement_and_no_store(tmp_path: Path) -> None:
    client = _client(tmp_path)
    project = client.post(
        "/api/v1/projects",
        headers={"X-KSecProof-User": "owner"},
        json={
            "name": "sensitive",
            "data_classification": "SENSITIVE",
            "assessment_period_start": "2025-01-01",
            "assessment_period_end": "2025-12-31",
        },
    )
    assert project.status_code == 201, project.text
    project_id = project.json()["project_id"]
    upload = client.post(
        f"/api/v1/projects/{project_id}/evidence",
        headers={"X-KSecProof-User": "owner"},
        files={"file": ("policy.hwpx", hwpx_bytes("문서 유형: policy", "버전 1.0"))},
    )
    assert upload.status_code == 201, upload.text
    run = client.post(
        f"/api/v1/projects/{project_id}/runs", headers={"X-KSecProof-User": "owner"}
    )
    assert run.status_code == 201, run.text
    report = client.post(
        f"/api/v1/projects/{project_id}/reports?run_id={run.json()['run_id']}",
        headers={"X-KSecProof-User": "owner"},
    )
    assert report.status_code == 201, report.text
    report_id = report.json()["report_id"]

    denied = client.get(
        f"/api/v1/reports/{report_id}/download?format=pdf",
        headers={"X-KSecProof-User": "admin", "X-KSecProof-Role": "admin"},
    )
    assert denied.status_code == 409
    assert denied.json()["error"]["code"] == "REPORT_SENSITIVE_DATA_REVIEW_REQUIRED"

    allowed = client.get(
        f"/api/v1/reports/{report_id}/download?format=pdf",
        headers={
            "X-KSecProof-User": "admin",
            "X-KSecProof-Role": "admin",
            "X-KSecProof-Sensitive-Export": "acknowledge",
        },
    )
    assert allowed.status_code == 200
    assert allowed.headers["cache-control"] == "no-store"

    metadata = client.get(
        f"/api/v1/reports/{report_id}",
        headers={"X-KSecProof-User": "admin", "X-KSecProof-Role": "admin"},
    )
    assert metadata.status_code == 200
    assert metadata.headers["cache-control"] == "no-store"


def test_sqlite_persists_criteria_manifests(tmp_path: Path) -> None:
    database = tmp_path / "ksecproof.sqlite3"
    first = SQLiteStore(database, object_root=tmp_path / "objects", require_encryption=False)
    service = KSecProofService(first)
    manifest = json.loads(default_pack_path().read_text(encoding="utf-8"))
    service.import_criteria_pack(manifest, "admin", role="admin")
    service.activate_criteria_pack(
        "org.ksecproof.dev-document-control", "0.1.0", "admin", role="admin"
    )
    service.retire_criteria_pack(
        "org.ksecproof.dev-document-control", "0.1.0", "admin", role="admin"
    )

    second = SQLiteStore(database, object_root=tmp_path / "objects", require_encryption=False)
    assert "org.ksecproof.dev-document-control@0.1.0" in second.criteria_packs
    assert (
        second.criteria_pack_lifecycle["org.ksecproof.dev-document-control@0.1.0"]
        == "RETIRED"
    )
    assert second.criteria_pack_active is None


def test_sqlite_persists_independent_active_criteria_tracks(tmp_path: Path) -> None:
    database = tmp_path / "ksecproof.sqlite3"
    first = SQLiteStore(database, object_root=tmp_path / "objects", require_encryption=False)
    service = KSecProofService(first)
    service.activate_criteria_pack(
        "org.ksecproof.nis-cybersecurity-2026", "0.1.0", "admin", role="admin"
    )
    service.activate_criteria_pack(
        "org.ksecproof.isms-p-latest", "0.2.0", "admin", role="admin"
    )

    second = SQLiteStore(database, object_root=tmp_path / "objects", require_encryption=False)
    assert second.criteria_pack_active_keys == {
        "org.ksecproof.nis-cybersecurity-2026@0.1.0",
        "org.ksecproof.isms-p-latest@0.2.0",
    }


def test_api_reload_preserves_independent_active_criteria_tracks(tmp_path: Path) -> None:
    store = MemoryStore(object_root=tmp_path / "objects", require_encryption=False)
    store.queue_runs = True
    service = KSecProofService(store)
    active_keys = {
        "org.ksecproof.nis-cybersecurity-2026@0.1.0",
        "org.ksecproof.isms-p-latest@0.2.0",
    }
    store.criteria_pack_active_keys = active_keys
    store.criteria_pack_active = sorted(active_keys)[-1]
    service.criteria_registry.active_keys = {"stale@0.0.0"}
    store.load_state = lambda: None  # type: ignore[method-assign]

    client = TestClient(create_app(service))
    response = client.get(
        "/api/v1/criteria-packs",
        headers={"X-KSecProof-User": "admin", "X-KSecProof-Role": "admin"},
    )

    assert response.status_code == 200, response.text
    active = {item["pack_id"] for item in response.json()["items"] if item["active"]}
    assert active == {
        "org.ksecproof.nis-cybersecurity-2026",
        "org.ksecproof.isms-p-latest",
    }
