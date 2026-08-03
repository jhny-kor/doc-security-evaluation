from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from ksecproof.api import create_app
from ksecproof.criteria import default_pack_path
from ksecproof.service import KSecProofService
from ksecproof.sqlite_store import SQLiteStore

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
    retired = client.post(
        "/api/v1/criteria-packs/org.ksecproof.dev-document-control/retire?version=0.1.0",
        headers=headers,
    )
    assert retired.status_code == 200
    assert retired.json()["active"] is False
    assert retired.json()["lifecycle_state"] == "RETIRED"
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
