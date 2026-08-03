from __future__ import annotations

from fastapi.testclient import TestClient

from ksecproof.api import create_app
from ksecproof.service import KSecProofService

from .helpers import hwpx_bytes, pdf_bytes


def test_upload_run_review_and_report_vertical_slice(tmp_path) -> None:
    service_app = create_app()
    service_app.state.service.store.objects.root = tmp_path / "objects"
    service_app.state.service.store.objects.root.mkdir()
    client = TestClient(service_app)
    project_response = client.post(
        "/api/v1/projects",
        headers={"X-KSecProof-User": "owner"},
        json={
            "name": "alpha",
            "assessment_period_start": "2025-01-01",
            "assessment_period_end": "2025-12-31",
        },
    )
    assert project_response.status_code == 201, project_response.text
    project_id = project_response.json()["project_id"]
    policy = hwpx_bytes(
        "접근권한 정책",
        "문서 유형: policy",
        "시행일: 2025.01.01",
        "승인 완료",
        "버전 1.0",
        "수행 결과: 완료",
    )
    result = pdf_bytes(
        "접근권한 점검 결과",
        "문서 유형: result",
        "시행일: 2025.01.01",
        "승인 완료",
        "수행 결과: 완료",
    )
    for name, data, kind in [("policy.hwpx", policy, "policy"), ("result.pdf", result, "result")]:
        response = client.post(
            f"/api/v1/projects/{project_id}/evidence",
            headers={"X-KSecProof-User": "owner"},
            files={"file": (name, data)},
            data={"evidence_type": kind},
        )
        assert response.status_code == 201, response.text
        assert "object_id" in response.json()
        assert response.json()["evidence_type"] == kind
        assert "var/objects" not in response.text
    membership = client.post(
        f"/api/v1/projects/{project_id}/members",
        headers={"X-KSecProof-User": "owner"},
        json={"user_id": "reviewer", "role": "reviewer"},
    )
    assert membership.status_code == 201, membership.text
    run_response = client.post(
        f"/api/v1/projects/{project_id}/runs",
        headers={"X-KSecProof-User": "owner", "Idempotency-Key": "run-1"},
    )
    assert run_response.status_code == 201, run_response.text
    run_id = run_response.json()["run_id"]
    project_lookup = client.get(
        f"/api/v1/projects/{project_id}", headers={"X-KSecProof-User": "owner"}
    )
    assert project_lookup.status_code == 200
    assert project_lookup.json()["project_id"] == project_id
    manifest = client.get(
        f"/api/v1/runs/{run_id}/manifest", headers={"X-KSecProof-User": "owner"}
    )
    assert manifest.status_code == 200
    assert manifest.json()["run_id"] == run_id
    findings = client.get(
        f"/api/v1/projects/{project_id}/findings", headers={"X-KSecProof-User": "owner"}
    )
    assert findings.status_code == 200
    if findings.json()["items"]:
        finding = client.get(
            f"/api/v1/findings/{findings.json()['items'][0]['finding_id']}",
            headers={"X-KSecProof-User": "owner"},
        )
        assert finding.status_code == 200
    draft = client.post(
        f"/api/v1/projects/{project_id}/reports?run_id={run_id}&report_state=DRAFT",
        headers={"X-KSecProof-User": "owner", "X-KSecProof-Role": "operator"},
    )
    assert draft.status_code == 201, draft.text
    assert draft.json()["report_state"] == "DRAFT"
    controls = client.get(
        f"/api/v1/projects/{project_id}/controls", headers={"X-KSecProof-User": "owner"}
    )
    assert controls.status_code == 200 and len(controls.json()["items"]) == 10 + 100 + 101
    assessment_id = controls.json()["items"][0]["assessment_id"]
    denied = client.post(
        f"/api/v1/control-assessments/{assessment_id}/review-decisions",
        headers={"X-KSecProof-User": "owner", "X-KSecProof-Role": "operator"},
        json={
            "action": "APPROVE",
            "final_verdict": "COMPLIANT",
            "reason": "operator cannot review",
        },
    )
    assert denied.status_code == 403
    approved = client.post(
        f"/api/v1/control-assessments/{assessment_id}/review-decisions",
        headers={"X-KSecProof-User": "reviewer", "X-KSecProof-Role": "reviewer"},
        json={"action": "APPROVE", "final_verdict": "COMPLIANT", "reason": "manual check"},
    )
    assert approved.status_code == 201, approved.text
    applicability = client.patch(
        f"/api/v1/control-assessments/{assessment_id}/applicability",
        headers={"X-KSecProof-User": "reviewer", "X-KSecProof-Role": "reviewer"},
        json={
            "applicability": "NOT_APPLICABLE",
            "reason": "이 통제는 평가 범위 밖의 시스템입니다.",
        },
    )
    assert applicability.status_code == 201, applicability.text
    assert applicability.json()["final_applicability"] == "NOT_APPLICABLE"
    current_assessment = client.get(
        f"/api/v1/control-assessments/{assessment_id}",
        headers={"X-KSecProof-User": "reviewer", "X-KSecProof-Role": "reviewer"},
    )
    assert current_assessment.status_code == 200
    assert current_assessment.json()["applicability"] == "NOT_APPLICABLE"
    final = client.post(
        f"/api/v1/projects/{project_id}/reports?run_id={run_id}&report_state=FINAL_INTERNAL",
        headers={"X-KSecProof-User": "reviewer", "X-KSecProof-Role": "reviewer"},
    )
    assert final.status_code == 409
    assert final.json()["error"]["code"] == "REVIEW_REQUIRED"
    report = client.post(
        f"/api/v1/projects/{project_id}/reports?run_id={run_id}",
        headers={"X-KSecProof-User": "reviewer", "X-KSecProof-Role": "reviewer"},
    )
    assert report.status_code == 201, report.text
    report_id = report.json()["report_id"]
    download = client.get(
        f"/api/v1/reports/{report_id}/download?format=pdf", headers={"X-KSecProof-User": "owner"}
    )
    assert download.status_code == 200
    assert download.content.startswith(b"%PDF-")
    assert any(
        event.event_type == "REPORT_DOWNLOADED"
        and event.payload["report_id"] == report_id
        for event in service_app.state.service.store.audit.events
    )


def test_index_uses_server_rendered_template() -> None:
    response = TestClient(create_app()).get("/")

    assert response.status_code == 200
    assert "K-SecProof Technical Alpha" in response.text
    assert "API 문서 열기" in response.text


def test_production_rejects_unsigned_header_identity(monkeypatch) -> None:
    monkeypatch.setenv("KSECPROOF_ENV", "production")
    monkeypatch.setenv("KSECPROOF_SESSION_SECRET", "test-only-secret")
    client = TestClient(create_app(KSecProofService()))
    response = client.get("/api/v1/projects", headers={"X-KSecProof-User": "spoofed"})
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "AUTH_REQUIRED"


def test_orphan_assessment_returns_not_found_instead_of_internal_error() -> None:
    from uuid import uuid4

    from ksecproof.domain import ControlAssessment

    app = create_app()
    assessment_id = uuid4()
    app.state.service.store.assessments[assessment_id] = ControlAssessment(
        assessment_id=assessment_id,
        run_id=uuid4(),
        control_id="R-TEST-001",
        verdict="UNDETERMINED",
        reason_code="TEST",
    )
    response = TestClient(app).get(
        f"/api/v1/control-assessments/{assessment_id}",
        headers={"X-KSecProof-User": "owner"},
    )
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "NOT_FOUND"
