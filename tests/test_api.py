from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from ksecproof.api import create_app
from ksecproof.auth import password_hash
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
    manifest = client.get(f"/api/v1/runs/{run_id}/manifest", headers={"X-KSecProof-User": "owner"})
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
    proposal = client.get(
        f"/api/v1/control-assessments/{assessment_id}", headers={"X-KSecProof-User": "owner"}
    )
    assert proposal.status_code == 200
    proposal_reason_code = proposal.json()["reason_code"]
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
        json={"action": "OVERRIDE", "final_verdict": "COMPLIANT", "reason": "manual check"},
    )
    assert approved.status_code == 201, approved.text
    stored_assessment = next(
        item
        for item in service_app.state.service.store.assessments.values()
        if str(item.assessment_id) == assessment_id
    )
    assert stored_assessment.reason_code == proposal_reason_code
    review_audit = client.get(
        f"/api/v1/audit-events?project_id={project_id}&event_type=REVIEW_DECISION_ADDED",
        headers={"X-KSecProof-User": "owner", "X-KSecProof-Role": "admin"},
    )
    assert review_audit.status_code == 200, review_audit.text
    assert len(review_audit.json()["items"]) == 1
    assert review_audit.json()["items"][0]["payload"]["final_verdict"] == "COMPLIANT"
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
    assert current_assessment.json()["reason_code"] == "APPLICABILITY_CHANGE"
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
        event.event_type == "REPORT_DOWNLOADED" and event.payload["report_id"] == report_id
        for event in service_app.state.service.store.audit.events
    )
    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    assert "ksecproof_evidence_uploads_total 2" in metrics.text
    assert "ksecproof_reports_total 2" in metrics.text
    assert "ksecproof_external_egress_attempts_total 0" in metrics.text


def test_index_uses_server_rendered_template() -> None:
    response = TestClient(create_app()).get("/")

    assert response.status_code == 200
    assert "K-SecProof Technical Alpha" in response.text
    assert "API 문서 열기" in response.text
    assert "제안 승인" in response.text
    assert "판정 변경" in response.text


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


def test_user_lifecycle_and_evidence_destruction_requires_two_people(tmp_path) -> None:
    app = create_app()
    app.state.service.store.objects.root = tmp_path / "objects"
    app.state.service.store.objects.root.mkdir()
    client = TestClient(app)
    admin = {"X-KSecProof-User": "admin", "X-KSecProof-Role": "admin"}
    project = client.post(
        "/api/v1/projects",
        headers={"X-KSecProof-User": "owner"},
        json={
            "name": "retention",
            "assessment_period_start": "2025-01-01",
            "assessment_period_end": "2025-12-31",
            "reviewer_user_ids": ["reviewer"],
        },
    )
    assert project.status_code == 201, project.text
    project_id = project.json()["project_id"]
    policy = client.post(
        "/api/v1/retention-policies",
        headers=admin,
        json={
            "policy_id": "pilot-30d",
            "name": "Pilot 30 days",
            "retention_days": 30,
            "object_deletion_enabled": True,
        },
    )
    assert policy.status_code == 201, policy.text
    updated = client.patch(
        f"/api/v1/projects/{project_id}",
        headers={"X-KSecProof-User": "owner"},
        json={"retention_policy_id": "pilot-30d"},
    )
    assert updated.status_code == 200, updated.text
    evidence = client.post(
        f"/api/v1/projects/{project_id}/evidence",
        headers={"X-KSecProof-User": "owner"},
        files={"file": ("note.hwpx", hwpx_bytes("삭제 대상 증적"))},
        data={"evidence_type": "result"},
    )
    assert evidence.status_code == 201, evidence.text
    version_id = evidence.json()["evidence_version_id"]
    deletion = client.post(
        f"/api/v1/evidence-versions/{version_id}/delete-request",
        headers={"X-KSecProof-User": "owner"},
        json={"reason": "retention test"},
    )
    assert deletion.status_code == 201, deletion.text
    request_id = deletion.json()["request_id"]
    assert deletion.json()["state"] == "BLOCKED_RETENTION"
    version = app.state.service.store.evidence[next(iter(app.state.service.store.evidence))]
    version.created_at = datetime.now(UTC) - timedelta(days=31)
    self_approval = client.post(
        f"/api/v1/destruction-requests/{request_id}/approve",
        headers={"X-KSecProof-User": "owner", "X-KSecProof-Role": "reviewer"},
    )
    assert self_approval.status_code == 409
    approved = client.post(
        f"/api/v1/destruction-requests/{request_id}/approve",
        headers={"X-KSecProof-User": "reviewer", "X-KSecProof-Role": "reviewer"},
    )
    assert approved.status_code == 200, approved.text
    executed = client.post(f"/api/v1/destruction-requests/{request_id}/execute", headers=admin)
    assert executed.status_code == 200, executed.text
    assert executed.json()["state"] == "EXECUTED"
    assert (
        app.state.service.store.evidence[next(iter(app.state.service.store.evidence))].ingest_status
        == "DELETED"
    )

    created = client.post(
        "/api/v1/users",
        headers=admin,
        json={
            "user_id": "new-reviewer",
            "password": "correct horse battery staple",
            "roles": ["reviewer"],
        },
    )
    assert created.status_code == 201, created.text
    patched = client.patch(
        "/api/v1/users/new-reviewer",
        headers=admin,
        json={"display_name": "New reviewer"},
    )
    assert patched.status_code == 200
    login = client.post(
        "/api/v1/auth/login",
        json={
            "user_id": "new-reviewer",
            "role": "reviewer",
            "password": "correct horse battery staple",
        },
    )
    assert login.status_code == 200, login.text


def test_logical_evidence_routes_support_upload_and_versioning(tmp_path) -> None:
    app = create_app()
    app.state.service.store.objects.root = tmp_path / "objects"
    app.state.service.store.objects.root.mkdir()
    client = TestClient(app)
    project = client.post(
        "/api/v1/projects",
        headers={"X-KSecProof-User": "owner"},
        json={
            "name": "logical evidence",
            "assessment_period_start": "2025-01-01",
            "assessment_period_end": "2025-12-31",
        },
    )
    assert project.status_code == 201, project.text
    project_id = project.json()["project_id"]
    first = client.post(
        f"/api/v1/projects/{project_id}/evidence/uploads",
        headers={"X-KSecProof-User": "owner"},
        files={"file": ("policy.hwpx", hwpx_bytes("v1"))},
        data={"evidence_type": "policy"},
    )
    assert first.status_code == 201, first.text
    first_payload = first.json()
    logical_id = first_payload["evidence_id"]
    logical = client.get(f"/api/v1/evidence/{logical_id}", headers={"X-KSecProof-User": "owner"})
    assert logical.status_code == 200, logical.text
    assert logical.json()["latest_version_id"] == first_payload["evidence_version_id"]
    second = client.post(
        f"/api/v1/evidence/{logical_id}/versions",
        headers={"X-KSecProof-User": "owner"},
        files={"file": ("policy-v2.hwpx", hwpx_bytes("v2"))},
        data={"evidence_type": "policy"},
    )
    assert second.status_code == 201, second.text
    assert second.json()["evidence_id"] == logical_id
    assert second.json()["supersedes_version_id"] == first_payload["evidence_version_id"]
    assert (
        len(
            client.get(
                f"/api/v1/evidence/{logical_id}", headers={"X-KSecProof-User": "owner"}
            ).json()["versions"]
        )
        == 2
    )


def test_production_logout_requires_csrf(monkeypatch) -> None:
    monkeypatch.setenv("KSECPROOF_ENV", "production")
    monkeypatch.setenv("KSECPROOF_SESSION_SECRET", "test-only-secret")
    monkeypatch.setenv(
        "KSECPROOF_AUTH_USERS_JSON",
        '{"owner": {"roles": ["operator"], "password_hash": "'
        + password_hash("correct horse battery staple")
        + '"}}',
    )
    client = TestClient(create_app(KSecProofService()), base_url="https://testserver")
    login = client.post(
        "/api/v1/auth/login",
        json={"user_id": "owner", "role": "operator", "password": "correct horse battery staple"},
    )
    assert login.status_code == 200, login.text
    denied = client.post("/api/v1/auth/logout")
    assert denied.status_code == 403
    assert denied.json()["error"]["code"] == "CSRF_REQUIRED"
    token = client.cookies.get("ksecproof_csrf")
    assert token
    allowed = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": token})
    assert allowed.status_code == 200, allowed.text


def test_production_persistent_account_session_is_revoked_when_deactivated(monkeypatch) -> None:
    monkeypatch.setenv("KSECPROOF_ENV", "production")
    monkeypatch.setenv("KSECPROOF_SESSION_SECRET", "test-only-secret")
    service = KSecProofService()
    account = service.create_user(
        "bootstrap",
        role="admin",
        user_id="owner",
        password="correct horse battery staple",
        roles=["operator"],
    )
    client = TestClient(create_app(service), base_url="https://testserver")
    login = client.post(
        "/api/v1/auth/login",
        json={"user_id": "owner", "role": "operator", "password": "correct horse battery staple"},
    )
    assert login.status_code == 200, login.text
    account.active = False
    denied = client.get("/api/v1/auth/me")
    assert denied.status_code == 401
    assert denied.json()["error"]["code"] == "AUTH_REQUIRED"
    relogin = client.post(
        "/api/v1/auth/login",
        json={"user_id": "owner", "role": "operator", "password": "correct horse battery staple"},
    )
    assert relogin.status_code == 401
    assert relogin.json()["error"]["code"] == "AUTH_FAILED"
