from __future__ import annotations

import base64
import hashlib
import io
import json
import sys
import zipfile
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi.testclient import TestClient

import ksecproof.safety as safety_module
import ksecproof.service as service_module
from ksecproof.api import create_app
from ksecproof.audit import AuditLog
from ksecproof.canonical import canonical_bytes
from ksecproof.parsers import ParserRegistry
from ksecproof.safety import IngestError, detect_bytes, validate_zip
from ksecproof.service import KSecProofService

from .helpers import hwpx_bytes, pdf_bytes


def _client(tmp_path) -> TestClient:
    app = create_app(KSecProofService())
    app.state.service.store.objects.root = tmp_path / "objects"
    app.state.service.store.objects.root.mkdir()
    return TestClient(app)


def _project(client: TestClient, *, user: str = "owner", key: str | None = None) -> str:
    headers = {"X-KSecProof-User": user}
    if key:
        headers["Idempotency-Key"] = key
    response = client.post(
        "/api/v1/projects",
        headers=headers,
        json={
            "name": "security regression",
            "assessment_period_start": "2025-01-01",
            "assessment_period_end": "2025-12-31",
        },
    )
    assert response.status_code == 201, response.text
    return response.json()["project_id"]


def _run(client: TestClient, project_id: str, *, user: str = "owner") -> str:
    response = client.post(
        f"/api/v1/projects/{project_id}/runs",
        headers={"X-KSecProof-User": user},
    )
    assert response.status_code == 201, response.text
    return response.json()["run_id"]


def _zip_bytes(*entries: tuple[str, str]) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries:
            archive.writestr(name, content)
    return output.getvalue()


def test_service_rejects_zip_path_traversal() -> None:
    data = _zip_bytes(
        ("../escape.xml", "<root/>"),
        ("Contents/content.hpf", "<opf:package xmlns:opf='urn:opf'/>"),
        ("Contents/section0.xml", "<hp:section xmlns:hp='urn:hancom:hwpx'/>"),
    )

    with pytest.raises(IngestError) as error:
        detect_bytes(data)

    assert error.value.code == "PATH_TRAVERSAL"


@pytest.mark.parametrize("declaration", ["<!DOCTYPE x><x/>", "<!ENTITY x 'value'><x/>"])
def test_service_rejects_xml_dtd_or_entity(declaration: str) -> None:
    data = _zip_bytes(
        ("Contents/content.hpf", declaration),
        ("Contents/section0.xml", "<hp:section xmlns:hp='urn:hancom:hwpx'/>"),
    )

    with pytest.raises(IngestError) as error:
        detect_bytes(data)

    assert error.value.code == "XML_DTD_BLOCKED"


def test_hwpx_text_in_unparsed_content_part_blocks_compliance() -> None:
    data = _zip_bytes(
        ("Contents/content.hpf", "<opf:package xmlns:opf='urn:opf'/>"),
        (
            "Contents/section0.xml",
            "<hp:section xmlns:hp='urn:hancom:hwpx'><hp:p><hp:t>본문</hp:t></hp:p></hp:section>",
        ),
        (
            "Contents/header.xml",
            "<hp:header xmlns:hp='urn:hancom:hwpx'><hp:p><hp:t>"
            "승인 상태: 준수</hp:t></hp:p></hp:header>",
        ),
    )

    artifact = ParserRegistry().parse(data, evidence_version_id=uuid4(), file_name="header.hwpx")

    assert artifact.ir is not None
    warning = next(
        warning for warning in artifact.warnings if warning.code == "HWPX_UNSUPPORTED_PART"
    )
    assert warning.severity.value == "ERROR"
    assert warning.details["source_path"] == "Contents/header.xml"
    assert warning.details["text_content_present"] is True
    assert artifact.ir.has_quality_blocker()


def test_service_scans_the_entire_xml_payload_for_dtd() -> None:
    declaration = b"".join(
        hashlib.sha256(index.to_bytes(8, "big")).digest() for index in range(40_000)
    ) + b"<!DOCTYPE x><x/>"
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_STORED) as archive:
        archive.writestr("Contents/content.hpf", declaration)
        archive.writestr(
            "Contents/section0.xml", "<hp:section xmlns:hp='urn:hancom:hwpx'/>",
        )
    data = output.getvalue()

    with pytest.raises(IngestError) as error:
        detect_bytes(data)

    assert error.value.code == "XML_DTD_BLOCKED"


def test_nested_zip_member_read_is_bounded(monkeypatch) -> None:
    nested = _zip_bytes(("inner.txt", "x" * 32))
    outer = _zip_bytes(("nested.zip", nested))
    monkeypatch.setattr(safety_module, "MAX_NESTED_ZIP_BYTES", 16)

    with pytest.raises(IngestError) as error:
        validate_zip(outer)

    assert error.value.code == "ZIP_NESTING_LIMIT"


def test_scanned_pdf_is_persisted_as_ocr_required_after_run(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("KSECPROOF_OCR_ENABLED", "0")
    client = _client(tmp_path)
    project_id = _project(client)
    upload = client.post(
        f"/api/v1/projects/{project_id}/evidence",
        headers={"X-KSecProof-User": "owner"},
        files={"file": ("scan.pdf", pdf_bytes())},
        data={"evidence_type": "result"},
    )
    assert upload.status_code == 201, upload.text
    evidence_id = upload.json()["evidence_version_id"]

    _run(client, project_id)
    viewer = client.get(
        f"/api/v1/evidence-versions/{evidence_id}/viewer",
        headers={"X-KSecProof-User": "owner"},
    )

    assert viewer.status_code == 200, viewer.text
    assert viewer.json()["parse_state"] == "OCR_REQUIRED"


def test_invalid_review_role_is_blocked_without_creating_decision(tmp_path) -> None:
    client = _client(tmp_path)
    project_id = _project(client)
    _run(client, project_id)
    controls = client.get(
        f"/api/v1/projects/{project_id}/controls",
        headers={"X-KSecProof-User": "owner"},
    )
    assessment_id = controls.json()["items"][0]["assessment_id"]

    response = client.post(
        f"/api/v1/control-assessments/{assessment_id}/review-decisions",
        headers={"X-KSecProof-User": "operator", "X-KSecProof-Role": "operator"},
        json={"action": "APPROVE", "final_verdict": "COMPLIANT", "reason": "not allowed"},
    )

    assert response.status_code == 403
    assert not client.app.state.service.store.reviews


def test_approve_cannot_change_system_verdict(tmp_path) -> None:
    client = _client(tmp_path)
    project_id = _project(client)
    _run(client, project_id)
    controls = client.get(
        f"/api/v1/projects/{project_id}/controls", headers={"X-KSecProof-User": "owner"}
    )
    item = next(item for item in controls.json()["items"] if item["verdict"] != "COMPLIANT")

    response = client.post(
        f"/api/v1/control-assessments/{item['assessment_id']}/review-decisions",
        headers={"X-KSecProof-User": "owner", "X-KSecProof-Role": "reviewer"},
        json={"action": "APPROVE", "final_verdict": "COMPLIANT", "reason": "manual"},
    )

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "APPROVE_VERDICT_MISMATCH"


def test_project_idempotency_key_returns_same_project(tmp_path) -> None:
    client = _client(tmp_path)
    first = _project(client, key="project-once")
    second = _project(client, key="project-once")

    assert second == first
    projects = client.get("/api/v1/projects", headers={"X-KSecProof-User": "owner"}).json()["items"]
    assert len(projects) == 1


def test_project_acl_blocks_unrelated_evidence_upload(tmp_path) -> None:
    client = _client(tmp_path)
    project_id = _project(client)

    response = client.post(
        f"/api/v1/projects/{project_id}/evidence",
        headers={"X-KSecProof-User": " stranger "},
        files={"file": ("policy.hwpx", hwpx_bytes("policy"))},
        data={"evidence_type": "policy"},
    )

    assert response.status_code == 403


def test_project_acl_role_blocks_operator_from_reviewing(tmp_path) -> None:
    client = _client(tmp_path)
    project_id = _project(client)
    membership = client.post(
        f"/api/v1/projects/{project_id}/members",
        headers={"X-KSecProof-User": "owner"},
        json={"user_id": "operator", "role": "operator"},
    )
    assert membership.status_code == 201, membership.text
    run_id = _run(client, project_id)
    controls = client.get(
        f"/api/v1/projects/{project_id}/controls", headers={"X-KSecProof-User": "owner"}
    )
    assessment_id = controls.json()["items"][0]["assessment_id"]

    response = client.post(
        f"/api/v1/control-assessments/{assessment_id}/review-decisions",
        headers={"X-KSecProof-User": "operator", "X-KSecProof-Role": "reviewer"},
        json={"action": "APPROVE", "final_verdict": "COMPLIANT", "reason": "not allowed"},
    )

    assert run_id
    assert response.status_code == 403


def test_compliant_review_requires_evidence_locator(tmp_path) -> None:
    client = _client(tmp_path)
    project_id = _project(client)
    _run(client, project_id)
    controls = client.get(
        f"/api/v1/projects/{project_id}/controls", headers={"X-KSecProof-User": "owner"}
    )
    assessment_id = controls.json()["items"][0]["assessment_id"]

    response = client.post(
        f"/api/v1/control-assessments/{assessment_id}/review-decisions",
        headers={"X-KSecProof-User": "owner", "X-KSecProof-Role": "reviewer"},
        json={"action": "OVERRIDE", "final_verdict": "COMPLIANT", "reason": "manual"},
    )

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "COMPLIANT_EVIDENCE_REQUIRED"


def test_compliant_review_requires_locator_to_replay_against_ir(tmp_path) -> None:
    client = _client(tmp_path)
    project_id = _project(client)
    upload = client.post(
        f"/api/v1/projects/{project_id}/evidence",
        headers={"X-KSecProof-User": "owner"},
        files={"file": ("policy.hwpx", hwpx_bytes("문서 유형: policy"))},
        data={"evidence_type": "policy"},
    )
    assert upload.status_code == 201, upload.text
    _run(client, project_id)
    controls = client.get(
        f"/api/v1/projects/{project_id}/controls", headers={"X-KSecProof-User": "owner"}
    )
    item = next(
        item for item in controls.json()["items"] if item["control_id"] == "R-DOC-001"
    )
    link_id = item["evidence_link_ids"][0]
    link = client.app.state.service.store.links[UUID(link_id)]
    link.locator.block_order = 999999

    response = client.post(
        f"/api/v1/control-assessments/{item['assessment_id']}/review-decisions",
        headers={"X-KSecProof-User": "owner", "X-KSecProof-Role": "reviewer"},
        json={"action": "OVERRIDE", "final_verdict": "COMPLIANT", "reason": "manual"},
    )

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "COMPLIANT_EVIDENCE_REQUIRED"


def test_parser_output_is_bound_to_source_bytes(monkeypatch) -> None:
    service = KSecProofService()
    data = hwpx_bytes("bound")
    original = ParserRegistry().parse(data, evidence_version_id=uuid4(), file_name="sample.hwpx")
    assert original.ir
    original.ir.source.sha256 = "0" * 64
    monkeypatch.setattr(service.parsers, "parse", lambda *args, **kwargs: original)

    artifact = service._parse_evidence(data, original.evidence_version_id, "sample.hwpx")

    assert artifact.state.value == "FAILED"
    assert artifact.error_code == "PARSER_SOURCE_BINDING_FAILED"


def test_duplicate_upload_requires_logical_version_link(tmp_path) -> None:
    client = _client(tmp_path)
    project_id = _project(client)
    data = hwpx_bytes("duplicate")
    first = client.post(
        f"/api/v1/projects/{project_id}/evidence",
        headers={"X-KSecProof-User": "owner"},
        files={"file": ("policy.hwpx", data)},
        data={"evidence_type": "policy"},
    )
    second = client.post(
        f"/api/v1/projects/{project_id}/evidence",
        headers={"X-KSecProof-User": "owner"},
        files={"file": ("policy-copy.hwpx", data)},
        data={"evidence_type": "policy"},
    )

    assert first.status_code == 201
    assert second.status_code == 409


def test_run_and_viewer_reject_tampered_object_bytes(tmp_path) -> None:
    client = _client(tmp_path)
    project_id = _project(client)
    upload = client.post(
        f"/api/v1/projects/{project_id}/evidence",
        headers={"X-KSecProof-User": "owner"},
        files={"file": ("policy.hwpx", hwpx_bytes("integrity"))},
        data={"evidence_type": "policy"},
    )
    assert upload.status_code == 201, upload.text
    evidence_id = UUID(upload.json()["evidence_version_id"])
    version = client.app.state.service.store.evidence[evidence_id]
    object_path = client.app.state.service.store.objects.root / str(version.object_id)
    object_path.write_bytes(object_path.read_bytes()[:-1] + b"x")

    viewer = client.get(
        f"/api/v1/evidence-versions/{evidence_id}/viewer",
        headers={"X-KSecProof-User": "owner"},
    )
    assert viewer.status_code == 503
    assert viewer.json()["error"]["code"] in {"OBJECT_HASH_MISMATCH", "OBJECT_READ_FAILED"}
    run = client.post(
        f"/api/v1/projects/{project_id}/runs",
        headers={"X-KSecProof-User": "owner"},
    )
    assert run.status_code == 503
    assert run.json()["error"]["code"] == "OBJECT_HASH_MISMATCH"


def test_report_contains_verifiable_snapshot_signature_and_pdf(tmp_path) -> None:
    client = _client(tmp_path)
    project_id = _project(client)
    run_id = _run(client, project_id)
    response = client.post(
        f"/api/v1/projects/{project_id}/reports?run_id={run_id}",
        headers={"X-KSecProof-User": "owner", "X-KSecProof-Role": "reviewer"},
    )
    assert response.status_code == 201, response.text
    metadata = response.json()

    public_key = Ed25519PublicKey.from_public_bytes(base64.b64decode(metadata["public_key"]))
    public_key.verify(
        base64.b64decode(metadata["signature"]),
        canonical_bytes(
            {
                "snapshot_hash": metadata["snapshot_hash"],
                "payload": metadata["json_content"],
                "artifact_hashes": metadata["artifact_hashes"],
            }
        ),
    )
    pdf = client.get(
        f"/api/v1/reports/{metadata['report_id']}/download?format=pdf",
        headers={"X-KSecProof-User": "owner"},
    )
    html_report = client.get(
        f"/api/v1/reports/{metadata['report_id']}/download?format=html",
        headers={"X-KSecProof-User": "owner"},
    )

    assert metadata["revision"] == 1
    assert len(metadata["snapshot_hash"]) == 64
    assert set(metadata["artifact_hashes"]) == {"json", "html", "pdf"}
    assert metadata["artifact_hashes"]["json"] == metadata["snapshot_hash"]
    assert metadata["artifact_hashes"]["html"] == hashlib.sha256(
        html_report.content
    ).hexdigest()
    assert metadata["artifact_hashes"]["pdf"] == hashlib.sha256(pdf.content).hexdigest()
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF-")
    assert html_report.status_code == 200


def test_sensitive_report_contains_export_warning(tmp_path) -> None:
    client = _client(tmp_path)
    project = client.post(
        "/api/v1/projects",
        headers={"X-KSecProof-User": "owner"},
        json={
            "name": "sensitive project",
            "assessment_period_start": "2025-01-01",
            "assessment_period_end": "2025-12-31",
            "data_classification": "SENSITIVE",
        },
    )
    assert project.status_code == 201, project.text
    project_id = project.json()["project_id"]
    run_id = _run(client, project_id)
    report = client.post(
        f"/api/v1/projects/{project_id}/reports?run_id={run_id}",
        headers={"X-KSecProof-User": "owner", "X-KSecProof-Role": "reviewer"},
    )

    assert report.status_code == 201, report.text
    warning = report.json()["json_content"]["sensitive_export_warning"]
    assert warning
    denied_export = client.get(
        f"/api/v1/reports/{report.json()['report_id']}/download?format=html",
        headers={"X-KSecProof-User": "owner"},
    )
    assert denied_export.status_code == 409, denied_export.text

    html_report = client.get(
        f"/api/v1/reports/{report.json()['report_id']}/download?format=html",
        headers={
            "X-KSecProof-User": "owner",
            "X-KSecProof-Role": "reviewer",
            "X-KSecProof-Sensitive-Export": "acknowledge",
        },
    )
    assert html_report.status_code == 200, html_report.text
    assert "민감정보" in html_report.text
    assert "Findings" in html_report.text
    assert "Execution manifest" in html_report.text
    assert "Technical Alpha" in html_report.text


def test_rules_mvp_execution_requires_release_readiness(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("KSECPROOF_REPORT_STAGE", "RULES_MVP")
    client = _client(tmp_path)
    project_id = _project(client, key="rules-mvp-project")
    response = client.post(
        f"/api/v1/projects/{project_id}/runs",
        headers={"X-KSecProof-User": "owner", "Idempotency-Key": "rules-mvp-run"},
    )

    assert response.status_code == 503, response.text
    assert response.json()["error"]["code"] == "RELEASE_GATE_REQUIRED"


def test_read_only_project_run_and_finding_endpoints_enforce_acl(tmp_path) -> None:
    client = _client(tmp_path)
    project_id = _project(client)
    run_id = _run(client, project_id)

    for path in (
        f"/api/v1/projects/{project_id}",
        f"/api/v1/runs/{run_id}/manifest",
        f"/api/v1/projects/{project_id}/findings",
    ):
        response = client.get(path, headers={"X-KSecProof-User": "other-user"})
        assert response.status_code == 403, (path, response.text)


def test_audit_hash_chain_detects_event_payload_tampering() -> None:
    log = AuditLog()
    log.append("UPLOAD", "owner", {"sha256": "a" * 64})
    log.append("RUN", "owner", {"state": "SUCCEEDED"})
    assert log.verify()

    log.events[0].payload["sha256"] = "b" * 64

    assert not log.verify()


def test_local_session_login_requires_password_and_csrf(monkeypatch, tmp_path) -> None:
    salt = b"test-salt"
    digest = hashlib.pbkdf2_hmac("sha256", b"correct", salt, 100_000)
    encoded = "$".join(
        [
            "pbkdf2_sha256",
            "100000",
            base64.b64encode(salt).decode(),
            base64.b64encode(digest).decode(),
        ]
    )
    monkeypatch.setenv("KSECPROOF_ENV", "production")
    monkeypatch.setenv("KSECPROOF_SESSION_SECRET", "test-session-secret")
    monkeypatch.setenv(
        "KSECPROOF_AUTH_USERS_JSON",
        json.dumps({"owner": {"password_hash": encoded, "roles": ["operator"]}}),
    )
    app = create_app(KSecProofService())
    app.state.service.store.objects.root = tmp_path / "objects"
    app.state.service.store.objects.root.mkdir()
    client = TestClient(app, base_url="https://testserver")

    denied = client.post(
        "/api/v1/auth/login", json={"user_id": "owner", "role": "operator", "password": "bad"}
    )
    assert denied.status_code == 401
    login = client.post(
        "/api/v1/auth/login",
        json={"user_id": "owner", "role": "operator", "password": "correct"},
    )
    assert login.status_code == 200
    csrf = client.cookies.get("ksecproof_csrf")
    missing_csrf = client.post(
        "/api/v1/projects",
        json={
            "name": "csrf",
            "assessment_period_start": "2025-01-01",
            "assessment_period_end": "2025-12-31",
        },
    )
    assert missing_csrf.status_code == 403
    accepted = client.post(
        "/api/v1/projects",
        headers={"X-CSRF-Token": csrf},
        json={
            "name": "csrf",
            "assessment_period_start": "2025-01-01",
            "assessment_period_end": "2025-12-31",
        },
    )
    assert accepted.status_code == 503, accepted.text
    assert accepted.json()["error"]["code"] == "CRITERIA_PACK_INVALID"


def test_isolated_parser_worker_contract(monkeypatch) -> None:
    monkeypatch.setenv("KSECPROOF_PARSER_MODE", "isolated")
    monkeypatch.setenv("KSECPROOF_PARSER_COMMAND", f"{sys.executable} -m ksecproof.parser_worker")
    service = KSecProofService()
    artifact = service._parse_evidence(hwpx_bytes("격리 worker"), uuid4(), "sample.hwpx")
    assert artifact.state.value == "PARSED"


def test_isolated_parser_worker_forwards_shadow_configuration(monkeypatch) -> None:
    data = hwpx_bytes("shadow config")
    evidence_version_id = uuid4()
    expected = ParserRegistry().parse(
        data, evidence_version_id=evidence_version_id, file_name="sample.hwpx"
    )
    captured: dict[str, str] = {}

    class Result:
        returncode = 0
        stdout = expected.model_dump_json().encode("utf-8")

    def fake_run(*args, **kwargs):
        captured.update(kwargs["env"])
        return Result()

    monkeypatch.setenv("KSECPROOF_PARSER_MODE", "isolated")
    monkeypatch.setenv("KSECPROOF_PARSER_COMMAND", "parser-worker")
    monkeypatch.setenv("KSECPROOF_KORDOC_PDF_SHADOW_COMMAND", "node shadow.mjs")
    monkeypatch.setenv("KSECPROOF_KORDOC_PACKAGE", "C:/K-SecProof/kordoc")
    monkeypatch.setenv("KSECPROOF_KORDOC_ARTIFACT_SHA256", "a" * 64)
    monkeypatch.setenv("KSECPROOF_SHADOW_LD_PRELOAD", "C:/K-SecProof/libfreetype.dll")
    monkeypatch.setattr(service_module.subprocess, "run", fake_run)

    artifact = service_module.KSecProofService()._parse_evidence(
        data, evidence_version_id, "sample.hwpx"
    )

    assert artifact.state.value == "PARSED"
    assert captured["KSECPROOF_KORDOC_PDF_SHADOW_COMMAND"] == "node shadow.mjs"
    assert captured["KSECPROOF_KORDOC_PACKAGE"] == "C:/K-SecProof/kordoc"
    assert captured["KSECPROOF_KORDOC_ARTIFACT_SHA256"] == "a" * 64
    assert captured["KSECPROOF_SHADOW_LD_PRELOAD"] == "C:/K-SecProof/libfreetype.dll"


def test_audit_api_requires_audit_role_and_exposes_checkpoint(tmp_path) -> None:
    client = _client(tmp_path)
    project_id = _project(client)
    denied = client.get("/api/v1/audit-events", headers={"X-KSecProof-User": "owner"})
    assert denied.status_code == 403
    headers = {"X-KSecProof-User": "owner", "X-KSecProof-Role": "admin"}
    events = client.get("/api/v1/audit-events", headers=headers)
    assert events.status_code == 200
    checkpoint = client.post("/api/v1/audit/checkpoints", headers=headers)
    assert checkpoint.status_code == 201
    verified = client.get("/api/v1/audit/verify", headers=headers)
    assert verified.status_code == 200
    assert verified.json()["chain_valid"] is True
    assert verified.json()["checkpoints"][0]["valid"] is True
    assert project_id


def test_health_and_readiness_probes_are_safe(tmp_path) -> None:
    client = _client(tmp_path)
    health = client.get("/healthz")
    ready = client.get("/readyz")
    assert health.status_code == 200
    assert health.json() == {"status": "ok"}
    assert ready.status_code == 200
    assert ready.json()["status"] == "ready"
