from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from ksecproof.api import create_app
from ksecproof.domain import Project
from ksecproof.service import KSecProofService, ServiceError

from .helpers import hwpx_bytes


def _client(tmp_path: Path) -> TestClient:
    app = create_app()
    app.state.service.store.objects.root = tmp_path / "objects"
    app.state.service.store.objects.root.mkdir()
    return TestClient(app)


def test_framework_catalog_has_two_separate_tracks(tmp_path: Path) -> None:
    client = _client(tmp_path)

    response = client.get("/api/v1/frameworks")

    assert response.status_code == 200
    items = response.json()["items"]
    assert [item["framework_id"] for item in items] == [
        "nis-cybersecurity-2026",
        "isms-p-latest",
    ]
    assert all(item["execution_status"] == "READY" for item in items)
    assert [item["criteria_pack_status"] for item in items] == ["DRAFT", "DRAFT"]
    assert [item["control_count"] for item in items] == [100, 101]


def test_project_run_returns_track_results_and_common_quality_gate(tmp_path: Path) -> None:
    client = _client(tmp_path)
    project = client.post(
        "/api/v1/projects",
        headers={"X-KSecProof-User": "owner"},
        json={
            "name": "dual-track",
            "assessment_period_start": "2025-01-01",
            "assessment_period_end": "2025-12-31",
        },
    )
    assert project.status_code == 201, project.text
    assert project.json()["criteria_pack_versions"] == [
        "org.ksecproof.dev-document-control@0.1.0",
        "org.ksecproof.nis-cybersecurity-2026@0.1.0",
        "org.ksecproof.isms-p-latest@0.2.0",
    ]
    project_id = project.json()["project_id"]

    run = client.post(
        f"/api/v1/projects/{project_id}/runs",
        headers={"X-KSecProof-User": "owner"},
    )
    assert run.status_code == 201, run.text
    results = client.get(
        f"/api/v1/projects/{project_id}/framework-results?run_id={run.json()['run_id']}",
        headers={"X-KSecProof-User": "owner"},
    )

    assert results.status_code == 200, results.text
    payload = results.json()
    assert len(payload["frameworks"]) == 2
    assert {item["overall_verdict"] for item in payload["frameworks"]} == {"NON_COMPLIANT"}
    assert [len(item["controls"]) for item in payload["frameworks"]] == [100, 101]
    assert len(payload["common_quality_gate"]["controls"]) == 10


@pytest.mark.parametrize(
    ("selected_id", "selected_count", "unselected_id"),
    [
        ("nis-cybersecurity-2026", 100, "isms-p-latest"),
        ("isms-p-latest", 101, "nis-cybersecurity-2026"),
    ],
)
def test_single_track_run_keeps_other_track_out_of_scope(
    tmp_path: Path, selected_id: str, selected_count: int, unselected_id: str
) -> None:
    client = _client(tmp_path)
    project = client.post(
        "/api/v1/projects",
        headers={"X-KSecProof-User": "owner"},
        json={
            "name": "single-track",
            "assessment_period_start": "2025-01-01",
            "assessment_period_end": "2025-12-31",
            "framework_ids": [selected_id],
        },
    )
    assert project.status_code == 201, project.text
    project_id = project.json()["project_id"]

    run = client.post(
        f"/api/v1/projects/{project_id}/runs", headers={"X-KSecProof-User": "owner"}
    )
    assert run.status_code == 201, run.text
    run_id = run.json()["run_id"]
    results = client.get(
        f"/api/v1/projects/{project_id}/framework-results?run_id={run_id}",
        headers={"X-KSecProof-User": "owner"},
    )
    assert results.status_code == 200, results.text
    tracks = {item["framework_id"]: item for item in results.json()["frameworks"]}
    assert tracks[selected_id]["selected"] is True
    assert len(tracks[selected_id]["controls"]) == selected_count
    assert tracks[unselected_id]["selected"] is False
    assert tracks[unselected_id]["overall_verdict"] == "OUT_OF_SCOPE"
    assert tracks[unselected_id]["controls"] == []

    controls = client.get(
        f"/api/v1/projects/{project_id}/controls",
        headers={"X-KSecProof-User": "owner"},
    )
    assert controls.status_code == 200, controls.text
    assert len(controls.json()["items"]) == 10 + selected_count

    report = client.post(
        f"/api/v1/projects/{project_id}/reports?run_id={run_id}",
        headers={"X-KSecProof-User": "owner"},
    )
    assert report.status_code == 201, report.text
    report_id = report.json()["report_id"]
    report_payload = client.get(
        f"/api/v1/reports/{report_id}", headers={"X-KSecProof-User": "owner"}
    ).json()
    assert {
        item["framework_id"] for item in report_payload["json_content"]["assessments"]
    } <= {"common-document-quality", selected_id}
    assert {item["framework_id"] for item in report_payload["json_content"]["frameworks"]} == {
        selected_id
    }


def test_framework_update_refreshes_criteria_pack_snapshot() -> None:
    service = KSecProofService()
    project = service.create_project(
        Project(
            name="snapshot",
            assessment_period={"start": "2025-01-01", "end": "2025-12-31"},
        ),
        "owner",
    )

    service.update_project(
        project.project_id,
        "owner",
        framework_ids=["nis-cybersecurity-2026"],
    )

    assert project.criteria_pack_versions == [
        "org.ksecproof.dev-document-control@0.1.0",
        "org.ksecproof.nis-cybersecurity-2026@0.1.0",
    ]


def test_selected_framework_without_loaded_pack_blocks_execution() -> None:
    service = KSecProofService()
    service.framework_packs.pop("isms-p-latest")
    project = service.create_project(
        Project(
            name="missing-pack",
            assessment_period={"start": "2025-01-01", "end": "2025-12-31"},
        ),
        "owner",
    )

    with pytest.raises(ServiceError) as error:
        service.run_project(project.project_id, "owner")

    assert error.value.code == "CRITERIA_NOT_EXECUTABLE"
    assert "framework:isms-p-latest" in error.value.details["criteria_pack_lifecycle"]


def test_registered_track_pack_produces_only_that_track_controls(
    tmp_path: Path, monkeypatch
) -> None:
    source = Path("criteria-packs/org.ksecproof.dev-document-control/manifest.json")
    manifest = json.loads(source.read_text(encoding="utf-8"))
    manifest["pack_id"] = "org.ksecproof.isms-p-latest"
    pack_path = tmp_path / "isms-p.json"
    pack_path.write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setenv("KSECPROOF_ISMS_P_CRITERIA_PACK", str(pack_path))

    service = KSecProofService()
    project = service.create_project(
        Project(
            name="configured",
            assessment_period={"start": "2025-01-01", "end": "2025-12-31"},
        ),
        "owner",
    )
    run = service.run_project(project.project_id, "owner")
    results = service.framework_results(project.project_id, "owner", run_id=run.run_id)

    tracks = {item["framework_id"]: item for item in results["frameworks"]}
    assert tracks["isms-p-latest"]["execution_status"] == "READY"
    assert len(tracks["isms-p-latest"]["criteria"]) == 10
    assert len(tracks["isms-p-latest"]["controls"]) == 10
    assert tracks["nis-cybersecurity-2026"]["overall_verdict"] == "NON_COMPLIANT"
    report = service.create_report(
        project.project_id,
        run.run_id,
        "owner",
        report_state="DRAFT",
    )
    assert "기준별 기준표" in report.html_content
    assert "<h1>K-SecProof Technical Alpha</h1>" in report.html_content
    assert "NIS-2026-10101" in report.html_content
    assert "R-DOC-001" in report.html_content
    assert report.json_content["criteria_pack_status"] == "TECHNICAL_ALPHA_DRAFT"


def test_production_environment_does_not_activate_bundled_draft_tracks(monkeypatch) -> None:
    monkeypatch.setenv("KSECPROOF_ENV", "production")

    service = KSecProofService()

    assert service.framework_packs == {}


def test_registered_track_rules_scan_uploaded_text_and_keep_evidence_links(tmp_path: Path) -> None:
    client = _client(tmp_path)
    project = client.post(
        "/api/v1/projects",
        headers={"X-KSecProof-User": "owner"},
        json={
            "name": "registered-rule-execution",
            "assessment_period_start": "2025-01-01",
            "assessment_period_end": "2025-12-31",
        },
    )
    project_id = project.json()["project_id"]
    upload = client.post(
        f"/api/v1/projects/{project_id}/evidence",
        headers={"X-KSecProof-User": "owner"},
        files={
            "file": (
                "policy.hwpx",
                hwpx_bytes("소속 직원 정보보안 판정: 준수", "경영진 참여 판정: 준수"),
            )
        },
    )
    assert upload.status_code == 201, upload.text
    run = client.post(
        f"/api/v1/projects/{project_id}/runs", headers={"X-KSecProof-User": "owner"}
    )
    assert run.status_code == 201, run.text
    result = client.get(
        f"/api/v1/projects/{project_id}/framework-results?run_id={run.json()['run_id']}",
        headers={"X-KSecProof-User": "owner"},
    )
    tracks = {item["framework_id"]: item for item in result.json()["frameworks"]}
    nis_control = next(
        item for item in tracks["nis-cybersecurity-2026"]["controls"]
        if item["control_id"] == "NIS-2026-10101"
    )
    assert nis_control["evidence_link_ids"]
    assert nis_control["verdict"] == "UNDETERMINED"
    assert "품질" in nis_control["proposal_reason"]
