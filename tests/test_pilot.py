from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import ksecproof.service as service_module
from ksecproof.criteria_registry import sign_manifest
from ksecproof.evidence import verify_evidence_manifest
from ksecproof.pilot import PilotDataError, compute_metrics
from ksecproof.readiness import check_readiness
from ksecproof.service import KSecProofService, ServiceError

ROOT = Path(__file__).resolve().parents[1]


def _records() -> list[dict[str, object]]:
    verdicts = ["COMPLIANT", "PARTIAL", "NON_COMPLIANT", "UNDETERMINED"] * 2
    records = []
    for index, verdict in enumerate(verdicts):
        system = "UNDETERMINED" if index == 3 else verdict
        records.append(
            {
                "case_id": f"case-{index}",
                "control_id": f"1.{index}",
                "expert_a": verdict,
                "expert_b": verdict,
                "gold": {"verdict": verdict, "evidence_spans": [f"span-{index}"]},
                "system": {
                    "verdict": system,
                    "evidence_spans": [f"span-{index}"],
                    "manual_review_required": system == "UNDETERMINED",
                },
                "gold_missing_elements": [f"missing-{index}"],
                "system_missing_elements": [f"missing-{index}"],
                "baseline_seconds": 100,
                "system_seconds": 60,
                "parse_success": True,
                "locator_valid": True,
                "critical_silent_omissions": 0,
                "review_override": False,
                "external_egress_attempts": 0,
            }
        )
    return records


def _approved_packs(tmp_path: Path) -> list[Path]:
    paths = []
    signing_key = Ed25519PrivateKey.generate()
    for pack_id in (
        "org.ksecproof.nis-cybersecurity-2026",
        "org.ksecproof.isms-p-latest",
    ):
        manifest = json.loads(
            (ROOT / f"criteria-packs/{pack_id}/manifest.json").read_text()
        )
        manifest["status"] = "APPROVED"
        manifest["rights"]["owner"] = "criteria-owner"
        manifest["rights"]["approved_for_execution"] = True
        manifest["rights"]["approval"] = {
            "status": "APPROVED",
            "approver": "independent-reviewer",
            "approved_at": "2026-08-03",
            "scope": "RULES_MVP_AND_PILOT",
        }
        manifest["rule_quality"] = {
            "status": "EXPERT_APPROVED",
            "semantic_coverage": "FULL_REQUIREMENTS",
            "reviewed_rule_count": len(manifest["rules"]),
            "total_rule_count": len(manifest["rules"]),
            "review_id": "review-2026-08-03",
        }
        signed = sign_manifest(manifest, signing_key, key_id="pilot-key")
        path = tmp_path / f"{pack_id}.json"
        path.write_text(json.dumps(signed), encoding="utf-8")
        paths.append(path)
    return paths


def _evidence() -> dict[str, object]:
    return {
        "materials": {
            "approved_non_drm_documents": 30,
            "evidence_bundles": 5,
            "rights_ledger_verified": True,
            "manual_baseline_procedure_verified": True,
        },
        "experts": {
            "independent_experts": 2,
            "double_labeling_complete": True,
            "conflict_of_interest_checked": True,
        },
        "parser": {
            "fixture_parse_gate_passed": True,
            "critical_silent_omission_zero": True,
            "locator_replay_100_percent": True,
            "resource_limits_verified": True,
        },
        "security": {
            "av_fail_closed_verified": True,
            "parser_egress_blocked_verified": True,
            "acl_security_suite_passed": True,
            "supply_chain_gate_passed": True,
        },
        "offline": {
            "windows_x86_64_installer_smoke_passed": True,
            "air_gapped_install_update_rollback_passed": True,
            "linux_bundle_gate_passed": True,
        },
        "recovery": {
            "restore_verified": True,
            "audit_chain_verified": True,
            "rpo_hours": 24,
            "rto_hours": 8,
        },
        "uat": {
            "organizations": 3,
            "e2e_scenarios_passed": True,
            "user_training_completed": True,
        },
    }


def test_metrics_are_conservative_and_cover_pilot_targets() -> None:
    result = compute_metrics(_records())
    assert result["inter_rater"]["cohen_kappa"] == 1.0
    assert result["evidence_link"]["precision"] == 1.0
    assert result["missing_evidence"]["recall"] == 1.0
    assert result["operations"]["time_reduction"] == 0.4
    assert result["operations"]["manual_review_rate"] == 0.25
    assert result["operations"]["override_rate"] == 0.0
    assert result["parser"]["m02_critical_silent_omissions"] == 0
    assert result["security"]["external_egress_attempts"] == 0


def test_override_rate_is_explicit_not_system_gold_disagreement() -> None:
    records = _records()
    records[0]["system"] = {"verdict": "NON_COMPLIANT"}
    assert compute_metrics(records)["operations"]["override_rate"] == 0.0


def test_optional_pilot_measurements_must_cover_every_record() -> None:
    records = _records()
    del records[0]["review_override"]
    with pytest.raises(PilotDataError):
        compute_metrics(records)


def test_metrics_reject_incomplete_or_invalid_labels() -> None:
    with pytest.raises(PilotDataError):
        compute_metrics([])
    incomplete = _records()
    del incomplete[0]["gold"]
    with pytest.raises(PilotDataError):
        compute_metrics(incomplete)


def test_metrics_reject_string_evidence_spans() -> None:
    invalid = _records()
    invalid[0]["system"]["evidence_spans"] = "span-0"  # type: ignore[index]
    with pytest.raises(PilotDataError):
        compute_metrics(invalid)


def test_rules_mvp_and_pilot_readiness_pass_only_with_explicit_evidence(tmp_path: Path) -> None:
    packs = _approved_packs(tmp_path)
    metrics = compute_metrics(_records())
    rules = check_readiness(
        evidence=_evidence(), pack_paths=packs, metrics=metrics, stage="rules-mvp"
    )
    assert rules["status"] == "PASS"
    pilot = check_readiness(
        evidence=_evidence(), pack_paths=packs, metrics=metrics, stage="pilot"
    )
    assert pilot["status"] == "PASS"


def test_bundled_draft_pack_cannot_pass_mvp_readiness() -> None:
    result = check_readiness(
        evidence=_evidence(),
        pack_paths=[
            ROOT / "criteria-packs/org.ksecproof.nis-cybersecurity-2026/manifest.json",
            ROOT / "criteria-packs/org.ksecproof.isms-p-latest/manifest.json",
        ],
        metrics=compute_metrics(_records()),
        stage="rules-mvp",
    )
    assert result["status"] == "FAIL"
    assert result["rules_mvp"]["gates"]["criteria_packs"]["status"] == "FAIL"
    assert "승인·서명" in result["rules_mvp"]["gates"]["criteria_packs"]["message"]


def test_report_stage_rejects_runtime_pack_not_release_approved(
    tmp_path: Path, monkeypatch
) -> None:
    service = KSecProofService()
    evidence_path = tmp_path / "evidence.json"
    metrics_path = tmp_path / "metrics.json"
    evidence_path.write_text("{}", encoding="utf-8")
    metrics_path.write_text("{}", encoding="utf-8")
    monkeypatch.setenv("KSECPROOF_REPORT_STAGE", "RULES_MVP")
    monkeypatch.setenv("KSECPROOF_RELEASE_EVIDENCE_PATH", str(evidence_path))
    monkeypatch.setenv("KSECPROOF_RELEASE_METRICS_PATH", str(metrics_path))
    monkeypatch.setenv("KSECPROOF_RELEASE_EVIDENCE_ROOT", str(tmp_path))
    monkeypatch.setenv(
        "KSECPROOF_NIS_2026_CRITERIA_PACK",
        str(ROOT / "criteria-packs/org.ksecproof.nis-cybersecurity-2026/manifest.json"),
    )
    monkeypatch.setenv(
        "KSECPROOF_ISMS_P_CRITERIA_PACK",
        str(ROOT / "criteria-packs/org.ksecproof.isms-p-latest/manifest.json"),
    )
    monkeypatch.setattr(service_module, "check_readiness", lambda **_: {"status": "PASS"})

    with pytest.raises(ServiceError) as error:
        service.report_stage()

    assert error.value.code == "RELEASE_CRITERIA_PACK_MISMATCH"


def test_readiness_distinguishes_missing_metrics() -> None:
    result = check_readiness(evidence={}, pack_paths=[], stage="rules-mvp")
    assert result["rules_mvp"]["gates"]["metrics"]["status"] == "UNMEASURED"
    assert result["rules_mvp"]["gates"]["metrics"]["message"] == "측정 지표가 없습니다."
    assert result["rules_mvp"]["gates"]["criteria_packs"]["status"] == "FAIL"


def test_metrics_are_validated_against_the_versioned_schema() -> None:
    metrics = compute_metrics(_records())
    metrics["verdict"]["macro_f1"] = 1.1
    result = check_readiness(evidence={}, pack_paths=[], metrics=metrics, stage="pilot")
    assert result["pilot"]["gates"]["metrics"]["status"] == "FAIL"
    assert result["pilot"]["gates"]["metrics"]["schema_errors"]


def test_readiness_rejects_out_of_range_rate_metrics(tmp_path: Path) -> None:
    packs = _approved_packs(tmp_path)
    metrics = compute_metrics(_records())
    metrics["verdict"]["macro_f1"] = 1.1
    result = check_readiness(
        evidence=_evidence(), pack_paths=packs, metrics=metrics, stage="pilot"
    )
    assert result["status"] == "FAIL"
    assert result["pilot"]["gates"]["metrics"]["status"] == "FAIL"


def test_readiness_cli_fails_closed_when_evidence_is_missing(tmp_path: Path) -> None:
    packs = _approved_packs(tmp_path)
    evidence = tmp_path / "evidence.json"
    evidence.write_text("{}", encoding="utf-8")
    result = subprocess.run(
        [
            sys.executable,
            "scripts/pilot_readiness.py",
            "--stage",
            "rules-mvp",
            "--evidence",
            str(evidence),
            *sum((["--pack", str(path)] for path in packs), []),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 1
    assert '"status": "UNMEASURED"' in result.stdout


def test_readiness_cli_reports_missing_evidence_path_as_unmeasured(tmp_path: Path) -> None:
    packs = _approved_packs(tmp_path)
    result = subprocess.run(
        [
            sys.executable,
            "scripts/pilot_readiness.py",
            "--stage",
            "rules-mvp",
            "--evidence",
            str(tmp_path / "not-collected.json"),
            *sum((["--pack", str(path)] for path in packs), []),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 1
    assert '"status": "UNMEASURED"' in result.stdout
    assert "error:" not in result.stderr


def test_strict_rules_mvp_readiness_requires_trusted_keys_and_artifact_hashes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    packs = _approved_packs(tmp_path)
    records = _records()
    metrics = compute_metrics(records)
    criteria_keys = {}
    for path in packs:
        manifest = json.loads(path.read_text(encoding="utf-8"))
        signature = manifest["signature"]
        criteria_keys[signature["key_id"]] = signature["public_key"]
    monkeypatch.setenv("KSECPROOF_TRUSTED_CRITERIA_KEYS_JSON", json.dumps(criteria_keys))

    evidence_root = tmp_path / "evidence"
    evidence_root.mkdir()
    evidence = _evidence()
    artifacts = []
    for index, kind in enumerate(
        ("rights_ledger", "document_consent", "expert_labels", "parser_benchmark", "metrics")
    ):
        path = evidence_root / f"{kind}.json"
        if kind == "expert_labels":
            payload: object = {"records": records}
        elif kind == "metrics":
            payload = metrics
        elif kind == "parser_benchmark":
            parser_gates = {
                name: {"status": "PASS"}
                for name in (
                    "corpus_45_files",
                    "corpus_size_2gb",
                    "corpus_composition",
                    "run_time_120s",
                    "parse_failures",
                    "canonical_hash_3x",
                    "locator_reverse_resolution",
                    "critical_text_recall",
                    "critical_silent_omission_zero",
                    "table_cell_f1",
                    "malicious_warning_coverage",
                    "p95_duration",
                )
            }
            payload = {
                "benchmark": "ksecproof-parser-technical-alpha",
                "overall": "PASS",
                "corpus": {
                    "file_count": 45,
                    "composition": {"hwp": 12, "hwpx": 12, "pdf": 12, "malicious": 9},
                    "fixture_mode": "operator-supplied",
                },
                "records": [
                    {
                        "path": f"{expected_type}-{item}",
                        "expected_type": expected_type,
                        "state": "PARSED" if expected_type != "malicious" else "FAILED",
                        "duration_ms": 1.0,
                        "expected": (
                            {
                                "source_manifest_sha256": "a" * 64,
                                "source_path": f"approved/{expected_type}-{item}",
                                "source_bytes_sha256": "b" * 64,
                            }
                            if expected_type != "malicious"
                            else {}
                        ),
                    }
                    for expected_type, count in (
                        ("hwp", 12),
                        ("hwpx", 12),
                        ("pdf", 12),
                        ("malicious", 9),
                    )
                    for item in range(count)
                ],
                "gates": parser_gates,
            }
        else:
            payload = {"kind": kind, "fixture": index}
        path.write_text(json.dumps(payload), encoding="utf-8")
        artifacts.append(
            {
                "artifact_id": f"artifact-{index}",
                "kind": kind,
                "path": path.name,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }
        )
    evidence["evidence_artifacts"] = artifacts
    evidence_key = Ed25519PrivateKey.generate()
    signed_evidence = sign_manifest(evidence, evidence_key, key_id="evidence-key")
    evidence_keys = {"evidence-key": signed_evidence["signature"]["public_key"]}
    monkeypatch.setenv("KSECPROOF_TRUSTED_EVIDENCE_KEYS_JSON", json.dumps(evidence_keys))

    result = check_readiness(
        evidence=signed_evidence,
        pack_paths=packs,
        metrics=metrics,
        stage="rules-mvp",
        evidence_root=evidence_root,
        require_artifacts=True,
    )

    assert result["status"] == "PASS"
    assert result["rules_mvp"]["gates"]["evidence_artifacts"]["status"] == "PASS"


def test_strict_readiness_rejects_synthetic_parser_benchmark(tmp_path: Path) -> None:
    packs = _approved_packs(tmp_path)
    evidence_root = tmp_path / "evidence"
    evidence_root.mkdir()
    parser = evidence_root / "parser_benchmark.json"
    parser.write_text(
        json.dumps(
            {
                "benchmark": "ksecproof-parser-technical-alpha",
                "overall": "PASS",
                "corpus": {
                    "file_count": 45,
                    "composition": {"hwp": 12, "hwpx": 12, "pdf": 12, "malicious": 9},
                    "fixture_mode": "synthetic",
                },
                "records": [{} for _ in range(45)],
                "gates": {"corpus_45_files": {"status": "PASS"}},
            }
        ),
        encoding="utf-8",
    )
    evidence = _evidence()
    evidence["evidence_artifacts"] = [
        {
            "artifact_id": "parser",
            "kind": "parser_benchmark",
            "path": parser.name,
            "sha256": hashlib.sha256(parser.read_bytes()).hexdigest(),
        }
    ]
    result = check_readiness(
        evidence=evidence,
        pack_paths=packs,
        metrics=compute_metrics(_records()),
        stage="rules-mvp",
        evidence_root=evidence_root,
        require_artifacts=True,
    )
    gate = result["rules_mvp"]["gates"]["evidence_artifacts"]
    assert gate["status"] == "FAIL"
    assert any("operator-supplied" in item for item in gate["failures"])


def test_strict_readiness_rejects_metrics_not_matching_input(tmp_path: Path) -> None:
    packs = _approved_packs(tmp_path)
    evidence_root = tmp_path / "evidence"
    evidence_root.mkdir()
    records = _records()
    metrics = compute_metrics(records)
    artifact_metrics = dict(metrics)
    artifact_metrics["records"] = metrics["records"] + 1
    metrics_path = evidence_root / "metrics.json"
    metrics_path.write_text(json.dumps(artifact_metrics), encoding="utf-8")
    evidence = _evidence()
    evidence["evidence_artifacts"] = [
        {
            "artifact_id": "metrics",
            "kind": "metrics",
            "path": metrics_path.name,
            "sha256": hashlib.sha256(metrics_path.read_bytes()).hexdigest(),
        }
    ]
    result = check_readiness(
        evidence=evidence,
        pack_paths=packs,
        metrics=metrics,
        stage="rules-mvp",
        evidence_root=evidence_root,
        require_artifacts=True,
    )
    gate = result["rules_mvp"]["gates"]["evidence_artifacts"]
    assert gate["status"] == "FAIL"
    assert any("does not match" in item for item in gate["failures"])


def test_strict_evidence_rejects_metrics_not_derived_from_labels(tmp_path: Path) -> None:
    records = _records()
    altered = _records()
    altered[0]["system"] = {
        "verdict": "NON_COMPLIANT",
        "evidence_spans": ["span-0"],
        "manual_review_required": False,
    }
    root = tmp_path / "evidence"
    root.mkdir()
    labels_path = root / "expert_labels.json"
    metrics_path = root / "metrics.json"
    labels_path.write_text(json.dumps({"records": records}), encoding="utf-8")
    metrics_path.write_text(json.dumps(compute_metrics(altered)), encoding="utf-8")
    evidence = {
        "evidence_artifacts": [
            {
                "artifact_id": "labels",
                "kind": "expert_labels",
                "path": labels_path.name,
                "sha256": hashlib.sha256(labels_path.read_bytes()).hexdigest(),
            },
            {
                "artifact_id": "metrics",
                "kind": "metrics",
                "path": metrics_path.name,
                "sha256": hashlib.sha256(metrics_path.read_bytes()).hexdigest(),
            },
        ]
    }
    signing_key = Ed25519PrivateKey.generate()
    signed = sign_manifest(evidence, signing_key, key_id="evidence-key")
    result = verify_evidence_manifest(
        signed,
        root=root,
        stage="rules-mvp",
        trusted_public_keys={"evidence-key": signing_key.public_key()},
        require_trusted_signature=True,
        strict_content=True,
    )
    assert result["status"] == "FAIL"
    assert any("computed from expert_labels" in item for item in result["failures"])


def test_strict_parser_benchmark_rejects_duplicate_paths_and_invalid_duration(
    tmp_path: Path,
) -> None:
    root = tmp_path / "evidence"
    root.mkdir()
    parser_path = root / "parser.json"
    records = [
        {
            "path": "same.hwpx",
            "expected_type": "hwpx",
            "state": "PARSED",
            "duration_ms": 1.0,
        }
        for _ in range(45)
    ]
    records[-1] = {
        "path": "same.hwpx",
        "expected_type": "malicious",
        "state": "FAILED",
        "duration_ms": [1.0],
    }
    parser_path.write_text(
        json.dumps(
            {
                "benchmark": "ksecproof-parser-technical-alpha",
                "overall": "PASS",
                "corpus": {
                    "file_count": 45,
                    "composition": {"hwp": 12, "hwpx": 12, "pdf": 12, "malicious": 9},
                    "fixture_mode": "operator-supplied",
                },
                "records": records,
                "gates": {
                    name: {"status": "PASS"}
                    for name in (
                        "corpus_45_files",
                        "corpus_size_2gb",
                        "corpus_composition",
                        "run_time_120s",
                        "parse_failures",
                        "canonical_hash_3x",
                        "locator_reverse_resolution",
                        "critical_text_recall",
                        "critical_silent_omission_zero",
                        "table_cell_f1",
                        "malicious_warning_coverage",
                        "p95_duration",
                    )
                },
            }
        ),
        encoding="utf-8",
    )
    evidence = {
        "evidence_artifacts": [
            {
                "artifact_id": "parser",
                "kind": "parser_benchmark",
                "path": parser_path.name,
                "sha256": hashlib.sha256(parser_path.read_bytes()).hexdigest(),
            }
        ]
    }
    signing_key = Ed25519PrivateKey.generate()
    signed = sign_manifest(evidence, signing_key, key_id="evidence-key")
    result = verify_evidence_manifest(
        signed,
        root=root,
        stage="rules-mvp",
        trusted_public_keys={"evidence-key": signing_key.public_key()},
        require_trusted_signature=True,
        strict_content=True,
    )
    assert result["status"] == "FAIL"
    assert any("duplicated" in item for item in result["failures"])
    assert any("duration_ms" in item for item in result["failures"])
