import json
from pathlib import Path

from scripts.verify_parser_lock import _digest, verify_lock


def test_parser_lock_reports_unmeasured_and_digest_mismatch(tmp_path: Path) -> None:
    artifact = tmp_path / "parser.whl"
    artifact.write_bytes(b"parser")
    lock = {
        "status": "UNPINNED_TECHNICAL_ALPHA",
        "candidates": [
            {"adapter_id": "pinned", "wheel_sha256": _digest(artifact)},
            {"adapter_id": "pending", "wheel_sha256": None},
        ],
    }
    result = verify_lock(lock, {"pinned": artifact}, require_pinned=True)
    assert result["overall"] == "FAILED"
    assert result["results"][0]["status"] == "PASS"
    assert result["results"][1]["status"] == "FAILED"


def _admission_fixture(
    tmp_path: Path, *, unavailable: bool = False
) -> tuple[dict, dict[str, Path], Path]:
    files = {}
    evidence = {}
    for kind, content in {
        "license_notice": b"DanMeon/rhwp-python 0.8.1 MIT NOTICE",
        "sbom": json.dumps(
            {
                "bomFormat": "CycloneDX",
                "components": [{"name": "rhwp-python", "version": "0.8.1"}],
            }
        ).encode(),
        "vulnerability_scan": json.dumps(
            {
                "format": "ksecproof-vulnerability-scan-v1",
                "status": "PASS",
                "scanned_adapters": ["rhwp"],
                "findings": [],
            }
        ).encode(),
    }.items():
        path = tmp_path / f"{kind}.json"
        path.write_bytes(content)
        evidence[kind] = path
    benchmark_path = tmp_path / "benchmark.json"
    record = (
        {"path": "sample.hwpx", "warnings": ["SHADOW_PARSER_UNAVAILABLE"]}
        if unavailable
        else {"path": "sample.hwpx", "warnings": []}
    )
    benchmark_path.write_text(
        json.dumps(
            {
                "benchmark": "ksecproof-parser-technical-alpha",
                "overall": "PASS",
                "corpus": {
                    "fixture_mode": "operator-supplied",
                    "file_count": 45,
                    "composition": {"hwp": 12, "hwpx": 12, "pdf": 12, "malicious": 9},
                },
                "gates": {"corpus_45_files": {"status": "PASS"}},
                "records": [record],
            }
        ),
        encoding="utf-8",
    )
    evidence["benchmark_result"] = benchmark_path
    lock = {
        "status": "PENDING_0B_BENCHMARK",
        "candidates": [
            {
                "adapter_id": "rhwp",
                "upstream": "DanMeon/rhwp-python",
                "candidate_version": "0.8.1",
                "source_commit": "abc",
                "wheel_sha256": None,
            }
        ],
        "admission": {
            "required_evidence": list(evidence),
            "shadow_adapters": ["rhwp"],
        },
    }
    artifact = tmp_path / "rhwp.whl"
    artifact.write_bytes(b"wheel")
    files["rhwp"] = artifact
    admission = {
        "format": "ksecproof-parser-admission-v1",
        "source_commits": {"rhwp": "abc"},
        "evidence": {
            kind: {"status": "PASS", "sha256": _digest(path)} for kind, path in evidence.items()
        },
    }
    admission_path = tmp_path / "admission.json"
    admission_path.write_text(json.dumps(admission), encoding="utf-8")
    return lock, files, admission_path


def test_parser_admission_requires_all_hash_matched_evidence(tmp_path: Path) -> None:
    lock, artifacts, admission_path = _admission_fixture(tmp_path)
    evidence = {
        kind: (
            tmp_path / "benchmark.json" if kind == "benchmark_result" else tmp_path / f"{kind}.json"
        )
        for kind in lock["admission"]["required_evidence"]
    }
    result = verify_lock(
        lock, artifacts, require_pinned=True, admission=admission_path, evidence=evidence
    )
    assert result["overall"] == "FAILED"
    assert result["admission"]["overall"] == "PASS"
    assert any(
        item["adapter_id"] == "rhwp" and item["status"] == "FAILED" for item in result["results"]
    )


def test_parser_admission_rejects_missing_shadow_parser(tmp_path: Path) -> None:
    lock, artifacts, admission_path = _admission_fixture(tmp_path, unavailable=True)
    evidence = {
        kind: (
            tmp_path / "benchmark.json" if kind == "benchmark_result" else tmp_path / f"{kind}.json"
        )
        for kind in lock["admission"]["required_evidence"]
    }
    artifact = artifacts["rhwp"]
    lock["candidates"][0]["wheel_sha256"] = _digest(artifact)
    result = verify_lock(
        lock, artifacts, require_pinned=True, admission=admission_path, evidence=evidence
    )
    assert result["overall"] == "FAILED"
    assert any(
        item["kind"] == "benchmark_result_content" for item in result["admission"]["results"]
    )


def test_parser_admission_matches_container_digest(tmp_path: Path) -> None:
    lock, artifacts, admission_path = _admission_fixture(tmp_path)
    artifact = artifacts["rhwp"]
    lock["candidates"][0]["wheel_sha256"] = _digest(artifact)
    lock["candidates"][0]["container_digest"] = "sha256:container"
    admission = json.loads(admission_path.read_text(encoding="utf-8"))
    admission["container_digests"] = {"rhwp": "sha256:container"}
    admission_path.write_text(json.dumps(admission), encoding="utf-8")
    evidence = {
        kind: (
            tmp_path / "benchmark.json" if kind == "benchmark_result" else tmp_path / f"{kind}.json"
        )
        for kind in lock["admission"]["required_evidence"]
    }
    result = verify_lock(
        lock, artifacts, require_pinned=True, admission=admission_path, evidence=evidence
    )
    assert result["overall"] == "PASS"


def test_parser_admission_passes_only_after_artifact_and_evidence_match(tmp_path: Path) -> None:
    lock, artifacts, admission_path = _admission_fixture(tmp_path)
    artifact = artifacts["rhwp"]
    lock["candidates"][0]["wheel_sha256"] = _digest(artifact)
    evidence = {
        kind: (
            tmp_path / "benchmark.json" if kind == "benchmark_result" else tmp_path / f"{kind}.json"
        )
        for kind in lock["admission"]["required_evidence"]
    }
    result = verify_lock(
        lock, artifacts, require_pinned=True, admission=admission_path, evidence=evidence
    )
    assert result["overall"] == "PASS"
    assert result["admission"]["overall"] == "PASS"


def test_parser_admission_rejects_hash_matched_placeholder_content(tmp_path: Path) -> None:
    lock, artifacts, admission_path = _admission_fixture(tmp_path)
    artifact = artifacts["rhwp"]
    lock["candidates"][0]["wheel_sha256"] = _digest(artifact)
    evidence = {
        kind: (
            tmp_path / "benchmark.json" if kind == "benchmark_result" else tmp_path / f"{kind}.json"
        )
        for kind in lock["admission"]["required_evidence"]
    }
    evidence["license_notice"].write_text("placeholder", encoding="utf-8")
    admission = json.loads(admission_path.read_text(encoding="utf-8"))
    admission["evidence"]["license_notice"]["sha256"] = _digest(evidence["license_notice"])
    admission_path.write_text(json.dumps(admission), encoding="utf-8")
    result = verify_lock(
        lock, artifacts, require_pinned=True, admission=admission_path, evidence=evidence
    )
    assert result["overall"] == "FAILED"
    assert any(
        item["kind"] == "license_notice_content" and item["status"] == "FAILED"
        for item in result["admission"]["results"]
    )


def test_parser_admission_rejects_synthetic_benchmark(tmp_path: Path) -> None:
    lock, artifacts, admission_path = _admission_fixture(tmp_path)
    artifact = artifacts["rhwp"]
    lock["candidates"][0]["wheel_sha256"] = _digest(artifact)
    benchmark_path = tmp_path / "benchmark.json"
    benchmark = json.loads(benchmark_path.read_text(encoding="utf-8"))
    benchmark["corpus"]["fixture_mode"] = "synthetic"
    benchmark_path.write_text(json.dumps(benchmark), encoding="utf-8")
    admission = json.loads(admission_path.read_text(encoding="utf-8"))
    admission["evidence"]["benchmark_result"]["sha256"] = _digest(benchmark_path)
    admission_path.write_text(json.dumps(admission), encoding="utf-8")
    evidence = {
        kind: (
            benchmark_path if kind == "benchmark_result" else tmp_path / f"{kind}.json"
        )
        for kind in lock["admission"]["required_evidence"]
    }
    result = verify_lock(
        lock, artifacts, require_pinned=True, admission=admission_path, evidence=evidence
    )
    assert result["overall"] == "FAILED"
    assert any(
        item["kind"] == "benchmark_result_content" and item["status"] == "FAILED"
        for item in result["admission"]["results"]
    )
