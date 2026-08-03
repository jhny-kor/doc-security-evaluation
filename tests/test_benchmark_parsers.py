import json
from pathlib import Path

from scripts.benchmark_parsers import _exit_code, _overall, run


def test_incomplete_corpus_is_unmeasured_and_nonzero(tmp_path: Path) -> None:
    result = run(tmp_path, None)

    assert result["overall"] == "UNMEASURED"
    assert result["gates"]["corpus_45_files"]["status"] == "UNMEASURED"
    assert _exit_code(result["overall"]) == 2


def test_failed_gate_cannot_be_reported_as_measured(tmp_path: Path) -> None:
    for index in range(45):
        (tmp_path / f"fixture-{index:02d}.pdf").write_bytes(b"not a pdf")

    result = run(tmp_path, None)

    assert result["overall"] == "FAILED"
    assert result["gates"]["corpus_composition"]["status"] == "FAIL"
    assert _exit_code(result["overall"]) == 1


def test_empty_manifest_is_not_silently_replaced_by_directory_scan(tmp_path: Path) -> None:
    (tmp_path / "fixture.pdf").write_bytes(b"not used")
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"fixture_mode": "synthetic", "files": []}), encoding="utf-8")

    result = run(tmp_path, manifest)

    assert result["corpus"]["file_count"] == 0
    assert result["overall"] == "UNMEASURED"


def test_overall_status_is_fail_closed() -> None:
    assert _overall({"a": {"status": "PASS"}}) == "PASS"
    assert _overall({"a": {"status": "UNMEASURED"}}) == "UNMEASURED"
    assert _overall({"a": {"status": "FAIL"}}) == "FAILED"
