from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts.benchmark_parsers import run
from scripts.generate_benchmark_corpus import _hwpx_bytes, build_corpus


def test_synthetic_45_file_corpus_passes_every_parser_gate(tmp_path: Path) -> None:
    manifest = build_corpus(tmp_path)
    result = run(tmp_path, manifest)

    assert result["overall"] == "PASS"
    assert result["corpus"]["composition"] == {"hwp": 12, "hwpx": 12, "pdf": 12, "malicious": 9}
    assert all(item["status"] == "PASS" for item in result["gates"].values())


def test_operator_supplied_fixture_manifest_is_copied_with_golden_metadata(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    source_entries = []
    for index in range(12):
        name = f"source-{index:02d}.hwpx"
        (source / name).write_bytes(_hwpx_bytes(index))
        source_entries.append(
            {
                "path": name,
                "critical_anchors": [f"DOC-{index:02d}", f"SECURITY-{index:02d}"],
                "table_cells": [f"TYPE-{index:02d}", f"PASS-{index:02d}"],
            }
        )
    source_manifest = tmp_path / "source-manifest.json"
    source_manifest.write_text(json.dumps({"files": source_entries}), encoding="utf-8")

    output = tmp_path / "corpus"
    manifest = build_corpus(
        output,
        hwpx_source_dir=source,
        hwpx_manifest=source_manifest,
    )

    payload = json.loads(manifest.read_text(encoding="utf-8"))
    hwpx_entries = [item for item in payload["files"] if item["expected_type"] == "hwpx"]
    assert payload["fixture_mode"] == "mixed"
    assert all(item["source_manifest_sha256"] for item in hwpx_entries)
    assert (output / "hwpx/fixture-00.hwpx").read_bytes() == (
        source / "source-00.hwpx"
    ).read_bytes()


def test_operator_supplied_fixture_manifest_rejects_path_traversal(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (tmp_path / "outside.hwpx").write_bytes(_hwpx_bytes(0))
    for index in range(11):
        (source / f"source-{index:02d}.hwpx").write_bytes(_hwpx_bytes(index + 1))
    manifest = tmp_path / "source-manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "files": [{"path": "../outside.hwpx", "critical_anchors": ["DOC-00"]}]
                + [
                    {
                        "path": f"source-{index:02d}.hwpx",
                        "critical_anchors": [f"DOC-{index + 1:02d}"],
                    }
                    for index in range(11)
                ]
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="unsafe hwpx source path"):
        build_corpus(
            tmp_path / "corpus",
            hwpx_source_dir=source,
            hwpx_manifest=manifest,
        )
