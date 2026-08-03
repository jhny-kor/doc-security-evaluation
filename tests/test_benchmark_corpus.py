from __future__ import annotations

from pathlib import Path

from scripts.benchmark_parsers import run
from scripts.generate_benchmark_corpus import build_corpus


def test_synthetic_45_file_corpus_passes_every_parser_gate(tmp_path: Path) -> None:
    manifest = build_corpus(tmp_path)
    result = run(tmp_path, manifest)

    assert result["overall"] == "PASS"
    assert result["corpus"]["composition"] == {"hwp": 12, "hwpx": 12, "pdf": 12, "malicious": 9}
    assert all(item["status"] == "PASS" for item in result["gates"].values())
