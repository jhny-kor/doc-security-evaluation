from __future__ import annotations

import hashlib
from pathlib import Path

from scripts import generate_technical_alpha_packs as generator
from scripts import verify_criteria_source as verifier


def test_parse_nis_accepts_native_hwp_source(monkeypatch, tmp_path: Path) -> None:
    lines: list[str] = []
    for index in range(1, 101):
        identifier = f"{index:05d} {index:05d}"
        lines.extend((identifier, f"2026년 보안 점검 항목 {index} {index}.0", "2025년 이전"))

    class FakeIR:
        def source_text(self) -> str:
            return "\n".join(lines)

    class FakeArtifact:
        ir = FakeIR()
        state = type("State", (), {"value": "PARSED"})()

    class FakeAdapter:
        def parse(self, _data: bytes, *, evidence_version_id, file_name):
            assert evidence_version_id
            assert file_name == "nis.hwp"
            return FakeArtifact()

    monkeypatch.setattr(generator, "HwpAdapter", FakeAdapter)
    source = tmp_path / "nis.hwp"
    source.write_bytes(b"synthetic HWP source")

    rows = generator.parse_nis(source)

    assert len(rows) == 100
    assert rows[0] == {
        "section_id": "00001",
        "question_id": "00001",
        "name": "보안 점검 항목 1",
        "score": "1.0",
    }


def test_verify_source_checks_hash_and_control_names(monkeypatch, tmp_path: Path) -> None:
    source = tmp_path / "nis.pdf"
    source.write_bytes(b"official source")
    rows = [
        {"section_id": "10100", "question_id": "10101", "name": "조직 보안", "score": "1"}
    ]
    monkeypatch.setattr(verifier, "parse_nis", lambda _path: rows)
    manifest = {
        "pack_id": "org.ksecproof.nis-cybersecurity-2026",
        "rights": {
            "source_register": [
                {"sha256": hashlib.sha256(source.read_bytes()).hexdigest()}
            ]
        },
        "controls": [{"control_id": "NIS-2026-10101", "name": "조직 보안"}],
    }

    result = verifier.verify_source(manifest, source)

    assert result["status"] == "PASS"
    assert result["source_rows"] == result["pack_controls"] == 1

    manifest["controls"][0]["name"] = "다른 기준"
    assert verifier.verify_source(manifest, source)["status"] == "FAIL"
