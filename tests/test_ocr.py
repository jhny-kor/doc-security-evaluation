from __future__ import annotations

from datetime import date
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import ksecproof.ocr as ocr_module
import ksecproof.parsers as parsers_module
from ksecproof.domain import (
    AssessmentPeriod,
    Block,
    Locator,
    ParseState,
    Provenance,
)
from ksecproof.ocr import OcrResult, run_pdf_ocr
from ksecproof.parsers import PdfTextAdapter
from ksecproof.rules import RuleContext, rule_quality

from .helpers import pdf_bytes

_PNG_HEADER = bytes.fromhex("89504E470D0A1A0A0000000D494844520000000100000001")
_TSV = (
    b"level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext\n"
    + "5\t1\t1\t1\t1\t1\t10\t20\t100\t20\t95\t기관 정책\n".encode()
)


def test_offline_ocr_renders_locates_and_records_confidence(tmp_path, monkeypatch) -> None:
    tesseract = tmp_path / "tesseract.exe"
    pdftoppm = tmp_path / "pdftoppm.exe"
    tesseract.write_bytes(b"")
    pdftoppm.write_bytes(b"")
    monkeypatch.setenv("KSECPROOF_OCR_ENABLED", "1")
    monkeypatch.setenv("KSECPROOF_OCR_TESSERACT", str(tesseract))
    monkeypatch.setenv("KSECPROOF_OCR_PDFTOPPM", str(pdftoppm))
    calls: list[list[str]] = []

    def fake_run(command: list[str], **kwargs: object) -> SimpleNamespace:
        calls.append(command)
        assert "shell" not in kwargs
        if command[-1] == "--version":
            return SimpleNamespace(returncode=0, stdout=b"Tesseract 5.4.0\n", stderr=b"")
        if "-png" in command:
            Path(command[-1]).with_suffix(".png").write_bytes(_PNG_HEADER)
            return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
        return SimpleNamespace(returncode=0, stdout=_TSV, stderr=b"")

    monkeypatch.setattr(ocr_module.subprocess, "run", fake_run)

    result = run_pdf_ocr(b"%PDF-scan", page_count=1)

    assert result.blocks[0].raw_text == "기관 정책"
    assert result.blocks[0].flags == ["ocr"]
    assert result.blocks[0].locator.bbox == {
        "x": 10.0,
        "y": 20.0,
        "width": 100.0,
        "height": 20.0,
        "unit": "pixel",
    }
    assert result.blocks[0].provenance.confidence == 0.95
    assert result.metadata["engine_version"] == "Tesseract 5.4.0"
    assert result.metadata["image_dimensions"] == {"1": {"width": 1, "height": 1}}
    assert len(calls) == 3


def test_pdf_parser_marks_ocr_output_for_manual_quality_review(monkeypatch) -> None:
    evidence_id = uuid4()
    block = Block(
        block_id="ocr-page-1-line-0",
        kind="paragraph",
        order=0,
        raw_text="기관 정책",
        normalized_text="기관 정책",
        locator=Locator(format="pdf", page={"number": 1, "is_hint": False}, block_order=0),
        provenance=Provenance(
            parser_id="tesseract-ocr",
            parser_version="0.1.0",
            extraction_path="page:1/ocr-line:0",
            confidence=0.95,
        ),
        flags=["ocr"],
    )
    monkeypatch.setenv("KSECPROOF_OCR_ENABLED", "1")
    monkeypatch.setattr(
        parsers_module,
        "run_pdf_ocr",
        lambda data, *, page_count: OcrResult(
            blocks=[block],
            metadata={
                "engine": "tesseract",
                "engine_version": "test",
                "language": "kor+eng",
                "dpi": 200,
                "psm": 3,
                "page_count": page_count,
                "confidence_threshold": 0.75,
            },
            low_confidence_pages=[],
            empty_pages=[],
            mean_confidence=0.95,
        ),
    )

    artifact = PdfTextAdapter().parse(
        pdf_bytes(), evidence_version_id=evidence_id, file_name="scan.pdf"
    )

    assert artifact.state == ParseState.PARSED
    assert artifact.adapter_id == "pypdf-text+tesseract-ocr"
    assert {warning.code for warning in artifact.warnings} == {"OCR_DERIVED"}
    quality = rule_quality(
        RuleContext(
            run_id=uuid4(),
            assessment_period=AssessmentPeriod(start=date(2025, 1, 1), end=date(2025, 12, 31)),
            evidence_versions=[],
            artifacts={evidence_id: artifact},
            facts={},
        )
    )
    assert quality.status == "UNDETERMINED"
    assert "OCR" in quality.message


def test_pdf_parser_fails_closed_when_ocr_engine_is_missing(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("KSECPROOF_OCR_ENABLED", "1")
    monkeypatch.setenv("KSECPROOF_OCR_TESSERACT", str(tmp_path / "missing-tesseract.exe"))
    monkeypatch.setenv("KSECPROOF_OCR_PDFTOPPM", str(tmp_path / "missing-pdftoppm.exe"))

    artifact = PdfTextAdapter().parse(
        pdf_bytes(), evidence_version_id=uuid4(), file_name="scan.pdf"
    )

    assert artifact.state == ParseState.OCR_REQUIRED
    assert artifact.error_code == "OCR_ENGINE_UNAVAILABLE"
    assert any(warning.code == "OCR_ENGINE_UNAVAILABLE" for warning in artifact.warnings)
