from __future__ import annotations

import shlex
import sys
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

from ksecproof import parsers as parser_module
from ksecproof.domain import Block, Locator, Provenance
from ksecproof.ocr import OcrResult
from ksecproof.parsers import ParserRegistry, compare_parser_outputs

from .helpers import hwpx_bytes, pdf_bytes


def _shadow_script(path: Path, *, text: str, file_type: str) -> Path:
    path.write_text(
        f"""
import json, os, sys
from pathlib import Path
from uuid import UUID
from ksecproof.canonical import sha256_bytes
from ksecproof.domain import Block, DocumentIR, DocumentSource, Locator, ParserInfo, Provenance

source = Path(sys.argv[1])
data = source.read_bytes()
file_type = {file_type!r}
text = {text!r}
ir = DocumentIR(
    evidence_version_id=UUID(os.environ["KSECPROOF_SHADOW_EVIDENCE_VERSION_ID"]),
    source=DocumentSource(
        file_name=source.name,
        mime_type="application/pdf" if file_type == "pdf" else "application/hwp+zip",
        file_type=file_type,
        sha256=sha256_bytes(data),
        size_bytes=len(data),
    ),
    parser=ParserInfo(adapter_id="test-shadow", package_version="1", options_hash="test"),
    blocks=[Block(
        block_id="shadow-0", kind="paragraph", order=0, raw_text=text,
        normalized_text=text, locator=Locator(format=file_type, block_order=0),
        provenance=Provenance(parser_id="test-shadow", parser_version="1", extraction_path="test"),
    )],
)
print(ir.model_dump_json())
""".strip(),
        encoding="utf-8",
    )
    return path


def test_hwpx_shadow_command_is_compared(monkeypatch, tmp_path: Path) -> None:
    data = hwpx_bytes("shadow text")
    script = _shadow_script(tmp_path / "shadow.py", text="shadow text", file_type="hwpx")
    monkeypatch.setenv(
        "KSECPROOF_RHWP_SHADOW_COMMAND",
        f"{shlex.quote(sys.executable)} {shlex.quote(str(script))}",
    )

    artifact = ParserRegistry().parse(data, evidence_version_id=uuid4(), file_name="policy.hwpx")

    assert "PARSER_OUTPUT_DIVERGENCE" not in {item.code for item in artifact.warnings}
    assert "SHADOW_PARSER_FAILED" not in {item.code for item in artifact.warnings}


def test_pdf_shadow_divergence_is_a_quality_warning(monkeypatch, tmp_path: Path) -> None:
    data = pdf_bytes("native text")
    script = _shadow_script(tmp_path / "shadow.py", text="different text", file_type="pdf")
    monkeypatch.setenv(
        "KSECPROOF_PDF_SHADOW_COMMAND",
        f"{shlex.quote(sys.executable)} {shlex.quote(str(script))}",
    )

    artifact = ParserRegistry().parse(data, evidence_version_id=uuid4(), file_name="result.pdf")

    assert artifact.ir is not None
    assert "PARSER_OUTPUT_DIVERGENCE" in {item.code for item in artifact.warnings}


def test_parser_comparison_accepts_different_paragraph_segmentation() -> None:
    artifact = ParserRegistry().parse(
        pdf_bytes("DOC-00", "SECURITY-00"),
        evidence_version_id=uuid4(),
        file_name="result.pdf",
    )
    assert artifact.ir is not None
    shadow = artifact.ir.model_copy(
        update={
            "blocks": [
                Block(
                    block_id="shadow-0",
                    kind="paragraph",
                    order=0,
                    raw_text="DOC-00",
                    normalized_text="DOC-00",
                    locator=Locator(format="pdf", page={"number": 1}),
                    provenance=Provenance(
                        parser_id="shadow",
                        parser_version="1",
                        extraction_path="page:1",
                    ),
                ),
                Block(
                    block_id="shadow-1",
                    kind="paragraph",
                    order=1,
                    raw_text="SECURITY-00",
                    normalized_text="SECURITY-00",
                    locator=Locator(format="pdf", page={"number": 1}),
                    provenance=Provenance(
                        parser_id="shadow",
                        parser_version="1",
                        extraction_path="page:1",
                    ),
                ),
            ]
        }
    )

    comparison = compare_parser_outputs(artifact.ir.blocks, shadow)

    assert comparison["matched"] is True


def test_shadow_parser_uses_explicit_preload_without_inheriting_host(monkeypatch) -> None:
    data = hwpx_bytes("preload contract")
    evidence_version_id = uuid4()
    monkeypatch.delenv("KSECPROOF_RHWP_SHADOW_COMMAND", raising=False)
    expected = ParserRegistry().parse(
        data, evidence_version_id=evidence_version_id, file_name="sample.hwpx"
    )
    assert expected.ir is not None
    captured: dict[str, str] = {}

    def fake_run(*_args, **kwargs):
        captured.update(kwargs["env"])
        return SimpleNamespace(returncode=0, stdout=expected.ir.model_dump_json().encode())

    monkeypatch.setenv("KSECPROOF_RHWP_SHADOW_COMMAND", "python shadow.py")
    monkeypatch.setenv("LD_PRELOAD", "host-value")
    monkeypatch.setenv("KSECPROOF_SHADOW_LD_PRELOAD", "approved-value")
    monkeypatch.setattr(parser_module.subprocess, "run", fake_run)

    artifact = ParserRegistry().parse(
        data, evidence_version_id=evidence_version_id, file_name="sample.hwpx"
    )

    assert artifact.ir is not None
    assert "SHADOW_PARSER_FAILED" not in {item.code for item in artifact.warnings}
    assert captured["LD_PRELOAD"] == "approved-value"


def test_risk_shadow_policy_records_stable_sample_skip(monkeypatch) -> None:
    monkeypatch.delenv("KSECPROOF_RHWP_SHADOW_COMMAND", raising=False)
    monkeypatch.setenv("KSECPROOF_SHADOW_PARSE_MODE", "risk")
    monkeypatch.setenv("KSECPROOF_SHADOW_SAMPLE_RATE", "0")

    artifact = ParserRegistry().parse(
        hwpx_bytes("ordinary text", "ordinary text two", "ordinary text three"),
        evidence_version_id=uuid4(),
        file_name="ordinary.hwpx",
    )

    codes = {item.code for item in artifact.warnings}
    assert "SHADOW_PARSER_SKIPPED" in codes
    assert "SHADOW_PARSER_UNAVAILABLE" not in codes
    assert artifact.ir is not None and artifact.ir.metadata["shadow"]["checked"] is False


def test_pdf_render_crosscheck_records_sampled_pages(monkeypatch) -> None:
    source = pdf_bytes("render anchor")
    baseline = ParserRegistry().parse(source, evidence_version_id=uuid4(), file_name="render.pdf")
    assert baseline.ir is not None

    def fake_ocr(*_args, **kwargs):
        assert kwargs["page_numbers"] == [1]
        return OcrResult(
            blocks=baseline.ir.blocks,
            metadata={"engine": "test"},
            low_confidence_pages=[],
            empty_pages=[],
            mean_confidence=1.0,
        )

    monkeypatch.setenv("KSECPROOF_RENDER_CROSSCHECK_ENABLED", "1")
    monkeypatch.setattr(parser_module, "run_pdf_ocr", fake_ocr)
    artifact = ParserRegistry().parse(source, evidence_version_id=uuid4(), file_name="render.pdf")

    assert artifact.ir is not None
    crosscheck = artifact.ir.metadata["render_crosscheck"]
    assert crosscheck["checked"] is True
    assert crosscheck["sampled_pages"] == [1]
