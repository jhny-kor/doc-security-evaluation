"""Deterministic parser adapters for HWPX and text PDF plus HWP bridge."""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Protocol
from uuid import UUID

from defusedxml import ElementTree as SafeET
from pypdf import PdfReader

from .canonical import canonical_hash, sha256_bytes
from .domain import (
    Block,
    DocumentIR,
    DocumentSource,
    IRWarning,
    Locator,
    ParseArtifact,
    ParserInfo,
    ParseState,
    Provenance,
    TableCell,
    TableData,
    WarningSeverity,
)
from .safety import MAX_PAGES, IngestError, detect_bytes, validate_zip


class ParserAdapter(Protocol):
    adapter_id: str
    adapter_version: str

    def supports(self, file_type: str) -> bool: ...

    def parse(self, data: bytes, *, evidence_version_id: UUID, file_name: str) -> ParseArtifact: ...


def normalize_text(value: str) -> str:
    return " ".join(value.replace("\r\n", "\n").replace("\r", "\n").split())


def canonical_ir_hash(ir: DocumentIR) -> str:
    payload = ir.model_dump(mode="json", exclude={"canonical_hash"})
    payload["source"].pop("ingested_at", None)
    payload["metadata"].pop("parser_duration_ms", None)
    return canonical_hash(payload)


def _section_sort_key(value: str) -> tuple[int, str]:
    match = re.search(r"section(\d+)", value, re.I)
    return (int(match.group(1)), value) if match else (2**31, value)


def _make_ir(
    *,
    data: bytes,
    evidence_version_id: UUID,
    file_name: str,
    file_type: str,
    mime_type: str,
    parser: ParserInfo,
    blocks: list[Block],
    warnings: list[IRWarning],
    metadata: dict[str, object] | None = None,
) -> DocumentIR:
    ir = DocumentIR(
        document_id=UUID(sha256_bytes(data)[:32]),
        evidence_version_id=evidence_version_id,
        source=DocumentSource(
            file_name=Path(file_name).name,
            mime_type=mime_type,
            file_type=file_type,  # type: ignore[arg-type]
            sha256=sha256_bytes(data),
            size_bytes=len(data),
        ),
        parser=parser,
        metadata=metadata or {},
        blocks=blocks,
        warnings=warnings,
        statistics={
            "block_count": len(blocks),
            "text_block_count": sum(bool(block.raw_text) for block in blocks),
            "warning_count": len(warnings),
        },
    )
    for index, warning in enumerate(ir.warnings):
        warning.warning_id = UUID(
            canonical_hash({"code": warning.code, "message": warning.message, "index": index})[:32]
        )
    ir.canonical_hash = canonical_ir_hash(ir)
    return ir


class HwpxAdapter:
    adapter_id = "native-hwpx-xml"
    adapter_version = "0.1.0"

    def supports(self, file_type: str) -> bool:
        return file_type == "hwpx"

    def parse(self, data: bytes, *, evidence_version_id: UUID, file_name: str) -> ParseArtifact:
        started = time.monotonic()
        try:
            names = validate_zip(data, expected_hwpx=True)
            blocks: list[Block] = []
            warnings: list[IRWarning] = []
            with zipfile.ZipFile(__import__("io").BytesIO(data)) as archive:
                section_names = sorted(
                    (
                        name
                        for name in names
                        if name.startswith("Contents/section") and name.endswith(".xml")
                    ),
                    key=_section_sort_key,
                )
                for section_index, source_name in enumerate(section_names):
                    root = SafeET.fromstring(archive.read(source_name))
                    self._parse_section(root, source_name, section_index, blocks, warnings)
            if not blocks:
                warnings.append(
                    IRWarning(
                        code="PARTIAL_PARSE",
                        severity=WarningSeverity.ERROR,
                        message="HWPX에서 텍스트 또는 표 블록을 찾지 못했습니다.",
                        recoverable=False,
                        review_policy="CONTROL_REVIEW",
                    )
                )
            # A second parser is a release gate; until its exact artifact is pinned,
            # Technical Alpha records the missing shadow check instead of claiming parity.
            if not os.getenv("KSECPROOF_RHWP_SHADOW_COMMAND"):
                warnings.append(
                    IRWarning(
                        code="SHADOW_PARSER_UNAVAILABLE",
                        severity=WarningSeverity.WARN,
                        message=(
                            "rhwp shadow parser artifact가 고정되지 않아 "
                            "교차검증이 실행되지 않았습니다."
                        ),
                        recoverable=True,
                        review_policy="CONTROL_REVIEW",
                    )
                )
            else:
                try:
                    shadow = _run_shadow_parser(data, file_name)
                    native_anchors = [block.normalized_text for block in blocks if block.raw_text]
                    shadow_anchors = [
                        block.normalized_text for block in shadow.blocks if block.raw_text
                    ]
                    if native_anchors != shadow_anchors:
                        warnings.append(
                            IRWarning(
                                code="PARSER_OUTPUT_DIVERGENCE",
                                severity=WarningSeverity.ERROR,
                                message=(
                                    "주 파서와 shadow parser의 critical text anchor가 다릅니다."
                                ),
                                recoverable=False,
                                review_policy="CONTROL_REVIEW",
                            )
                        )
                except Exception:
                    warnings.append(
                        IRWarning(
                            code="SHADOW_PARSER_FAILED",
                            severity=WarningSeverity.ERROR,
                            message="rhwp shadow parser 실행에 실패했습니다.",
                            recoverable=True,
                            review_policy="RUN_BLOCK",
                        )
                    )
            ir = _make_ir(
                data=data,
                evidence_version_id=evidence_version_id,
                file_name=file_name,
                file_type="hwpx",
                mime_type="application/hwp+zip",
                parser=ParserInfo(
                    adapter_id=self.adapter_id,
                    package_version=self.adapter_version,
                    upstream_commit=None,
                    options_hash=canonical_hash({"xml_secure": True}),
                ),
                blocks=blocks,
                warnings=warnings,
                metadata={"parser_duration_ms": int((time.monotonic() - started) * 1000)},
            )
            return ParseArtifact(
                evidence_version_id=evidence_version_id,
                detected_type="hwpx",
                state=ParseState.PARSED,
                adapter_id=self.adapter_id,
                adapter_version=self.adapter_version,
                warnings=warnings,
                ir=ir,
            )
        except IngestError as exc:
            return self._failed(evidence_version_id, "hwpx", exc.code, str(exc))
        except (SafeET.ParseError, zipfile.BadZipFile) as exc:
            return self._failed(
                evidence_version_id, "hwpx", "MALFORMED_XML", "HWPX XML을 읽을 수 없습니다.", exc
            )

    def _parse_section(
        self,
        root: object,
        source_name: str,
        section_index: int,
        blocks: list[Block],
        warnings: list[IRWarning],
    ) -> None:
        # HWPX namespaces vary by producer; local names keep this parser tolerant
        # while retaining the exact XML part in every locator.
        elements = list(root.iter())  # type: ignore[union-attr]
        table_descendants: set[int] = set()
        for element in elements:
            local = str(element.tag).rsplit("}", 1)[-1].lower()
            if local in {"tbl", "table"}:
                table_descendants.update(id(item) for item in element.iter())
                rows = [
                    item
                    for item in element.iter()
                    if str(item.tag).rsplit("}", 1)[-1].lower() in {"tr", "row"}
                ]
                cells: list[TableCell] = []
                all_cell_elements: list[object] = []
                occupied: set[tuple[int, int]] = set()
                for row_index, row in enumerate(rows):
                    cell_elements = [
                        item
                        for item in row.iter()
                        if str(item.tag).rsplit("}", 1)[-1].lower() in {"tc", "cell"}
                    ]
                    all_cell_elements.extend(cell_elements)
                    col_index = 0
                    for cell in cell_elements:
                        while (row_index, col_index) in occupied:
                            col_index += 1
                        row_span = self._span(cell, "row")
                        col_span = self._span(cell, "col")
                        text = normalize_text("".join(cell.itertext()))
                        cell_id = (
                            f"section-{section_index}-table-{len(blocks)}-"
                            f"cell-{row_index}-{col_index}"
                        )
                        cells.append(
                            TableCell(
                                cell_id=cell_id,
                                row=row_index,
                                col=col_index,
                                row_span=row_span,
                                col_span=col_span,
                                raw_text=text,
                                normalized_text=text,
                                is_header=row_index == 0,
                            )
                        )
                        for occupied_row in range(row_index, row_index + row_span):
                            for occupied_col in range(col_index, col_index + col_span):
                                occupied.add((occupied_row, occupied_col))
                        col_index += col_span
                if cells:
                    order = len(blocks)
                    table_id = f"section-{section_index}-block-{order}"
                    blocks.append(
                        Block(
                            block_id=table_id,
                            kind="table",
                            order=order,
                            raw_text="\n".join(cell.raw_text for cell in cells),
                            normalized_text="\n".join(cell.normalized_text for cell in cells),
                            locator=Locator(
                                format="hwpx",
                                section_index=section_index,
                                block_order=order,
                                source_path=source_name,
                            ),
                            provenance=Provenance(
                                parser_id=self.adapter_id,
                                parser_version=self.adapter_version,
                                extraction_path=source_name,
                            ),
                            table=TableData(
                                rows=max(
                                    (cell.row + cell.row_span for cell in cells), default=0
                                ),
                                cols=max(
                                    (cell.col + cell.col_span for cell in cells), default=0
                                ),
                                cells=cells,
                            ),
                        )
                    )

                if any(
                    any(
                        str(key).rsplit("}", 1)[-1].lower() in {"cellspan", "merge", "merged"}
                        for key in cell.attrib
                    )
                    for cell in all_cell_elements
                ):
                    warnings.append(
                        IRWarning(
                            code="MERGED_CELL_UNRESOLVED",
                            severity=WarningSeverity.ERROR,
                            message="지원되지 않는 HWPX 병합 셀 메타데이터가 있습니다.",
                            recoverable=False,
                            review_policy="CONTROL_REVIEW",
                        )
                    )
        # Paragraph-like text nodes are emitted once, excluding table descendants
        # to avoid silently inflating table text recall.
        for element in elements:
            local = str(element.tag).rsplit("}", 1)[-1].lower()
            if local not in {"p", "paragraph", "para"}:
                continue
            if id(element) in table_descendants:
                continue
            text = normalize_text("".join(element.itertext()))
            if not text:
                continue
            order = len(blocks)
            blocks.append(
                Block(
                    block_id=f"section-{section_index}-block-{order}",
                    kind="paragraph",
                    order=order,
                    raw_text=text,
                    normalized_text=text,
                    locator=Locator(
                        format="hwpx",
                        section_index=section_index,
                        paragraph_index=order,
                        block_order=order,
                        source_path=source_name,
                    ),
                    provenance=Provenance(
                        parser_id=self.adapter_id,
                        parser_version=self.adapter_version,
                        extraction_path=source_name,
                    ),
                )
            )

    @staticmethod
    def _span(element: object, axis: str) -> int:
        names = {axis.lower() + "span", axis.lower() + "_span"}
        for key, value in getattr(element, "attrib", {}).items():
            local = str(key).rsplit("}", 1)[-1].lower()
            if local in names:
                try:
                    return max(1, int(value))
                except (TypeError, ValueError):
                    return 1
        return 1

    @staticmethod
    def _failed(
        evidence_version_id: UUID,
        detected_type: str,
        code: str,
        message: str,
        cause: Exception | None = None,
    ) -> ParseArtifact:
        warning = IRWarning(
            code=code,
            severity=WarningSeverity.ERROR,
            message=message,
            recoverable=False,
            review_policy="RUN_BLOCK",
        )
        return ParseArtifact(
            evidence_version_id=evidence_version_id,
            detected_type=detected_type,
            state=ParseState.FAILED,
            adapter_id="native-hwpx-xml",
            adapter_version="0.1.0",
            warnings=[warning],
            error_code=code,
        )


class PdfTextAdapter:
    adapter_id = "pypdf-text"
    adapter_version = "0.1.0"

    def supports(self, file_type: str) -> bool:
        return file_type == "pdf"

    def parse(self, data: bytes, *, evidence_version_id: UUID, file_name: str) -> ParseArtifact:
        warnings: list[IRWarning] = []
        try:
            reader = PdfReader(__import__("io").BytesIO(data), strict=False)
            if reader.is_encrypted:
                return ParseArtifact(
                    evidence_version_id=evidence_version_id,
                    detected_type="pdf",
                    state=ParseState.PASSWORD_REQUIRED,
                    adapter_id=self.adapter_id,
                    adapter_version=self.adapter_version,
                    error_code="PASSWORD_REQUIRED",
                )
            if len(reader.pages) > MAX_PAGES:
                return self._failed(
                    evidence_version_id,
                    "pdf",
                    "LIMIT_EXCEEDED",
                    "PDF 페이지 수 한도를 초과했습니다.",
                    ValueError("page limit"),
                )
            blocks: list[Block] = []
            for page_number, page in enumerate(reader.pages, start=1):
                text = normalize_text(page.extract_text() or "")
                if not text:
                    continue
                order = len(blocks)
                blocks.append(
                    Block(
                        block_id=f"page-{page_number}-block-{order}",
                        kind="paragraph",
                        order=order,
                        raw_text=text,
                        normalized_text=text,
                        locator=Locator(
                            format="pdf",
                            page={"number": page_number, "is_hint": True},
                            block_order=order,
                        ),
                        provenance=Provenance(
                            parser_id=self.adapter_id,
                            parser_version=self.adapter_version,
                            extraction_path=f"page:{page_number}",
                        ),
                    )
                )
            if not blocks and len(reader.pages):
                warning = IRWarning(
                    code="OCR_REQUIRED",
                    severity=WarningSeverity.ERROR,
                    message=(
                        "텍스트 레이어가 없는 스캔 PDF입니다. MVP에서는 OCR을 실행하지 않습니다."
                    ),
                    recoverable=False,
                    review_policy="CONTROL_REVIEW",
                )
                warnings.append(warning)
                return ParseArtifact(
                    evidence_version_id=evidence_version_id,
                    detected_type="pdf",
                    state=ParseState.OCR_REQUIRED,
                    adapter_id=self.adapter_id,
                    adapter_version=self.adapter_version,
                    warnings=warnings,
                    error_code="OCR_REQUIRED",
                )
            ir = _make_ir(
                data=data,
                evidence_version_id=evidence_version_id,
                file_name=file_name,
                file_type="pdf",
                mime_type="application/pdf",
                parser=ParserInfo(
                    adapter_id=self.adapter_id,
                    package_version=self.adapter_version,
                    options_hash=canonical_hash({"ocr": False, "strict": False}),
                ),
                blocks=blocks,
                warnings=warnings,
                metadata={"page_count": len(reader.pages)},
            )
            return ParseArtifact(
                evidence_version_id=evidence_version_id,
                detected_type="pdf",
                state=ParseState.PARSED,
                adapter_id=self.adapter_id,
                adapter_version=self.adapter_version,
                warnings=warnings,
                ir=ir,
            )
        except Exception as exc:  # pypdf exposes several malformed-input exception types
            return self._failed(
                evidence_version_id,
                "pdf",
                "PDF_PARSE_FAILED",
                "PDF를 안전하게 파싱하지 못했습니다.",
                exc,
            )

    @staticmethod
    def _failed(
        evidence_version_id: UUID, detected_type: str, code: str, message: str, cause: Exception
    ) -> ParseArtifact:
        return ParseArtifact(
            evidence_version_id=evidence_version_id,
            detected_type=detected_type,
            state=ParseState.FAILED,
            adapter_id="pypdf-text",
            adapter_version="0.1.0",
            warnings=[
                IRWarning(
                    code=code,
                    severity=WarningSeverity.ERROR,
                    message=message,
                    recoverable=False,
                    review_policy="RUN_BLOCK",
                )
            ],
            error_code=code,
        )


class HwpAdapter:
    adapter_id = "rhwp-bridge"
    adapter_version = "0.1.0"

    def supports(self, file_type: str) -> bool:
        return file_type == "hwp"

    def parse(self, data: bytes, *, evidence_version_id: UUID, file_name: str) -> ParseArtifact:
        command = os.getenv("KSECPROOF_RHWP_COMMAND")
        if not command:
            warning = IRWarning(
                code="PARSER_ARTIFACT_NOT_PINNED",
                severity=WarningSeverity.ERROR,
                message="HWP parser artifact가 설정되지 않아 자동 파싱을 중단했습니다.",
                recoverable=True,
                review_policy="RUN_BLOCK",
            )
            return ParseArtifact(
                evidence_version_id=evidence_version_id,
                detected_type="hwp",
                state=ParseState.MANUAL_EXTRACTION_REQUIRED,
                adapter_id=self.adapter_id,
                adapter_version=self.adapter_version,
                warnings=[warning],
                error_code="PARSER_ARTIFACT_NOT_PINNED",
            )
        try:
            with tempfile.TemporaryDirectory(prefix="ksecproof-hwp-") as directory:
                input_path = Path(directory) / "input.hwp"
                input_path.write_bytes(data)
                args = shlex.split(command) + [str(input_path)]
                result = subprocess.run(
                    args,
                    capture_output=True,
                    check=False,
                    timeout=120,
                    cwd=directory,
                    env={"PATH": os.getenv("PATH", "")},
                )
                if result.returncode != 0:
                    raise RuntimeError("rhwp parser returned non-zero")
                # The pinned bridge contract emits DocumentIR JSON on stdout.
                import json

                ir_payload = json.loads(result.stdout.decode("utf-8"))
                ir = DocumentIR.model_validate(ir_payload)
                if ir.evidence_version_id != evidence_version_id:
                    raise ValueError("bridge returned a different evidence_version_id")
                artifact = ParseArtifact(
                    evidence_version_id=evidence_version_id,
                    detected_type="hwp",
                    state=ParseState.PARSED,
                    adapter_id=self.adapter_id,
                    adapter_version=self.adapter_version,
                    ir=ir,
                )
                if not os.getenv("KSECPROOF_RHWP_SHADOW_COMMAND"):
                    artifact.warnings.append(
                        IRWarning(
                            code="SHADOW_PARSER_UNAVAILABLE",
                            severity=WarningSeverity.WARN,
                            message=(
                                "HWP shadow parser가 설정되지 않아 교차검증이 실행되지 않았습니다."
                            ),
                            recoverable=True,
                            review_policy="CONTROL_REVIEW",
                        )
                    )
                else:
                    try:
                        shadow = _run_shadow_parser(data, file_name)
                        primary = [block.normalized_text for block in ir.blocks if block.raw_text]
                        secondary = [
                            block.normalized_text for block in shadow.blocks if block.raw_text
                        ]
                        if primary != secondary:
                            artifact.warnings.append(
                                IRWarning(
                                    code="PARSER_OUTPUT_DIVERGENCE",
                                    severity=WarningSeverity.ERROR,
                                    message=(
                                        "HWP 주 파서와 shadow parser의 critical text "
                                        "anchor가 다릅니다."
                                    ),
                                    recoverable=False,
                                    review_policy="CONTROL_REVIEW",
                                )
                            )
                    except Exception:
                        artifact.warnings.append(
                            IRWarning(
                                code="SHADOW_PARSER_FAILED",
                                severity=WarningSeverity.ERROR,
                                message="HWP shadow parser 실행에 실패했습니다.",
                                recoverable=True,
                                review_policy="RUN_BLOCK",
                            )
                        )
                return artifact
        except subprocess.TimeoutExpired:
            code = "PARSER_TIMEOUT"
        except Exception:
            code = "HWP_PARSE_FAILED"
        return ParseArtifact(
            evidence_version_id=evidence_version_id,
            detected_type="hwp",
            state=ParseState.FAILED,
            adapter_id=self.adapter_id,
            adapter_version=self.adapter_version,
            warnings=[
                IRWarning(
                    code=code,
                    severity=WarningSeverity.ERROR,
                    message="HWP parser bridge가 실패했습니다.",
                    recoverable=False,
                    review_policy="RUN_BLOCK",
                )
            ],
            error_code=code,
        )


def _run_shadow_parser(data: bytes, file_name: str) -> DocumentIR:
    command = os.getenv("KSECPROOF_RHWP_SHADOW_COMMAND")
    if not command:
        raise RuntimeError("shadow parser command is not configured")
    with tempfile.TemporaryDirectory(prefix="ksecproof-shadow-") as directory:
        input_path = Path(directory) / Path(file_name).name
        input_path.write_bytes(data)
        result = subprocess.run(
            shlex.split(command) + [str(input_path)],
            capture_output=True,
            check=False,
            timeout=120,
            cwd=directory,
            env={"PATH": os.getenv("PATH", "")},
        )
        if result.returncode != 0:
            raise RuntimeError("shadow parser returned non-zero")
        return DocumentIR.model_validate(json.loads(result.stdout.decode("utf-8")))


class ParserRegistry:
    def __init__(self) -> None:
        self.adapters: list[ParserAdapter] = [HwpAdapter(), HwpxAdapter(), PdfTextAdapter()]

    def parse(self, data: bytes, *, evidence_version_id: UUID, file_name: str) -> ParseArtifact:
        detected = detect_bytes(data)
        adapter = next((item for item in self.adapters if item.supports(detected.file_type)), None)
        if adapter is None:
            raise IngestError("UNSUPPORTED_FORMAT", "지원 어댑터가 없습니다.")
        return adapter.parse(data, evidence_version_id=evidence_version_id, file_name=file_name)
