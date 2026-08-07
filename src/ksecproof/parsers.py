"""Deterministic parser adapters for HWPX and text PDF plus HWP bridge."""

from __future__ import annotations

import io
import json
import os
import re
import shlex
import struct
import subprocess
import tempfile
import time
import zipfile
import zlib
from collections import Counter
from pathlib import Path
from typing import Any, Protocol
from uuid import UUID

from defusedxml import ElementTree as SafeET
from olefile import OleFileIO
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
from .ocr import OCR_ADAPTER_VERSION, OcrError, run_pdf_ocr
from .ocr import enabled as ocr_enabled
from .safety import MAX_PAGES, IngestError, detect_bytes, validate_zip

HWP_SIGNATURE = b"HWP Document File"
HWP_FLAG_COMPRESSED = 1 << 0
HWP_FLAG_PASSWORD = 1 << 1
HWP_FLAG_DRM = 1 << 4
HWP_MAX_STREAM_BYTES = 256 * 1024 * 1024
HWP_CONTROL_RECORD_BYTES = 16
HWPTAG_PARA_HEADER = 0x42
HWPTAG_PARA_TEXT = 0x43
HWPTAG_CTRL_HEADER = 0x47
HWPTAG_LIST_HEADER = 0x48
HWPTAG_TABLE = 0x4D

# HWP ParaText stores controls as 16-bit codes.  Extended and inline controls
# occupy a fixed 16-byte record; the final two bytes are reserved by the HWP
# record layout and must not be decoded as text.
HWP_CONTROL_RECORD_CODES = {
    0x01,
    0x02,
    0x03,
    0x04,
    0x05,
    0x06,
    0x07,
    0x08,
    0x09,
    0x0B,
    0x0C,
    0x0E,
    0x0F,
    0x10,
    0x11,
    0x12,
    0x13,
    0x14,
    0x15,
    0x16,
    0x17,
}
HWP_CONTROL_CHAR_MAP = {
    0x09: "\t",
    0x0A: "\n",
    0x0D: "\n",
    0x18: "-",
    0x1E: "\u00a0",
    0x1F: " ",
}


class ParserAdapter(Protocol):
    adapter_id: str
    adapter_version: str

    def supports(self, file_type: str) -> bool: ...

    def parse(self, data: bytes, *, evidence_version_id: UUID, file_name: str) -> ParseArtifact: ...


def normalize_text(value: str) -> str:
    return " ".join(value.replace("\r\n", "\n").replace("\r", "\n").split())


def _critical_texts(blocks: list[Block]) -> list[str]:
    return [block.normalized_text for block in blocks if block.raw_text]


def _shadow_text_matches(primary: list[Block], shadow: DocumentIR) -> bool:
    return compare_parser_outputs(primary, shadow)["matched"]


def compare_parser_outputs(primary: list[Block], shadow: DocumentIR) -> dict[str, object]:
    """Return deterministic, reviewable cross-parser comparison metrics."""
    primary_text = [normalize_text(item) for item in _critical_texts(primary)]
    shadow_text = [normalize_text(item) for item in _critical_texts(shadow.blocks)]
    primary_counter = Counter(token for text in primary_text for token in text.split())
    shadow_counter = Counter(token for text in shadow_text for token in text.split())
    total_tokens = sum(primary_counter.values())
    recalled_tokens = sum((primary_counter & shadow_counter).values())
    recall = recalled_tokens / total_tokens if total_tokens else 1.0
    primary_paragraphs = [
        item.normalized_text for item in primary if item.kind != "table" and item.raw_text
    ]
    shadow_paragraphs = [
        item.normalized_text for item in shadow.blocks if item.kind != "table" and item.raw_text
    ]
    shadow_joined = normalize_text(" ".join(shadow_paragraphs))
    paragraph_matches = sum(
        item in shadow_joined or any(item == candidate for candidate in shadow_paragraphs)
        for item in primary_paragraphs
    )
    paragraph_rate = paragraph_matches / len(primary_paragraphs) if primary_paragraphs else 1.0

    def table_fingerprints(blocks: list[Block]) -> list[tuple[int, int, tuple[str, ...]]]:
        return sorted(
            (
                block.table.rows,
                block.table.cols,
                tuple(cell.normalized_text for cell in block.table.cells),
            )
            for block in blocks
            if block.table is not None
        )

    primary_tables = table_fingerprints(primary)
    shadow_tables = table_fingerprints(shadow.blocks)
    anchors = [item for item in primary_text if item][:3] + [item for item in primary_text if item][
        -3:
    ]
    anchor_match = all(item in normalize_text(" ".join(shadow_text)) for item in anchors)
    matched = (
        recall == 1.0 and paragraph_rate == 1.0 and primary_tables == shadow_tables and anchor_match
    )
    return {
        "matched": matched,
        "critical_text_recall": round(recall, 6),
        "paragraph_alignment_rate": round(paragraph_rate, 6),
        "table_structure_match": primary_tables == shadow_tables,
        "critical_anchor_match": anchor_match,
        "primary_text_blocks": len(primary_text),
        "shadow_text_blocks": len(shadow_text),
        "primary_tables": len(primary_tables),
        "shadow_tables": len(shadow_tables),
    }


def compare_rendered_text(primary: list[Block], rendered: list[Block]) -> dict[str, object]:
    primary_tokens = Counter(
        token for block in primary for token in normalize_text(block.raw_text).split()
    )
    rendered_tokens = Counter(
        token for block in rendered for token in normalize_text(block.raw_text).split()
    )
    total = sum(primary_tokens.values())
    recall = sum((primary_tokens & rendered_tokens).values()) / total if total else 1.0
    anchors = [normalize_text(block.raw_text) for block in primary if block.raw_text][:3]
    rendered_text = normalize_text(" ".join(block.raw_text for block in rendered))
    anchor_match = all(anchor in rendered_text for anchor in anchors)
    return {
        "matched": recall >= 0.85 and anchor_match,
        "critical_text_recall": round(recall, 6),
        "critical_anchor_match": anchor_match,
        "primary_text_blocks": sum(bool(block.raw_text) for block in primary),
        "rendered_text_blocks": sum(bool(block.raw_text) for block in rendered),
    }


def _render_sample_pages(page_count: int) -> list[int]:
    if page_count <= 3:
        return list(range(1, page_count + 1))
    return [1, (page_count + 1) // 2, page_count]


def _shadow_parse_plan(data: bytes, blocks: list[Block]) -> dict[str, object]:
    mode = os.getenv("KSECPROOF_SHADOW_PARSE_MODE", "risk").strip().lower()
    if mode not in {"always", "risk", "off"}:
        mode = "risk"
    if mode == "off":
        return {"mode": mode, "selected": False, "high_risk": False, "reason": "disabled"}
    text = normalize_text(" ".join(block.raw_text for block in blocks)).casefold()
    high_risk = len(blocks) < 3 or any(
        term in text
        for term in (
            "정책",
            "절차",
            "승인",
            "결재",
            "시행",
            "버전",
            "revision",
            "approval",
            "security",
            "effective",
        )
    )
    if mode == "always" or high_risk:
        return {"mode": mode, "selected": True, "high_risk": high_risk, "reason": "high_risk"}
    try:
        sample_rate = min(1.0, max(0.0, float(os.getenv("KSECPROOF_SHADOW_SAMPLE_RATE", "0.10"))))
    except ValueError:
        sample_rate = 0.10
    selected = int(sha256_bytes(data)[:8], 16) / 0xFFFFFFFF < sample_rate
    return {
        "mode": mode,
        "selected": selected,
        "high_risk": high_risk,
        "sample_rate": sample_rate,
        "reason": "sampled" if selected else "stable_sample_skip",
    }


def _run_shadow_check(
    *,
    data: bytes,
    file_name: str,
    evidence_version_id: UUID,
    blocks: list[Block],
    warnings: list[IRWarning],
    command: str | None,
    label: str,
) -> dict[str, object]:
    plan = _shadow_parse_plan(data, blocks)
    if not plan["selected"]:
        warnings.append(
            IRWarning(
                code="SHADOW_PARSER_SKIPPED",
                severity=WarningSeverity.INFO,
                message="위험도 정책에 따라 이번 문서의 shadow parser를 표본에서 제외했습니다.",
                details=plan,
                recoverable=True,
                review_policy="NONE",
            )
        )
        return {**plan, "checked": False}
    if not command:
        warnings.append(
            IRWarning(
                code="SHADOW_PARSER_UNAVAILABLE",
                severity=WarningSeverity.WARN,
                message=f"{label} shadow parser가 설정되지 않아 교차검증이 실행되지 않았습니다.",
                details=plan,
                recoverable=True,
                review_policy="CONTROL_REVIEW",
            )
        )
        return {**plan, "checked": False}
    try:
        shadow = _run_shadow_parser(
            data,
            file_name,
            evidence_version_id=evidence_version_id,
            command=command,
        )
        comparison = compare_parser_outputs(blocks, shadow)
        if not comparison["matched"]:
            warnings.append(
                IRWarning(
                    code="PARSER_OUTPUT_DIVERGENCE",
                    severity=WarningSeverity.ERROR,
                    message=f"{label} 주 파서와 shadow parser의 critical text anchor가 다릅니다.",
                    details=comparison,
                    recoverable=False,
                    review_policy="CONTROL_REVIEW",
                )
            )
        return {**plan, "checked": True, "comparison": comparison}
    except Exception:
        warnings.append(
            IRWarning(
                code="SHADOW_PARSER_FAILED",
                severity=WarningSeverity.ERROR,
                message=f"{label} shadow parser 실행에 실패했습니다.",
                details=plan,
                recoverable=True,
                review_policy="RUN_BLOCK",
            )
        )
        return {**plan, "checked": False}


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
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                section_names = sorted(
                    (
                        name
                        for name in names
                        if name.startswith("Contents/section") and name.endswith(".xml")
                    ),
                    key=_section_sort_key,
                )
                section_name_set = set(section_names)
                for source_name in sorted(names):
                    if (
                        not source_name.startswith("Contents/")
                        or not source_name.endswith(".xml")
                        or source_name in section_name_set
                        or source_name == "Contents/content.hpf"
                    ):
                        continue
                    try:
                        part_root = SafeET.fromstring(archive.read(source_name))
                        has_text = bool(normalize_text("".join(part_root.itertext())))
                        parse_error = None
                    except SafeET.ParseError as exc:
                        has_text = True
                        parse_error = str(exc)
                    warnings.append(
                        IRWarning(
                            code="HWPX_UNSUPPORTED_PART",
                            severity=(
                                WarningSeverity.ERROR if has_text else WarningSeverity.WARN
                            ),
                            message=(
                                "HWPX에서 파싱하지 않은 XML 파트에 텍스트가 있어 "
                                "자동 준수 판정을 보류합니다."
                                if has_text
                                else "HWPX에서 파싱하지 않은 XML 파트가 있습니다."
                            ),
                            details={
                                "source_path": source_name,
                                "text_content_present": has_text,
                                "xml_parse_error": parse_error,
                            },
                            recoverable=not has_text,
                            review_policy="CONTROL_REVIEW",
                        )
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
            shadow_command = os.getenv("KSECPROOF_RHWP_SHADOW_COMMAND")
            shadow_info = _run_shadow_check(
                data=data,
                file_name=file_name,
                evidence_version_id=evidence_version_id,
                blocks=blocks,
                warnings=warnings,
                command=shadow_command,
                label="rhwp",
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
                metadata={
                    "parser_duration_ms": int((time.monotonic() - started) * 1000),
                    "shadow": shadow_info,
                },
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
                                rows=max((cell.row + cell.row_span for cell in cells), default=0),
                                cols=max((cell.col + cell.col_span for cell in cells), default=0),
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
            has_table = any(
                str(item.tag).rsplit("}", 1)[-1].lower() in {"tbl", "table"}
                for item in element.iter()
                if item is not element
            )
            if has_table:
                # HWPX stores a table inside the paragraph/run that anchors it.
                # Do not emit the table text a second time as a paragraph; retain
                # only text nodes outside the table subtree.
                text_parts: list[str] = []

                def collect_text(
                    item: Any,
                    parts: list[str],
                    *,
                    inside_table: bool = False,
                ) -> None:
                    item_tag = str(item.tag).rsplit("}", 1)[-1].lower()
                    current_inside_table = inside_table or item_tag in {"tbl", "table"}
                    if not current_inside_table and item.text:
                        parts.append(item.text)
                    for child in item:
                        collect_text(child, parts, inside_table=current_inside_table)
                        if not current_inside_table and child.tail:
                            parts.append(child.tail)

                collect_text(element, text_parts)
                text = normalize_text("".join(text_parts))
            else:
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
            reader = PdfReader(io.BytesIO(data), strict=False)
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
            ocr_used = False
            ocr_metadata: dict[str, object] | None = None
            if not blocks and len(reader.pages):
                if ocr_enabled():
                    try:
                        ocr_result = run_pdf_ocr(
                            data,
                            page_count=len(reader.pages),
                        )
                        blocks = ocr_result.blocks
                        ocr_used = True
                        ocr_metadata = ocr_result.metadata
                        warnings.append(
                            IRWarning(
                                code="OCR_DERIVED",
                                severity=WarningSeverity.WARN,
                                message=(
                                    "텍스트 레이어가 없는 PDF에서 오프라인 OCR로 텍스트를 "
                                    "추출했습니다. "
                                    "원문 대조와 검토자 확인이 필요합니다."
                                ),
                                details={
                                    "mean_confidence": round(ocr_result.mean_confidence, 6),
                                    "page_count": len(reader.pages),
                                },
                                recoverable=True,
                                review_policy="CONTROL_REVIEW",
                            )
                        )
                        if ocr_result.low_confidence_pages:
                            warnings.append(
                                IRWarning(
                                    code="OCR_LOW_CONFIDENCE",
                                    severity=WarningSeverity.ERROR,
                                    message=(
                                        "OCR 신뢰도가 낮은 페이지가 있어 자동 판정을 보류합니다."
                                    ),
                                    details={
                                        "pages": ocr_result.low_confidence_pages,
                                        "threshold": ocr_metadata.get("confidence_threshold", 0.75),
                                    },
                                    recoverable=True,
                                    review_policy="CONTROL_REVIEW",
                                )
                            )
                        if ocr_result.empty_pages:
                            warnings.append(
                                IRWarning(
                                    code="OCR_PAGE_EMPTY",
                                    severity=WarningSeverity.ERROR,
                                    message=(
                                        "OCR 결과가 비어 있는 페이지가 있어 원문 확인이 필요합니다."
                                    ),
                                    details={"pages": ocr_result.empty_pages},
                                    recoverable=True,
                                    review_policy="CONTROL_REVIEW",
                                )
                            )
                    except OcrError as exc:
                        warnings.append(
                            IRWarning(
                                code=exc.code,
                                severity=WarningSeverity.ERROR,
                                message=exc.message,
                                details=exc.details,
                                recoverable=True,
                                review_policy="CONTROL_REVIEW",
                            )
                        )
                        return ParseArtifact(
                            evidence_version_id=evidence_version_id,
                            detected_type="pdf",
                            state=ParseState.OCR_REQUIRED,
                            adapter_id=self.adapter_id,
                            adapter_version=self.adapter_version,
                            warnings=warnings,
                            error_code=exc.code,
                        )
                if not blocks:
                    warnings.append(
                        IRWarning(
                            code="OCR_REQUIRED",
                            severity=WarningSeverity.ERROR,
                            message=(
                                "텍스트 레이어가 없는 스캔 PDF입니다. "
                                "오프라인 OCR을 활성화한 뒤 다시 실행하세요."
                            ),
                            recoverable=False,
                            review_policy="CONTROL_REVIEW",
                        )
                    )
                    return ParseArtifact(
                        evidence_version_id=evidence_version_id,
                        detected_type="pdf",
                        state=ParseState.OCR_REQUIRED,
                        adapter_id=self.adapter_id,
                        adapter_version=self.adapter_version,
                        warnings=warnings,
                        error_code="OCR_REQUIRED",
                    )
            render_crosscheck = {
                "enabled": os.getenv("KSECPROOF_RENDER_CROSSCHECK_ENABLED", "0").casefold()
                in {"1", "true", "yes"},
                "checked": False,
            }
            if render_crosscheck["enabled"]:
                sampled_pages = _render_sample_pages(len(reader.pages))
                render_crosscheck["sampled_pages"] = sampled_pages
                try:
                    rendered = run_pdf_ocr(
                        data,
                        page_count=len(reader.pages),
                        page_numbers=sampled_pages,
                    )
                    comparison = compare_rendered_text(blocks, rendered.blocks)
                    render_crosscheck.update(checked=True, comparison=comparison)
                    if not comparison["matched"]:
                        warnings.append(
                            IRWarning(
                                code="RENDER_CROSSCHECK_DIVERGENCE",
                                severity=WarningSeverity.ERROR,
                                message=(
                                    "PDF 텍스트 추출과 페이지 이미지 OCR의 핵심 문구가 다릅니다."
                                ),
                                details=comparison,
                                recoverable=True,
                                review_policy="CONTROL_REVIEW",
                            )
                        )
                except OcrError as exc:
                    render_crosscheck.update(checked=False, error_code=exc.code)
                    warnings.append(
                        IRWarning(
                            code="RENDER_CROSSCHECK_UNAVAILABLE",
                            severity=WarningSeverity.ERROR,
                            message=(
                                "PDF 렌더 교차검증을 실행할 로컬 OCR 엔진을 확인할 수 없습니다."
                            ),
                            details={"error_code": exc.code, **exc.details},
                            recoverable=True,
                            review_policy="CONTROL_REVIEW",
                        )
                    )
            shadow_command = (
                None
                if ocr_used
                else (
                    os.getenv("KSECPROOF_KORDOC_PDF_SHADOW_COMMAND")
                    or os.getenv("KSECPROOF_PDF_SHADOW_COMMAND")
                )
            )
            shadow_info = (
                {"mode": "ocr", "selected": False, "checked": False, "reason": "ocr_derived"}
                if ocr_used
                else _run_shadow_check(
                    data=data,
                    file_name=file_name,
                    evidence_version_id=evidence_version_id,
                    blocks=blocks,
                    warnings=warnings,
                    command=shadow_command,
                    label="PDF",
                )
            )
            parser_id = f"{self.adapter_id}+tesseract-ocr" if ocr_used else self.adapter_id
            parser_version = (
                f"{self.adapter_version}+{OCR_ADAPTER_VERSION}"
                if ocr_used
                else self.adapter_version
            )
            ir = _make_ir(
                data=data,
                evidence_version_id=evidence_version_id,
                file_name=file_name,
                file_type="pdf",
                mime_type="application/pdf",
                parser=ParserInfo(
                    adapter_id=parser_id,
                    package_version=parser_version,
                    options_hash=canonical_hash(
                        {
                            "ocr": ocr_used,
                            "ocr_engine": (ocr_metadata or {}).get("engine_version"),
                            "ocr_language": (ocr_metadata or {}).get("language"),
                            "ocr_dpi": (ocr_metadata or {}).get("dpi"),
                            "ocr_psm": (ocr_metadata or {}).get("psm"),
                            "strict": False,
                            "shadow": shadow_info,
                            "render_crosscheck": render_crosscheck,
                        }
                    ),
                ),
                blocks=blocks,
                warnings=warnings,
                metadata={
                    "page_count": len(reader.pages),
                    "shadow": shadow_info,
                    "render_crosscheck": render_crosscheck,
                    **({"ocr": ocr_metadata} if ocr_metadata is not None else {}),
                },
            )
            return ParseArtifact(
                evidence_version_id=evidence_version_id,
                detected_type="pdf",
                state=ParseState.PARSED,
                adapter_id=parser_id,
                adapter_version=parser_version,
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


def _hwp_file_header(ole: OleFileIO) -> tuple[str, int]:
    if not ole.exists("FileHeader"):
        raise ValueError("FileHeader stream is missing")
    header = ole.openstream("FileHeader").read()
    if len(header) < 40 or not header.startswith(HWP_SIGNATURE):
        raise ValueError("not an HWP 5.x FileHeader")
    version = ".".join(str(value) for value in header[32:36][::-1])
    flags = struct.unpack_from("<I", header, 36)[0]
    return version, flags


def _inflate_hwp_stream(data: bytes, *, compressed: bool) -> bytes:
    if len(data) > HWP_MAX_STREAM_BYTES:
        raise ValueError("HWP stream exceeds the parser limit")
    if not compressed:
        return data
    decoder = zlib.decompressobj(wbits=-15)
    output = decoder.decompress(data, HWP_MAX_STREAM_BYTES + 1)
    if len(output) > HWP_MAX_STREAM_BYTES or decoder.unconsumed_tail:
        raise ValueError("HWP decompressed stream exceeds the parser limit")
    output += decoder.flush()
    if len(output) > HWP_MAX_STREAM_BYTES:
        raise ValueError("HWP decompressed stream exceeds the parser limit")
    return output


def _hwp_records(data: bytes):
    offset = 0
    while offset < len(data):
        # Regular OLE streams are sector-padded. A zero-only tail is padding,
        # not a valid HWP tag; stop without turning it into a false warning.
        if not any(data[offset:]):
            return
        if len(data) - offset < 4:
            raise ValueError("truncated HWP record header")
        header = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        tag = header & 0x3FF
        level = (header >> 10) & 0x3FF
        size = (header >> 20) & 0xFFF
        if size == 0xFFF:
            if len(data) - offset < 4:
                raise ValueError("truncated HWP extended record size")
            size = struct.unpack_from("<I", data, offset)[0]
            offset += 4
        end = offset + size
        if end > len(data):
            raise ValueError("HWP record payload exceeds the stream")
        yield tag, level, data[offset:end]
        offset = end


def _decode_hwp_text(data: bytes) -> tuple[str, bool, bool]:
    """Decode ParaText while skipping HWP control records.

    Returns ``(text, table_control_seen, malformed_control_seen)``.  Keeping
    control handling here makes rule extraction independent from presentation
    metadata such as paragraph shape and line segmentation.
    """
    output: list[str] = []
    table_control_seen = False
    malformed_control_seen = False
    offset = 0
    while offset + 1 < len(data):
        code = struct.unpack_from("<H", data, offset)[0]
        if code in HWP_CONTROL_RECORD_CODES:
            if code == 0x0B and offset + 6 <= len(data):
                table_control_seen |= data[offset + 2 : offset + 6][::-1] == b"tbl "
            if offset + HWP_CONTROL_RECORD_BYTES > len(data):
                malformed_control_seen = True
                offset += 2
                continue
            output.append(HWP_CONTROL_CHAR_MAP.get(code, ""))
            offset += HWP_CONTROL_RECORD_BYTES
            continue
        if code in HWP_CONTROL_CHAR_MAP:
            output.append(HWP_CONTROL_CHAR_MAP[code])
        elif code >= 0x20:
            output.append(chr(code))
        offset += 2
    if offset < len(data):
        malformed_control_seen = True
    return "".join(output), table_control_seen, malformed_control_seen


def _hwp_table_shape(payload: bytes) -> tuple[int, int] | None:
    if len(payload) < 8:
        return None
    rows, cols = struct.unpack_from("<HH", payload, 4)
    return max(0, rows), max(0, cols)


def _hwp_table_cell(payload: bytes) -> tuple[int, int, int, int] | None:
    # HWP 5.0 table cells store a width reference between the 6-byte list
    # header and the 26-byte cell attributes. Keep the shorter fixture layout
    # as a compatibility fallback for older synthetic/unit inputs.
    if len(payload) >= 34:
        col, row, col_span, row_span = struct.unpack_from("<HHHH", payload, 8)
        return row, col, max(1, row_span), max(1, col_span)
    if len(payload) >= 32:
        col, row, col_span, row_span = struct.unpack_from("<HHHH", payload, 6)
        return row, col, max(1, row_span), max(1, col_span)
    if len(payload) < 16:
        return None
    col, row, col_span, row_span = struct.unpack_from("<HHHH", payload, 8)
    return row, col, max(1, row_span), max(1, col_span)


def _parse_hwp_section(
    data: bytes,
    *,
    section_name: str,
    section_index: int,
    order_start: int,
) -> tuple[list[Block], list[IRWarning]]:
    blocks: list[Block] = []
    warnings: list[IRWarning] = []
    current_text: list[str] | None = None
    paragraph_index = -1
    unsupported_tags: set[int] = set()
    table_control_seen = False
    table_blocks: list[Block] = []
    table_context: dict[str, object] | None = None
    current_cell_key: tuple[int, int] | None = None
    known_tags = {
        HWPTAG_PARA_HEADER,
        HWPTAG_PARA_TEXT,
        HWPTAG_CTRL_HEADER,
        HWPTAG_LIST_HEADER,
        HWPTAG_TABLE,
    }

    def flush() -> None:
        nonlocal current_text
        if current_text is None:
            return
        text = normalize_text("".join(current_text))
        if text:
            if table_context is not None and current_cell_key is not None:
                cells = table_context["cells"]
                cell = cells.get(current_cell_key) if isinstance(cells, dict) else None
                if isinstance(cell, TableCell):
                    cell.raw_text = normalize_text(" ".join(filter(None, [cell.raw_text, text])))
                    cell.normalized_text = cell.raw_text
                else:
                    table_context["unresolved_cell"] = True
            else:
                order = order_start + len(blocks)
                blocks.append(
                    Block(
                        block_id=f"section-{section_index}-block-{order}",
                        kind="paragraph",
                        order=order,
                        raw_text=text,
                        normalized_text=text,
                        locator=Locator(
                            format="hwp",
                            source_path=section_name,
                            section_index=section_index,
                            paragraph_index=paragraph_index,
                            block_order=order,
                        ),
                        provenance=Provenance(
                            parser_id="native-hwp5-ole",
                            parser_version="0.1.0",
                            extraction_path=section_name,
                        ),
                    )
                )
        current_text = None

    def finish_table() -> None:
        nonlocal table_context, current_cell_key
        if table_context is None:
            return
        table_block = table_context["block"]
        cells = table_context["cells"]
        if isinstance(table_block, Block) and isinstance(cells, dict):
            ordered_cells = [cells[key] for key in sorted(cells)]
            ordered_cells = [cell for cell in ordered_cells if isinstance(cell, TableCell)]
            table_block.table = TableData(
                rows=int(table_context["rows"]),
                cols=int(table_context["cols"]),
                cells=ordered_cells,
            )
            table_block.raw_text = "\n".join(cell.raw_text for cell in ordered_cells)
            table_block.normalized_text = "\n".join(cell.normalized_text for cell in ordered_cells)
            if not ordered_cells or table_context.get("unresolved_cell"):
                warnings.append(
                    IRWarning(
                        code="HWP_TABLE_STRUCTURE_UNRESOLVED",
                        severity=WarningSeverity.ERROR,
                        message="HWP 표의 행·셀 구조를 완전히 해석하지 못했습니다.",
                        locator=table_block.locator,
                        recoverable=False,
                        review_policy="CONTROL_REVIEW",
                    )
                )
        table_context = None
        current_cell_key = None

    for tag, level, payload in _hwp_records(data):
        if table_context is not None and level < int(table_context["level"]):
            flush()
            finish_table()
        if tag == HWPTAG_PARA_HEADER:
            flush()
            paragraph_index += 1
            current_text = []
        elif tag == HWPTAG_PARA_TEXT:
            if current_text is None:
                paragraph_index += 1
                current_text = []
                warnings.append(
                    IRWarning(
                        code="HWP_PARA_HEADER_MISSING",
                        severity=WarningSeverity.WARN,
                        message="문단 텍스트 앞에 문단 헤더가 없어 구조화가 제한됩니다.",
                        locator=Locator(
                            format="hwp", source_path=section_name, section_index=section_index
                        ),
                        recoverable=True,
                        review_policy="CONTROL_REVIEW",
                    )
                )
            text, saw_table_control, malformed_control = _decode_hwp_text(payload)
            table_control_seen |= saw_table_control
            if malformed_control:
                warnings.append(
                    IRWarning(
                        code="HWP_TEXT_CONTROL_TRUNCATED",
                        severity=WarningSeverity.ERROR,
                        message="HWP 문단 텍스트의 제어문자 레코드가 잘려 있습니다.",
                        locator=Locator(
                            format="hwp", source_path=section_name, section_index=section_index
                        ),
                        recoverable=False,
                        review_policy="RUN_BLOCK",
                    )
                )
            current_text.append(text)
        elif tag == HWPTAG_TABLE:
            flush()
            finish_table()
            shape = _hwp_table_shape(payload)
            if shape is None:
                table_context = {
                    "level": level,
                    "rows": 0,
                    "cols": 0,
                    "cells": {},
                    "unresolved_cell": True,
                }
                warnings.append(
                    IRWarning(
                        code="HWP_TABLE_STRUCTURE_UNRESOLVED",
                        severity=WarningSeverity.ERROR,
                        message="HWP 표 레코드가 잘려 있어 표 구조를 읽을 수 없습니다.",
                        locator=Locator(
                            format="hwp", source_path=section_name, section_index=section_index
                        ),
                        recoverable=False,
                        review_policy="CONTROL_REVIEW",
                    )
                )
                continue
            rows, cols = shape
            order = order_start + len(blocks)
            table_block = Block(
                block_id=f"section-{section_index}-block-{order}",
                kind="table",
                order=order,
                locator=Locator(
                    format="hwp",
                    source_path=section_name,
                    section_index=section_index,
                    block_order=order,
                    table={"table_index": len(table_blocks)},
                ),
                provenance=Provenance(
                    parser_id="native-hwp5-ole",
                    parser_version="0.1.0",
                    extraction_path=section_name,
                ),
                table=TableData(rows=rows, cols=cols),
            )
            blocks.append(table_block)
            table_blocks.append(table_block)
            table_context = {
                "level": level,
                "rows": rows,
                "cols": cols,
                "cells": {},
                "block": table_block,
            }
            current_cell_key = None
            table_control_seen = True
        elif tag == HWPTAG_LIST_HEADER and table_context is not None:
            flush()
            cell_shape = _hwp_table_cell(payload)
            if cell_shape is None:
                table_context["unresolved_cell"] = True
                current_cell_key = None
                continue
            row, col, row_span, col_span = cell_shape
            current_cell_key = (row, col)
            cells = table_context["cells"]
            if isinstance(cells, dict) and current_cell_key not in cells:
                cells[current_cell_key] = TableCell(
                    cell_id=(
                        f"section-{section_index}-table-{len(table_blocks) - 1}-cell-{row}-{col}"
                    ),
                    row=row,
                    col=col,
                    row_span=row_span,
                    col_span=col_span,
                    is_header=row == 0,
                )
        elif b"tbl " in payload:
            table_control_seen = True
        elif tag not in known_tags:
            unsupported_tags.add(tag)

    flush()
    finish_table()
    if unsupported_tags:
        warnings.append(
            IRWarning(
                code="HWP_UNSUPPORTED_RECORD",
                severity=WarningSeverity.WARN,
                message=(
                    "HWP 본문에 지원하지 않는 레코드가 있어 텍스트 중심으로 추출했습니다: "
                    + ", ".join(f"0x{tag:03x}" for tag in sorted(unsupported_tags)[:20])
                ),
                locator=Locator(
                    format="hwp", source_path=section_name, section_index=section_index
                ),
                recoverable=True,
                review_policy="CONTROL_REVIEW",
            )
        )
    if table_control_seen and not table_blocks:
        warnings.append(
            IRWarning(
                code="HWP_TABLE_STRUCTURE_UNRESOLVED",
                severity=WarningSeverity.WARN,
                message=(
                    "HWP 표의 행·셀 구조는 텍스트 추출만 수행했으므로 "
                    "표 근거를 수동 확인해야 합니다."
                ),
                locator=Locator(
                    format="hwp", source_path=section_name, section_index=section_index
                ),
                recoverable=True,
                review_policy="CONTROL_REVIEW",
            )
        )
    return blocks, warnings


class HwpAdapter:
    adapter_id = "native-hwp5-ole"
    adapter_version = "0.1.0"

    def supports(self, file_type: str) -> bool:
        return file_type == "hwp"

    def parse(self, data: bytes, *, evidence_version_id: UUID, file_name: str) -> ParseArtifact:
        ole: OleFileIO | None = None
        try:
            ole = OleFileIO(io.BytesIO(data), write_mode=False)
            version, flags = _hwp_file_header(ole)
            if flags & HWP_FLAG_PASSWORD:
                return ParseArtifact(
                    evidence_version_id=evidence_version_id,
                    detected_type="hwp",
                    state=ParseState.PASSWORD_REQUIRED,
                    adapter_id=self.adapter_id,
                    adapter_version=self.adapter_version,
                    error_code="PASSWORD_REQUIRED",
                )
            if flags & HWP_FLAG_DRM:
                return ParseArtifact(
                    evidence_version_id=evidence_version_id,
                    detected_type="hwp",
                    state=ParseState.DRM_BLOCKED,
                    adapter_id=self.adapter_id,
                    adapter_version=self.adapter_version,
                    error_code="DRM_BLOCKED",
                )
            section_names = [
                "/".join(path)
                for path in ole.listdir(streams=True, storages=False)
                if len(path) == 2 and path[0] == "BodyText" and path[1].startswith("Section")
            ]
            section_names.sort(key=_section_sort_key)
            if not section_names:
                return self._failed(
                    evidence_version_id, "INVALID_HWP", "HWP 본문 Section 스트림이 없습니다."
                )
            blocks: list[Block] = []
            warnings: list[IRWarning] = []
            for section_index, section_name in enumerate(section_names):
                raw = ole.openstream(section_name.split("/")).read()
                section_data = _inflate_hwp_stream(
                    raw, compressed=bool(flags & HWP_FLAG_COMPRESSED)
                )
                section_blocks, section_warnings = _parse_hwp_section(
                    section_data,
                    section_name=section_name,
                    section_index=section_index,
                    order_start=len(blocks),
                )
                blocks.extend(section_blocks)
                warnings.extend(section_warnings)
            if not blocks:
                warnings.append(
                    IRWarning(
                        code="PARTIAL_PARSE",
                        severity=WarningSeverity.ERROR,
                        message="HWP 본문에서 텍스트 문단을 찾지 못했습니다.",
                        recoverable=False,
                        review_policy="CONTROL_REVIEW",
                    )
                )
            shadow_command = os.getenv("KSECPROOF_RHWP_SHADOW_COMMAND") or os.getenv(
                "KSECPROOF_RHWP_COMMAND"
            )
            shadow_info = _run_shadow_check(
                data=data,
                file_name=file_name,
                evidence_version_id=evidence_version_id,
                blocks=blocks,
                warnings=warnings,
                command=shadow_command,
                label="HWP",
            )
            ir = _make_ir(
                data=data,
                evidence_version_id=evidence_version_id,
                file_name=file_name,
                file_type="hwp",
                mime_type="application/x-hwp",
                parser=ParserInfo(
                    adapter_id=self.adapter_id,
                    package_version=self.adapter_version,
                    options_hash=canonical_hash(
                        {"ole2": True, "raw_deflate": bool(flags & HWP_FLAG_COMPRESSED)}
                    ),
                ),
                blocks=blocks,
                warnings=warnings,
                metadata={
                    "hwp_version": version,
                    "compressed": bool(flags & HWP_FLAG_COMPRESSED),
                    "section_count": len(section_names),
                    "shadow": shadow_info,
                },
            )
            return ParseArtifact(
                evidence_version_id=evidence_version_id,
                detected_type="hwp",
                state=ParseState.PARSED,
                adapter_id=self.adapter_id,
                adapter_version=self.adapter_version,
                warnings=warnings,
                ir=ir,
            )
        except (OSError, ValueError, zlib.error):
            return self._failed(
                evidence_version_id,
                "HWP_PARSE_FAILED",
                "HWP 5.x 파일을 안전하게 파싱하지 못했습니다.",
            )
        finally:
            if ole is not None:
                ole.close()

    @staticmethod
    def _failed(evidence_version_id: UUID, code: str, message: str) -> ParseArtifact:
        return ParseArtifact(
            evidence_version_id=evidence_version_id,
            detected_type="hwp",
            state=ParseState.FAILED,
            adapter_id="native-hwp5-ole",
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


def _run_shadow_parser(
    data: bytes,
    file_name: str,
    *,
    evidence_version_id: UUID | None = None,
    command: str | None = None,
) -> DocumentIR:
    command = command or os.getenv("KSECPROOF_RHWP_SHADOW_COMMAND")
    if not command:
        raise RuntimeError("shadow parser command is not configured")
    with tempfile.TemporaryDirectory(prefix="ksecproof-shadow-") as directory:
        input_path = Path(directory) / Path(file_name).name
        input_path.write_bytes(data)
        allowed_environment = {
            "PATH",
            "KSECPROOF_SHADOW_EVIDENCE_VERSION_ID",
            "KSECPROOF_RHWP_UPSTREAM_COMMIT",
            "KSECPROOF_RHWP_ARTIFACT_SHA256",
            "KSECPROOF_KORDOC_PACKAGE",
            "KSECPROOF_KORDOC_UPSTREAM_COMMIT",
            "KSECPROOF_KORDOC_ARTIFACT_SHA256",
            "KSECPROOF_SHADOW_LD_PRELOAD",
        }
        environment = {
            key: value for key, value in os.environ.items() if key in allowed_environment
        }
        if evidence_version_id:
            environment["KSECPROOF_SHADOW_EVIDENCE_VERSION_ID"] = str(evidence_version_id)
        # Some pinned Linux rhwp wheels require an administrator-selected
        # libfreetype preload. Never inherit the host LD_PRELOAD wholesale.
        preload = os.getenv("KSECPROOF_SHADOW_LD_PRELOAD", "").strip()
        if preload:
            environment["LD_PRELOAD"] = preload
        result = subprocess.run(
            shlex.split(command) + [str(input_path)],
            capture_output=True,
            check=False,
            timeout=120,
            cwd=directory,
            env=environment,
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
