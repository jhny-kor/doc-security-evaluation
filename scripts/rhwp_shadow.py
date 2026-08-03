#!/usr/bin/env python3
"""Convert rhwp-python 0.8.x output into the K-SecProof DocumentIR contract.

This is an optional, pinned sidecar command.  It writes only DocumentIR JSON to
stdout so the application can run it without a shell and compare critical text
with the native adapter.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import rhwp

from ksecproof.canonical import canonical_hash
from ksecproof.domain import (
    Block,
    IRWarning,
    Locator,
    ParserInfo,
    Provenance,
    TableCell,
    TableData,
    WarningSeverity,
)
from ksecproof.parsers import _make_ir, normalize_text
from ksecproof.safety import detect_bytes


def _value(item: Any, name: str, default: Any = None) -> Any:
    if isinstance(item, dict):
        return item.get(name, default)
    return getattr(item, name, default)


def _block_text(item: Any) -> str:
    value = _value(item, "text", "")
    if value:
        return normalize_text(str(value))
    nested = _value(item, "blocks", []) or []
    parts = [_block_text(child) for child in nested]
    return normalize_text(" ".join(part for part in parts if part))


def _provenance(item: Any) -> tuple[int, int, int | None, int | None]:
    source = _value(item, "prov", {}) or {}
    section = max(0, int(_value(source, "section_idx", 0) or 0))
    paragraph = max(0, int(_value(source, "para_idx", 0) or 0))
    start = _value(source, "char_start")
    end = _value(source, "char_end")
    return (
        section,
        paragraph,
        max(0, int(start)) if start is not None else None,
        max(0, int(end)) if end is not None else None,
    )


def _package_version() -> str:
    value = getattr(rhwp, "version", "unknown")
    return str(value() if callable(value) else value)


def _locator(
    item: Any,
    *,
    file_type: str,
    order: int,
    table_index: int | None = None,
) -> Locator:
    section, paragraph, start, end = _provenance(item)
    source_path = (
        f"Contents/section{section}.xml" if file_type == "hwpx" else f"BodyText/Section{section}"
    )
    return Locator(
        format=file_type,
        source_path=source_path,
        section_index=section,
        paragraph_index=paragraph,
        block_order=order,
        char_range=(
            {"start": start, "end": end}
            if start is not None and end is not None and end >= start
            else None
        ),
        table={"table_index": table_index} if table_index is not None else None,
    )


def _table_block(
    source: Any,
    *,
    file_type: str,
    order: int,
    table_index: int,
    parser_version: str,
) -> Block:
    table = source
    rows = max(0, int(_value(table, "rows", 0) or 0))
    cols = max(0, int(_value(table, "cols", 0) or 0))
    cells: list[TableCell] = []
    raw_cells = _value(table, "cells", []) or []
    for row_index, row in enumerate(raw_cells):
        row_cells = row if isinstance(row, list) else [row]
        for col_index, cell in enumerate(row_cells):
            if cell is None:
                continue
            text = _block_text(cell)
            role = str(_value(cell, "role", "data"))
            raw_row = _value(cell, "row")
            raw_col = _value(cell, "col")
            cell_row = max(0, int(raw_row if raw_row is not None else row_index))
            cell_col = max(0, int(raw_col if raw_col is not None else col_index))
            cells.append(
                TableCell(
                    cell_id=f"rhwp-{order}-cell-{cell_row}-{cell_col}",
                    row=cell_row,
                    col=cell_col,
                    row_span=max(1, int(_value(cell, "row_span", 1) or 1)),
                    col_span=max(1, int(_value(cell, "col_span", 1) or 1)),
                    raw_text=text,
                    normalized_text=text,
                    is_header=role in {"column_header", "row_header"},
                )
            )
    text = "\n".join(cell.raw_text for cell in cells)
    block = Block(
        block_id=f"rhwp-block-{order}",
        kind="table",
        order=order,
        raw_text=text,
        normalized_text=normalize_text(text),
        locator=_locator(
            source,
            file_type=file_type,
            order=order,
            table_index=table_index,
        ),
        provenance=Provenance(
            parser_id="rhwp-shadow",
            parser_version=parser_version,
            extraction_path=f"body[{order}].table",
        ),
        table=TableData(rows=rows, cols=cols, cells=cells),
    )
    return block


def build_ir(path: Path) -> Any:
    data = path.read_bytes()
    detected = detect_bytes(data)
    file_type = str(detected.file_type)
    if file_type not in {"hwp", "hwpx"}:
        raise ValueError(f"rhwp shadow only supports HWP/HWPX, got {file_type}")
    evidence_id = UUID(os.getenv("KSECPROOF_SHADOW_EVIDENCE_VERSION_ID", str(uuid4())))
    parser_version = _package_version()
    upstream_commit = os.getenv("KSECPROOF_RHWP_UPSTREAM_COMMIT")
    artifact_sha256 = os.getenv("KSECPROOF_RHWP_ARTIFACT_SHA256")
    document = rhwp.parse(str(path)).to_ir()
    top_level = list(document.iter_blocks(scope="body", recurse=False))
    blocks: list[Block] = []
    warnings: list[IRWarning] = []
    table_index = 0
    supported = {"paragraph": "paragraph", "list_item": "list"}
    for order, source in enumerate(top_level):
        kind = str(_value(source, "kind", "unknown"))
        if kind == "table":
            blocks.append(
                _table_block(
                    source,
                    file_type=file_type,
                    order=order,
                    table_index=table_index,
                    parser_version=parser_version,
                )
            )
            table_index += 1
            continue
        if kind in supported:
            text = _block_text(source)
            if not text:
                continue
            locator = _locator(source, file_type=file_type, order=order)
            blocks.append(
                Block(
                    block_id=f"rhwp-block-{order}",
                    kind=supported[kind],  # type: ignore[arg-type]
                    order=order,
                    raw_text=text,
                    normalized_text=text,
                    locator=locator,
                    provenance=Provenance(
                        parser_id="rhwp-shadow",
                        parser_version=parser_version,
                        extraction_path=f"body[{order}]",
                    ),
                )
            )
            continue
        warnings.append(
            IRWarning(
                code="SHADOW_UNSUPPORTED_BLOCK",
                severity=WarningSeverity.ERROR,
                message=f"rhwp shadow parser가 지원하지 않는 블록을 반환했습니다: {kind}",
                locator=_locator(source, file_type=file_type, order=order),
                recoverable=False,
                review_policy="CONTROL_REVIEW",
            )
        )
    if not blocks:
        warnings.append(
            IRWarning(
                code="SHADOW_EMPTY_DOCUMENT",
                severity=WarningSeverity.ERROR,
                message="rhwp shadow parser가 본문 블록을 반환하지 않았습니다.",
                recoverable=False,
                review_policy="CONTROL_REVIEW",
            )
        )
    return _make_ir(
        data=data,
        evidence_version_id=evidence_id,
        file_name=path.name,
        file_type=file_type,
        mime_type="application/hwp+zip" if file_type == "hwpx" else "application/x-hwp",
        parser=ParserInfo(
            adapter_id="rhwp-shadow",
            package_version=parser_version,
            upstream_commit=upstream_commit,
            artifact_sha256=artifact_sha256,
            options_hash=canonical_hash({"source_schema": "HwpDocument-1.1", "recursive": False}),
        ),
        blocks=blocks,
        warnings=warnings,
        metadata={"shadow_source": "rhwp-python", "section_count": len(document.sections)},
    )


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: rhwp_shadow.py INPUT", file=sys.stderr)
        return 2
    try:
        print(build_ir(Path(sys.argv[1])).model_dump_json())
    except Exception as exc:  # the parent process records only a structured parser warning
        print(f"rhwp shadow parser failed: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
