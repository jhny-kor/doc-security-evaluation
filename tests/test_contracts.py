from __future__ import annotations

from uuid import uuid4

from ksecproof.domain import ParseState
from ksecproof.parsers import ParserRegistry
from scripts.generate_benchmark_corpus import _hwpx_bytes

from .helpers import hwpx_bytes


def test_document_ir_is_deterministic_and_has_locators() -> None:
    data = hwpx_bytes("정보보호 정책", "시행일: 2025.01.01", include_table=True)
    evidence_version_id = uuid4()
    registry = ParserRegistry()
    first = registry.parse(data, evidence_version_id=evidence_version_id, file_name="policy.hwpx")
    second = registry.parse(data, evidence_version_id=evidence_version_id, file_name="policy.hwpx")
    assert first.state == ParseState.PARSED
    assert first.ir is not None and second.ir is not None
    assert first.ir.canonical_hash == second.ir.canonical_hash
    assert any(block.kind == "table" for block in first.ir.blocks)
    assert all(block.locator.source_path for block in first.ir.blocks)


def test_hwpx_table_anchor_is_not_emitted_as_duplicate_paragraph() -> None:
    artifact = ParserRegistry().parse(
        _hwpx_bytes(0), evidence_version_id=uuid4(), file_name="fixture.hwpx"
    )

    assert artifact.ir is not None
    assert [
        block.normalized_text
        for block in artifact.ir.blocks
        if block.kind == "paragraph"
    ] == ["DOC-00 SECURITY-00"]
