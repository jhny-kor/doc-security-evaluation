from __future__ import annotations

import json
from pathlib import Path
from uuid import uuid4

from ksecproof.domain import ParseState
from ksecproof.facts import DocumentFacts, extract_facts
from ksecproof.parsers import ParserRegistry
from ksecproof.schema_validation import validate_schema
from scripts.generate_benchmark_corpus import _hwpx_bytes

from .helpers import hwpx_bytes


def test_pilot_metrics_schema_declares_release_sections() -> None:
    schema = json.loads(
        Path(__file__)
        .resolve()
        .parents[1]
        .joinpath("schemas/pilot-metrics-v1.schema.json")
        .read_text(encoding="utf-8")
    )
    assert schema["$id"].endswith("pilot-metrics-v1.json")
    assert set(schema["required"]) == {
        "schema",
        "records",
        "inter_rater",
        "verdict",
        "evidence_link",
        "missing_evidence",
        "operations",
        "parser",
        "security",
    }


def test_api_error_schema_declares_safe_error_fields() -> None:
    schema = json.loads(
        Path(__file__)
        .resolve()
        .parents[1]
        .joinpath("schemas/api-error-v1.schema.json")
        .read_text(encoding="utf-8")
    )
    assert schema["$id"].endswith("api-error-v1.json")
    assert set(schema["properties"]["error"]["required"]) == {
        "code",
        "message",
        "retryable",
        "correlation_id",
        "details",
    }


def test_bundled_criteria_packs_pass_runtime_json_schema() -> None:
    root = Path(__file__).resolve().parents[1]
    for path in sorted((root / "criteria-packs").glob("*/manifest.json")):
        validate_schema(
            "criteria-pack-v1.schema.json", json.loads(path.read_text(encoding="utf-8"))
        )


def test_extracted_facts_pass_runtime_json_schema() -> None:
    artifact = ParserRegistry().parse(
        hwpx_bytes("접근권한 정책", "시행일: 2025.01.01"),
        evidence_version_id=uuid4(),
        file_name="policy.hwpx",
    )
    assert artifact.ir is not None

    extracted = extract_facts(artifact.ir)

    validate_schema("extracted-facts-v1.schema.json", extracted.model_dump(mode="json"))


def test_extracted_facts_reject_mixed_document_ir_hashes() -> None:
    artifact = ParserRegistry().parse(
        hwpx_bytes("문서 제목"), evidence_version_id=uuid4(), file_name="policy.hwpx"
    )
    assert artifact.ir is not None
    extracted = extract_facts(artifact.ir)
    extracted.facts[0].document_ir_hash = "f" * 64

    try:
        DocumentFacts.model_validate(extracted.model_dump(mode="json"))
    except ValueError as exc:
        assert "DocumentIR hash" in str(exc)
    else:
        raise AssertionError("mixed DocumentIR hashes must be rejected")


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
