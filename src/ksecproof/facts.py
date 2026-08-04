"""Deterministic, provenance-preserving Fact extraction."""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import date

from pydantic import BaseModel, ConfigDict, model_validator

from .domain import DocumentIR, ExtractedFact

DATE_PATTERN = re.compile(
    r"(?P<year>20\d{2})\s*[.\-/년]\s*(?P<month>\d{1,2})\s*[.\-/월]\s*(?P<day>\d{1,2})\s*일?"
)
VERSION_PATTERN = re.compile(
    r"(?:버전|version|ver\.?|v)\s*[:.]?\s*(?P<version>\d+(?:\.\d+){0,3})", re.I
)
PERIOD_PATTERN = re.compile(
    r"(?:평가기간|대상기간|적용기간)\s*[:：]?\s*"
    r"(20\d{2}\s*[.\-/]\s*\d{1,2}\s*[.\-/]\s*\d{1,2})\s*[~\-]\s*"
    r"(20\d{2}\s*[.\-/]\s*\d{1,2}\s*[.\-/]\s*\d{1,2})"
)


class DocumentFacts(BaseModel):
    model_config = ConfigDict(extra="forbid")
    evidence_version_id: str
    document_ir_hash: str
    facts: list[ExtractedFact]

    @model_validator(mode="after")
    def hashes_match_document_ir(self) -> DocumentFacts:
        if any(fact.document_ir_hash != self.document_ir_hash for fact in self.facts):
            raise ValueError("every fact must reference the enclosing DocumentIR hash")
        return self

    def values(self, fact_type: str) -> list[ExtractedFact]:
        return [fact for fact in self.facts if fact.fact_type == fact_type]

    def first(self, fact_type: str) -> ExtractedFact | None:
        return next(iter(self.values(fact_type)), None)


def _date(value: str) -> date | None:
    match = DATE_PATTERN.search(value)
    if not match:
        return None
    try:
        return date(int(match["year"]), int(match["month"]), int(match["day"]))
    except ValueError:
        return None


def _fact(
    ir: DocumentIR,
    fact_type: str,
    raw: str,
    normalized: object,
    value_type: str,
    block_id: str,
    confidence: float = 1.0,
    ambiguity: list[str] | None = None,
) -> ExtractedFact:
    return ExtractedFact(
        document_ir_hash=ir.canonical_hash,
        fact_type=fact_type,
        raw_value=raw,
        normalized_value=normalized,
        value_type=value_type,  # type: ignore[arg-type]
        source_span_ids=[block_id],
        confidence=confidence,
        ambiguity_codes=ambiguity or [],
    )


def _iter_matches(
    ir: DocumentIR, pattern: re.Pattern[str]
) -> Iterable[tuple[str, str, re.Match[str]]]:
    for block in sorted(ir.blocks, key=lambda item: item.order):
        for match in pattern.finditer(block.raw_text):
            yield block.block_id, block.raw_text, match


def extract_facts(ir: DocumentIR) -> DocumentFacts:
    facts: list[ExtractedFact] = []
    blocks = sorted(
        (block for block in ir.blocks if block.raw_text.strip()), key=lambda item: item.order
    )
    first = blocks[0] if blocks else None
    title = next((block for block in blocks if block.kind == "heading"), first)
    if title and title.raw_text.strip():
        facts.append(
            _fact(
                ir,
                "title",
                title.raw_text.strip(),
                title.raw_text.strip(),
                "string",
                title.block_id,
            )
        )
    for block in blocks:
        type_match = re.search(r"(?:문서\s*유형|유형)\s*[:：]\s*([^\n|]+)", block.raw_text, re.I)
        if type_match:
            facts.append(
                _fact(
                    ir,
                    "document_type",
                    type_match.group(1).strip(),
                    type_match.group(1).strip(),
                    "string",
                    block.block_id,
                )
            )
    if not any(fact.fact_type == "document_type" for fact in facts) and title:
        lowered = title.raw_text.lower()
        inferred = (
            "policy" if any(word in lowered for word in ("정책", "지침", "policy")) else "unknown"
        )
        facts.append(
            _fact(
                ir, "document_type", inferred, inferred, "string", title.block_id, confidence=0.55
            )
        )

    period_spans = {
        (block.block_id, period_match.span())
        for block in blocks
        for period_match in PERIOD_PATTERN.finditer(block.raw_text)
    }
    for block_id, text, match in _iter_matches(ir, DATE_PATTERN):
        if any(
            period_block_id == block_id
            and period_start <= match.start()
            and match.end() <= period_end
            for period_block_id, (period_start, period_end) in period_spans
        ):
            continue
        parsed = _date(match.group(0))
        if parsed is None:
            continue
        prefix = text[max(0, match.start() - 30) : match.start()]
        if re.search(r"시행일|적용일|발효일", prefix):
            fact_type = "effective_date"
        elif re.search(r"승인일|결재일", prefix):
            fact_type = "approval_date"
        elif re.search(r"점검일|수행일|검토일|실행일", prefix):
            fact_type = "inspection_date"
        elif re.search(r"평가기간|대상기간|기간", prefix):
            fact_type = "period_start"
        else:
            fact_type = "date_candidate"
        facts.append(_fact(ir, fact_type, match.group(0), parsed.isoformat(), "date", block_id))

    for block in blocks:
        period_match = PERIOD_PATTERN.search(block.raw_text)
        if period_match:
            start_value = _date(period_match.group(1))
            end_value = _date(period_match.group(2))
            if start_value and end_value:
                facts.append(
                    _fact(
                        ir,
                        "period_start",
                        period_match.group(1),
                        start_value.isoformat(),
                        "date",
                        block.block_id,
                    )
                )
                facts.append(
                    _fact(
                        ir,
                        "period_end",
                        period_match.group(2),
                        end_value.isoformat(),
                        "date",
                        block.block_id,
                    )
                )
        for match in VERSION_PATTERN.finditer(block.raw_text):
            facts.append(
                _fact(
                    ir,
                    "document_version",
                    match.group(0),
                    match["version"],
                    "string",
                    block.block_id,
                )
            )
            if block.order <= 2 or re.search(r"표지|cover", block.raw_text, re.I):
                facts.append(
                    _fact(
                        ir,
                        "cover_version",
                        match.group(0),
                        match["version"],
                        "string",
                        block.block_id,
                    )
                )
            if re.search(r"개정|revision|변경이력", block.raw_text, re.I):
                facts.append(
                    _fact(
                        ir,
                        "revision_version",
                        match.group(0),
                        match["version"],
                        "string",
                        block.block_id,
                    )
                )

        if re.search(
            r"승인\s*(완료|됨|자)|결재\s*(완료|됨)|approved", block.raw_text, re.I
        ) and not re.search(r"미승인|승인\s*전|draft", block.raw_text, re.I):
            facts.append(
                _fact(
                    ir,
                    "approval_state",
                    block.raw_text,
                    "APPROVED_EXPLICIT",
                    "enum",
                    block.block_id,
                )
            )
        elif re.search(r"미승인|승인\s*전|초안|draft|검토중", block.raw_text, re.I):
            facts.append(
                _fact(
                    ir,
                    "approval_state",
                    block.raw_text,
                    "UNAPPROVED_EXPLICIT",
                    "enum",
                    block.block_id,
                )
            )
        if re.search(r"수행\s*결과|점검\s*결과|실행\s*결과|결과\s*보고", block.raw_text):
            facts.append(
                _fact(ir, "execution_present", block.raw_text, True, "boolean", block.block_id)
            )
        frequency = re.search(
            r"매일|매주|매월|월\s*\d+회|분기|반기|연\s*\d*회|연간", block.raw_text
        )
        if frequency:
            facts.append(
                _fact(
                    ir,
                    "inspection_frequency",
                    frequency.group(0),
                    frequency.group(0),
                    "string",
                    block.block_id,
                )
            )

    # A conflict is preserved; the rule engine must not pick a date/version silently.
    for fact_type in ("effective_date", "document_version", "approval_state"):
        values = {str(fact.normalized_value) for fact in facts if fact.fact_type == fact_type}
        if len(values) > 1:
            for fact in facts:
                if fact.fact_type == fact_type:
                    fact.ambiguity_codes.append("FACT_CONFLICT")

    return DocumentFacts(
        evidence_version_id=str(ir.evidence_version_id),
        document_ir_hash=ir.canonical_hash,
        facts=facts,
    )
