"""Closed-set deterministic rule catalog and assessment aggregation."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import date
from time import monotonic
from uuid import UUID

from .canonical import canonical_hash
from .domain import (
    Applicability,
    AssessmentPeriod,
    ControlAssessment,
    EvidenceLink,
    EvidenceVersion,
    ExtractedFact,
    Finding,
    FindingType,
    ParseArtifact,
    ParseState,
    ReviewState,
    RuleResult,
    Verdict,
    WarningSeverity,
)
from .facts import DocumentFacts


@dataclass(frozen=True)
class RuleContext:
    run_id: UUID
    assessment_period: AssessmentPeriod
    evidence_versions: list[EvidenceVersion]
    artifacts: dict[UUID, ParseArtifact]
    facts: dict[UUID, DocumentFacts]


RuleFunction = Callable[[RuleContext], RuleResult]
OperatorFunction = Callable[[RuleContext, str, Mapping[str, object]], RuleResult]


def _facts(context: RuleContext) -> list[ExtractedFact]:
    return [fact for bundle in context.facts.values() for fact in bundle.facts]


def _first(context: RuleContext, fact_type: str) -> ExtractedFact | None:
    return next((fact for fact in _facts(context) if fact.fact_type == fact_type), None)


def _has_fact_conflict(candidates: list[ExtractedFact]) -> bool:
    values = {str(item.normalized_value) for item in candidates}
    return len(values) > 1 or any("FACT_CONFLICT" in item.ambiguity_codes for item in candidates)


def _link(context: RuleContext, fact: ExtractedFact, control_id: str) -> EvidenceLink | None:
    # The fact carries a block id; resolve it against the original IR artifact.
    for version_id, bundle in context.facts.items():
        if not any(item.fact_id == fact.fact_id for item in bundle.facts):
            continue
        artifact = context.artifacts.get(version_id)
        if not artifact or not artifact.ir or artifact.ir.canonical_hash != fact.document_ir_hash:
            continue
        for span in fact.source_span_ids:
            block = next((item for item in artifact.ir.blocks if item.block_id == span), None)
            if block and block.locator.points_to_source():
                return EvidenceLink(
                    control_id=control_id,
                    evidence_version_id=version_id,
                    locator=block.locator.model_copy(deep=True),
                    quote=block.raw_text[:500],
                )
    return None


def _result(
    context: RuleContext,
    rule_id: str,
    status: str,
    requirement_status: str,
    message: str,
    *,
    finding_type: FindingType | None = None,
    fact: ExtractedFact | None = None,
    confidence_basis: str = "DETERMINISTIC",
    severity: str = "MEDIUM",
    source_span_ids: list[str] | None = None,
    rule_version: str = "1.0.0",
) -> RuleResult:
    started = monotonic()
    fact_ids = [fact.fact_id] if fact else []
    source_spans = fact.source_span_ids if fact else list(source_span_ids or [])
    finding = None
    if finding_type:
        finding = Finding(
            finding_type=finding_type,
            severity=severity,  # type: ignore[arg-type]
            message=message,
            rule_id=rule_id,
            source_fact_ids=fact_ids,
            source_span_ids=source_spans,
            requirement_status=requirement_status,  # type: ignore[arg-type]
        )
    return RuleResult(
        rule_id=rule_id,
        rule_version=rule_version,
        status=status,  # type: ignore[arg-type]
        requirement_status=requirement_status,  # type: ignore[arg-type]
        finding=finding,
        source_fact_ids=fact_ids,
        source_span_ids=source_spans,
        message=message,
        confidence_basis=confidence_basis,  # type: ignore[arg-type]
        execution_ms=max(0, int((monotonic() - started) * 1000)),
    )


def _attach_trace(
    context: RuleContext,
    result: RuleResult,
    *,
    operator: str,
) -> RuleResult:
    facts = sorted(
        (
            fact.model_dump(mode="json", exclude={"fact_id"})
            for bundle in context.facts.values()
            for fact in bundle.facts
        ),
        key=lambda item: (
            str(item.get("document_ir_hash", "")),
            str(item.get("fact_type", "")),
            str(item.get("raw_value", "")),
        ),
    )
    artifacts = sorted(
        (
            {
                "evidence_version_id": str(version_id),
                "state": artifact.state.value,
                "adapter_id": artifact.adapter_id,
                "adapter_version": artifact.adapter_version,
                "canonical_hash": artifact.ir.canonical_hash if artifact.ir else None,
                "warning_codes": sorted(item.code for item in artifact.warnings),
            }
            for version_id, artifact in context.artifacts.items()
        ),
        key=lambda item: item["evidence_version_id"],
    )
    input_hash = canonical_hash(
        {
            "rule_id": result.rule_id,
            "rule_version": result.rule_version,
            "assessment_period": context.assessment_period.model_dump(mode="json"),
            "evidence_versions": [
                {"id": str(item.evidence_version_id), "sha256": item.sha256}
                for item in sorted(
                    context.evidence_versions, key=lambda item: str(item.evidence_version_id)
                )
            ],
            "artifacts": artifacts,
            "facts": facts,
        }
    )
    finding = (
        result.finding.model_dump(
            mode="json",
            exclude={"finding_id", "source_fact_ids", "evidence_link_ids", "updated_at"},
        )
        if result.finding
        else None
    )
    output_hash = canonical_hash(
        {
            "status": result.status,
            "requirement_status": result.requirement_status,
            "message": result.message,
            "confidence_basis": result.confidence_basis,
            "source_span_ids": result.source_span_ids,
            "finding": finding,
        }
    )
    trace = [
        {
            "operator": operator,
            "input_hash": input_hash,
            "output_hash": output_hash,
            "status": result.status,
            "source_span_ids": list(result.source_span_ids),
        }
    ]
    return result.model_copy(
        update={
            "input_hash": input_hash,
            "output_hash": output_hash,
            "result_hash": canonical_hash(
                {
                    "rule_id": result.rule_id,
                    "rule_version": result.rule_version,
                    "input_hash": input_hash,
                    "output_hash": output_hash,
                }
            ),
            "trace": trace,
        }
    )


def _span_link(
    context: RuleContext, source_span_ids: list[str], control_id: str
) -> EvidenceLink | None:
    for version_id, artifact in context.artifacts.items():
        if not artifact.ir:
            continue
        for span_id in source_span_ids:
            block = next((item for item in artifact.ir.blocks if item.block_id == span_id), None)
            if block and block.locator.points_to_source():
                return EvidenceLink(
                    control_id=control_id,
                    evidence_version_id=version_id,
                    locator=block.locator.model_copy(deep=True),
                    quote=block.raw_text[:500],
                )
    return None


def _normalized_text(value: str) -> str:
    return re.sub(r"\s+", " ", value.casefold()).strip()


_PASS_STATUS = re.compile(
    r"(?:판정|결과|상태|준수여부|이행여부|충족여부|점검결과|평가결과)\s*[:：]?\s*"
    r"(?:준수|적합|충족|이행|예|yes|pass|완료|적용|운영)"
    r"(?=$|[\s,.;!?，。、:：/()\[\]])",
    re.I,
)
_PASS_DIRECT = re.compile(
    r"(?:준수함|이행함|충족함|적용함|운영함|완료함|정상(?:적으로)?\s*(?:운영|이행|수행))",
    re.I,
)
_FAIL_STATUS = re.compile(
    r"(?:판정|결과|상태|준수여부|이행여부|충족여부|점검결과|평가결과)\s*[:：]?\s*"
    r"(?:미준수|미이행|미적용|미실시|부적합|미흡|아니오|no|fail)"
    r"(?=$|[\s,.;!?，。、:：/()\[\]])",
    re.I,
)


def rule_document_evidence(
    context: RuleContext, rule_id: str, definition: Mapping[str, object]
) -> RuleResult:
    terms = [str(item) for item in definition.get("evidence_terms", []) if str(item).strip()]
    minimum_matches = max(1, int(definition.get("minimum_matches", min(2, len(terms))) or 1))
    if not terms:
        return _result(
            context,
            rule_id,
            "UNDETERMINED",
            "undetermined",
            "기준팩에 문서 근거 검색어가 없습니다.",
            finding_type=FindingType.MANUAL_REVIEW,
            confidence_basis="AMBIGUOUS",
            rule_version=str(definition.get("version", "1.0.0")),
        )

    matched_spans: list[str] = []
    pass_spans: list[str] = []
    fail_spans: list[str] = []
    for artifact in context.artifacts.values():
        if not artifact.ir:
            continue
        for block in artifact.ir.blocks:
            text = _normalized_text(block.raw_text)
            if not text:
                continue
            matches = sum(term.casefold() in text for term in terms)
            if matches < minimum_matches:
                continue
            matched_spans.append(block.block_id)
            if _FAIL_STATUS.search(text):
                fail_spans.append(block.block_id)
            elif _PASS_STATUS.search(text) or _PASS_DIRECT.search(text):
                pass_spans.append(block.block_id)

    version = str(definition.get("version", "1.0.0"))
    if fail_spans:
        return _result(
            context,
            rule_id,
            "FAIL",
            "fail",
            "기준 관련 근거에서 명시적 미준수 상태를 확인했습니다.",
            finding_type=FindingType.CONTROL_FAILURE,
            confidence_basis="DETERMINISTIC",
            severity="HIGH",
            source_span_ids=fail_spans,
            rule_version=version,
        )
    if pass_spans:
        return _result(
            context,
            rule_id,
            "PASS",
            "pass",
            "기준 관련 근거와 명시적 준수 상태를 확인했습니다.",
            confidence_basis="DETERMINISTIC",
            source_span_ids=pass_spans,
            rule_version=version,
        )
    if matched_spans:
        return _result(
            context,
            rule_id,
            "UNDETERMINED",
            "undetermined",
            "기준 관련 표현은 있으나 준수 상태를 명시적으로 확정할 수 없습니다.",
            finding_type=FindingType.MANUAL_REVIEW,
            confidence_basis="AMBIGUOUS",
            source_span_ids=matched_spans,
            rule_version=version,
        )
    return _result(
        context,
        rule_id,
        "FAIL",
        "fail",
        "기준 관련 문서 근거를 찾지 못했습니다.",
        finding_type=FindingType.MISSING_EVIDENCE,
        confidence_basis="DETERMINISTIC",
        rule_version=version,
    )


def rule_document_identity(context: RuleContext) -> RuleResult:
    title = _first(context, "title")
    kind = _first(context, "document_type")
    if title and kind and kind.normalized_value != "unknown":
        return _result(
            context, "R-DOC-001", "PASS", "pass", "문서 제목과 유형을 식별했습니다.", fact=title
        )
    return _result(
        context,
        "R-DOC-001",
        "FAIL",
        "partial",
        "문서 제목 또는 유형을 식별할 수 없습니다.",
        finding_type=FindingType.MISSING_FIELD,
        fact=title,
    )


def rule_effective_date(context: RuleContext) -> RuleResult:
    candidates = [fact for fact in _facts(context) if fact.fact_type == "effective_date"]
    if not candidates:
        return _result(
            context,
            "R-DOC-002",
            "FAIL",
            "partial",
            "시행일을 찾을 수 없습니다.",
            finding_type=FindingType.MISSING_FIELD,
        )
    if _has_fact_conflict(candidates):
        return _result(
            context,
            "R-DOC-002",
            "UNDETERMINED",
            "undetermined",
            "시행일 후보가 충돌합니다.",
            finding_type=FindingType.MANUAL_REVIEW,
            confidence_basis="AMBIGUOUS",
        )
    valid = [
        fact
        for fact in candidates
        if date.fromisoformat(str(fact.normalized_value)) <= context.assessment_period.start
    ]
    if valid:
        return _result(
            context,
            "R-DOC-002",
            "PASS",
            "pass",
            "시행일이 평가기간 시작일과 정합합니다.",
            fact=valid[-1],
        )
    return _result(
        context,
        "R-DOC-002",
        "FAIL",
        "partial",
        "시행일이 평가기간 시작일 이후입니다.",
        finding_type=FindingType.OUT_OF_PERIOD,
        fact=candidates[0],
    )


def rule_approval(context: RuleContext) -> RuleResult:
    candidates = [fact for fact in _facts(context) if fact.fact_type == "approval_state"]
    approved = candidates[0] if candidates else None
    if _has_fact_conflict(candidates):
        return _result(
            context,
            "R-DOC-003",
            "UNDETERMINED",
            "undetermined",
            "승인 상태 후보가 충돌합니다.",
            finding_type=FindingType.MANUAL_REVIEW,
            confidence_basis="AMBIGUOUS",
        )
    if approved and approved.normalized_value == "APPROVED_EXPLICIT":
        return _result(
            context, "R-DOC-003", "PASS", "pass", "명시적 승인 상태를 확인했습니다.", fact=approved
        )
    return _result(
        context,
        "R-DOC-003",
        "FAIL",
        "partial",
        "명시적 승인 상태를 확인하지 못했습니다.",
        finding_type=FindingType.UNAPPROVED_DOCUMENT,
        fact=approved,
    )


def rule_document_version(context: RuleContext) -> RuleResult:
    candidates = [fact for fact in _facts(context) if fact.fact_type == "document_version"]
    version = candidates[0] if candidates else None
    if _has_fact_conflict(candidates):
        return _result(
            context,
            "R-DOC-004",
            "UNDETERMINED",
            "undetermined",
            "문서 버전 후보가 충돌합니다.",
            finding_type=FindingType.FACT_CONFLICT,
            confidence_basis="AMBIGUOUS",
            fact=version,
        )
    if version:
        return _result(
            context, "R-DOC-004", "PASS", "pass", "문서 버전을 확인했습니다.", fact=version
        )
    return _result(
        context,
        "R-DOC-004",
        "FAIL",
        "partial",
        "문서 버전이 없습니다.",
        finding_type=FindingType.MISSING_FIELD,
    )


def rule_cover_revision(context: RuleContext) -> RuleResult:
    cover = _first(context, "cover_version")
    revision = _first(context, "revision_version")
    if cover and revision and cover.normalized_value == revision.normalized_value:
        return _result(
            context, "R-DOC-005", "PASS", "pass", "표지와 개정이력 버전이 일치합니다.", fact=cover
        )
    if not cover or not revision:
        return _result(
            context,
            "R-DOC-005",
            "FAIL",
            "partial",
            "표지 또는 개정이력 버전을 찾지 못했습니다.",
            finding_type=FindingType.MISSING_FIELD,
        )
    return _result(
        context,
        "R-DOC-005",
        "FAIL",
        "partial",
        "표지와 개정이력 버전이 다릅니다.",
        finding_type=FindingType.VERSION_MISMATCH,
        fact=cover,
    )


def rule_required_evidence(context: RuleContext) -> RuleResult:
    types = {item.evidence_type.lower() for item in context.evidence_versions}
    if {"policy", "result"}.issubset(types):
        fact = _first(context, "title")
        return _result(
            context,
            "R-EVD-001",
            "PASS",
            "pass",
            "개발 기준팩의 정책·결과 증적 유형이 존재합니다.",
            fact=fact,
        )
    missing = ", ".join(sorted({"policy", "result"} - types))
    return _result(
        context,
        "R-EVD-001",
        "FAIL",
        "fail",
        f"필수 증적 유형이 없습니다: {missing}",
        finding_type=FindingType.MISSING_EVIDENCE,
    )


def rule_execution_result(context: RuleContext) -> RuleResult:
    result = _first(context, "execution_present")
    if result:
        return _result(
            context, "R-EVD-004", "PASS", "pass", "수행 결과 증적을 확인했습니다.", fact=result
        )
    return _result(
        context,
        "R-EVD-004",
        "FAIL",
        "fail",
        "수행 결과 증적을 확인하지 못했습니다.",
        finding_type=FindingType.MISSING_EXECUTION_RESULT,
    )


def rule_evidence_period(context: RuleContext) -> RuleResult:
    starts = [fact for fact in _facts(context) if fact.fact_type == "period_start"]
    if not starts:
        # Evidence dates are a required fact for this rule; do not infer from file mtime.
        return _result(
            context,
            "R-EVD-002",
            "FAIL",
            "partial",
            "증적 평가기간을 찾지 못했습니다.",
            finding_type=FindingType.MISSING_FIELD,
        )
    missing_end = next(
        (
            bundle.first("period_start")
            for bundle in context.facts.values()
            if bundle.values("period_start") and not bundle.values("period_end")
        ),
        None,
    )
    if missing_end:
        return _result(
            context,
            "R-EVD-002",
            "FAIL",
            "partial",
            "증적 평가기간의 종료일이 없습니다.",
            finding_type=FindingType.MISSING_FIELD,
            fact=missing_end,
        )

    pairs: list[tuple[ExtractedFact, ExtractedFact]] = []
    for bundle in context.facts.values():
        bundle_starts = bundle.values("period_start")
        bundle_ends = bundle.values("period_end")
        if not bundle_starts:
            continue
        if len(bundle_starts) != 1 or len(bundle_ends) != 1:
            return _result(
                context,
                "R-EVD-002",
                "UNDETERMINED",
                "undetermined",
                "하나의 증적에서 평가기간 후보가 여러 개라 기간을 확정할 수 없습니다.",
                finding_type=FindingType.MANUAL_REVIEW,
                confidence_basis="AMBIGUOUS",
                fact=bundle_starts[0],
            )
        pairs.append((bundle_starts[0], bundle_ends[0]))

    in_period: list[tuple[ExtractedFact, date, date]] = []
    for start_fact, end_fact in pairs:
        start = date.fromisoformat(str(start_fact.normalized_value))
        end = date.fromisoformat(str(end_fact.normalized_value))
        if start > end:
            return _result(
                context,
                "R-EVD-002",
                "UNDETERMINED",
                "undetermined",
                "증적 평가기간의 시작일이 종료일보다 늦습니다.",
                finding_type=FindingType.MANUAL_REVIEW,
                confidence_basis="AMBIGUOUS",
                fact=start_fact,
            )
        if start <= context.assessment_period.end and end >= context.assessment_period.start:
            in_period.append((start_fact, start, end))
    if in_period:
        return _result(
            context,
            "R-EVD-002",
            "PASS",
            "pass",
            "증적 기간이 평가기간과 겹칩니다.",
            fact=in_period[0][0],
        )
    return _result(
        context,
        "R-EVD-002",
        "FAIL",
        "partial",
        "증적 기간이 평가기간과 겹치지 않습니다.",
        finding_type=FindingType.OUT_OF_PERIOD,
        fact=pairs[0][0],
    )


def rule_frequency(context: RuleContext) -> RuleResult:
    frequency_candidates = [
        fact for fact in _facts(context) if fact.fact_type == "inspection_frequency"
    ]
    frequency = frequency_candidates[0] if frequency_candidates else None
    inspections = [fact for fact in _facts(context) if fact.fact_type == "inspection_date"]
    if _has_fact_conflict(frequency_candidates):
        return _result(
            context,
            "R-XDOC-001",
            "UNDETERMINED",
            "undetermined",
            "정책 주기 후보가 충돌합니다.",
            finding_type=FindingType.FACT_CONFLICT,
            confidence_basis="AMBIGUOUS",
            fact=frequency,
        )
    if not frequency or not inspections:
        return _result(
            context,
            "R-XDOC-001",
            "UNDETERMINED",
            "undetermined",
            "정책 주기 또는 실제 수행일이 부족합니다.",
            finding_type=FindingType.MANUAL_REVIEW,
            confidence_basis="AMBIGUOUS",
        )
    frequency_value = str(frequency.normalized_value).replace(" ", "")
    days = {"매일": 1, "매주": 7, "매월": 31, "분기": 93, "반기": 186, "연간": 366}.get(
        frequency_value
    )
    if days is None:
        monthly = re.fullmatch(r"월(\d+)회", frequency_value)
        yearly = re.fullmatch(r"연(\d+)회", frequency_value)
        if monthly:
            days = max(1, 31 // int(monthly.group(1)))
        elif yearly:
            days = max(1, 366 // int(yearly.group(1)))
    if days is None:
        return _result(
            context,
            "R-XDOC-001",
            "UNDETERMINED",
            "undetermined",
            "지원하지 않는 정책 주기 표현입니다.",
            finding_type=FindingType.MANUAL_REVIEW,
            confidence_basis="AMBIGUOUS",
        )
    dates = sorted(date.fromisoformat(str(fact.normalized_value)) for fact in inspections)
    if len(dates) < 2:
        return _result(
            context,
            "R-XDOC-001",
            "UNDETERMINED",
            "undetermined",
            "정책 주기 정합성에는 두 개 이상의 실제 수행일이 필요합니다.",
            finding_type=FindingType.MANUAL_REVIEW,
            confidence_basis="AMBIGUOUS",
        )
    if any(
        item < context.assessment_period.start or item > context.assessment_period.end
        for item in dates
    ):
        return _result(
            context,
            "R-XDOC-001",
            "FAIL",
            "partial",
            "실제 수행일이 평가기간 밖에 있습니다.",
            finding_type=FindingType.OUT_OF_PERIOD,
            fact=inspections[0],
        )
    if all(
        (right - left).days <= days for left, right in zip(dates, dates[1:], strict=False)
    ):
        return _result(
            context,
            "R-XDOC-001",
            "PASS",
            "pass",
            "정책 주기와 수행일 간격이 허용 범위입니다.",
            fact=frequency,
        )
    return _result(
        context,
        "R-XDOC-001",
        "FAIL",
        "partial",
        "실제 수행일 간격이 정책 주기를 초과합니다.",
        finding_type=FindingType.INSUFFICIENT_FREQUENCY,
        fact=frequency,
    )


def rule_quality(context: RuleContext) -> RuleResult:
    for artifact in context.artifacts.values():
        if artifact.state in {
            ParseState.OCR_REQUIRED,
            ParseState.FAILED,
            ParseState.MANUAL_EXTRACTION_REQUIRED,
            ParseState.PASSWORD_REQUIRED,
            ParseState.DRM_BLOCKED,
        }:
            finding_type = (
                FindingType.OCR_REQUIRED
                if artifact.state == ParseState.OCR_REQUIRED
                else FindingType.PARSER_WARNING
            )
            return _result(
                context,
                "R-QLT-001",
                "UNDETERMINED",
                "undetermined",
                f"파싱 품질 게이트 상태: {artifact.state}",
                finding_type=finding_type,
                confidence_basis="PARSER_WARNING",
            )
        if any(
            warning.severity in {WarningSeverity.ERROR, WarningSeverity.FATAL}
            for warning in artifact.warnings
        ):
            return _result(
                context,
                "R-QLT-001",
                "UNDETERMINED",
                "undetermined",
                "파서 ERROR/FATAL 경고가 있습니다.",
                finding_type=FindingType.PARSER_WARNING,
                confidence_basis="PARSER_WARNING",
            )
        if any(
            warning.code
            in {
                "SHADOW_PARSER_UNAVAILABLE",
                "SHADOW_PARSER_FAILED",
                "OCR_DERIVED",
                "OCR_LOW_CONFIDENCE",
                "OCR_PAGE_EMPTY",
                "RENDER_CROSSCHECK_UNAVAILABLE",
                "RENDER_CROSSCHECK_DIVERGENCE",
            }
            for warning in artifact.warnings
        ):
            return _result(
                context,
                "R-QLT-001",
                "UNDETERMINED",
                "undetermined",
                (
                    "오프라인 OCR 결과는 원문 대조와 검토자 확인이 필요합니다."
                    if any(warning.code == "OCR_DERIVED" for warning in artifact.warnings)
                    else (
                        "PDF 렌더 교차검증을 완료하지 못했습니다."
                        if any(
                            warning.code.startswith("RENDER_CROSSCHECK_")
                            for warning in artifact.warnings
                        )
                        else "이중 파서 교차검증이 완료되지 않았습니다."
                    )
                ),
                finding_type=FindingType.PARSER_WARNING,
                confidence_basis="PARSER_WARNING",
            )
        if artifact.ir and any(
            not block.locator.points_to_source() for block in artifact.ir.blocks if block.raw_text
        ):
            return _result(
                context,
                "R-QLT-001",
                "UNDETERMINED",
                "undetermined",
                "locator 역추적에 실패했습니다.",
                finding_type=FindingType.INVALID_LOCATOR,
                confidence_basis="PARSER_WARNING",
            )
    return _result(context, "R-QLT-001", "PASS", "pass", "파서·locator 품질 게이트를 통과했습니다.")


RULES: dict[str, RuleFunction] = {
    "R-DOC-001": rule_document_identity,
    "R-DOC-002": rule_effective_date,
    "R-DOC-003": rule_approval,
    "R-DOC-004": rule_document_version,
    "R-DOC-005": rule_cover_revision,
    "R-EVD-001": rule_required_evidence,
    "R-EVD-004": rule_execution_result,
    "R-EVD-002": rule_evidence_period,
    "R-XDOC-001": rule_frequency,
    "R-QLT-001": rule_quality,
}


def _rename_operator_result(
    result: RuleResult, rule_id: str, definition: Mapping[str, object]
) -> RuleResult:
    finding = (
        result.finding.model_copy(update={"rule_id": rule_id}) if result.finding else None
    )
    return result.model_copy(
        update={
            "rule_id": rule_id,
            "rule_version": str(definition.get("version", result.rule_version)),
            "finding": finding,
        }
    )


def _builtin_operator(function: RuleFunction) -> OperatorFunction:
    def apply(
        context: RuleContext, rule_id: str, definition: Mapping[str, object]
    ) -> RuleResult:
        return _rename_operator_result(function(context), rule_id, definition)

    return apply


OPERATOR_RULES: dict[str, OperatorFunction] = {
    "document_identity": _builtin_operator(rule_document_identity),
    "effective_date_period": _builtin_operator(rule_effective_date),
    "approval_state": _builtin_operator(rule_approval),
    "document_version": _builtin_operator(rule_document_version),
    "cover_revision_version": _builtin_operator(rule_cover_revision),
    "required_evidence_type": _builtin_operator(rule_required_evidence),
    "execution_result": _builtin_operator(rule_execution_result),
    "evidence_period_overlap": _builtin_operator(rule_evidence_period),
    "frequency_execution_interval": _builtin_operator(rule_frequency),
    "quality_gate": _builtin_operator(rule_quality),
    "document_evidence": rule_document_evidence,
}


def assess_rules(
    context: RuleContext,
    *,
    rule_ids: Iterable[str] | None = None,
    aggregation: dict[str, str] | None = None,
    rule_definitions: Iterable[Mapping[str, object]] | None = None,
    control_rule_ids: Mapping[str, Iterable[str]] | None = None,
) -> tuple[list[ControlAssessment], list[Finding], list[EvidenceLink], list[RuleResult]]:
    findings: list[Finding] = []
    links: list[EvidenceLink] = []
    results: list[RuleResult] = []
    aggregation = aggregation or {}
    selected_rule_ids = list(dict.fromkeys(rule_ids if rule_ids is not None else RULES))
    definitions = {
        str(item.get("rule_id")): item for item in (rule_definitions or []) if item.get("rule_id")
    }
    unknown = [
        rule_id
        for rule_id in selected_rule_ids
        if rule_id not in RULES
        and (
            rule_id not in definitions
            or definitions[rule_id].get("operator") not in OPERATOR_RULES
        )
    ]
    if unknown:
        raise ValueError(f"unsupported rule ids: {', '.join(unknown)}")
    quality_rule_ids = {"R-QLT-001"}
    result_links: dict[str, EvidenceLink | None] = {}
    for rule_id in selected_rule_ids:
        if rule_id in RULES:
            result = RULES[rule_id](context)
            operator = "builtin"
        else:
            definition = definitions[rule_id]
            operator = str(definition["operator"])
            result = OPERATOR_RULES[operator](context, rule_id, definition)
            if operator == "quality_gate":
                quality_rule_ids.add(rule_id)
        result = _attach_trace(context, result, operator=operator)
        results.append(result)
        if result.finding:
            findings.append(result.finding)
        result_link = None
        if result.source_fact_ids:
            source_fact = next(
                (fact for fact in _facts(context) if fact.fact_id == result.source_fact_ids[0]),
                None,
            )
            if source_fact:
                result_link = _link(context, source_fact, rule_id)
                if result_link:
                    links.append(result_link)
        elif result.source_span_ids:
            result_link = _span_link(context, result.source_span_ids, rule_id)
            if result_link:
                links.append(result_link)
        result_links[rule_id] = result_link

    if control_rule_ids is None:
        groups = [(rule_id, [rule_id]) for rule_id in selected_rule_ids]
    else:
        groups = []
        covered: set[str] = set()
        for control_id, rule_group in control_rule_ids.items():
            group_ids = list(dict.fromkeys(str(rule_id) for rule_id in rule_group))
            if not group_ids:
                raise ValueError(f"control has no rules: {control_id}")
            if any(rule_id not in selected_rule_ids for rule_id in group_ids):
                raise ValueError(f"control references an unselected rule: {control_id}")
            groups.append((str(control_id), group_ids))
            covered.update(group_ids)
        missing = [rule_id for rule_id in selected_rule_ids if rule_id not in covered]
        if missing:
            raise ValueError("rules are not bound to a control: " + ", ".join(missing))

    assessments: list[ControlAssessment] = []
    for control_id, group_ids in groups:
        group_results = [
            next(item for item in results if item.rule_id == rule_id) for rule_id in group_ids
        ]
        group_findings = [item.finding for item in group_results if item.finding]
        group_links = [result_links[rule_id] for rule_id in group_ids if result_links[rule_id]]
        if any(item.status == "UNDETERMINED" for item in group_results):
            verdict = Verdict(aggregation.get("quality_error", "UNDETERMINED"))
            review_state = ReviewState.MANUAL_REVIEW_REQUIRED
            confidence = 0.0
        elif any(item.requirement_status == "fail" for item in group_results):
            verdict = Verdict(aggregation.get("evidence_missing", "NON_COMPLIANT"))
            review_state = ReviewState.SYSTEM_PROPOSED
            confidence = min(0.9 if item.status == "FAIL" else 1.0 for item in group_results)
        elif any(item.status == "FAIL" for item in group_results):
            verdict = Verdict(aggregation.get("partial", "PARTIAL"))
            review_state = ReviewState.SYSTEM_PROPOSED
            confidence = min(0.7 if item.status == "FAIL" else 1.0 for item in group_results)
        else:
            verdict = Verdict(aggregation.get("all_required_pass", "COMPLIANT"))
            review_state = ReviewState.SYSTEM_PROPOSED
            confidence = 1.0
        assessment = ControlAssessment(
            run_id=context.run_id,
            control_id=control_id,
            applicability=Applicability.APPLICABLE,
            verdict=verdict,
            review_state=review_state,
            evidence_link_ids=[item.link_id for item in group_links],
            finding_ids=[item.finding_id for item in group_findings],
            decision_confidence=confidence,
            proposal_reason=" ".join(item.message for item in group_results),
            reason_code=(
                group_findings[0].finding_type.value
                if group_findings
                else "RULE_PASS"
            ),
        )
        if verdict == Verdict.PARTIAL and not group_links:
            assessment.verdict = Verdict.UNDETERMINED
            assessment.review_state = ReviewState.MANUAL_REVIEW_REQUIRED
            assessment.decision_confidence = 0.0
            assessment.reason_code = "PARTIAL_POSITIVE_EVIDENCE_MISSING"
            assessment.proposal_reason = (
                "부분 실패 근거는 있으나 긍정 근거 locator가 없어 자동 집계를 보류했습니다."
            )
        if verdict == Verdict.COMPLIANT and not group_links:
            assessment.verdict = Verdict.UNDETERMINED
            assessment.review_state = ReviewState.MANUAL_REVIEW_REQUIRED
            assessment.reason_code = "POSITIVE_EVIDENCE_MISSING"
            assessment.proposal_reason = "준수 제안에 필요한 긍정 근거 locator가 없습니다."
        for link in group_links:
            link.control_id = control_id
        assessments.append(assessment)
    quality_result = next((item for item in results if item.rule_id in quality_rule_ids), None)
    if quality_result and quality_result.status != "PASS":
        quality_finding_id = quality_result.finding.finding_id if quality_result.finding else None
        for assessment in assessments:
            if assessment.review_state != ReviewState.SYSTEM_PROPOSED:
                continue
            assessment.verdict = Verdict.UNDETERMINED
            assessment.review_state = ReviewState.MANUAL_REVIEW_REQUIRED
            assessment.decision_confidence = 0.0
            assessment.reason_code = "QUALITY_GATE_FAILED"
            assessment.proposal_reason = (
                f"품질 게이트가 통과되지 않아 자동 충족 제안을 보류했습니다: "
                f"{quality_result.message}"
            )
            if quality_finding_id:
                assessment.finding_ids.append(quality_finding_id)
    return assessments, findings, links, results
