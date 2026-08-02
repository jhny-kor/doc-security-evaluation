"""Closed-set deterministic rule catalog and assessment aggregation."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import date
from time import monotonic
from uuid import UUID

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


def _facts(context: RuleContext) -> list[ExtractedFact]:
    return [fact for bundle in context.facts.values() for fact in bundle.facts]


def _first(context: RuleContext, fact_type: str) -> ExtractedFact | None:
    return next((fact for fact in _facts(context) if fact.fact_type == fact_type), None)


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
                    locator=block.locator,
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
) -> RuleResult:
    started = monotonic()
    fact_ids = [fact.fact_id] if fact else []
    source_spans = fact.source_span_ids if fact else []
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
        status=status,  # type: ignore[arg-type]
        requirement_status=requirement_status,  # type: ignore[arg-type]
        finding=finding,
        source_fact_ids=fact_ids,
        source_span_ids=source_spans,
        message=message,
        confidence_basis=confidence_basis,  # type: ignore[arg-type]
        execution_ms=max(0, int((monotonic() - started) * 1000)),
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
    if any("FACT_CONFLICT" in fact.ambiguity_codes for fact in candidates):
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
    if any("FACT_CONFLICT" in fact.ambiguity_codes for fact in candidates):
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
    version = _first(context, "document_version")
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
    ends = [fact for fact in _facts(context) if fact.fact_type == "period_end"]
    start_dates = [date.fromisoformat(str(fact.normalized_value)) for fact in starts]
    end_dates = [date.fromisoformat(str(fact.normalized_value)) for fact in ends]
    in_period = [
        fact
        for fact, start in zip(starts, start_dates, strict=False)
        if start <= context.assessment_period.end
        and max(end_dates, default=date.max) >= context.assessment_period.start
    ]
    if in_period:
        return _result(
            context,
            "R-EVD-002",
            "PASS",
            "pass",
            "증적 기간이 평가기간과 겹칩니다.",
            fact=in_period[0],
        )
    return _result(
        context,
        "R-EVD-002",
        "FAIL",
        "partial",
        "증적 기간이 평가기간과 겹치지 않습니다.",
        finding_type=FindingType.OUT_OF_PERIOD,
        fact=starts[0],
    )


def rule_frequency(context: RuleContext) -> RuleResult:
    frequency = _first(context, "inspection_frequency")
    inspections = [fact for fact in _facts(context) if fact.fact_type == "inspection_date"]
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
            warning.code in {"SHADOW_PARSER_UNAVAILABLE", "SHADOW_PARSER_FAILED"}
            for warning in artifact.warnings
        ):
            return _result(
                context,
                "R-QLT-001",
                "UNDETERMINED",
                "undetermined",
                "이중 파서 교차검증이 완료되지 않았습니다.",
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


def assess_rules(
    context: RuleContext,
    *,
    rule_ids: Iterable[str] | None = None,
    aggregation: dict[str, str] | None = None,
) -> tuple[list[ControlAssessment], list[Finding], list[EvidenceLink], list[RuleResult]]:
    assessments: list[ControlAssessment] = []
    findings: list[Finding] = []
    links: list[EvidenceLink] = []
    results: list[RuleResult] = []
    aggregation = aggregation or {}
    selected_rule_ids = list(rule_ids) if rule_ids is not None else list(RULES)
    unknown = [rule_id for rule_id in selected_rule_ids if rule_id not in RULES]
    if unknown:
        raise ValueError(f"unsupported rule ids: {', '.join(unknown)}")
    for rule_id in selected_rule_ids:
        function = RULES[rule_id]
        result = function(context)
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
        if result.status == "PASS":
            verdict = Verdict(aggregation.get("all_required_pass", "COMPLIANT"))
            review_state = ReviewState.SYSTEM_PROPOSED
            confidence = 1.0
        elif result.status == "UNDETERMINED":
            verdict = Verdict(aggregation.get("quality_error", "UNDETERMINED"))
            review_state = ReviewState.MANUAL_REVIEW_REQUIRED
            confidence = 0.0
        elif result.requirement_status == "fail":
            verdict = Verdict(aggregation.get("evidence_missing", "NON_COMPLIANT"))
            review_state = ReviewState.SYSTEM_PROPOSED
            confidence = 0.9
        else:
            verdict = Verdict(aggregation.get("partial", "PARTIAL"))
            review_state = ReviewState.SYSTEM_PROPOSED
            confidence = 0.7
        assessment = ControlAssessment(
            run_id=context.run_id,
            control_id=rule_id,
            applicability=Applicability.APPLICABLE,
            verdict=verdict,
            review_state=review_state,
            evidence_link_ids=[result_link.link_id] if result_link else [],
            finding_ids=[result.finding.finding_id] if result.finding else [],
            decision_confidence=confidence,
            proposal_reason=result.message,
        )
        # Enforce the invariant at creation time, with the deliberate exception
        # that an undetermined/partial proposal may have no positive evidence.
        if verdict == Verdict.COMPLIANT and not result_link:
            assessment.verdict = Verdict.UNDETERMINED
            assessment.review_state = ReviewState.MANUAL_REVIEW_REQUIRED
        assessments.append(assessment)
    quality_result = next((item for item in results if item.rule_id == "R-QLT-001"), None)
    if quality_result and quality_result.status != "PASS":
        quality_finding_id = quality_result.finding.finding_id if quality_result.finding else None
        for assessment in assessments:
            if assessment.verdict != Verdict.COMPLIANT:
                continue
            assessment.verdict = Verdict.UNDETERMINED
            assessment.review_state = ReviewState.MANUAL_REVIEW_REQUIRED
            assessment.decision_confidence = 0.0
            assessment.proposal_reason = (
                f"품질 게이트가 통과되지 않아 자동 충족 제안을 보류했습니다: "
                f"{quality_result.message}"
            )
            if quality_finding_id:
                assessment.finding_ids.append(quality_finding_id)
    return assessments, findings, links, results
