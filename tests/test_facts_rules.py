from __future__ import annotations

from datetime import date
from uuid import uuid4

from ksecproof.domain import (
    AssessmentPeriod,
    EvidenceVersion,
    Locator,
    ParseState,
    Project,
    Verdict,
)
from ksecproof.facts import extract_facts
from ksecproof.parsers import ParserRegistry
from ksecproof.rules import RuleContext, _link, assess_rules

from .helpers import hwpx_bytes


def test_facts_and_ten_rule_assessments() -> None:
    parser = ParserRegistry()
    policy_id = uuid4()
    result_id = uuid4()
    policy_data = hwpx_bytes(
        "접근권한 정책",
        "문서 유형: policy",
        "표지 버전 1.0",
        "시행일: 2025.01.01 평가기간: 2025.01.01",
        "승인 완료",
        "개정이력 버전 1.0",
        "매월 수행일: 2025.01.15",
    )
    result_data = hwpx_bytes(
        "접근권한 점검 결과",
        "문서 유형: result",
        "버전 1.0",
        "시행일: 2025.01.01 평가기간: 2025.01.01",
        "승인 완료",
        "수행 결과: 완료",
        "점검일: 2025.01.15",
    )
    policy_artifact = parser.parse(
        policy_data, evidence_version_id=policy_id, file_name="policy.hwpx"
    )
    result_artifact = parser.parse(
        result_data, evidence_version_id=result_id, file_name="result.hwpx"
    )
    assert policy_artifact.ir and result_artifact.ir
    policy_facts = extract_facts(policy_artifact.ir)
    result_facts = extract_facts(result_artifact.ir)
    assert policy_facts.first("effective_date")
    assert policy_facts.first("approval_state")
    versions = [
        EvidenceVersion(
            project_id=uuid4(),
            evidence_version_id=policy_id,
            object_id=uuid4(),
            file_name="policy.hwpx",
            evidence_type="policy",
            sha256="a" * 64,
            size_bytes=len(policy_data),
        ),
        EvidenceVersion(
            project_id=uuid4(),
            evidence_version_id=result_id,
            object_id=uuid4(),
            file_name="result.hwpx",
            evidence_type="result",
            sha256="b" * 64,
            size_bytes=len(result_data),
        ),
    ]
    project = Project(
        name="test", assessment_period={"start": date(2025, 1, 1), "end": date(2025, 12, 31)}
    )
    context = RuleContext(
        run_id=uuid4(),
        assessment_period=project.assessment_period,
        evidence_versions=versions,
        artifacts={policy_id: policy_artifact, result_id: result_artifact},
        facts={policy_id: policy_facts, result_id: result_facts},
    )
    assessments, findings, links, results = assess_rules(context)
    assert len(assessments) == 10
    assert len(results) == 10
    assert all(item.input_hash and item.output_hash and item.result_hash for item in results)
    assert all(item.trace and item.trace[0]["input_hash"] == item.input_hash for item in results)
    _, _, _, replayed = assess_rules(context)
    assert [(item.rule_id, item.result_hash, item.trace) for item in replayed] == [
        (item.rule_id, item.result_hash, item.trace) for item in results
    ]
    assert not any(item.verdict == Verdict.COMPLIANT for item in assessments)
    assert links
    quality = next(item for item in assessments if item.control_id == "R-QLT-001")
    assert quality.verdict == Verdict.UNDETERMINED
    assert any(item.finding_type.value == "PARSER_WARNING" for item in findings)


def test_pack_specific_quality_operator_keeps_quality_gate_fail_closed() -> None:
    evidence_id = uuid4()
    artifact = ParserRegistry().parse(
        hwpx_bytes("품질 게이트"), evidence_version_id=evidence_id, file_name="quality.hwpx"
    )
    artifact.state = ParseState.FAILED
    context = RuleContext(
        run_id=uuid4(),
        assessment_period=AssessmentPeriod(start=date(2025, 1, 1), end=date(2025, 12, 31)),
        evidence_versions=[
            EvidenceVersion(
                project_id=uuid4(),
                evidence_version_id=evidence_id,
                object_id=uuid4(),
                file_name="quality.hwpx",
                evidence_type="policy",
                sha256="a" * 64,
                size_bytes=1,
            )
        ],
        artifacts={evidence_id: artifact},
        facts={evidence_id: extract_facts(artifact.ir)} if artifact.ir else {},
    )

    assessments, findings, _, results = assess_rules(
        context,
        rule_ids=["ORG-QUALITY-001"],
        rule_definitions=[
            {
                "rule_id": "ORG-QUALITY-001",
                "version": "2.0.0",
                "operator": "quality_gate",
            }
        ],
    )

    assert results[0].rule_id == "ORG-QUALITY-001"
    assert results[0].rule_version == "2.0.0"
    assert assessments[0].verdict == Verdict.UNDETERMINED
    assert findings[0].rule_id == "ORG-QUALITY-001"


def test_invalid_locator_quality_gate_returns_manual_review() -> None:
    evidence_id = uuid4()
    artifact = ParserRegistry().parse(
        hwpx_bytes("locator 대상 문서"),
        evidence_version_id=evidence_id,
        file_name="invalid-locator.hwpx",
    )
    assert artifact.ir
    artifact.warnings = []
    artifact.ir.warnings = []
    artifact.ir.blocks[0].locator = Locator(format="invalid")
    context = RuleContext(
        run_id=uuid4(),
        assessment_period=AssessmentPeriod(start=date(2025, 1, 1), end=date(2025, 12, 31)),
        evidence_versions=[],
        artifacts={evidence_id: artifact},
        facts={},
    )

    assessments, findings, _, results = assess_rules(context, rule_ids=["R-QLT-001"])

    assert results[0].status == "UNDETERMINED"
    assert assessments[0].review_state.value == "MANUAL_REVIEW_REQUIRED"
    assert findings[0].finding_type.value == "INVALID_LOCATOR"


def test_period_range_facts_do_not_duplicate_end_as_start() -> None:
    artifact = ParserRegistry().parse(
        hwpx_bytes("평가기간: 2025.01.01~2025.12.31"),
        evidence_version_id=uuid4(),
        file_name="period.hwpx",
    )
    assert artifact.ir

    facts = extract_facts(artifact.ir)

    assert [item.normalized_value for item in facts.values("period_start")] == ["2025-01-01"]
    assert [item.normalized_value for item in facts.values("period_end")] == ["2025-12-31"]


def test_evidence_period_requires_an_end_date() -> None:
    evidence_id = uuid4()
    artifact = ParserRegistry().parse(
        hwpx_bytes("평가기간: 2025.01.01"),
        evidence_version_id=evidence_id,
        file_name="period-start-only.hwpx",
    )
    assert artifact.ir
    context = RuleContext(
        run_id=uuid4(),
        assessment_period=AssessmentPeriod(start=date(2025, 1, 1), end=date(2025, 12, 31)),
        evidence_versions=[],
        artifacts={evidence_id: artifact},
        facts={evidence_id: extract_facts(artifact.ir)},
    )

    _, _, _, results = assess_rules(context, rule_ids=["R-EVD-002"])

    assert results[0].status == "FAIL"
    assert "종료일" in results[0].message


def test_evidence_period_does_not_pair_dates_across_documents() -> None:
    first_id = uuid4()
    second_id = uuid4()
    parser = ParserRegistry()
    first = parser.parse(
        hwpx_bytes("평가기간 시작: 2025.01.01"),
        evidence_version_id=first_id,
        file_name="period-start.hwpx",
    )
    second = parser.parse(
        hwpx_bytes("평가기간 종료: 2025.12.31"),
        evidence_version_id=second_id,
        file_name="period-end.hwpx",
    )
    assert first.ir and second.ir
    context = RuleContext(
        run_id=uuid4(),
        assessment_period=AssessmentPeriod(start=date(2025, 1, 1), end=date(2025, 12, 31)),
        evidence_versions=[],
        artifacts={first_id: first, second_id: second},
        facts={first_id: extract_facts(first.ir), second_id: extract_facts(second.ir)},
    )

    _, _, _, results = assess_rules(context, rule_ids=["R-EVD-002"])

    assert results[0].status == "FAIL"
    assert "종료일" in results[0].message


def test_duplicate_document_hash_keeps_evidence_link_identity() -> None:
    parser = ParserRegistry()
    first_id = uuid4()
    second_id = uuid4()
    data = hwpx_bytes("동일 문서", "문서 유형: policy")
    first_artifact = parser.parse(data, evidence_version_id=first_id, file_name="first.hwpx")
    second_artifact = parser.parse(data, evidence_version_id=second_id, file_name="second.hwpx")
    assert first_artifact.ir and second_artifact.ir
    first_facts = extract_facts(first_artifact.ir)
    second_facts = extract_facts(second_artifact.ir)
    title = second_facts.first("title")
    assert title
    context = RuleContext(
        run_id=uuid4(),
        assessment_period=AssessmentPeriod(start=date(2025, 1, 1), end=date(2025, 12, 31)),
        evidence_versions=[],
        artifacts={first_id: first_artifact, second_id: second_artifact},
        facts={first_id: first_facts, second_id: second_facts},
    )

    link = _link(context, title, "TEST")

    assert link and link.evidence_version_id == second_id


def test_document_evidence_operator_returns_status_and_locator() -> None:
    evidence_id = uuid4()
    artifact = ParserRegistry().parse(
        hwpx_bytes("접근권한 정책 판정: 준수"),
        evidence_version_id=evidence_id,
        file_name="policy.hwpx",
    )
    assert artifact.ir
    context = RuleContext(
        run_id=uuid4(),
        assessment_period=AssessmentPeriod(start=date(2025, 1, 1), end=date(2025, 12, 31)),
        evidence_versions=[],
        artifacts={evidence_id: artifact},
        facts={},
    )

    assessments, findings, links, results = assess_rules(
        context,
        rule_ids=["TEST-DOCUMENT-EVIDENCE"],
        rule_definitions=[
            {
                "rule_id": "TEST-DOCUMENT-EVIDENCE",
                "version": "1.0.0",
                "operator": "document_evidence",
                "evidence_terms": ["접근권한", "정책"],
                "minimum_matches": 2,
            }
        ],
        aggregation={
            "all_required_pass": "COMPLIANT",
            "evidence_missing": "NON_COMPLIANT",
            "partial": "PARTIAL",
            "quality_error": "UNDETERMINED",
        },
    )

    assert results[0].status == "PASS"
    assert assessments[0].verdict == Verdict.COMPLIANT
    assert links and links[0].locator.points_to_source()
    assert not findings


def test_document_evidence_missing_terms_proposes_non_compliant() -> None:
    evidence_id = uuid4()
    artifact = ParserRegistry().parse(
        hwpx_bytes("일반 운영 문서"),
        evidence_version_id=evidence_id,
        file_name="unrelated.hwpx",
    )
    assert artifact.ir
    context = RuleContext(
        run_id=uuid4(),
        assessment_period=AssessmentPeriod(start=date(2025, 1, 1), end=date(2025, 12, 31)),
        evidence_versions=[],
        artifacts={evidence_id: artifact},
        facts={},
    )

    assessments, findings, links, results = assess_rules(
        context,
        rule_ids=["TEST-MISSING-DOCUMENT-EVIDENCE"],
        rule_definitions=[
            {
                "rule_id": "TEST-MISSING-DOCUMENT-EVIDENCE",
                "version": "1.0.0",
                "operator": "document_evidence",
                "evidence_terms": ["접근권한", "정책"],
                "minimum_matches": 2,
            }
        ],
        aggregation={
            "all_required_pass": "COMPLIANT",
            "evidence_missing": "NON_COMPLIANT",
            "partial": "PARTIAL",
            "quality_error": "UNDETERMINED",
        },
    )

    assert results[0].status == "FAIL"
    assert results[0].requirement_status == "fail"
    assert assessments[0].verdict == Verdict.NON_COMPLIANT
    assert assessments[0].review_state.value == "SYSTEM_PROPOSED"
    assert findings[0].finding_type.value == "MISSING_EVIDENCE"
    assert not links


def test_multiple_rules_are_aggregated_to_one_control_assessment() -> None:
    evidence_id = uuid4()
    artifact = ParserRegistry().parse(
        hwpx_bytes("접근권한 정책 판정: 준수"),
        evidence_version_id=evidence_id,
        file_name="policy.hwpx",
    )
    assert artifact.ir
    context = RuleContext(
        run_id=uuid4(),
        assessment_period=AssessmentPeriod(start=date(2025, 1, 1), end=date(2025, 12, 31)),
        evidence_versions=[],
        artifacts={evidence_id: artifact},
        facts={},
    )
    assessments, findings, links, results = assess_rules(
        context,
        rule_ids=["CONTROL-PASS", "CONTROL-MISSING"],
        rule_definitions=[
            {
                "rule_id": "CONTROL-PASS",
                "version": "1.0.0",
                "operator": "document_evidence",
                "evidence_terms": ["접근권한", "정책"],
                "minimum_matches": 2,
            },
            {
                "rule_id": "CONTROL-MISSING",
                "version": "1.0.0",
                "operator": "document_evidence",
                "evidence_terms": ["없는", "증적"],
                "minimum_matches": 2,
            },
        ],
        control_rule_ids={"CONTROL-001": ["CONTROL-PASS", "CONTROL-MISSING"]},
        aggregation={
            "all_required_pass": "COMPLIANT",
            "evidence_missing": "NON_COMPLIANT",
            "partial": "PARTIAL",
            "quality_error": "UNDETERMINED",
        },
    )

    assert [item.rule_id for item in results] == ["CONTROL-PASS", "CONTROL-MISSING"]
    assert len(assessments) == 1
    assert assessments[0].control_id == "CONTROL-001"
    assert assessments[0].verdict == Verdict.NON_COMPLIANT
    assert links and links[0].control_id == "CONTROL-001"
    assert findings and findings[0].rule_id == "CONTROL-MISSING"


def test_registered_builtin_operator_can_use_a_pack_specific_rule_id() -> None:
    evidence_id = uuid4()
    artifact = ParserRegistry().parse(
        hwpx_bytes("접근권한 정책", "문서 유형: policy"),
        evidence_version_id=evidence_id,
        file_name="policy.hwpx",
    )
    assert artifact.ir
    context = RuleContext(
        run_id=uuid4(),
        assessment_period=AssessmentPeriod(start=date(2025, 1, 1), end=date(2025, 12, 31)),
        evidence_versions=[],
        artifacts={evidence_id: artifact},
        facts={evidence_id: extract_facts(artifact.ir)},
    )

    _assessments, _findings, links, results = assess_rules(
        context,
        rule_ids=["ORG-DOCUMENT-IDENTITY"],
        rule_definitions=[
            {
                "rule_id": "ORG-DOCUMENT-IDENTITY",
                "version": "2.0.0",
                "operator": "document_identity",
            }
        ],
    )

    assert results[0].rule_id == "ORG-DOCUMENT-IDENTITY"
    assert results[0].rule_version == "2.0.0"
    assert results[0].status == "PASS"
    assert links and links[0].control_id == "ORG-DOCUMENT-IDENTITY"


def test_conflicting_document_versions_are_not_silently_selected() -> None:
    evidence_id = uuid4()
    artifact = ParserRegistry().parse(
        hwpx_bytes("정책", "버전 1.0", "버전 2.0"),
        evidence_version_id=evidence_id,
        file_name="conflict.hwpx",
    )
    assert artifact.ir
    context = RuleContext(
        run_id=uuid4(),
        assessment_period=AssessmentPeriod(start=date(2025, 1, 1), end=date(2025, 12, 31)),
        evidence_versions=[],
        artifacts={evidence_id: artifact},
        facts={evidence_id: extract_facts(artifact.ir)},
    )

    assessments, findings, _links, results = assess_rules(context, rule_ids=["R-DOC-004"])

    assert results[0].status == "UNDETERMINED"
    assert findings[0].finding_type.value == "FACT_CONFLICT"
    assert assessments[0].reason_code == "FACT_CONFLICT"
