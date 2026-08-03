from __future__ import annotations

from uuid import uuid4

import pytest

from ksecproof.domain import (
    ControlAssessment,
    EvidenceLink,
    Finding,
    FindingType,
    Locator,
    ReviewState,
    Verdict,
)


def _link() -> EvidenceLink:
    return EvidenceLink(
        control_id="R-TEST",
        evidence_version_id=uuid4(),
        locator=Locator(format="hwpx", source_path="Contents/section0.xml", block_order=0),
        quote="근거",
    )


def _finding(kind: FindingType = FindingType.MISSING_FIELD) -> Finding:
    return Finding(
        finding_type=kind,
        message="gap",
        rule_id="R-TEST",
        requirement_status="partial",
    )


def test_partial_requires_positive_evidence_and_gap() -> None:
    link = _link()
    finding = _finding()
    assessment = ControlAssessment(
        run_id=uuid4(),
        control_id="R-TEST",
        verdict=Verdict.PARTIAL,
        evidence_link_ids=[link.link_id],
        finding_ids=[finding.finding_id],
    )

    assessment.assert_invariants([finding], [link])
    assessment.evidence_link_ids = []
    with pytest.raises(ValueError, match="positive evidence"):
        assessment.assert_invariants([finding], [link])


def test_undetermined_requires_reason_code_and_parser_quality_blocks_proposal() -> None:
    finding = _finding(FindingType.PARSER_WARNING)
    assessment = ControlAssessment(
        run_id=uuid4(),
        control_id="R-TEST",
        verdict=Verdict.UNDETERMINED,
        review_state=ReviewState.MANUAL_REVIEW_REQUIRED,
        finding_ids=[finding.finding_id],
    )
    with pytest.raises(ValueError, match="reason code"):
        assessment.assert_invariants([finding], [])

    assessment.reason_code = "QUALITY_GATE_FAILED"
    assessment.assert_invariants([finding], [])
    assessment.review_state = ReviewState.SYSTEM_PROPOSED
    with pytest.raises(ValueError, match="SYSTEM_PROPOSED"):
        assessment.assert_invariants([finding], [])
