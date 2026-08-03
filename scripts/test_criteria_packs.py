#!/usr/bin/env python3
"""Execute the registered criteria-pack fixture contract without external documents."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import zipfile
from pathlib import Path
from typing import Any
from uuid import uuid4
from xml.sax.saxutils import escape

from ksecproof.criteria import load_criteria_pack
from ksecproof.domain import (
    AssessmentPeriod,
    ControlAssessment,
    EvidenceVersion,
    IRWarning,
    ParseState,
    WarningSeverity,
)
from ksecproof.facts import extract_facts
from ksecproof.parsers import ParserRegistry
from ksecproof.rules import RuleContext, assess_rules

CATEGORIES = ("positive", "negative", "boundary", "ambiguous", "parser-warning", "regression")


BUILTIN_RULE_IDS = {
    "R-DOC-001",
    "R-DOC-002",
    "R-DOC-003",
    "R-DOC-004",
    "R-DOC-005",
    "R-EVD-001",
    "R-EVD-004",
    "R-EVD-002",
    "R-XDOC-001",
    "R-QLT-001",
}


def _hwpx_bytes(text: str | list[str]) -> bytes:
    paragraphs = [text] if isinstance(text, str) else text
    body = "".join(
        f"<hp:p><hp:t>{escape(paragraph)}</hp:t></hp:p>" for paragraph in paragraphs
    )
    section = (
        "<hp:section xmlns:hp='urn:hancom:hwpx'><hp:body>"
        f"{body}"
        "</hp:body></hp:section>"
    ).encode()
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("Contents/content.hpf", "<opf:package xmlns:opf='urn:opf'/>")
        archive.writestr("Contents/section0.xml", section)
    return output.getvalue()


def _warning() -> IRWarning:
    return IRWarning(
        code="PARSER_OUTPUT_DIVERGENCE",
        severity=WarningSeverity.ERROR,
        message="fixture parser warning",
        recoverable=False,
        review_policy="RUN_BLOCK",
    )


def _artifact(
    paragraphs: str | list[str],
    *,
    evidence_type: str = "policy",
    warning: bool = False,
    state: ParseState | None = None,
) -> tuple[EvidenceVersion, Any]:
    data = _hwpx_bytes(paragraphs)
    version_id = uuid4()
    artifact = ParserRegistry().parse(
        data, evidence_version_id=version_id, file_name=f"fixture-{evidence_type}.hwpx"
    )
    if state is not None:
        artifact.state = state
    if warning:
        item = _warning()
        artifact.warnings.append(item)
        if artifact.ir:
            artifact.ir.warnings.append(item.model_copy(deep=True))
    evidence = EvidenceVersion(
        project_id=uuid4(),
        evidence_version_id=version_id,
        object_id=uuid4(),
        file_name=f"fixture-{evidence_type}.hwpx",
        evidence_type=evidence_type,
        sha256=hashlib.sha256(data).hexdigest(),
        size_bytes=len(data),
        parse_state=artifact.state,
    )
    return evidence, artifact


def _builtin_fixture(rule_id: str, category: str) -> tuple[RuleContext, str]:
    valid = ["접근권한 정책", "문서 유형: policy", "시행일: 2025.01.01", "버전 1.0"]
    paragraphs: str | list[str]
    expected = "PASS"
    evidence_specs: list[tuple[str | list[str], str, bool, ParseState | None]] = []

    if rule_id == "R-DOC-001":
        paragraphs = {
            "positive": valid[:2],
            "negative": [],
            "boundary": valid[:2],
            "ambiguous": valid[:2] + ["시행일: 2025.01.01", "시행일: 2025.01.02"],
            "parser-warning": valid[:2],
            "regression": valid[:2] + ["버전 2.0"],
        }[category]
        expected = "FAIL" if category == "negative" else "PASS"
        evidence_specs = [(paragraphs, "policy", category == "parser-warning", None)]
    elif rule_id == "R-DOC-002":
        paragraphs = {
            "positive": valid[:3],
            "negative": ["접근권한 정책"],
            "boundary": ["접근권한 정책", "시행일: 2025.01.01"],
            "ambiguous": ["시행일: 2025.01.01", "시행일: 2025.01.02"],
            "parser-warning": valid[:3],
            "regression": ["시행일: 2025.01.01", "버전 2.0"],
        }[category]
        expected = {"negative": "FAIL", "ambiguous": "UNDETERMINED"}.get(category, "PASS")
        evidence_specs = [(paragraphs, "policy", category == "parser-warning", None)]
    elif rule_id == "R-DOC-003":
        paragraphs = {
            "positive": ["접근권한 정책", "승인 완료"],
            "negative": ["접근권한 정책"],
            "boundary": ["승인 완료"],
            "ambiguous": ["승인 완료", "초안"],
            "parser-warning": ["승인 완료"],
            "regression": ["승인 완료", "버전 2.0"],
        }[category]
        expected = {
            "negative": "FAIL",
            "ambiguous": "UNDETERMINED",
        }.get(category, "PASS")
        evidence_specs = [(paragraphs, "policy", category == "parser-warning", None)]
    elif rule_id == "R-DOC-004":
        paragraphs = {
            "positive": valid,
            "negative": ["접근권한 정책"],
            "boundary": ["버전 1.0"],
            "ambiguous": ["버전 1.0", "버전 2.0"],
            "parser-warning": ["버전 1.0"],
            "regression": ["버전 2.0"],
        }[category]
        expected = {"negative": "FAIL", "ambiguous": "UNDETERMINED"}.get(category, "PASS")
        evidence_specs = [(paragraphs, "policy", category == "parser-warning", None)]
    elif rule_id == "R-DOC-005":
        paragraphs = {
            "positive": ["표지 버전 1.0", "개정이력 버전 1.0"],
            "negative": [],
            "boundary": ["표지 버전 1.0", "개정이력 버전 1.0"],
            "ambiguous": ["표지 버전 1.0", "개정이력 버전 2.0"],
            "parser-warning": ["표지 버전 1.0", "개정이력 버전 1.0"],
            "regression": ["표지 버전 1.0", "개정이력 버전 2.0"],
        }[category]
        expected = "PASS" if category in {"positive", "boundary", "parser-warning"} else "FAIL"
        evidence_specs = [(paragraphs, "policy", category == "parser-warning", None)]
    elif rule_id == "R-EVD-001":
        both = category not in {"negative", "ambiguous"}
        evidence_specs = [
            (["정책 문서", "문서 유형: policy"], "policy", False, None),
        ]
        if both:
            evidence_specs.append(
                (
                    ["결과 문서", "문서 유형: result"],
                    "result",
                    category == "parser-warning",
                    None,
                )
            )
        paragraphs = []
        expected = "PASS" if both else "FAIL"
    elif rule_id == "R-EVD-004":
        paragraphs = {
            "positive": ["수행 결과: 완료"],
            "negative": ["결과 문서"],
            "boundary": ["점검 결과: 완료"],
            "ambiguous": ["결과"],
            "parser-warning": ["수행 결과: 완료"],
            "regression": ["실행 결과: 완료", "버전 2.0"],
        }[category]
        expected = "FAIL" if category in {"negative", "ambiguous"} else "PASS"
        evidence_specs = [(paragraphs, "result", category == "parser-warning", None)]
    elif rule_id == "R-EVD-002":
        paragraphs = {
            "positive": ["평가기간: 2025.01.01~2025.12.31"],
            "negative": ["정책 문서"],
            "boundary": ["평가기간: 2025.12.31~2025.12.31"],
            "ambiguous": ["평가기간: 2025.01.01~2025.06.30", "평가기간: 2025.07.01~2025.12.31"],
            "parser-warning": ["평가기간: 2025.01.01~2025.12.31"],
            "regression": ["평가기간: 2024.01.01~2024.12.31"],
        }[category]
        expected = {
            "negative": "FAIL",
            "ambiguous": "UNDETERMINED",
            "regression": "FAIL",
        }.get(category, "PASS")
        evidence_specs = [(paragraphs, "result", category == "parser-warning", None)]
    elif rule_id == "R-XDOC-001":
        paragraphs = {
            "positive": ["매월", "수행일: 2025.01.15", "수행일: 2025.02.15"],
            "negative": ["매월", "수행일: 2025.01.15"],
            "boundary": ["매월", "수행일: 2025.01.01", "수행일: 2025.02.01"],
            "ambiguous": ["매월", "매주", "수행일: 2025.01.15", "수행일: 2025.01.22"],
            "parser-warning": ["매월", "수행일: 2025.01.15", "수행일: 2025.02.15"],
            "regression": ["매월", "수행일: 2025.01.01", "수행일: 2025.03.01"],
        }[category]
        expected = {
            "negative": "UNDETERMINED",
            "ambiguous": "UNDETERMINED",
            "regression": "FAIL",
        }.get(category, "PASS")
        evidence_specs = [(paragraphs, "policy", category == "parser-warning", None)]
    elif rule_id == "R-QLT-001":
        paragraphs = ["품질 게이트 fixture"]
        quality_state = ParseState.FAILED if category == "negative" else None
        evidence_specs = [
            (paragraphs, "policy", category in {"ambiguous", "parser-warning"}, quality_state)
        ]
        expected = (
            "UNDETERMINED"
            if category in {"negative", "ambiguous", "parser-warning"}
            else "PASS"
        )
    else:
        raise ValueError(f"no built-in fixture adapter for {rule_id}")

    evidence_versions: list[EvidenceVersion] = []
    artifacts: dict[Any, Any] = {}
    facts: dict[Any, Any] = {}
    for spec in evidence_specs:
        evidence, artifact = _artifact(
            spec[0], evidence_type=spec[1], warning=spec[2], state=spec[3]
        )
        if rule_id == "R-QLT-001" and category not in {"negative", "ambiguous", "parser-warning"}:
            # The fixture models a record after the shadow-parser admission gate;
            # the live registry remains fail-closed when that gate is unavailable.
            artifact.warnings = [
                item for item in artifact.warnings if item.code != "SHADOW_PARSER_UNAVAILABLE"
            ]
            if artifact.ir:
                artifact.ir.warnings = [
                    item
                    for item in artifact.ir.warnings
                    if item.code != "SHADOW_PARSER_UNAVAILABLE"
                ]
        evidence_versions.append(evidence)
        artifacts[evidence.evidence_version_id] = artifact
        if artifact.ir:
            facts[evidence.evidence_version_id] = extract_facts(artifact.ir)
    return (
        RuleContext(
            run_id=uuid4(),
            assessment_period=AssessmentPeriod(start="2025-01-01", end="2025-12-31"),
            evidence_versions=evidence_versions,
            artifacts=artifacts,
            facts=facts,
        ),
        expected,
    )


def _case_text(category: str, terms: list[str], minimum_matches: int) -> str:
    phrase = " ".join(terms)
    boundary = " ".join(terms[:minimum_matches])
    if category in {"positive", "regression"}:
        return f"{phrase} 판정: 준수"
    if category == "negative":
        return f"{phrase} 판정: 미준수"
    if category == "boundary":
        return f"{boundary} 판정: 준수"
    if category == "ambiguous":
        return phrase
    return f"{phrase} 판정: 준수"


def _run_case(rule: dict[str, Any], category: str) -> tuple[str, bool]:
    terms = [str(item) for item in rule.get("evidence_terms", []) if str(item).strip()]
    minimum_matches = max(1, int(rule.get("minimum_matches", min(2, len(terms))) or 1))
    data = _hwpx_bytes(_case_text(category, terms, minimum_matches))
    version_id = uuid4()
    artifact = ParserRegistry().parse(
        data, evidence_version_id=version_id, file_name="fixture.hwpx"
    )
    if category == "parser-warning":
        warning = IRWarning(
            code="PARSER_OUTPUT_DIVERGENCE",
            severity=WarningSeverity.ERROR,
            message="fixture parser warning",
            recoverable=False,
            review_policy="RUN_BLOCK",
        )
        artifact.warnings.append(warning)
        if artifact.ir:
            artifact.ir.warnings.append(warning)
    context = RuleContext(
        run_id=uuid4(),
        assessment_period=AssessmentPeriod(start="2025-01-01", end="2025-12-31"),
        evidence_versions=[],
        artifacts={version_id: artifact},
        facts={},
    )
    rule_id = str(rule["rule_id"])
    rule_result: ControlAssessment = assess_rules(
        context,
        rule_ids=[rule_id, "R-QLT-001"] if category == "parser-warning" else [rule_id],
        aggregation={
            "all_required_pass": "COMPLIANT",
            "evidence_missing": "NON_COMPLIANT",
            "partial": "PARTIAL",
            "quality_error": "UNDETERMINED",
        },
        rule_definitions=[rule],
    )[0][0]
    return rule_result.verdict.value, bool(rule_result.evidence_link_ids)


def _run_builtin_case(rule_id: str, category: str) -> tuple[str, bool, str]:
    context, expected = _builtin_fixture(rule_id, category)
    _, _, links, results = assess_rules(context, rule_ids=[rule_id])
    result = results[0]
    return result.status, bool(links), expected


def run_pack(path: Path) -> dict[str, Any]:
    pack = load_criteria_pack(path, development=True)
    failures: list[str] = []
    cases = 0
    contract_only_rules = 0
    for rule in pack.rules:
        rule_id = str(rule.get("rule_id", ""))
        tests = rule.get("tests", {})
        if not isinstance(tests, dict) or any(
            not isinstance(tests.get(category), list) or not tests[category]
            for category in CATEGORIES
        ):
            failures.append(f"{rule_id}: all six fixture categories must contain an ID")
            continue
        for category in CATEGORIES:
            if str(rule.get("operator")) == "document_evidence":
                verdict, linked = _run_case(rule, category)
                expected = {
                    "positive": "COMPLIANT",
                    "negative": "NON_COMPLIANT",
                    "boundary": "COMPLIANT",
                    "ambiguous": "UNDETERMINED",
                    "parser-warning": "UNDETERMINED",
                    "regression": "COMPLIANT",
                }[category]
            elif rule_id in BUILTIN_RULE_IDS:
                verdict, linked, expected = _run_builtin_case(rule_id, category)
            else:
                contract_only_rules += 1
                failures.append(f"{rule_id}: no executable fixture adapter")
                continue
            cases += 1
            if verdict != expected:
                failures.append(f"{rule_id}/{category}: expected {expected}, got {verdict}")
            if expected == "PASS" and rule_id != "R-QLT-001" and not linked:
                failures.append(f"{rule_id}/{category}: positive case has no locator link")
    return {
        "pack_id": pack.pack_id,
        "version": pack.version,
        "rule_count": len(pack.rules),
        "cases": cases,
        "contract_only_rules": contract_only_rules,
        "status": "PASS" if not failures else "FAILED",
        "failures": failures,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", nargs="+", type=Path)
    args = parser.parse_args(argv)
    result = [run_pack(path) for path in args.manifest]
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if all(item["status"] == "PASS" for item in result) else 1


if __name__ == "__main__":
    raise SystemExit(main())
