#!/usr/bin/env python3
"""Execute the registered criteria-pack fixture contract without external documents."""

from __future__ import annotations

import argparse
import io
import json
import zipfile
from pathlib import Path
from typing import Any
from uuid import uuid4

from ksecproof.criteria import load_criteria_pack
from ksecproof.domain import AssessmentPeriod, ControlAssessment, IRWarning, WarningSeverity
from ksecproof.parsers import ParserRegistry
from ksecproof.rules import RuleContext, assess_rules

CATEGORIES = ("positive", "negative", "boundary", "ambiguous", "parser-warning", "regression")


def _hwpx_bytes(text: str) -> bytes:
    section = (
        "<hp:section xmlns:hp='urn:hancom:hwpx'><hp:body>"
        f"<hp:p><hp:t>{text}</hp:t></hp:p>"
        "</hp:body></hp:section>"
    ).encode()
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("Contents/content.hpf", "<opf:package xmlns:opf='urn:opf'/>")
        archive.writestr("Contents/section0.xml", section)
    return output.getvalue()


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
        if str(rule.get("operator")) != "document_evidence":
            # The common deterministic operators are covered by unit/integration
            # tests; this runner only executes the document-evidence fixture
            # contract until rule-specific fixture adapters exist.
            contract_only_rules += 1
            cases += len(CATEGORIES)
            continue
        for category in CATEGORIES:
            verdict, linked = _run_case(rule, category)
            cases += 1
            expected = {
                "positive": "COMPLIANT",
                "negative": "NON_COMPLIANT",
                "boundary": "COMPLIANT",
                "ambiguous": "UNDETERMINED",
                "parser-warning": "UNDETERMINED",
                "regression": "COMPLIANT",
            }[category]
            if verdict != expected:
                failures.append(f"{rule_id}/{category}: expected {expected}, got {verdict}")
            if category in {"positive", "boundary", "regression"} and not linked:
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
