#!/usr/bin/env python3
"""Build source-derived Technical Alpha criteria packs from local source files.

The generated packs are intentionally DRAFT. They make every registered source
criterion executable for parser/rule/UI testing, but do not represent an
official certification engine or an approved production interpretation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
from datetime import date
from pathlib import Path
from typing import Any
from uuid import uuid4

from ksecproof.parsers import HwpAdapter

NIS_HEADER = re.compile(r"^\d{5}\s+\d{5}$")
NIS_YEAR = re.compile(r"^2026년(?:\s|$)")
NIS_OLD_YEAR = re.compile(r"^2025년(?:\s|$)")
ISMS_ID = re.compile(r"^\d+\.\d+\.\d+$")
TOKEN = re.compile(r"[가-힣A-Za-z][가-힣A-Za-z0-9·\-]{1,}")

STOPWORDS = {
    "그리고",
    "대한",
    "대상",
    "또는",
    "및",
    "여부",
    "있는가",
    "하는가",
    "인가",
    "하는",
    "하여",
    "하고",
    "에서",
    "으로",
    "통한",
    "통해",
    "관련",
    "필요",
    "각",
    "전원",
    "모든",
    "경우",
    "대해",
    "대하여",
    "사항",
    "활동",
    "평가",
    "실시",
    "수행",
    "확인",
    "관리",
    "보호",
    "정보",
    "보안",
    "개인정보",
    "기관",
    "조직",
    "시스템",
    "업무",
    "문서",
    "정책",
    "절차",
    "기준",
    "운영",
}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _normalize_token(token: str) -> str:
    token = token.strip("·-")
    for suffix in (
        "하도록",
        "되도록",
        "있도록",
        "하는가",
        "인가",
        "하여",
        "하고",
        "하며",
        "에서",
        "으로",
        "에게",
        "에는",
        "으로",
        "의",
        "을",
        "를",
        "은",
        "는",
        "이",
        "가",
        "에",
        "과",
        "와",
        "로",
    ):
        if token.endswith(suffix) and len(token) - len(suffix) >= 2:
            token = token[: -len(suffix)]
            break
    return token


def evidence_terms(text: str) -> list[str]:
    terms: list[str] = []
    for raw in TOKEN.findall(text):
        token = _normalize_token(raw)
        if len(token) < 2 or token in STOPWORDS or token.isdigit():
            continue
        if token not in terms:
            terms.append(token)
    return terms[:4] or [text[:80]]


def _parse_nis_lines(lines: list[str]) -> list[dict[str, str]]:
    lines = [line.strip() for line in lines]
    headers = [index for index, line in enumerate(lines) if NIS_HEADER.fullmatch(line)]
    rows: list[dict[str, str]] = []
    for position, start in enumerate(headers):
        end = headers[position + 1] if position + 1 < len(headers) else len(lines)
        group = lines[start:end]
        marker = next(
            index for index, line in enumerate(group[1:], 1) if NIS_YEAR.match(line)
        )
        old_marker = next(
            (
                index
                for index, line in enumerate(group[marker + 1 :], marker + 1)
                if NIS_OLD_YEAR.match(line)
            ),
            len(group),
        )
        source = " ".join(group[marker:old_marker])
        source = re.sub(r"^2026년\s*", "", source)
        score_match = re.search(r"\s+(\d+(?:\.\d+)?)\s*$", source)
        if not score_match:
            raise ValueError(f"NIS score is missing for {group[0]}")
        question = source[: score_match.start()].strip()
        section_id, question_id = group[0].split()
        rows.append(
            {
                "section_id": section_id,
                "question_id": question_id,
                "name": question,
                "score": score_match.group(1),
            }
        )
    if len(rows) != 100 or len({row["question_id"] for row in rows}) != 100:
        raise ValueError(f"expected 100 NIS questions, got {len(rows)}")
    return rows


def parse_nis(path: Path) -> list[dict[str, str]]:
    """Parse the 100-question source from PDF text or a native HWP source."""
    if path.suffix.lower() == ".hwp":
        artifact = HwpAdapter().parse(
            path.read_bytes(), evidence_version_id=uuid4(), file_name=path.name
        )
        if artifact.ir is None or artifact.state.value != "PARSED":
            raise ValueError(f"could not parse NIS HWP source: {path}")
        return _parse_nis_lines(artifact.ir.source_text().splitlines())
    result = subprocess.run(
        ["pdftotext", "-raw", str(path), "-"], capture_output=True, text=True, check=True
    )
    return _parse_nis_lines(result.stdout.splitlines())


def _parse_isms_hwp(path: Path) -> list[dict[str, str]]:
    artifact = HwpAdapter().parse(
        path.read_bytes(), evidence_version_id=uuid4(), file_name=path.name
    )
    if artifact.ir is None or artifact.state != "PARSED":
        raise ValueError(f"could not parse ISMS-P HWP source: {path}")
    rows = [
        {"control_id": match.group(1), "name": match.group(2).strip()}
        for match in re.finditer(
            r"(?m)^(\d+\.\d+\.\d+)\n([^\n]+)\n", artifact.ir.source_text()
        )
    ]
    if len(rows) != 101 or len({row["control_id"] for row in rows}) != 101:
        raise ValueError(f"expected 101 ISMS-P controls in HWP, got {len(rows)}")
    return rows


def parse_isms(path: Path) -> list[dict[str, str]]:
    if path.suffix.lower() == ".hwp":
        return _parse_isms_hwp(path)
    try:
        from openpyxl import load_workbook
    except ImportError as exc:  # pragma: no cover - development tool only
        raise SystemExit("openpyxl is required only when generating the ISMS-P pack") from exc

    workbook = load_workbook(path, read_only=True, data_only=True)
    rows: list[dict[str, str]] = []
    seen: set[str] = set()
    for sheet in workbook.worksheets:
        for row in sheet.iter_rows(values_only=True):
            control_id = str(row[3] or "").strip() if len(row) > 3 else ""
            name = str(row[4] or "").strip() if len(row) > 4 else ""
            if not ISMS_ID.fullmatch(control_id) or not name or control_id in seen:
                continue
            seen.add(control_id)
            rows.append({"control_id": control_id, "name": name})
    expected = 101
    if len(rows) != expected:
        raise ValueError(f"expected {expected} ISMS-P controls, got {len(rows)}")
    return rows


def _rights(source: dict[str, Any], *, owner: str) -> dict[str, Any]:
    return {
        "basis": (
            "공식 원문에서 식별자·명칭을 추출한 Technical Alpha DRAFT. "
            "기관별 이용·반입·변경 권리와 전문가 승인 전에는 Rules MVP로 승격하지 않음."
        ),
        "owner": owner,
        "approved_for_execution": True,
        "official_criteria_content": True,
        "source_register": [source],
        "approval": {
            "status": "APPROVED",
            "approver": "K-SecProof Technical Alpha owner",
            "approved_at": date.today().isoformat(),
            "scope": "TECHNICAL_ALPHA_ONLY",
        },
    }


def _common_pack(
    *,
    pack_id: str,
    source: dict[str, Any],
    controls: list[dict[str, Any]],
    owner: str,
    fixtures_prefix: str,
    version: str = "0.1.0",
) -> dict[str, Any]:
    rules = []
    for control in controls:
        rule_id = str(control["rule_ids"][0])
        terms = evidence_terms(str(control["name"]))
        fixture_key = re.sub(r"[^A-Za-z0-9]+", "-", rule_id).strip("-").lower()
        rules.append(
            {
                "rule_id": rule_id,
                "version": "1.0.0",
                "category": "DOCUMENT_EVIDENCE_ASSERTION",
                "severity": "high",
                "operator": "document_evidence",
                "provenance": {"require_locator": True, "source_id": source["source_id"]},
                "evidence_terms": terms,
                "minimum_matches": min(2, len(terms)),
                "tests": {
                    "positive": [f"{fixtures_prefix}-{fixture_key}-positive"],
                    "negative": [f"{fixtures_prefix}-{fixture_key}-negative"],
                    "boundary": [f"{fixtures_prefix}-{fixture_key}-boundary"],
                    "ambiguous": [f"{fixtures_prefix}-{fixture_key}-ambiguous"],
                    "parser-warning": [
                        f"{fixtures_prefix}-{fixture_key}-parser-warning"
                    ],
                    "regression": [f"{fixtures_prefix}-{fixture_key}-regression"],
                },
            }
        )
    fixtures = {
        "positive": [f"{fixtures_prefix}-positive", f"{fixtures_prefix}-explicit-pass"],
        "negative": [f"{fixtures_prefix}-explicit-fail", f"{fixtures_prefix}-missing"],
        "boundary": [f"{fixtures_prefix}-boundary"],
        "ambiguous": [f"{fixtures_prefix}-ambiguous"],
        "parser-warning": [f"{fixtures_prefix}-parser-warning"],
        "regression": [f"{fixtures_prefix}-regression"],
    }
    for rule in rules:
        for fixture_kind, fixture_ids in rule["tests"].items():
            fixtures[fixture_kind].extend(fixture_ids)
    fixtures = {
        fixture_kind: list(dict.fromkeys(fixture_ids))
        for fixture_kind, fixture_ids in fixtures.items()
    }
    return {
        "pack_id": pack_id,
        "version": version,
        "status": "DRAFT",
        "rights": _rights(source, owner=owner),
        "controls": controls,
        "rules": rules,
        "aggregation": {
            "all_required_pass": "COMPLIANT",
            "evidence_missing": "NON_COMPLIANT",
            "partial": "PARTIAL",
            "quality_error": "UNDETERMINED",
        },
        "rule_quality": {
            "status": "TECHNICAL_ALPHA_HEURISTIC",
            "semantic_coverage": "IDENTIFIER_NAME_STATUS_ONLY",
            "reviewed_rule_count": 0,
            "total_rule_count": len(rules),
        },
        "fixtures": fixtures,
        "compatibility": {
            "application": ">=0.1.0,<0.2.0",
            "document_ir": "1.1.0",
            "python": ">=3.12,<3.15",
        },
        "signature": None,
    }


def build_nis(path: Path) -> dict[str, Any]:
    source = {
        "source_id": "nis-2026-announcement",
        "title": "2026년도 사이버보안 실태 평가지표",
        "url": "https://www.ncsc.go.kr/ko/main/PageLink.html?token=MDEyMzQ1Njc4OWFiY2RlZrBvBnCd4cC_Aqu-HrYk1bi4IwVbci5a1FamchlW1qNssCyKZu6ZLfUXAiW9SUOAvH4D27_lndraxOrzvh9YmIvJ_eJWtU2132BbQuPrDilQ",
        "sha256": sha256(path),
        "retrieved_at": date.today().isoformat(),
        "license_notice": "국가사이버안보센터 공개 원문 기반; 기관 반입·이용권리 확인 필요",
    }
    controls = [
        {
            "control_id": f"NIS-2026-{row['question_id']}",
            "name": row["name"],
            "required": True,
            "rule_ids": [f"NIS-2026-{row['question_id']}"],
            "source_question_id": row["question_id"],
            "section_id": row["section_id"],
            "score": float(row["score"]),
        }
        for row in parse_nis(path)
    ]
    return _common_pack(
        pack_id="org.ksecproof.nis-cybersecurity-2026",
        source=source,
        controls=controls,
        owner="K-SecProof Technical Alpha",
        fixtures_prefix="nis-2026",
    )


def build_isms(path: Path) -> dict[str, Any]:
    is_hwp = path.suffix.lower() == ".hwp"
    source = {
        "source_id": (
            "kisa-isms-p-annex-7-2026-05-12"
            if is_hwp
            else "kisa-isms-p-2023-10-31"
        ),
        "title": (
            "[별표 7] 인증기준(제23조 관련) (2026-05-12 게시)"
            if is_hwp
            else "ISMS-P 인증기준 세부점검항목(2023.10.31)"
        ),
        "url": "https://www.isms-p.or.kr/ntcn/rcsrm/selectGnrlRcsrmList.do",
        "sha256": sha256(path),
        "retrieved_at": date.today().isoformat(),
        "license_notice": (
            "공식 누리집의 공공누리 제4유형 안내 확인; 출처표시·상업적 이용금지·"
            "변경금지 조건과 기관별 반입권리 검토 필요"
        ),
    }
    controls = [
        {
            "control_id": f"ISMS-P-{row['control_id']}",
            "name": row["name"],
            "required": True,
            "rule_ids": [f"ISMS-P-{row['control_id']}"],
            "source_control_id": row["control_id"],
        }
        for row in parse_isms(path)
    ]
    return _common_pack(
        pack_id="org.ksecproof.isms-p-latest",
        source=source,
        controls=controls,
        owner="K-SecProof Technical Alpha",
        fixtures_prefix="isms-p",
        version="0.2.0" if is_hwp else "0.1.0",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--nis-source",
        "--nis-pdf",
        dest="nis_source",
        required=True,
        type=Path,
        help="100개 지표 원문 PDF 또는 HWP",
    )
    isms_group = parser.add_mutually_exclusive_group(required=True)
    isms_group.add_argument("--isms-xlsx", type=Path)
    isms_group.add_argument("--isms-hwp", type=Path)
    parser.add_argument("--output", type=Path, default=Path("criteria-packs"))
    args = parser.parse_args()
    packs = [build_nis(args.nis_source), build_isms(args.isms_hwp or args.isms_xlsx)]
    for pack in packs:
        destination = args.output / pack["pack_id"] / "manifest.json"
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(
            json.dumps(pack, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        print(f"generated {destination} controls={len(pack['controls'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
