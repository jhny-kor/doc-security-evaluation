"""Evaluation-track metadata kept separate from executable criteria packs."""

from __future__ import annotations

from copy import deepcopy
from typing import Any

COMMON_QUALITY_FRAMEWORK_ID = "common-document-quality"
DEFAULT_FRAMEWORK_IDS = (
    "nis-cybersecurity-2026",
    "isms-p-latest",
)


# Bundled packs are source-derived Technical Alpha drafts. Production still
# requires an institution-approved replacement through the environment below.
_FRAMEWORKS: tuple[dict[str, Any], ...] = (
    {
        "framework_id": "nis-cybersecurity-2026",
        "display_name": "국정원 사이버보안 실태평가 2026",
        "official_name": "2026년도 사이버보안 실태 평가지표",
        "version_label": "2026",
        "source_name": "국가정보원 공식 발표",
        "source_url": "https://www.ncsc.go.kr/ko/main/PageLink.html?token=MDEyMzQ1Njc4OWFiY2RlZrBvBnCd4cC_Aqu-HrYk1bi4IwVbci5a1FamchlW1qNssCyKZu6ZLfUXAiW9SUOAvH4D27_lndraxOrzvh9YmIvJ_eJWtU2132BbQuPrDilQ",
        "source_verified_at": "2026-08-05",
        "criteria_pack_env": "KSECPROOF_NIS_2026_CRITERIA_PACK",
        "criteria_pack_id": "org.ksecproof.nis-cybersecurity-2026",
        "description": (
            "등록된 Technical Alpha 기준팩으로 항목별 근거 검색과 상태 제안을 "
            "표시합니다. 운영 승격에는 기관 권리·전문가 승인이 필요합니다."
        ),
    },
    {
        "framework_id": "isms-p-latest",
        "display_name": "ISMS-P 인증기준 최신 확인본",
        "official_name": "ISMS-P 인증기준 및 세부점검항목",
        "version_label": "별표 7 인증기준 2026-05-12 게시(101개) · 2026-08-04 공식 자료실 확인",
        "source_name": "한국인터넷진흥원 ISMS-P 누리집",
        "source_url": "https://www.isms-p.or.kr/ntcn/rcsrm/selectGnrlRcsrmList.do",
        "source_verified_at": "2026-08-04",
        "criteria_pack_env": "KSECPROOF_ISMS_P_CRITERIA_PACK",
        "criteria_pack_id": "org.ksecproof.isms-p-latest",
        "description": (
            "현재 공식 자료실의 별표 7 인증기준을 Technical Alpha 기준팩으로 등록해 "
            "통제별 근거 검색과 상태 제안을 수행합니다."
        ),
    },
)


def framework_catalog() -> list[dict[str, Any]]:
    """Return a copy so callers cannot mutate the process-wide catalog."""
    return deepcopy(list(_FRAMEWORKS))


def framework_definition(framework_id: str) -> dict[str, Any] | None:
    for item in _FRAMEWORKS:
        if item["framework_id"] == framework_id:
            return deepcopy(item)
    return None
