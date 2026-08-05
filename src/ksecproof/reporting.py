"""Immutable JSON/HTML/PDF report snapshots."""

from __future__ import annotations

import base64
import hashlib
import html
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .canonical import canonical_bytes, canonical_hash, sha256_bytes
from .domain import (
    AssessmentRun,
    ControlAssessment,
    EvidenceLink,
    Finding,
    Project,
    ReportSnapshot,
)

DISCLAIMER = (
    "본 결과는 K-SecProof Technical Alpha의 결정적 사전점검 제안이며 "
    "공식 인증·심사·ISMS-P 적합성 판단이 아닙니다. 입력 자료와 파서 품질, "
    "기준팩 권리 및 사람의 검토 상태를 별도로 확인해야 합니다."
)
SENSITIVE_EXPORT_WARNING = (
    "주의: 이 보고서는 민감정보가 포함될 수 있습니다. 기관 승인된 보안 저장소와 "
    "반출 절차를 사용하고 외부 공유를 금지하십시오."
)


class Signer:
    def __init__(self, *, required: bool = False) -> None:
        loaded = self._load_key()
        if required and loaded is None:
            raise ValueError("KSECPROOF_SIGNING_KEY_B64 is required in production")
        self.private_key = loaded or Ed25519PrivateKey.generate()

    @staticmethod
    def _load_key() -> Ed25519PrivateKey | None:
        raw = os.getenv("KSECPROOF_SIGNING_KEY_B64")
        if not raw:
            return None
        try:
            return Ed25519PrivateKey.from_private_bytes(base64.b64decode(raw))
        except Exception as exc:
            raise ValueError(
                "KSECPROOF_SIGNING_KEY_B64 must contain an Ed25519 private key"
            ) from exc

    def sign(self, payload: dict[str, Any]) -> tuple[str, str]:
        signature = self.private_key.sign(canonical_bytes(payload))
        public_key = self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return base64.b64encode(signature).decode("ascii"), base64.b64encode(public_key).decode(
            "ascii"
        )


def _pdf_escape(value: str) -> str:
    return (
        value.encode("ascii", "replace")
        .decode("ascii")
        .replace("\\", "\\\\")
        .replace("(", "\\(")
        .replace(")", "\\)")
    )


def _minimal_pdf(lines: list[str]) -> bytes:
    # Technical Alpha fallback keeps report generation deterministic when the
    # pinned Chromium bundle is not installed. Production mode rejects it.
    content = (
        "BT /F1 9 Tf 48 760 Td "
        # Keep every verdict and finding in the fallback artifact.  The
        # Technical Alpha renderer may overflow a page, but it must not
        # silently omit report content before the pinned Chromium profile is
        # installed.
        + " ".join(f"({_pdf_escape(line)}) Tj 0 -14 Td" for line in lines)
        + " ET"
    )
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        f"<< /Length {len(content.encode('ascii'))} >>\nstream\n{content}\nendstream".encode(
            "ascii"
        ),
    ]
    output = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for index, obj in enumerate(objects, start=1):
        offsets.append(len(output))
        output.extend(f"{index} 0 obj\n".encode("ascii"))
        output.extend(obj)
        output.extend(b"\nendobj\n")
    xref = len(output)
    output.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii"))
    output.extend("".join(f"{offset:010d} 00000 n \n" for offset in offsets[1:]).encode("ascii"))
    output.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(output)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _pinned_report_assets() -> tuple[str | None, Path | None]:
    production = os.getenv("KSECPROOF_ENV", "development") == "production"
    chromium = os.getenv("KSECPROOF_CHROMIUM") or shutil.which("chromium") or shutil.which(
        "chromium-browser"
    )
    if chromium and (Path(chromium).is_symlink() or not Path(chromium).is_file()):
        chromium = None
    font_value = os.getenv("KSECPROOF_FONT_PATH")
    font = Path(font_value) if font_value else None
    if font and (font.is_symlink() or not font.is_file()):
        font = None
    if not production:
        return chromium, font
    if not chromium:
        raise RuntimeError("고정 Chromium이 없어 production PDF를 만들 수 없습니다.")
    expected_chromium = os.getenv("KSECPROOF_CHROMIUM_SHA256", "").strip().lower()
    if len(expected_chromium) != 64 or any(
        char not in "0123456789abcdef" for char in expected_chromium
    ):
        raise RuntimeError("production PDF에는 Chromium SHA-256 pin이 필요합니다.")
    if _sha256_file(Path(chromium)) != expected_chromium:
        raise RuntimeError("production PDF Chromium SHA-256이 일치하지 않습니다.")
    if not font:
        raise RuntimeError("production PDF에는 Noto Sans KR 폰트 경로가 필요합니다.")
    expected_font = os.getenv("KSECPROOF_FONT_SHA256", "").strip().lower()
    if len(expected_font) != 64 or any(char not in "0123456789abcdef" for char in expected_font):
        raise RuntimeError("production PDF에는 폰트 SHA-256 pin이 필요합니다.")
    if _sha256_file(font) != expected_font:
        raise RuntimeError("production PDF 폰트 SHA-256이 일치하지 않습니다.")
    return chromium, font


def render_pdf(html_content: str, lines: list[str]) -> bytes:
    production = os.getenv("KSECPROOF_ENV", "development") == "production"
    chromium, font = _pinned_report_assets()
    if chromium:
        with tempfile.TemporaryDirectory(prefix="ksecproof-report-") as directory:
            source = Path(directory) / "report.html"
            target = Path(directory) / "report.pdf"
            rendered_html = html_content
            if font:
                packaged_font = Path(directory) / "NotoSansKR.ttf"
                shutil.copy2(font, packaged_font)
                rendered_html = (
                    "<style>@font-face{font-family:'Noto Sans KR';"
                    "src:url('NotoSansKR.ttf') format('truetype');}"
                    "html,body,pre,table{font-family:'Noto Sans KR',sans-serif;}</style>"
                    + html_content
                )
            source.write_text(rendered_html, encoding="utf-8")
            command = [
                chromium,
                "--headless",
                "--disable-gpu",
                "--disable-extensions",
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-sync",
                "--disable-default-apps",
                "--no-first-run",
                f"--user-data-dir={Path(directory) / 'chromium-profile'}",
                f"--print-to-pdf={target}",
                str(source),
            ]
            if not production:
                command.insert(2, "--no-sandbox")
            result = subprocess.run(
                command,
                capture_output=True,
                timeout=120,
                check=False,
            )
            if result.returncode == 0 and target.is_file():
                return target.read_bytes()
    if production:
        raise RuntimeError("고정 Chromium PDF 렌더링에 실패했습니다.")
    return _minimal_pdf(lines)


def build_report(
    project: Project,
    run: AssessmentRun,
    assessments: list[ControlAssessment],
    findings: list[Finding],
    manifest: dict[str, Any],
    signer: Signer,
    revision: int,
    *,
    report_state: str = "DRAFT",
    links: list[EvidenceLink] | None = None,
    stage: str = "TECHNICAL_ALPHA",
) -> ReportSnapshot:
    stage = stage.strip().upper()
    if stage not in {"TECHNICAL_ALPHA", "RULES_MVP", "PILOT"}:
        raise ValueError("unsupported report stage")
    stage_label = {
        "TECHNICAL_ALPHA": "Technical Alpha",
        "RULES_MVP": "Rules MVP",
        "PILOT": "Pilot",
    }[stage]
    report_disclaimer = DISCLAIMER.replace("Technical Alpha", stage_label)
    sensitive_export_warning = (
        SENSITIVE_EXPORT_WARNING
        if project.data_classification in {"SENSITIVE", "ORG_DEFINED"}
        else None
    )
    links = links or []
    unresolved = sum(item.verdict == "UNDETERMINED" for item in assessments)
    manual = sum(item.review_state == "MANUAL_REVIEW_REQUIRED" for item in assessments)
    framework_statuses = [item.get("execution_status") for item in manifest.get("frameworks", [])]
    pack_statuses = [item.get("criteria_pack_status") for item in manifest.get("frameworks", [])]
    criteria_status = (
        "TECHNICAL_ALPHA_DRAFT"
        if "DRAFT" in pack_statuses
        else
        "MIXED"
        if "READY" in framework_statuses and any(item != "READY" for item in framework_statuses)
        else "CONFIGURED"
        if "READY" in framework_statuses
        else "DEVELOPMENT_ONLY"
    )
    payload: dict[str, Any] = {
        "project_id": str(project.project_id),
        "run_id": str(run.run_id),
        "revision": revision,
        "report_state": report_state,
        "stage": stage,
        "criteria_pack_status": criteria_status,
        "frameworks": manifest.get("frameworks", []),
        "disclaimer": report_disclaimer,
        "data_classification": project.data_classification,
        "sensitive_export_warning": sensitive_export_warning,
        "unresolved_count": unresolved,
        "manual_review_count": manual,
        "execution_manifest": manifest,
        "assessments": [
            {
                "control_id": item.control_id,
                "framework_id": item.framework_id,
                "verdict": item.verdict,
                "review_state": item.review_state,
                "applicability": item.applicability,
                "finding_ids": [str(value) for value in item.finding_ids],
                "evidence_link_ids": [str(value) for value in item.evidence_link_ids],
                "proposal_reason": item.proposal_reason,
                "reason_code": item.reason_code,
            }
            for item in assessments
        ],
        "findings": [
            {
                "finding_id": str(item.finding_id),
                "finding_type": item.finding_type,
                "message": item.message,
                "rule_id": item.rule_id,
            }
            for item in findings
        ],
        "evidence_links": [
            {
                "link_id": str(item.link_id),
                "control_id": item.control_id,
                "evidence_version_id": str(item.evidence_version_id),
                "locator": item.locator.model_dump(mode="json"),
                "quote": item.quote,
                "relation": item.relation,
            }
            for item in links
        ],
    }
    snapshot_hash = canonical_hash(payload)
    rows = "".join(
        f"<tr><td>{html.escape(item['framework_id'])}</td><td>{html.escape(item['control_id'])}</td><td>{html.escape(str(item['verdict']))}</td><td>{html.escape(str(item['review_state']))}</td></tr>"
        for item in payload["assessments"]
    )
    finding_rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(item['finding_id']))}</td>"
        f"<td>{html.escape(str(item['finding_type']))}</td>"
        f"<td>{html.escape(str(item['message']))}</td>"
        f"<td>{html.escape(str(item['rule_id']))}</td>"
        "</tr>"
        for item in payload["findings"]
    )
    link_rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(item['control_id']))}</td>"
        f"<td>{html.escape(str(item['evidence_version_id']))}</td>"
        f"<td>{html.escape(json.dumps(item['locator'], ensure_ascii=False, sort_keys=True))}</td>"
        f"<td>{html.escape(str(item['quote']))}</td>"
        "</tr>"
        for item in payload["evidence_links"]
    )
    manifest_html = html.escape(
        json.dumps(payload["execution_manifest"], ensure_ascii=False, sort_keys=True, indent=2)
    )
    framework_html = html.escape(
        json.dumps(payload["frameworks"], ensure_ascii=False, sort_keys=True, indent=2)
    )
    criteria_rows = []
    assessments_by_key = {
        (item["framework_id"], item["control_id"]): item for item in payload["assessments"]
    }
    for framework in payload["frameworks"]:
        criteria = framework.get("criteria", [])
        if not criteria:
            display_name = str(
                framework.get("display_name", framework.get("framework_id", ""))
            )
            criteria_rows.append(
                "<tr>"
                f"<td>{html.escape(display_name)}</td>"
                "<td>-</td><td>공식 실행 기준팩 미등록</td><td>-</td>"
                "<td>-</td><td>UNMEASURED</td><td>-</td></tr>"
            )
            continue
        for criterion in criteria:
            item = assessments_by_key.get(
                (framework.get("framework_id"), criterion.get("control_id")), {}
            )
            criteria_rows.append(
                "<tr>"
                f"<td>{html.escape(str(framework.get('display_name', '')))}</td>"
                f"<td>{html.escape(str(criterion.get('control_id', '')))}</td>"
                f"<td>{html.escape(str(criterion.get('name', '')))}</td>"
                f"<td>{'필수' if criterion.get('required') else '선택'}</td>"
                f"<td>{html.escape(str(item.get('applicability', 'APPLICABLE')))}</td>"
                f"<td>{html.escape(str(item.get('verdict', 'UNMEASURED')))}</td>"
                f"<td>{html.escape(str(item.get('review_state', '-')))}</td>"
                "</tr>"
            )
    criteria_html = "".join(criteria_rows)
    sensitive_html = (
        f"<p><strong>{html.escape(sensitive_export_warning)}</strong></p>"
        if sensitive_export_warning
        else ""
    )
    html_content = (
        "<!doctype html><html lang='ko'><meta charset='utf-8'>"
        f"<title>K-SecProof report</title><h1>K-SecProof {html.escape(stage_label)}</h1>"
        f"<h2>보고서 상태: {html.escape(report_state)}</h2>"
        f"<p>{html.escape(report_disclaimer)}</p>"
        f"{sensitive_html}"
        f"<p>미해결: {unresolved} / 수동검토: {manual}</p>"
        "<h2>Evaluation tracks</h2>"
        f"<pre>{framework_html}</pre>"
        "<h2>기준별 기준표</h2>"
        "<table><thead><tr><th>기준</th><th>기준 ID</th><th>기준명</th>"
        f"<th>요구</th><th>적용성</th><th>판정</th><th>검토상태</th></tr></thead><tbody>{criteria_html}</tbody></table>"
        "<table><thead><tr><th>Framework</th><th>Control</th><th>Verdict</th>"
        f"<th>Review</th></tr></thead><tbody>{rows}</tbody></table>"
        "<h2>Findings</h2><table><thead><tr><th>ID</th><th>Type</th>"
        f"<th>Message</th><th>Rule</th></tr></thead><tbody>{finding_rows}</tbody></table>"
        "<h2>Evidence links</h2><table><thead><tr><th>Control</th><th>Evidence version</th>"
        f"<th>Locator</th><th>Quote</th></tr></thead><tbody>{link_rows}</tbody></table>"
        f"<h2>Execution manifest</h2><pre>{manifest_html}</pre>"
        f"<p>snapshot_sha256: {snapshot_hash}</p>"
    )
    pdf_lines = [
        f"K-SecProof {stage_label}",
        f"report_state={report_state}",
        report_disclaimer,
        f"project={project.project_id} run={run.run_id}",
        f"unresolved={unresolved} manual_review={manual}",
        *([sensitive_export_warning] if sensitive_export_warning else []),
        *[
            f"{item.framework_id} {item.control_id}: {item.verdict} / {item.review_state}"
            for item in assessments
        ],
        *[
            f"criteria={framework.get('framework_id')} {criterion.get('control_id')} "
            f"{criterion.get('name')}"
            for framework in payload["frameworks"]
            for criterion in framework.get("criteria", [])
        ],
        *[
            f"finding={item['finding_id']} type={item['finding_type']} "
            f"rule={item['rule_id']} {item['message']}"
            for item in payload["findings"]
        ],
        *[
            f"link={item['link_id']} evidence={item['evidence_version_id']} "
            f"locator={json.dumps(item['locator'], ensure_ascii=False, sort_keys=True)} "
            f"quote={item['quote']}"
            for item in payload["evidence_links"]
        ],
        f"manifest_hash={manifest.get('manifest_hash', '')}",
        f"snapshot_sha256={snapshot_hash}",
    ]
    pdf_content = render_pdf(html_content, pdf_lines)
    artifact_hashes = {
        "json": snapshot_hash,
        "html": sha256_bytes(html_content.encode("utf-8")),
        "pdf": sha256_bytes(pdf_content),
    }
    signature, public_key = signer.sign(
        {
            "snapshot_hash": snapshot_hash,
            "payload": payload,
            "artifact_hashes": artifact_hashes,
        }
    )
    return ReportSnapshot(
        project_id=project.project_id,
        run_id=run.run_id,
        revision=revision,
        report_state=report_state,
        snapshot_hash=snapshot_hash,
        signature=signature,
        public_key=public_key,
        artifact_hashes=artifact_hashes,
        disclaimer=report_disclaimer,
        unresolved_count=unresolved,
        manual_review_count=manual,
        json_content=payload,
        html_content=html_content,
        pdf_content=pdf_content,
    )
