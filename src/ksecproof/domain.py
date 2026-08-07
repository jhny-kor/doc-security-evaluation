"""Domain contracts shared by parsing, rules, API, and reports.

The models intentionally keep the Technical Alpha boundary explicit: a system
proposal is not a human decision, and unsupported input is never silently
treated as an empty document.
"""

from __future__ import annotations

from datetime import UTC, date, datetime
from enum import StrEnum
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator


def utcnow() -> datetime:
    return datetime.now(UTC)


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class ParseState(StrEnum):
    QUEUED = "QUEUED"
    SCANNING = "SCANNING"
    PARSING = "PARSING"
    PARSED = "PARSED"
    OCR_REQUIRED = "OCR_REQUIRED"
    PASSWORD_REQUIRED = "PASSWORD_REQUIRED"
    DRM_BLOCKED = "DRM_BLOCKED"
    MANUAL_EXTRACTION_REQUIRED = "MANUAL_EXTRACTION_REQUIRED"
    CANCELLED = "CANCELLED"
    FAILED = "FAILED"


class Verdict(StrEnum):
    COMPLIANT = "COMPLIANT"
    PARTIAL = "PARTIAL"
    NON_COMPLIANT = "NON_COMPLIANT"
    UNDETERMINED = "UNDETERMINED"


class ReviewState(StrEnum):
    SYSTEM_PROPOSED = "SYSTEM_PROPOSED"
    MANUAL_REVIEW_REQUIRED = "MANUAL_REVIEW_REQUIRED"
    REVIEW_APPROVED = "REVIEW_APPROVED"
    REVIEW_OVERRIDDEN = "REVIEW_OVERRIDDEN"


class Applicability(StrEnum):
    APPLICABLE = "APPLICABLE"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    UNDECIDED = "UNDECIDED"


class WarningSeverity(StrEnum):
    INFO = "INFO"
    WARN = "WARN"
    ERROR = "ERROR"
    FATAL = "FATAL"


class FindingType(StrEnum):
    MISSING_EVIDENCE = "MISSING_EVIDENCE"
    MISSING_FIELD = "MISSING_FIELD"
    OUT_OF_PERIOD = "OUT_OF_PERIOD"
    UNAPPROVED_DOCUMENT = "UNAPPROVED_DOCUMENT"
    VERSION_MISMATCH = "VERSION_MISMATCH"
    CROSS_DOCUMENT_CONFLICT = "CROSS_DOCUMENT_CONFLICT"
    MISSING_EXECUTION_RESULT = "MISSING_EXECUTION_RESULT"
    INSUFFICIENT_FREQUENCY = "INSUFFICIENT_FREQUENCY"
    PARSER_WARNING = "PARSER_WARNING"
    PARSER_DIVERGENCE = "PARSER_DIVERGENCE"
    INVALID_LOCATOR = "INVALID_LOCATOR"
    OCR_REQUIRED = "OCR_REQUIRED"
    INVALID_QUOTE = "INVALID_QUOTE"
    FACT_CONFLICT = "FACT_CONFLICT"
    MANUAL_REVIEW = "MANUAL_REVIEW"
    CONTROL_FAILURE = "CONTROL_FAILURE"


class Locator(StrictModel):
    format: str
    source_path: str | None = None
    section_index: int | None = Field(default=None, ge=0)
    paragraph_index: int | None = Field(default=None, ge=0)
    block_order: int | None = Field(default=None, ge=0)
    char_range: dict[str, int] | None = None
    table: dict[str, int] | None = None
    page: dict[str, int | bool] | None = None
    bbox: dict[str, float | str] | None = None

    def points_to_source(self) -> bool:
        return bool(
            self.source_path
            or self.page
            or self.table
            or self.paragraph_index is not None
            or self.block_order is not None
        )


class Provenance(StrictModel):
    parser_id: str
    parser_version: str
    extraction_path: str
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)


class IRWarning(StrictModel):
    warning_id: UUID = Field(default_factory=uuid4)
    code: str
    severity: WarningSeverity
    message: str
    details: dict[str, Any] = Field(default_factory=dict)
    locator: Locator | None = None
    affected_block_ids: list[str] = Field(default_factory=list)
    recoverable: bool = False
    review_policy: Literal["NONE", "DOCUMENT_REVIEW", "CONTROL_REVIEW", "RUN_BLOCK"] = "NONE"


class TableCell(StrictModel):
    cell_id: str
    row: int = Field(ge=0)
    col: int = Field(ge=0)
    row_span: int = Field(default=1, ge=1)
    col_span: int = Field(default=1, ge=1)
    block_ids: list[str] = Field(default_factory=list)
    raw_text: str = ""
    normalized_text: str = ""
    is_header: bool = False


class TableData(StrictModel):
    rows: int = Field(ge=0)
    cols: int = Field(ge=0)
    caption_block_ids: list[str] = Field(default_factory=list)
    cells: list[TableCell] = Field(default_factory=list)


class Block(StrictModel):
    block_id: str
    kind: Literal[
        "paragraph",
        "heading",
        "list",
        "table",
        "shape_text",
        "image",
        "footnote",
        "endnote",
        "header",
        "footer",
        "page_break",
        "unknown",
    ]
    order: int = Field(ge=0)
    raw_text: str = ""
    normalized_text: str = ""
    children: list[str] = Field(default_factory=list)
    parent_id: str | None = None
    style: dict[str, Any] = Field(default_factory=dict)
    locator: Locator
    provenance: Provenance
    flags: list[str] = Field(default_factory=list)
    table: TableData | None = None


class DocumentSource(StrictModel):
    file_name: str
    mime_type: str
    file_type: Literal["hwp", "hwpx", "pdf", "unknown"]
    sha256: str
    size_bytes: int = Field(ge=0)
    ingested_at: datetime = Field(default_factory=utcnow)


class ParserInfo(StrictModel):
    adapter_id: str
    package_version: str
    upstream_commit: str | None = None
    artifact_sha256: str | None = None
    options_hash: str


class DocumentIR(StrictModel):
    schema_version: Literal["1.1.0"] = "1.1.0"
    document_id: UUID = Field(default_factory=uuid4)
    evidence_version_id: UUID
    source: DocumentSource
    parser: ParserInfo
    metadata: dict[str, Any] = Field(default_factory=dict)
    sections: list[dict[str, Any]] = Field(default_factory=list)
    blocks: list[Block] = Field(default_factory=list)
    assets: list[dict[str, Any]] = Field(default_factory=list)
    warnings: list[IRWarning] = Field(default_factory=list)
    statistics: dict[str, Any] = Field(default_factory=dict)
    canonical_hash: str = ""

    @field_validator("canonical_hash")
    @classmethod
    def hash_is_hex(cls, value: str) -> str:
        if value and (len(value) != 64 or any(char not in "0123456789abcdef" for char in value)):
            raise ValueError("canonical_hash must be a SHA-256 hex digest")
        return value

    def source_text(self) -> str:
        return "\n".join(
            block.raw_text for block in sorted(self.blocks, key=lambda item: item.order)
        )

    def has_quality_blocker(self) -> bool:
        return any(
            warning.severity in {WarningSeverity.ERROR, WarningSeverity.FATAL}
            for warning in self.warnings
        ) or any(not block.locator.points_to_source() for block in self.blocks if block.raw_text)


class ParseArtifact(StrictModel):
    evidence_version_id: UUID
    detected_type: str
    state: ParseState
    adapter_id: str
    adapter_version: str
    raw_metadata: dict[str, Any] = Field(default_factory=dict)
    warnings: list[IRWarning] = Field(default_factory=list)
    ir: DocumentIR | None = None
    error_code: str | None = None


class ExtractedFact(StrictModel):
    fact_id: UUID = Field(default_factory=uuid4)
    document_ir_hash: str
    fact_type: str
    raw_value: str
    normalized_value: Any
    value_type: Literal["string", "date", "integer", "number", "boolean", "enum", "list"]
    source_span_ids: list[str] = Field(default_factory=list)
    extractor_id: str = "deterministic-fact-extractor"
    extractor_version: str = "1.0.0"
    method: str = "regex_context"
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    ambiguity_codes: list[str] = Field(default_factory=list)


class EvidenceLink(StrictModel):
    link_id: UUID = Field(default_factory=uuid4)
    control_id: str
    evidence_version_id: UUID
    locator: Locator
    quote: str
    relation: Literal["SUPPORTS", "CONTRADICTS", "CONTEXT"] = "SUPPORTS"
    score: float | None = Field(default=None, ge=0.0, le=1.0)
    origin: Literal["SYSTEM", "USER"] = "SYSTEM"
    locked: bool = False
    excluded: bool = False
    created_by: str = "system"
    created_at: datetime = Field(default_factory=utcnow)


class Finding(StrictModel):
    finding_id: UUID = Field(default_factory=uuid4)
    finding_type: FindingType
    severity: Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"] = "MEDIUM"
    message: str
    rule_id: str
    source_fact_ids: list[UUID] = Field(default_factory=list)
    source_span_ids: list[str] = Field(default_factory=list)
    evidence_link_ids: list[UUID] = Field(default_factory=list)
    requirement_status: Literal["pass", "partial", "fail", "undetermined"] = "partial"
    state: Literal["OPEN", "ACKNOWLEDGED", "RESOLVED", "WONT_FIX"] = "OPEN"
    assignee_id: str | None = Field(default=None, max_length=100)
    due_date: date | None = None
    updated_at: datetime = Field(default_factory=utcnow)


class RuleResult(StrictModel):
    rule_id: str
    rule_version: str = "1.0.0"
    status: Literal["PASS", "FAIL", "UNDETERMINED"]
    requirement_status: Literal["pass", "partial", "fail", "undetermined"]
    finding: Finding | None = None
    source_fact_ids: list[UUID] = Field(default_factory=list)
    source_span_ids: list[str] = Field(default_factory=list)
    message: str
    confidence_basis: Literal["DETERMINISTIC", "PARSER_WARNING", "AMBIGUOUS"]
    execution_ms: int = Field(default=0, ge=0)
    input_hash: str = ""
    output_hash: str = ""
    result_hash: str = ""
    trace: list[dict[str, Any]] = Field(default_factory=list)


class ControlAssessment(StrictModel):
    assessment_id: UUID = Field(default_factory=uuid4)
    run_id: UUID
    framework_id: str = "common-document-quality"
    control_id: str
    applicability: Applicability = Applicability.APPLICABLE
    verdict: Verdict
    review_state: ReviewState = ReviewState.SYSTEM_PROPOSED
    evidence_link_ids: list[UUID] = Field(default_factory=list)
    finding_ids: list[UUID] = Field(default_factory=list)
    decision_confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    review_decision_id: UUID | None = None
    proposal_reason: str = ""
    reason_code: str | None = Field(default=None, min_length=1)

    def assert_invariants(self, findings: list[Finding], links: list[EvidenceLink]) -> None:
        related_findings = [item for item in findings if item.finding_id in self.finding_ids]
        related_links = [item for item in links if item.link_id in self.evidence_link_ids]
        valid_links = [
            item for item in related_links if not item.excluded and item.locator.points_to_source()
        ]
        supporting_links = [item for item in valid_links if item.relation == "SUPPORTS"]
        if self.verdict == Verdict.COMPLIANT and not supporting_links:
            raise ValueError("COMPLIANT requires a valid EvidenceLink locator")
        if self.verdict == Verdict.PARTIAL and (not supporting_links or not related_findings):
            raise ValueError("PARTIAL requires positive evidence and a gap Finding")
        if self.verdict == Verdict.NON_COMPLIANT and not any(
            item.requirement_status == "fail"
            or item.finding_type
            in {
                FindingType.CONTROL_FAILURE,
                FindingType.MISSING_EVIDENCE,
                FindingType.MISSING_EXECUTION_RESULT,
            }
            for item in related_findings
        ):
            raise ValueError("NON_COMPLIANT requires a missing requirement or negative evidence")
        if self.verdict == Verdict.UNDETERMINED and not self.reason_code:
            raise ValueError("UNDETERMINED requires a reason code")
        if self.applicability in {Applicability.NOT_APPLICABLE, Applicability.OUT_OF_SCOPE} and (
            self.review_state not in {ReviewState.REVIEW_APPROVED, ReviewState.REVIEW_OVERRIDDEN}
            or self.review_decision_id is None
        ):
            raise ValueError("non-applicable assessment requires an approved review decision")
        if self.review_state == ReviewState.SYSTEM_PROPOSED and any(
            item.finding_type
            in {
                FindingType.PARSER_WARNING,
                FindingType.PARSER_DIVERGENCE,
                FindingType.INVALID_LOCATOR,
                FindingType.OCR_REQUIRED,
                FindingType.INVALID_QUOTE,
            }
            for item in related_findings
        ):
            raise ValueError("parser quality errors cannot remain SYSTEM_PROPOSED")
        if self.review_state in {ReviewState.REVIEW_APPROVED, ReviewState.REVIEW_OVERRIDDEN}:
            if self.review_decision_id is None:
                raise ValueError("reviewed assessment requires ReviewDecision")


class ReviewDecision(StrictModel):
    decision_id: UUID = Field(default_factory=uuid4)
    assessment_id: UUID
    reviewer_id: str
    action: Literal["APPROVE", "OVERRIDE"]
    final_verdict: Verdict
    reason: str = Field(min_length=1)
    reason_code: str = Field(default="OTHER", min_length=1, max_length=100)
    final_applicability: Applicability | None = None
    created_at: datetime = Field(default_factory=utcnow)


class AssessmentPeriod(StrictModel):
    start: date
    end: date

    @field_validator("end")
    @classmethod
    def end_not_before_start(cls, value: date, info: Any) -> date:
        start = info.data.get("start")
        if start and value < start:
            raise ValueError("assessment period end precedes start")
        return value


class Project(StrictModel):
    project_id: UUID = Field(default_factory=uuid4)
    name: str = Field(min_length=1, max_length=200)
    organization_id: str = Field(default="local", min_length=1, max_length=100)
    assessment_type: str = Field(default="ORG_INTERNAL", min_length=1, max_length=100)
    scope_statement: str = Field(default="", max_length=5_000)
    assessment_period: AssessmentPeriod
    criteria_pack_versions: list[str] = Field(
        default_factory=lambda: ["org.ksecproof.dev-document-control@0.1.0"]
    )
    framework_ids: list[str] = Field(
        default_factory=lambda: [
            "nis-cybersecurity-2026",
            "isms-p-latest",
        ]
    )
    owner_user_id: str = Field(default="local-user", min_length=1, max_length=100)
    reviewer_user_ids: list[str] = Field(default_factory=list)
    assets: list[str] = Field(default_factory=list, max_length=500)
    data_classification: Literal["GENERAL", "INTERNAL", "SENSITIVE", "ORG_DEFINED"] = "INTERNAL"
    retention_policy_id: str | None = Field(default=None, max_length=100)
    status: str = "COLLECTING"
    created_at: datetime = Field(default_factory=utcnow)


class EvidenceVersion(StrictModel):
    evidence_version_id: UUID = Field(default_factory=uuid4)
    project_id: UUID
    evidence_id: UUID = Field(default_factory=uuid4)
    file_name: str
    evidence_type: str = Field(default="unknown", min_length=1, max_length=100)
    object_id: UUID
    sha256: str
    size_bytes: int = Field(ge=0)
    parse_state: ParseState = ParseState.QUEUED
    scan_status: Literal["CLEAN", "NOT_CONFIGURED_DEV"] = "NOT_CONFIGURED_DEV"
    ingest_status: Literal["QUARANTINED", "SEALED", "DELETED"] = "SEALED"
    duplicate_of_version_id: UUID | None = None
    encrypted: bool = False
    drm_blocked: bool = False
    created_at: datetime = Field(default_factory=utcnow)
    supersedes_version_id: UUID | None = None


class UploadSession(StrictModel):
    upload_id: UUID = Field(default_factory=uuid4)
    project_id: UUID
    actor_id: str = Field(min_length=1, max_length=100)
    file_name: str = Field(min_length=1, max_length=255)
    evidence_type: str = Field(min_length=1, max_length=100)
    total_bytes: int = Field(gt=0)
    expected_sha256: str = Field(min_length=64, max_length=64)
    chunk_size: int = Field(gt=0)
    received_bytes: int = Field(default=0, ge=0)
    staging_path: str = Field(min_length=1, max_length=1_000)
    status: Literal["UPLOADING", "COMPLETING", "COMPLETED", "ABORTED"] = "UPLOADING"
    evidence_version_id: UUID | None = None
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)

    @field_validator("expected_sha256")
    @classmethod
    def valid_sha256(cls, value: str) -> str:
        normalized = value.strip().lower()
        if len(normalized) != 64 or any(char not in "0123456789abcdef" for char in normalized):
            raise ValueError("expected_sha256 must be a SHA-256 hex digest")
        return normalized


class ExecutionManifest(StrictModel):
    run_id: UUID
    project_snapshot_hash: str
    evidence_versions: list[dict[str, str]]
    criteria_packs: list[dict[str, str]]
    frameworks: list[dict[str, Any]] = Field(default_factory=list)
    application_version: str = "0.1.0"
    application_hash: str = ""
    db_schema_version: str = "001"
    db_schema_hash: str = ""
    ir_schema_version: str = "1.1.0"
    parsers: list[dict[str, str | None]] = Field(default_factory=list)
    fact_extractors: list[dict[str, str]] = Field(default_factory=list)
    rule_bundle_hash: str
    rule_trace_hash: str = ""
    started_at: datetime
    finished_at: datetime | None = None
    manifest_hash: str = ""
    signature: str | None = None


class AssessmentRun(StrictModel):
    run_id: UUID = Field(default_factory=uuid4)
    project_id: UUID
    state: Literal[
        "PENDING",
        "RUNNING",
        "SUCCEEDED",
        "FAILED_PERMANENT",
        "CANCEL_REQUESTED",
        "CANCELLED",
    ] = "PENDING"
    idempotency_key: str | None = None
    manifest: ExecutionManifest | None = None
    framework_ids: list[str] = Field(default_factory=list)
    selected_control_ids: list[str] = Field(default_factory=list)
    parent_run_id: UUID | None = None
    rule_trace: list[RuleResult] = Field(default_factory=list)
    assessment_ids: list[UUID] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=utcnow)
    finished_at: datetime | None = None
    error_code: str | None = None
    cancel_requested_at: datetime | None = None
    cancelled_by: str | None = None
    retry_of_run_id: UUID | None = None


class ReportSnapshot(StrictModel):
    report_id: UUID = Field(default_factory=uuid4)
    project_id: UUID
    run_id: UUID
    revision: int = Field(ge=1)
    report_state: Literal["DRAFT", "REVIEWED", "FINAL_INTERNAL", "SUPERSEDED", "REVOKED"] = "DRAFT"
    snapshot_hash: str
    signature: str
    public_key: str
    artifact_hashes: dict[str, str] = Field(default_factory=dict)
    artifact_object_ids: dict[str, UUID] = Field(default_factory=dict)
    disclaimer: str
    unresolved_count: int = Field(ge=0)
    manual_review_count: int = Field(ge=0)
    json_content: dict[str, Any]
    html_content: str
    pdf_content: bytes
    created_at: datetime = Field(default_factory=utcnow)


class RemediationRequest(StrictModel):
    remediation_id: UUID = Field(default_factory=uuid4)
    project_id: UUID
    finding_id: UUID
    assignee_id: str = Field(min_length=1, max_length=100)
    due_date: date | None = None
    request_text: str = Field(min_length=1, max_length=5_000)
    required_evidence_type: str | None = Field(default=None, max_length=100)
    response_text: str | None = Field(default=None, max_length=5_000)
    response_evidence_version_ids: list[UUID] = Field(default_factory=list)
    state: Literal[
        "OPEN",
        "RESPONDED",
        "RESOLVED",
        "PARTIALLY_RESOLVED",
        "UNRESOLVED",
        "CANCELLED",
    ] = "OPEN"
    resolution_reason: str | None = Field(default=None, max_length=2_000)
    created_by: str = Field(min_length=1, max_length=100)
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)


class UserAccount(StrictModel):
    user_id: str = Field(min_length=1, max_length=100)
    display_name: str = Field(default="", max_length=200)
    password_hash: str = Field(min_length=1, max_length=500)
    roles: list[Literal["operator", "reviewer", "admin", "auditor"]] = Field(
        min_length=1, max_length=4
    )
    active: bool = True
    failed_login_count: int = Field(default=0, ge=0, le=20)
    locked_until: datetime | None = None
    expires_at: datetime | None = None
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)


class RetentionPolicy(StrictModel):
    policy_id: str = Field(min_length=1, max_length=100)
    name: str = Field(min_length=1, max_length=200)
    retention_days: int = Field(ge=1, le=36_500)
    legal_hold: bool = False
    destruction_requires_two_person: bool = True
    object_deletion_enabled: bool = False
    created_by: str = Field(min_length=1, max_length=100)
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)


class DestructionRequest(StrictModel):
    request_id: UUID = Field(default_factory=uuid4)
    project_id: UUID
    evidence_version_ids: list[UUID] = Field(default_factory=list, max_length=500)
    requested_by: str = Field(min_length=1, max_length=100)
    reason: str = Field(min_length=1, max_length=2_000)
    state: Literal[
        "REQUESTED",
        "APPROVED",
        "BLOCKED_LEGAL_HOLD",
        "BLOCKED_RETENTION",
        "EXECUTED",
        "CANCELLED",
    ] = "REQUESTED"
    approved_by: list[str] = Field(default_factory=list, max_length=2)
    created_at: datetime = Field(default_factory=utcnow)
    approved_at: datetime | None = None
    executed_at: datetime | None = None


class CriteriaPack(StrictModel):
    pack_id: str
    version: str
    status: Literal["DEVELOPMENT_ONLY", "DRAFT", "APPROVED", "RETIRED"]
    rights: dict[str, Any]
    controls: list[dict[str, Any]]
    rules: list[dict[str, Any]]
    aggregation: dict[str, str]
    rule_quality: dict[str, Any] | None = None
    fixtures: dict[str, list[str]] = Field(default_factory=dict)
    signature: str | None = None
    compatibility: dict[str, Any] = Field(default_factory=dict)
