"""FastAPI HTTP boundary for the Technical Alpha vertical slice."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from datetime import date, datetime
from pathlib import Path
from typing import Annotated, Any, Literal
from uuid import UUID, uuid4

from fastapi import FastAPI, File, Form, Header, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from .auth import verify_password
from .criteria_registry import manifest_hash
from .domain import (
    Applicability,
    AssessmentPeriod,
    Locator,
    Project,
    UploadSession,
    Verdict,
    utcnow,
)
from .frameworks import DEFAULT_FRAMEWORK_IDS
from .safety import MAX_FILE_BYTES
from .schema_validation import validate_schema
from .service import KSecProofService, ServiceError


class ProjectRequest(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    organization_id: str = Field(default="local", min_length=1, max_length=100)
    assessment_type: str = Field(default="ORG_INTERNAL", min_length=1, max_length=100)
    scope_statement: str = Field(default="", max_length=5_000)
    assessment_period_start: date
    assessment_period_end: date
    data_classification: Literal["GENERAL", "INTERNAL", "SENSITIVE", "ORG_DEFINED"] = "INTERNAL"
    framework_ids: list[str] = Field(default_factory=lambda: list(DEFAULT_FRAMEWORK_IDS))
    reviewer_user_ids: list[str] = Field(default_factory=list, max_length=100)
    assets: list[str] = Field(default_factory=list, max_length=500)
    retention_policy_id: str | None = Field(default=None, max_length=100)


class ProjectPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    scope_statement: str | None = Field(default=None, max_length=5_000)
    assessment_period_start: date | None = None
    assessment_period_end: date | None = None
    framework_ids: list[str] | None = Field(default=None, max_length=20)
    reviewer_user_ids: list[str] | None = Field(default=None, max_length=100)
    assets: list[str] | None = Field(default=None, max_length=500)
    data_classification: Literal["GENERAL", "INTERNAL", "SENSITIVE", "ORG_DEFINED"] | None = None
    retention_policy_id: str | None = Field(default=None, max_length=100)


class UploadInitRequest(BaseModel):
    file_name: str = Field(min_length=1, max_length=255)
    evidence_type: str = Field(default="unknown", min_length=1, max_length=100)
    total_bytes: int = Field(gt=0, le=MAX_FILE_BYTES)
    expected_sha256: str = Field(min_length=64, max_length=64)
    chunk_size: int = Field(default=8 * 1024 * 1024, ge=256 * 1024, le=16 * 1024 * 1024)


class LoginRequest(BaseModel):
    user_id: str = Field(min_length=1, max_length=100)
    role: Literal["operator", "reviewer", "admin", "auditor"] = "operator"
    password: str | None = Field(default=None, min_length=1, max_length=500)


class ReviewRequest(BaseModel):
    action: Literal["APPROVE", "OVERRIDE"]
    final_verdict: Verdict
    reason: str = Field(min_length=1, max_length=2_000)
    reason_code: str = Field(default="OTHER", min_length=1, max_length=100)
    applicability: Applicability | None = None


class ApplicabilityRequest(BaseModel):
    applicability: Applicability
    reason: str = Field(min_length=1, max_length=2_000)
    reason_code: str = Field(default="APPLICABILITY_CHANGE", min_length=1, max_length=100)


class MemberRequest(BaseModel):
    user_id: str = Field(min_length=1, max_length=100)
    role: Literal["operator", "reviewer", "auditor"]


class CriteriaPackImportRequest(BaseModel):
    manifest: dict[str, Any] = Field(min_length=1)


class EvidenceLinkRequest(BaseModel):
    evidence_version_id: UUID
    locator: Locator
    quote: str = Field(min_length=1, max_length=5_000)
    relation: Literal["SUPPORTS", "CONTRADICTS", "CONTEXT"] = "SUPPORTS"
    score: float | None = Field(default=None, ge=0.0, le=1.0)


class EvidenceLinkPatch(BaseModel):
    quote: str | None = Field(default=None, min_length=1, max_length=5_000)
    relation: Literal["SUPPORTS", "CONTRADICTS", "CONTEXT"] | None = None
    score: float | None = Field(default=None, ge=0.0, le=1.0)
    locked: bool | None = None
    excluded: bool | None = None


class RemediationCreateRequest(BaseModel):
    assignee_id: str = Field(min_length=1, max_length=100)
    due_date: date | None = None
    request_text: str = Field(min_length=1, max_length=5_000)
    required_evidence_type: str | None = Field(default=None, max_length=100)


class RemediationPatch(BaseModel):
    response_text: str | None = Field(default=None, max_length=5_000)
    response_evidence_version_ids: list[UUID] | None = Field(default=None, max_length=100)
    state: Literal["RESOLVED", "PARTIALLY_RESOLVED", "UNRESOLVED", "CANCELLED"] | None = None
    resolution_reason: str | None = Field(default=None, max_length=2_000)


class UserCreateRequest(BaseModel):
    user_id: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=12, max_length=500)
    roles: list[Literal["operator", "reviewer", "admin", "auditor"]] = Field(
        min_length=1, max_length=4
    )
    display_name: str = Field(default="", max_length=200)
    expires_at: datetime | None = None


class UserPatchRequest(BaseModel):
    password: str | None = Field(default=None, min_length=12, max_length=500)
    roles: list[Literal["operator", "reviewer", "admin", "auditor"]] | None = Field(
        default=None, min_length=1, max_length=4
    )
    display_name: str | None = Field(default=None, max_length=200)
    active: bool | None = None
    expires_at: datetime | None = None


class RetentionPolicyRequest(BaseModel):
    policy_id: str = Field(min_length=1, max_length=100)
    name: str = Field(min_length=1, max_length=200)
    retention_days: int = Field(ge=1, le=36_500)
    legal_hold: bool = False
    destruction_requires_two_person: bool = True
    object_deletion_enabled: bool = False


class DestructionRequestBody(BaseModel):
    reason: str = Field(min_length=1, max_length=2_000)
    evidence_version_ids: list[UUID] = Field(default_factory=list, max_length=500)


class FindingPatch(BaseModel):
    state: Literal["OPEN", "ACKNOWLEDGED", "RESOLVED", "WONT_FIX"] | None = None
    assignee_id: str | None = Field(default=None, max_length=100)
    due_date: date | None = None


SESSION_MAX_AGE_SECONDS = 8 * 60 * 60
VALID_ROLES = {"operator", "reviewer", "admin", "auditor"}
_IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


def _no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    response.headers["X-Content-Type-Options"] = "nosniff"


def _validate_idempotency_key(request: Request) -> None:
    key = request.headers.get("Idempotency-Key")
    strict_stage = os.getenv("KSECPROOF_REPORT_STAGE", "TECHNICAL_ALPHA").strip().upper()
    if (
        not key
        and request.method not in {"GET", "HEAD", "OPTIONS"}
        and strict_stage in {"RULES_MVP", "PILOT"}
    ):
        raise ServiceError(
            "IDEMPOTENCY_KEY_REQUIRED",
            "Rules MVP/Pilot의 쓰기 요청에는 Idempotency-Key가 필요합니다.",
            428,
        )
    if key and not _IDEMPOTENCY_KEY.fullmatch(key):
        raise ServiceError(
            "INVALID_IDEMPOTENCY_KEY",
            "Idempotency-Key는 영문·숫자와 . _ : -만 사용하는 128자 이내 값이어야 합니다.",
            400,
        )


def _paginate(items: list[Any], cursor: str | None, limit: int) -> tuple[list[Any], str | None]:
    try:
        start = int(cursor or 0)
    except ValueError as exc:
        raise ServiceError("INVALID_CURSOR", "cursor가 올바르지 않습니다.", 400) from exc
    if start < 0:
        raise ServiceError("INVALID_CURSOR", "cursor가 올바르지 않습니다.", 400)
    limit = max(1, min(limit, 500))
    selected = items[start : start + limit]
    return selected, str(start + limit) if start + limit < len(items) else None


def _session_secret() -> bytes:
    value = os.getenv("KSECPROOF_SESSION_SECRET", "technical-alpha-change-me")
    if (
        os.getenv("KSECPROOF_ENV", "development") == "production"
        and value == "technical-alpha-change-me"
    ):
        raise ServiceError(
            "AUTH_SECRET_REQUIRED", "production 세션 서명이 설정되지 않았습니다.", 503
        )
    return value.encode("utf-8")


def _session_value(user_id: str, role: str) -> tuple[str, str]:
    csrf = secrets.token_urlsafe(32)
    payload = json.dumps(
        {
            "user_id": user_id,
            "role": role,
            "csrf": csrf,
            "exp": int(time.time()) + SESSION_MAX_AGE_SECONDS,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    encoded = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
    signature = hmac.new(_session_secret(), encoded.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{encoded}.{signature}", csrf


def _session(request: Request) -> tuple[str, str]:
    store = request.app.state.service.store
    production = os.getenv("KSECPROOF_ENV", "development") == "production"
    user_id = None if production else request.headers.get("X-KSecProof-User")
    role = None if production else request.headers.get("X-KSecProof-Role")
    request.state.session_csrf = None
    cookie = request.cookies.get("ksecproof_session")
    authenticated = False
    if cookie and "." in cookie:
        encoded, signature = cookie.rsplit(".", 1)
        expected = hmac.new(_session_secret(), encoded.encode("ascii"), hashlib.sha256).hexdigest()
        if hmac.compare_digest(signature, expected):
            try:
                padded = encoded + "=" * (-len(encoded) % 4)
                payload = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
                if int(payload["exp"]) <= int(time.time()) or payload["role"] not in VALID_ROLES:
                    raise ValueError("expired or invalid session")
                user_id = user_id or payload["user_id"]
                role = role or payload["role"]
                request.state.session_csrf = payload["csrf"]
                authenticated = True
            except (ValueError, KeyError, json.JSONDecodeError):
                pass
    account = store.users.get(str(user_id)) if authenticated and user_id else None
    if account and (
        not account.active
        or (account.expires_at is not None and account.expires_at <= utcnow())
        or role not in account.roles
    ):
        user_id = None
        role = None
        request.state.session_csrf = None
        authenticated = False
    if production and not authenticated:
        raise ServiceError("AUTH_REQUIRED", "인증된 기관 세션이 필요합니다.", 401)
    if authenticated and request.method not in {"GET", "HEAD", "OPTIONS"}:
        supplied = request.headers.get("X-CSRF-Token")
        cookie_token = request.cookies.get("ksecproof_csrf")
        expected = request.state.session_csrf
        if (
            not supplied
            or not cookie_token
            or not expected
            or not hmac.compare_digest(supplied, expected)
            or not hmac.compare_digest(cookie_token, expected)
        ):
            raise ServiceError("CSRF_REQUIRED", "CSRF 검증이 필요합니다.", 403)
    return user_id or "local-user", role or "operator"


def _public_project(project: Project) -> dict[str, Any]:
    return project.model_dump(mode="json", exclude={"owner_user_id"})


def _public_evidence(item: Any) -> dict[str, Any]:
    return item.model_dump(mode="json", exclude={"object_id"}) | {"object_id": str(item.object_id)}


def _public_upload(item: UploadSession) -> dict[str, Any]:
    return item.model_dump(mode="json", exclude={"actor_id", "staging_path"}) | {
        "next_offset": item.received_bytes,
        "complete": item.status == "COMPLETED",
    }


def create_app(service: KSecProofService | None = None) -> FastAPI:
    if service is None:
        store_name = os.getenv("KSECPROOF_STORE", "memory")
        if store_name == "sqlite":
            if os.getenv("KSECPROOF_ENV", "development") == "production":
                raise RuntimeError("SQLite is limited to the local Technical Alpha environment")
            try:
                from .sqlite_store import SQLiteStore

                service = KSecProofService(SQLiteStore.from_env())
            except Exception as exc:
                raise RuntimeError("SQLite local persistence could not be initialized") from exc
        elif os.getenv("KSECPROOF_ENV", "development") == "production" or store_name == "postgres":
            try:
                from .postgres_store import PostgresStore

                service = KSecProofService(PostgresStore.from_env())
            except Exception as exc:
                raise RuntimeError(
                    "production persistence and criteria gates are not ready"
                ) from exc
        else:
            service = KSecProofService()
    app = FastAPI(title="K-SecProof Technical Alpha", version="0.1.0", docs_url="/docs")
    app.state.service = service
    template_root = Path(
        os.getenv("KSECPROOF_TEMPLATE_ROOT", str(Path(__file__).resolve().parents[2] / "templates"))
    )
    templates = Jinja2Templates(directory=str(template_root))
    app.state.metrics = {"http_requests_total": 0, "http_errors_total": 0}

    @app.middleware("http")
    async def collect_metrics(request: Request, call_next: Any) -> Response:
        app.state.metrics["http_requests_total"] += 1
        correlation_id = request.headers.get("X-Correlation-ID")
        try:
            UUID(correlation_id or "")
        except ValueError:
            correlation_id = str(uuid4())
        request.state.correlation_id = correlation_id
        response = await call_next(request)
        response.headers["X-Correlation-ID"] = correlation_id
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        )
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        if response.status_code >= 400:
            app.state.metrics["http_errors_total"] += 1
        return response

    @app.exception_handler(ServiceError)
    async def service_error(request: Request, exc: ServiceError) -> JSONResponse:
        correlation_id = exc.correlation_id or getattr(
            request.state, "correlation_id", str(uuid4())
        )
        content = {
            "error": {
                "code": exc.code,
                "message": str(exc),
                "retryable": exc.retryable,
                "correlation_id": correlation_id,
                "details": exc.details,
            }
        }
        validate_schema("api-error-v1.schema.json", content)
        response = JSONResponse(status_code=exc.status_code, content=content)
        response.headers["X-Correlation-ID"] = correlation_id
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, _exc: RequestValidationError) -> JSONResponse:
        correlation_id = getattr(request.state, "correlation_id", str(uuid4()))
        content = {
            "error": {
                "code": "VALIDATION_ERROR",
                "message": "입력 형식이 올바르지 않습니다.",
                "retryable": False,
                "correlation_id": correlation_id,
                "details": {},
            }
        }
        validate_schema("api-error-v1.schema.json", content)
        response = JSONResponse(status_code=422, content=content)
        response.headers["X-Correlation-ID"] = correlation_id
        return response

    @app.exception_handler(Exception)
    async def safe_error(request: Request, _exc: Exception) -> JSONResponse:
        correlation_id = getattr(request.state, "correlation_id", str(uuid4()))
        content = {
            "error": {
                "code": "INTERNAL_ERROR",
                "message": "처리 중 오류가 발생했습니다.",
                "retryable": True,
                "correlation_id": correlation_id,
                "details": {},
            }
        }
        validate_schema("api-error-v1.schema.json", content)
        response = JSONResponse(status_code=500, content=content)
        response.headers["X-Correlation-ID"] = correlation_id
        return response

    def current(request: Request) -> tuple[str, str]:
        store = app.state.service.store
        _validate_idempotency_key(request)
        if getattr(store, "queue_runs", False):
            try:
                store.load_state()
                app.state.service.criteria_registry.packs = store.criteria_packs
                app.state.service.criteria_registry.active_keys = set(
                    getattr(store, "criteria_pack_active_keys", set())
                )
                if store.criteria_pack_active:
                    app.state.service.criteria_registry.active_keys.add(store.criteria_pack_active)
                app.state.service.criteria_registry.active = store.criteria_pack_active
                app.state.service.criteria_registry.retired = {
                    key
                    for key, state in store.criteria_pack_lifecycle.items()
                    if state in {"RETIRED", "REVOKED", "ARCHIVED"}
                }
            except Exception as exc:
                raise ServiceError(
                    "PERSISTENCE_FAILED", "최신 저장 상태를 불러올 수 없습니다.", 503
                ) from exc
        return _session(request)

    def access(request: Request, project_id: UUID) -> Project:
        user_id, role = current(request)
        return app.state.service.assert_access(project_id, user_id, role=role)

    def persist() -> None:
        app.state.service.store.flush()

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(request=request, name="index.html", context={})

    @app.post("/api/v1/auth/login")
    async def login(body: LoginRequest) -> JSONResponse:
        if os.getenv("KSECPROOF_AUTH_MODE", "local") == "external":
            raise ServiceError(
                "AUTH_PROVIDER_REQUIRED", "production에서는 기관 인증 연동이 필요합니다.", 503
            )
        if body.role not in VALID_ROLES:
            raise ServiceError("INVALID_ROLE", "지원하지 않는 역할입니다.", 400)
        account = app.state.service.store.users.get(body.user_id)
        users_json = os.getenv("KSECPROOF_AUTH_USERS_JSON")
        if account:
            app.state.service.authenticate_user(body.user_id, body.role, body.password or "")
        elif os.getenv("KSECPROOF_ENV", "development") == "production" or users_json:
            try:
                users = json.loads(users_json or "{}")
                record = users.get(body.user_id, {})
                roles = record.get("roles", [])
                encoded = str(record.get("password_hash", ""))
                if body.role not in roles or not verify_password(body.password or "", encoded):
                    raise ServiceError("AUTH_FAILED", "사용자 인증에 실패했습니다.", 401)
            except (json.JSONDecodeError, AttributeError, TypeError) as exc:
                raise ServiceError(
                    "AUTH_CONFIG_INVALID", "인증 설정이 올바르지 않습니다.", 503
                ) from exc
        session_value, csrf = _session_value(body.user_id, body.role)
        response = JSONResponse({"user_id": body.user_id, "role": body.role})
        response.set_cookie(
            "ksecproof_session",
            session_value,
            httponly=True,
            samesite="strict",
            secure=os.getenv("KSECPROOF_ENV") == "production",
            max_age=SESSION_MAX_AGE_SECONDS,
        )
        response.set_cookie(
            "ksecproof_csrf",
            csrf,
            httponly=False,
            samesite="strict",
            secure=os.getenv("KSECPROOF_ENV") == "production",
            max_age=SESSION_MAX_AGE_SECONDS,
        )
        return response

    @app.get("/api/v1/auth/me")
    async def me(request: Request) -> dict[str, str]:
        user_id, role = current(request)
        return {"user_id": user_id, "role": role}

    @app.get("/api/v1/me")
    async def me_alias(request: Request) -> dict[str, str]:
        user_id, role = current(request)
        return {"user_id": user_id, "role": role}

    @app.get("/api/v1/users")
    async def users(request: Request, response: Response) -> dict[str, Any]:
        _no_store(response)
        _user_id, role = current(request)
        if role != "admin":
            raise ServiceError("FORBIDDEN", "관리자 역할이 필요합니다.", 403)
        return {
            "items": [
                item.model_dump(mode="json", exclude={"password_hash"})
                for item in app.state.service.list_users()
            ]
        }

    @app.post("/api/v1/users", status_code=201)
    async def create_user(request: Request, body: UserCreateRequest) -> dict[str, Any]:
        actor_id, role = current(request)
        account = app.state.service.create_user(
            actor_id,
            role=role,
            user_id=body.user_id,
            password=body.password,
            roles=body.roles,
            display_name=body.display_name,
            expires_at=body.expires_at,
        )
        return account.model_dump(mode="json", exclude={"password_hash"})

    @app.patch("/api/v1/users/{user_id}/roles")
    async def update_user_roles(
        request: Request, user_id: str, body: UserPatchRequest
    ) -> dict[str, Any]:
        actor_id, role = current(request)
        account = app.state.service.update_user(
            actor_id,
            user_id,
            role=role,
            roles=body.roles,
            display_name=body.display_name,
            password=body.password,
            active=body.active,
            expires_at=body.expires_at,
        )
        return account.model_dump(mode="json", exclude={"password_hash"})

    @app.patch("/api/v1/users/{user_id}")
    async def update_user(request: Request, user_id: str, body: UserPatchRequest) -> dict[str, Any]:
        actor_id, role = current(request)
        account = app.state.service.update_user(
            actor_id,
            user_id,
            role=role,
            **body.model_dump(exclude_unset=True),
        )
        return account.model_dump(mode="json", exclude={"password_hash"})

    @app.post("/api/v1/users/{user_id}/roles")
    async def update_user_roles_post(
        request: Request, user_id: str, body: UserPatchRequest
    ) -> dict[str, Any]:
        actor_id, role = current(request)
        if body.roles is None:
            raise ServiceError("INVALID_ROLE", "roles가 필요합니다.", 400)
        account = app.state.service.update_user(actor_id, user_id, role=role, roles=body.roles)
        return account.model_dump(mode="json", exclude={"password_hash"})

    @app.get("/api/v1/users/{user_id}")
    async def get_user(request: Request, user_id: str, response: Response) -> dict[str, Any]:
        _no_store(response)
        _actor_id, role = current(request)
        if role != "admin":
            raise ServiceError("FORBIDDEN", "관리자 역할이 필요합니다.", 403)
        account = app.state.service.store.users.get(user_id)
        if not account:
            raise ServiceError("NOT_FOUND", "사용자를 찾을 수 없습니다.", 404)
        return account.model_dump(mode="json", exclude={"password_hash"})

    @app.post("/api/v1/auth/logout")
    async def logout(request: Request) -> JSONResponse:
        current(request)
        response = JSONResponse({"logged_out": True})
        response.delete_cookie("ksecproof_session")
        response.delete_cookie("ksecproof_csrf")
        return response

    @app.get("/metrics", response_class=PlainTextResponse)
    async def metrics(request: Request) -> PlainTextResponse:
        configured = os.getenv("KSECPROOF_METRICS_TOKEN")
        if os.getenv("KSECPROOF_ENV", "development") == "production":
            if not configured or not hmac.compare_digest(
                request.headers.get("X-KSecProof-Metrics-Token", ""), configured
            ):
                raise ServiceError("METRICS_AUTH_REQUIRED", "metrics 인증이 필요합니다.", 401)
        counters = {**app.state.metrics, **app.state.service.metrics}
        body = "".join(
            f"# TYPE ksecproof_{name} counter\nksecproof_{name} {value}\n"
            for name, value in sorted(counters.items())
        )
        return PlainTextResponse(body, media_type="text/plain; version=0.0.4")

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    async def readyz() -> JSONResponse:
        service = app.state.service
        store = service.store
        store_ready = True
        health_check = getattr(store, "health_check", None)
        if callable(health_check):
            store_ready = bool(health_check())
        production = os.getenv("KSECPROOF_ENV", "development") == "production"
        pack_ready = {
            "common": service.criteria_pack is not None
            and (not production or service.criteria_pack.status == "APPROVED"),
            **{
                framework_id: framework_id in service.framework_packs
                and (not production or service.framework_packs[framework_id].status == "APPROVED")
                for framework_id in DEFAULT_FRAMEWORK_IDS
            },
        }
        ready = store_ready and all(pack_ready.values())
        payload = {
            "status": "ready" if ready else "not_ready",
            "checks": {"store": store_ready, "criteria_packs": pack_ready},
        }
        return JSONResponse(status_code=200 if ready else 503, content=payload)

    @app.get("/api/v1/frameworks")
    async def frameworks() -> dict[str, Any]:
        return {"items": app.state.service.framework_catalog()}

    @app.get("/api/v1/parsers")
    async def parsers(request: Request, response: Response) -> dict[str, Any]:
        _no_store(response)
        current(request)
        return app.state.service.parser_catalog()

    @app.get("/api/v1/criteria-packs")
    async def criteria_packs(request: Request, response: Response) -> dict[str, Any]:
        _no_store(response)
        current(request)
        try:
            return {"items": app.state.service.criteria_pack_catalog()}
        except ValueError as exc:
            raise ServiceError(
                "CRITERIA_CONFIGURATION_INVALID",
                "기준팩 신뢰 설정을 확인할 수 없습니다.",
                503,
            ) from exc

    @app.post("/api/v1/criteria-packs/import", status_code=201)
    async def import_criteria_pack(
        request: Request, body: CriteriaPackImportRequest
    ) -> dict[str, Any]:
        user_id, role = current(request)
        idempotency_key = request.headers.get("Idempotency-Key")
        cache_key = f"criteria-import:{user_id}:{idempotency_key}" if idempotency_key else None
        if cache_key and cache_key in app.state.service.store.idempotency:
            cached = app.state.service.store.idempotency[cache_key]
            if isinstance(cached, dict):
                return cached
        result = app.state.service.import_criteria_pack(body.manifest, user_id, role=role)
        if cache_key:
            app.state.service.store.idempotency[cache_key] = result
            persist()
        return result

    @app.get("/api/v1/criteria-packs/{pack_id}/versions/{version}")
    async def criteria_pack_version(
        request: Request, pack_id: str, version: str, response: Response
    ) -> dict[str, Any]:
        _no_store(response)
        current(request)
        manifest = app.state.service.criteria_pack_manifest(pack_id, version)
        return {"manifest": manifest, "manifest_sha256": manifest_hash(manifest)}

    @app.post("/api/v1/criteria-packs/{pack_id}/validate")
    async def validate_criteria_pack(
        request: Request, pack_id: str, version: str, response: Response
    ) -> dict[str, Any]:
        _no_store(response)
        current(request)
        return app.state.service.validate_criteria_pack(pack_id, version)

    @app.post("/api/v1/criteria-packs/{pack_id}/submit-review")
    async def submit_criteria_pack_review(
        request: Request, pack_id: str, version: str
    ) -> dict[str, Any]:
        user_id, role = current(request)
        return app.state.service.submit_criteria_pack_review(pack_id, version, user_id, role=role)

    @app.post("/api/v1/criteria-packs/{pack_id}/approve")
    async def approve_criteria_pack(request: Request, pack_id: str, version: str) -> dict[str, Any]:
        user_id, role = current(request)
        return app.state.service.approve_criteria_pack(pack_id, version, user_id, role=role)

    @app.post("/api/v1/criteria-packs/{pack_id}/activate")
    async def activate_criteria_pack(
        request: Request, pack_id: str, version: str
    ) -> dict[str, Any]:
        user_id, role = current(request)
        return app.state.service.activate_criteria_pack(pack_id, version, user_id, role=role)

    @app.post("/api/v1/criteria-packs/{pack_id}/retire")
    async def retire_criteria_pack(request: Request, pack_id: str, version: str) -> dict[str, Any]:
        user_id, role = current(request)
        return app.state.service.retire_criteria_pack(pack_id, version, user_id, role=role)

    @app.post("/api/v1/criteria-packs/{pack_id}/revoke")
    async def revoke_criteria_pack(request: Request, pack_id: str, version: str) -> dict[str, Any]:
        user_id, role = current(request)
        return app.state.service.revoke_criteria_pack(pack_id, version, user_id, role=role)

    @app.post("/api/v1/criteria-packs/{pack_id}/archive")
    async def archive_criteria_pack(request: Request, pack_id: str, version: str) -> dict[str, Any]:
        user_id, role = current(request)
        return app.state.service.archive_criteria_pack(pack_id, version, user_id, role=role)

    @app.get("/api/v1/criteria-packs/{pack_id}/diff")
    async def criteria_pack_diff(
        request: Request,
        pack_id: str,
        from_version: str,
        to_version: str,
        response: Response,
    ) -> dict[str, Any]:
        _no_store(response)
        current(request)
        return app.state.service.criteria_pack_diff(pack_id, from_version, to_version)

    @app.get("/api/v1/projects")
    async def list_projects(
        request: Request, cursor: str | None = None, limit: int = 50
    ) -> dict[str, Any]:
        user_id, role = current(request)
        limit = max(1, min(limit, 100))
        items = [
            item
            for item in app.state.service.store.list_projects()
            if role == "admin"
            or item.owner_user_id == user_id
            or user_id in app.state.service.store.project_acl.get(item.project_id, {})
        ]
        selected, next_cursor = _paginate(items, cursor, limit)
        return {"items": [_public_project(item) for item in selected], "next_cursor": next_cursor}

    @app.get("/api/v1/projects/{project_id}")
    async def get_project(request: Request, project_id: UUID) -> dict[str, Any]:
        user_id, role = current(request)
        return _public_project(app.state.service.assert_access(project_id, user_id, role=role))

    @app.get("/api/v1/projects/{project_id}/summary")
    async def project_summary(request: Request, project_id: UUID) -> dict[str, Any]:
        user_id, role = current(request)
        return app.state.service.project_summary(project_id, user_id, role=role)

    @app.get("/api/v1/retention-policies")
    async def retention_policies(request: Request, response: Response) -> dict[str, Any]:
        _no_store(response)
        _user_id, role = current(request)
        if role not in {"admin", "auditor"}:
            raise ServiceError("FORBIDDEN", "관리자 또는 감사자 역할이 필요합니다.", 403)
        return {
            "items": [
                item.model_dump(mode="json")
                for item in app.state.service.store.retention_policies.values()
            ]
        }

    @app.post("/api/v1/retention-policies", status_code=201)
    async def create_retention_policy(
        request: Request, body: RetentionPolicyRequest
    ) -> dict[str, Any]:
        actor_id, role = current(request)
        policy = app.state.service.create_retention_policy(
            actor_id,
            role=role,
            **body.model_dump(),
        )
        return policy.model_dump(mode="json")

    @app.get("/api/v1/projects/{project_id}/retention-policy")
    async def project_retention_policy(request: Request, project_id: UUID) -> dict[str, Any]:
        user_id, role = current(request)
        policy = app.state.service.get_retention_policy(project_id, user_id, role=role)
        return {"policy": policy.model_dump(mode="json") if policy else None}

    @app.post("/api/v1/projects/{project_id}/destruction-requests", status_code=201)
    async def request_destruction(
        request: Request, project_id: UUID, body: DestructionRequestBody
    ) -> dict[str, Any]:
        user_id, role = current(request)
        item = app.state.service.request_destruction(
            project_id,
            user_id,
            role=role,
            reason=body.reason,
            evidence_version_ids=body.evidence_version_ids,
        )
        return item.model_dump(mode="json")

    @app.post("/api/v1/evidence-versions/{version_id}/delete-request", status_code=201)
    async def request_evidence_deletion(
        request: Request, version_id: UUID, body: DestructionRequestBody
    ) -> dict[str, Any]:
        user_id, role = current(request)
        version = app.state.service.store.evidence.get(version_id)
        if not version:
            raise ServiceError("NOT_FOUND", "증적 버전을 찾을 수 없습니다.", 404)
        item = app.state.service.request_destruction(
            version.project_id,
            user_id,
            role=role,
            reason=body.reason,
            evidence_version_ids=[version_id],
        )
        return item.model_dump(mode="json")

    @app.get("/api/v1/projects/{project_id}/destruction-requests")
    async def list_destruction_requests(request: Request, project_id: UUID) -> dict[str, Any]:
        user_id, role = current(request)
        app.state.service.assert_access(project_id, user_id, role=role)
        return {
            "items": [
                item.model_dump(mode="json")
                for item in app.state.service.store.destruction_requests.values()
                if item.project_id == project_id
            ]
        }

    @app.post("/api/v1/destruction-requests/{request_id}/approve")
    async def approve_destruction(request: Request, request_id: UUID) -> dict[str, Any]:
        user_id, role = current(request)
        return app.state.service.approve_destruction(request_id, user_id, role=role).model_dump(
            mode="json"
        )

    @app.post("/api/v1/destruction-requests/{request_id}/execute")
    async def execute_destruction(request: Request, request_id: UUID) -> dict[str, Any]:
        user_id, role = current(request)
        return app.state.service.execute_destruction(request_id, user_id, role=role).model_dump(
            mode="json"
        )

    @app.post("/api/v1/projects", status_code=201)
    async def create_project(
        request: Request,
        body: ProjectRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> dict[str, Any]:
        user_id, _role = current(request)
        key = f"project:{user_id}:{idempotency_key}" if idempotency_key else None
        if key and key in app.state.service.store.idempotency:
            return _public_project(app.state.service.store.idempotency[key])
        project = Project(
            name=body.name,
            organization_id=body.organization_id,
            assessment_type=body.assessment_type,
            scope_statement=body.scope_statement,
            assessment_period=AssessmentPeriod(
                start=body.assessment_period_start, end=body.assessment_period_end
            ),
            framework_ids=body.framework_ids,
            data_classification=body.data_classification,  # type: ignore[arg-type]
            reviewer_user_ids=body.reviewer_user_ids,
            assets=body.assets,
            retention_policy_id=body.retention_policy_id,
        )
        saved = app.state.service.create_project(project, user_id)
        if key:
            app.state.service.store.idempotency[key] = saved
            persist()
        return _public_project(saved)

    @app.patch("/api/v1/projects/{project_id}")
    async def update_project(
        request: Request, project_id: UUID, body: ProjectPatch
    ) -> dict[str, Any]:
        user_id, role = current(request)
        updated = app.state.service.update_project(
            project_id,
            user_id,
            role=role,
            **body.model_dump(exclude_unset=True),
        )
        return _public_project(updated)

    @app.post("/api/v1/projects/{project_id}/archive")
    async def archive_project(request: Request, project_id: UUID) -> dict[str, Any]:
        user_id, role = current(request)
        return _public_project(app.state.service.archive_project(project_id, user_id, role=role))

    @app.post("/api/v1/projects/{project_id}/uploads", status_code=201)
    async def start_upload(
        request: Request, project_id: UUID, body: UploadInitRequest
    ) -> dict[str, Any]:
        user_id, role = current(request)
        return _public_upload(
            app.state.service.start_upload(
                project_id,
                user_id,
                role=role,
                file_name=body.file_name,
                evidence_type=body.evidence_type,
                total_bytes=body.total_bytes,
                expected_sha256=body.expected_sha256,
                chunk_size=body.chunk_size,
            )
        )

    @app.get("/api/v1/uploads/{upload_id}")
    async def get_upload(request: Request, upload_id: UUID) -> dict[str, Any]:
        user_id, role = current(request)
        return _public_upload(app.state.service.get_upload(upload_id, user_id, role=role))

    @app.put("/api/v1/uploads/{upload_id}")
    async def write_upload_chunk(
        request: Request,
        upload_id: UUID,
        content_range: str | None = Header(default=None, alias="Content-Range"),
    ) -> dict[str, Any]:
        user_id, role = current(request)
        if not content_range:
            raise ServiceError("UPLOAD_RANGE_REQUIRED", "Content-Range 헤더가 필요합니다.", 400)
        match = re.fullmatch(r"bytes\s+(\d+)-(\d+)/(\d+)", content_range.strip())
        if not match:
            raise ServiceError(
                "UPLOAD_RANGE_INVALID", "Content-Range 형식이 올바르지 않습니다.", 400
            )
        start, end, total = (int(value) for value in match.groups())
        data = await request.body()
        return _public_upload(
            app.state.service.write_upload_chunk(
                upload_id,
                user_id,
                data,
                start=start,
                end=end,
                total=total,
                role=role,
            )
        )

    @app.post("/api/v1/uploads/{upload_id}/complete", status_code=201)
    async def complete_upload(request: Request, upload_id: UUID) -> dict[str, Any]:
        user_id, role = current(request)
        upload, evidence = app.state.service.complete_upload(upload_id, user_id, role=role)
        return {"upload": _public_upload(upload), "evidence": _public_evidence(evidence)}

    @app.delete("/api/v1/uploads/{upload_id}")
    async def abort_upload(request: Request, upload_id: UUID) -> dict[str, Any]:
        user_id, role = current(request)
        return _public_upload(app.state.service.abort_upload(upload_id, user_id, role=role))

    async def _upload_evidence(
        request: Request,
        project_id: UUID,
        file: UploadFile,
        evidence_type: str,
        evidence_id: UUID | None,
        supersedes_version_id: UUID | None,
        idempotency_key: str | None,
    ) -> dict[str, Any]:
        user_id, role = current(request)
        key = f"evidence:{project_id}:{user_id}:{idempotency_key}" if idempotency_key else None
        if key and key in app.state.service.store.idempotency:
            return _public_evidence(app.state.service.store.idempotency[key])
        data = await file.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            app.state.service.metrics["evidence_upload_rejections_total"] += 1
            raise ServiceError("LIMIT_EXCEEDED", "파일 크기 한도를 초과했습니다.", 413)
        try:
            version = app.state.service.add_evidence(
                project_id,
                user_id,
                file.filename or "upload",
                data,
                evidence_type,
                role=role,
                evidence_id=evidence_id,
                supersedes_version_id=supersedes_version_id,
            )
        except ServiceError:
            app.state.service.metrics["evidence_upload_rejections_total"] += 1
            raise
        if key:
            app.state.service.store.idempotency[key] = version
            persist()
        return _public_evidence(version)

    @app.post("/api/v1/projects/{project_id}/evidence/uploads", status_code=201)
    @app.post("/api/v1/projects/{project_id}/evidence", status_code=201)
    async def add_evidence(
        request: Request,
        project_id: UUID,
        file: Annotated[UploadFile, File()],
        evidence_type: str = Form(default="unknown"),
        evidence_id: UUID | None = None,
        supersedes_version_id: UUID | None = None,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> dict[str, Any]:
        return await _upload_evidence(
            request,
            project_id,
            file,
            evidence_type,
            evidence_id,
            supersedes_version_id,
            idempotency_key,
        )

    @app.post("/api/v1/projects/{project_id}/members", status_code=201)
    async def grant_member(
        request: Request, project_id: UUID, body: MemberRequest
    ) -> dict[str, str]:
        user_id, role = current(request)
        return app.state.service.grant_member(
            project_id, user_id, body.user_id, body.role, is_admin=role == "admin"
        )

    @app.get("/api/v1/projects/{project_id}/evidence")
    async def list_evidence(
        request: Request, project_id: UUID, cursor: str | None = None, limit: int = 50
    ) -> dict[str, Any]:
        access(request, project_id)
        items, next_cursor = _paginate(
            app.state.service.store.project_evidence(project_id), cursor, limit
        )
        return {
            "items": [_public_evidence(item) for item in items],
            "next_cursor": next_cursor,
        }

    @app.get("/api/v1/projects/{project_id}/evidence/{evidence_version_id}")
    async def get_project_evidence(
        request: Request, project_id: UUID, evidence_version_id: UUID, response: Response
    ) -> dict[str, Any]:
        _no_store(response)
        user_id, role = current(request)
        app.state.service.assert_access(project_id, user_id, role=role)
        version = app.state.service.store.evidence.get(evidence_version_id)
        if not version or version.project_id != project_id:
            raise ServiceError("NOT_FOUND", "증적 버전을 찾을 수 없습니다.", 404)
        return _public_evidence(version)

    @app.get("/api/v1/evidence/{evidence_id}")
    async def get_evidence(
        request: Request, evidence_id: UUID, response: Response
    ) -> dict[str, Any]:
        _no_store(response)
        user_id, role = current(request)
        versions = [
            item
            for item in app.state.service.store.evidence.values()
            if item.evidence_id == evidence_id
        ]
        if not versions:
            raise ServiceError("NOT_FOUND", "논리 증적을 찾을 수 없습니다.", 404)
        app.state.service.assert_access(versions[0].project_id, user_id, role=role)
        versions.sort(key=lambda item: item.created_at)
        return {
            "evidence_id": str(evidence_id),
            "project_id": str(versions[0].project_id),
            "latest_version_id": str(versions[-1].evidence_version_id),
            "versions": [_public_evidence(item) for item in versions],
        }

    @app.post("/api/v1/evidence/{evidence_id}/versions", status_code=201)
    async def add_evidence_version(
        request: Request,
        evidence_id: UUID,
        file: Annotated[UploadFile, File()],
        evidence_type: str = Form(default="unknown"),
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> dict[str, Any]:
        current(request)
        versions = [
            item
            for item in app.state.service.store.evidence.values()
            if item.evidence_id == evidence_id
        ]
        if not versions:
            raise ServiceError("NOT_FOUND", "논리 증적을 찾을 수 없습니다.", 404)
        latest = max(versions, key=lambda item: item.created_at)
        return await _upload_evidence(
            request,
            latest.project_id,
            file,
            evidence_type,
            evidence_id,
            latest.evidence_version_id,
            idempotency_key,
        )

    @app.post("/api/v1/projects/{project_id}/runs", status_code=201)
    async def create_run(
        request: Request,
        project_id: UUID,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
        control_ids: str | None = None,
        parent_run_id: UUID | None = None,
    ) -> dict[str, Any]:
        user_id, role = current(request)
        selected_control_ids = (
            [item.strip() for item in control_ids.split(",") if item.strip()]
            if control_ids is not None
            else None
        )
        return app.state.service.run_project(
            project_id,
            user_id,
            idempotency_key,
            role=role,
            selected_control_ids=selected_control_ids,
            parent_run_id=parent_run_id,
        ).model_dump(mode="json")

    @app.get("/api/v1/runs/{run_id}")
    async def get_run(request: Request, run_id: UUID) -> dict[str, Any]:
        user_id, role = current(request)
        run = app.state.service.store.runs.get(run_id)
        if not run:
            raise ServiceError("NOT_FOUND", "실행을 찾을 수 없습니다.", 404)
        app.state.service.assert_access(run.project_id, user_id, role=role)
        return run.model_dump(mode="json")

    @app.post("/api/v1/runs/{run_id}/cancel")
    async def cancel_run(request: Request, run_id: UUID) -> dict[str, Any]:
        user_id, role = current(request)
        return app.state.service.cancel_run(run_id, user_id, role=role).model_dump(mode="json")

    @app.post("/api/v1/runs/{run_id}/retry", status_code=201)
    async def retry_run(request: Request, run_id: UUID) -> dict[str, Any]:
        user_id, role = current(request)
        return app.state.service.retry_run(run_id, user_id, role=role).model_dump(mode="json")

    @app.get("/api/v1/runs/{run_id}/events")
    async def run_events(
        request: Request, run_id: UUID, cursor: str | None = None, limit: int = 100
    ) -> dict[str, Any]:
        user_id, role = current(request)
        run = app.state.service.store.runs.get(run_id)
        if not run:
            raise ServiceError("NOT_FOUND", "실행을 찾을 수 없습니다.", 404)
        app.state.service.assert_access(run.project_id, user_id, role=role)
        events = [
            item.model_dump(mode="json")
            for item in app.state.service.store.audit.events
            if item.payload.get("run_id") == str(run_id)
        ]
        selected, next_cursor = _paginate(events, cursor, limit)
        return {"items": selected, "next_cursor": next_cursor}

    @app.get("/api/v1/runs/{run_id}/manifest")
    async def run_manifest(request: Request, run_id: UUID) -> dict[str, Any]:
        user_id, role = current(request)
        run = app.state.service.store.runs.get(run_id)
        if not run:
            raise ServiceError("NOT_FOUND", "실행을 찾을 수 없습니다.", 404)
        app.state.service.assert_access(run.project_id, user_id, role=role)
        if not run.manifest:
            raise ServiceError("NOT_READY", "실행 매니페스트가 아직 생성되지 않았습니다.", 409)
        return run.manifest.model_dump(mode="json")

    def _audit_filter(
        project_id: UUID | None,
        actor_id: str | None,
        event_type: str | None,
        since: datetime | None,
        until: datetime | None,
    ) -> list[Any]:
        return [
            item
            for item in app.state.service.store.audit.events
            if (project_id is None or item.project_id == project_id)
            and (actor_id is None or item.actor_id == actor_id)
            and (event_type is None or item.event_type == event_type)
            and (since is None or item.created_at >= since)
            and (until is None or item.created_at <= until)
        ]

    def _assert_audit_access(request: Request, project_id: UUID | None) -> tuple[str, str]:
        user_id, role = current(request)
        if role == "auditor" and project_id is None:
            raise ServiceError("PROJECT_REQUIRED", "감사자 조회에는 프로젝트가 필요합니다.", 400)
        if role not in {"admin", "auditor"}:
            raise ServiceError("FORBIDDEN", "관리자 또는 감사자 역할이 필요합니다.", 403)
        if project_id is not None and role != "admin":
            app.state.service.assert_access(project_id, user_id, role="auditor")
        return user_id, role

    @app.get("/api/v1/audit-events")
    async def audit_events(
        request: Request,
        response: Response,
        project_id: UUID | None = None,
        actor_id: str | None = None,
        event_type: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        cursor: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        _no_store(response)
        _assert_audit_access(request, project_id)
        events = _audit_filter(project_id, actor_id, event_type, since, until)
        selected, next_cursor = _paginate(events, cursor, limit)
        return {
            "items": [item.model_dump(mode="json") for item in selected],
            "next_cursor": next_cursor,
        }

    @app.get("/api/v1/audit-events/export")
    async def export_audit_events(
        request: Request,
        response: Response,
        project_id: UUID | None = None,
        actor_id: str | None = None,
        event_type: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
    ) -> dict[str, Any]:
        _no_store(response)
        _assert_audit_access(request, project_id)
        events = _audit_filter(project_id, actor_id, event_type, since, until)
        return {
            "format": "ksecproof-audit-export-v1",
            "items": [item.model_dump(mode="json") for item in events],
        }

    @app.post("/api/v1/audit/checkpoints", status_code=201)
    async def create_audit_checkpoint(request: Request) -> dict[str, str | int]:
        _user_id, role = current(request)
        if role != "admin":
            raise ServiceError("FORBIDDEN", "관리자 역할이 필요합니다.", 403)
        checkpoint = app.state.service.store.audit.checkpoint()
        persist()
        return checkpoint

    @app.get("/api/v1/audit/checkpoints")
    async def audit_checkpoints(request: Request, response: Response) -> dict[str, Any]:
        _no_store(response)
        _user_id, role = current(request)
        if role not in {"admin", "auditor"}:
            raise ServiceError("FORBIDDEN", "관리자 또는 감사자 역할이 필요합니다.", 403)
        return {
            "items": [
                {
                    **item,
                    "valid": app.state.service.store.audit.verify_checkpoint_against_chain(item),
                }
                for item in app.state.service.store.audit.checkpoints
            ]
        }

    @app.get("/api/v1/audit/verify")
    async def verify_audit(request: Request) -> dict[str, Any]:
        _user_id, role = current(request)
        if role not in {"admin", "auditor"}:
            raise ServiceError("FORBIDDEN", "관리자 또는 감사자 역할이 필요합니다.", 403)
        checkpoints = app.state.service.store.audit.checkpoints
        chain_valid = app.state.service.store.audit.verify()
        checkpoint_valid = all(
            app.state.service.store.audit.verify_checkpoint_against_chain(item)
            for item in checkpoints
        )
        if not chain_valid or not checkpoint_valid:
            app.state.service.metrics["audit_integrity_failures_total"] += 1
        return {
            "chain_valid": chain_valid,
            "checkpoints": [
                {
                    "valid": app.state.service.store.audit.verify_checkpoint_against_chain(item),
                    **item,
                }
                for item in checkpoints
            ],
        }

    @app.get("/api/v1/projects/{project_id}/controls")
    async def controls(
        request: Request, project_id: UUID, cursor: str | None = None, limit: int = 500
    ) -> dict[str, Any]:
        access(request, project_id)
        assessments = [
            app.state.service.store.effective_assessment(item.assessment_id)
            for item in app.state.service.store.assessments.values()
            if item.run_id in app.state.service.store.runs
            and app.state.service.store.runs[item.run_id].project_id == project_id
        ]
        selected, next_cursor = _paginate(assessments, cursor, limit)
        return {
            "items": [item.model_dump(mode="json") for item in selected],
            "next_cursor": next_cursor,
        }

    @app.get("/api/v1/projects/{project_id}/findings")
    async def findings(
        request: Request, project_id: UUID, cursor: str | None = None, limit: int = 100
    ) -> dict[str, Any]:
        access(request, project_id)
        assessment_ids = {
            assessment.assessment_id
            for assessment in app.state.service.store.assessments.values()
            if assessment.run_id in app.state.service.store.runs
            and app.state.service.store.runs[assessment.run_id].project_id == project_id
        }
        finding_ids = {
            finding_id
            for assessment in app.state.service.store.assessments.values()
            if assessment.assessment_id in assessment_ids
            for finding_id in assessment.finding_ids
        }
        items, next_cursor = _paginate(
            [
                item
                for item in app.state.service.store.findings.values()
                if item.finding_id in finding_ids
            ],
            cursor,
            limit,
        )
        return {
            "items": [item.model_dump(mode="json") for item in items],
            "next_cursor": next_cursor,
        }

    @app.get("/api/v1/findings")
    async def all_findings(
        request: Request, cursor: str | None = None, limit: int = 100
    ) -> dict[str, Any]:
        user_id, role = current(request)
        visible: list[Any] = []
        for finding_item in app.state.service.store.findings.values():
            assessment_item = next(
                (
                    item
                    for item in app.state.service.store.assessments.values()
                    if finding_item.finding_id in item.finding_ids
                ),
                None,
            )
            if not assessment_item or assessment_item.run_id not in app.state.service.store.runs:
                continue
            run = app.state.service.store.runs[assessment_item.run_id]
            try:
                app.state.service.assert_access(run.project_id, user_id, role=role)
            except ServiceError:
                continue
            visible.append(finding_item)
        items, next_cursor = _paginate(visible, cursor, limit)
        return {
            "items": [item.model_dump(mode="json") for item in items],
            "next_cursor": next_cursor,
        }

    @app.get("/api/v1/findings/{finding_id}")
    async def finding(request: Request, finding_id: UUID) -> dict[str, Any]:
        item = app.state.service.store.findings.get(finding_id)
        if not item:
            raise ServiceError("NOT_FOUND", "Finding을 찾을 수 없습니다.", 404)
        owner_run = next(
            (
                app.state.service.store.runs[assessment.run_id]
                for assessment in app.state.service.store.assessments.values()
                if finding_id in assessment.finding_ids
                and assessment.run_id in app.state.service.store.runs
            ),
            None,
        )
        if not owner_run:
            raise ServiceError("NOT_FOUND", "Finding을 찾을 수 없습니다.", 404)
        user_id, role = current(request)
        app.state.service.assert_access(owner_run.project_id, user_id, role=role)
        return {
            **item.model_dump(mode="json"),
            "evidence_links": [
                app.state.service.store.links[link_id].model_dump(mode="json")
                for link_id in item.evidence_link_ids
                if link_id in app.state.service.store.links
            ],
        }

    @app.patch("/api/v1/findings/{finding_id}")
    async def update_finding(
        request: Request, finding_id: UUID, body: FindingPatch
    ) -> dict[str, Any]:
        user_id, role = current(request)
        finding_item = app.state.service.update_finding(
            finding_id,
            user_id,
            role=role,
            **body.model_dump(exclude_unset=True),
        )
        return finding_item.model_dump(mode="json")

    @app.post("/api/v1/findings/{finding_id}/remediation-requests", status_code=201)
    async def create_remediation_request(
        request: Request, finding_id: UUID, body: RemediationCreateRequest
    ) -> dict[str, Any]:
        user_id, role = current(request)
        remediation = app.state.service.create_remediation(
            finding_id,
            user_id,
            assignee_id=body.assignee_id,
            due_date=body.due_date,
            request_text=body.request_text,
            required_evidence_type=body.required_evidence_type,
            role=role,
        )
        return remediation.model_dump(mode="json")

    @app.get("/api/v1/projects/{project_id}/remediations")
    async def list_remediations(
        request: Request, project_id: UUID, cursor: str | None = None, limit: int = 100
    ) -> dict[str, Any]:
        access(request, project_id)
        items, next_cursor = _paginate(
            [
                item
                for item in app.state.service.store.remediations.values()
                if item.project_id == project_id
            ],
            cursor,
            limit,
        )
        return {
            "items": [item.model_dump(mode="json") for item in items],
            "next_cursor": next_cursor,
        }

    @app.patch("/api/v1/remediations/{remediation_id}")
    async def update_remediation(
        request: Request, remediation_id: UUID, body: RemediationPatch
    ) -> dict[str, Any]:
        user_id, role = current(request)
        remediation = app.state.service.update_remediation(
            remediation_id,
            user_id,
            role=role,
            **body.model_dump(exclude_unset=True),
        )
        return remediation.model_dump(mode="json")

    @app.get("/api/v1/projects/{project_id}/framework-results")
    async def framework_results(
        request: Request, project_id: UUID, run_id: UUID | None = None
    ) -> dict[str, Any]:
        user_id, role = current(request)
        return app.state.service.framework_results(project_id, user_id, role=role, run_id=run_id)

    @app.get("/api/v1/projects/{project_id}/reports")
    async def list_reports(
        request: Request, project_id: UUID, cursor: str | None = None, limit: int = 50
    ) -> dict[str, Any]:
        access(request, project_id)
        reports = sorted(
            (
                item
                for item in app.state.service.store.reports.values()
                if item.project_id == project_id
            ),
            key=lambda item: item.revision,
            reverse=True,
        )
        selected, next_cursor = _paginate(reports, cursor, limit)
        return {
            "items": [
                item.model_dump(
                    mode="json", exclude={"pdf_content", "html_content", "json_content"}
                )
                for item in selected
            ],
            "next_cursor": next_cursor,
        }

    @app.get("/api/v1/evidence-versions/{version_id}/viewer")
    async def viewer(request: Request, version_id: UUID, response: Response) -> dict[str, Any]:
        _no_store(response)
        user_id, role = current(request)
        version = app.state.service.store.evidence.get(version_id)
        if not version:
            raise ServiceError("NOT_FOUND", "증적 버전을 찾을 수 없습니다.", 404)
        app.state.service.assert_access(version.project_id, user_id, role=role)
        app.state.service._read_verified_evidence(version)
        artifact = app.state.service.store.artifacts.get(version_id)
        if not artifact or not artifact.ir:
            return {
                "evidence_version_id": str(version_id),
                "parse_state": version.parse_state,
                "warnings": [item.model_dump(mode="json") for item in artifact.warnings]
                if artifact
                else [],
            }
        return {
            "evidence_version_id": str(version_id),
            "parse_state": version.parse_state,
            "document_ir_hash": artifact.ir.canonical_hash,
            "blocks": [item.model_dump(mode="json") for item in artifact.ir.blocks],
            "warnings": [item.model_dump(mode="json") for item in artifact.ir.warnings],
        }

    @app.get("/api/v1/evidence-versions/{version_id}/parse-status")
    async def parse_status(
        request: Request, version_id: UUID, response: Response
    ) -> dict[str, Any]:
        _no_store(response)
        user_id, role = current(request)
        version = app.state.service.store.evidence.get(version_id)
        if not version:
            raise ServiceError("NOT_FOUND", "증적 버전을 찾을 수 없습니다.", 404)
        app.state.service.assert_access(version.project_id, user_id, role=role)
        artifact = app.state.service.store.artifacts.get(version_id)
        return {
            "evidence_version_id": str(version_id),
            "parse_state": version.parse_state,
            "scan_status": version.scan_status,
            "ingest_status": version.ingest_status,
            "warnings": [item.model_dump(mode="json") for item in artifact.warnings]
            if artifact
            else [],
            "error_code": artifact.error_code if artifact else None,
        }

    @app.get("/api/v1/control-assessments/{assessment_id}")
    async def assessment(request: Request, assessment_id: UUID) -> dict[str, Any]:
        item = app.state.service.store.assessments.get(assessment_id)
        if not item:
            raise ServiceError("NOT_FOUND", "평가를 찾을 수 없습니다.", 404)
        user_id, role = current(request)
        run = app.state.service.store.runs.get(item.run_id)
        if not run:
            raise ServiceError("NOT_FOUND", "실행을 찾을 수 없습니다.", 404)
        app.state.service.assert_access(run.project_id, user_id, role=role)
        return app.state.service.store.effective_assessment(assessment_id).model_dump(mode="json")

    @app.get("/api/v1/control-assessments/{assessment_id}/evidence-links")
    async def assessment_evidence_links(request: Request, assessment_id: UUID) -> dict[str, Any]:
        user_id, role = current(request)
        project = app.state.service._assessment_project(assessment_id)
        app.state.service.assert_access(project.project_id, user_id, role=role)
        assessment_item = app.state.service.store.assessments[assessment_id]
        return {
            "items": [
                app.state.service.store.links[link_id].model_dump(mode="json")
                for link_id in assessment_item.evidence_link_ids
                if link_id in app.state.service.store.links
            ]
        }

    @app.post("/api/v1/control-assessments/{assessment_id}/evidence-links", status_code=201)
    async def add_assessment_evidence_link(
        request: Request, assessment_id: UUID, body: EvidenceLinkRequest
    ) -> dict[str, Any]:
        user_id, role = current(request)
        link = app.state.service.add_user_evidence_link(
            assessment_id,
            user_id,
            evidence_version_id=body.evidence_version_id,
            locator=body.locator,
            quote=body.quote,
            relation=body.relation,
            score=body.score,
            role=role,
        )
        return link.model_dump(mode="json")

    @app.patch("/api/v1/evidence-links/{link_id}")
    async def update_evidence_link(
        request: Request, link_id: UUID, body: EvidenceLinkPatch
    ) -> dict[str, Any]:
        user_id, role = current(request)
        link = app.state.service.update_evidence_link(
            link_id,
            user_id,
            role=role,
            **body.model_dump(exclude_unset=True),
        )
        return link.model_dump(mode="json")

    @app.post("/api/v1/control-assessments/{assessment_id}/review-decisions", status_code=201)
    async def review(
        request: Request,
        assessment_id: UUID,
        body: ReviewRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> dict[str, Any]:
        user_id, role = current(request)
        if role not in {"reviewer", "admin"}:
            raise ServiceError("FORBIDDEN", "검토자 역할이 필요합니다.", 403)
        key = f"review:{assessment_id}:{user_id}:{idempotency_key}" if idempotency_key else None
        if key and key in app.state.service.store.idempotency:
            return app.state.service.store.idempotency[key].model_dump(mode="json")
        item = app.state.service.store.assessments.get(assessment_id)
        if not item:
            raise ServiceError("NOT_FOUND", "평가를 찾을 수 없습니다.", 404)
        run = app.state.service.store.runs.get(item.run_id)
        if not run:
            raise ServiceError("NOT_FOUND", "실행을 찾을 수 없습니다.", 404)
        app.state.service.assert_access(run.project_id, user_id, role=role)
        decision = app.state.service.add_review(
            assessment_id,
            user_id,
            body.action,
            body.final_verdict.value,
            body.reason,
            role=role,
            final_applicability=body.applicability.value if body.applicability else None,
            reason_code=body.reason_code,
        )
        if key:
            app.state.service.store.idempotency[key] = decision
            persist()
        return decision.model_dump(mode="json")

    @app.patch("/api/v1/control-assessments/{assessment_id}/applicability", status_code=201)
    async def update_applicability(
        request: Request,
        assessment_id: UUID,
        body: ApplicabilityRequest,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> dict[str, Any]:
        user_id, role = current(request)
        if role not in {"reviewer", "admin"}:
            raise ServiceError("FORBIDDEN", "검토자 역할이 필요합니다.", 403)
        key = (
            f"applicability:{assessment_id}:{user_id}:{idempotency_key}"
            if idempotency_key
            else None
        )
        if key and key in app.state.service.store.idempotency:
            return app.state.service.store.idempotency[key].model_dump(mode="json")
        item = app.state.service.store.assessments.get(assessment_id)
        if not item:
            raise ServiceError("NOT_FOUND", "평가를 찾을 수 없습니다.", 404)
        run = app.state.service.store.runs.get(item.run_id)
        if not run:
            raise ServiceError("NOT_FOUND", "실행을 찾을 수 없습니다.", 404)
        app.state.service.assert_access(run.project_id, user_id, role=role)
        decision = app.state.service.add_review(
            assessment_id,
            user_id,
            "APPROVE",
            item.verdict.value,
            body.reason,
            role=role,
            final_applicability=body.applicability.value,
            reason_code=body.reason_code,
        )
        if key:
            app.state.service.store.idempotency[key] = decision
            persist()
        return decision.model_dump(mode="json")

    @app.post("/api/v1/projects/{project_id}/reports", status_code=201)
    async def create_report(
        request: Request,
        project_id: UUID,
        run_id: UUID,
        report_state: Literal["DRAFT", "FINAL_INTERNAL"] = "DRAFT",
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> dict[str, Any]:
        user_id, role = current(request)
        if role not in {"operator", "reviewer", "admin"}:
            raise ServiceError("FORBIDDEN", "담당자, 검토자 또는 관리자 역할이 필요합니다.", 403)
        key = (
            f"report:{project_id}:{run_id}:{report_state}:{user_id}:{idempotency_key}"
            if idempotency_key
            else None
        )
        if key and key in app.state.service.store.idempotency:
            return app.state.service.store.idempotency[key].model_dump(
                mode="json", exclude={"pdf_content", "html_content"}
            )
        report = app.state.service.create_report(
            project_id,
            run_id,
            user_id,
            role=role,
            report_state=report_state,
        )
        response = report.model_dump(mode="json", exclude={"pdf_content", "html_content"})
        if key:
            app.state.service.store.idempotency[key] = report
            persist()
        return response

    @app.get("/api/v1/reports/{report_id}")
    async def get_report(request: Request, report_id: UUID, response: Response) -> dict[str, Any]:
        _no_store(response)
        report = app.state.service.store.reports.get(report_id)
        if not report:
            raise ServiceError("NOT_FOUND", "보고서를 찾을 수 없습니다.", 404)
        user_id, role = current(request)
        app.state.service.assert_access(report.project_id, user_id, role=role)
        return report.model_dump(mode="json", exclude={"pdf_content", "html_content"})

    @app.get("/api/v1/reports/{report_id}/download")
    async def download_report(
        request: Request,
        report_id: UUID,
        format: str = "pdf",
        sensitive_export: str | None = Header(default=None, alias="X-KSecProof-Sensitive-Export"),
    ) -> Response:
        report = app.state.service.store.reports.get(report_id)
        if not report:
            raise ServiceError("NOT_FOUND", "보고서를 찾을 수 없습니다.", 404)
        user_id, role = current(request)
        project = app.state.service.assert_access(report.project_id, user_id, role=role)
        if format not in {"json", "html", "pdf"}:
            raise ServiceError("INVALID_FORMAT", "json, html, pdf만 지원합니다.", 400)
        if project.data_classification in {"SENSITIVE", "ORG_DEFINED"}:
            if role not in {"reviewer", "admin"} or sensitive_export != "acknowledge":
                raise ServiceError(
                    "REPORT_SENSITIVE_DATA_REVIEW_REQUIRED",
                    "민감 보고서는 검토자 승인과 반출 확인이 필요합니다.",
                    409,
                    details={"required_header": "X-KSecProof-Sensitive-Export: acknowledge"},
                )
        app.state.service.store.audit.append(
            "REPORT_DOWNLOADED",
            user_id,
            {"report_id": str(report_id), "format": format},
            report.project_id,
        )
        persist()
        if format == "json":
            response = JSONResponse(report.json_content)
            _no_store(response)
            return response
        if format == "html":
            response = HTMLResponse(report.html_content)
            _no_store(response)
            return response
        response = Response(
            report.pdf_content,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="report-{report.report_id}.pdf"'
            },
        )
        _no_store(response)
        return response

    return app


app = create_app()
