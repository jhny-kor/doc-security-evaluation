"""File-backed IPC for the network-isolated parser worker."""

from __future__ import annotations

import json
import os
import tempfile
import time
from pathlib import Path
from uuid import UUID, uuid4

from .canonical import sha256_bytes
from .domain import IRWarning, ParseArtifact, ParseState, WarningSeverity
from .parsers import ParserRegistry
from .storage import ObjectStore

RESPONSE_LIMIT = 64 * 1024 * 1024


class ParserIPCError(RuntimeError):
    """Raised when the parser queue contract is invalid."""


def _directories(root: str | Path) -> tuple[Path, Path, Path]:
    base = Path(root)
    base.mkdir(parents=True, exist_ok=True)
    base.chmod(0o700)
    requests = base / "requests"
    processing = base / "processing"
    responses = base / "responses"
    for directory in (requests, processing, responses):
        directory.mkdir(parents=True, exist_ok=True)
        directory.chmod(0o700)
    return requests, processing, responses


def _atomic_json(path: Path, payload: dict[str, object]) -> None:
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.stem}-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, ensure_ascii=False, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except Exception:
        Path(temporary).unlink(missing_ok=True)
        raise


def enqueue_request(
    queue_root: str | Path,
    *,
    object_id: UUID,
    evidence_version_id: UUID,
    file_name: str,
    expected_sha256: str | None = None,
) -> UUID:
    requests, _processing, _responses = _directories(queue_root)
    request_id = uuid4()
    _atomic_json(
        requests / f"{request_id}.json",
        {
            "request_id": str(request_id),
            "object_id": str(object_id),
            "evidence_version_id": str(evidence_version_id),
            "file_name": Path(file_name).name or "upload",
            "expected_sha256": expected_sha256,
        },
    )
    return request_id


def submit_parse(
    queue_root: str | Path,
    *,
    object_id: UUID,
    evidence_version_id: UUID,
    file_name: str,
    expected_sha256: str | None = None,
    timeout_seconds: float = 120.0,
) -> ParseArtifact:
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be positive")
    _requests, _processing, responses = _directories(queue_root)
    request_id = enqueue_request(
        queue_root,
        object_id=object_id,
        evidence_version_id=evidence_version_id,
        file_name=file_name,
        expected_sha256=expected_sha256,
    )
    response_path = responses / f"{request_id}.json"
    deadline = time.monotonic() + timeout_seconds
    try:
        while True:
            if response_path.is_file():
                if response_path.stat().st_size > RESPONSE_LIMIT:
                    raise ParserIPCError("parser response exceeds the contract limit")
                try:
                    payload = json.loads(response_path.read_text(encoding="utf-8"))
                    artifact = ParseArtifact.model_validate(payload["artifact"])
                except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
                    raise ParserIPCError("parser response is invalid") from exc
                if artifact.evidence_version_id != evidence_version_id:
                    raise ParserIPCError("parser response evidence id does not match")
                return artifact
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("parser worker timed out")
            time.sleep(min(0.1, remaining))
    finally:
        response_path.unlink(missing_ok=True)
        (Path(queue_root) / "requests" / f"{request_id}.json").unlink(missing_ok=True)


def _failure(evidence_version_id: UUID, code: str, message: str) -> ParseArtifact:
    return ParseArtifact(
        evidence_version_id=evidence_version_id,
        detected_type="unknown",
        state=ParseState.FAILED,
        adapter_id="isolated-parser-worker",
        adapter_version="1.0.0",
        warnings=[
            IRWarning(
                code=code,
                severity=WarningSeverity.ERROR,
                message=message,
                recoverable=False,
                review_policy="RUN_BLOCK",
            )
        ],
        error_code=code,
    )


def process_one(queue_root: str | Path, object_root: str | Path) -> bool:
    """Claim and process one UUID-only parser request."""
    requests, processing, responses = _directories(queue_root)
    request_path = next(iter(sorted(requests.glob("*.json"))), None)
    if request_path is None:
        return False
    processing_path = processing / request_path.name
    try:
        request_path.replace(processing_path)
    except FileNotFoundError:
        return False
    evidence_version_id = uuid4()
    try:
        payload = json.loads(processing_path.read_text(encoding="utf-8"))
        request_id = UUID(str(payload["request_id"]))
        object_id = UUID(str(payload["object_id"]))
        evidence_version_id = UUID(str(payload["evidence_version_id"]))
        file_name = Path(str(payload.get("file_name") or "upload")).name
        data = ObjectStore(object_root, require_encryption=True).read(object_id)
        expected_sha256 = payload.get("expected_sha256")
        if expected_sha256 and sha256_bytes(data) != expected_sha256:
            artifact = _failure(
                evidence_version_id,
                "OBJECT_HASH_MISMATCH",
                "격리 parser worker가 원본 객체 hash 불일치를 감지했습니다.",
            )
            _atomic_json(
                responses / f"{request_id}.json",
                {"request_id": str(request_id), "artifact": artifact.model_dump(mode="json")},
            )
            processing_path.unlink(missing_ok=True)
            return True
        artifact = ParserRegistry().parse(
            data, evidence_version_id=evidence_version_id, file_name=file_name
        )
    except Exception:
        request_id = UUID(processing_path.stem) if _is_uuid(processing_path.stem) else uuid4()
        artifact = _failure(
            evidence_version_id,
            "PARSER_WORKER_FAILED",
            "격리 parser worker가 입력을 처리하지 못했습니다.",
        )
    _atomic_json(
        responses / f"{request_id}.json",
        {"request_id": str(request_id), "artifact": artifact.model_dump(mode="json")},
    )
    processing_path.unlink(missing_ok=True)
    return True


def _is_uuid(value: str) -> bool:
    try:
        UUID(value)
    except ValueError:
        return False
    return True


def run_daemon(
    queue_root: str | Path,
    object_root: str | Path,
    *,
    poll_seconds: float = 0.1,
    once: bool = False,
) -> int:
    if poll_seconds < 0:
        raise ValueError("poll_seconds must be non-negative")
    while True:
        processed = process_one(queue_root, object_root)
        if once:
            return 0 if processed else 1
        if not processed:
            time.sleep(poll_seconds)
