"""Fail-closed checks for untrusted document bytes."""

from __future__ import annotations

import io
import os
import re
import shlex
import stat
import struct
import subprocess
import tempfile
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from olefile import OleFileIO

from .crypto import decrypt_object, object_key

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
PDF_MAGIC = b"%PDF-"
MAX_FILE_BYTES = 200 * 1024 * 1024
MAX_ZIP_ENTRIES = 10_000
MAX_ZIP_UNCOMPRESSED_BYTES = 5 * 1024 * 1024 * 1024
MAX_ZIP_NESTING = 2
MAX_NESTED_ZIP_BYTES = 64 * 1024 * 1024
MAX_COMPRESSION_RATIO = 100
MAX_XML_BYTES = 50 * 1024 * 1024
MAX_PAGES = 1_500


class IngestError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class DetectedInput:
    file_type: str
    mime_type: str
    encrypted: bool = False
    drm_blocked: bool = False


def _safe_zip_name(name: str) -> bool:
    path = Path(name)
    return not path.is_absolute() and ".." not in path.parts and "\\" not in name


def _xml_is_safe(data: bytes) -> bool:
    # DTD/ENTITY processing is not needed by HWPX and is an XXE boundary.
    return not bool(re.search(rb"<!\s*(?:DOCTYPE|ENTITY)\b", data, re.I))


def _read_zip_member(archive: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes:
    if info.file_size > limit:
        raise IngestError("ZIP_NESTING_LIMIT", "중첩 ZIP 항목 크기가 허용 한도를 초과했습니다.")
    with archive.open(info, "r") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise IngestError("ZIP_NESTING_LIMIT", "중첩 ZIP 항목 크기가 허용 한도를 초과했습니다.")
    return data


def validate_zip(data: bytes, *, expected_hwpx: bool = False, nesting: int = 0) -> list[str]:
    if nesting > MAX_ZIP_NESTING:
        raise IngestError("ZIP_NESTING_LIMIT", "중첩 ZIP 한도를 초과했습니다.")
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise IngestError("INVALID_CONTAINER", "ZIP 컨테이너를 읽을 수 없습니다.") from exc
    names: list[str] = []
    total = 0
    try:
        infos = archive.infolist()
        if len(infos) > MAX_ZIP_ENTRIES:
            raise IngestError("ZIP_ENTRY_LIMIT", "ZIP 항목 수 한도를 초과했습니다.")
        seen_names: set[str] = set()
        for info in infos:
            if info.filename in seen_names:
                raise IngestError("DUPLICATE_ZIP_ENTRY", "ZIP 중복 항목은 허용되지 않습니다.")
            seen_names.add(info.filename)
            if not _safe_zip_name(info.filename):
                raise IngestError("PATH_TRAVERSAL", "ZIP 경로가 안전하지 않습니다.")
            mode = (info.external_attr >> 16) & 0o170000
            if stat.S_ISLNK(mode):
                raise IngestError("ZIP_SYMLINK", "ZIP 심볼릭 링크 항목은 허용되지 않습니다.")
            if info.file_size > MAX_ZIP_UNCOMPRESSED_BYTES:
                raise IngestError("ZIP_ENTRY_LIMIT", "ZIP 항목 비압축 크기가 너무 큽니다.")
            if info.compress_size and info.file_size / info.compress_size > MAX_COMPRESSION_RATIO:
                raise IngestError("ZIP_BOMB", "ZIP 압축률이 허용 한도를 초과했습니다.")
            if (
                info.filename.lower().endswith((".xml", ".hpf", ".rels"))
                and info.file_size > MAX_XML_BYTES
            ):
                raise IngestError("XML_LIMIT", "XML 항목 크기가 허용 한도를 초과했습니다.")
            total += info.file_size
            if total > MAX_ZIP_UNCOMPRESSED_BYTES:
                raise IngestError("ZIP_UNCOMPRESSED_LIMIT", "ZIP 비압축 총량 한도를 초과했습니다.")
            names.append(info.filename)
            if info.filename.lower().endswith((".xml", ".hpf", ".rels")):
                content = _read_zip_member(archive, info, MAX_XML_BYTES)
                if not _xml_is_safe(content):
                    raise IngestError("XML_DTD_BLOCKED", "DTD 또는 ENTITY가 포함된 XML입니다.")
            if info.filename.lower().endswith(".zip") and info.file_size:
                validate_zip(
                    _read_zip_member(archive, info, MAX_NESTED_ZIP_BYTES),
                    expected_hwpx=False,
                    nesting=nesting + 1,
                )
    finally:
        archive.close()
    if expected_hwpx:
        has_section = any(
            name.startswith("Contents/section") and name.endswith(".xml") for name in names
        )
        if not has_section or "Contents/content.hpf" not in names:
            raise IngestError("INVALID_HWPX", "HWPX 필수 Contents 구조가 없습니다.")
    return names


def detect_bytes(data: bytes) -> DetectedInput:
    if len(data) < 5:
        raise IngestError("UNSUPPORTED_FORMAT", "파일 시그니처가 없습니다.")
    if data.startswith(PDF_MAGIC):
        encrypted = b"/Encrypt" in data[: min(len(data), 4 * 1024 * 1024)]
        return DetectedInput("pdf", "application/pdf", encrypted=encrypted)
    if data.startswith(OLE_MAGIC):
        try:
            with OleFileIO(io.BytesIO(data), write_mode=False) as ole:
                header = ole.openstream("FileHeader").read()
            flags = struct.unpack_from("<I", header, 36)[0] if len(header) >= 40 else 0
            return DetectedInput(
                "hwp",
                "application/x-hwp",
                encrypted=bool(flags & (1 << 1)),
                drm_blocked=bool(flags & (1 << 4)),
            )
        except Exception:
            return DetectedInput("hwp", "application/x-hwp")
    if data[:4] == b"PK\x03\x04":
        names = validate_zip(data)
        if any(name.startswith("Contents/section") and name.endswith(".xml") for name in names):
            validate_zip(data, expected_hwpx=True)
            return DetectedInput("hwpx", "application/hwp+zip")
        raise IngestError("UNSUPPORTED_FORMAT", "지원하는 HWPX 구조가 아닙니다.")
    raise IngestError("UNSUPPORTED_FORMAT", "HWP 5.x, HWPX, 텍스트 PDF만 지원합니다.")


def read_quarantined(path: str | os.PathLike[str]) -> bytes:
    source = Path(path)
    if source.is_symlink() or not source.is_file():
        raise IngestError("INVALID_SOURCE", "격리된 파일만 읽을 수 있습니다.")
    size = source.stat().st_size
    if size > MAX_FILE_BYTES:
        raise IngestError("LIMIT_EXCEEDED", "파일 크기 한도를 초과했습니다.")
    return decrypt_object(
        source.read_bytes(),
        object_key(),
        required=_strict_security_mode(),
    )


def _strict_security_mode() -> bool:
    return (
        os.getenv("KSECPROOF_ENV", "development").casefold() != "development"
        or os.getenv("KSECPROOF_REPORT_STAGE", "TECHNICAL_ALPHA").strip().upper()
        in {"RULES_MVP", "PILOT"}
    )


@contextmanager
def quarantine_bytes(data: bytes) -> Iterator[Path]:
    """Materialize one upload in a private temporary directory and clean it up."""
    with tempfile.TemporaryDirectory(prefix="ksecproof-quarantine-") as directory:
        path = Path(directory) / "upload.bin"
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            yield path
        finally:
            path.unlink(missing_ok=True)


def antivirus_scan(data: bytes) -> str:
    """Run the configured AV command, or fail closed outside development.

    The command is an administrator-provided argv prefix, never shell text.
    Development Technical Alpha records the missing scanner explicitly because
    local fixtures must remain runnable without ClamAV.
    """
    command = os.getenv("KSECPROOF_AV_COMMAND")
    if not command:
        if _strict_security_mode():
            raise IngestError(
                "AV_UNAVAILABLE", "Rules MVP/Pilot 반입에는 ClamAV 또는 기관 AV가 필요합니다."
            )
        return "NOT_CONFIGURED_DEV"
    try:
        with tempfile.NamedTemporaryFile(prefix="ksecproof-av-", suffix=".bin") as source:
            source.write(data)
            source.flush()
            result = subprocess.run(
                shlex.split(command) + [source.name],
                capture_output=True,
                timeout=120,
                check=False,
                env={"PATH": os.getenv("PATH", "")},
            )
    except subprocess.TimeoutExpired as exc:
        raise IngestError("AV_TIMEOUT", "AV 검사 시간이 초과되었습니다.") from exc
    except OSError as exc:
        raise IngestError("AV_UNAVAILABLE", "AV 명령을 실행할 수 없습니다.") from exc
    if result.returncode == 0:
        return "CLEAN"
    if result.returncode == 1:
        raise IngestError("MALWARE_DETECTED", "AV가 악성 입력을 탐지했습니다.")
    raise IngestError("AV_SCAN_FAILED", "AV 검사에 실패했습니다.")
