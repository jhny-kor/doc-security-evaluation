"""Offline OCR helpers for scanned PDFs.

The OCR boundary deliberately uses locally installed, fixed executables rather
than a cloud API or a shell command.  A missing or failed engine is reported to
the caller so the document remains ``OCR_REQUIRED``.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .domain import Block, Locator, Provenance

OCR_ADAPTER_VERSION = "0.1.0"
_LANGUAGE_PATTERN = re.compile(r"^[A-Za-z0-9_.+@-]{1,80}$")
_MAX_OUTPUT_BYTES = 8 * 1024 * 1024
_MAX_PIXELS = 50_000_000


class OcrError(RuntimeError):
    """A bounded, user-safe OCR failure."""

    def __init__(self, code: str, message: str, *, details: dict[str, Any] | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details or {}


@dataclass(frozen=True)
class OcrConfig:
    tesseract: str
    pdftoppm: str
    language: str
    dpi: int
    psm: int
    page_timeout_seconds: float
    total_timeout_seconds: float
    confidence_threshold: float
    tessdata_prefix: str | None


@dataclass(frozen=True)
class OcrResult:
    blocks: list[Block]
    metadata: dict[str, Any]
    low_confidence_pages: list[int]
    empty_pages: list[int]
    mean_confidence: float


@dataclass
class _Line:
    page_number: int
    order: int
    text: str
    confidence: float
    left: int
    top: int
    width: int
    height: int


def enabled() -> bool:
    return os.getenv("KSECPROOF_OCR_ENABLED", "0").casefold() in {"1", "true", "yes"}


def _configured_executable(variable: str, default: str) -> str:
    configured = os.getenv(variable, "").strip()
    candidate = configured or shutil.which(default)
    if not candidate:
        raise OcrError(
            "OCR_ENGINE_UNAVAILABLE",
            "오프라인 OCR 엔진이 설치되지 않았습니다.",
            details={"missing": variable},
        )
    path = Path(candidate)
    if configured and (path.is_absolute() is False or not path.is_file()):
        raise OcrError(
            "OCR_ENGINE_UNAVAILABLE",
            "오프라인 OCR 실행 파일 경로를 확인할 수 없습니다.",
            details={"missing": variable},
        )
    return str(path)


def _bounded_int(variable: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.getenv(variable, str(default)).strip()
    try:
        value = int(raw)
    except ValueError as exc:
        raise OcrError("OCR_CONFIG_INVALID", "OCR 설정값이 올바르지 않습니다.") from exc
    if not minimum <= value <= maximum:
        raise OcrError("OCR_CONFIG_INVALID", "OCR 설정값이 허용 범위를 벗어났습니다.")
    return value


def _bounded_float(variable: str, default: float, minimum: float, maximum: float) -> float:
    raw = os.getenv(variable, str(default)).strip()
    try:
        value = float(raw)
    except ValueError as exc:
        raise OcrError("OCR_CONFIG_INVALID", "OCR 설정값이 올바르지 않습니다.") from exc
    if not minimum <= value <= maximum:
        raise OcrError("OCR_CONFIG_INVALID", "OCR 설정값이 허용 범위를 벗어났습니다.")
    return value


def _config() -> OcrConfig:
    language = os.getenv("KSECPROOF_OCR_LANG", "kor+eng").strip()
    if not _LANGUAGE_PATTERN.fullmatch(language):
        raise OcrError("OCR_CONFIG_INVALID", "OCR 언어 설정이 올바르지 않습니다.")
    return OcrConfig(
        tesseract=_configured_executable("KSECPROOF_OCR_TESSERACT", "tesseract"),
        pdftoppm=_configured_executable("KSECPROOF_OCR_PDFTOPPM", "pdftoppm"),
        language=language,
        dpi=_bounded_int("KSECPROOF_OCR_DPI", 200, 100, 400),
        psm=_bounded_int("KSECPROOF_OCR_PSM", 3, 3, 13),
        page_timeout_seconds=_bounded_float("KSECPROOF_OCR_PAGE_TIMEOUT_SECONDS", 30.0, 1.0, 120.0),
        total_timeout_seconds=_bounded_float(
            "KSECPROOF_OCR_TOTAL_TIMEOUT_SECONDS", 600.0, 5.0, 1800.0
        ),
        confidence_threshold=_bounded_float("KSECPROOF_OCR_CONFIDENCE_THRESHOLD", 0.75, 0.0, 1.0),
        tessdata_prefix=(
            os.getenv("KSECPROOF_OCR_TESSDATA_PREFIX", "").strip()
            or os.getenv("TESSDATA_PREFIX", "").strip()
            or None
        ),
    )


def _environment(config: OcrConfig) -> dict[str, str]:
    environment = {"PATH": os.getenv("PATH", "")}
    if config.tessdata_prefix:
        environment["TESSDATA_PREFIX"] = config.tessdata_prefix
    return environment


def _png_dimensions(path: Path) -> tuple[int, int]:
    header = path.read_bytes()[:24]
    if len(header) < 24 or header[:8] != b"\x89PNG\r\n\x1a\n" or header[12:16] != b"IHDR":
        raise OcrError("OCR_RENDER_FAILED", "OCR용 PDF 페이지 이미지를 확인할 수 없습니다.")
    width = int.from_bytes(header[16:20], "big")
    height = int.from_bytes(header[20:24], "big")
    if width <= 0 or height <= 0 or width * height > _MAX_PIXELS:
        raise OcrError(
            "OCR_IMAGE_LIMIT_EXCEEDED",
            "OCR용 페이지 이미지가 허용 크기를 초과했습니다.",
        )
    return width, height


def _run(command: list[str], *, cwd: str, environment: dict[str, str], timeout: float) -> bytes:
    try:
        result = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            cwd=cwd,
            env=environment,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise OcrError("OCR_TIMEOUT", "OCR 처리 시간이 제한을 초과했습니다.") from exc
    except OSError as exc:
        raise OcrError(
            "OCR_ENGINE_UNAVAILABLE", "오프라인 OCR 실행 파일을 시작할 수 없습니다."
        ) from exc
    if result.returncode != 0:
        raise OcrError("OCR_ENGINE_FAILED", "오프라인 OCR 처리에 실패했습니다.")
    if len(result.stdout) > _MAX_OUTPUT_BYTES:
        raise OcrError("OCR_OUTPUT_LIMIT_EXCEEDED", "OCR 결과가 허용 크기를 초과했습니다.")
    return result.stdout


def _parse_tsv(data: bytes, *, page_number: int) -> tuple[list[_Line], float]:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise OcrError("OCR_ENGINE_FAILED", "OCR 결과 인코딩을 읽을 수 없습니다.") from exc
    groups: dict[tuple[int, int, int], dict[str, Any]] = {}
    for row in text.splitlines():
        if not row or row.startswith("level\t"):
            continue
        columns = row.split("\t", 11)
        if len(columns) != 12:
            continue
        try:
            if int(columns[0]) != 5:
                continue
            block_number, paragraph_number, line_number = (
                int(columns[2]),
                int(columns[3]),
                int(columns[4]),
            )
            left, top, width, height = (int(columns[index]) for index in range(6, 10))
            confidence = float(columns[10])
        except (TypeError, ValueError):
            continue
        word = columns[11].strip()
        if not word or confidence < 0:
            continue
        key = (block_number, paragraph_number, line_number)
        group = groups.setdefault(
            key,
            {
                "words": [],
                "confidence": [],
                "left": left,
                "top": top,
                "right": left + width,
                "bottom": top + height,
            },
        )
        group["words"].append(word)
        group["confidence"].append(max(0.0, min(100.0, confidence)))
        group["left"] = min(group["left"], left)
        group["top"] = min(group["top"], top)
        group["right"] = max(group["right"], left + width)
        group["bottom"] = max(group["bottom"], top + height)
    lines: list[_Line] = []
    for order, group in enumerate(groups.values()):
        words = group["words"]
        scores = group["confidence"]
        lines.append(
            _Line(
                page_number=page_number,
                order=order,
                text=" ".join(words),
                confidence=sum(scores) / len(scores) / 100.0,
                left=group["left"],
                top=group["top"],
                width=max(1, group["right"] - group["left"]),
                height=max(1, group["bottom"] - group["top"]),
            )
        )
    confidence_values = [line.confidence for line in lines]
    return lines, sum(confidence_values) / len(confidence_values) if confidence_values else 0.0


def _engine_version(config: OcrConfig, environment: dict[str, str], cwd: str) -> str:
    configured = os.getenv("KSECPROOF_OCR_ENGINE_VERSION", "").strip()
    if configured:
        return configured[:100]
    try:
        output = _run(
            [config.tesseract, "--version"],
            cwd=cwd,
            environment=environment,
            timeout=5.0,
        ).decode("utf-8", errors="replace")
    except OcrError:
        return "unknown"
    return output.splitlines()[0].strip()[:100] if output.splitlines() else "unknown"


def run_pdf_ocr(
    data: bytes,
    *,
    page_count: int,
    page_numbers: list[int] | None = None,
) -> OcrResult:
    if page_count <= 0:
        raise OcrError("OCR_EMPTY", "OCR을 실행할 PDF 페이지가 없습니다.")
    pages = list(range(1, page_count + 1)) if page_numbers is None else sorted(set(page_numbers))
    if not pages or any(page < 1 or page > page_count for page in pages):
        raise OcrError("OCR_PAGE_INVALID", "OCR 대상 페이지 번호가 올바르지 않습니다.")
    config = _config()
    started = time.monotonic()
    lines: list[_Line] = []
    empty_pages: list[int] = []
    low_confidence_pages: list[int] = []
    page_confidences: list[float] = []
    image_dimensions: dict[str, dict[str, int]] = {}
    environment = _environment(config)
    with tempfile.TemporaryDirectory(prefix="ksecproof-ocr-") as directory:
        root = Path(directory)
        source = root / "source.pdf"
        source.write_bytes(data)
        engine_version = _engine_version(config, environment, directory)
        for page_number in pages:
            if time.monotonic() - started > config.total_timeout_seconds:
                raise OcrError("OCR_TIMEOUT", "전체 OCR 처리 시간이 제한을 초과했습니다.")
            prefix = root / f"page-{page_number:04d}"
            image = prefix.with_suffix(".png")
            _run(
                [
                    config.pdftoppm,
                    "-png",
                    "-r",
                    str(config.dpi),
                    "-f",
                    str(page_number),
                    "-l",
                    str(page_number),
                    "-singlefile",
                    str(source),
                    str(prefix),
                ],
                cwd=directory,
                environment=environment,
                timeout=config.page_timeout_seconds,
            )
            width, height = _png_dimensions(image)
            image_dimensions[str(page_number)] = {"width": width, "height": height}
            tsv = _run(
                [
                    config.tesseract,
                    str(image),
                    "stdout",
                    "--psm",
                    str(config.psm),
                    "-l",
                    config.language,
                    "tsv",
                ],
                cwd=directory,
                environment=environment,
                timeout=config.page_timeout_seconds,
            )
            page_lines, page_confidence = _parse_tsv(tsv, page_number=page_number)
            if not page_lines:
                empty_pages.append(page_number)
                continue
            page_confidences.append(page_confidence)
            if page_confidence < config.confidence_threshold:
                low_confidence_pages.append(page_number)
            lines.extend(page_lines)
    if not lines:
        raise OcrError("OCR_EMPTY", "OCR 결과에서 텍스트를 찾지 못했습니다.")
    blocks = [
        Block(
            block_id=f"ocr-page-{line.page_number}-line-{line.order}",
            kind="paragraph",
            order=index,
            raw_text=line.text,
            normalized_text=" ".join(line.text.split()),
            locator=Locator(
                format="pdf",
                page={"number": line.page_number, "is_hint": False},
                block_order=index,
                bbox={
                    "x": float(line.left),
                    "y": float(line.top),
                    "width": float(line.width),
                    "height": float(line.height),
                    "unit": "pixel",
                },
            ),
            provenance=Provenance(
                parser_id="tesseract-ocr",
                parser_version=OCR_ADAPTER_VERSION,
                extraction_path=f"page:{line.page_number}/ocr-line:{line.order}",
                confidence=line.confidence,
            ),
            flags=["ocr"],
        )
        for index, line in enumerate(lines)
    ]
    return OcrResult(
        blocks=blocks,
        metadata={
            "engine": "tesseract",
            "engine_version": engine_version,
            "language": config.language,
            "dpi": config.dpi,
            "psm": config.psm,
            "page_count": page_count,
            "sampled_pages": pages,
            "empty_pages": empty_pages,
            "low_confidence_pages": low_confidence_pages,
            "confidence_threshold": config.confidence_threshold,
            "mean_confidence": round(sum(page_confidences) / len(page_confidences), 6),
            "image_dimensions": image_dimensions,
        },
        low_confidence_pages=low_confidence_pages,
        empty_pages=empty_pages,
        mean_confidence=sum(page_confidences) / len(page_confidences),
    )
