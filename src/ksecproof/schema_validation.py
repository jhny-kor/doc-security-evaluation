"""Runtime validation for the checked-in JSON contracts."""

from __future__ import annotations

import json
import os
import sys
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker


class SchemaValidationError(ValueError):
    """Raised when a versioned JSON contract is not satisfied."""


def _schema_root() -> Path:
    configured = os.getenv("KSECPROOF_JSON_SCHEMA_ROOT")
    if configured:
        return Path(configured)
    roots = []
    bundled_root = getattr(sys, "_MEIPASS", None)
    if bundled_root:
        roots.append(Path(bundled_root) / "schemas")
    roots.extend(
        (
            Path.cwd() / "schemas",
            Path(__file__).resolve().parents[2] / "schemas",
        )
    )
    return next((root for root in roots if root.is_dir()), roots[-1])


@lru_cache(maxsize=16)
def _validator(schema_name: str) -> Draft202012Validator:
    path = _schema_root() / schema_name
    try:
        schema = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SchemaValidationError(f"JSON Schema를 읽을 수 없습니다: {schema_name}") from exc
    try:
        Draft202012Validator.check_schema(schema)
    except Exception as exc:  # jsonschema exposes multiple schema exception types.
        raise SchemaValidationError(f"JSON Schema가 올바르지 않습니다: {schema_name}") from exc
    return Draft202012Validator(schema, format_checker=FormatChecker())


def schema_errors(schema_name: str, instance: Any) -> list[str]:
    """Return deterministic, human-readable validation errors."""
    try:
        errors = _validator(schema_name).iter_errors(instance)
    except SchemaValidationError:
        raise
    return [
        f"{'.'.join(str(part) for part in error.absolute_path) or '$'}: {error.message}"
        for error in sorted(
            errors,
            key=lambda item: tuple(str(part) for part in item.absolute_path),
        )
    ]


def validate_schema(schema_name: str, instance: Any) -> None:
    errors = schema_errors(schema_name, instance)
    if errors:
        raise SchemaValidationError(f"{schema_name}: " + "; ".join(errors[:8]))
