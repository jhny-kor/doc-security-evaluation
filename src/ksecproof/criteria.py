"""CriteriaPack v1 loading and rights gate."""

from __future__ import annotations

import json
import os
from pathlib import Path

from .canonical import canonical_hash
from .criteria_registry import assess_pack, trusted_public_keys_from_env
from .domain import CriteriaPack


class CriteriaPackError(ValueError):
    pass


def default_pack_path() -> Path:
    configured = os.getenv("KSECPROOF_CRITERIA_PACK")
    if configured:
        return Path(configured)
    candidates = [
        Path.cwd() / "criteria-packs/org.ksecproof.dev-document-control/manifest.json",
        Path(__file__).resolve().parents[2]
        / "criteria-packs/org.ksecproof.dev-document-control/manifest.json",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[0]


def bundled_framework_pack_path(pack_id: str) -> Path | None:
    candidates = [
        Path.cwd() / "criteria-packs" / pack_id / "manifest.json",
        Path(__file__).resolve().parents[2] / "criteria-packs" / pack_id / "manifest.json",
    ]
    return next((candidate for candidate in candidates if candidate.is_file()), None)


def load_criteria_pack(
    path: str | Path | None = None, *, development: bool | None = None
) -> CriteriaPack:
    pack_path = Path(path) if path else default_pack_path()
    try:
        payload = json.loads(pack_path.read_text(encoding="utf-8"))
        candidate = dict(payload)
        signature = candidate.get("signature")
        if isinstance(signature, dict):
            candidate["signature"] = signature.get("value")
        pack = CriteriaPack.model_validate(candidate)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise CriteriaPackError("criteria pack을 읽을 수 없습니다.") from exc
    if development is None:
        development = os.getenv("KSECPROOF_ENV", "development") != "production"
    governance = assess_pack(
        payload,
        development=development,
        trusted_public_keys=(
            trusted_public_keys_from_env("KSECPROOF_TRUSTED_CRITERIA_KEYS_JSON")
            if not development
            else None
        ),
        require_trusted_signature=not development,
    )
    if not governance.activation_allowed:
        raise CriteriaPackError("기준팩 거버넌스 게이트를 통과하지 못했습니다.")
    return pack


def criteria_pack_hash(pack: CriteriaPack) -> str:
    return canonical_hash(pack.model_dump(mode="json", exclude={"signature"}))
