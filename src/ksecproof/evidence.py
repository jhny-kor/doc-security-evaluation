"""Verification of offline Rules MVP/Pilot evidence manifests."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .criteria_registry import verify_manifest_signature

REQUIRED_ARTIFACT_KINDS = {
    "rules-mvp": frozenset(
        {"rights_ledger", "document_consent", "expert_labels", "parser_benchmark", "metrics"}
    ),
    "pilot": frozenset(
        {
            "rights_ledger",
            "document_consent",
            "expert_labels",
            "parser_benchmark",
            "metrics",
            "security_test",
            "offline_test",
            "recovery_test",
            "uat_test",
        }
    ),
}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _inside(root: Path, candidate: Path) -> bool:
    try:
        candidate.relative_to(root)
    except ValueError:
        return False
    return True


def _has_symlink_between(root: Path, candidate: Path) -> bool:
    """Reject symlink components before resolving an artifact path."""
    current = candidate
    while current != root:
        if current.is_symlink():
            return True
        current = current.parent
    return root.is_symlink()


def verify_evidence_manifest(
    evidence: dict[str, Any],
    *,
    root: str | Path | None,
    stage: str,
    trusted_public_keys: Mapping[str, Ed25519PublicKey] | None = None,
    require_trusted_signature: bool = False,
) -> dict[str, Any]:
    """Verify signed manifest metadata and every referenced artifact hash."""
    if stage not in REQUIRED_ARTIFACT_KINDS:
        raise ValueError("stage must be rules-mvp or pilot")
    if root is None:
        return {
            "status": "UNMEASURED",
            "message": "증적 루트가 지정되지 않았습니다.",
            "checked": 0,
            "failures": [],
        }
    raw_root = Path(root).absolute()
    root_path = raw_root.resolve()
    if raw_root.is_symlink() or not root_path.is_dir():
        return {
            "status": "FAIL",
            "message": "증적 루트가 일반 디렉터리가 아닙니다.",
            "checked": 0,
            "failures": [str(root)],
        }
    public_key = _embedded_public_key(evidence)
    signature = evidence.get("signature")
    trusted_key = (
        trusted_public_keys.get(str(signature.get("key_id", "")))
        if trusted_public_keys is not None and isinstance(signature, dict)
        else None
    )
    if trusted_public_keys is not None:
        signature_valid = bool(
            public_key
            and trusted_key
            and public_key.public_bytes_raw() == trusted_key.public_bytes_raw()
            and verify_manifest_signature(evidence, trusted_key)
        )
    elif require_trusted_signature:
        signature_valid = False
    else:
        signature_valid = bool(public_key) and verify_manifest_signature(evidence, public_key)
    failures = [] if signature_valid else ["evidence manifest signature is invalid or missing"]
    raw_artifacts = evidence.get("evidence_artifacts")
    if not isinstance(raw_artifacts, list) or not raw_artifacts:
        return {
            "status": "UNMEASURED" if not failures else "FAIL",
            "message": "evidence_artifacts가 없습니다.",
            "checked": 0,
            "failures": failures or ["evidence_artifacts is required"],
            "signature_valid": signature_valid,
        }
    seen_ids: set[str] = set()
    seen_kinds: set[str] = set()
    checked = 0
    for item in raw_artifacts:
        if not isinstance(item, dict):
            failures.append("artifact entry must be an object")
            continue
        artifact_id = str(item.get("artifact_id", ""))
        relative = item.get("path")
        expected = str(item.get("sha256", ""))
        kind = str(item.get("kind", ""))
        if not artifact_id or artifact_id in seen_ids:
            failures.append(f"duplicate or missing artifact_id: {artifact_id}")
            continue
        seen_ids.add(artifact_id)
        if not isinstance(relative, str) or not relative or not kind:
            failures.append(f"invalid artifact metadata: {artifact_id}")
            continue
        relative_path = Path(relative)
        if relative_path.is_absolute() or any(
            part in {"", ".", ".."} for part in relative_path.parts
        ):
            failures.append(f"artifact path must be relative and normalized: {relative}")
            continue
        raw_candidate = raw_root / relative
        candidate = raw_candidate.resolve()
        if not _inside(root_path, candidate) or _has_symlink_between(raw_root, raw_candidate):
            failures.append(f"artifact path escapes root or is symlinked: {relative}")
            continue
        if not candidate.is_file():
            failures.append(f"artifact is missing: {relative}")
            continue
        if len(expected) != 64 or any(char not in "0123456789abcdef" for char in expected):
            failures.append(f"invalid sha256: {artifact_id}")
            continue
        actual = _sha256(candidate)
        checked += 1
        seen_kinds.add(kind)
        if actual != expected:
            failures.append(f"sha256 mismatch: {artifact_id}")
    missing_kinds = sorted(REQUIRED_ARTIFACT_KINDS[stage] - seen_kinds)
    failures.extend(f"missing required artifact kind: {kind}" for kind in missing_kinds)
    return {
        "status": "PASS" if not failures else "FAIL",
        "message": "서명된 증적 매니페스트와 파일 hash가 검증되었습니다."
        if not failures
        else "증적 매니페스트 검증에 실패했습니다.",
        "checked": checked,
        "required_kinds": sorted(REQUIRED_ARTIFACT_KINDS[stage]),
        "present_kinds": sorted(seen_kinds),
        "missing_kinds": missing_kinds,
        "signature_valid": signature_valid,
        "failures": failures,
    }


def _embedded_public_key(evidence: dict[str, Any]) -> Ed25519PublicKey | None:
    """Return the embedded key or a deliberately invalid key for fail-closed checks."""
    signature = evidence.get("signature")
    if not isinstance(signature, dict):
        return None
    try:
        import base64

        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        return Ed25519PublicKey.from_public_bytes(
            base64.b64decode(signature["public_key"], validate=True)
        )
    except (KeyError, TypeError, ValueError):
        return None
