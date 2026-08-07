"""Windows launcher for the self-contained offline Technical Alpha."""

from __future__ import annotations

import base64
import logging
import os
import secrets
import sys
import threading
import time
import webbrowser
from pathlib import Path

import uvicorn

CRITERIA_PACK_RELATIVE = Path(
    "criteria-packs/org.ksecproof.dev-document-control/manifest.json"
)
FRAMEWORK_CRITERIA_PACKS = {
    "KSECPROOF_NIS_2026_CRITERIA_PACK": Path(
        "criteria-packs/org.ksecproof.nis-cybersecurity-2026/manifest.json"
    ),
    "KSECPROOF_ISMS_P_CRITERIA_PACK": Path(
        "criteria-packs/org.ksecproof.isms-p-latest/manifest.json"
    ),
}


def _resource_candidates() -> list[Path]:
    candidates: list[Path] = []
    frozen_root = getattr(sys, "_MEIPASS", None)
    if frozen_root:
        candidates.extend([Path(frozen_root), Path(frozen_root).parent])
    executable = getattr(sys, "executable", None)
    if executable:
        executable_root = Path(executable).resolve().parent
        candidates.extend([executable_root / "_internal", executable_root])
    candidates.append(Path(__file__).resolve().parents[2])
    unique: list[Path] = []
    for candidate in candidates:
        if candidate not in unique:
            unique.append(candidate)
    return unique


def resource_root() -> Path:
    candidates = _resource_candidates()
    for candidate in candidates:
        if (candidate / CRITERIA_PACK_RELATIVE).is_file():
            return candidate
    return candidates[0]


def _configure_bundled_ocr(packaged_root: Path) -> None:
    """Use OCR tools shipped beside the Windows executable when present."""
    ocr_root = packaged_root / "runtime" / "ocr"
    executable_names = {
        "KSECPROOF_OCR_TESSERACT": "tesseract.exe" if os.name == "nt" else "tesseract",
        "KSECPROOF_OCR_PDFTOPPM": "pdftoppm.exe" if os.name == "nt" else "pdftoppm",
    }
    bundled = True
    for variable, name in executable_names.items():
        path = ocr_root / name
        if path.is_file():
            os.environ.setdefault(variable, str(path))
        else:
            bundled = False
    tessdata = ocr_root / "tessdata"
    if (
        tessdata.is_dir()
        and (tessdata / "kor.traineddata").is_file()
        and (tessdata / "eng.traineddata").is_file()
    ):
        os.environ.setdefault("KSECPROOF_OCR_TESSDATA_PREFIX", str(tessdata))
    else:
        bundled = False
    if os.name == "nt" and bundled:
        os.environ.setdefault("KSECPROOF_OCR_ENABLED", "1")
        os.environ.setdefault("KSECPROOF_OCR_LANG", "kor+eng")


def data_root() -> Path:
    configured = os.getenv("KSECPROOF_DATA_ROOT")
    if configured:
        return Path(configured)
    if os.name == "nt":
        return Path(os.getenv("LOCALAPPDATA", Path.home() / "AppData/Local")) / "K-SecProof"
    return Path("var/ksecproof")


def load_config(path: Path) -> None:
    """Load simple KEY=VALUE settings without evaluating shell syntax."""
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if not key or key in os.environ:
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        os.environ[key] = value


def _stored_secret(path: Path, size: int) -> bytes:
    try:
        value = path.read_bytes()
        if len(value) == size:
            return value
    except OSError:
        pass
    value = secrets.token_bytes(size)
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        value = path.read_bytes()
        if len(value) != size:
            raise RuntimeError(f"persisted secret has an invalid size: {path}") from None
        return value
    with os.fdopen(fd, "wb") as target:
        target.write(value)
    return value


def configure_environment(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    try:
        root.chmod(0o700)
    except OSError:
        pass
    load_config(root / "config.env")
    if os.name == "nt":
        load_config(
            Path(os.getenv("PROGRAMDATA", r"C:\ProgramData")) / "K-SecProof/config.env"
        )
    packaged_root = resource_root()
    _configure_bundled_ocr(packaged_root)
    packaged_criteria = packaged_root / CRITERIA_PACK_RELATIVE
    if not packaged_criteria.is_file():
        raise RuntimeError(f"bundled criteria pack is missing: {packaged_criteria}")
    configured_criteria = os.getenv("KSECPROOF_CRITERIA_PACK")
    if not configured_criteria or not Path(configured_criteria).is_file():
        os.environ["KSECPROOF_CRITERIA_PACK"] = str(packaged_criteria)
    for variable, relative_path in FRAMEWORK_CRITERIA_PACKS.items():
        packaged_pack = packaged_root / relative_path
        configured_pack = os.getenv(variable)
        if packaged_pack.is_file() and (
            not configured_pack or not Path(configured_pack).is_file()
        ):
            os.environ[variable] = str(packaged_pack)
    os.environ.setdefault("KSECPROOF_ENV", "development")
    os.environ.setdefault("KSECPROOF_STORE", "sqlite")
    os.environ.setdefault("KSECPROOF_DATA_ROOT", str(root))
    os.environ.setdefault("KSECPROOF_SQLITE_PATH", str(root / "ksecproof.sqlite3"))
    os.environ.setdefault("KSECPROOF_OBJECT_ROOT", str(root / "objects"))
    os.environ.setdefault("KSECPROOF_CRITERIA_PACK", str(packaged_criteria))
    os.environ.setdefault("KSECPROOF_SCHEMA_ROOT", str(packaged_root / "migrations"))
    os.environ.setdefault("KSECPROOF_JSON_SCHEMA_ROOT", str(packaged_root / "schemas"))
    os.environ.setdefault("KSECPROOF_TEMPLATE_ROOT", str(packaged_root / "templates"))
    os.environ.setdefault(
        "KSECPROOF_OBJECT_KEY_B64",
        base64.b64encode(_stored_secret(root / ".object-key", 32)).decode("ascii"),
    )
    os.environ.setdefault(
        "KSECPROOF_SESSION_SECRET",
        base64.urlsafe_b64encode(_stored_secret(root / ".session-secret", 32)).decode("ascii"),
    )


def open_local_page(port: int) -> None:
    time.sleep(1)
    webbrowser.open(f"http://127.0.0.1:{port}/")


def _startup_failure(root: Path, error: Exception) -> None:
    message = f"K-SecProof를 시작할 수 없습니다.\n\n{error}\n\n로그: {root / 'startup-error.log'}"
    try:
        root.mkdir(parents=True, exist_ok=True)
        (root / "startup-error.log").write_text(message, encoding="utf-8")
    except OSError:
        pass
    if os.name == "nt":
        try:
            import ctypes

            ctypes.windll.user32.MessageBoxW(0, message, "K-SecProof", 0x10)
            return
        except (AttributeError, OSError):
            pass
    print(message, file=sys.stderr)


def main() -> None:
    root = data_root()
    try:
        configure_environment(root)
    except Exception as exc:
        _startup_failure(root, exc)
        raise SystemExit(1) from None
    port = int(os.getenv("KSECPROOF_PORT", "8000"))
    if not 1 <= port <= 65535:
        raise ValueError("KSECPROOF_PORT must be between 1 and 65535")
    logging.basicConfig(
        filename=root / "ksecproof.log",
        encoding="utf-8",
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    if os.getenv("KSECPROOF_DISABLE_BROWSER", "0").casefold() not in {"1", "true", "yes"}:
        threading.Thread(target=open_local_page, args=(port,), daemon=True).start()
    uvicorn.run("ksecproof.api:app", host="127.0.0.1", port=port, reload=False, log_config=None)


if __name__ == "__main__":
    main()
