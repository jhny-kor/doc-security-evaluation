from __future__ import annotations

import os
import sys

import ksecproof.windows_entry as windows_entry
from ksecproof.windows_entry import FRAMEWORK_CRITERIA_PACKS, configure_environment, resource_root


def test_resource_root_finds_pyinstaller_internal_data(tmp_path, monkeypatch) -> None:
    install_root = tmp_path / "K-SecProof"
    internal_root = install_root / "_internal"
    criteria = internal_root / "criteria-packs/org.ksecproof.dev-document-control/manifest.json"
    criteria.parent.mkdir(parents=True)
    criteria.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(sys, "_MEIPASS", str(install_root), raising=False)
    monkeypatch.setattr(sys, "executable", str(install_root / "K-SecProof.exe"))

    assert resource_root() == internal_root


def test_configure_environment_replaces_missing_pack_path(tmp_path, monkeypatch) -> None:
    install_root = tmp_path / "K-SecProof"
    criteria = (
        install_root
        / "_internal/criteria-packs/org.ksecproof.dev-document-control/manifest.json"
    )
    criteria.parent.mkdir(parents=True)
    criteria.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(sys, "_MEIPASS", str(install_root), raising=False)
    monkeypatch.setattr(sys, "executable", str(install_root / "K-SecProof.exe"))
    monkeypatch.setenv("KSECPROOF_CRITERIA_PACK", str(tmp_path / "old" / "manifest.json"))

    configure_environment(tmp_path / "data")

    assert os.environ["KSECPROOF_CRITERIA_PACK"] == str(criteria)


def test_configure_environment_registers_bundled_framework_packs(tmp_path, monkeypatch) -> None:
    install_root = tmp_path / "K-SecProof"
    for relative_path in [
        "criteria-packs/org.ksecproof.dev-document-control/manifest.json",
        *(str(path) for path in FRAMEWORK_CRITERIA_PACKS.values()),
    ]:
        path = install_root / "_internal" / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(sys, "_MEIPASS", str(install_root), raising=False)
    monkeypatch.setattr(sys, "executable", str(install_root / "K-SecProof.exe"))

    configure_environment(tmp_path / "data")

    for variable, relative_path in FRAMEWORK_CRITERIA_PACKS.items():
        assert os.environ[variable] == str(install_root / "_internal" / relative_path)


def test_configure_environment_registers_bundled_ocr(tmp_path, monkeypatch) -> None:
    install_root = tmp_path / "K-SecProof"
    internal_root = install_root / "_internal"
    criteria = internal_root / "criteria-packs/org.ksecproof.dev-document-control/manifest.json"
    criteria.parent.mkdir(parents=True)
    criteria.write_text("{}", encoding="utf-8")
    ocr_root = internal_root / "runtime" / "ocr"
    tessdata = ocr_root / "tessdata"
    tessdata.mkdir(parents=True)
    (ocr_root / "tesseract.exe").write_bytes(b"")
    (ocr_root / "pdftoppm.exe").write_bytes(b"")
    (tessdata / "kor.traineddata").write_bytes(b"")
    (tessdata / "eng.traineddata").write_bytes(b"")
    monkeypatch.setattr(sys, "_MEIPASS", str(install_root), raising=False)
    monkeypatch.setattr(sys, "executable", str(install_root / "K-SecProof.exe"))
    for variable in [
        "KSECPROOF_OCR_ENABLED",
        "KSECPROOF_OCR_LANG",
        "KSECPROOF_OCR_TESSERACT",
        "KSECPROOF_OCR_PDFTOPPM",
        "KSECPROOF_OCR_TESSDATA_PREFIX",
    ]:
        monkeypatch.delenv(variable, raising=False)

    fake_os = type("FakeOS", (), {"name": "nt", "environ": os.environ})
    monkeypatch.setattr(windows_entry, "os", fake_os)
    windows_entry._configure_bundled_ocr(internal_root)

    assert os.environ["KSECPROOF_OCR_ENABLED"] == "1"
    assert os.environ["KSECPROOF_OCR_LANG"] == "kor+eng"
    assert os.environ["KSECPROOF_OCR_TESSERACT"] == str(ocr_root / "tesseract.exe")
    assert os.environ["KSECPROOF_OCR_PDFTOPPM"] == str(ocr_root / "pdftoppm.exe")
    assert os.environ["KSECPROOF_OCR_TESSDATA_PREFIX"] == str(tessdata)
