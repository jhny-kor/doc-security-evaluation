from __future__ import annotations

import io
import stat
import zipfile

import pytest

from ksecproof.crypto import OBJECT_MAGIC, decrypt_object, encrypt_object
from ksecproof.safety import IngestError, antivirus_scan, detect_bytes

from .helpers import hwpx_bytes


def test_magic_detection_and_hwpx_structure() -> None:
    detected = detect_bytes(hwpx_bytes("제목"))
    assert detected.file_type == "hwpx"
    assert detect_bytes(b"%PDF-1.7\n").file_type == "pdf"
    assert detect_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1").file_type == "hwp"


def test_zip_path_traversal_is_rejected() -> None:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("../escape.xml", "<root/>")
    with pytest.raises(IngestError, match="안전하지 않습니다"):
        detect_bytes(output.getvalue())


def test_duplicate_zip_entry_is_rejected() -> None:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("Contents/section0.xml", "<root/>")
        archive.writestr("Contents/section0.xml", "<root duplicate/>")
    with pytest.raises(IngestError) as error:
        detect_bytes(output.getvalue())
    assert error.value.code == "DUPLICATE_ZIP_ENTRY"


def test_zip_symlink_is_rejected() -> None:
    output = io.BytesIO()
    info = zipfile.ZipInfo("Contents/section0.xml")
    info.create_system = 3
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr(info, "../../outside")
    with pytest.raises(IngestError) as error:
        detect_bytes(output.getvalue())
    assert error.value.code == "ZIP_SYMLINK"


def test_xml_dtd_is_rejected() -> None:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("Contents/content.hpf", "<!DOCTYPE x><x/>")
        archive.writestr("Contents/section0.xml", "<hp:section xmlns:hp='urn:hancom:hwpx'/>")
    with pytest.raises(IngestError, match="DTD"):
        detect_bytes(output.getvalue())


def test_object_encryption_round_trip() -> None:
    key = b"k" * 32

    encrypted = encrypt_object(b"private", key)

    assert encrypted.startswith(OBJECT_MAGIC)
    assert decrypt_object(encrypted, key, required=True) == b"private"
    with pytest.raises(ValueError):
        decrypt_object(encrypted, b"x" * 32, required=True)


def test_rules_mvp_missing_antivirus_fails_closed(monkeypatch) -> None:
    monkeypatch.delenv("KSECPROOF_ENV", raising=False)
    monkeypatch.delenv("KSECPROOF_AV_COMMAND", raising=False)
    monkeypatch.setenv("KSECPROOF_REPORT_STAGE", "RULES_MVP")

    with pytest.raises(IngestError) as error:
        antivirus_scan(b"test")

    assert error.value.code == "AV_UNAVAILABLE"
