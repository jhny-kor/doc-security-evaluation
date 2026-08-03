#!/usr/bin/env python3
"""Generate the reproducible public/synthetic 45-file parser corpus."""

from __future__ import annotations

import argparse
import io
import json
import struct
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

from ksecproof.reporting import _minimal_pdf

SECTOR_SIZE = 512
OLE_SIGNATURE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
FREESECT = 0xFFFFFFFF
ENDOFCHAIN = 0xFFFFFFFE
FATSECT = 0xFFFFFFFD


def _record(tag: int, level: int, payload: bytes = b"") -> bytes:
    size = len(payload)
    if size >= 0xFFF:
        header = tag | (level << 10) | (0xFFF << 20)
        return struct.pack("<II", header, size) + payload
    return struct.pack("<I", tag | (level << 10) | (size << 20)) + payload


def _hwp_text(text: str) -> bytes:
    return _record(0x42, 0) + _record(0x43, 1, text.encode("utf-16le"))


def _hwp_table(index: int) -> bytes:
    cell_text = [f"TYPE-{index:02d}", f"PASS-{index:02d}"]
    table_payload = struct.pack("<IHHH", 0, 1, 2, 0) + b"\0" * 8
    output = [_record(0x4D, 2, table_payload)]
    for column, value in enumerate(cell_text):
        cell_header = b"\x01\0\0\0\x20\0\0\0" + struct.pack(
            "<HHHH", column, 0, 1, 1
        )
        output.extend(
            (
                _record(0x48, 2, cell_header),
                _record(0x42, 2),
                _record(0x43, 3, value.encode("utf-16le")),
            )
        )
    return b"".join(output)


def _directory_entry(
    name: str,
    object_type: int,
    *,
    left: int = FREESECT,
    right: int = FREESECT,
    child: int = FREESECT,
    start_sector: int = ENDOFCHAIN,
    size: int = 0,
) -> bytes:
    encoded = (name + "\0").encode("utf-16le")
    if len(encoded) > 64:
        raise ValueError(f"OLE directory name is too long: {name}")
    entry = bytearray(128)
    entry[: len(encoded)] = encoded
    struct.pack_into("<H", entry, 64, len(encoded))
    entry[66] = object_type
    entry[67] = 1
    struct.pack_into("<III", entry, 68, left, right, child)
    struct.pack_into("<I", entry, 96, 0)
    struct.pack_into("<Q", entry, 100, 0)
    struct.pack_into("<Q", entry, 108, 0)
    struct.pack_into("<I", entry, 116, start_sector)
    struct.pack_into("<Q", entry, 120, size)
    return bytes(entry)


def _ole_file_header() -> bytes:
    header = bytearray(SECTOR_SIZE)
    header[:8] = OLE_SIGNATURE
    struct.pack_into("<H", header, 24, 0x003E)  # minor version
    struct.pack_into("<H", header, 26, 3)  # 512-byte sectors
    struct.pack_into("<H", header, 28, 0xFFFE)
    struct.pack_into("<H", header, 30, 9)
    struct.pack_into("<H", header, 32, 6)
    struct.pack_into("<I", header, 40, 0)  # directory sectors for version 3
    struct.pack_into("<I", header, 44, 1)  # FAT sectors
    struct.pack_into("<I", header, 48, 0)  # first directory sector
    struct.pack_into("<I", header, 52, 0)
    struct.pack_into("<I", header, 56, 4096)
    struct.pack_into("<I", header, 60, ENDOFCHAIN)
    struct.pack_into("<I", header, 64, 0)
    struct.pack_into("<I", header, 68, ENDOFCHAIN)
    struct.pack_into("<I", header, 72, 0)
    struct.pack_into("<I", header, 76, 3)  # DIFAT[0], patched by _ole_document
    for index in range(1, 109):
        struct.pack_into("<I", header, 76 + index * 4, FREESECT)
    return bytes(header)


def _ole_document(section: bytes) -> bytes:
    # Streams below the CFB mini-stream cutoff require a MiniFAT/root stream.
    # Keeping both synthetic streams at the regular-stream threshold keeps the
    # fixture writer small while remaining readable by olefile.
    file_header_size = 4096
    body_size = max(4096, len(section))
    body_size += (len(section) - body_size) % 4
    file_header_sectors = file_header_size // SECTOR_SIZE
    body_sectors = (body_size + SECTOR_SIZE - 1) // SECTOR_SIZE
    body_start_sector = 1 + file_header_sectors
    fat_sector = body_start_sector + body_sectors

    file_header = bytearray(file_header_size)
    file_header[: len(b"HWP Document File")] = b"HWP Document File"
    file_header[32:36] = bytes((5, 0, 1, 7))
    header = bytearray(_ole_file_header())
    struct.pack_into("<I", header, 76, fat_sector)
    sectors = [bytearray(SECTOR_SIZE) for _ in range(fat_sector + 1)]
    sectors[1 : 1 + file_header_sectors] = [
        bytearray(file_header[offset : offset + SECTOR_SIZE])
        for offset in range(0, file_header_size, SECTOR_SIZE)
    ]
    body = section.ljust(body_size, b"\0")
    sectors[body_start_sector : body_start_sector + body_sectors] = [
        bytearray(body[offset : offset + SECTOR_SIZE].ljust(SECTOR_SIZE, b"\0"))
        for offset in range(0, body_size, SECTOR_SIZE)
    ]
    directory = b"".join(
        (
            _directory_entry("Root Entry", 5, child=1),
            _directory_entry(
                "FileHeader", 2, right=2, start_sector=1, size=file_header_size
            ),
            _directory_entry("BodyText", 1, child=3),
            _directory_entry(
                "Section0", 2, start_sector=body_start_sector, size=body_size
            ),
        )
    )
    sectors[0][: len(directory)] = directory
    fat = [FREESECT] * (SECTOR_SIZE // 4)
    fat[0] = ENDOFCHAIN
    for index in range(file_header_sectors):
        sector = 1 + index
        fat[sector] = sector + 1 if index + 1 < file_header_sectors else ENDOFCHAIN
    for index in range(body_sectors):
        sector = body_start_sector + index
        fat[sector] = sector + 1 if index + 1 < body_sectors else ENDOFCHAIN
    fat[fat_sector] = FATSECT
    for index, value in enumerate(fat):
        struct.pack_into("<I", sectors[fat_sector], index * 4, value)
    return bytes(header) + b"".join(bytes(sector) for sector in sectors)


def _hwp_bytes(index: int) -> bytes:
    text = f"DOC-{index:02d} SECURITY-{index:02d}"
    return _ole_document(_hwp_text(text) + _hwp_table(index))


def _hwpx_bytes(index: int) -> bytes:
    text = f"DOC-{index:02d} SECURITY-{index:02d}"
    table = (
        f"<hp:tbl><hp:tr><hp:tc><hp:p><hp:t>TYPE-{index:02d}</hp:t></hp:p></hp:tc>"
        f"<hp:tc><hp:p><hp:t>PASS-{index:02d}</hp:t></hp:p></hp:tc></hp:tr></hp:tbl>"
    )
    section = (
        "<hp:section xmlns:hp='urn:hancom:hwpx'><hp:body>"
        f"<hp:p><hp:t>{escape(text)}</hp:t></hp:p>{table}"
        "</hp:body></hp:section>"
    ).encode()
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in (
            ("Contents/content.hpf", b"<opf:package xmlns:opf='urn:opf'/>") ,
            ("Contents/section0.xml", section),
        ):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, content)
    return output.getvalue()


def _malicious_bytes(index: int) -> bytes:
    payloads = (
        b"not-a-document",
        b"%PDF-1.7\ntruncated",
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1broken",
        b"PK\x03\x04invalid-zip",
        b"PK\x03\x04\x00\x00\x00\x00\x00\x00\x00\x00",
        b"< !DOCTYPE blocked>",
        b"MZ\x90\x00not-a-document",
        b"\0" * 32,
        b"PK\x03\x04path-traversal",
    )
    return payloads[index]


def build_corpus(output: Path) -> Path:
    entries: list[dict[str, object]] = []
    for kind, count, builder in (
        ("hwp", 12, _hwp_bytes),
        ("hwpx", 12, _hwpx_bytes),
    ):
        directory = output / kind
        directory.mkdir(parents=True, exist_ok=True)
        for index in range(count):
            relative = Path(kind) / f"fixture-{index:02d}.{kind}"
            (output / relative).write_bytes(builder(index))
            entries.append(
                {
                    "path": relative.as_posix(),
                    "expected_type": kind,
                    "critical_anchors": [f"DOC-{index:02d}", f"SECURITY-{index:02d}"],
                    "table_cells": [f"TYPE-{index:02d}", f"PASS-{index:02d}"],
                }
            )
    pdf_directory = output / "pdf"
    pdf_directory.mkdir(parents=True, exist_ok=True)
    for index in range(12):
        relative = Path("pdf") / f"fixture-{index:02d}.pdf"
        (output / relative).write_bytes(
            _minimal_pdf([f"DOC-{index:02d}", f"SECURITY-{index:02d}"])
        )
        entries.append(
            {
                "path": relative.as_posix(),
                "expected_type": "pdf",
                "critical_anchors": [f"DOC-{index:02d}", f"SECURITY-{index:02d}"],
            }
        )
    malicious_directory = output / "malicious"
    malicious_directory.mkdir(parents=True, exist_ok=True)
    for index in range(9):
        relative = Path("malicious") / f"fixture-{index:02d}.bin"
        (output / relative).write_bytes(_malicious_bytes(index))
        entries.append({"path": relative.as_posix(), "expected_type": "malicious"})
    manifest = output / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "format": "ksecproof-synthetic-parser-corpus-v1",
                "purpose": "Technical Alpha parser and locator gate only",
                "rights": "synthetic fixtures generated by K-SecProof",
                "files": sorted(entries, key=lambda item: str(item["path"])),
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    manifest = build_corpus(args.output)
    print(json.dumps({"output": str(args.output), "manifest": str(manifest), "files": 45}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
