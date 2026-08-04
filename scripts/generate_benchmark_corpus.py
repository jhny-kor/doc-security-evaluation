#!/usr/bin/env python3
"""Generate the reproducible public/synthetic 45-file parser corpus."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import shutil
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


def _hwp_table_anchor() -> bytes:
    # Extended ParaText control for the following CTRL_TABLE subtree.
    return _record(0x42, 0) + _record(0x43, 1, struct.pack("<H", 0x0B) + b" lbt" + b"\0" * 10)


def _hwp_table(index: int) -> bytes:
    cell_text = [f"TYPE-{index:02d}", f"PASS-{index:02d}"]
    # HWP 5.0 TableBody: flags, rows, cols, spacing, margins, row sizes,
    # border-fill id, and valid-zone-info size (zero zones in this fixture).
    table_payload = (
        struct.pack("<IHHH", 0, 1, 2, 0)
        + b"\0" * 8
        + struct.pack("<HHH", 0, 0, 0)
    )
    # A table is a CTRL_TABLE subtree; the little-endian bytes represent the
    # big-endian HWP control id MAKE_4CHID('t', 'b', 'l', ' ').
    # HWP 5.x CTRL_HEADER is tag 0x47 and carries ctrl_id plus the 42-byte
    # common-object payload used by table controls.
    ctrl_header = b" lbt" + struct.pack("<I", 0x002A030B) + b"\0" * 38
    output = [_record(0x47, 1, ctrl_header), _record(0x4D, 2, table_payload)]
    for column, value in enumerate(cell_text):
        # LIST_HEADER (6 bytes) + width reference (2 bytes) + HWP 5.0
        # TableCell attributes (26 bytes).
        cell_header = (
            struct.pack("<HIH", 1, 0, 0)
            + struct.pack("<HHHH", column, 0, 1, 1)
            + struct.pack("<II", 10000, 5000)
            + b"\0" * 8
            + struct.pack("<H", 0)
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
    color: int = 1,
) -> bytes:
    encoded = (name + "\0").encode("utf-16le")
    if len(encoded) > 64:
        raise ValueError(f"OLE directory name is too long: {name}")
    entry = bytearray(128)
    entry[: len(encoded)] = encoded
    struct.pack_into("<H", entry, 64, len(encoded))
    entry[66] = object_type
    entry[67] = color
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
    # Keeping all synthetic streams at the regular-stream threshold keeps the
    # fixture writer small while remaining readable by strict CFB readers.
    file_header_size = 4096
    body_size = max(4096, len(section))
    body_size += (len(section) - body_size) % 4
    doc_info_size = 4096
    directory_sectors = 2
    file_header_sectors = file_header_size // SECTOR_SIZE
    body_sectors = (body_size + SECTOR_SIZE - 1) // SECTOR_SIZE
    doc_info_sectors = doc_info_size // SECTOR_SIZE
    body_start_sector = directory_sectors + file_header_sectors
    doc_info_start_sector = body_start_sector + body_sectors
    fat_sector = doc_info_start_sector + doc_info_sectors

    file_header = bytearray(file_header_size)
    file_header[: len(b"HWP Document File")] = b"HWP Document File"
    file_header[32:36] = bytes((5, 0, 1, 7))
    header = bytearray(_ole_file_header())
    struct.pack_into("<I", header, 76, fat_sector)
    struct.pack_into("<I", header, 40, directory_sectors)
    sectors = [bytearray(SECTOR_SIZE) for _ in range(fat_sector + 1)]
    sectors[directory_sectors : directory_sectors + file_header_sectors] = [
        bytearray(file_header[offset : offset + SECTOR_SIZE])
        for offset in range(0, file_header_size, SECTOR_SIZE)
    ]
    body = section.ljust(body_size, b"\0")
    sectors[body_start_sector : body_start_sector + body_sectors] = [
        bytearray(body[offset : offset + SECTOR_SIZE].ljust(SECTOR_SIZE, b"\0"))
        for offset in range(0, body_size, SECTOR_SIZE)
    ]
    sectors[doc_info_start_sector : doc_info_start_sector + doc_info_sectors] = [
        bytearray(SECTOR_SIZE) for _ in range(doc_info_sectors)
    ]
    directory = b"".join(
        (
            # CFB directory children are a shortlex-ordered red/black tree.
            _directory_entry("Root Entry", 5, child=1),
            _directory_entry(
                "BodyText", 1, left=2, right=3, child=4
            ),
            _directory_entry(
                "DocInfo", 2, start_sector=doc_info_start_sector, size=doc_info_size, color=0
            ),
            _directory_entry(
                "FileHeader", 2, start_sector=directory_sectors, size=file_header_size, color=0
            ),
            _directory_entry(
                "Section0", 2, start_sector=body_start_sector, size=body_size
            ),
        )
    )
    for index in range(directory_sectors):
        start = index * SECTOR_SIZE
        sectors[index][: max(0, min(SECTOR_SIZE, len(directory) - start))] = directory[
            start : start + SECTOR_SIZE
        ]
    fat = [FREESECT] * (SECTOR_SIZE // 4)
    for index in range(directory_sectors):
        fat[index] = index + 1 if index + 1 < directory_sectors else ENDOFCHAIN
    for index in range(file_header_sectors):
        sector = directory_sectors + index
        fat[sector] = sector + 1 if index + 1 < file_header_sectors else ENDOFCHAIN
    for index in range(body_sectors):
        sector = body_start_sector + index
        fat[sector] = sector + 1 if index + 1 < body_sectors else ENDOFCHAIN
    for index in range(doc_info_sectors):
        sector = doc_info_start_sector + index
        fat[sector] = sector + 1 if index + 1 < doc_info_sectors else ENDOFCHAIN
    fat[fat_sector] = FATSECT
    for index, value in enumerate(fat):
        struct.pack_into("<I", sectors[fat_sector], index * 4, value)
    return bytes(header) + b"".join(bytes(sector) for sector in sectors)


def _hwp_bytes(index: int) -> bytes:
    text = f"DOC-{index:02d} SECURITY-{index:02d}"
    return _ole_document(_hwp_text(text) + _hwp_table_anchor() + _hwp_table(index))


def _hwpx_bytes(index: int) -> bytes:
    text = f"DOC-{index:02d} SECURITY-{index:02d}"
    namespaces = (
        'xmlns:ha="http://www.hancom.co.kr/hwpml/2011/app" '
        'xmlns:hp="http://www.hancom.co.kr/hwpml/2011/paragraph" '
        'xmlns:hp10="http://www.hancom.co.kr/hwpml/2016/paragraph" '
        'xmlns:hs="http://www.hancom.co.kr/hwpml/2011/section" '
        'xmlns:hc="http://www.hancom.co.kr/hwpml/2011/core" '
        'xmlns:hh="http://www.hancom.co.kr/hwpml/2011/head" '
        'xmlns:hhs="http://www.hancom.co.kr/hwpml/2011/history" '
        'xmlns:hm="http://www.hancom.co.kr/hwpml/2011/master-page" '
        'xmlns:hpf="http://www.hancom.co.kr/schema/2011/hpf" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/" '
        'xmlns:opf="http://www.idpf.org/2007/opf/" '
        'xmlns:ooxmlchart="http://www.hancom.co.kr/hwpml/2016/ooxmlchart" '
        'xmlns:hwpunitchar="http://www.hancom.co.kr/hwpml/2016/HwpUnitChar" '
        'xmlns:epub="http://www.idpf.org/2007/ops" '
        'xmlns:config="urn:oasis:names:tc:opendocument:xmlns:config:1.0"'
    )
    header = f'''<?xml version="1.0" encoding="UTF-8"?>
<hh:head {namespaces} version="1.2" secCnt="1">
  <hh:beginNum page="1" footnote="1" endnote="1" pic="1" tbl="1" equation="1"/>
  <hh:refList>
    <hh:fontfaces itemCnt="0"/>
    <hh:borderFills itemCnt="0"/>
    <hh:charProperties itemCnt="1">
      <hh:charPr id="0" height="1000" textColor="#000000" shadeColor="none"
        useFontSpace="0" useKerning="0" symMark="NONE" borderFillIDRef="0"/>
    </hh:charProperties>
    <hh:paraProperties itemCnt="1">
      <hh:paraPr id="0" tabPrIDRef="0" condense="0" fontLineHeight="0" snapToGrid="1"/>
    </hh:paraProperties>
    <hh:styles itemCnt="0"/>
  </hh:refList>
</hh:head>'''
    table = (
        '<hp:tbl id="1" rowCnt="1" colCnt="2">'
        '<hp:tr>'
        '<hp:tc><hp:subList><hp:p id="0" paraPrIDRef="0" styleIDRef="0">'
        '<hp:run charPrIDRef="0"><hp:t>'
        f"TYPE-{index:02d}"
        '</hp:t></hp:run></hp:p></hp:subList>'
        '<hp:cellAddr colAddr="0" rowAddr="0"/><hp:cellSpan colSpan="1" rowSpan="1"/></hp:tc>'
        '<hp:tc><hp:subList><hp:p id="0" paraPrIDRef="0" styleIDRef="0">'
        '<hp:run charPrIDRef="0"><hp:t>'
        f"PASS-{index:02d}"
        '</hp:t></hp:run></hp:p></hp:subList>'
        '<hp:cellAddr colAddr="1" rowAddr="0"/><hp:cellSpan colSpan="1" rowSpan="1"/></hp:tc>'
        '</hp:tr></hp:tbl>'
    )
    section = f'''<?xml version="1.0" encoding="UTF-8"?>
<hs:sec {namespaces}>
  <hp:p id="0" paraPrIDRef="0" styleIDRef="0" pageBreak="0" columnBreak="0" merged="0">
    <hp:run charPrIDRef="0"><hp:t>{escape(text)}</hp:t></hp:run>
  </hp:p>
  <hp:p id="1" paraPrIDRef="0" styleIDRef="0" pageBreak="0" columnBreak="0" merged="0">
    <hp:run charPrIDRef="0">{table}</hp:run>
  </hp:p>
</hs:sec>'''
    content_hpf = f'''<?xml version="1.0" encoding="UTF-8"?>
<opf:package {namespaces} version="1.0" unique-identifier="" id="">
  <opf:metadata><opf:title/><opf:language>ko</opf:language></opf:metadata>
  <opf:manifest>
    <opf:item id="header" href="Contents/header.xml" media-type="application/xml"/>
    <opf:item id="section0" href="Contents/section0.xml" media-type="application/xml"/>
  </opf:manifest>
  <opf:spine><opf:itemref idref="section0" linear="yes"/></opf:spine>
</opf:package>'''
    container = '''<?xml version="1.0" encoding="UTF-8"?>
<ocf:container xmlns:ocf="urn:oasis:names:tc:opendocument:xmlns:container">
  <ocf:rootfiles>
    <ocf:rootfile full-path="Contents/content.hpf" media-type="application/hwpml-package+xml"/>
  </ocf:rootfiles>
</ocf:container>'''
    files = (
        ("mimetype", b"application/hwp+zip"),
        ("settings.xml", b"<settings/>"),
        ("version.xml", b"<version/>"),
        ("Contents/content.hpf", content_hpf.encode()),
        ("Contents/header.xml", header.encode()),
        ("Contents/section0.xml", section.encode()),
        ("META-INF/container.rdf", b"<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\"/>"),
        ("META-INF/container.xml", container.encode()),
        ("META-INF/manifest.xml", b"<manifest/>"),
    )
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files:
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_STORED if name == "mimetype" else zipfile.ZIP_DEFLATED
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


def _source_entries(
    source_dir: Path,
    manifest_path: Path,
    *,
    kind: str,
    count: int,
) -> list[dict[str, object]]:
    """Load a human-curated fixture manifest without trusting its paths."""
    if source_dir.is_symlink() or not source_dir.is_dir():
        raise ValueError(f"{kind} source directory must be a regular directory: {source_dir}")
    if (
        manifest_path.is_symlink()
        or not manifest_path.is_file()
        or any(part.is_symlink() for part in manifest_path.parents)
    ):
        raise ValueError(f"{kind} source manifest must be a regular non-symlink file")
    root = source_dir.resolve()
    try:
        payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid {kind} source manifest: {exc}") from exc
    raw_entries = payload.get("files", payload) if isinstance(payload, dict) else payload
    if not isinstance(raw_entries, list) or len(raw_entries) != count:
        raise ValueError(f"{kind} source manifest must contain exactly {count} files")
    manifest_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    result: list[dict[str, object]] = []
    seen: set[str] = set()
    for entry in raw_entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            raise ValueError(f"{kind} source manifest entries require a path")
        relative = Path(entry["path"])
        if relative.is_absolute() or any(part in {"", ".", ".."} for part in relative.parts):
            raise ValueError(f"unsafe {kind} source path: {entry['path']}")
        raw_path = source_dir / relative
        candidate = raw_path.resolve()
        try:
            candidate.relative_to(root)
        except ValueError as exc:
            raise ValueError(
                f"{kind} source path escapes source directory: {entry['path']}"
            ) from exc
        if (
            raw_path.is_symlink()
            or not candidate.is_file()
            or any(part.is_symlink() for part in [source_dir, *raw_path.parents])
        ):
            raise ValueError(
                f"{kind} source path must be a regular non-symlink file: {entry['path']}"
            )
        expected_type = entry.get("expected_type", kind)
        if expected_type != kind:
            raise ValueError(f"{entry['path']} is not declared as {kind}")
        if str(relative) in seen:
            raise ValueError(f"duplicate {kind} source path: {entry['path']}")
        seen.add(str(relative))
        anchors = entry.get("critical_anchors")
        if not isinstance(anchors, list) or not anchors or not all(
            isinstance(value, str) and value.strip() for value in anchors
        ):
            raise ValueError(
                f"{kind} source entry {entry['path']} requires non-empty critical_anchors"
            )
        copied = {
            "critical_anchors": [str(value) for value in anchors],
            "source_manifest_sha256": manifest_hash,
            "source_path": str(relative).replace("\\", "/"),
            "source_bytes_sha256": hashlib.sha256(candidate.read_bytes()).hexdigest(),
        }
        table_cells = entry.get("table_cells")
        if table_cells is not None:
            if not isinstance(table_cells, list) or not all(
                isinstance(value, str) for value in table_cells
            ):
                raise ValueError(f"{kind} source entry {entry['path']} has invalid table_cells")
            copied["table_cells"] = list(table_cells)
        result.append({"_path": candidate, **copied})
    return result


def _copy_sources(
    output: Path,
    *,
    kind: str,
    extension: str,
    source_dir: Path,
    source_manifest: Path,
    count: int,
) -> list[dict[str, object]]:
    entries = _source_entries(source_dir, source_manifest, kind=kind, count=count)
    result: list[dict[str, object]] = []
    directory = output / kind
    directory.mkdir(parents=True, exist_ok=True)
    for index, entry in enumerate(entries):
        relative = Path(kind) / f"fixture-{index:02d}.{extension}"
        destination = output / relative
        if destination.is_symlink():
            raise ValueError(f"benchmark output path is symlinked: {destination}")
        shutil.copyfile(entry.pop("_path"), destination)
        result.append({"path": relative.as_posix(), "expected_type": kind, **entry})
    return result


def build_corpus(
    output: Path,
    *,
    hwp_source_dir: Path | None = None,
    hwp_manifest: Path | None = None,
    hwpx_source_dir: Path | None = None,
    hwpx_manifest: Path | None = None,
    pdf_source_dir: Path | None = None,
    pdf_manifest: Path | None = None,
) -> Path:
    if output.is_symlink():
        raise ValueError(f"benchmark output must not be a symlink: {output}")
    entries: list[dict[str, object]] = []
    source_options = {
        "hwp": (hwp_source_dir, hwp_manifest, "hwp", _hwp_bytes),
        "hwpx": (hwpx_source_dir, hwpx_manifest, "hwpx", _hwpx_bytes),
    }
    for kind, count in (("hwp", 12), ("hwpx", 12)):
        source_dir, source_manifest, extension, builder = source_options[kind]
        if (source_dir is None) != (source_manifest is None):
            raise ValueError(f"{kind} source directory and manifest must be supplied together")
        if source_dir is not None and source_manifest is not None:
            entries.extend(
                _copy_sources(
                    output,
                    kind=kind,
                    extension=extension,
                    source_dir=source_dir,
                    source_manifest=source_manifest,
                    count=count,
                )
            )
            continue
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
    if (pdf_source_dir is None) != (pdf_manifest is None):
        raise ValueError("pdf source directory and manifest must be supplied together")
    if pdf_source_dir is not None and pdf_manifest is not None:
        entries.extend(
            _copy_sources(
                output,
                kind="pdf",
                extension="pdf",
                source_dir=pdf_source_dir,
                source_manifest=pdf_manifest,
                count=12,
            )
        )
    else:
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
    supplied_formats = sum(
        value is not None
        for value in (hwp_source_dir, hwpx_source_dir, pdf_source_dir)
    )
    fixture_mode = (
        "operator-supplied"
        if supplied_formats == 3
        else "mixed"
        if supplied_formats
        else "synthetic"
    )
    manifest.write_text(
        json.dumps(
            {
                "format": "ksecproof-parser-corpus-v2",
                "purpose": "Technical Alpha parser and locator gate only",
                "fixture_mode": fixture_mode,
                "rights": (
                    "operator-supplied; see each source manifest"
                    if supplied_formats
                    else "synthetic fixtures generated by K-SecProof"
                ),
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
    parser.add_argument("--hwp-source-dir", type=Path)
    parser.add_argument("--hwp-manifest", type=Path)
    parser.add_argument("--hwpx-source-dir", type=Path)
    parser.add_argument("--hwpx-manifest", type=Path)
    parser.add_argument("--pdf-source-dir", type=Path)
    parser.add_argument("--pdf-manifest", type=Path)
    args = parser.parse_args()
    try:
        manifest = build_corpus(
            args.output,
            hwp_source_dir=args.hwp_source_dir,
            hwp_manifest=args.hwp_manifest,
            hwpx_source_dir=args.hwpx_source_dir,
            hwpx_manifest=args.hwpx_manifest,
            pdf_source_dir=args.pdf_source_dir,
            pdf_manifest=args.pdf_manifest,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    print(json.dumps({"output": str(args.output), "manifest": str(manifest), "files": 45}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
