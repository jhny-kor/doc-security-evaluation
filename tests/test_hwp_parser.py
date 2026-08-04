from __future__ import annotations

import struct
import zlib
from uuid import uuid4

import ksecproof.parsers as parser_module
from ksecproof.domain import ParseState
from ksecproof.parsers import HwpAdapter, _decode_hwp_text, _hwp_records, _parse_hwp_section


def _record(tag: int, level: int, payload: bytes = b"") -> bytes:
    header = tag | (level << 10) | (len(payload) << 20)
    return struct.pack("<I", header) + payload


def _cell_header(row: int, col: int) -> bytes:
    return (
        struct.pack("<HIH", 1, 0, 0)
        + struct.pack("<HHHH", col, row, 1, 1)
        + struct.pack("<II", 10000, 5000)
        + b"\0" * 8
        + struct.pack("<H", 0)
    )


def test_hwp_controls_are_not_decoded_as_cjk_text() -> None:
    section_control = struct.pack("<H", 0x02) + b"dces" + b"\0" * 10
    table_control = struct.pack("<H", 0x0B) + b" lbt" + b"\0" * 10
    text, saw_table, malformed = _decode_hwp_text(
        section_control + "정책".encode("utf-16le") + table_control
    )
    assert text == "정책"
    assert saw_table
    assert not malformed


def test_hwp_record_reader_ignores_zero_stream_padding() -> None:
    data = _record(0x42, 0) + b"\0" * 512
    assert list(_hwp_records(data)) == [(0x42, 0, b"")]


def test_hwp_section_extracts_table_cells_and_locators() -> None:
    table_payload = struct.pack("<IHHH", 0, 2, 2, 0) + b"\0" * 8
    data = b"".join(
        [
            _record(0x42, 0),
            _record(0x43, 1, "문서 제목".encode("utf-16le")),
            _record(0x4D, 2, table_payload),
            _record(0x48, 2, _cell_header(0, 0)),
            _record(0x42, 2),
            _record(0x43, 3, "구분".encode("utf-16le")),
            _record(0x48, 2, _cell_header(0, 1)),
            _record(0x42, 2),
            _record(0x43, 3, "값".encode("utf-16le")),
            _record(0x48, 2, _cell_header(1, 0)),
            _record(0x42, 2),
            _record(0x43, 3, "정책".encode("utf-16le")),
            _record(0x48, 2, _cell_header(1, 1)),
            _record(0x42, 2),
            _record(0x43, 3, "준수".encode("utf-16le")),
        ]
    )
    blocks, warnings = _parse_hwp_section(
        data, section_name="BodyText/Section0", section_index=0, order_start=0
    )
    table = next(block for block in blocks if block.kind == "table")
    assert table.table is not None
    assert [cell.normalized_text for cell in table.table.cells] == ["구분", "값", "정책", "준수"]
    assert table.table.rows == 2 and table.table.cols == 2
    assert table.locator.source_path == "BodyText/Section0"
    assert not any(warning.code == "HWP_TABLE_STRUCTURE_UNRESOLVED" for warning in warnings)


def test_hwp_adapter_reads_compressed_ole_streams(monkeypatch) -> None:
    section = _record(0x42, 0) + _record(0x43, 1, "제목".encode("utf-16le"))
    compressed = zlib.compressobj(wbits=-15)
    body = compressed.compress(section) + compressed.flush()
    header = bytearray(40)
    header[: len(b"HWP Document File")] = b"HWP Document File"
    header[32:36] = bytes((5, 0, 1, 7))
    struct.pack_into("<I", header, 36, 1)

    class FakeOle:
        def __init__(self, *_args, **_kwargs):
            self.streams = {"FileHeader": bytes(header), "BodyText/Section0": body}

        def exists(self, name):
            return name in self.streams

        def openstream(self, name):
            key = "/".join(name) if isinstance(name, list) else name

            class Stream:
                def __init__(self, value):
                    self.value = value

                def read(self):
                    return self.value

            return Stream(self.streams[key])

        def listdir(self, *, streams, storages):
            assert streams and not storages
            return [["BodyText", "Section0"]]

        def close(self):
            return None

    monkeypatch.setattr(parser_module, "OleFileIO", FakeOle)
    artifact = HwpAdapter().parse(section, evidence_version_id=uuid4(), file_name="sample.hwp")
    assert artifact.state == ParseState.PARSED
    assert artifact.ir is not None
    assert artifact.ir.blocks[0].normalized_text == "제목"
