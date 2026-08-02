from __future__ import annotations

import io
import zipfile

from ksecproof.reporting import _minimal_pdf


def hwpx_bytes(*paragraphs: str, include_table: bool = False) -> bytes:
    body = "".join(f"<hp:p><hp:t>{paragraph}</hp:t></hp:p>" for paragraph in paragraphs)
    if include_table:
        body += (
            "<hp:tbl><hp:tr><hp:tc><hp:p><hp:t>구분</hp:t></hp:p></hp:tc>"
            "<hp:tc><hp:p><hp:t>값</hp:t></hp:p></hp:tc></hp:tr></hp:tbl>"
        )
    section = (
        f"<hp:section xmlns:hp='urn:hancom:hwpx'><hp:body>{body}</hp:body></hp:section>"
    ).encode()
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("Contents/content.hpf", "<opf:package xmlns:opf='urn:opf'/>")
        archive.writestr("Contents/section0.xml", section)
    return output.getvalue()


def pdf_bytes(*lines: str) -> bytes:
    return _minimal_pdf(list(lines))
