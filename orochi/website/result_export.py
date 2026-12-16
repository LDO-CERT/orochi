"""Server-side full-result export helpers (CSV, JSON, XLSX, XML) for Issue #1559."""

from __future__ import annotations

import csv
import io
import json
import re
import textwrap
import zipfile
from collections.abc import Iterable, Iterator
from typing import IO, Any
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape as xml_escape

_ILLEGAL_XML_RE = re.compile(r"[^\x09\x0a\x0d\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_SAFE_XML_TAG_RE = re.compile(r"[^A-Za-z0-9_.-]+")


def _clean_xml_text(value: Any) -> str:
    """Convert any cell value to text containing only characters allowed by XML 1.0."""
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        text = json.dumps(value, ensure_ascii=False)
    else:
        text = str(value)
    return _ILLEGAL_XML_RE.sub("", text)


def _safe_xml_tag(name: str, fallback_idx: int) -> str:
    """Return a valid XML element name derived from a column header."""
    cleaned = _SAFE_XML_TAG_RE.sub("_", str(name or "").strip()).strip(".-")
    if not cleaned or not (cleaned[0].isalpha() or cleaned[0] == "_"):
        cleaned = f"col_{cleaned}" if cleaned else f"column_{fallback_idx}"
    if cleaned.lower().startswith("xml"):
        cleaned = f"col_{cleaned}"
    return cleaned


def build_export_filename(dump_names: list[str], plugin_name: str, fmt: str) -> str:
    """Build a safe download filename identifying the dump(s) and plugin."""
    if len(dump_names) == 1:
        dump_part = _SAFE_FILENAME_RE.sub("_", dump_names[0]).strip("._-") or "dump"
    elif dump_names:
        first = _SAFE_FILENAME_RE.sub("_", dump_names[0]).strip("._-") or "dump"
        dump_part = f"{first}_and_{len(dump_names) - 1}_more"
    else:
        dump_part = "orochi"
    plugin_part = _SAFE_FILENAME_RE.sub("_", plugin_name).strip("._-") or "plugin"
    ext = fmt.lower().lstrip(".")
    return f"{dump_part}_{plugin_part}.{ext}"


def _format_cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_NUMBER_RE = re.compile(r"^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$")


def _neutralize_formula(text: str) -> str:
    """Prefix ``'`` to strings a spreadsheet would run as a formula (memory data is attacker controlled).

    Plain numbers (``-1``) and the ``-`` placeholder are kept as they are.
    """
    if text and text.startswith(_FORMULA_PREFIXES) and text != "-" and not _NUMBER_RE.match(text):
        return "'" + text
    return text


# Shared by every CSV export (IOCs, audit log, plugin results)
neutralize_formula = _neutralize_formula


class _Echo:
    """File-like object whose ``write`` returns the text, so ``csv.writer`` can feed a generator."""

    def write(self, value: str) -> str:
        return value


def iter_rows_csv(columns: list[str], rows: Iterable[dict[str, Any]]) -> Iterator[bytes]:
    """Yield UTF-8 CSV lines, with formula-like cells neutralized (CSV injection)."""
    writer = csv.writer(_Echo())
    yield writer.writerow([_neutralize_formula(str(c)) for c in columns]).encode("utf-8")
    for row in rows:
        yield writer.writerow([_neutralize_formula(_format_cell(row.get(col))) for col in columns]).encode("utf-8")


def iter_rows_json(columns: list[str], rows: Iterable[dict[str, Any]]) -> Iterator[bytes]:
    """Yield a UTF-8 JSON array of objects, byte-identical to ``json.dumps(rows, indent=2)``."""
    first = True
    for row in rows:
        obj = {col: row.get(col) for col in columns}
        text = textwrap.indent(json.dumps(obj, ensure_ascii=False, indent=2, default=str), "  ")
        yield (("[\n" if first else ",\n") + text).encode("utf-8")
        first = False
    yield b"[]" if first else b"\n]"


def iter_rows_xml(columns: list[str], rows: Iterable[dict[str, Any]]) -> Iterator[bytes]:
    """Yield well-formed UTF-8 XML, one ``<row>`` element at a time."""
    tag_map = [(col, _safe_xml_tag(col, idx)) for idx, col in enumerate(columns)]
    yield b'<?xml version="1.0" encoding="UTF-8"?>\n'
    first = True
    for row in rows:
        row_el = ET.Element("row")
        for col, tag in tag_map:
            ET.SubElement(row_el, tag).text = _clean_xml_text(row.get(col))
        yield (b"<data>" if first else b"") + ET.tostring(row_el, encoding="utf-8")
        first = False
    yield b"<data />" if first else b"</data>"


def export_rows_csv(columns: list[str], rows: Iterable[dict[str, Any]]) -> bytes:
    """Serialize all rows as UTF-8 CSV, with formula-like cells neutralized (CSV injection)."""
    return b"".join(iter_rows_csv(columns, rows))


def export_rows_json(columns: list[str], rows: Iterable[dict[str, Any]]) -> bytes:
    """Serialize all rows as a UTF-8 JSON array of objects."""
    return b"".join(iter_rows_json(columns, rows))


def export_rows_xml(columns: list[str], rows: Iterable[dict[str, Any]]) -> bytes:
    """Serialize all rows as well-formed UTF-8 XML."""
    return b"".join(iter_rows_xml(columns, rows))


def _col_letter(idx: int) -> str:
    """Convert 0-based column index to Excel column letters (A, B, ..., Z, AA, ...)."""
    result = ""
    n = idx + 1
    while n > 0:
        n, rem = divmod(n - 1, 26)
        result = chr(65 + rem) + result
    return result


def write_rows_xlsx(columns: list[str], rows: Iterable[dict[str, Any]], fileobj: IO[bytes]) -> None:
    """Write all rows as a standards-compliant OOXML .xlsx workbook (no external dependencies) to ``fileobj``.

    The worksheet is compressed row by row, so memory stays flat however many rows there are.
    """

    def _emit_row(row_num: int, values: list[Any]) -> str:
        cells = []
        for c_idx, val in enumerate(values):
            ref = f"{_col_letter(c_idx)}{row_num}"
            if isinstance(val, bool):
                cells.append(f'<c r="{ref}" t="inlineStr"><is><t>{str(val)}</t></is></c>')
            elif isinstance(val, (int, float)):
                cells.append(f'<c r="{ref}"><v>{val}</v></c>')
            else:
                text = xml_escape(_clean_xml_text(val))
                cells.append(f'<c r="{ref}" t="inlineStr"><is><t xml:space="preserve">{text}</t></is></c>')
        return f'<row r="{row_num}">{"".join(cells)}</row>'

    content_types = (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        b'<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        b'<Default Extension="xml" ContentType="application/xml"/>'
        b'<Override PartName="/xl/workbook.xml" '
        b'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        b'<Override PartName="/xl/worksheets/sheet1.xml" '
        b'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        b"</Types>"
    )

    root_rels = (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        b'<Relationship Id="rId1" '
        b'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        b'Target="xl/workbook.xml"/>'
        b"</Relationships>"
    )

    workbook_xml = (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        b'<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        b'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        b'<sheets><sheet name="Results" sheetId="1" r:id="rId1"/></sheets>'
        b"</workbook>"
    )

    workbook_rels = (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        b'<Relationship Id="rId1" '
        b'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        b'Target="worksheets/sheet1.xml"/>'
        b"</Relationships>"
    )

    with zipfile.ZipFile(fileobj, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", workbook_rels)
        with zf.open("xl/worksheets/sheet1.xml", "w", force_zip64=True) as sheet:
            sheet.write(
                b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                b'<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                b"<sheetData>"
            )
            sheet.write(_emit_row(1, columns).encode("utf-8"))
            for r_idx, row in enumerate(rows, start=2):
                sheet.write(_emit_row(r_idx, [row.get(col) for col in columns]).encode("utf-8"))
            sheet.write(b"</sheetData></worksheet>")


def export_rows_xlsx(columns: list[str], rows: Iterable[dict[str, Any]]) -> bytes:
    """Serialize all rows as an .xlsx workbook held in memory (small exports and tests)."""
    buf = io.BytesIO()
    write_rows_xlsx(columns, rows, buf)
    return buf.getvalue()
