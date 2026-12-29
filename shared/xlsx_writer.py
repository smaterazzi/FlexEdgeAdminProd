"""Minimal multi-sheet .xlsx writer — stdlib only (zipfile + XML strings).

The browser-side export (webapp/static/js/table-export.js) writes one sheet
from the table on screen. Server-built reports need several sheets, so this
is its server twin, with the same conventions: bold frozen header row,
auto-filter over the used range, real numbers for int / float cells, text
for everything else, and the same formula guard as ``shared/csv_safe`` (a
text cell starting with ``= + - @`` gets a leading apostrophe).

    data = build_workbook([
        Sheet("Interfaces", ["Engine", "Hosts"], [["fw1", 12]],
              links={(0, 0): "fw1 1.42"}),          # cell → another sheet
        Sheet("fw1 1.42", ["IP", "MAC"], [["10.0.0.5", "aa:bb:…"]]),
    ])

No vendored spreadsheet library (same choice as the JS writer).
"""

from __future__ import annotations

import io
import re
import zipfile
from dataclasses import dataclass, field
from datetime import date, datetime
from xml.sax.saxutils import escape

from shared.csv_safe import csv_safe

_ILLEGAL_SHEET_CHARS = re.compile(r"[:\\/?*\[\]]")
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0B\x0C\x0E-\x1F]")
MAX_SHEET_NAME = 31


@dataclass
class Sheet:
    name: str
    header: list
    rows: list = field(default_factory=list)
    # {(row_index, col_index) of a DATA row: target sheet name} — the cell
    # becomes a link to cell A1 of that sheet.
    links: dict = field(default_factory=dict)


def safe_sheet_name(raw: str, used: set | None = None) -> str:
    """A legal, unique Excel sheet name (≤ 31 chars, no ``: \\ / ? * [ ]``).

    ``used`` (lower-cased names, updated in place) makes the result unique —
    Excel compares sheet names case-insensitively.
    """
    name = _ILLEGAL_SHEET_CHARS.sub(" ", str(raw or ""))
    name = _CONTROL_CHARS.sub("", name)
    name = re.sub(r"\s+", " ", name).strip().strip("'") or "Sheet"
    name = name[:MAX_SHEET_NAME].rstrip()
    if used is None:
        return name
    candidate, n = name, 1
    while candidate.lower() in used:
        n += 1
        suffix = f" ({n})"
        candidate = name[:MAX_SHEET_NAME - len(suffix)].rstrip() + suffix
    used.add(candidate.lower())
    return candidate


def _col(n: int) -> str:                       # 0 → A, 25 → Z, 26 → AA
    s = ""
    n += 1
    while n:
        n, rem = divmod(n - 1, 26)
        s = chr(65 + rem) + s
    return s


def _text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M:%S")
    if isinstance(value, date):
        return value.isoformat()
    return str(value)


def _cell(ref: str, value, style: int = 0) -> str:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if value != value or value in (float("inf"), float("-inf")):   # NaN / inf
            value = ""
        else:
            return f'<c r="{ref}"><v>{value!r}</v></c>'
    text = _CONTROL_CHARS.sub("", _text(value))
    if not text:
        return ""
    text = escape(str(csv_safe(text)))
    s = f' s="{style}"' if style else ""
    return f'<c r="{ref}"{s} t="inlineStr"><is><t xml:space="preserve">{text}</t></is></c>'


def _sheet_xml(sheet: Sheet, first: bool) -> str:
    ncols = max([len(sheet.header)] + [len(r) for r in sheet.rows] + [1])
    widths = [len(_text(h)) for h in sheet.header] + [0] * (ncols - len(sheet.header))
    out = []
    cells = "".join(_cell(f"{_col(i)}1", h, style=1) for i, h in enumerate(sheet.header))
    out.append(f'<row r="1">{cells}</row>')
    for ri, row in enumerate(sheet.rows):
        parts = []
        for ci, value in enumerate(row):
            style = 2 if (ri, ci) in sheet.links else 0
            parts.append(_cell(f"{_col(ci)}{ri + 2}", value, style=style))
            widths[ci] = max(widths[ci], min(len(_text(value)), 60))
        out.append(f'<row r="{ri + 2}">{"".join(parts)}</row>')
    cols = "".join(f'<col min="{i + 1}" max="{i + 1}" width="{w + 3}" customWidth="1"/>'
                   for i, w in enumerate(widths))
    last = f"{_col(max(len(sheet.header), 1) - 1)}{len(sheet.rows) + 1}"
    links = ""
    if sheet.links:
        items = []
        for (ri, ci), target in sorted(sheet.links.items()):
            loc = escape("'" + target.replace("'", "''") + "'!A1", {'"': "&quot;"})
            items.append(f'<hyperlink ref="{_col(ci)}{ri + 2}" location="{loc}"/>')
        links = f'<hyperlinks>{"".join(items)}</hyperlinks>'
    selected = ' tabSelected="1"' if first else ""
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            f'<sheetViews><sheetView workbookViewId="0"{selected}>'
            '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>'
            '</sheetView></sheetViews>'
            f'<cols>{cols}</cols>'
            f'<sheetData>{"".join(out)}</sheetData>'
            f'<autoFilter ref="A1:{last}"/>'
            f'{links}</worksheet>')


_STYLES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
    '<fonts count="3"><font><sz val="11"/><name val="Calibri"/></font>'
    '<font><b/><sz val="11"/><name val="Calibri"/></font>'
    '<font><u/><sz val="11"/><color rgb="FF0563C1"/><name val="Calibri"/></font></fonts>'
    '<fills count="2"><fill><patternFill patternType="none"/></fill>'
    '<fill><patternFill patternType="gray125"/></fill></fills>'
    '<borders count="1"><border/></borders>'
    '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
    # 0 = default, 1 = bold (header), 2 = link
    '<cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
    '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/>'
    '<xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs>'
    '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>'
    '</styleSheet>'
)

_NS_PKG = "http://schemas.openxmlformats.org/package/2006"
_NS_DOC = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_CT = "application/vnd.openxmlformats-officedocument.spreadsheetml"
XLSX_MIMETYPE = f"{_CT}.sheet"


def build_workbook(sheets: list) -> bytes:
    """Pack ``sheets`` (a list of :class:`Sheet`) into .xlsx bytes.

    Sheet names are made legal and unique (in order); a ``links`` target is
    matched against the ORIGINAL names given, so callers never have to
    pre-compute the final ones.
    """
    if not sheets:
        sheets = [Sheet("Sheet1", [""])]
    used: set = set()
    final = {}
    names = []
    for s in sheets:
        name = safe_sheet_name(s.name, used)
        final.setdefault(s.name, name)
        names.append(name)
    resolved = [Sheet(names[i], s.header, s.rows,
                      {k: final.get(v, v) for k, v in (s.links or {}).items()})
                for i, s in enumerate(sheets)]

    overrides = "".join(
        f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="{_CT}.worksheet+xml"/>'
        for i in range(1, len(resolved) + 1))
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<Types xmlns="{_NS_PKG}/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        f'<Override PartName="/xl/workbook.xml" ContentType="{_CT}.sheet.main+xml"/>'
        f'{overrides}'
        f'<Override PartName="/xl/styles.xml" ContentType="{_CT}.styles+xml"/>'
        '</Types>')
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<Relationships xmlns="{_NS_PKG}/relationships">'
        f'<Relationship Id="rId1" Type="{_NS_DOC}/officeDocument" Target="xl/workbook.xml"/>'
        '</Relationships>')
    sheet_tags = "".join(
        f'<sheet name="{escape(s.name, {chr(34): "&quot;"})}" sheetId="{i}" r:id="rId{i}"/>'
        for i, s in enumerate(resolved, 1))
    workbook = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        f'xmlns:r="{_NS_DOC}"><sheets>{sheet_tags}</sheets></workbook>')
    wb_rels = "".join(
        f'<Relationship Id="rId{i}" Type="{_NS_DOC}/worksheet" Target="worksheets/sheet{i}.xml"/>'
        for i in range(1, len(resolved) + 1))
    wb_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<Relationships xmlns="{_NS_PKG}/relationships">{wb_rels}'
        f'<Relationship Id="rId{len(resolved) + 1}" Type="{_NS_DOC}/styles" Target="styles.xml"/>'
        '</Relationships>')

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", content_types)
        z.writestr("_rels/.rels", root_rels)
        z.writestr("xl/workbook.xml", workbook)
        z.writestr("xl/_rels/workbook.xml.rels", wb_rels)
        z.writestr("xl/styles.xml", _STYLES)
        for i, s in enumerate(resolved, 1):
            z.writestr(f"xl/worksheets/sheet{i}.xml", _sheet_xml(s, first=(i == 1)))
    return buf.getvalue()
