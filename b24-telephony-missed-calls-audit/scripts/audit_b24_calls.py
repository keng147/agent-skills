#!/usr/bin/env python3
"""Deterministic Bitrix24 / VATS telephony missed-calls & callback SLA auditor.

Reads CDR exports (.csv, .tsv, .xlsx, HTML-table .xls) from Bitrix24, Mango Office,
Sipuni, and MegaFon VATS using Python 3.10+ stdlib only. Reconstructs chronological
per-client call chains, evaluates rules CALL001..CALL005 with Decimal arithmetic
(ROUND_HALF_UP), masks phone numbers by default for 152-FZ privacy, protects CSV
output against formula injection, and supports --strict CI/ROP mode.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import date, datetime, time, timedelta
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

TOOL_NAME = "b24-telephony-missed-calls-audit"
TOOL_VERSION = "1.0.0"

SUPPORTED_EXTENSIONS = {".csv", ".tsv", ".xlsx", ".xls"}
OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2}
TWO_DP = Decimal("0.01")
HUNDRED = Decimal("100")
SIXTY = Decimal("60")
BOTTLENECK_MIN_INBOUND = 5
BOTTLENECK_MIN_MISSED_PCT = Decimal("20.00")
RECOVERY_MIN_DURATION_SEC = 10

HEADER_ALIASES: dict[str, set[str]] = {
    "timestamp": {
        "timestamp",
        "datetime",
        "date_time",
        "call_date",
        "call_start",
        "start_time",
        "date",
        "дата",
        "дата и время",
        "дата/время",
        "дата звонка",
        "начало звонка",
        "начало",
        "время",
    },
    "time_only": {
        "time",
        "call_time",
        "время (чч:мм:сс)",
        "время начала",
    },
    "phone": {
        "phone",
        "client_phone",
        "client",
        "number",
        "phone_number",
        "subscriber",
        "external_number",
        "номер",
        "номер телефона",
        "телефон",
        "телефон клиента",
        "номер клиента",
        "клиент",
        "абонент",
        "номер абонента",
        "контакт",
        "внешний номер",
        "внешний телефон",
    },
    "caller": {
        "caller",
        "from",
        "from_number",
        "src",
        "source",
        "кто звонил",
        "откуда",
        "номер вызывающего",
        "вызывающий",
        "звонящий",
    },
    "callee": {
        "callee",
        "to",
        "to_number",
        "dst",
        "destination",
        "кому",
        "куда",
        "кому звонили",
        "вызываемый",
        "номер назначения",
    },
    "direction": {
        "direction",
        "type",
        "call_type",
        "направление",
        "направление звонка",
        "тип",
        "тип звонка",
    },
    "status": {
        "status",
        "call_status",
        "result",
        "disposition",
        "статус",
        "статус звонка",
        "результат",
        "результат звонка",
        "исход",
    },
    "talk_duration": {
        "talk_time",
        "talk_sec",
        "talk_duration",
        "billsec",
        "длительность разговора",
        "время разговора",
        "разговор",
        "время общения",
    },
    "duration": {
        "duration",
        "duration_sec",
        "seconds",
        "длительность",
        "длительность (сек)",
        "длительность, сек",
        "длительность звонка",
        "продолжительность",
        "время звонка",
        "общее время",
    },
    "manager": {
        "manager",
        "employee",
        "user",
        "operator",
        "responsible",
        "agent",
        "менеджер",
        "сотрудник",
        "оператор",
        "ответственный",
        "кто ответил",
        "пользователь",
    },
    "trunk": {
        "trunk",
        "line",
        "sip",
        "sip_trunk",
        "portal_number",
        "did",
        "channel",
        "линия",
        "номер линии",
        "sip-линия",
        "канал",
        "внешняя линия",
        "номер портала",
        "номер атс",
    },
}

INBOUND_TOKENS = {
    "in",
    "inbound",
    "incoming",
    "входящий",
    "входящий звонок",
    "вход",
    "вх",
    "2",
    "callback",
    "обратный звонок",
    "4",
}
OUTBOUND_TOKENS = {
    "out",
    "outbound",
    "outgoing",
    "исходящий",
    "исходящий звонок",
    "исход",
    "исх",
    "1",
}
INTERNAL_TOKENS = {
    "internal",
    "local",
    "int",
    "внутренний",
    "внутренний звонок",
    "внутр",
}

MISSED_TOKENS = {
    "missed",
    "no answer",
    "no_answer",
    "noanswer",
    "unanswered",
    "busy",
    "cancel",
    "cancelled",
    "canceled",
    "failed",
    "rejected",
    "пропущенный",
    "пропущен",
    "пропущенный звонок",
    "не отвечен",
    "неотвечен",
    "не принят",
    "без ответа",
    "сброшен",
    "отменён",
    "отменен",
    "занято",
    "недозвон",
    "304",
}
ANSWERED_TOKENS = {
    "answered",
    "ok",
    "success",
    "completed",
    "connected",
    "принятый",
    "принят",
    "отвечен",
    "отвеченный",
    "успешный",
    "успешен",
    "состоялся",
    "завершён",
    "завершен",
    "200",
}

COL_REF_RE = re.compile(r"^([A-Za-z]+)")
WORK_HOURS_RE = re.compile(r"^(\d{1,2}):(\d{2})-(\d{1,2}):(\d{2})$")
SCI_NOTATION_RE = re.compile(r"^\s*[+-]?\d+(?:[.,]\d+)?[eE][+-]?\d+\s*$")
UNIT_DURATION_RE = re.compile(
    r"(\d+(?:[.,]\d+)?)\s*(часов|часа|час|ч\.?|hours?|hrs?|h|"
    r"минут[аы]?|мин\.?|mins?|min|м\.?|m|"
    r"секунд[аы]?|сек\.?|secs?|sec|с\.?|s)(?=$|[\s,;.)])",
    re.IGNORECASE,
)
HEADER_SCAN_LIMIT = 25
EXCEL_TIME_NUMFMT_IDS = frozenset({18, 19, 20, 21, 45, 46, 47})
SIP_PREFIX_RE = re.compile(r"^(?:sips?|tel):", re.IGNORECASE)
DEFAULT_WORK_DAYS = frozenset({0, 1, 2, 3, 4})  # Mon..Fri (ISO 1..5)
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


@dataclass
class CallRecord:
    row_index: int
    timestamp: datetime
    phone: str
    direction: str  # "in" or "out"
    status: str  # "missed" or "answered"
    duration_sec: int
    manager: str
    trunk: str


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    phone: str
    timestamp: str
    manager: str
    trunk: str
    metric_value: str
    details: str
    recommendation: str


@dataclass
class _HTMLTableState:
    rows: list[list[str]]
    in_row: bool = False
    current_row: list[str] | None = None
    in_cell: bool = False
    cell_buf: list[str] | None = None


class HTMLTableParser(HTMLParser):
    """Extract tables (rows of cell text) from HTML-based .xls exports, supporting nested tables."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tables: list[list[list[str]]] = []
        self._stack: list[_HTMLTableState] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t == "table":
            self._stack.append(_HTMLTableState(rows=[]))
        elif not self._stack:
            return
        elif t == "tr":
            top = self._stack[-1]
            top.in_row = True
            top.current_row = []
        elif t in ("td", "th"):
            top = self._stack[-1]
            if top.in_row:
                top.in_cell = True
                top.cell_buf = []
        elif t == "br":
            top = self._stack[-1]
            if top.in_cell and top.cell_buf is not None:
                top.cell_buf.append(" ")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if not self._stack:
            return
        top = self._stack[-1]
        if t in ("td", "th") and top.in_cell:
            text = "".join(top.cell_buf or []).replace("\xa0", " ").strip()
            text = re.sub(r"\s+", " ", text)
            if top.current_row is not None:
                top.current_row.append(text)
            top.in_cell = False
            top.cell_buf = None
        elif t == "tr" and top.in_row:
            row = top.current_row or []
            if any(cell != "" for cell in row):
                top.rows.append(row)
            top.in_row = False
            top.current_row = None
        elif t == "table":
            finished = self._stack.pop()
            if finished.rows:
                self.tables.append(finished.rows)

    def handle_data(self, data: str) -> None:
        if self._stack:
            top = self._stack[-1]
            if top.in_cell and top.cell_buf is not None:
                top.cell_buf.append(data)


def quantize_two(value: Decimal) -> Decimal:
    return value.quantize(TWO_DP, rounding=ROUND_HALF_UP)


def sanitize_csv_cell(value: Any) -> str:
    """Protect CSV cells from spreadsheet formula injection (OWASP / Excel / Calc)."""
    text = "" if value is None else str(value)
    if not text:
        return ""
    stripped = text.lstrip(" ")
    if text[0] in FORMULA_PREFIXES or (stripped and stripped[0] in FORMULA_PREFIXES):
        return "'" + text
    return text


def decode_bytes(raw: bytes) -> tuple[str, str]:
    """Decode bytes checking UTF-8 BOM explicitly, then UTF-8, then CP1251."""
    if raw.startswith(b"\xef\xbb\xbf"):
        try:
            return raw.decode("utf-8-sig"), "utf-8-sig"
        except UnicodeDecodeError:
            pass
    for enc in ("utf-8", "cp1251"):
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue
    return raw.decode("cp1251", errors="replace"), "cp1251-replace"


def detect_delimiter(sample_line: str, is_tsv: bool) -> str:
    if is_tsv:
        return "\t"
    semi = sample_line.count(";")
    tab = sample_line.count("\t")
    comma = sample_line.count(",")
    if semi >= comma and semi >= tab and semi > 0:
        return ";"
    if tab > comma and tab > semi:
        return "\t"
    return ","


def read_csv_tsv(path: Path) -> tuple[list[list[str]], str]:
    raw = path.read_bytes()
    text, encoding = decode_bytes(raw)
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return [], encoding
    delimiter = detect_delimiter(lines[0], is_tsv=(path.suffix.lower() == ".tsv"))
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    rows = [[cell.replace("\xa0", " ").strip() for cell in row] for row in reader if any(c.strip() for c in row)]
    return rows, encoding


def _col_letters_to_index(letters: str) -> int:
    idx = 0
    for ch in letters.upper():
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx - 1


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _extract_xlsx_text(elem: ET.Element) -> str:
    """Extract visible text from <si>/<is> element, skipping <rPh> phonetic subtrees."""
    parts: list[str] = []

    def _walk(node: ET.Element) -> None:
        tag = _local_tag(node.tag)
        if tag == "rPh":
            return
        if tag == "t" and node.text is not None:
            parts.append(node.text)
            return
        for child in node:
            _walk(child)

    _walk(elem)
    return "".join(parts)


def _is_excel_time_format_code(code: str) -> bool:
    """Return True if a custom Excel numFmt formatCode represents a time/duration (not a date)."""
    cleaned = re.sub(r'"[^"]*"', "", code)
    cleaned = re.sub(r"\\.", "", cleaned)
    cleaned = re.sub(r"\[[^\]]*\]", lambda m: m.group(0) if re.match(r"^\[[hmsHMS]+\]$", m.group(0)) else "", cleaned)
    low = cleaned.lower()
    if any(ch in low for ch in ("y", "d")):
        return False
    return ":" in low and any(ch in low for ch in ("h", "m", "s"))


def _read_xlsx_time_style_indices(zf: zipfile.ZipFile) -> set[int]:
    """Parse xl/styles.xml to find cellXfs style indices that format numeric values as Excel time."""
    if "xl/styles.xml" not in zf.namelist():
        return set()
    try:
        root = ET.fromstring(zf.read("xl/styles.xml"))
    except ET.ParseError:
        return set()

    custom_time_fmts: set[int] = set()
    for elem in root.iter():
        if _local_tag(elem.tag) == "numFmt":
            try:
                fmt_id = int(elem.attrib.get("numFmtId", "-1"))
            except ValueError:
                continue
            code = elem.attrib.get("formatCode", "")
            if _is_excel_time_format_code(code):
                custom_time_fmts.add(fmt_id)

    time_fmt_ids = EXCEL_TIME_NUMFMT_IDS | custom_time_fmts
    time_styles: set[int] = set()
    for elem in root.iter():
        if _local_tag(elem.tag) == "cellXfs":
            xf_idx = 0
            for child in elem:
                if _local_tag(child.tag) != "xf":
                    continue
                try:
                    fmt_id = int(child.attrib.get("numFmtId", "-1"))
                except ValueError:
                    fmt_id = -1
                if fmt_id in time_fmt_ids:
                    time_styles.add(xf_idx)
                xf_idx += 1
            break
    return time_styles


def _resolve_all_sheet_paths(zf: zipfile.ZipFile) -> list[str]:
    names = set(zf.namelist())
    paths: list[str] = []
    if "xl/workbook.xml" in names and "xl/_rels/workbook.xml.rels" in names:
        try:
            wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
            rels_root = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
            rel_map: dict[str, str] = {}
            for rel in rels_root:
                if _local_tag(rel.tag) == "Relationship":
                    rid = rel.attrib.get("Id", "")
                    target = rel.attrib.get("Target", "")
                    if rid and target:
                        rel_map[rid] = target
            for elem in wb_root.iter():
                if _local_tag(elem.tag) == "sheet":
                    rid = None
                    for k, v in elem.attrib.items():
                        if k.endswith("}id") or k == "r:id" or k == "id":
                            rid = v
                            break
                    if rid and rid in rel_map:
                        target = rel_map[rid].lstrip("/")
                        if not target.startswith("xl/"):
                            target = "xl/" + target
                        if target in names and target not in paths:
                            paths.append(target)
        except ET.ParseError:
            pass
    if not paths:
        paths = sorted(
            candidate
            for candidate in names
            if candidate.startswith("xl/worksheets/sheet") and candidate.endswith(".xml")
        )
    if not paths:
        raise ValueError("XLSX archive does not contain any worksheet XML")
    return paths


def _parse_xlsx_worksheet(
    zf: zipfile.ZipFile,
    sheet_path: str,
    shared_strings: list[str],
    time_styles: set[int],
) -> list[list[str]]:
    sheet_root = ET.fromstring(zf.read(sheet_path))
    rows: list[list[str]] = []
    for row_elem in sheet_root.iter():
        if _local_tag(row_elem.tag) != "row":
            continue
        row_cells: dict[int, str] = {}
        next_col = 0
        for c_elem in row_elem:
            if _local_tag(c_elem.tag) != "c":
                continue
            ref = c_elem.attrib.get("r", "")
            m = COL_REF_RE.match(ref)
            col_idx = _col_letters_to_index(m.group(1)) if m else next_col
            next_col = col_idx + 1

            cell_type = c_elem.attrib.get("t", "")
            style_attr = c_elem.attrib.get("s", "")
            style_idx = int(style_attr) if style_attr.isdigit() else -1
            val_str = ""
            if cell_type == "inlineStr":
                val_str = _extract_xlsx_text(c_elem)
            else:
                v_elem = None
                for child in c_elem:
                    if _local_tag(child.tag) == "v":
                        v_elem = child
                        break
                raw_v = (v_elem.text or "") if v_elem is not None else ""
                if cell_type == "s":
                    try:
                        s_idx = int(raw_v)
                        val_str = shared_strings[s_idx] if 0 <= s_idx < len(shared_strings) else raw_v
                    except ValueError:
                        val_str = raw_v
                elif cell_type in ("", "n") and style_idx in time_styles and raw_v:
                    try:
                        fval = float(raw_v)
                        if 0.0 <= fval < 10.0:
                            total_sec = int(round(fval * 86400))
                            hh, rem = divmod(total_sec, 3600)
                            mm, ss = divmod(rem, 60)
                            val_str = f"{hh:02d}:{mm:02d}:{ss:02d}"
                        else:
                            val_str = raw_v
                    except ValueError:
                        val_str = raw_v
                else:
                    val_str = raw_v
            row_cells[col_idx] = val_str.replace("\xa0", " ").strip()
        if row_cells:
            max_col = max(row_cells.keys())
            row_list = [row_cells.get(i, "") for i in range(max_col + 1)]
            if any(cell != "" for cell in row_list):
                rows.append(row_list)
    return rows


def read_xlsx(path: Path) -> tuple[list[list[str]], str]:
    try:
        with zipfile.ZipFile(path, "r") as zf:
            shared_strings: list[str] = []
            if "xl/sharedStrings.xml" in zf.namelist():
                ss_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
                for si in ss_root:
                    if _local_tag(si.tag) == "si":
                        shared_strings.append(_extract_xlsx_text(si))

            time_styles = _read_xlsx_time_style_indices(zf)
            sheet_paths = _resolve_all_sheet_paths(zf)
            fallback_rows: list[list[str]] = []
            for sheet_path in sheet_paths:
                sheet_rows = _parse_xlsx_worksheet(zf, sheet_path, shared_strings, time_styles)
                if not fallback_rows and sheet_rows:
                    fallback_rows = sheet_rows
                if _table_has_cdr_headers(sheet_rows):
                    return sheet_rows, "xlsx-xml"
            return fallback_rows, "xlsx-xml"
    except (zipfile.BadZipFile, ET.ParseError, KeyError) as exc:
        raise ValueError(f"Failed to read XLSX file '{path.name}': {exc}") from exc


def _table_has_cdr_headers(tbl: list[list[str]]) -> bool:
    for idx in range(min(HEADER_SCAN_LIMIT, len(tbl))):
        cand = map_headers(tbl[idx])
        if "timestamp" in cand and ("phone" in cand or "caller" in cand or "callee" in cand):
            return True
    return False


def read_html_xls(path: Path) -> tuple[list[list[str]], str]:
    raw = path.read_bytes()
    if raw.startswith(OLE2_MAGIC):
        raise ValueError(
            "Binary Excel 97-2003 (BIFF .xls) is not supported in stdlib-only mode. "
            "Export as .xlsx, .csv, or HTML-table .xls from Bitrix24/Mango/Sipuni/MegaFon."
        )
    text, encoding = decode_bytes(raw)
    parser = HTMLTableParser()
    parser.feed(text)
    parser.close()
    if not parser.tables:
        raise ValueError(f"No HTML <table> found in .xls file '{path.name}'")
    cdr_tables = [t for t in parser.tables if _table_has_cdr_headers(t)]
    candidates = cdr_tables if cdr_tables else parser.tables
    best_table = max(candidates, key=lambda tbl: (len(tbl), max((len(r) for r in tbl), default=0)))
    return best_table, f"html-xls/{encoding}"


def load_table(path: Path) -> tuple[list[list[str]], str]:
    ext = path.suffix.lower()
    if ext not in SUPPORTED_EXTENSIONS:
        raise ValueError(f"Unsupported file format '{ext}'. Supported: {', '.join(sorted(SUPPORTED_EXTENSIONS))}")
    if ext in (".csv", ".tsv"):
        return read_csv_tsv(path)
    if ext == ".xlsx":
        return read_xlsx(path)
    return read_html_xls(path)


def normalize_header(name: str) -> str:
    cleaned = name.replace("\ufeff", "").replace("\xa0", " ").strip().lower()
    return re.sub(r"\s+", " ", cleaned)


def map_headers(header_row: list[str]) -> dict[str, int]:
    mapping: dict[str, int] = {}
    for idx, raw_name in enumerate(header_row):
        norm = normalize_header(raw_name)
        for field, aliases in HEADER_ALIASES.items():
            if field in mapping:
                continue
            if norm in aliases:
                mapping[field] = idx
                break
    return mapping


def is_scientific_notation_phone(raw: str) -> bool:
    return bool(SCI_NOTATION_RE.match(raw))


def _extract_sip_endpoint(raw: str) -> str:
    """Extract SIP username before '@' (e.g. 'sip:101@vpbx.ru' -> '101', 'sip:79991234567@vpbx.ru' -> '79991234567')."""
    text = raw.strip().strip("<>").strip()
    text = SIP_PREFIX_RE.sub("", text).strip()
    if "@" in text:
        text = text.split("@", 1)[0].strip()
    if ";" in text:
        text = text.split(";", 1)[0].strip()
    return text


def is_internal_extension(raw: str) -> bool:
    cleaned = raw.strip()
    if not cleaned or is_scientific_notation_phone(cleaned):
        return False
    endpoint = _extract_sip_endpoint(cleaned)
    digits = re.sub(r"\D", "", endpoint)
    # 0-digit human/department labels ("Иванов А.", "Отдел продаж") and 1..5-digit PBX extensions
    return len(digits) <= 5


def normalize_phone(raw: str) -> str:
    cleaned = _extract_sip_endpoint(raw)
    if not cleaned or is_scientific_notation_phone(cleaned):
        return ""
    has_plus = cleaned.startswith("+")
    digits = re.sub(r"\D", "", cleaned)
    if not digits:
        return ""
    if len(digits) == 11 and digits[0] in ("7", "8"):
        return "+7" + digits[1:]
    if len(digits) == 10 and digits[0] in ("9", "4", "8", "3"):
        return "+7" + digits
    if has_plus or len(digits) >= 10:
        return "+" + digits
    return digits


def mask_phone(phone: str, no_mask: bool = False) -> str:
    if no_mask or not phone:
        return phone
    if phone.startswith("+7") and len(phone) == 12:
        return f"{phone[:5]}***{phone[-4:]}"
    if len(phone) >= 8:
        prefix_len = min(4, len(phone) - 5)
        return f"{phone[:prefix_len]}***{phone[-4:]}"
    return "***"


def parse_timestamp(raw: str, time_part: str = "") -> datetime | None:
    text = raw.strip()
    if time_part.strip() and " " not in text and "T" not in text:
        text = f"{text} {time_part.strip()}"
    if not text:
        return None

    # Excel serial date (e.g. 46091.3854167)
    try:
        serial = float(text.replace(",", "."))
        if 20000.0 <= serial <= 80000.0:
            base = datetime(1899, 12, 30)
            return base + timedelta(days=serial)
    except ValueError:
        pass

    # Strip trailing Z or timezone offset like +03:00 for local wall-clock comparison
    iso_candidate = text
    if iso_candidate.endswith("Z"):
        iso_candidate = iso_candidate[:-1]
    tz_match = re.match(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?)[+-]\d{2}:?\d{2}$", iso_candidate)
    if tz_match:
        iso_candidate = tz_match.group(1)

    formats = (
        "%d.%m.%Y %H:%M:%S",
        "%d.%m.%Y %H:%M",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%dT%H:%M",
        "%d/%m/%Y %H:%M:%S",
        "%d/%m/%Y %H:%M",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S.%f",
    )
    for fmt in formats:
        try:
            return datetime.strptime(iso_candidate, fmt)
        except ValueError:
            continue
    return None


def parse_duration(raw: str, *, from_xlsx: bool = False) -> int:
    text = raw.strip().lower()
    if not text or text in ("-", "none", "null", "n/a"):
        return 0
    if ":" in text:
        parts = text.split(":")
        try:
            if len(parts) == 3:
                return int(parts[0]) * 3600 + int(parts[1]) * 60 + int(float(parts[2].replace(",", ".")))
            if len(parts) == 2:
                return int(parts[0]) * 60 + int(float(parts[1].replace(",", ".")))
        except ValueError:
            return 0
    unit_matches = list(UNIT_DURATION_RE.finditer(text))
    if unit_matches:
        total_sec = 0.0
        for m in unit_matches:
            val = float(m.group(1).replace(",", "."))
            unit = m.group(2).rstrip(".").lower()
            if unit.startswith(("час", "ч", "h")):
                total_sec += val * 3600.0
            elif unit.startswith(("мин", "м", "m")):
                total_sec += val * 60.0
            else:
                total_sec += val
        return int(round(total_sec))
    num_match = re.search(r"(\d+(?:[.,]\d+)?)", text)
    if num_match:
        token = num_match.group(1)
        val = float(token.replace(",", "."))
        # Handle Excel fractional day duration (0 < val < 1):
        # for .xlsx cells convert cleanly regardless of trailing zero trimming (0.01, 0.025);
        # for CSV/text convert when >=4 fractional digits look like raw Excel serial time.
        if 0.0 < val < 1.0 and ("." in token or "," in token):
            frac = token.replace(",", ".").split(".", 1)[1]
            if from_xlsx or len(frac) >= 4:
                return int(round(val * 86400))
        return int(round(val))
    return 0


def parse_direction(raw: str) -> str:
    norm = raw.strip().lower()
    if norm in INTERNAL_TOKENS or norm.startswith("внутр") or norm.startswith("internal"):
        return "internal"
    if (
        norm in INBOUND_TOKENS
        or norm.startswith("вход")
        or norm.startswith("in")
        or "обратн" in norm
        or "callback" in norm
    ):
        return "in"
    if norm in OUTBOUND_TOKENS or norm.startswith("исход") or norm.startswith("out"):
        return "out"
    return "in"


def parse_status(raw: str, duration_sec: int) -> str:
    norm = raw.strip().lower()
    if norm in MISSED_TOKENS or "пропущ" in norm or "не отвеч" in norm or "неотвеч" in norm or "miss" in norm or "no answer" in norm:
        return "missed"
    if norm in ANSWERED_TOKENS or "принят" in norm or "отвеч" in norm or "успеш" in norm or "answer" in norm:
        return "answered"
    return "answered" if duration_sec > 0 else "missed"


def parse_work_hours(spec: str) -> tuple[time, time]:
    m = WORK_HOURS_RE.match(spec.strip())
    if not m:
        raise ValueError(f"Invalid --work-hours '{spec}'. Expected HH:MM-HH:MM (e.g. 09:00-19:00).")
    h1, m1, h2, m2 = (int(g) for g in m.groups())
    try:
        start_t = time(h1, m1)
        end_t = time(h2, m2)
    except ValueError as exc:
        raise ValueError(f"Invalid time in --work-hours '{spec}': {exc}") from exc
    if end_t <= start_t:
        raise ValueError(f"Invalid --work-hours '{spec}': end time must be after start time.")
    return start_t, end_t


def parse_work_days(spec: str) -> frozenset[int]:
    """Parse ISO weekday spec (1=Mon..7=Sun, e.g. '1-5' or '1-5,7') into Python weekday indices (0..6)."""
    cleaned = spec.strip()
    if not cleaned:
        raise ValueError("Invalid --work-days: empty value. Expected e.g. '1-5' or '1-6'.")
    days: set[int] = set()
    for part in cleaned.split(","):
        token = part.strip()
        if not token:
            continue
        if "-" in token:
            bounds = token.split("-")
            if len(bounds) != 2 or not bounds[0].isdigit() or not bounds[1].isdigit():
                raise ValueError(f"Invalid --work-days range '{token}'. Expected 1-5 (1=Mon..7=Sun).")
            d1, d2 = int(bounds[0]), int(bounds[1])
            if not (1 <= d1 <= 7 and 1 <= d2 <= 7 and d1 <= d2):
                raise ValueError(f"Invalid --work-days range '{token}'. Must satisfy 1 <= start <= end <= 7.")
            for d in range(d1, d2 + 1):
                days.add(d - 1)
        else:
            if not token.isdigit():
                raise ValueError(f"Invalid --work-days value '{token}'. Expected digits 1..7.")
            d = int(token)
            if not (1 <= d <= 7):
                raise ValueError(f"Invalid --work-days value '{token}'. Must be between 1 and 7.")
            days.add(d - 1)
    if not days:
        raise ValueError(f"Invalid --work-days '{spec}': no valid days parsed.")
    return frozenset(days)


def calculate_work_seconds(
    t_start: datetime,
    t_end: datetime,
    work_start: time,
    work_end: time,
    work_days: frozenset[int] | set[int] | None = None,
) -> int:
    """Compute exact seconds between t_start and t_end strictly inside daily [work_start, work_end] on work_days.

    Off-hours and weekend missed calls automatically start their SLA timer at the next work-window opening.
    """
    if t_end <= t_start:
        return 0

    active_days = DEFAULT_WORK_DAYS if work_days is None else work_days
    daily_work_sec = int(
        (datetime.combine(date(2000, 1, 1), work_end) - datetime.combine(date(2000, 1, 1), work_start)).total_seconds()
    )
    start_day = t_start.date()
    end_day = t_end.date()

    def _day_overlap(day: date) -> int:
        if day.weekday() not in active_days:
            return 0
        win_start = datetime.combine(day, work_start)
        win_end = datetime.combine(day, work_end)
        seg_start = max(t_start, win_start)
        seg_end = min(t_end, win_end)
        if seg_end > seg_start:
            return int((seg_end - seg_start).total_seconds())
        return 0

    if start_day == end_day:
        return _day_overlap(start_day)

    total = _day_overlap(start_day) + _day_overlap(end_day)
    full_between_days = (end_day - start_day).days - 1
    if full_between_days > 0:
        full_weeks, rem_days = divmod(full_between_days, 7)
        total += full_weeks * len(active_days) * daily_work_sec
        cur = start_day + timedelta(days=1 + full_weeks * 7)
        for _ in range(rem_days):
            if cur.weekday() in active_days:
                total += daily_work_sec
            cur += timedelta(days=1)
    return total


def parse_calls(
    rows: list[list[str]],
    parse_stats: dict[str, Any] | None = None,
    *,
    from_xlsx: bool = False,
) -> list[CallRecord]:
    if len(rows) < 2:
        raise ValueError("CDR file must contain a header row and at least one call row.")

    # Locate header row (scan up to HEADER_SCAN_LIMIT preamble rows)
    header_idx = 0
    mapping: dict[str, int] = {}
    for idx in range(min(HEADER_SCAN_LIMIT, len(rows))):
        candidate = map_headers(rows[idx])
        if "timestamp" in candidate and ("phone" in candidate or "caller" in candidate or "callee" in candidate):
            header_idx = idx
            mapping = candidate
            break

    if "timestamp" not in mapping or not ("phone" in mapping or "caller" in mapping or "callee" in mapping):
        raise ValueError(
            "Required CDR columns not found (need at least timestamp/date and phone/caller/callee number). "
            f"Detected headers: {rows[0]}"
        )

    skipped_internal = 0
    sci_notation_samples: list[str] = []
    sci_notation_count = 0

    calls: list[CallRecord] = []
    for r_idx, row in enumerate(rows[header_idx + 1 :], start=header_idx + 2):
        def _get(field: str) -> str:
            c_idx = mapping.get(field)
            if c_idx is None or c_idx >= len(row):
                return ""
            return row[c_idx].strip()

        ts = parse_timestamp(_get("timestamp"), _get("time_only"))
        if ts is None:
            continue

        raw_dir = _get("direction")
        if "direction" in mapping and raw_dir:
            direction = parse_direction(raw_dir)
        elif "caller" in mapping and "callee" in mapping:
            # Infer direction when two-column CDR has no explicit direction column
            raw_caller_i = _get("caller")
            raw_callee_i = _get("callee")
            if is_internal_extension(raw_caller_i) and not is_internal_extension(raw_callee_i):
                direction = "out"
            else:
                direction = "in"
        else:
            direction = "in"

        if direction == "internal":
            skipped_internal += 1
            continue

        # Pick client phone: prefer explicit single phone column ("Внешний номер", "Телефон клиента", "phone"),
        # otherwise use two-column CDR logic (in -> caller, out -> callee; for Bitrix24 callback pick external number).
        if "phone" in mapping:
            raw_phone = _get("phone")
        elif "caller" in mapping and "callee" in mapping:
            raw_caller = _get("caller")
            raw_callee = _get("callee")
            if is_internal_extension(raw_caller) and is_internal_extension(raw_callee):
                skipped_internal += 1
                continue
            is_callback_dir = "обратн" in raw_dir.lower() or "callback" in raw_dir.lower() or raw_dir.strip() == "4"
            if is_callback_dir:
                raw_phone = raw_callee if is_internal_extension(raw_caller) else raw_caller
            elif direction == "out":
                raw_phone = raw_callee
            else:
                raw_phone = raw_caller
        elif "caller" in mapping:
            raw_phone = _get("caller")
        else:
            raw_phone = _get("callee")

        if not raw_phone:
            continue

        if is_scientific_notation_phone(raw_phone):
            sci_notation_count += 1
            if len(sci_notation_samples) < 5:
                sci_notation_samples.append(raw_phone)
            continue

        if is_internal_extension(raw_phone):
            skipped_internal += 1
            continue

        phone = normalize_phone(raw_phone)
        if not phone:
            continue

        # Prefer talk duration (Время разговора / billsec) over total ring+talk duration
        if "talk_duration" in mapping:
            duration_sec = parse_duration(_get("talk_duration"), from_xlsx=from_xlsx)
        elif "duration" in mapping:
            duration_sec = parse_duration(_get("duration"), from_xlsx=from_xlsx)
        else:
            duration_sec = 0

        status = parse_status(_get("status"), duration_sec) if "status" in mapping else (
            "answered" if duration_sec > 0 else "missed"
        )
        manager = _get("manager")
        trunk = _get("trunk")

        calls.append(
            CallRecord(
                row_index=r_idx,
                timestamp=ts,
                phone=phone,
                direction=direction,
                status=status,
                duration_sec=duration_sec,
                manager=manager,
                trunk=trunk,
            )
        )

    if parse_stats is not None:
        parse_stats["skipped_internal_calls"] = skipped_internal
        parse_stats["corrupted_sci_notation_phones"] = sci_notation_count
        parse_stats["corrupted_sci_notation_samples"] = sci_notation_samples

    if not calls:
        if sci_notation_count > 0:
            raise ValueError(
                f"No valid call records parsed: {sci_notation_count} phone values are corrupted by Excel "
                f"scientific notation (e.g. {', '.join(sci_notation_samples)}). Re-export with text phone format."
            )
        raise ValueError("No valid call records could be parsed from CDR file.")
    return calls


def audit_calls(
    calls: list[CallRecord],
    *,
    sla_minutes: int,
    work_start: time,
    work_end: time,
    avg_check: Decimal,
    conv_rate: Decimal,
    no_mask: bool,
    work_days: frozenset[int] | set[int] | None = None,
    work_days_spec: str = "1-5",
    parse_stats: dict[str, Any] | None = None,
) -> dict[str, Any]:
    active_work_days = DEFAULT_WORK_DAYS if work_days is None else work_days
    findings: list[Finding] = []
    sla_seconds = sla_minutes * 60
    per_client_loss = quantize_two(avg_check * conv_rate)

    total_calls = len(calls)
    inbound_calls = [c for c in calls if c.direction == "in"]
    outbound_calls = [c for c in calls if c.direction == "out"]
    missed_inbound_calls = [c for c in inbound_calls if c.status == "missed"]

    by_phone: dict[str, list[CallRecord]] = defaultdict(list)
    for call in calls:
        by_phone[call.phone].append(call)

    total_missed_episodes = 0
    recovered_episodes = 0
    within_sla_episodes = 0
    sla_breach_episodes = 0
    fake_callback_episodes = 0
    frustrated_episodes = 0
    unrecovered_unique_phones: set[str] = set()
    unrecovered_records: dict[str, CallRecord] = {}

    for phone in sorted(by_phone.keys()):
        chain = sorted(by_phone[phone], key=lambda c: (c.timestamp, c.row_index))
        display_phone = mask_phone(phone, no_mask=no_mask)

        active_first_missed: CallRecord | None = None
        consecutive_missed = 0
        short_outbound_attempts: list[CallRecord] = []

        for call in chain:
            if call.direction == "in" and call.status == "missed":
                if active_first_missed is None:
                    active_first_missed = call
                    consecutive_missed = 1
                    short_outbound_attempts = []
                    total_missed_episodes += 1
                else:
                    consecutive_missed += 1
                continue

            if active_first_missed is None:
                continue

            if call.direction == "out":
                if call.status == "answered" and call.duration_sec >= RECOVERY_MIN_DURATION_SEC:
                    # Recovered by outbound callback
                    recovered_episodes += 1
                    work_sec = calculate_work_seconds(
                        active_first_missed.timestamp, call.timestamp, work_start, work_end, active_work_days
                    )
                    work_min = quantize_two(Decimal(work_sec) / SIXTY)
                    if work_sec > sla_seconds:
                        sla_breach_episodes += 1
                        findings.append(
                            Finding(
                                rule_id="CALL002",
                                severity="high",
                                title="Нарушение SLA перезвона в рабочие часы",
                                phone=display_phone,
                                timestamp=active_first_missed.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                                manager=call.manager or active_first_missed.manager,
                                trunk=active_first_missed.trunk or call.trunk,
                                metric_value=f"{work_min} мин (SLA {sla_minutes} мин)",
                                details=(
                                    f"Пропущенный {active_first_missed.timestamp.strftime('%Y-%m-%d %H:%M:%S')}, "
                                    f"перезвон {call.timestamp.strftime('%Y-%m-%d %H:%M:%S')} ({call.duration_sec} сек). "
                                    f"Ожидание в рабочее время: {work_min} мин > SLA {sla_minutes} мин."
                                ),
                                recommendation=(
                                    "Настройте автозадачу и эскалацию руководителю в Битрикс24 "
                                    f"при отсутствии перезвона в течение {sla_minutes} мин."
                                ),
                            )
                        )
                    else:
                        within_sla_episodes += 1

                    if consecutive_missed >= 3:
                        frustrated_episodes += 1
                        findings.append(
                            Finding(
                                rule_id="CALL004",
                                severity="medium",
                                title="Раздражённый повторный клиент (>=3 пропущенных подряд)",
                                phone=display_phone,
                                timestamp=active_first_missed.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                                manager=active_first_missed.manager or call.manager,
                                trunk=active_first_missed.trunk,
                                metric_value=f"{consecutive_missed} пропущенных подряд",
                                details=(
                                    f"Клиент совершил {consecutive_missed} пропущенных входящих подряд "
                                    f"с {active_first_missed.timestamp.strftime('%Y-%m-%d %H:%M:%S')} до ответа."
                                ),
                                recommendation=(
                                    "Проверьте длину очереди, резервную переадресацию и автоответчик "
                                    "для повторных звонков в Битрикс24."
                                ),
                            )
                        )
                    active_first_missed = None
                    consecutive_missed = 0
                    short_outbound_attempts = []
                elif call.status == "answered" and 0 < call.duration_sec < RECOVERY_MIN_DURATION_SEC:
                    short_outbound_attempts.append(call)
                continue

            if call.direction == "in" and call.status == "answered" and call.duration_sec >= RECOVERY_MIN_DURATION_SEC:
                # Recovered by client's own subsequent answered inbound call
                recovered_episodes += 1
                work_sec = calculate_work_seconds(
                    active_first_missed.timestamp, call.timestamp, work_start, work_end, active_work_days
                )
                work_min = quantize_two(Decimal(work_sec) / SIXTY)
                if work_sec > sla_seconds:
                    sla_breach_episodes += 1
                    findings.append(
                        Finding(
                            rule_id="CALL002",
                            severity="high",
                            title="Нарушение SLA перезвона в рабочие часы",
                            phone=display_phone,
                            timestamp=active_first_missed.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                            manager=call.manager or active_first_missed.manager,
                            trunk=active_first_missed.trunk or call.trunk,
                            metric_value=f"{work_min} мин (SLA {sla_minutes} мин)",
                            details=(
                                f"Пропущенный {active_first_missed.timestamp.strftime('%Y-%m-%d %H:%M:%S')}, "
                                f"клиент дозвонился сам {call.timestamp.strftime('%Y-%m-%d %H:%M:%S')} ({call.duration_sec} сек). "
                                f"Ожидание в рабочее время: {work_min} мин > SLA {sla_minutes} мин."
                            ),
                            recommendation=(
                                "Настройте немедленный обратный звонок по пропущенным, чтобы клиенту "
                                "не приходилось перезванивать самостоятельно."
                            ),
                        )
                    )
                else:
                    within_sla_episodes += 1

                if consecutive_missed >= 3:
                    frustrated_episodes += 1
                    findings.append(
                        Finding(
                            rule_id="CALL004",
                            severity="medium",
                            title="Раздражённый повторный клиент (>=3 пропущенных подряд)",
                            phone=display_phone,
                            timestamp=active_first_missed.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                            manager=active_first_missed.manager or call.manager,
                            trunk=active_first_missed.trunk,
                            metric_value=f"{consecutive_missed} пропущенных подряд",
                            details=(
                                f"Клиент совершил {consecutive_missed} пропущенных входящих подряд "
                                f"с {active_first_missed.timestamp.strftime('%Y-%m-%d %H:%M:%S')} до ответа."
                            ),
                            recommendation=(
                                "Проверьте длину очереди, резервную переадресацию и автоответчик "
                                "для повторных звонков в Битрикс24."
                            ),
                        )
                    )
                active_first_missed = None
                consecutive_missed = 0
                short_outbound_attempts = []

        # Still open at end of log -> unrecovered client
        if active_first_missed is not None:
            unrecovered_unique_phones.add(phone)
            unrecovered_records[phone] = active_first_missed

            if short_outbound_attempts:
                fake_callback_episodes += 1
                attempt = short_outbound_attempts[0]
                findings.append(
                    Finding(
                        rule_id="CALL003",
                        severity="high",
                        title="Фиктивный/короткий перезвон (<10 сек), клиент остался необслуженным",
                        phone=display_phone,
                        timestamp=attempt.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                        manager=attempt.manager or active_first_missed.manager,
                        trunk=attempt.trunk or active_first_missed.trunk,
                        metric_value=f"{attempt.duration_sec} сек ({len(short_outbound_attempts)} попыт.)",
                        details=(
                            f"После пропущенного {active_first_missed.timestamp.strftime('%Y-%m-%d %H:%M:%S')} "
                            f"зафиксирована исходящая попытка {attempt.duration_sec} сек "
                            f"в {attempt.timestamp.strftime('%Y-%m-%d %H:%M:%S')}, "
                            "клиент так и не обслужен."
                        ),
                        recommendation=(
                            "Перезвоните клиенту повторно и настройте в CRM контроль минимальной "
                            "длительности разговора >=10 сек для закрытия пропущенного."
                        ),
                    )
                )

            if consecutive_missed >= 3:
                frustrated_episodes += 1
                findings.append(
                    Finding(
                        rule_id="CALL004",
                        severity="medium",
                        title="Раздражённый повторный клиент (>=3 пропущенных подряд)",
                        phone=display_phone,
                        timestamp=active_first_missed.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                        manager=active_first_missed.manager,
                        trunk=active_first_missed.trunk,
                        metric_value=f"{consecutive_missed} пропущенных подряд",
                        details=(
                            f"Клиент совершил {consecutive_missed} пропущенных входящих подряд "
                            f"с {active_first_missed.timestamp.strftime('%Y-%m-%d %H:%M:%S')} и так и не дозвонился."
                        ),
                        recommendation=(
                            "Срочно свяжитесь с клиентом и проверьте переадресацию при занятости линии."
                        ),
                    )
                )

    # Emit CALL001 per unrecovered unique client
    for phone in sorted(unrecovered_unique_phones):
        rec = unrecovered_records[phone]
        display_phone = mask_phone(phone, no_mask=no_mask)
        findings.append(
            Finding(
                rule_id="CALL001",
                severity="critical",
                title="Невозвращённый пропущенный клиент",
                phone=display_phone,
                timestamp=rec.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                manager=rec.manager,
                trunk=rec.trunk,
                metric_value=f"{per_client_loss} руб. риска",
                details=(
                    f"Входящий пропущен {rec.timestamp.strftime('%Y-%m-%d %H:%M:%S')}, "
                    "успешного перезвона или повторного ответа >=10 сек в выгрузке нет. "
                    f"Оценка упущенной выручки на клиента: {per_client_loss} руб."
                ),
                recommendation=(
                    "Немедленно поставьте задачу на перезвон в Битрикс24 и проверьте "
                    "правило автоматического создания лида по пропущенному звонку."
                ),
            )
        )

    # CALL005: Manager / SIP trunk / Peak-hour bottlenecks
    def _check_bottlenecks(dim_label: str, key_fn: Any) -> list[dict[str, Any]]:
        totals: dict[str, int] = defaultdict(int)
        missed: dict[str, int] = defaultdict(int)
        for call in inbound_calls:
            key = key_fn(call)
            if not key:
                continue
            totals[key] += 1
            if call.status == "missed":
                missed[key] += 1

        results: list[dict[str, Any]] = []
        for bucket in sorted(totals.keys()):
            tot = totals[bucket]
            mis = missed[bucket]
            rate = quantize_two((Decimal(mis) * HUNDRED) / Decimal(tot)) if tot > 0 else Decimal("0.00")
            results.append(
                {
                    "dimension": dim_label,
                    "bucket": bucket,
                    "inbound_total": tot,
                    "inbound_missed": mis,
                    "missed_rate_pct": str(rate),
                }
            )
            if tot >= BOTTLENECK_MIN_INBOUND and rate >= BOTTLENECK_MIN_MISSED_PCT:
                findings.append(
                    Finding(
                        rule_id="CALL005",
                        severity="medium",
                        title=f"Узкое место ({dim_label}): высокая доля пропущенных",
                        phone="-",
                        timestamp=bucket if dim_label == "peak_hour" else "-",
                        manager=bucket if dim_label == "manager" else "",
                        trunk=bucket if dim_label == "trunk" else "",
                        metric_value=f"{rate}% ({mis}/{tot})",
                        details=(
                            f"Срез '{dim_label}' = '{bucket}': пропущено {mis} из {tot} входящих "
                            f"({rate}% >= порога {BOTTLENECK_MIN_MISSED_PCT}% при >= {BOTTLENECK_MIN_INBOUND} звонках)."
                        ),
                        recommendation=(
                            "Перераспределите очередь звонков, добавьте резервного сотрудника "
                            "или проверьте настройки маршрутизации SIP-линии."
                        ),
                    )
                )
        return results

    manager_stats = _check_bottlenecks("manager", lambda c: c.manager)
    trunk_stats = _check_bottlenecks("trunk", lambda c: c.trunk)
    hour_stats = _check_bottlenecks("peak_hour", lambda c: f"{c.timestamp.hour:02d}:00-{c.timestamp.hour:02d}:59")

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.rule_id, f.timestamp, f.phone))

    inbound_count = len(inbound_calls)
    missed_inbound_count = len(missed_inbound_calls)
    missed_rate_pct = (
        quantize_two((Decimal(missed_inbound_count) * HUNDRED) / Decimal(inbound_count))
        if inbound_count > 0
        else Decimal("0.00")
    )
    recovery_rate_pct = (
        quantize_two((Decimal(recovered_episodes) * HUNDRED) / Decimal(total_missed_episodes))
        if total_missed_episodes > 0
        else Decimal("100.00")
    )
    sla_compliance_rate_pct = (
        quantize_two((Decimal(within_sla_episodes) * HUNDRED) / Decimal(recovered_episodes))
        if recovered_episodes > 0
        else Decimal("100.00")
    )
    unrecovered_unique_count = len(unrecovered_unique_phones)
    estimated_lost_revenue_rub = quantize_two(Decimal(unrecovered_unique_count) * avg_check * conv_rate)

    severity_counts = {"critical": 0, "high": 0, "medium": 0}
    rule_counts: dict[str, int] = defaultdict(int)
    for f in findings:
        if f.severity in severity_counts:
            severity_counts[f.severity] += 1
        rule_counts[f.rule_id] += 1

    stats = parse_stats or {}
    sci_count = int(stats.get("corrupted_sci_notation_phones", 0))
    sci_samples = list(stats.get("corrupted_sci_notation_samples", []))
    skipped_internal = int(stats.get("skipped_internal_calls", 0))
    data_quality_warnings: list[str] = []
    if sci_count > 0:
        data_quality_warnings.append(
            f"Обнаружено {sci_count} строк с телефонами в экспоненциальной нотации Excel "
            f"(например: {', '.join(sci_samples)}). Переэкспортируйте CDR с текстовым форматом номеров."
        )

    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "config": {
            "sla_minutes": sla_minutes,
            "work_hours": f"{work_start.strftime('%H:%M')}-{work_end.strftime('%H:%M')}",
            "work_days": work_days_spec,
            "avg_check_rub": str(quantize_two(avg_check)),
            "conv_rate": str(conv_rate),
            "phone_masking": not no_mask,
        },
        "data_quality": {
            "skipped_internal_calls": skipped_internal,
            "corrupted_sci_notation_phones": sci_count,
            "corrupted_sci_notation_samples": sci_samples,
            "warnings": data_quality_warnings,
        },
        "summary": {
            "total_calls": total_calls,
            "inbound_calls": inbound_count,
            "outbound_calls": len(outbound_calls),
            "missed_inbound_calls": missed_inbound_count,
            "missed_rate_pct": str(missed_rate_pct),
            "missed_episodes_total": total_missed_episodes,
            "recovered_episodes": recovered_episodes,
            "recovery_rate_pct": str(recovery_rate_pct),
            "within_sla_episodes": within_sla_episodes,
            "sla_breach_episodes": sla_breach_episodes,
            "sla_compliance_rate_pct": str(sla_compliance_rate_pct),
            "fake_callback_episodes": fake_callback_episodes,
            "frustrated_episodes": frustrated_episodes,
            "unrecovered_unique_clients": unrecovered_unique_count,
            "estimated_lost_revenue_rub": str(estimated_lost_revenue_rub),
            "findings_total": len(findings),
            "severity_counts": severity_counts,
            "rule_counts": dict(sorted(rule_counts.items())),
        },
        "breakdowns": {
            "managers": manager_stats,
            "trunks": trunk_stats,
            "peak_hours": hour_stats,
        },
        "findings": [asdict(f) for f in findings],
    }


def write_outputs(report: dict[str, Any], out_dir: Path, source_file: str, encoding_info: str) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    report["source"] = {"file": source_file, "format_encoding": encoding_info}

    # 1. JSON
    json_path = out_dir / "b24_calls_audit.json"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # 2. CSV (with formula injection protection)
    csv_path = out_dir / "b24_calls_audit.csv"
    fieldnames = [
        "rule_id",
        "severity",
        "title",
        "phone",
        "timestamp",
        "manager",
        "trunk",
        "metric_value",
        "details",
        "recommendation",
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for item in report["findings"]:
            safe_row = {k: sanitize_csv_cell(item.get(k, "")) for k in fieldnames}
            writer.writerow(safe_row)

    # 3. Markdown
    s = report["summary"]
    cfg = report["config"]
    md_lines = [
        "# Аудит пропущенных звонков и SLA перезвона (Битрикс24 / ВАТС)",
        "",
        f"- **Источник:** `{source_file}` (`{encoding_info}`)",
        f"- **Параметры:** SLA `{cfg['sla_minutes']} мин`, рабочие часы `{cfg['work_hours']}` (дни `{cfg.get('work_days', '1-5')}`), "
        f"средний чек `{cfg['avg_check_rub']} руб.`, конверсия `{cfg['conv_rate']}`, "
        f"маскирование телефонов (152-ФЗ): `{'вкл' if cfg['phone_masking'] else 'выкл'}`",
        "",
    ]
    dq = report.get("data_quality") or {}
    if dq.get("warnings"):
        md_lines.append("## Предупреждения о качестве данных CDR")
        md_lines.append("")
        for warn in dq["warnings"]:
            md_lines.append(f"- {warn}")
        md_lines.append("")
    md_lines.extend(
        [
            "## Сводные метрики",
        "",
        "| Показатель | Значение |",
        "| --- | --- |",
        f"| Всего звонков в выгрузке | {s['total_calls']} |",
        f"| Входящих / Исходящих | {s['inbound_calls']} / {s['outbound_calls']} |",
        f"| Пропущенных входящих | {s['missed_inbound_calls']} ({s['missed_rate_pct']}%) |",
        f"| Эпизодов пропущенных / Возвращено | {s['missed_episodes_total']} / {s['recovered_episodes']} ({s['recovery_rate_pct']}%) |",
        f"| Соблюдение SLA среди возвращённых | {s['within_sla_episodes']} из {s['recovered_episodes']} ({s['sla_compliance_rate_pct']}%) |",
        f"| Невозвращённых уникальных клиентов (`CALL001`) | **{s['unrecovered_unique_clients']}** |",
        f"| Оценка упущенной выручки (`Decimal`) | **{s['estimated_lost_revenue_rub']} руб.** |",
        f"| Находки: critical / high / medium | {s['severity_counts']['critical']} / {s['severity_counts']['high']} / {s['severity_counts']['medium']} |",
        "",
        "## Выявленные проблемы",
        "",
        ]
    )
    if not report["findings"]:
        md_lines.append("Нарушений по правилам `CALL001`..`CALL005` не обнаружено.")
        md_lines.append("")
    else:
        md_lines.extend(
            [
                "| Правило | Критичность | Клиент | Время | Менеджер / Линия | Показатель | Описание |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for f in report["findings"]:
            who = " / ".join(p for p in (f["manager"], f["trunk"]) if p) or "-"
            details_esc = f["details"].replace("|", "/")
            md_lines.append(
                f"| `{f['rule_id']}` | `{f['severity']}` | `{f['phone']}` | {f['timestamp']} | {who} | {f['metric_value']} | {details_esc} |"
            )
        md_lines.append("")

    md_path = out_dir / "b24_calls_audit.md"
    md_path.write_text("\n".join(md_lines), encoding="utf-8")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="audit_b24_calls.py",
        description="Детерминированный аудит пропущенных звонков и SLA перезвона в телефонии Битрикс24 / ВАТС.",
    )
    parser.add_argument("--input", required=True, type=Path, help="Путь к CDR (.csv, .tsv, .xlsx, HTML .xls)")
    parser.add_argument("--sla-minutes", type=int, default=15, help="Целевой SLA перезвона в рабочих минутах (по умолчанию: 15)")
    parser.add_argument("--work-hours", type=str, default="09:00-19:00", help="Рабочие часы HH:MM-HH:MM (по умолчанию: 09:00-19:00)")
    parser.add_argument("--work-days", type=str, default="1-5", help="Рабочие дни недели 1=Пн..7=Вс (по умолчанию: 1-5, без сб и вс)")
    parser.add_argument("--avg-check", type=str, default="15000", help="Средний чек в рублях, Decimal (по умолчанию: 15000)")
    parser.add_argument("--conv-rate", type=str, default="0.15", help="Конверсия звонка в сделку 0..1, Decimal (по умолчанию: 0.15)")
    parser.add_argument("--no-mask", action="store_true", help="Отключить маскирование номеров (+7916***4567) в отчётах")
    parser.add_argument("--out-dir", type=Path, default=Path("b24_calls_audit_output"), help="Каталог для отчётов")
    parser.add_argument("--strict", action="store_true", help="Вернуть код выхода 2 при наличии critical или high находок")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 1 if exc.code != 0 else 0

    if args.sla_minutes < 1:
        print("Error: --sla-minutes must be >= 1.", file=sys.stderr)
        return 1

    try:
        work_start, work_end = parse_work_hours(args.work_hours)
        work_days = parse_work_days(args.work_days)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    try:
        avg_check = Decimal(args.avg_check.replace(",", "."))
        conv_rate = Decimal(args.conv_rate.replace(",", "."))
    except InvalidOperation as exc:
        print(f"Error: invalid decimal argument: {exc}", file=sys.stderr)
        return 1

    if avg_check < Decimal("0"):
        print("Error: --avg-check must be >= 0.", file=sys.stderr)
        return 1
    if conv_rate < Decimal("0") or conv_rate > Decimal("1"):
        print("Error: --conv-rate must be between 0 and 1.", file=sys.stderr)
        return 1

    input_path: Path = args.input
    if not input_path.exists() or not input_path.is_file():
        print(f"Error: input file not found: {input_path}", file=sys.stderr)
        return 1

    parse_stats: dict[str, Any] = {}
    try:
        rows, encoding_info = load_table(input_path)
        calls = parse_calls(rows, parse_stats=parse_stats, from_xlsx=(encoding_info == "xlsx-xml"))
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    report = audit_calls(
        calls,
        sla_minutes=args.sla_minutes,
        work_start=work_start,
        work_end=work_end,
        avg_check=avg_check,
        conv_rate=conv_rate,
        no_mask=args.no_mask,
        work_days=work_days,
        work_days_spec=args.work_days,
        parse_stats=parse_stats,
    )
    write_outputs(report, args.out_dir, input_path.name, encoding_info)

    s = report["summary"]
    print(
        json.dumps(
            {
                "status": "ok",
                "out_dir": str(args.out_dir),
                "unrecovered_unique_clients": s["unrecovered_unique_clients"],
                "estimated_lost_revenue_rub": s["estimated_lost_revenue_rub"],
                "findings_total": s["findings_total"],
                "severity_counts": s["severity_counts"],
            },
            ensure_ascii=False,
        )
    )

    if args.strict and (s["severity_counts"]["critical"] > 0 or s["severity_counts"]["high"] > 0):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
