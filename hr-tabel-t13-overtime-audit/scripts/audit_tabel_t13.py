#!/usr/bin/env python3
"""Deterministic HR timesheet (Form T-13 / SKUD / 1C:ZUP) overtime and TK RF audit.

Python 3.10+ stdlib only. Uses decimal.Decimal (ROUND_HALF_UP) for all hours,
multipliers (1.5x, 2.0x), night surcharges (+20%), and ruble pay checks.
"""

from __future__ import annotations

import argparse
import calendar
import csv
import io
import json
import re
import sys
import zipfile
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any
import xml.etree.ElementTree as ET


ZERO = Decimal("0")
TWO = Decimal("2")
FOUR = Decimal("4")
TWENTY_FOUR = Decimal("24")
HUNDRED = Decimal("100")
ONE_TWENTY = Decimal("120")
MULT_15 = Decimal("1.5")
MULT_20 = Decimal("2.0")
NIGHT_SURCHARGE_RATE = Decimal("0.20")
PENNY = Decimal("0.01")
HOUR_Q = Decimal("0.01")

WORK_CODES = {"Я", "С", "Н", "РВ"}
ABSENCE_COLLISION_CODES = {"Б", "ОТ", "ОД", "ДО", "Р", "ОЖ", "ПР", "НН", "К"}
REST_CODES = {"В", "ОВ"}

# Numeric T-13 code equivalents (Goskomstat Decree No. 1)
NUMERIC_CODE_MAP = {
    "01": "Я",
    "1": "Я",
    "02": "Н",
    "2": "Н",
    "03": "РВ",
    "3": "РВ",
    "04": "С",
    "4": "С",
    "06": "К",
    "6": "К",
    "09": "ОТ",
    "9": "ОТ",
    "10": "ОД",
    "14": "Р",
    "15": "ОЖ",
    "16": "ДО",
    "19": "Б",
    "24": "ПР",
    "26": "В",
    "27": "ОВ",
    "30": "НН",
}

COLUMN_ALIASES: dict[str, set[str]] = {
    "employee_id": {
        "табельный номер",
        "табельный №",
        "таб. №",
        "таб №",
        "таб.номер",
        "таб номер",
        "tab_no",
        "tab_number",
        "employee_id",
        "emp_id",
        "id",
    },
    "employee_name": {
        "сотрудник",
        "фио",
        "ф.и.о.",
        "работник",
        "employee",
        "employee_name",
        "name",
        "full_name",
    },
    "work_date": {
        "дата",
        "день",
        "дата смены",
        "date",
        "work_date",
    },
    "code": {
        "код",
        "код явки",
        "код т-13",
        "код табеля",
        "вид времени",
        "code",
        "attendance_code",
        "t13_code",
    },
    "hours": {
        "часы",
        "отработано часов",
        "количество часов",
        "кол-во часов",
        "hours",
        "duration",
    },
    "hourly_rate": {
        "часовая ставка",
        "ставка",
        "тарифная ставка",
        "ставка руб/час",
        "hourly_rate",
        "rate",
    },
    "accrued": {
        "начислено",
        "начислено руб",
        "выплачено",
        "факт начислено",
        "accrued",
        "paid",
        "actual_pay",
    },
    "ytd_overtime": {
        "накоплено сверхурочных с начала года",
        "накоплено сверхурочных",
        "сверхурочные с начала года",
        "ytd_overtime",
        "ytd_overtime_hours",
        "overtime_ytd",
    },
    "protected_category": {
        "категория льготника",
        "льготная категория",
        "категория",
        "статус льготника",
        "protected_category",
        "category",
    },
    "written_consent": {
        "письменное согласие",
        "согласие",
        "согласие на сверхурочные",
        "consent",
        "written_consent",
    },
}

TRUTHY_VALUES = {"да", "yes", "true", "1", "есть", "получено", "подписано", "ok"}
FALSY_VALUES = {"нет", "no", "false", "0", "отсутствует", "не получено", ""}


@dataclass
class TimesheetRow:
    row_number: int
    employee_id: str
    employee_name: str
    work_date: date
    code: str
    hours: Decimal
    hourly_rate: Decimal | None = None
    accrued: Decimal | None = None
    ytd_overtime: Decimal | None = None
    protected_category: str = ""
    written_consent: bool = False


@dataclass
class AuditFinding:
    rule_id: str
    severity: str  # critical, high, medium, low
    employee_id: str
    employee_name: str
    date_or_period: str
    article_tk_rf: str
    title: str
    details: str
    metric_value: str
    threshold: str
    recommendation: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "employee_id": self.employee_id,
            "employee_name": self.employee_name,
            "date_or_period": self.date_or_period,
            "article_tk_rf": self.article_tk_rf,
            "title": self.title,
            "details": self.details,
            "metric_value": self.metric_value,
            "threshold": self.threshold,
            "recommendation": self.recommendation,
        }


@dataclass
class EmployeeSummary:
    employee_id: str
    employee_name: str
    protected_category: str = ""
    written_consent: bool = False
    hours_by_code: dict[str, Decimal] = field(default_factory=lambda: defaultdict(lambda: ZERO))
    baseline_ytd_overtime: Decimal = ZERO
    period_overtime: Decimal = ZERO
    total_ytd_overtime: Decimal = ZERO
    max_consecutive_work_days: int = 0
    hourly_rate: Decimal | None = None
    regular_pay: Decimal = ZERO
    overtime_15_pay: Decimal = ZERO
    overtime_20_pay: Decimal = ZERO
    weekend_pay: Decimal = ZERO
    night_surcharge_pay: Decimal = ZERO
    statutory_total_pay: Decimal = ZERO
    statutory_special_pay: Decimal = ZERO
    expected_compared_pay: Decimal | None = None
    actual_accrued_pay: Decimal | None = None
    underpayment_rub: Decimal = ZERO
    norm_hours_delta: Decimal | None = None


def q_money(value: Decimal) -> Decimal:
    return value.quantize(PENNY, rounding=ROUND_HALF_UP)


def q_hours(value: Decimal) -> Decimal:
    return value.quantize(HOUR_Q, rounding=ROUND_HALF_UP)


def fmt_dec(value: Decimal) -> str:
    return f"{q_money(value):.2f}"


NEGATIVE_NUMBER_RE = re.compile(r"^-\d+(?:[.,]\d+)?$")


def sanitize_csv_cell(value: Any) -> str:
    """Protect spreadsheet consumers from CSV Formula Injection.

    Plain negative numbers such as '-12.50' are valid data and are NOT prefixed.
    """
    text = "" if value is None else str(value)
    if not text:
        return ""
    if NEGATIVE_NUMBER_RE.match(text):
        return text
    stripped = text.lstrip(" ")
    if text[0] in ("=", "+", "-", "@", "\t", "\r") or (
        stripped and stripped[0] in ("=", "+", "-", "@")
    ):
        return "'" + text
    return text


def normalize_header(raw: str) -> str:
    cleaned = raw.strip().lstrip("\ufeff").lower()
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned


def parse_decimal(raw: str | None) -> Decimal | None:
    if raw is None:
        return None
    s = str(raw).strip()
    if not s or s == "-":
        return None
    s = s.replace("\u00a0", "").replace(" ", "").replace(",", ".")
    # Strip trailing currency labels if present
    s = re.sub(r"(руб\.?|р\.?|rub)$", "", s, flags=re.IGNORECASE).strip()
    try:
        return Decimal(s)
    except InvalidOperation as exc:
        raise ValueError(f"Invalid decimal value: {raw!r}") from exc


def parse_date(raw: str | None) -> date:
    if raw is None or not str(raw).strip():
        raise ValueError("Empty date value")
    s = str(raw).strip()
    # Excel serial date (integer or float like 46054 or 46054.0)
    if re.fullmatch(r"\d{5}(\.\d+)?", s):
        serial = int(float(s))
        return date(1899, 12, 30) + timedelta(days=serial)

    for fmt in ("%Y-%m-%d", "%d.%m.%Y", "%d/%m/%Y", "%Y.%m.%d", "%d-%m-%Y"):
        try:
            return datetime.strptime(s, fmt).date()
        except ValueError:
            continue
    # Try ISO datetime prefix
    if len(s) >= 10:
        try:
            return datetime.strptime(s[:10], "%Y-%m-%d").date()
        except ValueError:
            pass
    raise ValueError(f"Unsupported date format: {raw!r}")


def normalize_code(raw: str | None) -> str:
    if raw is None:
        return ""
    s = str(raw).strip().upper()
    if s in NUMERIC_CODE_MAP:
        return NUMERIC_CODE_MAP[s]
    # Normalize common Latin lookalikes to Cyrillic T-13 codes
    latin_map = {
        "C": "С",
        "H": "Н",
        "B": "В",
        "K": "К",
        "PB": "РВ",
        "OB": "ОВ",
        "OT": "ОТ",
    }
    if s in latin_map:
        return latin_map[s]
    return s


def parse_bool_consent(raw: str | None, category_text: str = "") -> bool:
    if raw is not None and str(raw).strip():
        val = str(raw).strip().lower()
        if val in TRUTHY_VALUES:
            return True
        if val in FALSY_VALUES:
            return False
    cat = category_text.lower()
    if "с согласием" in cat or "согласие получено" in cat or "согласие есть" in cat:
        return True
    return False


def _col_letters_to_index(cell_ref: str) -> int:
    letters = "".join(ch for ch in cell_ref if ch.isalpha()).upper()
    idx = 0
    for ch in letters:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return max(idx - 1, 0)


def _extract_si_text(elem: ET.Element) -> str:
    """Extract visible text from an OOXML <si> or <is> element, skipping <rPh> phonetic runs."""
    parts: list[str] = []

    def _walk(node: ET.Element) -> None:
        tag = node.tag.rsplit("}", 1)[-1] if "}" in node.tag else node.tag
        if tag == "rPh":
            return
        if tag == "t" and node.text:
            parts.append(node.text)
        for child in node:
            _walk(child)

    _walk(elem)
    return "".join(parts)


def _parse_xlsx_sheet_rows(sheet_bytes: bytes, shared_strings: list[str]) -> list[list[str]]:
    sheet_root = ET.fromstring(sheet_bytes)
    rows: list[list[str]] = []
    prev_row_num = 0
    for row_elem in sheet_root.iter():
        if not (row_elem.tag.endswith("}row") or row_elem.tag == "row"):
            continue
        r_attr = row_elem.attrib.get("r", "")
        if r_attr.isdigit():
            r_num = int(r_attr)
            if prev_row_num > 0 and 1 < (r_num - prev_row_num) <= 50:
                for _ in range(r_num - prev_row_num - 1):
                    rows.append([])
            prev_row_num = r_num
        else:
            prev_row_num += 1

        row_values: dict[int, str] = {}
        next_col = 0
        for cell in row_elem:
            if not (cell.tag.endswith("}c") or cell.tag == "c"):
                continue
            ref = cell.attrib.get("r", "")
            col_idx = _col_letters_to_index(ref) if ref else next_col
            next_col = col_idx + 1
            cell_type = cell.attrib.get("t", "")
            val = ""
            if cell_type == "inlineStr":
                val = _extract_si_text(cell)
            else:
                v_elem = None
                for child in cell:
                    if child.tag.endswith("}v") or child.tag == "v":
                        v_elem = child
                        break
                raw_val = v_elem.text if (v_elem is not None and v_elem.text is not None) else ""
                if cell_type == "s" and raw_val != "":
                    idx = int(raw_val)
                    val = shared_strings[idx] if 0 <= idx < len(shared_strings) else ""
                elif cell_type == "b":
                    val = "true" if raw_val == "1" else "false"
                else:
                    val = raw_val
            row_values[col_idx] = val
        if row_values:
            max_col = max(row_values.keys())
            rows.append([row_values.get(i, "") for i in range(max_col + 1)])
        else:
            rows.append([])
    return rows


def read_xlsx_all_sheets(path: Path) -> list[tuple[str, list[list[str]]]]:
    """Read all worksheets of an .xlsx workbook in workbook order using Python stdlib only."""
    try:
        zf = zipfile.ZipFile(path, "r")
    except zipfile.BadZipFile as exc:
        raise ValueError(f"Invalid .xlsx archive: {path}") from exc

    with zf:
        names = set(zf.namelist())
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in names:
            ss_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in ss_root.iter():
                if si.tag.endswith("}si") or si.tag == "si":
                    shared_strings.append(_extract_si_text(si))

        sheet_targets: list[tuple[str, str]] = []
        if "xl/workbook.xml" in names and "xl/_rels/workbook.xml.rels" in names:
            wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
            rels_root = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
            rel_map: dict[str, str] = {}
            for rel in rels_root.iter():
                if rel.tag.endswith("}Relationship") or rel.tag == "Relationship":
                    rid = rel.attrib.get("Id")
                    target = rel.attrib.get("Target")
                    if rid and target:
                        rel_map[rid] = target
            for sheet in wb_root.iter():
                if sheet.tag.endswith("}sheet") or sheet.tag == "sheet":
                    s_name = sheet.attrib.get("name", "Sheet")
                    rid = None
                    for k, v in sheet.attrib.items():
                        if k.endswith("}id") or k == "id" or k == "r:id":
                            rid = v
                            break
                    if rid and rid in rel_map:
                        target = rel_map[rid].lstrip("/")
                        if not target.startswith("xl/"):
                            target = "xl/" + target
                        if target in names:
                            sheet_targets.append((s_name, target))

        if not sheet_targets:
            sheet_candidates = sorted(
                n for n in names if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")
            )
            if not sheet_candidates:
                raise ValueError(f"No worksheets found in .xlsx file: {path}")
            sheet_targets = [(Path(sc).stem, sc) for sc in sheet_candidates]

        result: list[tuple[str, list[list[str]]]] = []
        for s_name, s_target in sheet_targets:
            result.append((s_name, _parse_xlsx_sheet_rows(zf.read(s_target), shared_strings)))
        return result


def read_xlsx_rows(path: Path) -> list[list[str]]:
    """Read the first worksheet of an .xlsx workbook using Python stdlib only."""
    sheets = read_xlsx_all_sheets(path)
    return sheets[0][1] if sheets else []


def detect_encoding_and_decode(raw_bytes: bytes) -> tuple[str, str]:
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig", raw_bytes.decode("utf-8-sig")
    try:
        return "utf-8", raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return "cp1251", raw_bytes.decode("cp1251")


def detect_delimiter(text: str, ext: str) -> str:
    if ext == ".tsv":
        return "\t"
    # Scan up to first 30 non-empty lines to handle 1C T-13 preambles where line 1 has no delimiters
    counts = {";": 0, "\t": 0, ",": 0}
    checked = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        for sep in counts:
            counts[sep] += line.count(sep)
        checked += 1
        if checked >= 30:
            break
    best_sep = max(counts, key=lambda k: (counts[k], 2 if k == ";" else (1 if k == "\t" else 0)))
    if counts[best_sep] > 0:
        return best_sep
    return ","


def load_table(path: Path) -> tuple[list[list[str]], str, str]:
    ext = path.suffix.lower()
    if ext == ".xlsx":
        rows = read_xlsx_rows(path)
        return rows, "xlsx", "xlsx"

    raw_bytes = path.read_bytes()
    encoding, text = detect_encoding_and_decode(raw_bytes)
    delimiter = detect_delimiter(text, ext)
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    # Preserve blank rows so Form T-13 4-row employee matrix alignment is never shifted
    rows = list(reader)
    fmt = "tsv" if delimiter == "\t" else "csv"
    return rows, encoding, fmt


def map_headers(header_row: list[str]) -> dict[str, int]:
    mapped: dict[str, int] = {}
    for idx, col in enumerate(header_row):
        norm = normalize_header(col)
        for canonical, aliases in COLUMN_ALIASES.items():
            if norm in aliases and canonical not in mapped:
                mapped[canonical] = idx
                break
    required = {"employee_id", "employee_name", "work_date", "code", "hours"}
    missing = required - set(mapped.keys())
    if missing:
        raise ValueError(
            "Missing required columns in timesheet: "
            + ", ".join(sorted(missing))
            + ". Expected Russian/English T-13 headers: "
            + "Табельный номер, Сотрудник, Дата, Код, Часы."
        )
    return mapped


RU_MONTHS = {
    "январ": 1,
    "феврал": 2,
    "март": 3,
    "апрел": 4,
    "май": 5,
    "мая": 5,
    "июн": 6,
    "июл": 7,
    "август": 8,
    "сентябр": 9,
    "октябр": 10,
    "ноябр": 11,
    "декабр": 12,
}

T13_FOOTER_MARKERS = (
    "итого",
    "всего",
    "ответственное лицо",
    "руководитель структурного",
    "руководитель организации",
    "работник кадровой",
    "должность",
    "расшифровка подписи",
)


def split_code_and_hours(raw_code: str | None, raw_hours: str | None) -> list[tuple[str, Decimal]]:
    """Split single or slash-combined T-13 cells like 'Я/Н' with '8/2' or 'Я/С' with '8/3'."""
    if raw_code is None:
        return []
    code_str = str(raw_code).strip()
    if not code_str or code_str.upper() in {"Х", "X", "-", "\u2013"}:
        return []

    code_parts = [normalize_code(p) for p in code_str.split("/") if p.strip()]
    code_parts = [c for c in code_parts if c and c not in {"Х", "X", "-"}]
    if not code_parts:
        return []

    hours_list: list[Decimal] = []
    if raw_hours is not None and str(raw_hours).strip():
        h_str = str(raw_hours).strip()
        if "/" in h_str:
            for hp in h_str.split("/"):
                val = parse_decimal(hp)
                hours_list.append(ZERO if val is None else val)
        else:
            val = parse_decimal(h_str)
            hours_list.append(ZERO if val is None else val)

    result: list[tuple[str, Decimal]] = []
    for idx, code in enumerate(code_parts):
        hrs = hours_list[idx] if idx < len(hours_list) else ZERO
        if hrs < ZERO:
            raise ValueError(f"Negative hours ({hrs}) are not allowed")
        result.append((code, hrs))
    return result


def _extract_period_from_preamble(
    preamble_rows: list[list[str]],
    period_override: str | None = None,
) -> tuple[int, int]:
    if period_override:
        m = re.fullmatch(r"(\d{4})-(\d{1,2})", period_override.strip())
        if not m:
            raise ValueError(f"Invalid --period format (expected YYYY-MM): {period_override!r}")
        yr, mo = int(m.group(1)), int(m.group(2))
        if not (1 <= mo <= 12):
            raise ValueError(f"Invalid month in --period: {period_override!r}")
        return yr, mo

    candidate_lines: list[tuple[int, str]] = []
    for row in preamble_rows:
        line = " ".join(str(c).strip() for c in row if str(c).strip())
        if not line:
            continue
        low = line.lower()
        if any(skip in low for skip in ("госкомстат", "постановлен", "05.01.2004", "окуд")):
            continue
        priority = 0 if any(k in low for k in ("отчетный период", "период", "за месяц", "табель за")) else 1
        candidate_lines.append((priority, line))

    candidate_lines.sort(key=lambda x: x[0])

    for _, line in candidate_lines:
        # Match DD.MM.YYYY
        for m in re.finditer(r"(\d{2})\.(\d{2})\.(\d{4})", line):
            mo, yr = int(m.group(2)), int(m.group(3))
            if yr >= 2010 and 1 <= mo <= 12:
                return yr, mo
        # Match YYYY-MM-DD
        for m in re.finditer(r"(\d{4})-(\d{2})-(\d{2})", line):
            yr, mo = int(m.group(1)), int(m.group(2))
            if yr >= 2010 and 1 <= mo <= 12:
                return yr, mo
        # Match Russian month name + year (e.g. 'Март 2026' or 'за март 2026 г.')
        low = line.lower()
        for stem, mo in RU_MONTHS.items():
            m = re.search(rf"{stem}[а-я]*\s+(\d{{4}})", low)
            if m:
                yr = int(m.group(1))
                if yr >= 2010:
                    return yr, mo
        # Match Excel numeric serial dates (45000..60000 -> ~2023..2064)
        for m in re.finditer(r"(?<!\d)(\d{5})(?:\.\d+)?(?!\d)", line):
            serial = int(m.group(1))
            if 45000 <= serial <= 60000:
                dt_val = date(1899, 12, 30) + timedelta(days=serial)
                return dt_val.year, dt_val.month

    today = date.today()
    return today.year, today.month


def _extract_day_columns(row: list[str], start_day: int, min_end_day: int, max_end_day: int) -> dict[int, int]:
    """Find sequential integer day numbers (e.g. 1..15 or 16..31) in a header row."""
    expected = start_day
    found: dict[int, int] = {}
    for col_idx, cell in enumerate(row):
        s = str(cell).strip()
        if re.fullmatch(r"\d{1,2}(\.0+)?", s):
            num = int(float(s))
            if num == expected and num <= max_end_day:
                found[num] = col_idx
                expected += 1
    if expected - 1 >= min_end_day:
        return found
    return {}


def _detect_t13_matrix(raw_rows: list[list[str]]) -> dict[str, Any] | None:
    """Detect real 1C Form T-13 horizontal calendar matrix (2-row 1..31 or 4-row 1..15 + 16..31)."""
    scan_limit = min(60, len(raw_rows))
    for r_idx in range(scan_limit):
        row = raw_rows[r_idx]
        day_map_upper = _extract_day_columns(row, start_day=1, min_end_day=15, max_end_day=31)
        if not day_map_upper:
            continue

        # Check if this row is a column-numbering subheader like 1,2,3,4... starting at col 0
        if day_map_upper.get(1) == 0 and day_map_upper.get(2) == 1 and day_map_upper.get(3) == 2:
            # Only treat as day header if it actually goes up to 28+ or has 16..28 below
            if 16 not in day_map_upper:
                has_second_half = False
                for r2 in range(r_idx + 1, min(r_idx + 4, len(raw_rows))):
                    if _extract_day_columns(raw_rows[r2], start_day=16, min_end_day=28, max_end_day=31):
                        has_second_half = True
                        break
                if not has_second_half:
                    continue

        min_day_col = min(day_map_upper.values())
        layout = "2row"
        day_map_lower: dict[int, int] = {}
        header_end_row = r_idx

        if 28 not in day_map_upper:
            # Classic 4-row T-13: look for 16..28/31 in the next 1..3 rows
            for r2 in range(r_idx + 1, min(r_idx + 4, len(raw_rows))):
                second = _extract_day_columns(raw_rows[r2], start_day=16, min_end_day=28, max_end_day=31)
                if second:
                    layout = "4row"
                    day_map_lower = second
                    header_end_row = r2
                    break
            if layout != "4row":
                continue

        # Identify name_col and id_col in header rows above/at header_end_row
        name_col: int | None = None
        id_col: int | None = None
        for hr in range(max(0, r_idx - 5), header_end_row + 1):
            for c_idx, cell in enumerate(raw_rows[hr]):
                if c_idx >= min_day_col:
                    continue
                low = normalize_header(str(cell))
                if not low:
                    continue
                if id_col is None and any(k in low for k in ("табельн", "таб.", "таб №", "tab_no", "employee_id")):
                    id_col = c_idx
                elif name_col is None and any(
                    k in low for k in ("фамил", "фио", "ф.и.о", "сотрудник", "работник", "инициалы", "employee")
                ):
                    name_col = c_idx

        if name_col is None:
            name_col = 1 if min_day_col > 1 else 0
        if id_col is None:
            if min_day_col > 2 and name_col != 2:
                id_col = 2
            elif min_day_col > 1 and name_col != 0:
                id_col = 0
            else:
                id_col = name_col

        data_start_row = header_end_row + 1
        # Skip column-numbering subheader row (e.g. '1', '2', '3', '4', ...)
        if data_start_row < len(raw_rows):
            sub = raw_rows[data_start_row]
            c_name = str(sub[name_col]).strip() if name_col < len(sub) else ""
            c_id = str(sub[id_col]).strip() if id_col < len(sub) else ""
            if (c_name.isdigit() and int(c_name) <= 5) and (c_id.isdigit() and int(c_id) <= 5):
                data_start_row += 1

        return {
            "layout": layout,
            "header_start_row": r_idx,
            "header_end_row": header_end_row,
            "data_start_row": data_start_row,
            "name_col": name_col,
            "id_col": id_col,
            "min_day_col": min_day_col,
            "day_map_upper": day_map_upper,
            "day_map_lower": day_map_lower,
        }
    return None


def _is_t13_footer_row(row: list[str], limit_col: int) -> bool:
    prefix = " ".join(str(c).strip().lower() for c in row[: max(limit_col, 4)] if str(c).strip())
    if not prefix:
        return False
    return any(marker in prefix for marker in T13_FOOTER_MARKERS)


T13_HOUR_CELL_RE = re.compile(
    r"^(?:\d+(?:[.,]\d+)?(?:/(?:\d+(?:[.,]\d+)?)?)?|/\d+(?:[.,]\d+)?)$"
)


def _classify_t13_subrow(row: list[str], day_cols: set[int]) -> str:
    """Classify a T-13 employee sub-row as 'blank', 'code', or 'hours'."""
    alpha_count = 0
    num_count = 0
    for col in day_cols:
        if col >= len(row):
            continue
        val = str(row[col]).strip()
        if not val or val.upper() in {"Х", "X", "-", "\u2013"}:
            continue
        if any(ch.isalpha() for ch in val):
            alpha_count += 1
        elif T13_HOUR_CELL_RE.fullmatch(val):
            num_count += 1
        else:
            alpha_count += 1
    if alpha_count > 0:
        return "code"
    if num_count > 0:
        return "hours"
    return "blank"


def _parse_t13_matrix(
    raw_rows: list[list[str]],
    meta: dict[str, Any],
    period_override: str | None = None,
) -> list[TimesheetRow]:
    year, month = _extract_period_from_preamble(raw_rows[: meta["header_start_row"]], period_override)
    days_in_month = calendar.monthrange(year, month)[1]

    name_col: int = meta["name_col"]
    id_col: int = meta["id_col"]
    min_day_col: int = meta["min_day_col"]
    layout: str = meta["layout"]
    day_map_upper: dict[int, int] = meta["day_map_upper"]
    day_map_lower: dict[int, int] = meta["day_map_lower"]
    all_day_cols = set(day_map_upper.values()) | set(day_map_lower.values())

    def cell_at(row: list[str], col: int) -> str:
        return str(row[col]).strip() if col < len(row) else ""

    def emit_half(
        row_num: int,
        emp_id: str,
        emp_name: str,
        code_row: list[str],
        hour_row: list[str],
        day_map: dict[int, int],
        out: list[TimesheetRow],
    ) -> None:
        for day_num in sorted(day_map.keys()):
            if day_num > days_in_month:
                continue
            col = day_map[day_num]
            raw_code = cell_at(code_row, col)
            raw_hours = cell_at(hour_row, col)
            pairs = split_code_and_hours(raw_code, raw_hours)
            if not pairs:
                continue
            work_dt = date(year, month, day_num)
            for code, hrs in pairs:
                out.append(
                    TimesheetRow(
                        row_number=row_num,
                        employee_id=emp_id,
                        employee_name=emp_name,
                        work_date=work_dt,
                        code=code,
                        hours=hrs,
                    )
                )

    parsed: list[TimesheetRow] = []
    i = meta["data_start_row"]
    n = len(raw_rows)

    while i < n:
        row = raw_rows[i]
        if not any(str(c).strip() for c in row):
            i += 1
            continue
        if _is_t13_footer_row(row, min_day_col):
            break

        emp_name_raw = cell_at(row, name_col)
        emp_id = cell_at(row, id_col)
        if not emp_name_raw and not emp_id:
            i += 1
            continue

        emp_name = emp_name_raw.splitlines()[0].strip() if emp_name_raw else emp_id
        if not emp_id:
            emp_id = emp_name

        # Dynamically find the end of this employee's block (next employee anchor or footer)
        next_emp_i = i + 1
        while next_emp_i < n:
            cand = raw_rows[next_emp_i]
            if _is_t13_footer_row(cand, min_day_col):
                break
            if cell_at(cand, name_col) or cell_at(cand, id_col):
                break
            next_emp_i += 1

        block = raw_rows[i:next_emp_i]

        if layout == "4row":
            code_row_1 = block[0]
            hour_row_1: list[str] = []
            code_row_2: list[str] = []
            code_row_2_num = i + 3
            hour_row_2: list[str] = []

            rem = block[1:]
            k = 0
            # Slot 1: first-half hours sub-row (may be numeric, blank, or omitted)
            if k < len(rem):
                kind = _classify_t13_subrow(rem[k], all_day_cols)
                if kind == "hours":
                    hour_row_1 = rem[k]
                    k += 1
                elif kind == "blank":
                    hour_row_1 = []
                    k += 1
                # If kind == "code", first-half hours sub-row was omitted; do not consume rem[k]

            # Slot 2: second-half code sub-row
            if k < len(rem):
                kind = _classify_t13_subrow(rem[k], all_day_cols)
                if kind != "hours":
                    code_row_2 = rem[k]
                    code_row_2_num = i + 1 + k + 1
                    k += 1

            # Slot 3: second-half hours sub-row (may be numeric, blank, or omitted)
            if k < len(rem):
                kind = _classify_t13_subrow(rem[k], all_day_cols)
                if kind == "hours":
                    hour_row_2 = rem[k]
                    k += 1
                elif kind == "blank":
                    hour_row_2 = []
                    k += 1

            emit_half(i + 1, emp_id, emp_name, code_row_1, hour_row_1, day_map_upper, parsed)
            if code_row_2:
                emit_half(code_row_2_num, emp_id, emp_name, code_row_2, hour_row_2, day_map_lower, parsed)
            i = next_emp_i
        else:
            code_row = block[0]
            hour_row = (
                block[1]
                if len(block) > 1 and _classify_t13_subrow(block[1], all_day_cols) == "hours"
                else []
            )
            emit_half(i + 1, emp_id, emp_name, code_row, hour_row, day_map_upper, parsed)
            i = next_emp_i

    if not parsed:
        raise ValueError("No valid attendance entries found in Form T-13 matrix.")
    return parsed


def _parse_timesheet_rows(
    raw_rows: list[list[str]],
    encoding: str,
    fmt: str,
    period_override: str | None = None,
) -> tuple[list[TimesheetRow], str, str]:
    non_empty_count = sum(1 for r in raw_rows if any(str(c).strip() for c in r))
    if non_empty_count < 2:
        raise ValueError("Timesheet file must contain a header row and at least one data row.")

    # 1. Try flat SKUD/1C table header in the first 40 rows
    col_map: dict[str, int] | None = None
    header_row_idx = 0
    for idx in range(min(40, len(raw_rows))):
        if not any(str(c).strip() for c in raw_rows[idx]):
            continue
        try:
            col_map = map_headers(raw_rows[idx])
            header_row_idx = idx
            break
        except ValueError:
            continue

    # 2. If not a flat table, try real 1C Form T-13 horizontal calendar matrix
    if col_map is None:
        matrix_meta = _detect_t13_matrix(raw_rows)
        if matrix_meta is not None:
            parsed_matrix = _parse_t13_matrix(raw_rows, matrix_meta, period_override=period_override)
            matrix_fmt = f"{fmt}-t13-{matrix_meta['layout']}"
            return parsed_matrix, encoding, matrix_fmt
        # Raise standard missing columns error from first non-empty row
        first_non_empty = next((r for r in raw_rows if any(str(c).strip() for c in r)), [])
        map_headers(first_non_empty)

    assert col_map is not None

    def get_cell(row: list[str], key: str) -> str | None:
        idx = col_map.get(key)
        if idx is None or idx >= len(row):
            return None
        return row[idx]

    parsed: list[TimesheetRow] = []
    for row_num, row in enumerate(raw_rows[header_row_idx + 1 :], start=header_row_idx + 2):
        if not any(str(c).strip() for c in row):
            continue
        emp_id = (get_cell(row, "employee_id") or "").strip()
        emp_name = (get_cell(row, "employee_name") or "").strip()
        if not emp_id and not emp_name:
            continue
        if not emp_id:
            emp_id = emp_name
        if not emp_name:
            emp_name = emp_id

        work_dt = parse_date(get_cell(row, "work_date"))
        raw_code = get_cell(row, "code")
        raw_hours = get_cell(row, "hours")
        pairs = split_code_and_hours(raw_code, raw_hours)
        if not pairs:
            raise ValueError(f"Row {row_num}: empty attendance code")

        hourly_rate = parse_decimal(get_cell(row, "hourly_rate"))
        accrued = parse_decimal(get_cell(row, "accrued"))
        ytd_ot = parse_decimal(get_cell(row, "ytd_overtime"))
        category = (get_cell(row, "protected_category") or "").strip()
        consent = parse_bool_consent(get_cell(row, "written_consent"), category)

        for p_idx, (code, hours) in enumerate(pairs):
            parsed.append(
                TimesheetRow(
                    row_number=row_num,
                    employee_id=emp_id,
                    employee_name=emp_name,
                    work_date=work_dt,
                    code=code,
                    hours=hours,
                    hourly_rate=hourly_rate,
                    accrued=accrued if p_idx == 0 else None,
                    ytd_overtime=ytd_ot,
                    protected_category=category,
                    written_consent=consent,
                )
            )

    if not parsed:
        raise ValueError("No valid timesheet rows found after header.")
    return parsed, encoding, fmt


def parse_timesheet(
    path: Path,
    period_override: str | None = None,
) -> tuple[list[TimesheetRow], str, str]:
    if path.suffix.lower() == ".xlsx":
        sheets = read_xlsx_all_sheets(path)
        if not sheets:
            raise ValueError(f"No worksheets found in .xlsx file: {path}")
        last_exc: Exception | None = None
        for _, sheet_rows in sheets:
            try:
                return _parse_timesheet_rows(
                    sheet_rows, encoding="xlsx", fmt="xlsx", period_override=period_override
                )
            except ValueError as exc:
                if last_exc is None:
                    last_exc = exc
                continue
        assert last_exc is not None
        raise last_exc

    raw_rows, encoding, fmt = load_table(path)
    return _parse_timesheet_rows(raw_rows, encoding=encoding, fmt=fmt, period_override=period_override)


def classify_protected_category(category: str, consent: bool) -> tuple[str | None, bool]:
    """Return (label, is_prohibited) for overtime/night/weekend work."""
    cat = category.strip().lower()
    if not cat:
        return None, False

    if "беремен" in cat or "pregnant" in cat:
        return "беременная (ст. 96, 99, 259 ТК РФ - абсолютный запрет)", True

    if (
        "несовершеннолет" in cat
        or "<18" in cat
        or "< 18" in cat
        or "до 18" in cat
        or "minor" in cat
        or "under_18" in cat
    ):
        return "несовершеннолетний (<18 лет, ст. 96, 99, 268 ТК РФ - абсолютный запрет)", True

    if "инвалид" in cat or "disabled" in cat or "овз" in cat:
        if not consent:
            return "инвалид без письменного согласия (ст. 96, 99, 113 ТК РФ)", True
        return "инвалид (с письменным согласием)", False

    return None, False


def audit_timesheet(
    rows: list[TimesheetRow],
    norm_hours: Decimal | None = None,
) -> tuple[list[EmployeeSummary], list[AuditFinding]]:
    by_emp: dict[str, list[TimesheetRow]] = defaultdict(list)
    for row in rows:
        by_emp[row.employee_id].append(row)

    employee_summaries: list[EmployeeSummary] = []
    findings: list[AuditFinding] = []

    for emp_id in sorted(by_emp.keys()):
        emp_rows = sorted(by_emp[emp_id], key=lambda r: (r.work_date, r.row_number))
        emp_name = emp_rows[0].employee_name
        summary = EmployeeSummary(employee_id=emp_id, employee_name=emp_name)

        # Aggregate employee-level attributes
        baseline_ytd = ZERO
        special_consents: list[bool] = []
        for r in emp_rows:
            summary.hours_by_code[r.code] += r.hours
            if r.protected_category and not summary.protected_category:
                summary.protected_category = r.protected_category
            if r.code in {"С", "Н", "РВ"} and r.hours > ZERO:
                special_consents.append(r.written_consent)
            if r.hourly_rate is not None and r.hourly_rate > ZERO and summary.hourly_rate is None:
                summary.hourly_rate = r.hourly_rate
            if r.ytd_overtime is not None and r.ytd_overtime > baseline_ytd:
                baseline_ytd = r.ytd_overtime

        if special_consents:
            summary.written_consent = all(special_consents)
        else:
            summary.written_consent = any(r.written_consent for r in emp_rows)

        summary.baseline_ytd_overtime = baseline_ytd
        summary.period_overtime = summary.hours_by_code.get("С", ZERO)
        summary.total_ytd_overtime = baseline_ytd + summary.period_overtime

        # Group by date
        rows_by_date: dict[date, list[TimesheetRow]] = defaultdict(list)
        for r in emp_rows:
            rows_by_date[r.work_date].append(r)

        # --- T13_001: Statutory overtime limits (Art. 99 TK RF) ---
        ot_by_date: dict[date, Decimal] = {}
        for dt, day_rows in rows_by_date.items():
            day_ot = sum((r.hours for r in day_rows if r.code == "С"), ZERO)
            if day_ot > ZERO:
                ot_by_date[dt] = day_ot

        reported_ot_windows: set[tuple[date, date]] = set()
        for dt in sorted(ot_by_date.keys()):
            ot_today = ot_by_date[dt]
            next_dt = dt + timedelta(days=1)
            ot_next = ot_by_date.get(next_dt, ZERO)
            prev_dt = dt - timedelta(days=1)
            ot_prev = ot_by_date.get(prev_dt, ZERO)

            if ot_today > ZERO and ot_next > ZERO and (ot_today + ot_next) > FOUR:
                win = (dt, next_dt)
                if win not in reported_ot_windows:
                    reported_ot_windows.add(win)
                    pair_sum = ot_today + ot_next
                    findings.append(
                        AuditFinding(
                            rule_id="T13_001",
                            severity="critical",
                            employee_id=emp_id,
                            employee_name=emp_name,
                            date_or_period=f"{dt.isoformat()}..{next_dt.isoformat()}",
                            article_tk_rf="ст. 99 ТК РФ",
                            title="Превышен лимит сверхурочной работы за 2 календарных дня подряд (> 4 ч)",
                            details=(
                                f"Сверхурочные часы (код С): {dt.isoformat()} = {fmt_dec(ot_today)} ч, "
                                f"{next_dt.isoformat()} = {fmt_dec(ot_next)} ч, итого за 2 дня подряд = "
                                f"{fmt_dec(pair_sum)} ч при лимите 4.00 ч."
                            ),
                            metric_value=f"{fmt_dec(pair_sum)} ч",
                            threshold="<= 4.00 ч за 2 дня подряд",
                            recommendation=(
                                "Скорректировать график смен, перераспределить нагрузку и проверить "
                                "правомерность привлечения к сверхурочной работе во избежание штрафа по ст. 5.27 КоАП РФ."
                            ),
                        )
                    )
            elif ot_today > FOUR and ot_prev == ZERO and ot_next == ZERO:
                win = (dt, dt)
                if win not in reported_ot_windows:
                    reported_ot_windows.add(win)
                    findings.append(
                        AuditFinding(
                            rule_id="T13_001",
                            severity="critical",
                            employee_id=emp_id,
                            employee_name=emp_name,
                            date_or_period=dt.isoformat(),
                            article_tk_rf="ст. 99 ТК РФ",
                            title="Превышен лимит сверхурочной работы за 1 день (> 4 ч за 2 дня подряд)",
                            details=(
                                f"За {dt.isoformat()} зафиксировано {fmt_dec(ot_today)} ч сверхурочной "
                                f"работы (код С), что превышает установленный предел 4.00 ч в течение "
                                f"двух дней подряд."
                            ),
                            metric_value=f"{fmt_dec(ot_today)} ч",
                            threshold="<= 4.00 ч за 2 дня подряд",
                            recommendation=(
                                "Проверить корректность табелирования (возможно, часть часов относится к РВ "
                                "или основной смене) и устранить нарушение ст. 99 ТК РФ."
                            ),
                        )
                    )

        if summary.total_ytd_overtime > ONE_TWENTY:
            findings.append(
                AuditFinding(
                    rule_id="T13_001",
                    severity="critical",
                    employee_id=emp_id,
                    employee_name=emp_name,
                    date_or_period="YTD (с начала года)",
                    article_tk_rf="ст. 99 ТК РФ",
                    title="Превышен годовой лимит сверхурочной работы (> 120 ч в год)",
                    details=(
                        f"Накоплено с начала года {fmt_dec(summary.baseline_ytd_overtime)} ч + "
                        f"за текущий период {fmt_dec(summary.period_overtime)} ч = "
                        f"{fmt_dec(summary.total_ytd_overtime)} ч (превышение на "
                        f"{fmt_dec(summary.total_ytd_overtime - ONE_TWENTY)} ч)."
                    ),
                    metric_value=f"{fmt_dec(summary.total_ytd_overtime)} ч",
                    threshold="<= 120.00 ч в год",
                    recommendation=(
                        "Немедленно прекратить привлечение сотрудника к сверхурочной работе до конца "
                        "календарного года; все фактически отработанные часы оплатить по ст. 152 ТК РФ."
                    ),
                )
            )
        elif HUNDRED <= summary.total_ytd_overtime <= ONE_TWENTY and summary.total_ytd_overtime > ZERO:
            findings.append(
                AuditFinding(
                    rule_id="T13_001",
                    severity="high",
                    employee_id=emp_id,
                    employee_name=emp_name,
                    date_or_period="YTD (с начала года)",
                    article_tk_rf="ст. 99 ТК РФ",
                    title="Приближение к годовому лимиту сверхурочной работы (100-120 ч в год)",
                    details=(
                        f"Накоплено сверхурочных с начала года: {fmt_dec(summary.total_ytd_overtime)} ч "
                        f"(остаток до лимита 120.00 ч составляет "
                        f"{fmt_dec(ONE_TWENTY - summary.total_ytd_overtime)} ч)."
                    ),
                    metric_value=f"{fmt_dec(summary.total_ytd_overtime)} ч",
                    threshold="< 100.00 ч (критический порог 120.00 ч)",
                    recommendation=(
                        "Взять учет сверхурочных часов на контроль и ограничить дальнейшее привлечение "
                        "сотрудника до конца года."
                    ),
                )
            )

        # --- T13_002: Protected categories (Arts. 96, 99, 113, 259, 268 TK RF) ---
        for dt in sorted(rows_by_date.keys()):
            for r in rows_by_date[dt]:
                if r.code not in {"С", "Н", "РВ"}:
                    continue
                if r.hours <= ZERO:
                    continue
                row_cat = r.protected_category or summary.protected_category
                # Evaluate written consent strictly per shift row (never sticky across dates)
                row_consent = r.written_consent
                cat_label, is_prohibited = classify_protected_category(row_cat, row_consent)
                if is_prohibited and cat_label:
                    findings.append(
                        AuditFinding(
                            rule_id="T13_002",
                            severity="critical",
                            employee_id=emp_id,
                            employee_name=emp_name,
                            date_or_period=dt.isoformat(),
                            article_tk_rf="ст. 96, 99, 113, 259, 268 ТК РФ",
                            title=f"Запрещенное привлечение льготной категории к работе с кодом {r.code}",
                            details=(
                                f"Сотруднику с категорией '{cat_label}' проставлена работа с кодом {r.code} "
                                f"({fmt_dec(r.hours)} ч) за {dt.isoformat()}."
                            ),
                            metric_value=f"{r.code}: {fmt_dec(r.hours)} ч",
                            threshold="0 ч без законного допуска",
                            recommendation=(
                                "Исключить привлечение беременных и несовершеннолетних к сверхурочной, ночной "
                                "и работе в выходные; для инвалидов оформить письменное согласие, уведомление "
                                "о праве отказа и проверить отсутствие медпротивопоказаний."
                            ),
                        )
                    )

        # --- T13_003: Attendance code collision & impossible daily hours (> 24h) ---
        for dt in sorted(rows_by_date.keys()):
            day_rows = rows_by_date[dt]
            day_codes = {r.code for r in day_rows}
            work_present = sorted(day_codes & WORK_CODES)
            absence_present = sorted(day_codes & ABSENCE_COLLISION_CODES)
            # Legal business trip weekend work: К + РВ (optionally with Н) is permitted by Decree No. 749
            is_legal_trip_rv = absence_present == ["К"] and set(work_present).issubset({"РВ", "Н"})
            if work_present and absence_present and not is_legal_trip_rv:
                findings.append(
                    AuditFinding(
                        rule_id="T13_003",
                        severity="critical",
                        employee_id=emp_id,
                        employee_name=emp_name,
                        date_or_period=dt.isoformat(),
                        article_tk_rf="ст. 91 ТК РФ",
                        title="Коллизия кодов табеля Т-13 в одну дату (работа + отсутствие)",
                        details=(
                            f"За {dt.isoformat()} одновременно отражены рабочие коды ({', '.join(work_present)}) "
                            f"и коды отсутствия ({', '.join(absence_present)})."
                        ),
                        metric_value=f"{'+'.join(work_present)} vs {'+'.join(absence_present)}",
                        threshold="Взаимоисключающие коды на одну дату",
                        recommendation=(
                            "Сверить первичный документ (ЭЛН/больничный, приказ на отпуск или командировку) "
                            "с данными СКУД и исправить табель Т-13 до начисления зарплаты и пособий СФР."
                        ),
                    )
                )

            ya_d = sum((r.hours for r in day_rows if r.code == "Я"), ZERO)
            ot_d = sum((r.hours for r in day_rows if r.code == "С"), ZERO)
            rv_d = sum((r.hours for r in day_rows if r.code == "РВ"), ZERO)
            n_d = sum((r.hours for r in day_rows if r.code == "Н"), ZERO)
            other_work_d = ya_d + ot_d + rv_d
            # Н inside Я/Н or alongside Я/С/РВ marks night hours within the shift (not additive to total shift duration)
            day_total_hours = max(other_work_d, n_d) if other_work_d > ZERO else n_d
            if day_total_hours > TWENTY_FOUR:
                findings.append(
                    AuditFinding(
                        rule_id="T13_003",
                        severity="critical",
                        employee_id=emp_id,
                        employee_name=emp_name,
                        date_or_period=dt.isoformat(),
                        article_tk_rf="ст. 91 ТК РФ",
                        title="Физически невозможная длительность работы за сутки (> 24 ч)",
                        details=(
                            f"За {dt.isoformat()} суммарно учтено {fmt_dec(day_total_hours)} ч "
                            f"по рабочим кодам ({', '.join(sorted(day_codes & WORK_CODES))}), что превышает 24.00 ч."
                        ),
                        metric_value=f"{fmt_dec(day_total_hours)} ч",
                        threshold="<= 24.00 ч в сутки",
                        recommendation=(
                            "Устранить дублирование строк выгрузки СКУД/1С:ЗУП или ошибку ручного ввода часов."
                        ),
                    )
                )

        # --- T13_004: > 6 consecutive working days without rest day (Art. 110 TK RF) ---
        # Actual worked hours (Я/С/Н/РВ > 0) always count as a worked day even if В=0 also appears on that date
        worked_dates = sorted(
            dt
            for dt, day_rows in rows_by_date.items()
            if any(r.code in WORK_CODES and r.hours > ZERO for r in day_rows)
        )
        max_streak = 0
        if worked_dates:
            streak_start = worked_dates[0]
            streak_end = worked_dates[0]
            streak_len = 1
            streaks: list[tuple[date, date, int]] = []
            for dt in worked_dates[1:]:
                if dt == streak_end + timedelta(days=1):
                    streak_end = dt
                    streak_len += 1
                else:
                    streaks.append((streak_start, streak_end, streak_len))
                    streak_start = dt
                    streak_end = dt
                    streak_len = 1
            streaks.append((streak_start, streak_end, streak_len))

            for st_start, st_end, st_len in streaks:
                if st_len > max_streak:
                    max_streak = st_len
                if st_len > 6:
                    findings.append(
                        AuditFinding(
                            rule_id="T13_004",
                            severity="high",
                            employee_id=emp_id,
                            employee_name=emp_name,
                            date_or_period=f"{st_start.isoformat()}..{st_end.isoformat()}",
                            article_tk_rf="ст. 110 ТК РФ",
                            title="Нарушение еженедельного непрерывного отдыха (> 6 рабочих дней подряд)",
                            details=(
                                f"Сотрудник отработал {st_len} календарных дней подряд без выходного дня (В/ОВ): "
                                f"с {st_start.isoformat()} по {st_end.isoformat()}."
                            ),
                            metric_value=f"{st_len} дн. подряд",
                            threshold="<= 6 рабочих дней подряд (минимум 42 ч отдыха по ст. 110 ТК РФ)",
                            recommendation=(
                                "Предоставить выходной день, пересмотреть график сменности и обеспечить "
                                "непрерывный еженедельный отдых не менее 42 часов."
                            ),
                        )
                    )
        summary.max_consecutive_work_days = max_streak

        # Track standalone night hours (days with Н > 0 and no Я/С/РВ) for norm-hours & base pay
        standalone_night_hours = ZERO
        for dt, day_rows in rows_by_date.items():
            ya_d = sum((r.hours for r in day_rows if r.code == "Я"), ZERO)
            ot_d = sum((r.hours for r in day_rows if r.code == "С"), ZERO)
            rv_d = sum((r.hours for r in day_rows if r.code == "РВ"), ZERO)
            n_d = sum((r.hours for r in day_rows if r.code == "Н"), ZERO)
            if n_d > ZERO and ya_d == ZERO and ot_d == ZERO and rv_d == ZERO:
                standalone_night_hours += n_d

        # --- T13_005: Exact Decimal statutory pay check (Arts. 152, 153, 154 TK RF) ---
        if summary.hourly_rate is not None and summary.hourly_rate > ZERO:
            regular_pay = ZERO
            ot_15_pay = ZERO
            ot_20_pay = ZERO
            rv_pay = ZERO
            night_surcharge_pay = ZERO

            any_accrued_present = any(r.accrued is not None for r in emp_rows)
            any_ya_accrued = any(r.code == "Я" and r.accrued is not None for r in emp_rows)
            max_single_row_pay = ZERO

            for dt in sorted(rows_by_date.keys()):
                day_rows = rows_by_date[dt]
                # Use row rate if set, else employee rate
                day_rate = summary.hourly_rate
                for r in day_rows:
                    if r.hourly_rate is not None and r.hourly_rate > ZERO:
                        day_rate = r.hourly_rate
                        break

                ya_h = sum((r.hours for r in day_rows if r.code == "Я"), ZERO)
                ot_h = sum((r.hours for r in day_rows if r.code == "С"), ZERO)
                rv_h = sum((r.hours for r in day_rows if r.code == "РВ"), ZERO)
                n_h = sum((r.hours for r in day_rows if r.code == "Н"), ZERO)

                day_regular = ya_h * day_rate
                # Standalone night shift (Н without Я, С, or РВ on the same date) requires base 1.0x + 20% surcharge.
                # When paired with Я, С, or РВ, Н adds only the +0.20x night surcharge without phantom +1.0x base pay.
                if n_h > ZERO and ya_h == ZERO and ot_h == ZERO and rv_h == ZERO:
                    day_regular += n_h * day_rate
                regular_pay += day_regular

                day_ot15 = ZERO
                day_ot20 = ZERO
                if ot_h > ZERO:
                    first_2h = min(ot_h, TWO)
                    rem_h = max(ot_h - TWO, ZERO)
                    day_ot15 = first_2h * day_rate * MULT_15
                    day_ot20 = rem_h * day_rate * MULT_20
                    ot_15_pay += day_ot15
                    ot_20_pay += day_ot20

                day_rv = ZERO
                if rv_h > ZERO:
                    day_rv = rv_h * day_rate * MULT_20
                    rv_pay += day_rv

                day_night = ZERO
                if n_h > ZERO:
                    day_night = n_h * day_rate * NIGHT_SURCHARGE_RATE
                    night_surcharge_pay += day_night

                day_max_comp = max(day_regular, day_ot15 + day_ot20, day_rv, day_night)
                if day_max_comp > max_single_row_pay:
                    max_single_row_pay = day_max_comp

            # Deduplicate monthly Начислено repeated identically across multiple rows
            non_none_accrued = [(r, r.accrued) for r in emp_rows if r.accrued is not None]
            if non_none_accrued:
                pos_accrued = [(r, val) for r, val in non_none_accrued if val > ZERO]
                unique_all = {val for _, val in non_none_accrued}
                unique_pos = {val for _, val in pos_accrued}
                is_repeated_monthly = False
                if len(non_none_accrued) >= 2 and len(unique_all) == 1:
                    val_only = next(iter(unique_all))
                    if val_only > ZERO:
                        has_zero_hour_paid = any(r.hours == ZERO for r, _ in non_none_accrued)
                        distinct_shapes = {(r.code, r.hours) for r, _ in non_none_accrued}
                        if (
                            has_zero_hour_paid
                            or len(distinct_shapes) > 1
                            or (max_single_row_pay > ZERO and val_only > max_single_row_pay * Decimal("1.2"))
                        ):
                            is_repeated_monthly = True
                elif len(pos_accrued) >= 2 and len(unique_pos) == 1:
                    val_only = next(iter(unique_pos))
                    if max_single_row_pay > ZERO and val_only > max_single_row_pay * Decimal("1.5"):
                        is_repeated_monthly = True

                if is_repeated_monthly:
                    actual_accrued = next(iter(unique_pos))
                else:
                    actual_accrued = sum((val for _, val in non_none_accrued), ZERO)
            else:
                actual_accrued = ZERO

            summary.regular_pay = q_money(regular_pay)
            summary.overtime_15_pay = q_money(ot_15_pay)
            summary.overtime_20_pay = q_money(ot_20_pay)
            summary.weekend_pay = q_money(rv_pay)
            summary.night_surcharge_pay = q_money(night_surcharge_pay)
            summary.statutory_total_pay = q_money(
                summary.regular_pay
                + summary.overtime_15_pay
                + summary.overtime_20_pay
                + summary.weekend_pay
                + summary.night_surcharge_pay
            )
            summary.statutory_special_pay = q_money(
                summary.overtime_15_pay
                + summary.overtime_20_pay
                + summary.weekend_pay
                + summary.night_surcharge_pay
            )

            if any_accrued_present:
                summary.actual_accrued_pay = q_money(actual_accrued)
                has_ya_hours = summary.hours_by_code.get("Я", ZERO) > ZERO
                # If Начислено was only filled on special rows (С/РВ/Н) and blank on Я rows, compare special pay
                if has_ya_hours and not any_ya_accrued:
                    expected_pay = summary.statutory_special_pay
                    basis_label = "доплат за С/РВ/Н"
                else:
                    expected_pay = summary.statutory_total_pay
                    basis_label = "итогового начисления (Я + С + РВ + доплата Н)"

                summary.expected_compared_pay = expected_pay
                diff = q_money(expected_pay - summary.actual_accrued_pay)
                # Emit T13_005 ONLY on actual underpayment or negative accrual anomaly (zero spam for clean employees)
                if summary.actual_accrued_pay < ZERO:
                    summary.underpayment_rub = q_money(expected_pay - summary.actual_accrued_pay)
                    findings.append(
                        AuditFinding(
                            rule_id="T13_005",
                            severity="high",
                            employee_id=emp_id,
                            employee_name=emp_name,
                            date_or_period="Период табеля",
                            article_tk_rf="ст. 152, 153, 154 ТК РФ",
                            title="Аномалия начисления (отрицательная сумма Начислено)",
                            details=(
                                f"Факт Начислено = {fmt_dec(summary.actual_accrued_pay)} руб. при нормативе "
                                f"{fmt_dec(expected_pay)} руб. ({basis_label})."
                            ),
                            metric_value=f"Начислено {fmt_dec(summary.actual_accrued_pay)} руб.",
                            threshold=f">= {fmt_dec(expected_pay)} руб.",
                            recommendation=(
                                "Проверить сторно/удержания в расчетном листке 1С:ЗУП и доначислить оплату "
                                "по ст. 152-154 ТК РФ (с учетом ФЗ-91 от 22.04.2024: в базу сверхурочных включаются премии и надбавки)."
                            ),
                        )
                    )
                elif diff >= PENNY:
                    summary.underpayment_rub = diff
                    findings.append(
                        AuditFinding(
                            rule_id="T13_005",
                            severity="high",
                            employee_id=emp_id,
                            employee_name=emp_name,
                            date_or_period="Период табеля",
                            article_tk_rf="ст. 152, 153, 154 ТК РФ (ред. ФЗ-91)",
                            title="Недоплата за сверхурочную, ночную или работу в выходные",
                            details=(
                                f"Расчет {basis_label} по ставке {fmt_dec(summary.hourly_rate)} руб./ч: "
                                f"норматив = {fmt_dec(expected_pay)} руб. "
                                f"(база Я/Н: {fmt_dec(summary.regular_pay)}, С 1.5x: {fmt_dec(summary.overtime_15_pay)}, "
                                f"С 2.0x: {fmt_dec(summary.overtime_20_pay)}, РВ 2.0x: {fmt_dec(summary.weekend_pay)}, "
                                f"ночная доплата +20%: {fmt_dec(summary.night_surcharge_pay)}), "
                                f"факт Начислено = {fmt_dec(summary.actual_accrued_pay)} руб., "
                                f"недоплата = {fmt_dec(diff)} руб. "
                                f"Примечание (ФЗ-91 от 22.04.2024, ст. 152 ТК РФ): расчет сверхурочных должен "
                                f"включать компенсационные и стимулирующие выплаты (премии и надбавки), поэтому "
                                f"тарифная оценка является нижней границей."
                            ),
                            metric_value=f"Недоплата {fmt_dec(diff)} руб.",
                            threshold=f">= {fmt_dec(expected_pay)} руб.",
                            recommendation=(
                                "Доначислить разницу по ст. 152, 153, 154 ТК РФ с учетом компенсационных и "
                                "стимулирующих выплат (премий) согласно ФЗ-91 от 22.04.2024; при просрочке "
                                "выплаты рассчитать компенсацию по ст. 236 ТК РФ."
                            ),
                        )
                    )

        if norm_hours is not None:
            worked_regular_total = (
                summary.hours_by_code.get("Я", ZERO)
                + standalone_night_hours
                + summary.hours_by_code.get("С", ZERO)
            )
            summary.norm_hours_delta = q_hours(worked_regular_total - norm_hours)
            # Summarized time-tracking overtime check (Art. 99 & 104 TK RF):
            # Regular hours (Я + standalone Н) exceeding norm_hours are unrecorded summarized overtime
            worked_without_coded_ot = summary.hours_by_code.get("Я", ZERO) + standalone_night_hours
            unrecorded_summarized_ot = q_hours(worked_without_coded_ot - norm_hours)
            if unrecorded_summarized_ot > ZERO:
                findings.append(
                    AuditFinding(
                        rule_id="T13_001",
                        severity="high",
                        employee_id=emp_id,
                        employee_name=emp_name,
                        date_or_period="Суммированный учет (период)",
                        article_tk_rf="ст. 99, 104, 152 ТК РФ",
                        title="Скрытая переработка сверх нормы часов при суммированном учете (--norm-hours)",
                        details=(
                            f"Отработано по основным кодам (Я + самостоятельные Н) {fmt_dec(worked_without_coded_ot)} ч "
                            f"при норме периода {fmt_dec(norm_hours)} ч: неучтенная переработка = "
                            f"{fmt_dec(unrecorded_summarized_ot)} ч (не выделена кодом С). "
                            f"По ст. 152 ТК РФ (в ред. ФЗ-91 от 22.04.2024) первые 2 ч оплачиваются в 1.5x, "
                            f"остальные в 2.0x с учетом премий и надбавок."
                        ),
                        metric_value=f"+{fmt_dec(unrecorded_summarized_ot)} ч сверх нормы",
                        threshold=f"<= {fmt_dec(norm_hours)} ч",
                        recommendation=(
                            "Оформить переработку по итогам учетного периода как сверхурочную (ст. 104 ТК РФ), "
                            "учесть в годовом лимите 120 ч (ст. 99 ТК РФ) и оплатить по ст. 152 ТК РФ с учетом премий (ФЗ-91)."
                        ),
                    )
                )

        employee_summaries.append(summary)

    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (severity_rank.get(f.severity, 9), f.rule_id, f.employee_id, f.date_or_period))
    return employee_summaries, findings


def build_report_payload(
    input_path: Path,
    encoding: str,
    fmt: str,
    rows_count: int,
    norm_hours: Decimal | None,
    employees: list[EmployeeSummary],
    findings: list[AuditFinding],
) -> dict[str, Any]:
    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1

    total_ot = sum((e.period_overtime for e in employees), ZERO)
    total_night = sum((e.hours_by_code.get("Н", ZERO) for e in employees), ZERO)
    total_rv = sum((e.hours_by_code.get("РВ", ZERO) for e in employees), ZERO)
    total_underpay = sum((e.underpayment_rub for e in employees), ZERO)

    if by_severity["critical"] > 0:
        compliance_status = "CRITICAL"
    elif by_severity["high"] > 0:
        compliance_status = "WARNING"
    else:
        compliance_status = "OK"

    employees_payload = []
    for e in employees:
        employees_payload.append(
            {
                "employee_id": e.employee_id,
                "employee_name": e.employee_name,
                "protected_category": e.protected_category,
                "written_consent": e.written_consent,
                "hours_by_code": {k: fmt_dec(v) for k, v in sorted(e.hours_by_code.items())},
                "baseline_ytd_overtime_hours": fmt_dec(e.baseline_ytd_overtime),
                "period_overtime_hours": fmt_dec(e.period_overtime),
                "total_ytd_overtime_hours": fmt_dec(e.total_ytd_overtime),
                "max_consecutive_work_days": e.max_consecutive_work_days,
                "hourly_rate_rub": fmt_dec(e.hourly_rate) if e.hourly_rate is not None else None,
                "statutory_pay_breakdown": {
                    "regular_pay_rub": fmt_dec(e.regular_pay),
                    "overtime_15_pay_rub": fmt_dec(e.overtime_15_pay),
                    "overtime_20_pay_rub": fmt_dec(e.overtime_20_pay),
                    "weekend_pay_rub": fmt_dec(e.weekend_pay),
                    "night_surcharge_pay_rub": fmt_dec(e.night_surcharge_pay),
                    "statutory_total_pay_rub": fmt_dec(e.statutory_total_pay),
                    "statutory_special_pay_rub": fmt_dec(e.statutory_special_pay),
                },
                "expected_compared_pay_rub": (
                    fmt_dec(e.expected_compared_pay) if e.expected_compared_pay is not None else None
                ),
                "actual_accrued_pay_rub": (
                    fmt_dec(e.actual_accrued_pay) if e.actual_accrued_pay is not None else None
                ),
                "underpayment_rub": fmt_dec(e.underpayment_rub),
                "norm_hours_delta": fmt_dec(e.norm_hours_delta) if e.norm_hours_delta is not None else None,
            }
        )

    return {
        "meta": {
            "input_file": input_path.name if input_path.is_absolute() else input_path.as_posix(),
            "encoding": encoding,
            "format": fmt,
            "norm_hours": fmt_dec(norm_hours) if norm_hours is not None else None,
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "rows_processed": rows_count,
            "employees_count": len(employees),
        },
        "summary": {
            "compliance_status": compliance_status,
            "total_findings": len(findings),
            "by_severity": by_severity,
            "total_overtime_hours": fmt_dec(total_ot),
            "total_night_hours": fmt_dec(total_night),
            "total_weekend_hours": fmt_dec(total_rv),
            "total_underpayment_rub": fmt_dec(total_underpay),
        },
        "employees": employees_payload,
        "findings": [f.to_dict() for f in findings],
    }


def render_markdown_report(payload: dict[str, Any]) -> str:
    meta = payload["meta"]
    summary = payload["summary"]
    sev = summary["by_severity"]
    lines: list[str] = [
        "# Отчет аудита табеля учета рабочего времени (Т-13 / СКУД / 1С:ЗУП)",
        "",
        "## Сводка проверки",
        "",
        f"- Входной файл: `{meta['input_file']}` (формат: `{meta['format']}`, кодировка: `{meta['encoding']}`)",
        f"- Обработано строк: **{meta['rows_processed']}**, сотрудников: **{meta['employees_count']}**",
        f"- Норма часов (параметр `--norm-hours`): **{meta['norm_hours'] or 'не задана'}**",
        f"- Итоговый статус соответствия ТК РФ: **{summary['compliance_status']}**",
        f"- Находки: critical = **{sev['critical']}**, high = **{sev['high']}**, medium = **{sev['medium']}**, low = **{sev['low']}**",
        f"- Сверхурочные за период (С): **{summary['total_overtime_hours']} ч**, ночные (Н): **{summary['total_night_hours']} ч**, выходные (РВ): **{summary['total_weekend_hours']} ч**",
        f"- Выявленная недоплата по ст. 152-154 ТК РФ: **{summary['total_underpayment_rub']} руб.**",
        "- Примечание (ФЗ-91 от 22.04.2024, ст. 152 ТК РФ): расчет доплаты за сверхурочную работу должен учитывать компенсационные и стимулирующие выплаты (премии, надбавки), а не только голый тариф.",
        "",
        "## Сводка по сотрудникам",
        "",
        "| Таб. № | Сотрудник | С (период) | С (YTD) | Макс. дней подряд | Норматив (руб.) | Факт (руб.) | Недоплата (руб.) |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]

    for emp in payload["employees"]:
        exp = emp["expected_compared_pay_rub"] or emp["statutory_pay_breakdown"]["statutory_total_pay_rub"]
        act = emp["actual_accrued_pay_rub"] or "-"
        lines.append(
            f"| {emp['employee_id']} | {emp['employee_name']} | "
            f"{emp['period_overtime_hours']} | {emp['total_ytd_overtime_hours']} | "
            f"{emp['max_consecutive_work_days']} | {exp} | {act} | {emp['underpayment_rub']} |"
        )

    lines.extend(["", "## Выявленные нарушения и проверки", ""])
    if not payload["findings"]:
        lines.append("Нарушений по правилам `T13_001`..`T13_005` не выявлено.")
    else:
        for idx, f in enumerate(payload["findings"], start=1):
            lines.extend(
                [
                    f"### {idx}. [{f['severity'].upper()}] {f['rule_id']} ({f['article_tk_rf']}): {f['title']}",
                    f"- Сотрудник: **{f['employee_name']}** (таб. № `{f['employee_id']}`)",
                    f"- Дата / период: `{f['date_or_period']}`",
                    f"- Показатель: **{f['metric_value']}** (порог: `{f['threshold']}`)",
                    f"- Детали: {f['details']}",
                    f"- Рекомендация: {f['recommendation']}",
                    "",
                ]
            )
    return "\n".join(lines).rstrip() + "\n"


def write_outputs(out_dir: Path, payload: dict[str, Any]) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / "tabel_t13_audit.json"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    md_path = out_dir / "tabel_t13_audit.md"
    md_path.write_text(render_markdown_report(payload), encoding="utf-8")

    csv_path = out_dir / "tabel_t13_audit.csv"
    fieldnames = [
        "rule_id",
        "severity",
        "employee_id",
        "employee_name",
        "date_or_period",
        "article_tk_rf",
        "title",
        "metric_value",
        "threshold",
        "details",
        "recommendation",
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, delimiter=";")
        writer.writeheader()
        for finding in payload["findings"]:
            safe_row = {k: sanitize_csv_cell(finding.get(k, "")) for k in fieldnames}
            writer.writerow(safe_row)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Deterministic TK RF audit for Form T-13 / SKUD / 1C:ZUP timesheets (CSV, TSV, XLSX)."
    )
    parser.add_argument(
        "--input",
        required=True,
        help="Path to input timesheet file (.csv, .tsv, .xlsx).",
    )
    parser.add_argument(
        "--norm-hours",
        default=None,
        help="Optional monthly norm hours as Decimal (e.g. 160 or 168).",
    )
    parser.add_argument(
        "--period",
        default=None,
        help="Optional reporting period YYYY-MM for Form T-13 horizontal matrix files when not present in preamble.",
    )
    parser.add_argument(
        "--out-dir",
        default="tabel_t13_audit_output",
        help="Output directory for tabel_t13_audit.{json,md,csv}.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 2 if any critical or high findings are detected.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 1 if exc.code != 0 else 0

    input_path = Path(args.input)
    if not input_path.exists() or not input_path.is_file():
        print(f"ERROR: Input file not found: {input_path}", file=sys.stderr)
        return 1

    norm_hours: Decimal | None = None
    if args.norm_hours is not None:
        try:
            norm_hours = parse_decimal(args.norm_hours)
            if norm_hours is None or norm_hours <= ZERO:
                raise ValueError("norm-hours must be positive")
        except ValueError as exc:
            print(f"ERROR: Invalid --norm-hours: {exc}", file=sys.stderr)
            return 1

    try:
        rows, encoding, fmt = parse_timesheet(input_path, period_override=args.period)
    except Exception as exc:
        print(f"ERROR: Failed to parse timesheet: {exc}", file=sys.stderr)
        return 1

    employees, findings = audit_timesheet(rows, norm_hours=norm_hours)
    payload = build_report_payload(
        input_path=input_path,
        encoding=encoding,
        fmt=fmt,
        rows_count=len(rows),
        norm_hours=norm_hours,
        employees=employees,
        findings=findings,
    )

    out_dir = Path(args.out_dir)
    write_outputs(out_dir, payload)

    sev = payload["summary"]["by_severity"]
    print(
        f"Audit complete: status={payload['summary']['compliance_status']}, "
        f"employees={payload['meta']['employees_count']}, "
        f"critical={sev['critical']}, high={sev['high']}, medium={sev['medium']}, "
        f"underpayment_rub={payload['summary']['total_underpayment_rub']}"
    )

    if args.strict and (sev["critical"] > 0 or sev["high"] > 0):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
