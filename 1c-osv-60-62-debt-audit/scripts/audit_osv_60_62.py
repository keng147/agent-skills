#!/usr/bin/env python3
"""Deterministic 1C OSV 60/62/76.AV/76.VA debt and advance VAT auditor (stdlib only)."""
from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any

ZERO = Decimal("0.00")
CENT = Decimal("0.01")
VAT_TOLERANCE = Decimal("1.00")
STATUTE_EXPIRED_YEARS = 3
STATUTE_SOON_DAYS_REMAINING = 95
HEADER_SCAN_LIMIT = 25
VAT_RATE_SWITCH_DATE = date(2026, 1, 1)
MAX_VAT_COMBINATION_STATES = 50000

RE_EMBEDDED_DATE_DMY = re.compile(r"(?:от\s+)?(\d{2}\.\d{2}\.\d{4})\b", re.IGNORECASE)
RE_EMBEDDED_DATE_YMD = re.compile(r"(?:от\s+)?(\d{4}-\d{2}-\d{2})\b", re.IGNORECASE)
RE_OSV_ACCOUNT = re.compile(r"^(?:60|62)(?:\.0?[12])?$|^76(?:\.(?:АВ|ВА|AB|BA|AV|VA))?$", re.IGNORECASE)
RE_ACCOUNT_LABEL = re.compile(r"^(?:60|62|76)(?:\.[0-9A-ZА-Я]{1,3})?$")
RE_ACCOUNT_LABEL_HEAD = re.compile(r"^\s*(\d{2}(?:[.,][0-9A-Za-zА-Яа-яЁё]{1,3})?)(?:\s+(.*))?$")
RE_DOC_SUBCONTO = re.compile(
    r"(?iu)(?:^(?:реализац|поступлен|списан|корректировк|счет-?фактур|возврат|акт\b|платеж|оплат|операц"
    r"|авансов\w*\s+отчет|ввод\s+остатков|документ\s+расчет)|\bот\s+\d{2}\.\d{2}\.\d{4})"
)
RE_CONTRACT_SUBCONTO = re.compile(
    r"(?iu)(?:\bдоговор(?:а|у|ом|е|ы)?\b|^дог\.|^соглашен|^контракт|^№\s*\S|^сч[её]т[- ]?оферт|^оферт"
    r"|^сч[её]т\s*№|^заказ\s*№|^спецификац|^основн(?:ой|ая|ое|ые)\b|^без\s+договора\b|^<[^>]+>$"
    r"|^доп\.?\s*соглашен|^приложени)"
)
RE_INLINE_INN = re.compile(r"(?iu)[,(]?\s*инн\s*[:#№]?\s*(\d{10}|\d{12})\b\s*\)?")
RE_ANY_INN = re.compile(r"(?<!\d)(\d{10}|\d{12})(?!\d)")
SYNTHETIC_NO_CONTRACT_BREAKDOWN = "(без разбивки по договорам)"
HIER_BALANCE_TOLERANCE = Decimal("0.05")
RE_PREAMBLE_ACCOUNT = re.compile(r"(?iu)по\s+сч[её]ту\s+(\d{2}(?:[.,][0-9A-Za-zА-Яа-яЁё]{1,3})?)")
RE_VAT_RATE_HINT = re.compile(r"(?<!\d)(22|20|10|7|5)\s*(?:%|/\s*1(?:22|20|10|07|05))")

NU_INDICATOR_VALUES = {"ну", "пр", "вр", "контроль"}
BU_INDICATOR_VALUES = {"бу"}
INDICATOR_VALUES = NU_INDICATOR_VALUES | BU_INDICATOR_VALUES

SUBCONTO_TYPE_LABELS = {
    "контрагенты",
    "договоры",
    "документы расчетов с контрагентами",
    "документы расчетов",
    "счета-фактуры полученные",
    "счета-фактуры выданные",
    "счета фактуры полученные",
    "счета фактуры выданные",
}

ADVANCE_VAT_RATES: list[tuple[str, Decimal, Decimal]] = [
    ("22/122", Decimal("22"), Decimal("122")),
    ("20/120", Decimal("20"), Decimal("120")),
    ("10/110", Decimal("10"), Decimal("110")),
    ("7/107", Decimal("7"), Decimal("107")),
    ("5/105", Decimal("5"), Decimal("105")),
]
RATE_BY_PERCENT = {int(num): (label, num, den) for label, num, den in ADVANCE_VAT_RATES}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

SUMMARY_MARKERS = (
    "итого",
    "всего",
    "total",
    "grand total",
    "итого по",
    "всего по",
    "обороты за период",
)

NO_CONTRACT_VALUES = {
    "",
    "-",
    "--",
    "без договора",
    "<без договора>",
    "основной договор (не указан)",
    "не указан",
    "нет договора",
    "none",
    "null",
    "n/a",
}

TAX_EXEMPT_VALUES = {
    "да",
    "yes",
    "true",
    "1",
    "без ндс",
    "безндс",
    "0%",
    "0",
    "exempt",
    "no vat",
    "не облагается",
}

LEGAL_FORM_PHRASES = (
    "общество с ограниченной ответственностью",
    "публичное акционерное общество",
    "непубличное акционерное общество",
    "закрытое акционерное общество",
    "открытое акционерное общество",
    "акционерное общество",
    "индивидуальный предприниматель",
)
LEGAL_FORM_TOKENS = {
    "ооо", "оао", "зао", "пао", "ао", "нао", "ип", "нко", "ано", "тоо", "гуп", "муп", "фгуп",
    "кфх", "чп", "llc", "ltd", "inc", "gmbh",
}

XML_NS_MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
XML_NS_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
XML_NS_PKG_REL = "http://schemas.openxmlformats.org/package/2006/relationships"


@dataclass(frozen=True)
class OsvRow:
    row_number: int
    account: str
    counterparty: str
    inn: str
    contract: str
    doc_date: date | None
    debit: Decimal
    credit: Decimal
    vat_exempt: bool
    source: str
    vat_rate: int | None = None


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    account: str
    counterparty: str
    inn: str
    contract: str
    doc_date: str
    age_days: int | None
    amount_rub: Decimal
    expected_rub: Decimal | None
    delta_rub: Decimal | None
    message: str
    recommendation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "account": self.account,
            "counterparty": self.counterparty,
            "inn": self.inn,
            "contract": self.contract,
            "doc_date": self.doc_date,
            "age_days": self.age_days,
            "amount_rub": format_money(self.amount_rub),
            "expected_rub": format_money(self.expected_rub) if self.expected_rub is not None else "",
            "delta_rub": format_money(self.delta_rub) if self.delta_rub is not None else "",
            "message": self.message,
            "recommendation": self.recommendation,
        }


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------


def quantize_money(value: Decimal) -> Decimal:
    return value.quantize(CENT, rounding=ROUND_HALF_UP)


def format_money(value: Decimal) -> str:
    return f"{quantize_money(value):.2f}"


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize CSV formula injection, but keep valid negative numbers as-is."""
    text = "" if value is None else str(value)
    if not text:
        return ""
    stripped = text.lstrip(" ")
    if stripped and stripped[0] in ("=", "+", "-", "@", "\t", "\r"):
        if not re.fullmatch(r"-\d+(?:\.\d+)?", stripped):
            return "'" + text
    return text


def normalize_spaces(text: str) -> str:
    cleaned = text.replace("\u00a0", " ").replace("\u202f", " ").strip()
    return re.sub(r"\s+", " ", cleaned)


def normalize_header_text(text: str) -> str:
    lowered = normalize_spaces(text).lower().replace("ё", "е")
    lowered = re.sub(r"[^a-zа-я0-9_%/. <>-]+", " ", lowered)
    return re.sub(r"\s+", " ", lowered).strip()


def normalize_party_name(text: str) -> str:
    """Normalize a counterparty name for name-based joins (quotes, case, legal form, inline INN)."""
    lowered = normalize_spaces(text).lower().replace("ё", "е")
    lowered = RE_INLINE_INN.sub(" ", lowered)
    for phrase in LEGAL_FORM_PHRASES:
        lowered = lowered.replace(phrase, " ")
    lowered = re.sub(r"[^0-9a-zа-я]+", " ", lowered)
    tokens = [tok for tok in lowered.split() if tok not in LEGAL_FORM_TOKENS]
    result = " ".join(tokens)
    if not result:
        result = re.sub(r"\s+", " ", re.sub(r"[^0-9a-zа-я]+", " ", lowered)).strip()
    return result


def normalize_contract_key(text: str) -> str:
    norm = normalize_header_text(text)
    return "" if norm in NO_CONTRACT_VALUES else norm


def normalize_account(raw: str) -> str:
    text = normalize_spaces(raw).upper().replace(",", ".")
    text = text.replace(" ", "")
    # Normalize Latin/Cyrillic lookalikes for 76.AV / 76.VA
    if text in {"76.АВ", "76.AB", "76.AV", "76АВ", "76AB", "76AV"}:
        return "76.АВ"
    if text in {"76.ВА", "76.BA", "76.VA", "76ВА", "76BA", "76VA"}:
        return "76.ВА"
    match = re.fullmatch(r"(60|62)\.0?([12])", text)
    if match:
        return f"{match.group(1)}.0{match.group(2)}"
    return text


def validate_fns_inn(raw_inn: str) -> tuple[bool, str]:
    """Validate 10-digit or 12-digit Russian INN checksum per FNS algorithm."""
    inn = normalize_spaces(raw_inn)
    if not inn:
        return True, ""
    if not inn.isdigit():
        return False, "ИНН содержит нецифровые символы"
    if len(inn) not in (10, 12):
        return False, f"Некорректная длина ИНН ({len(inn)}, ожидается 10 или 12 цифр)"
    if set(inn) == {"0"}:
        return False, "ИНН состоит только из нулей"

    digits = [int(ch) for ch in inn]
    if len(digits) == 10:
        weights = (2, 4, 10, 3, 5, 9, 4, 6, 8)
        checksum = (sum(d * w for d, w in zip(digits[:9], weights)) % 11) % 10
        if checksum != digits[9]:
            return False, f"Неверная контрольная цифра 10-значного ИНН (ожидалась {checksum}, получена {digits[9]})"
        return True, ""

    weights_11 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    weights_12 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    c11 = (sum(d * w for d, w in zip(digits[:10], weights_11)) % 11) % 10
    c12 = (sum(d * w for d, w in zip(digits[:11], weights_12)) % 11) % 10
    if c11 != digits[10] or c12 != digits[11]:
        return (
            False,
            f"Неверные контрольные цифры 12-значного ИНН (ожидались {c11}{c12}, получены {digits[10]}{digits[11]})",
        )
    return True, ""


def parse_ru_decimal(raw: str) -> Decimal:
    text = normalize_spaces(raw)
    if not text or text in {"-", "--", "н/д", "n/a"}:
        return ZERO
    negative = False
    if text.startswith("(") and text.endswith(")"):
        negative = True
        text = text[1:-1].strip()
    text = text.replace("\u2212", "-")
    text = re.sub(r"(?i)(руб\.?|rub|₽|р\.)", "", text)
    text = text.replace(" ", "")
    # Handle comma decimal separator vs thousands separator
    if "," in text and "." in text:
        if text.rfind(",") > text.rfind("."):
            text = text.replace(".", "").replace(",", ".")
        else:
            text = text.replace(",", "")
    elif "," in text:
        parts = text.split(",")
        if len(parts) == 2 and len(parts[1]) <= 4:
            text = parts[0] + "." + parts[1]
        else:
            text = text.replace(",", "")
    try:
        val = Decimal(text)
    except InvalidOperation as exc:
        raise ValueError(f"Не удалось распознать числовое значение: {raw!r}") from exc
    if negative and val > 0:
        val = -val
    return quantize_money(val)


def add_calendar_years(d: date, years: int) -> date:
    """Add exact calendar years (Art. 192 GK RF): 29.02 maps to the last day of February."""
    target_year = d.year + years
    try:
        return d.replace(year=target_year)
    except ValueError:
        return date(target_year, 2, 28)


def statute_deadline(doc_date: date) -> date:
    """Last day of the 3-year limitation period (Art. 196, 191, 192 GK RF)."""
    return add_calendar_years(doc_date, STATUTE_EXPIRED_YEARS)


def statute_status(doc_date: date, as_of: date) -> tuple[str, date, int]:
    """Return ("expired" | "soon" | "ok", deadline, days_remaining).

    The period starts the day after doc_date and ends on the same day and month
    three calendar years later; the claim is expired from the next day on.
    """
    deadline = statute_deadline(doc_date)
    remaining = (deadline - as_of).days
    if remaining < 0:
        return "expired", deadline, remaining
    if remaining <= STATUTE_SOON_DAYS_REMAINING:
        return "soon", deadline, remaining
    return "ok", deadline, remaining


def parse_date_value(raw: str) -> date | None:
    text = normalize_spaces(raw)
    if not text or text in {"-", "--"}:
        return None
    # Excel serial date (integer or fractional datetime serial like 45292, 45292.0, 45214.60)
    if re.fullmatch(r"\d{5}(?:[.,]\d+)?", text):
        serial = int(float(text.replace(",", ".")))
        if 30000 <= serial <= 60000:
            return date(1899, 12, 30) + timedelta(days=serial)
    # Strip time component if present
    date_part = text.split(" ")[0].split("T")[0]
    for fmt in ("%Y-%m-%d", "%d.%m.%Y", "%d/%m/%Y", "%Y.%m.%d", "%d-%m-%Y"):
        try:
            return datetime.strptime(date_part, fmt).date()
        except ValueError:
            continue
    # Extract embedded date from 1C document strings like "Реализация 0012 от 15.10.2026"
    m_dmy = RE_EMBEDDED_DATE_DMY.search(text)
    if m_dmy:
        try:
            return datetime.strptime(m_dmy.group(1), "%d.%m.%Y").date()
        except ValueError:
            pass
    m_ymd = RE_EMBEDDED_DATE_YMD.search(text)
    if m_ymd:
        try:
            return datetime.strptime(m_ymd.group(1), "%Y-%m-%d").date()
        except ValueError:
            pass
    return None


def parse_vat_exempt(raw: str) -> bool:
    text = normalize_header_text(raw)
    if not text:
        return False
    return text in TAX_EXEMPT_VALUES or "без ндс" in text


def parse_vat_rate_hint(raw: str) -> int | None:
    """Extract an explicit VAT rate (22/20/10/7/5) from a rate/regime cell, e.g. "22%" or "10/110"."""
    text = normalize_header_text(raw)
    if not text:
        return None
    m = RE_VAT_RATE_HINT.search(text)
    if m:
        return int(m.group(1))
    return None


# ---------------------------------------------------------------------------
# Readers
# ---------------------------------------------------------------------------


def _excel_col_to_index(col_ref: str) -> int:
    letters = re.sub(r"[^A-Za-z]", "", col_ref).upper()
    idx = 0
    for ch in letters:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return max(0, idx - 1)


def _xml_local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _extract_xlsx_text(el: ET.Element) -> str:
    parts: list[str] = []

    def walk(node: ET.Element) -> None:
        local = _xml_local_name(node.tag)
        if local == "rPh":
            return
        if local == "t":
            if node.text:
                parts.append(node.text)
            return
        for child in node:
            walk(child)

    walk(el)
    return "".join(parts)


def _discover_xlsx_sheets(zf: zipfile.ZipFile, names: set[str]) -> list[str]:
    sheet_paths: list[str] = []
    if "xl/workbook.xml" in names and "xl/_rels/workbook.xml.rels" in names:
        wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
        rels_root = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
        rel_map: dict[str, str] = {}
        for rel in rels_root.iter():
            if _xml_local_name(rel.tag) == "Relationship":
                rid = rel.attrib.get("Id", "")
                target = rel.attrib.get("Target", "")
                if rid and target:
                    rel_map[rid] = target
        for sh in wb_root.iter():
            if _xml_local_name(sh.tag) != "sheet":
                continue
            rid = ""
            for k, v in sh.attrib.items():
                if k.endswith("}id") or k == "id":
                    rid = v
                    break
            target = rel_map.get(rid, "")
            if not target:
                continue
            cleaned = target.lstrip("/")
            if cleaned.startswith("../"):
                cleaned = cleaned[3:]
            if not cleaned.startswith("xl/"):
                cleaned = "xl/" + cleaned
            if cleaned in names and cleaned not in sheet_paths:
                sheet_paths.append(cleaned)
    if not sheet_paths:
        sheet_paths = sorted(
            n for n in names if n.startswith("xl/worksheets/") and n.endswith(".xml")
        )
    return sheet_paths


def _parse_xlsx_style_indents(zf: zipfile.ZipFile, names: set[str]) -> list[int]:
    if "xl/styles.xml" not in names:
        return []
    try:
        styles_root = ET.fromstring(zf.read("xl/styles.xml"))
    except ET.ParseError:
        return []
    indents: list[int] = []
    for child in styles_root:
        if _xml_local_name(child.tag) == "cellXfs":
            for xf in child:
                if _xml_local_name(xf.tag) != "xf":
                    continue
                indent_val = 0
                for sub in xf:
                    if _xml_local_name(sub.tag) == "alignment":
                        raw_ind = sub.attrib.get("indent", "0")
                        if raw_ind.isdigit():
                            indent_val = int(raw_ind)
                        break
                indents.append(indent_val)
            break
    return indents


def _read_xlsx_sheet_rows(
    sheet_bytes: bytes,
    shared_strings: list[str],
    style_indents: list[int],
) -> list[list[str]]:
    sheet_root = ET.fromstring(sheet_bytes)
    rows: list[list[str]] = []
    sheet_data = None
    for child in sheet_root:
        if _xml_local_name(child.tag) == "sheetData":
            sheet_data = child
            break
    if sheet_data is None:
        return rows

    for row_el in sheet_data:
        if _xml_local_name(row_el.tag) != "row":
            continue
        cells: dict[int, str] = {}
        max_col = -1
        col_pos = 0
        for c_el in row_el:
            if _xml_local_name(c_el.tag) != "c":
                continue
            ref = c_el.attrib.get("r", "")
            col_idx = _excel_col_to_index(ref) if ref else col_pos
            col_pos += 1
            cell_type = c_el.attrib.get("t", "")
            val = ""
            if cell_type == "s":
                v_el = next((ch for ch in c_el if _xml_local_name(ch.tag) == "v"), None)
                if v_el is not None and v_el.text is not None:
                    s_idx = int(v_el.text)
                    val = shared_strings[s_idx] if 0 <= s_idx < len(shared_strings) else ""
            elif cell_type == "inlineStr":
                is_el = next((ch for ch in c_el if _xml_local_name(ch.tag) == "is"), None)
                if is_el is not None:
                    val = _extract_xlsx_text(is_el)
            elif cell_type == "b":
                v_el = next((ch for ch in c_el if _xml_local_name(ch.tag) == "v"), None)
                val = "TRUE" if (v_el is not None and v_el.text == "1") else "FALSE"
            else:
                v_el = next((ch for ch in c_el if _xml_local_name(ch.tag) == "v"), None)
                if v_el is not None and v_el.text is not None:
                    val = v_el.text
            if val and style_indents and not val[0].isspace():
                s_attr = c_el.attrib.get("s", "")
                if s_attr.isdigit():
                    s_num = int(s_attr)
                    if 0 <= s_num < len(style_indents) and style_indents[s_num] > 0:
                        val = ("  " * style_indents[s_num]) + val
            cells[col_idx] = val
            if col_idx > max_col:
                max_col = col_idx
        if max_col >= 0:
            row_list = [cells.get(i, "") for i in range(max_col + 1)]
            rows.append(row_list)
        else:
            rows.append([])
    return rows


def read_xlsx_rows(path: Path, *, is_vat_file: bool = False) -> list[list[str]]:
    """Read best matching worksheet of an .xlsx workbook using Python stdlib only."""
    try:
        zf = zipfile.ZipFile(path, "r")
    except (zipfile.BadZipFile, OSError) as exc:
        raise ValueError(f"Не удалось открыть XLSX файл {path}: {exc}") from exc

    with zf:
        names = set(zf.namelist())
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in names:
            ss_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in ss_root:
                if _xml_local_name(si.tag) == "si":
                    shared_strings.append(_extract_xlsx_text(si))

        style_indents = _parse_xlsx_style_indents(zf, names)
        sheet_paths = _discover_xlsx_sheets(zf, names)
        if not sheet_paths:
            raise ValueError(f"В XLSX файле {path} не найден ни один лист")

        first_non_empty: list[list[str]] | None = None
        best_rows: list[list[str]] | None = None
        best_score = -1
        for sp in sheet_paths:
            rows = _read_xlsx_sheet_rows(zf.read(sp), shared_strings, style_indents)
            if first_non_empty is None and any(any(normalize_spaces(c) for c in r) for r in rows):
                first_non_empty = rows
            try:
                info = detect_header(rows, is_vat_file=is_vat_file)
                score = _score_mapping(info.mapping, is_vat_file)
                if score > best_score:
                    best_score = score
                    best_rows = rows
            except ValueError:
                continue

        if best_rows is not None:
            return best_rows
        return first_non_empty if first_non_empty is not None else []


def decode_csv_bytes(raw_bytes: bytes) -> str:
    for enc in ("utf-8-sig", "cp1251"):
        try:
            return raw_bytes.decode(enc)
        except UnicodeDecodeError:
            continue
    raise ValueError("Не удалось декодировать файл (поддерживаются UTF-8, UTF-8-sig, CP1251)")


def _header_keyword_hits(cells: list[str]) -> int:
    keywords = (
        "счет",
        "account",
        "контрагент",
        "counterparty",
        "субконто",
        "инн",
        "inn",
        "договор",
        "contract",
        "дебет",
        "кредит",
        "debit",
        "credit",
        "сальдо",
        "дата",
        "date",
        "ндс",
        "vat",
    )
    hits = 0
    for cell in cells:
        norm = normalize_header_text(cell)
        if any(k in norm for k in keywords):
            hits += 1
    return hits


def read_csv_rows(path: Path) -> list[list[str]]:
    raw_bytes = path.read_bytes()
    text = decode_csv_bytes(raw_bytes)
    lines = text.splitlines()
    sample_lines = [ln for ln in lines[:HEADER_SCAN_LIMIT] if ln.strip()]
    if not sample_lines:
        return []

    best_delim = ";"
    best_score = -1
    for delim in (";", "\t", ","):
        score = 0
        for ln in sample_lines:
            parsed = next(csv.reader([ln], delimiter=delim))
            if len(parsed) >= 3:
                score += len(parsed) + _header_keyword_hits(parsed) * 5
        if score > best_score:
            best_score = score
            best_delim = delim

    reader = csv.reader(io.StringIO(text), delimiter=best_delim)
    return [list(row) for row in reader]


def read_table_rows(path: Path, *, is_vat_file: bool = False) -> list[list[str]]:
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Файл не найден: {path}")
    suffix = path.suffix.lower()
    if suffix == ".xlsx":
        return read_xlsx_rows(path, is_vat_file=is_vat_file)
    return read_csv_rows(path)


# ---------------------------------------------------------------------------
# Header detection
# ---------------------------------------------------------------------------


@dataclass
class HeaderInfo:
    data_start: int
    mapping: dict[str, int]
    headers: list[str]


def _map_columns(headers: list[str]) -> dict[str, int]:
    norm_headers = [normalize_header_text(h) for h in headers]
    mapping: dict[str, int] = {}

    def find_best(patterns: list[tuple[str, int]]) -> int | None:
        best_idx: int | None = None
        best_prio = -1
        for idx, h in enumerate(norm_headers):
            if not h:
                continue
            for pat, prio in patterns:
                if re.search(pat, h):
                    if prio > best_prio:
                        best_prio = prio
                        best_idx = idx
        return best_idx

    account_idx = find_best([
        (r"^(счет|субсчет|account|acct)$", 10),
        (r"(счет|субсчет|account)", 5),
    ])
    counterparty_idx = find_best([
        (r"^(контрагент|counterparty|покупатель|поставщик|субконто)$", 10),
        (r"(контрагент|counterparty|субконто|покупатель|поставщик|наименование)", 5),
    ])
    inn_idx = find_best([
        (r"^(инн|inn)$", 10),
        (r"\b(инн|inn)\b", 6),
    ])
    contract_idx = find_best([
        (r"^(договор|contract)$", 10),
        (r"(договор|contract|соглашение)", 5),
    ])
    doc_date_idx = find_best([
        (r"(дата документа|дата долга|дата возникновения|doc_date|debt_date)", 10),
        (r"^(дата|date)$", 8),
        (r"\b(дата|date)\b", 4),
        (r"^(документ|документ расчетов|document)$", 3),
        (r"(документ расчетов|документ-основание)", 3),
    ])
    debit_idx = find_best([
        (r"(конеч|на конец|closing).*(дебет|дт|debit)", 15),
        (r"(дебет|дт|debit).*(конеч|на конец|closing)", 15),
        (r"^(дебет|дт|debit)$", 8),
        (r"(?<!начальн)(?<!оборот)\b(дебет|дт|debit)\b", 5),
    ])
    credit_idx = find_best([
        (r"(конеч|на конец|closing).*(кредит|кт|credit)", 15),
        (r"(кредит|кт|credit).*(конеч|на конец|closing)", 15),
        (r"^(кредит|кт|credit)$", 8),
        (r"(?<!начальн)(?<!оборот)\b(кредит|кт|credit)\b", 5),
    ])
    vat_exempt_idx = find_best([
        (r"(без ндс|vat_exempt|ставка ндс|режим ндс|vat_rate)", 10),
        (r"^(ндс|vat)$", 5),
    ])
    generic_amount_idx = find_best([
        (r"(сумма|сальдо|amount|balance|ндс с аванс)", 4),
    ])

    for name, idx in (
        ("account", account_idx),
        ("counterparty", counterparty_idx),
        ("inn", inn_idx),
        ("contract", contract_idx),
        ("doc_date", doc_date_idx),
        ("debit", debit_idx),
        ("credit", credit_idx),
        ("vat_exempt", vat_exempt_idx),
        ("amount", generic_amount_idx),
    ):
        if idx is not None:
            mapping[name] = idx
    return mapping


def _score_mapping(mapping: dict[str, int], is_vat_file: bool) -> int:
    score = len(mapping) * 10
    if "counterparty" in mapping or "inn" in mapping:
        score += 15
    if "debit" in mapping or "credit" in mapping or (is_vat_file and "amount" in mapping):
        score += 15
    if "account" in mapping:
        score += 15
    return score


def detect_header(rows: list[list[str]], *, is_vat_file: bool = False) -> HeaderInfo:
    """Scan first 25 rows for 1C header row (supports single-row and 2-row merged headers)."""
    limit = min(len(rows), HEADER_SCAN_LIMIT)
    best_data_start = -1
    best_mapping: dict[str, int] = {}
    best_headers: list[str] = []
    best_score = -1

    for idx in range(limit):
        row = rows[idx]
        if not any(normalize_spaces(c) for c in row):
            continue

        # Candidate 1: single row header
        m1 = _map_columns(row)
        score1 = _score_mapping(m1, is_vat_file)
        if score1 > best_score:
            best_score = score1
            best_mapping = m1
            best_headers = [normalize_spaces(c) for c in row]
            best_data_start = idx + 1

        # Candidate 2: 2-row 1C merged header (e.g. "Сальдо на конец периода" + "Дебет"/"Кредит")
        if idx + 1 < limit and not ("debit" in m1 and "credit" in m1):
            next_row = rows[idx + 1]
            next_norm = [normalize_header_text(c) for c in next_row]
            if any(cell in {"дебет", "кредит", "дт", "кт", "debit", "credit"} for cell in next_norm):
                width = max(len(row), len(next_row))
                combined: list[str] = []
                last_top = ""
                for c_idx in range(width):
                    top = normalize_spaces(row[c_idx]) if c_idx < len(row) else ""
                    sub = normalize_spaces(next_row[c_idx]) if c_idx < len(next_row) else ""
                    if top:
                        last_top = top
                    if sub and top:
                        combined.append(f"{top} {sub}")
                    elif sub and last_top and any(
                        w in normalize_header_text(last_top) for w in ("сальдо", "оборот", "balance")
                    ):
                        combined.append(f"{last_top} {sub}")
                    else:
                        combined.append(sub or top)
                m2 = _map_columns(combined)
                score2 = _score_mapping(m2, is_vat_file) + 5
                if score2 > best_score:
                    best_score = score2
                    best_mapping = m2
                    best_headers = combined
                    best_data_start = idx + 2

    if best_data_start < 0:
        raise ValueError("Не удалось обнаружить строку заголовков ОСВ в первых 25 строках файла")

    has_entity = any(k in best_mapping for k in ("counterparty", "inn", "account"))
    has_amounts = "debit" in best_mapping or "credit" in best_mapping or (is_vat_file and "amount" in best_mapping)
    if not has_entity or not has_amounts:
        raise ValueError(
            "В таблице не найдены обязательные колонки (Счет/Субконто/Контрагент/ИНН и Дебет/Кредит)"
        )
    if not is_vat_file and "account" not in best_mapping:
        cp_idx = best_mapping.get("counterparty")
        cp_header = normalize_header_text(best_headers[cp_idx]) if cp_idx is not None and cp_idx < len(best_headers) else ""
        if "субконто" not in cp_header:
            raise ValueError("В файле ОСВ 60/62 не найдена обязательная колонка счета (Счет/Субсчет/Субконто)")

    return HeaderInfo(best_data_start, best_mapping, best_headers)


def detect_header_and_columns(
    rows: list[list[str]],
    *,
    is_vat_file: bool = False,
) -> tuple[int, dict[str, int]]:
    """Backward-compatible wrapper around detect_header()."""
    info = detect_header(rows, is_vat_file=is_vat_file)
    return info.data_start, info.mapping


def _hierarchy_column(info: HeaderInfo) -> int | None:
    """Return the index of the single hierarchical "Счет/Субконто" column, or None for multi-column layout."""
    mapping = info.mapping
    acc = mapping.get("account")
    cp = mapping.get("counterparty")
    if cp is not None and acc is not None and cp == acc:
        return cp
    if cp is None and "inn" not in mapping and acc is not None:
        return acc
    if cp is not None and "contract" not in mapping and cp < len(info.headers):
        if "субконто" in normalize_header_text(info.headers[cp]):
            return cp
    return None


def _is_summary_row(row: list[str], mapping: dict[str, int]) -> bool:
    check_indices = []
    for key in ("account", "counterparty", "contract"):
        if key in mapping:
            check_indices.append(mapping[key])
    if not check_indices:
        check_indices = [0]
    for idx in check_indices:
        if idx < len(row):
            norm = normalize_header_text(row[idx])
            for marker in SUMMARY_MARKERS:
                if norm == marker or norm.startswith(marker + " "):
                    return True
    # Also check first non-empty cell
    for cell in row[:3]:
        norm = normalize_header_text(cell)
        if norm:
            for marker in SUMMARY_MARKERS:
                if norm == marker or norm.startswith(marker + " "):
                    return True
            break
    return False


def _detect_indicator_column(data_rows: list[list[str]], mapping: dict[str, int]) -> int | None:
    """Find the 1C "Показатель" column (БУ/НУ/ПР/ВР/Контроль) by its values."""
    excluded = set(mapping.values())
    hits: dict[int, int] = {}
    for row in data_rows:
        for idx, cell in enumerate(row):
            if idx in excluded:
                continue
            if normalize_header_text(cell) in INDICATOR_VALUES:
                hits[idx] = hits.get(idx, 0) + 1
    if not hits:
        return None
    return sorted(hits.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]


def _preamble_account(rows: list[list[str]], data_start: int) -> str:
    for row in rows[: max(0, data_start)]:
        for cell in row:
            m = RE_PREAMBLE_ACCOUNT.search(normalize_spaces(cell))
            if m:
                acc = normalize_account(m.group(1))
                if RE_ACCOUNT_LABEL.match(acc):
                    return acc
    return ""


def _parse_account_label(text: str) -> str:
    """Return a normalized account code if the hierarchical label is an account row (e.g. "62.01")."""
    m = RE_ACCOUNT_LABEL_HEAD.match(text)
    if not m:
        return ""
    code = normalize_account(m.group(1))
    rest = (m.group(2) or "").strip()
    if not RE_ACCOUNT_LABEL.match(code):
        return ""
    if rest and not re.match(r"(?iu)^[,:\-]?\s*(расч|ндс|аванс)", rest):
        return ""
    return code


def _split_inline_inn(text: str) -> tuple[str, str]:
    m = RE_INLINE_INN.search(text)
    if not m:
        return text, ""
    name = normalize_spaces(RE_INLINE_INN.sub(" ", text)).strip(" ,;()")
    return name, m.group(1)


def _has_legal_entity_or_inn(text: str) -> bool:
    """Return True if text contains a valid 10/12-digit INN or a Russian/foreign legal entity form."""
    if not text:
        return False
    for match in RE_ANY_INN.finditer(text):
        valid, _ = validate_fns_inn(match.group(1))
        if valid:
            return True
    lowered = normalize_spaces(text).lower().replace("ё", "е")
    for phrase in LEGAL_FORM_PHRASES:
        if phrase in lowered:
            return True
    tokens = set(re.split(r"[^0-9a-zа-я]+", lowered))
    return bool(tokens & LEGAL_FORM_TOKENS)


def _is_contract_like(text: str) -> bool:
    """Return True if label looks like a contract subconto (and NOT a legal entity or INN)."""
    if not text or _has_legal_entity_or_inn(text):
        return False
    return bool(RE_CONTRACT_SUBCONTO.search(text))


def _classify_label(text: str) -> tuple[str, int]:
    if _parse_account_label(text):
        return "account", 0
    if _has_legal_entity_or_inn(text):
        return "counterparty", 1
    if RE_CONTRACT_SUBCONTO.search(text):
        return "contract", 2
    if RE_DOC_SUBCONTO.search(text):
        return "document", 3
    return "counterparty", 1


def _leading_indent(raw_text: str) -> int:
    if not raw_text:
        return 0
    expanded = raw_text.replace("\u00a0", " ").replace("\u202f", " ").replace("\t", "  ")
    return len(expanded) - len(expanded.lstrip(" "))


def _map_balance_column_pairs(info: HeaderInfo) -> list[tuple[int | None, int | None]]:
    """Identify (debit, credit) column index pairs for opening, turnover, and closing balances."""
    norm_headers = [normalize_header_text(h) for h in info.headers]
    pairs: list[tuple[int | None, int | None]] = []

    def find_pair(prefix_pat: str) -> tuple[int | None, int | None]:
        dt_idx: int | None = None
        kt_idx: int | None = None
        for idx, h in enumerate(norm_headers):
            if not h or not re.search(prefix_pat, h):
                continue
            if re.search(r"\b(дебет|дт|debit)\b", h) and dt_idx is None:
                dt_idx = idx
            elif re.search(r"\b(кредит|кт|credit)\b", h) and kt_idx is None:
                kt_idx = idx
        return dt_idx, kt_idx

    for pat in (r"(начальн|на начало|opening)", r"(оборот|turnover)"):
        pair = find_pair(pat)
        if pair[0] is not None or pair[1] is not None:
            pairs.append(pair)

    close_pair = (info.mapping.get("debit"), info.mapping.get("credit"))
    if close_pair not in pairs:
        pairs.append(close_pair)
    return pairs


def _balances_match(
    parent_pairs: tuple[tuple[Decimal, Decimal], ...],
    child_pairs_list: list[tuple[tuple[Decimal, Decimal], ...]],
) -> bool:
    if not child_pairs_list or not parent_pairs:
        return False
    parent_all_zero = all(dt == ZERO and kt == ZERO for dt, kt in parent_pairs)
    children_any_nonzero = any(
        dt != ZERO or kt != ZERO for child in child_pairs_list for dt, kt in child
    )
    if parent_all_zero and children_any_nonzero:
        return True
    for idx, (p_dt, p_kt) in enumerate(parent_pairs):
        sum_dt = sum((c[idx][0] for c in child_pairs_list), ZERO)
        sum_kt = sum((c[idx][1] for c in child_pairs_list), ZERO)
        direct_ok = (
            abs(sum_dt - p_dt) <= HIER_BALANCE_TOLERANCE
            and abs(sum_kt - p_kt) <= HIER_BALANCE_TOLERANCE
        )
        net_ok = abs((sum_dt - sum_kt) - (p_dt - p_kt)) <= HIER_BALANCE_TOLERANCE
        if not (direct_ok or net_ok):
            return False
    return True


# ---------------------------------------------------------------------------
# Loader
# ---------------------------------------------------------------------------


@dataclass
class _Item:
    row_number: int
    account: str
    counterparty: str
    inn: str
    contract: str
    doc_date: date | None
    debit: Decimal
    credit: Decimal
    vat_exempt: bool
    vat_rate: int | None
    min_level: int
    max_level: int
    is_account_row: bool = False
    is_type_label: bool = False
    is_subtotal: bool = False
    extra: dict[str, Any] = field(default_factory=dict)


def load_osv_rows(path: Path, *, is_vat_file: bool = False) -> list[OsvRow]:
    raw_rows = read_table_rows(path, is_vat_file=is_vat_file)
    if not raw_rows:
        raise ValueError(f"Файл пуст: {path}")

    info = detect_header(raw_rows, is_vat_file=is_vat_file)
    mapping = info.mapping
    data_rows = raw_rows[info.data_start:]
    hier_idx = _hierarchy_column(info)
    ind_idx = _detect_indicator_column(data_rows, mapping)
    default_account = _preamble_account(raw_rows, info.data_start) or ("76.АВ" if is_vat_file else "")

    def get_cell(row: list[str], key: str) -> str:
        idx = mapping.get(key)
        if idx is None or idx >= len(row):
            return ""
        return normalize_spaces(row[idx])

    def indicator_of(row: list[str]) -> str:
        if ind_idx is not None and ind_idx < len(row):
            val = normalize_header_text(row[ind_idx])
            if val in INDICATOR_VALUES:
                return val
        if hier_idx is not None and hier_idx < len(row):
            val = normalize_header_text(row[hier_idx])
            if val in INDICATOR_VALUES:
                return val
        return ""

    has_bu = any(indicator_of(r) in BU_INDICATOR_VALUES for r in data_rows)

    def amounts_of(row: list[str]) -> tuple[Decimal, Decimal]:
        debit_raw = get_cell(row, "debit")
        credit_raw = get_cell(row, "credit")
        if is_vat_file and not debit_raw and not credit_raw and "amount" in mapping:
            debit_raw = get_cell(row, "amount")
        return parse_ru_decimal(debit_raw), parse_ru_decimal(credit_raw)

    items: list[_Item] = []
    if hier_idx is not None:
        items = _collect_hierarchical_items(
            data_rows, info, hier_idx, default_account, get_cell, indicator_of, has_bu, amounts_of
        )
    else:
        items = _collect_flat_items(data_rows, info, default_account, get_cell, indicator_of, has_bu, amounts_of)

    parsed: list[OsvRow] = []
    for pos, item in enumerate(items):
        if item.is_account_row or item.is_type_label or item.is_subtotal:
            continue
        nxt = items[pos + 1] if pos + 1 < len(items) else None
        if nxt is not None and not nxt.is_account_row and nxt.min_level > item.max_level:
            # Subtotal (group) row: its children carry the detail, skip to avoid double counting.
            continue
        if not item.counterparty and not item.inn:
            continue
        if hier_idx is not None and item.debit == ZERO and item.credit == ZERO:
            continue
        if not item.account:
            continue
        parsed.append(
            OsvRow(
                row_number=item.row_number,
                account=item.account,
                counterparty=item.counterparty,
                inn=item.inn,
                contract=item.contract,
                doc_date=item.doc_date,
                debit=item.debit,
                credit=item.credit,
                vat_exempt=item.vat_exempt,
                source="vat_advances" if is_vat_file else "osv",
                vat_rate=item.vat_rate,
            )
        )
    return parsed


def _collect_flat_items(data_rows, info, default_account, get_cell, indicator_of, has_bu, amounts_of) -> list[_Item]:
    """Multi-column layout: forward-fill blank parent cells (Счет > Контрагент/ИНН > Договор)."""
    mapping = info.mapping
    levels = (("account", 0), ("counterparty", 1), ("inn", 1), ("contract", 2), ("doc_date", 3))
    ctx = {"account": default_account, "counterparty": "", "inn": "", "contract": ""}
    items: list[_Item] = []
    for offset, row in enumerate(data_rows, start=info.data_start + 1):
        if not any(normalize_spaces(c) for c in row):
            continue
        if _is_summary_row(row, mapping):
            continue
        indicator = indicator_of(row)
        if has_bu and indicator in NU_INDICATOR_VALUES:
            continue
        cells = {key: get_cell(row, key) for key, _ in levels}
        own = [lvl for key, lvl in levels if cells[key]]
        if not own:
            # Unlabeled amount-only row (unnamed subtotal): never inherit, skip.
            continue
        min_l, max_l = min(own), max(own)
        resolved: dict[str, str] = {}
        for key, lvl in levels[:4]:
            if lvl < min_l:
                resolved[key] = ctx[key]
            else:
                resolved[key] = cells[key]
        if cells["account"]:
            resolved["account"] = normalize_account(cells["account"])
        elif not resolved["account"]:
            resolved["account"] = default_account
        ctx.update(resolved)

        counterparty, inline_inn = _split_inline_inn(resolved["counterparty"]) if resolved["counterparty"] else ("", "")
        debit, credit = amounts_of(row)
        vat_cell = get_cell(row, "vat_exempt")
        items.append(
            _Item(
                row_number=offset,
                account=resolved["account"],
                counterparty=counterparty,
                inn=resolved["inn"] or inline_inn,
                contract=resolved["contract"],
                doc_date=parse_date_value(cells["doc_date"]),
                debit=debit,
                credit=credit,
                vat_exempt=parse_vat_exempt(vat_cell),
                vat_rate=parse_vat_rate_hint(vat_cell),
                min_level=min_l,
                max_level=max_l,
            )
        )
    return items


@dataclass
class _RawHierRow:
    row_number: int
    account: str
    label: str
    indent: int
    inn_cell: str
    doc_date_cell: str
    vat_cell: str
    debit: Decimal
    credit: Decimal
    balances: tuple[tuple[Decimal, Decimal], ...]
    kind: str  # "account" | "type_label" | "counterparty" | "contract_candidate" | "document" | "ambiguous"


def _collect_hierarchical_items(
    data_rows, info, hier_idx, default_account, get_cell, indicator_of, has_bu, amounts_of
) -> list[_Item]:
    """1C single-column hierarchical layout using INN/legal-entity priority, indentation, and balance math."""
    mapping = info.mapping
    acc_idx = mapping.get("account")
    separate_account = acc_idx is not None and acc_idx != hier_idx
    balance_col_pairs = _map_balance_column_pairs(info)

    def balances_of(row: list[str], close_dt: Decimal, close_kt: Decimal) -> tuple[tuple[Decimal, Decimal], ...]:
        res: list[tuple[Decimal, Decimal]] = []
        close_pair = (mapping.get("debit"), mapping.get("credit"))
        for dt_i, kt_i in balance_col_pairs:
            if (dt_i, kt_i) == close_pair:
                res.append((close_dt, close_kt))
            else:
                dt_val = parse_ru_decimal(row[dt_i]) if (dt_i is not None and dt_i < len(row)) else ZERO
                kt_val = parse_ru_decimal(row[kt_i]) if (kt_i is not None and kt_i < len(row)) else ZERO
                res.append((dt_val, kt_val))
        return tuple(res)

    raw_entries: list[_RawHierRow] = []
    cur_account = default_account

    for offset, row in enumerate(data_rows, start=info.data_start + 1):
        if not any(normalize_spaces(c) for c in row):
            continue
        if _is_summary_row(row, mapping):
            continue
        indicator = indicator_of(row)
        if has_bu and indicator in NU_INDICATOR_VALUES:
            continue
        raw_label = row[hier_idx] if hier_idx < len(row) else ""
        label = normalize_spaces(raw_label)
        debit, credit = amounts_of(row)
        bals = balances_of(row, debit, credit)
        vat_cell = get_cell(row, "vat_exempt")

        if normalize_header_text(label) in INDICATOR_VALUES:
            if normalize_header_text(label) in BU_INDICATOR_VALUES and raw_entries:
                raw_entries[-1].debit = debit
                raw_entries[-1].credit = credit
                raw_entries[-1].balances = bals
            continue

        if separate_account:
            acc_cell = normalize_spaces(row[acc_idx]) if acc_idx < len(row) else ""
            if acc_cell:
                acc = normalize_account(acc_cell)
                if acc != cur_account:
                    cur_account = acc
                    raw_entries.append(
                        _RawHierRow(
                            row_number=offset,
                            account=cur_account,
                            label=cur_account,
                            indent=0,
                            inn_cell="",
                            doc_date_cell="",
                            vat_cell="",
                            debit=ZERO,
                            credit=ZERO,
                            balances=bals,
                            kind="account",
                        )
                    )

        if not label:
            if (
                indicator in BU_INDICATOR_VALUES
                and raw_entries
                and raw_entries[-1].debit == ZERO
                and raw_entries[-1].credit == ZERO
            ):
                raw_entries[-1].debit = debit
                raw_entries[-1].credit = credit
                raw_entries[-1].balances = bals
            continue

        acc_from_label = _parse_account_label(label)
        if acc_from_label:
            cur_account = acc_from_label
            raw_entries.append(
                _RawHierRow(
                    row_number=offset,
                    account=cur_account,
                    label=label,
                    indent=_leading_indent(raw_label),
                    inn_cell="",
                    doc_date_cell="",
                    vat_cell=vat_cell,
                    debit=debit,
                    credit=credit,
                    balances=bals,
                    kind="account",
                )
            )
            continue

        if not cur_account:
            continue

        inn_cell = get_cell(row, "inn")
        is_type_label = (
            normalize_header_text(label) in SUBCONTO_TYPE_LABELS
            and debit == ZERO
            and credit == ZERO
        )
        if is_type_label:
            kind = "type_label"
        elif _has_legal_entity_or_inn(label) or inn_cell:
            kind = "counterparty"
        elif _is_contract_like(label):
            kind = "contract_candidate"
        elif RE_DOC_SUBCONTO.search(label):
            kind = "document"
        else:
            kind = "ambiguous"

        raw_entries.append(
            _RawHierRow(
                row_number=offset,
                account=cur_account,
                label=label,
                indent=_leading_indent(raw_label),
                inn_cell=inn_cell,
                doc_date_cell=get_cell(row, "doc_date"),
                vat_cell=vat_cell,
                debit=debit,
                credit=credit,
                balances=bals,
                kind=kind,
            )
        )

    def make_item(
        entry: _RawHierRow,
        *,
        counterparty: str,
        inn: str,
        contract: str,
        doc_date: date | None,
        level: int,
        is_account_row: bool = False,
        is_type_label: bool = False,
        is_subtotal: bool = False,
    ) -> _Item:
        return _Item(
            row_number=entry.row_number,
            account=entry.account,
            counterparty=counterparty,
            inn=inn,
            contract=contract,
            doc_date=doc_date,
            debit=entry.debit,
            credit=entry.credit,
            vat_exempt=parse_vat_exempt(entry.vat_cell),
            vat_rate=parse_vat_rate_hint(entry.vat_cell),
            min_level=level,
            max_level=level,
            is_account_row=is_account_row,
            is_type_label=is_type_label,
            is_subtotal=is_subtotal,
        )

    items: list[_Item] = []
    n = len(raw_entries)
    i = 0
    while i < n:
        entry = raw_entries[i]
        if entry.kind == "account":
            items.append(
                make_item(entry, counterparty="", inn="", contract="", doc_date=None, level=0, is_account_row=True)
            )
            i += 1
            continue
        if entry.kind == "type_label":
            items.append(
                make_item(entry, counterparty="", inn="", contract="", doc_date=None, level=0, is_type_label=True)
            )
            i += 1
            continue

        # Entry is a counterparty (either confirmed by INN/legal form or top-level ambiguous row).
        cp_name, inline_inn = _split_inline_inn(entry.label)
        cp_inn = inline_inn or entry.inn_cell

        # Collect potential child rows under this counterparty before next account or confirmed counterparty.
        j = i + 1
        contract_groups: list[tuple[_RawHierRow, list[_RawHierRow]]] = []
        direct_docs: list[_RawHierRow] = []

        while j < n:
            nxt = raw_entries[j]
            if nxt.kind in ("account", "type_label", "counterparty"):
                break
            if nxt.account != entry.account:
                break
            if nxt.kind == "document":
                if contract_groups:
                    contract_groups[-1][1].append(nxt)
                else:
                    direct_docs.append(nxt)
                j += 1
                continue
            if nxt.kind == "contract_candidate" or nxt.indent > entry.indent:
                contract_groups.append((nxt, []))
                j += 1
                continue
            # Ambiguous row at same or lesser indent -> next counterparty.
            break

        # Verify contract_groups via parent-child balance math (tolerance 0.05 RUB).
        if contract_groups:
            matched_count = 0
            # Check full list first, then prefixes in case a trailing row is unrelated.
            for k in range(len(contract_groups), 0, -1):
                cand_bals = [cg[0].balances for cg in contract_groups[:k]]
                if _balances_match(entry.balances, cand_bals):
                    matched_count = k
                    break

            if matched_count > 0:
                items.append(
                    make_item(
                        entry,
                        counterparty=cp_name,
                        inn=cp_inn,
                        contract="",
                        doc_date=parse_date_value(entry.doc_date_cell),
                        level=1,
                        is_subtotal=True,
                    )
                )
                consumed_until = i + 1
                for c_row, doc_rows in contract_groups[:matched_count]:
                    c_name = c_row.label
                    consumed_until += 1 + len(doc_rows)
                    if doc_rows:
                        items.append(
                            make_item(
                                c_row,
                                counterparty=cp_name,
                                inn=cp_inn,
                                contract=c_name,
                                doc_date=parse_date_value(c_row.doc_date_cell),
                                level=2,
                                is_subtotal=True,
                            )
                        )
                        for d_row in doc_rows:
                            d_date = parse_date_value(d_row.label) or parse_date_value(d_row.doc_date_cell)
                            items.append(
                                make_item(
                                    d_row,
                                    counterparty=cp_name,
                                    inn=cp_inn,
                                    contract=c_name,
                                    doc_date=d_date,
                                    level=3,
                                )
                            )
                    else:
                        c_date = parse_date_value(c_row.doc_date_cell)
                        items.append(
                            make_item(
                                c_row,
                                counterparty=cp_name,
                                inn=cp_inn,
                                contract=c_name,
                                doc_date=c_date,
                                level=2,
                            )
                        )
                i = consumed_until
                continue

        # Check direct document children under counterparty (no contract level).
        if direct_docs and _balances_match(entry.balances, [d.balances for d in direct_docs]):
            items.append(
                make_item(
                    entry,
                    counterparty=cp_name,
                    inn=cp_inn,
                    contract=SYNTHETIC_NO_CONTRACT_BREAKDOWN,
                    doc_date=parse_date_value(entry.doc_date_cell),
                    level=1,
                    is_subtotal=True,
                )
            )
            for d_row in direct_docs:
                d_date = parse_date_value(d_row.label) or parse_date_value(d_row.doc_date_cell)
                items.append(
                    make_item(
                        d_row,
                        counterparty=cp_name,
                        inn=cp_inn,
                        contract=SYNTHETIC_NO_CONTRACT_BREAKDOWN,
                        doc_date=d_date,
                        level=3,
                    )
                )
            i += 1 + len(direct_docs)
            continue

        # Flat counterparty row with NO contract sub-rows beneath it: emit with synthetic contract.
        items.append(
            make_item(
                entry,
                counterparty=cp_name,
                inn=cp_inn,
                contract=SYNTHETIC_NO_CONTRACT_BREAKDOWN,
                doc_date=parse_date_value(entry.doc_date_cell),
                level=1,
            )
        )
        i += 1

    return items


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------


class EntityResolver:
    """Join rows by INN; rows without INN fall back to the normalized counterparty name."""

    def __init__(self, rows: list[OsvRow]) -> None:
        name_inns: dict[str, set[str]] = {}
        for row in rows:
            if row.inn and row.counterparty:
                name_inns.setdefault(normalize_party_name(row.counterparty), set()).add(row.inn)
        self._name_to_inn = {name: next(iter(inns)) for name, inns in name_inns.items() if len(inns) == 1}

    def resolve(self, row: OsvRow) -> tuple[str, str]:
        """Return (entity_key, inn)."""
        if row.inn:
            return f"INN:{row.inn}", row.inn
        norm = normalize_party_name(row.counterparty)
        inn = self._name_to_inn.get(norm, "")
        if inn:
            return f"INN:{inn}", inn
        return f"NAME:{norm}", ""


@dataclass
class _EntityState:
    names: list[str] = field(default_factory=list)
    inn: str = ""
    # account side -> contract key -> amount
    sides: dict[str, dict[str, Decimal]] = field(default_factory=dict)
    contract_names: dict[str, str] = field(default_factory=dict)
    # VAT groups: (contract_key, period, rate_hint) -> amount
    adv_received_groups: dict[tuple[str, str, int | None], Decimal] = field(default_factory=dict)
    adv_issued_groups: dict[tuple[str, str, int | None], Decimal] = field(default_factory=dict)
    exempt_62_02: Decimal = ZERO
    vat_76av: Decimal = ZERO
    vat_76va: Decimal = ZERO

    def add_side(self, side: str, contract_key: str, amount: Decimal) -> None:
        bucket = self.sides.setdefault(side, {})
        bucket[contract_key] = bucket.get(contract_key, ZERO) + amount

    def total(self, side: str) -> Decimal:
        return sum(self.sides.get(side, {}).values(), ZERO)


def _period_of(row_date: date | None, as_of: date) -> str:
    ref = row_date or as_of
    return "2026+" if ref >= VAT_RATE_SWITCH_DATE else "до 2026"


def _default_rate(period: str, hint: int | None) -> tuple[str, Decimal, Decimal]:
    if hint is not None and hint in RATE_BY_PERCENT:
        return RATE_BY_PERCENT[hint]
    return RATE_BY_PERCENT[22] if period == "2026+" else RATE_BY_PERCENT[20]


def _candidate_rates(hint: int | None) -> list[tuple[str, Decimal, Decimal]]:
    if hint is not None and hint in RATE_BY_PERCENT:
        return [RATE_BY_PERCENT[hint]]
    return list(ADVANCE_VAT_RATES)


def _vat_groups(
    groups: dict[tuple[str, str, int | None], Decimal],
    contract_names: dict[str, str],
) -> list[tuple[str, Decimal, int | None, str]]:
    """Return sorted list of (label, amount, hint, period)."""
    periods_by_contract: dict[str, set[str]] = {}
    for (ckey, period, _hint) in groups:
        periods_by_contract.setdefault(ckey, set()).add(period)
    result = []
    for (ckey, period, hint), amount in sorted(groups.items(), key=lambda kv: (kv[0][0], kv[0][1], kv[0][2] or 0)):
        if amount <= ZERO:
            continue
        label = contract_names.get(ckey) or "(без договора)"
        if len(periods_by_contract.get(ckey, set())) > 1:
            label = f"{label}, {period}"
        if hint is not None:
            label = f"{label}, ставка {hint}%"
        result.append((label, amount, hint, period))
    return result


def _vat_combinations(
    groups: list[tuple[str, Decimal, int | None, str]],
) -> dict[Decimal, tuple[str, ...]] | None:
    """All achievable advance VAT totals for per-group rate assignments (mixed-rate portfolios)."""
    states: dict[Decimal, tuple[str, ...]] = {ZERO: ()}
    for label, amount, hint, _period in groups:
        new_states: dict[Decimal, tuple[str, ...]] = {}
        for subtotal, path in states.items():
            for rate_label, num, den in _candidate_rates(hint):
                value = quantize_money(amount * num / den)
                key = subtotal + value
                if key not in new_states:
                    new_states[key] = path + (f"{label}: {rate_label}",)
        if len(new_states) > MAX_VAT_COMBINATION_STATES:
            return None
        states = new_states
    return states


def _collapse_groups_by_period(
    groups: list[tuple[str, Decimal, int | None, str]],
) -> list[tuple[str, Decimal, int | None, str]]:
    merged: dict[tuple[str, int | None], Decimal] = {}
    for _label, amount, hint, period in groups:
        merged[(period, hint)] = merged.get((period, hint), ZERO) + amount
    return [
        (f"{period}" + (f", ставка {hint}%" if hint is not None else ""), amount, hint, period)
        for (period, hint), amount in sorted(merged.items(), key=lambda kv: (kv[0][0], kv[0][1] or 0))
    ]


def _best_vat_match(
    groups: list[tuple[str, Decimal, int | None, str]],
    actual: Decimal,
) -> tuple[Decimal, Decimal, tuple[str, ...]]:
    """Return (abs_diff, best_expected, rate_assignment) for the closest achievable VAT total."""
    combos = _vat_combinations(groups)
    if combos is None:
        combos = _vat_combinations(_collapse_groups_by_period(groups)) or {ZERO: ()}
    best_key = min(combos.keys(), key=lambda k: (abs(actual - k), k))
    return abs(actual - best_key), best_key, combos[best_key]


def _finding(rule_id: str, severity: str, account: str, cp: str, inn: str, amount: Decimal, message: str,
             recommendation: str, *, contract: str = "", doc_date: str = "", age_days: int | None = None,
             expected: Decimal | None = None, delta: Decimal | None = None) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        account=account,
        counterparty=cp,
        inn=inn,
        contract=contract,
        doc_date=doc_date,
        age_days=age_days,
        amount_rub=amount,
        expected_rub=expected,
        delta_rub=delta,
        message=message,
        recommendation=recommendation,
    )


WRONG_SIDE_RULES = {
    ("62.01", "credit"): (
        "Кредитовое сальдо на счете 62.01 (расчеты с покупателями)",
        "аванс или переплата покупателя учтены на 62.01 вместо 62.02",
        "Проверить счета расчетов в документах поступления оплаты (аванс должен попасть на 62.02), "
        "перепровести документы или оформить 'Корректировку долга'.",
    ),
    ("62.02", "debit"): (
        "Дебетовое сальдо на счете 62.02 (авансы полученные)",
        "зачтено авансов больше, чем получено",
        "Проверить зачет авансов в документах реализации и восстановить корректную последовательность проведения.",
    ),
    ("60.01", "debit"): (
        "Дебетовое сальдо на счете 60.01 (расчеты с поставщиками)",
        "оплата поставщику учтена на 60.01 вместо 60.02 или образовалась переплата",
        "Проверить счета расчетов в документах списания с расчетного счета (аванс должен попасть на 60.02), "
        "перепровести документы или оформить 'Корректировку долга'.",
    ),
    ("60.02", "credit"): (
        "Кредитовое сальдо на счете 60.02 (авансы выданные)",
        "зачтено авансов больше, чем выдано",
        "Проверить зачет авансов в документах поступления и восстановить корректную последовательность проведения.",
    ),
}


def audit_osv(
    osv_rows: list[OsvRow],
    vat_rows: list[OsvRow],
    *,
    as_of: date,
    check_vat_advances: bool,
    check_vat_issued: bool | None = None,
) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    all_rows = list(osv_rows) + list(vat_rows)
    resolver = EntityResolver(all_rows)
    if check_vat_issued is None:
        check_vat_issued = any(r.account == "76.ВА" for r in all_rows)

    entities: dict[str, _EntityState] = {}
    inn_to_names: dict[str, dict[str, str]] = {}
    checked_inns: set[str] = set()

    total_red_balance = ZERO
    total_wrong_side = ZERO
    total_expired_debt = ZERO
    total_expiring_soon_debt = ZERO

    for row in all_rows:
        key, inn = resolver.resolve(row)
        state = entities.setdefault(key, _EntityState())
        if row.counterparty and row.counterparty not in state.names:
            state.names.append(row.counterparty)
        if inn:
            state.inn = inn
        ckey = normalize_contract_key(row.contract)
        if ckey not in state.contract_names:
            state.contract_names[ckey] = row.contract if ckey else ""
        period = _period_of(row.doc_date, as_of)
        doc_iso = row.doc_date.isoformat() if row.doc_date else ""

        if row.account == "62.01" and row.debit > ZERO:
            state.add_side("62.01_dt", ckey, row.debit)
        elif row.account == "62.02" and row.credit > ZERO:
            state.add_side("62.02_kt", ckey, row.credit)
            if row.vat_exempt:
                state.exempt_62_02 += row.credit
            else:
                gkey = (ckey, period, row.vat_rate)
                state.adv_received_groups[gkey] = state.adv_received_groups.get(gkey, ZERO) + row.credit
        elif row.account == "60.01" and row.credit > ZERO:
            state.add_side("60.01_kt", ckey, row.credit)
        elif row.account == "60.02" and row.debit > ZERO:
            state.add_side("60.02_dt", ckey, row.debit)
            if not row.vat_exempt:
                gkey = (ckey, period, row.vat_rate)
                state.adv_issued_groups[gkey] = state.adv_issued_groups.get(gkey, ZERO) + row.debit
        elif row.account == "76.АВ" and row.debit > ZERO:
            state.vat_76av += row.debit
        elif row.account == "76.ВА" and row.credit > ZERO:
            state.vat_76va += row.credit

        # OSV002: Red negative closing balances
        for side_name, value in (("Дебету", row.debit), ("Кредиту", row.credit)):
            if value < ZERO:
                total_red_balance += abs(value)
                findings.append(_finding(
                    "OSV002", "critical", row.account, row.counterparty, inn, value,
                    f"Красное отрицательное сальдо по {side_name} счета {row.account}: "
                    f"{format_money(value)} RUB (строка {row.row_number}).",
                    "Проверить последовательность проведения документов, сторно-проводки и "
                    "перепровести документы расчетов по договору.",
                    contract=row.contract, doc_date=doc_iso, expected=ZERO, delta=value,
                ))

        # OSV002 (high): positive balance on the wrong side of the account
        for side in ("debit", "credit"):
            rule = WRONG_SIDE_RULES.get((row.account, side))
            value = row.debit if side == "debit" else row.credit
            if rule is not None and value > ZERO:
                title, meaning, recommendation = rule
                total_wrong_side += value
                findings.append(_finding(
                    "OSV002", "high", row.account, row.counterparty, inn, value,
                    f"{title}: {format_money(value)} RUB (строка {row.row_number}); {meaning}.",
                    recommendation,
                    contract=row.contract, doc_date=doc_iso, expected=ZERO, delta=value,
                ))

        # OSV004: Statute of limitations, exact 3 calendar years (Art. 196, 191, 192 GK RF)
        net_mag = abs(row.debit) + abs(row.credit)
        if row.doc_date is not None and net_mag > ZERO and not row.account.startswith("76"):
            age_days = (as_of - row.doc_date).days
            status, deadline, remaining = statute_status(row.doc_date, as_of)
            if status == "expired":
                total_expired_debt += net_mag
                findings.append(_finding(
                    "OSV004", "high", row.account, row.counterparty, inn, net_mag,
                    f"Истек срок исковой давности: 3 года с {row.doc_date.isoformat()} истекли "
                    f"{deadline.isoformat()} (ст. 196, 192 ГК РФ), на {as_of.isoformat()} прошло {age_days} дн.; "
                    f"счет {row.account}, сумма {format_money(net_mag)} RUB.",
                    "Провести инвентаризацию расчетов (ИНВ-17), проверить акты сверки и признание долга "
                    "(перерыв срока, ст. 203 ГК РФ) и списать безнадежную задолженность либо включить в доходы.",
                    contract=row.contract, doc_date=row.doc_date.isoformat(), age_days=age_days,
                ))
            elif status == "soon":
                total_expiring_soon_debt += net_mag
                findings.append(_finding(
                    "OSV004", "high", row.account, row.counterparty, inn, net_mag,
                    f"Срок исковой давности истекает {deadline.isoformat()} (осталось {remaining} дн. на "
                    f"{as_of.isoformat()}; 3 года с {row.doc_date.isoformat()}, ст. 196, 192 ГК РФ); "
                    f"счет {row.account}, сумма {format_money(net_mag)} RUB.",
                    "Подписать акт сверки с контрагентом для перерыва срока исковой давности (ст. 203 ГК РФ) "
                    "или направить досудебную претензию.",
                    contract=row.contract, doc_date=row.doc_date.isoformat(), age_days=age_days,
                ))

        # OSV005(b): Invalid FNS INN checksum (once per distinct invalid INN)
        if row.inn and row.inn not in checked_inns:
            checked_inns.add(row.inn)
            valid_inn, inn_err = validate_fns_inn(row.inn)
            if not valid_inn:
                findings.append(_finding(
                    "OSV005", "medium", row.account, row.counterparty, row.inn, net_mag,
                    f"Невалидный ИНН '{row.inn}': {inn_err}.",
                    "Проверить карточку контрагента в 1С по ЕГРЮЛ/ЕГРИП и исправить ИНН.",
                    contract=row.contract, doc_date=doc_iso,
                ))

        # Collect INN -> distinct names for OSV005(a)
        if row.inn and row.counterparty:
            inn_to_names.setdefault(row.inn, {})[normalize_party_name(row.counterparty)] = row.counterparty

        # OSV005(c): Balance hanging on "Без договора" or empty contract
        if net_mag > ZERO and not row.account.startswith("76") and not ckey:
            findings.append(_finding(
                "OSV005", "medium", row.account, row.counterparty, inn, net_mag,
                f"Ненулевой остаток {format_money(net_mag)} RUB по счету {row.account} "
                f"завис без договора ('{row.contract or 'пусто'}').",
                "Привязать документы оплаты и отгрузки к корректному договору в 1С "
                "для автоматического зачета авансов.",
                contract=row.contract or "(пусто)", doc_date=doc_iso,
            ))

    # OSV005(a): Duplicate counterparties sharing same INN under different names
    for inn, name_map in sorted(inn_to_names.items()):
        if len(name_map) > 1:
            display_names = ", ".join(sorted(name_map.values()))
            findings.append(_finding(
                "OSV005", "medium", "60/62", display_names, inn, ZERO,
                f"Обнаружены дубли контрагентов с одинаковым ИНН {inn} под разными наименованиями: {display_names}.",
                "Объединить дубли в справочнике 'Контрагенты' 1С (обработка 'Поиск и удаление дублей') "
                "и перепровести взаиморасчеты.",
            ))

    total_offset_same = ZERO
    total_offset_cross = ZERO
    total_vat_mismatch = ZERO

    pairs = (
        ("62.01_dt", "62.02_kt", "62.01/62.02", "62.01 Дт", "62.02 Кт", "покупателя"),
        ("60.01_kt", "60.02_dt", "60.01/60.02", "60.01 Кт", "60.02 Дт", "поставщику"),
    )

    for key in sorted(entities.keys()):
        state = entities[key]
        cp_name = state.names[0] if state.names else ""
        inn = state.inn

        # OSV001: unoffset advances, split by contract
        for debt_side, adv_side, acc_label, debt_title, adv_title, party in pairs:
            debt = dict(state.sides.get(debt_side, {}))
            adv = dict(state.sides.get(adv_side, {}))
            if not debt or not adv:
                continue
            for ckey in sorted(set(debt) & set(adv)):
                offset = quantize_money(min(debt[ckey], adv[ckey]))
                if offset <= ZERO:
                    continue
                total_offset_same += offset
                contract_disp = state.contract_names.get(ckey, "") or "(без договора)"
                findings.append(_finding(
                    "OSV001", "critical", acc_label, cp_name, inn, offset,
                    f"Незачтенный аванс {party} по одному договору '{contract_disp}': {debt_title} = "
                    f"{format_money(debt[ckey])} RUB и {adv_title} = {format_money(adv[ckey])} RUB. "
                    f"Сумма к зачету: {format_money(offset)} RUB.",
                    "Выполнить зачет аванса в документе отгрузки/поступления или 'Корректировкой долга' на сумму "
                    f"{format_money(offset)} RUB; проверить хронологию проведения документов.",
                    contract=contract_disp, expected=ZERO, delta=offset,
                ))
                debt[ckey] -= offset
                adv[ckey] -= offset
            rem_debt = {k: v for k, v in debt.items() if v > ZERO}
            rem_adv = {k: v for k, v in adv.items() if v > ZERO}
            cross = quantize_money(min(sum(rem_debt.values(), ZERO), sum(rem_adv.values(), ZERO)))
            if cross > ZERO:
                total_offset_cross += cross
                debt_names = ", ".join(state.contract_names.get(k, "") or "(без договора)" for k in sorted(rem_debt))
                adv_names = ", ".join(state.contract_names.get(k, "") or "(без договора)" for k in sorted(rem_adv))
                findings.append(_finding(
                    "OSV001", "high", acc_label, cp_name, inn, cross,
                    f"Встречные остатки {party} по разным договорам: {debt_title} по [{debt_names}] = "
                    f"{format_money(sum(rem_debt.values(), ZERO))} RUB и {adv_title} по [{adv_names}] = "
                    f"{format_money(sum(rem_adv.values(), ZERO))} RUB. Возможный взаимозачет: "
                    f"{format_money(cross)} RUB, но для зачета между разными договорами нужен двусторонний "
                    "акт взаимозачета (ст. 410 ГК РФ).",
                    "Согласовать и подписать с контрагентом акт взаимозачета (ст. 410 ГК РФ), затем отразить его "
                    "документом 'Корректировка долга' (вид 'Зачет авансов'); без акта автоматический зачет "
                    "между договорами недопустим.",
                    contract=f"{debt_names} / {adv_names}", expected=ZERO, delta=cross,
                ))

        # OSV003: Advance VAT received 76.АВ vs 62.02 (mixed-rate portfolios supported)
        if check_vat_advances:
            vat_76av = quantize_money(state.vat_76av)
            groups = _vat_groups(state.adv_received_groups, state.contract_names)
            taxable_adv = sum((g[1] for g in groups), ZERO)
            total_adv = state.total("62.02_kt")
            if vat_76av > ZERO and total_adv == ZERO:
                total_vat_mismatch += vat_76av
                findings.append(_finding(
                    "OSV003", "critical", "76.АВ/62.02", cp_name, inn, vat_76av,
                    f"Зависший авансовый НДС на счете 76.АВ ({format_money(vat_76av)} RUB) "
                    "при нулевом сальдо авансов на 62.02 (не принят к вычету НДС с зачтенного/возвращенного аванса).",
                    "Сформировать записи книги покупок по зачтенным/возвращенным авансам "
                    "и закрыть остаток по счету 76.АВ.",
                    expected=ZERO, delta=vat_76av,
                ))
            elif vat_76av > ZERO and taxable_adv == ZERO and state.exempt_62_02 > ZERO:
                total_vat_mismatch += vat_76av
                findings.append(_finding(
                    "OSV003", "critical", "76.АВ/62.02", cp_name, inn, vat_76av,
                    f"Начислен НДС на 76.АВ ({format_money(vat_76av)} RUB) по договору без НДС "
                    f"(62.02 без НДС = {format_money(state.exempt_62_02)} RUB).",
                    "Проверить ставку НДС в договоре и счете-фактуре на аванс, "
                    "сторнировать ошибочное начисление на счете 76.АВ.",
                    expected=ZERO, delta=vat_76av,
                ))
            elif taxable_adv > ZERO and vat_76av == ZERO:
                expected = sum(
                    (quantize_money(amount * _default_rate(period, hint)[1] / _default_rate(period, hint)[2])
                     for _l, amount, hint, period in groups),
                    ZERO,
                )
                rates_used = ", ".join(sorted({_default_rate(p, h)[0] for _l, _a, h, p in groups}))
                total_vat_mismatch += expected
                findings.append(_finding(
                    "OSV003", "critical", "76.АВ/62.02", cp_name, inn, ZERO,
                    f"Отсутствует авансовый НДС на счете 76.АВ при облагаемом остатке "
                    f"62.02 Кт = {format_money(taxable_adv)} RUB (ожидалось {format_money(expected)} RUB "
                    f"по ставке {rates_used}; с 2026 года базовая расчетная ставка 22/122).",
                    "Выставить счет-фактуру на аванс (обработка 'Регистрация счетов-фактур "
                    "на аванс') и начислить НДС на счет 76.АВ.",
                    expected=expected, delta=-expected,
                ))
            elif taxable_adv > ZERO:
                best_diff, best_expected, assignment = _best_vat_match(groups, vat_76av)
                if best_diff > VAT_TOLERANCE:
                    delta = quantize_money(vat_76av - best_expected)
                    total_vat_mismatch += best_diff
                    findings.append(_finding(
                        "OSV003", "critical", "76.АВ/62.02", cp_name, inn, vat_76av,
                        f"Сумма 76.АВ ({format_money(vat_76av)} RUB) не объясняется ни одной допустимой "
                        f"комбинацией расчетных ставок НДС (22/122, 20/120, 10/110, 7/107, 5/105) по договорам "
                        f"62.02 Кт = {format_money(taxable_adv)} RUB. Ближайший вариант "
                        f"[{'; '.join(assignment)}]: ожидалось {format_money(best_expected)} RUB, "
                        f"отклонение {format_money(delta)} RUB.",
                        "Проверить счета-фактуры на аванс, частичные зачеты и ставки НДС "
                        "по договорам; привести сальдо 76.АВ в соответствие с 62.02.",
                        expected=best_expected, delta=delta,
                    ))

        # OSV003: Advance VAT issued 76.ВА vs 60.02 (deduction is a right, so only stuck/excess are errors)
        if check_vat_issued:
            vat_76va = quantize_money(state.vat_76va)
            groups_va = _vat_groups(state.adv_issued_groups, state.contract_names)
            adv_issued = state.total("60.02_dt")
            if vat_76va > ZERO and adv_issued == ZERO:
                total_vat_mismatch += vat_76va
                findings.append(_finding(
                    "OSV003", "critical", "76.ВА/60.02", cp_name, inn, vat_76va,
                    f"Зависший НДС с авансов выданных на счете 76.ВА ({format_money(vat_76va)} RUB) при нулевом "
                    "сальдо 60.02: НДС, принятый к вычету с аванса, не восстановлен после зачета/возврата "
                    "(пп. 3 п. 3 ст. 170 НК РФ).",
                    "Сформировать записи книги продаж на восстановление НДС по зачтенным/возвращенным авансам "
                    "и закрыть остаток по счету 76.ВА.",
                    expected=ZERO, delta=vat_76va,
                ))
            elif vat_76va > ZERO:
                max_possible = sum(
                    (max(quantize_money(amount * num / den) for _lbl, num, den in _candidate_rates(hint))
                     for _l, amount, hint, _p in groups_va),
                    ZERO,
                )
                if vat_76va > max_possible + VAT_TOLERANCE:
                    delta = quantize_money(vat_76va - max_possible)
                    total_vat_mismatch += delta
                    findings.append(_finding(
                        "OSV003", "critical", "76.ВА/60.02", cp_name, inn, vat_76va,
                        f"НДС с авансов выданных на 76.ВА ({format_money(vat_76va)} RUB) превышает максимально "
                        f"возможный вычет {format_money(max_possible)} RUB от 60.02 Дт = "
                        f"{format_money(adv_issued)} RUB (превышение {format_money(delta)} RUB).",
                        "Проверить счета-фактуры поставщиков на аванс и записи книги покупок; "
                        "восстановить излишне принятый к вычету НДС.",
                        expected=max_possible, delta=delta,
                    ))

    findings.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(f.severity, 9),
            f.rule_id,
            f.inn,
            f.counterparty,
            f.account,
            f.doc_date,
            f.contract,
        )
    )

    by_severity = {"critical": 0, "high": 0, "medium": 0}
    by_rule = {f"OSV00{i}": 0 for i in range(1, 6)}
    for item in findings:
        by_severity[item.severity] = by_severity.get(item.severity, 0) + 1
        by_rule[item.rule_id] = by_rule.get(item.rule_id, 0) + 1

    summary = {
        "total_findings": len(findings),
        "by_severity": by_severity,
        "by_rule": by_rule,
        "total_offsettable_rub": format_money(total_offset_same + total_offset_cross),
        "total_offsettable_same_contract_rub": format_money(total_offset_same),
        "total_offsettable_cross_contract_rub": format_money(total_offset_cross),
        "total_red_balance_rub": format_money(total_red_balance),
        "total_wrong_side_balance_rub": format_money(total_wrong_side),
        "total_vat_mismatch_rub": format_money(total_vat_mismatch),
        "total_expired_debt_rub": format_money(total_expired_debt),
        "total_expiring_soon_debt_rub": format_money(total_expiring_soon_debt),
        "counterparties_count": len(entities),
        "strict_failed": (by_severity["critical"] + by_severity["high"]) > 0,
    }
    return findings, summary


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------


def render_markdown(meta: dict[str, Any], summary: dict[str, Any], findings: list[Finding]) -> str:
    lines: list[str] = [
        "# Аудит ОСВ 1С по счетам 60, 62, 76.АВ и 76.ВА",
        "",
        "## Параметры проверки",
        f"- Дата оценки исковой давности (`as_of`): `{meta['as_of']}`",
        f"- Файл ОСВ 60/62: `{meta['osv_file']}` (строк обработано: {meta['rows_parsed']})",
        f"- Файл 76.АВ/76.ВА: `{meta['vat_advances_file'] or 'не задан (проверка по строкам 76.АВ/76.ВА в основном файле)'}` (строк: {meta['vat_rows_parsed']})",
        f"- Контрагентов в анализе: {summary['counterparties_count']}",
        "",
        "## Сводка результатов",
        "",
        "| Показатель | Значение |",
        "|---|---|",
        f"| Всего находок | {summary['total_findings']} |",
        f"| Критические (`critical`) | {summary['by_severity']['critical']} |",
        f"| Высокий риск (`high`) | {summary['by_severity']['high']} |",
        f"| Средний риск (`medium`) | {summary['by_severity']['medium']} |",
        f"| Сумма к взаимозачету авансов (`OSV001`) | {summary['total_offsettable_rub']} RUB |",
        f"| ...в т.ч. по одному договору (`critical`) | {summary['total_offsettable_same_contract_rub']} RUB |",
        f"| ...в т.ч. между разными договорами, нужен акт по ст. 410 ГК РФ (`high`) | {summary['total_offsettable_cross_contract_rub']} RUB |",
        f"| Сумма красного сальдо (`OSV002`) | {summary['total_red_balance_rub']} RUB |",
        f"| Сальдо не на своей стороне счета (`OSV002`) | {summary['total_wrong_side_balance_rub']} RUB |",
        f"| Расхождение авансового НДС 76.АВ/76.ВА (`OSV003`) | {summary['total_vat_mismatch_rub']} RUB |",
        f"| Долги с истекшим сроком исковой давности, 3 года (`OSV004`) | {summary['total_expired_debt_rub']} RUB |",
        f"| Долги, срок давности истекает в ближайшие {STATUTE_SOON_DAYS_REMAINING} дн. (`OSV004`) | {summary['total_expiring_soon_debt_rub']} RUB |",
        "",
        "## Распределение по правилам",
        "",
        "| Правило | Количество |",
        "|---|---|",
    ]
    for rule_id in ("OSV001", "OSV002", "OSV003", "OSV004", "OSV005"):
        lines.append(f"| `{rule_id}` | {summary['by_rule'].get(rule_id, 0)} |")

    lines.append("")
    lines.append("## Детализация находок")
    lines.append("")
    if not findings:
        lines.append("Нарушений по правилам `OSV001`..`OSV005` не обнаружено.")
    else:
        lines.append("| Правило | Уровень | Счет | Контрагент | ИНН | Договор | Сумма (RUB) | Описание |")
        lines.append("|---|---|---|---|---|---|---:|---|")
        for f in findings:
            safe_cp = f.counterparty.replace("|", "/")
            safe_contract = f.contract.replace("|", "/")
            safe_msg = f.message.replace("|", "/")
            lines.append(
                f"| `{f.rule_id}` | `{f.severity}` | `{f.account}` | {safe_cp} | `{f.inn}` | {safe_contract} | "
                f"{format_money(f.amount_rub)} | {safe_msg} |"
            )

    lines.append("")
    return "\n".join(lines)


CSV_FIELDS = [
    "rule_id",
    "severity",
    "account",
    "counterparty",
    "inn",
    "contract",
    "doc_date",
    "age_days",
    "amount_rub",
    "expected_rub",
    "delta_rub",
    "message",
    "recommendation",
]


def write_outputs(
    out_dir: Path,
    meta: dict[str, Any],
    summary: dict[str, Any],
    findings: list[Finding],
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    json_payload = {
        "meta": meta,
        "summary": summary,
        "findings": [f.to_dict() for f in findings],
    }
    (out_dir / "osv_60_62_audit.json").write_text(
        json.dumps(json_payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    md_text = render_markdown(meta, summary, findings)
    (out_dir / "osv_60_62_audit.md").write_text(md_text, encoding="utf-8")

    # Russian Excel opens ";"-separated UTF-8 with BOM correctly.
    with (out_dir / "osv_60_62_audit.csv").open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS, delimiter=";")
        writer.writeheader()
        for f in findings:
            raw_row = f.to_dict()
            safe_row = {k: sanitize_csv_cell(raw_row.get(k, "")) for k in CSV_FIELDS}
            writer.writerow(safe_row)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Deterministic 1C OSV 60/62/76.AV/76.VA debt and advance VAT auditor (stdlib only)."
    )
    parser.add_argument(
        "--osv",
        required=True,
        type=Path,
        help="Path to 1C OSV 60/62 export (.csv or .xlsx)",
    )
    parser.add_argument(
        "--vat-advances",
        type=Path,
        default=None,
        help="Optional path to 1C OSV 76.AV and/or 76.VA export (.csv or .xlsx)",
    )
    parser.add_argument(
        "--as-of",
        type=str,
        default=None,
        help="Reference date for statute of limitations (YYYY-MM-DD, default: today)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("osv_60_62_audit_out"),
        help="Output directory for JSON, Markdown, and CSV reports",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 2 if any critical or high findings are detected",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        return 0 if code == 0 else 1

    if args.as_of:
        try:
            as_of_date = date.fromisoformat(args.as_of)
        except ValueError:
            print(f"Ошибка: некорректная дата --as-of (ожидается YYYY-MM-DD): {args.as_of}", file=sys.stderr)
            return 1
    else:
        as_of_date = date.today()

    try:
        osv_rows = load_osv_rows(args.osv, is_vat_file=False)
        vat_rows: list[OsvRow] = []
        if args.vat_advances is not None:
            vat_rows = load_osv_rows(args.vat_advances, is_vat_file=True)
    except (FileNotFoundError, ValueError, OSError, ET.ParseError) as exc:
        print(f"Ошибка чтения входных данных: {exc}", file=sys.stderr)
        return 1

    all_rows = osv_rows + vat_rows
    has_76av = any(r.account == "76.АВ" for r in all_rows)
    has_76va = any(r.account == "76.ВА" for r in all_rows)
    vat_file_only_76va = bool(vat_rows) and all(r.account == "76.ВА" for r in vat_rows)
    check_vat_advances = has_76av or (args.vat_advances is not None and not vat_file_only_76va)

    findings, summary = audit_osv(
        osv_rows,
        vat_rows,
        as_of=as_of_date,
        check_vat_advances=check_vat_advances,
        check_vat_issued=has_76va,
    )

    meta = {
        "as_of": as_of_date.isoformat(),
        "osv_file": args.osv.as_posix(),
        "vat_advances_file": args.vat_advances.as_posix() if args.vat_advances is not None else "",
        "rows_parsed": len(osv_rows),
        "vat_rows_parsed": len(vat_rows),
        "check_vat_advances": check_vat_advances,
        "check_vat_issued": has_76va,
    }
    write_outputs(args.out_dir, meta, summary, findings)

    if args.strict and summary["strict_failed"]:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
