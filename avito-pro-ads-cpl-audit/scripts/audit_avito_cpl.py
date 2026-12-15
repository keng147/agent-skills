#!/usr/bin/env python3
"""Deterministic Avito Pro ads budget and CPL auditor (CSV/TSV/XLSX + optional ATS/CRM calls)."""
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
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any

TWO_PLACES = Decimal("0.01")
HUNDRED = Decimal("100")
ZERO = Decimal("0")
BASE_PROMO = "Без продвижения"

# Default thresholds
DEFAULT_MIN_SPEND_NO_CONTACTS = Decimal("1000")
WINDOW_TRAP_MIN_VIEWS = 100
WINDOW_TRAP_MIN_FAVORITES = 10
WINDOW_TRAP_MAX_CR_PCT = Decimal("0.5")
CALLS_MISSED_RATE_THRESHOLD_PCT = Decimal("20.00")
CALLS_CONTACT_GAP_THRESHOLD_PCT = Decimal("30.00")

AVITO_COLUMN_ALIASES: dict[str, tuple[str, ...]] = {
    "ad_id": (
        "номер объявления",
        "id",
        "id объявления",
        "идентификатор",
        "идентификатор объявления",
        "ad_id",
        "item_id",
        "номер",
    ),
    "title": (
        "название",
        "заголовок",
        "название объявления",
        "объявление",
        "title",
        "name",
    ),
    "category": (
        "категория",
        "категория объявления",
        "раздел",
        "category",
    ),
    "city": (
        "город",
        "регион",
        "город / регион",
        "город/регион",
        "населенный пункт",
        "локация",
        "city",
        "region",
    ),
    "impressions": (
        "показы",
        "показы в поиске",
        "показы всего",
        "impressions",
    ),
    "views": (
        "просмотры",
        "просмотры объявления",
        "просмотры всего",
        "views",
    ),
    "contacts": (
        "контакты",
        "запросы контактов",
        "контакты всего",
        "обращения",
        "contacts",
    ),
    "phone_contacts": (
        "запросы номера телефона",
        "просмотры телефона",
        "контакты по телефону",
        "показы телефона",
        "телефон",
        "звонки",
        "phone_contacts",
    ),
    "chat_contacts": (
        "написали в чат",
        "сообщения в чат",
        "контакты в чате",
        "чаты",
        "chat_contacts",
    ),
    "favorites": (
        "избранное",
        "добавления в избранное",
        "в избранное",
        "favorites",
    ),
    "spend": (
        "расходы всего",
        "списания",
        "расходы",
        "расход",
        "затраты",
        "бюджет",
        "spend",
        "cost",
    ),
    "spend_placement": (
        "расходы на размещение",
        "размещение",
        "стоимость размещения",
        "placement_spend",
    ),
    "spend_promo": (
        "расходы на продвижение",
        "стоимость продвижения",
        "promo_spend",
    ),
    "promo": (
        "услуга продвижения",
        "продвижение",
        "услуги продвижения",
        "тариф продвижения",
        "тип продвижения",
        "услуга",
        "promo",
        "promotion",
    ),
}

CALLS_COLUMN_ALIASES: dict[str, tuple[str, ...]] = {
    "city_or_source": (
        "город",
        "источник",
        "город/источник",
        "город / источник",
        "регион",
        "канал",
        "city",
        "source",
        "city_or_source",
    ),
    "calls_total": (
        "звонки всего",
        "всего звонков",
        "звонки",
        "входящие звонки",
        "calls_total",
        "calls",
        "total",
    ),
    "calls_answered": (
        "принятые",
        "принятые звонки",
        "отвеченные",
        "отвеченные звонки",
        "calls_answered",
        "answered",
    ),
    "calls_missed": (
        "пропущенные",
        "пропущенные звонки",
        "неотвеченные",
        "потерянные",
        "calls_missed",
        "missed",
    ),
}

TOTAL_ROW_MARKERS = {"итого", "всего", "total", "summary", "итого:", "всего:"}
AGGREGATE_CALL_KEYS = {"всего", "итого", "авито", "авито pro", "avito", "avito pro", "all", "total"}
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
HEADER_SCAN_LIMIT = 20


def q2(value: Decimal) -> Decimal:
    """Quantize Decimal to 2 decimal places using ROUND_HALF_UP."""
    return value.quantize(TWO_PLACES, rounding=ROUND_HALF_UP)


def fmt_dec(value: Decimal | None) -> str:
    """Format Decimal as fixed 2-decimal string or empty string."""
    if value is None:
        return ""
    return f"{q2(value):.2f}"


def fmt_rub(value: Decimal | None) -> str:
    """Format RUB amount for Markdown report."""
    if value is None:
        return "н/д"
    s = f"{q2(value):,.2f}".replace(",", " ").replace(".", ",")
    return f"{s} ₽"


def fmt_pct(value: Decimal | None) -> str:
    """Format percentage for Markdown report."""
    if value is None:
        return "н/д"
    return f"{q2(value):.2f}%".replace(".", ",")


def csv_safe(value: Any) -> str:
    """Protect CSV cells against Formula Injection (DDE / spreadsheet formulas)."""
    if value is None:
        return ""
    text = str(value)
    if not text:
        return ""
    if text[0] in FORMULA_PREFIXES or text.lstrip().startswith(("=", "+", "@")):
        return "'" + text
    return text


def normalize_header(raw: Any) -> str:
    """Normalize column header for matching, stripping unit and currency suffixes."""
    text = str(raw or "").strip().lower().replace("ё", "е")
    text = re.sub(r"\(\s*(?:руб\.?|rub|р\.|₽|шт\.?|%)\s*\)", "", text)
    text = re.sub(r",\s*(?:руб\.?|rub|р\.|₽|шт\.?|%)\s*$", "", text)
    text = re.sub(r"\s+", " ", text).strip(" ,;:")
    return text


def normalize_key(raw: str) -> str:
    """Normalize city/source string for case-insensitive matching."""
    text = raw.strip().lower().replace("ё", "е")
    text = re.sub(r"^(?:г\.|город)\s*", "", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def parse_ru_decimal(raw: Any, field_name: str = "value") -> Decimal:
    """Parse Russian/English formatted number strictly into Decimal."""
    if raw is None:
        return ZERO
    if isinstance(raw, Decimal):
        return raw
    if isinstance(raw, int) and not isinstance(raw, bool):
        return Decimal(raw)
    if isinstance(raw, float):
        return Decimal(str(raw))

    text = str(raw).strip()
    if not text or text.lower() in {"-", "--", "н/д", "n/a", "none", "null"}:
        return ZERO

    # Strip currency/unit markers
    cleaned = re.sub(r"(?i)(руб\.?|rub|р\.|₽|%)", "", text)
    # Remove regular and non-breaking spaces
    cleaned = cleaned.replace("\u00a0", "").replace("\u202f", "").replace("\u2009", "").replace(" ", "")
    cleaned = cleaned.strip()
    if not cleaned or cleaned in {"-", "--"}:
        return ZERO

    if "," in cleaned and "." in cleaned:
        if cleaned.rfind(",") > cleaned.rfind("."):
            cleaned = cleaned.replace(".", "").replace(",", ".")
        else:
            cleaned = cleaned.replace(",", "")
    elif "," in cleaned:
        if cleaned.count(",") == 1:
            cleaned = cleaned.replace(",", ".")
        elif re.fullmatch(r"[+-]?\d{1,3}(?:,\d{3})+", cleaned):
            cleaned = cleaned.replace(",", "")

    try:
        return Decimal(cleaned)
    except InvalidOperation as exc:
        raise ValueError(f"Некорректное числовое значение '{raw}' в поле '{field_name}'") from exc


def parse_ru_int(raw: Any, field_name: str = "value") -> int:
    """Parse integer count from Russian/English formatted value."""
    dec = parse_ru_decimal(raw, field_name=field_name)
    if dec < ZERO:
        raise ValueError(f"Отрицательное значение '{raw}' в целочисленном поле '{field_name}'")
    return int(dec.to_integral_value(rounding=ROUND_HALF_UP))


def normalize_promo(raw: Any) -> str:
    """Normalize Avito Pro promotion service name."""
    text = str(raw or "").strip()
    if not text:
        return BASE_PROMO
    low = text.lower().replace("ё", "е")
    if low in {"-", "--", "нет", "без продвижения", "без услуг", "базовое", "базовое размещение", "none", "no"}:
        return BASE_PROMO
    if "без продвижен" in low or "без услуг" in low:
        return BASE_PROMO

    mult_match = re.search(r"(?:^|[^a-zа-я0-9])[xх](20|15|10|5|2)(?:$|[^0-9])", low)
    has_xl = bool(re.search(r"(?:^|[^a-zа-я0-9])xl(?:$|[^a-zа-я0-9])", low) or "xl-объявл" in low)
    if mult_match and has_xl:
        return f"x{mult_match.group(1)} + XL"
    if mult_match:
        return f"x{mult_match.group(1)}"
    if has_xl:
        return "XL"

    return text


def detect_encoding_and_decode(raw_bytes: bytes) -> tuple[str, str]:
    """Auto-detect encoding among utf-8-sig (with BOM), utf-8, cp1251."""
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        try:
            return "utf-8-sig", raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError:
            pass
    for enc in ("utf-8", "cp1251"):
        try:
            text = raw_bytes.decode(enc)
            return enc, text
        except UnicodeDecodeError:
            continue
    raise ValueError("Не удалось определить кодировку файла (поддерживаются utf-8-sig, utf-8, cp1251)")


def detect_delimiter(text: str, suffix: str = "") -> str:
    """Auto-detect delimiter among ';', '\\t', ','."""
    lines = [line for line in text.splitlines() if line.strip()][:10]
    if not lines:
        return "\t" if suffix.lower() == ".tsv" else ";"

    candidates = ("\t", ";", ",") if suffix.lower() == ".tsv" else (";", "\t", ",")
    best_delim = candidates[0]
    best_score = -1

    for delim in candidates:
        counts = []
        for line in lines:
            try:
                parsed = next(csv.reader([line], delimiter=delim))
                counts.append(len(parsed) - 1)
            except csv.Error:
                counts.append(0)
        if not counts or counts[0] <= 0:
            continue
        consistent = sum(1 for c in counts if c == counts[0])
        score = consistent * 100 + counts[0]
        if score > best_score:
            best_score = score
            best_delim = delim

    return best_delim


def _xlsx_col_to_index(cell_ref: str) -> int:
    """Convert Excel column letters (e.g. 'A1', 'AB12') to 0-based index."""
    col_str = "".join(ch for ch in cell_ref if ch.isalpha()).upper()
    if not col_str:
        return 0
    idx = 0
    for ch in col_str:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx - 1


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def _extract_xlsx_text(elem: ET.Element) -> str:
    """Extract visible text from <si>/<is> element, skipping <rPh> phonetic subtrees."""
    parts: list[str] = []

    def _walk(node: ET.Element) -> None:
        tag = _strip_ns(node.tag)
        if tag == "rPh":
            return
        if tag == "t" and node.text is not None:
            parts.append(node.text)
            return
        for child in node:
            _walk(child)

    _walk(elem)
    return "".join(parts)


def _read_xlsx_shared_strings(zf: zipfile.ZipFile) -> list[str]:
    if "xl/sharedStrings.xml" not in zf.namelist():
        return []
    root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
    strings: list[str] = []
    for si in root:
        if _strip_ns(si.tag) != "si":
            continue
        strings.append(_extract_xlsx_text(si))
    return strings


def _resolve_xlsx_sheet_paths(zf: zipfile.ZipFile) -> list[tuple[str, str]]:
    """Return list of (sheet_name, zip_member_path) in workbook.xml order."""
    namelist = set(zf.namelist())
    rel_map: dict[str, str] = {}
    if "xl/_rels/workbook.xml.rels" in namelist:
        rels_root = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
        for rel in rels_root:
            if _strip_ns(rel.tag) != "Relationship":
                continue
            rid = rel.attrib.get("Id", "")
            target = rel.attrib.get("Target", "")
            if rid and target:
                norm_target = target.lstrip("/")
                if not norm_target.startswith("xl/"):
                    norm_target = "xl/" + norm_target
                rel_map[rid] = norm_target

    sheets: list[tuple[str, str]] = []
    if "xl/workbook.xml" in namelist:
        wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
        for elem in wb_root.iter():
            if _strip_ns(elem.tag) != "sheet":
                continue
            name = elem.attrib.get("name", "")
            rid = ""
            for k, v in elem.attrib.items():
                if _strip_ns(k) == "id":
                    rid = v
                    break
            target = rel_map.get(rid, "")
            if target and target in namelist:
                sheets.append((name or target, target))

    if not sheets:
        fallback = sorted(
            n for n in namelist if re.fullmatch(r"xl/worksheets/sheet\d+\.xml", n)
        )
        sheets = [(n, n) for n in fallback]
    return sheets


def _parse_xlsx_sheet_rows(zf: zipfile.ZipFile, member: str, shared_strings: list[str]) -> list[list[str]]:
    root = ET.fromstring(zf.read(member))
    rows: list[list[str]] = []
    for row_elem in root.iter():
        if _strip_ns(row_elem.tag) != "row":
            continue
        cells: dict[int, str] = {}
        next_idx = 0
        for c_elem in row_elem:
            if _strip_ns(c_elem.tag) != "c":
                continue
            ref = c_elem.attrib.get("r", "")
            col_idx = _xlsx_col_to_index(ref) if ref else next_idx
            next_idx = col_idx + 1
            cell_type = c_elem.attrib.get("t", "")
            val = ""
            if cell_type == "s":
                v_elem = next((ch for ch in c_elem if _strip_ns(ch.tag) == "v"), None)
                if v_elem is not None and v_elem.text is not None:
                    try:
                        val = shared_strings[int(v_elem.text.strip())]
                    except (ValueError, IndexError):
                        val = ""
            elif cell_type == "inlineStr":
                val = _extract_xlsx_text(c_elem)
            elif cell_type == "b":
                v_elem = next((ch for ch in c_elem if _strip_ns(ch.tag) == "v"), None)
                val = "TRUE" if (v_elem is not None and v_elem.text == "1") else "FALSE"
            else:
                v_elem = next((ch for ch in c_elem if _strip_ns(ch.tag) == "v"), None)
                if v_elem is not None and v_elem.text is not None:
                    val = v_elem.text
            cells[col_idx] = val.strip()

        if not cells:
            continue
        max_col = max(cells.keys())
        row_list = [cells.get(i, "") for i in range(max_col + 1)]
        if any(cell != "" for cell in row_list):
            rows.append(row_list)
    return rows


def _find_header_row_index(
    rows: list[list[str]],
    aliases: dict[str, tuple[str, ...]] | None,
) -> tuple[int, int]:
    """Scan up to HEADER_SCAN_LIMIT non-empty rows to locate the best header row.

    Returns (row_index, matched_canonical_count).
    """
    if not rows:
        return 0, 0
    if not aliases:
        return 0, 0

    best_idx = 0
    best_score = -1
    scan_limit = min(len(rows), HEADER_SCAN_LIMIT)
    for idx in range(scan_limit):
        mapped = map_columns(rows[idx], aliases)
        score = len(mapped)
        if score > best_score:
            best_score = score
            best_idx = idx
    return best_idx, max(best_score, 0)


def _rows_to_records(rows: list[list[str]], header_idx: int) -> list[dict[str, Any]]:
    if not rows or header_idx >= len(rows):
        return []
    headers = [str(cell or "").strip() for cell in rows[header_idx]]
    records: list[dict[str, Any]] = []
    for row in rows[header_idx + 1 :]:
        if not row or all(not str(cell or "").strip() for cell in row):
            continue
        record = {
            headers[i]: (row[i].strip() if i < len(row) else "")
            for i in range(len(headers))
            if headers[i]
        }
        records.append(record)
    return records


def read_tabular_file(
    path: Path,
    aliases: dict[str, tuple[str, ...]] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """Read CSV, TSV, or XLSX file (pure stdlib) into raw row dicts and format metadata."""
    if not path.exists():
        raise FileNotFoundError(f"Файл не найден: {path}")
    if not path.is_file():
        raise ValueError(f"Путь не является файлом: {path}")

    suffix = path.suffix.lower()
    if suffix == ".xlsx":
        try:
            with zipfile.ZipFile(path, "r") as zf:
                shared_strings = _read_xlsx_shared_strings(zf)
                sheets = _resolve_xlsx_sheet_paths(zf)
                if not sheets:
                    raise ValueError(f"В файле XLSX не найдены листы: {path}")

                best_sheet_name = sheets[0][0]
                best_rows: list[list[str]] = []
                best_header_idx = 0
                best_score = -1

                for sheet_name, member in sheets:
                    sheet_rows = _parse_xlsx_sheet_rows(zf, member, shared_strings)
                    if not sheet_rows:
                        continue
                    h_idx, score = _find_header_row_index(sheet_rows, aliases)
                    if score > best_score or (best_score < 0 and sheet_rows):
                        best_score = score
                        best_sheet_name = sheet_name
                        best_rows = sheet_rows
                        best_header_idx = h_idx

                records = _rows_to_records(best_rows, best_header_idx)
                return records, {
                    "format": "xlsx",
                    "encoding": "xlsx",
                    "delimiter": "xlsx",
                    "sheet": best_sheet_name,
                }
        except (zipfile.BadZipFile, ET.ParseError, KeyError) as exc:
            raise ValueError(f"Поврежденный или некорректный файл XLSX '{path}': {exc}") from exc

    if suffix not in {".csv", ".tsv", ".txt"}:
        raise ValueError(f"Неподдерживаемый формат файла '{suffix}' (ожидаются .csv, .tsv, .xlsx)")

    raw_bytes = path.read_bytes()
    if not raw_bytes.strip():
        raise ValueError(f"Файл пустой: {path}")

    encoding, text = detect_encoding_and_decode(raw_bytes)
    delimiter = detect_delimiter(text, suffix=suffix)

    try:
        reader = csv.reader(io.StringIO(text), delimiter=delimiter)
        all_rows = [
            [cell.strip() for cell in row]
            for row in reader
            if row and any(cell.strip() for cell in row)
        ]
    except csv.Error as exc:
        raise ValueError(f"Ошибка разбора CSV '{path}': {exc}") from exc

    header_idx, _ = _find_header_row_index(all_rows, aliases)
    records = _rows_to_records(all_rows, header_idx)

    return records, {
        "format": "tsv" if delimiter == "\t" else "csv",
        "encoding": encoding,
        "delimiter": "\\t" if delimiter == "\t" else delimiter,
    }


def map_columns(
    raw_headers: list[str],
    aliases: dict[str, tuple[str, ...]],
) -> dict[str, str]:
    """Map canonical field names to actual header names in the file."""
    norm_to_orig: dict[str, str] = {}
    for h in raw_headers:
        nh = normalize_header(h)
        if nh and nh not in norm_to_orig:
            norm_to_orig[nh] = h

    mapped: dict[str, str] = {}
    for canonical, candidates in aliases.items():
        for alias in candidates:
            if alias in norm_to_orig:
                mapped[canonical] = norm_to_orig[alias]
                break
    return mapped


@dataclass
class AdRecord:
    ad_id: str
    title: str
    category: str
    city: str
    impressions: int
    views: int
    contacts: int
    favorites: int
    spend: Decimal
    promo: str
    phone_contacts: int | None = None
    chat_contacts: int | None = None
    ctr_pct: Decimal | None = None
    cr_pct: Decimal | None = None
    cpl: Decimal | None = None
    rule_codes: list[str] = field(default_factory=list)
    max_severity: str = "ok"


@dataclass
class CallRecord:
    city_or_source: str
    calls_total: int
    calls_answered: int
    calls_missed: int


@dataclass
class Finding:
    rule_id: str
    severity: str
    scope: str
    entity: str
    title: str
    message: str
    recommendation: str
    metrics: dict[str, Any]


def calc_ctr(views: int, impressions: int) -> Decimal | None:
    if impressions <= 0:
        return None
    return q2((Decimal(views) / Decimal(impressions)) * HUNDRED)


def calc_cr(contacts: int, views: int) -> Decimal | None:
    if views <= 0:
        return None
    return q2((Decimal(contacts) / Decimal(views)) * HUNDRED)


def calc_cpl(spend: Decimal, contacts: int) -> Decimal | None:
    if contacts <= 0:
        return None
    return q2(spend / Decimal(contacts))


def severity_rank(sev: str) -> int:
    return {"critical": 4, "high": 3, "medium": 2, "low": 1, "ok": 0}.get(sev, 0)


def _is_total_marker(val: str) -> bool:
    low = val.strip().lower().replace("ё", "е")
    return low in TOTAL_ROW_MARKERS or low.startswith(("итого ", "всего "))


def load_avito_ads(path: Path) -> tuple[list[AdRecord], dict[str, str]]:
    """Load, parse, and aggregate Avito Pro ads statistics file by ad_id."""
    raw_rows, fmt_meta = read_tabular_file(path, aliases=AVITO_COLUMN_ALIASES)
    if not raw_rows:
        raise ValueError(f"В файле статистики Авито Pro нет строк с данными: {path}")

    headers = list(raw_rows[0].keys())
    col_map = map_columns(headers, AVITO_COLUMN_ALIASES)

    has_spend = (
        "spend" in col_map
        or "spend_placement" in col_map
        or "spend_promo" in col_map
    )
    required_fields = ("ad_id", "views", "contacts")
    missing = [f for f in required_fields if f not in col_map]
    if not has_spend:
        missing.append("spend")
    if missing:
        raise ValueError(
            f"Не найдены обязательные колонки Авито Pro: {', '.join(missing)}. "
            f"Найденные заголовки: {', '.join(headers)}"
        )

    has_phone_col = "phone_contacts" in col_map
    has_chat_col = "chat_contacts" in col_map

    # Aggregate multiple rows sharing the same ad_id (e.g., daily Avito Pro exports "По дням")
    grouped_order: list[str] = []
    grouped_data: dict[str, dict[str, Any]] = {}

    for idx, row in enumerate(raw_rows, start=2):
        ad_id = str(row.get(col_map["ad_id"], "") or "").strip()
        title = str(row.get(col_map.get("title", ""), "") or "").strip()
        first_cell = str(next(iter(row.values()), "") or "").strip()

        if _is_total_marker(ad_id) or _is_total_marker(title) or _is_total_marker(first_cell):
            continue
        if not ad_id:
            continue

        category = str(row.get(col_map.get("category", ""), "") or "").strip() or "Без категории"
        city = str(row.get(col_map.get("city", ""), "") or "").strip() or "Не указан"
        promo = normalize_promo(row.get(col_map.get("promo", ""), ""))

        try:
            impressions = (
                parse_ru_int(row.get(col_map["impressions"]), "impressions")
                if "impressions" in col_map
                else 0
            )
            views = parse_ru_int(row.get(col_map["views"]), "views")
            contacts = parse_ru_int(row.get(col_map["contacts"]), "contacts")
            favorites = (
                parse_ru_int(row.get(col_map["favorites"]), "favorites")
                if "favorites" in col_map
                else 0
            )
            phone_contacts = (
                parse_ru_int(row.get(col_map["phone_contacts"]), "phone_contacts")
                if has_phone_col
                else None
            )
            chat_contacts = (
                parse_ru_int(row.get(col_map["chat_contacts"]), "chat_contacts")
                if has_chat_col
                else None
            )
            if "spend" in col_map:
                spend = q2(parse_ru_decimal(row.get(col_map["spend"]), "spend"))
            else:
                sp_place = (
                    parse_ru_decimal(row.get(col_map["spend_placement"]), "spend_placement")
                    if "spend_placement" in col_map
                    else ZERO
                )
                sp_promo = (
                    parse_ru_decimal(row.get(col_map["spend_promo"]), "spend_promo")
                    if "spend_promo" in col_map
                    else ZERO
                )
                spend = q2(sp_place + sp_promo)
        except ValueError as exc:
            raise ValueError(f"Строка {idx} (ID={ad_id}): {exc}") from exc

        if spend < ZERO:
            raise ValueError(f"Строка {idx} (ID={ad_id}): отрицательный расход {spend}")

        if ad_id not in grouped_data:
            grouped_order.append(ad_id)
            grouped_data[ad_id] = {
                "title": title,
                "category": category,
                "city": city,
                "impressions": 0,
                "views": 0,
                "contacts": 0,
                "favorites": 0,
                "spend": ZERO,
                "phone_contacts": 0 if has_phone_col else None,
                "chat_contacts": 0 if has_chat_col else None,
                "promo_spend": defaultdict(lambda: ZERO),
            }

        bucket = grouped_data[ad_id]
        if not bucket["title"] and title:
            bucket["title"] = title
        if bucket["category"] == "Без категории" and category != "Без категории":
            bucket["category"] = category
        if bucket["city"] == "Не указан" and city != "Не указан":
            bucket["city"] = city
        bucket["impressions"] += impressions
        bucket["views"] += views
        bucket["contacts"] += contacts
        bucket["favorites"] += favorites
        bucket["spend"] += spend
        if phone_contacts is not None and bucket["phone_contacts"] is not None:
            bucket["phone_contacts"] += phone_contacts
        if chat_contacts is not None and bucket["chat_contacts"] is not None:
            bucket["chat_contacts"] += chat_contacts
        bucket["promo_spend"][promo] += spend if spend > ZERO else Decimal("0.01")

    ads: list[AdRecord] = []
    for ad_id in grouped_order:
        bucket = grouped_data[ad_id]
        promo_spend: dict[str, Decimal] = bucket["promo_spend"]
        paid_promos = {p: sp for p, sp in promo_spend.items() if p != BASE_PROMO}
        if paid_promos:
            chosen_promo = max(paid_promos.items(), key=lambda kv: kv[1])[0]
        else:
            chosen_promo = BASE_PROMO

        total_spend = q2(bucket["spend"])
        ads.append(
            AdRecord(
                ad_id=ad_id,
                title=bucket["title"] or f"Объявление {ad_id}",
                category=bucket["category"],
                city=bucket["city"],
                impressions=bucket["impressions"],
                views=bucket["views"],
                contacts=bucket["contacts"],
                favorites=bucket["favorites"],
                spend=total_spend,
                promo=chosen_promo,
                phone_contacts=bucket["phone_contacts"],
                chat_contacts=bucket["chat_contacts"],
                ctr_pct=calc_ctr(bucket["views"], bucket["impressions"]),
                cr_pct=calc_cr(bucket["contacts"], bucket["views"]),
                cpl=calc_cpl(total_spend, bucket["contacts"]),
            )
        )

    if not ads:
        raise ValueError(f"После фильтрации в файле Авито Pro не осталось объявлений: {path}")

    return ads, fmt_meta


def load_calls_csv(path: Path) -> tuple[list[CallRecord], dict[str, str]]:
    """Load optional aggregated ATS/CRM calls table."""
    raw_rows, fmt_meta = read_tabular_file(path, aliases=CALLS_COLUMN_ALIASES)
    if not raw_rows:
        raise ValueError(f"В файле звонков АТС/CRM нет строк с данными: {path}")

    headers = list(raw_rows[0].keys())
    col_map = map_columns(headers, CALLS_COLUMN_ALIASES)

    if "city_or_source" not in col_map:
        raise ValueError(
            "В файле звонков АТС/CRM не найдена колонка Город/Источник. "
            f"Найденные заголовки: {', '.join(headers)}"
        )
    if "calls_answered" not in col_map:
        raise ValueError(
            "В файле звонков АТС/CRM не найдена колонка Принятые. "
            f"Найденные заголовки: {', '.join(headers)}"
        )
    if "calls_total" not in col_map and "calls_missed" not in col_map:
        raise ValueError(
            "В файле звонков АТС/CRM нужна колонка 'Звонки всего' или 'Пропущенные'."
        )

    calls: list[CallRecord] = []
    for idx, row in enumerate(raw_rows, start=2):
        key = str(row.get(col_map["city_or_source"], "") or "").strip()
        if not key or key.lower() in TOTAL_ROW_MARKERS:
            continue

        try:
            answered = parse_ru_int(row.get(col_map["calls_answered"]), "calls_answered")
            total = (
                parse_ru_int(row.get(col_map["calls_total"]), "calls_total")
                if "calls_total" in col_map
                else None
            )
            missed = (
                parse_ru_int(row.get(col_map["calls_missed"]), "calls_missed")
                if "calls_missed" in col_map
                else None
            )
        except ValueError as exc:
            raise ValueError(f"Файл звонков, строка {idx} ({key}): {exc}") from exc

        if total is None and missed is not None:
            total = answered + missed
        elif missed is None and total is not None:
            missed = max(0, total - answered)
        assert total is not None and missed is not None
        if total < answered + missed:
            total = answered + missed

        calls.append(
            CallRecord(
                city_or_source=key,
                calls_total=total,
                calls_answered=answered,
                calls_missed=missed,
            )
        )

    return calls, fmt_meta


def aggregate_group(ads: list[AdRecord]) -> dict[str, Any]:
    """Compute Decimal metrics for a group of ads."""
    impressions = sum(a.impressions for a in ads)
    views = sum(a.views for a in ads)
    contacts = sum(a.contacts for a in ads)
    favorites = sum(a.favorites for a in ads)
    spend = q2(sum((a.spend for a in ads), ZERO))
    waste_spend = q2(sum((a.spend for a in ads if a.contacts == 0), ZERO))
    return {
        "ads_count": len(ads),
        "impressions": impressions,
        "views": views,
        "contacts": contacts,
        "favorites": favorites,
        "spend": fmt_dec(spend),
        "spend_dec": spend,
        "waste_spend": fmt_dec(waste_spend),
        "ctr_pct": fmt_dec(calc_ctr(views, impressions)) or None,
        "cr_pct": fmt_dec(calc_cr(contacts, views)) or None,
        "cpl": fmt_dec(calc_cpl(spend, contacts)) or None,
    }


def run_audit(
    ads: list[AdRecord],
    *,
    calls: list[CallRecord] | None = None,
    target_cpl: Decimal | None = None,
    min_spend_no_contacts: Decimal = DEFAULT_MIN_SPEND_NO_CONTACTS,
) -> dict[str, Any]:
    """Execute full three-axis aggregation and AVCPL001..AVCPL005 rules."""
    total_impressions = sum(a.impressions for a in ads)
    total_views = sum(a.views for a in ads)
    total_contacts = sum(a.contacts for a in ads)
    total_favorites = sum(a.favorites for a in ads)
    total_spend = q2(sum((a.spend for a in ads), ZERO))
    waste_spend = q2(sum((a.spend for a in ads if a.contacts == 0), ZERO))
    waste_share_pct = (
        q2((waste_spend / total_spend) * HUNDRED) if total_spend > ZERO else ZERO
    )

    # Category average CPL (for AVCPL002 fallback when target_cpl is not provided)
    by_category_ads: dict[str, list[AdRecord]] = defaultdict(list)
    for ad in ads:
        by_category_ads[ad.category].append(ad)

    category_avg_cpl: dict[str, Decimal | None] = {}
    for cat, cat_ads in by_category_ads.items():
        cat_spend = sum((a.spend for a in cat_ads), ZERO)
        cat_contacts = sum(a.contacts for a in cat_ads)
        category_avg_cpl[cat] = calc_cpl(cat_spend, cat_contacts)

    # City x Category baseline (BASE_PROMO) CPL (for AVCPL003)
    by_city_cat_ads: dict[tuple[str, str], list[AdRecord]] = defaultdict(list)
    base_city_cat_cpl: dict[tuple[str, str], Decimal | None] = {}
    base_city_cat_bucket: dict[tuple[str, str], list[AdRecord]] = defaultdict(list)
    city_display_by_key: dict[str, str] = {}
    for ad in ads:
        ck = normalize_key(ad.city)
        if ck not in city_display_by_key:
            city_display_by_key[ck] = ad.city
        elif re.match(r"(?i)^(?:г\.|город)\s*", city_display_by_key[ck]) and not re.match(
            r"(?i)^(?:г\.|город)\s*", ad.city
        ):
            city_display_by_key[ck] = ad.city
        key = (ck, ad.category)
        by_city_cat_ads[key].append(ad)
        if ad.promo == BASE_PROMO:
            base_city_cat_bucket[key].append(ad)

    for key, base_ads in base_city_cat_bucket.items():
        b_spend = sum((a.spend for a in base_ads), ZERO)
        b_contacts = sum(a.contacts for a in base_ads)
        base_city_cat_cpl[key] = calc_cpl(b_spend, b_contacts)

    findings: list[Finding] = []

    def add_ad_finding(ad: AdRecord, finding: Finding) -> None:
        findings.append(finding)
        if finding.rule_id not in ad.rule_codes:
            ad.rule_codes.append(finding.rule_id)
        if severity_rank(finding.severity) > severity_rank(ad.max_severity):
            ad.max_severity = finding.severity

    # Evaluate ad-level rules: AVCPL001..AVCPL004
    for ad in ads:
        # AVCPL001: Budget drain (spend >= min_spend_no_contacts and 0 contacts)
        if ad.contacts == 0 and ad.spend >= min_spend_no_contacts:
            add_ad_finding(
                ad,
                Finding(
                    rule_id="AVCPL001",
                    severity="critical",
                    scope="ad",
                    entity=ad.ad_id,
                    title=ad.title,
                    message=(
                        f"Слив бюджета: объявление {ad.ad_id} ({ad.city}, {ad.category}, {ad.promo}) "
                        f"потратило {fmt_rub(ad.spend)} при 0 контактов "
                        f"(порог {fmt_rub(min_spend_no_contacts)})."
                    ),
                    recommendation=(
                        "Остановите платное продвижение, проверьте цену, оффер, фото и первый экран объявления."
                    ),
                    metrics={
                        "ad_id": ad.ad_id,
                        "city": ad.city,
                        "category": ad.category,
                        "promo": ad.promo,
                        "spend": fmt_dec(ad.spend),
                        "views": ad.views,
                        "contacts": ad.contacts,
                        "threshold": fmt_dec(min_spend_no_contacts),
                    },
                ),
            )

        # AVCPL002: Exceeding target CPL (or > 2x category average CPL)
        if ad.contacts > 0 and ad.cpl is not None:
            if target_cpl is not None:
                if ad.cpl > target_cpl:
                    over_pct = (
                        q2(((ad.cpl - target_cpl) / target_cpl) * HUNDRED)
                        if target_cpl > ZERO
                        else None
                    )
                    add_ad_finding(
                        ad,
                        Finding(
                            rule_id="AVCPL002",
                            severity="high",
                            scope="ad",
                            entity=ad.ad_id,
                            title=ad.title,
                            message=(
                                f"Превышение целевого CPL: объявление {ad.ad_id} ({ad.city}, {ad.category}) "
                                f"имеет CPL {fmt_rub(ad.cpl)} при целевом {fmt_rub(target_cpl)}."
                            ),
                            recommendation=(
                                "Снизьте ставку/интенсивность продвижения или переработайте заголовок и УТП для роста CR."
                            ),
                            metrics={
                                "ad_id": ad.ad_id,
                                "city": ad.city,
                                "category": ad.category,
                                "promo": ad.promo,
                                "cpl": fmt_dec(ad.cpl),
                                "target_cpl": fmt_dec(target_cpl),
                                "over_target_pct": fmt_dec(over_pct) or None,
                                "mode": "target_cpl",
                            },
                        ),
                    )
            else:
                cat_cpl = category_avg_cpl.get(ad.category)
                if cat_cpl is not None and cat_cpl > ZERO:
                    threshold_2x = q2(cat_cpl * Decimal("2"))
                    if ad.cpl > threshold_2x:
                        add_ad_finding(
                            ad,
                            Finding(
                                rule_id="AVCPL002",
                                severity="high",
                                scope="ad",
                                entity=ad.ad_id,
                                title=ad.title,
                                message=(
                                    f"CPL выше 2x среднего по категории '{ad.category}': объявление {ad.ad_id} "
                                    f"({ad.city}) имеет CPL {fmt_rub(ad.cpl)} при среднем по категории "
                                    f"{fmt_rub(cat_cpl)} (порог 2x: {fmt_rub(threshold_2x)})."
                                ),
                                recommendation=(
                                    "Перераспределите бюджет в пользу объявлений с более низким CPL в этой категории."
                                ),
                                metrics={
                                    "ad_id": ad.ad_id,
                                    "city": ad.city,
                                    "category": ad.category,
                                    "promo": ad.promo,
                                    "cpl": fmt_dec(ad.cpl),
                                    "category_avg_cpl": fmt_dec(cat_cpl),
                                    "threshold_2x": fmt_dec(threshold_2x),
                                    "mode": "category_2x",
                                },
                            ),
                        )

        # AVCPL003: Unprofitable boost compared to base placement in same City + Category
        if ad.promo != BASE_PROMO:
            base_cpl = base_city_cat_cpl.get((normalize_key(ad.city), ad.category))
            if base_cpl is not None and base_cpl > ZERO:
                is_worse = (ad.cpl is not None and ad.cpl > base_cpl) or (
                    ad.contacts == 0 and ad.spend > base_cpl
                )
                if is_worse:
                    cpl_text = fmt_rub(ad.cpl) if ad.cpl is not None else f"нет контактов (расход {fmt_rub(ad.spend)})"
                    ratio = q2(ad.cpl / base_cpl) if ad.cpl is not None else None
                    add_ad_finding(
                        ad,
                        Finding(
                            rule_id="AVCPL003",
                            severity="high",
                            scope="ad",
                            entity=ad.ad_id,
                            title=ad.title,
                            message=(
                                f"Убыточный буст '{ad.promo}': объявление {ad.ad_id} ({ad.city}, {ad.category}) "
                                f"дает CPL {cpl_text}, что хуже базового размещения {fmt_rub(base_cpl)}."
                            ),
                            recommendation=(
                                f"Отключите услугу '{ad.promo}' или протестируйте более мягкий тариф продвижения."
                            ),
                            metrics={
                                "ad_id": ad.ad_id,
                                "city": ad.city,
                                "category": ad.category,
                                "promo": ad.promo,
                                "ad_cpl": fmt_dec(ad.cpl) or None,
                                "base_cpl": fmt_dec(base_cpl),
                                "cpl_ratio_to_base": fmt_dec(ratio) or None,
                                "spend": fmt_dec(ad.spend),
                                "contacts": ad.contacts,
                            },
                        ),
                    )

        # AVCPL004: Window-shopping trap (views >= 100, favorites >= 10, CR < 0.5% or 0 contacts)
        if ad.views >= WINDOW_TRAP_MIN_VIEWS and ad.favorites >= WINDOW_TRAP_MIN_FAVORITES:
            low_cr = ad.contacts == 0 or (ad.cr_pct is not None and ad.cr_pct < WINDOW_TRAP_MAX_CR_PCT)
            if low_cr:
                add_ad_finding(
                    ad,
                    Finding(
                        rule_id="AVCPL004",
                        severity="medium",
                        scope="ad",
                        entity=ad.ad_id,
                        title=ad.title,
                        message=(
                            f"Витринная ловушка: объявление {ad.ad_id} ({ad.city}, {ad.category}) "
                            f"собрало {ad.views} просмотров и {ad.favorites} в Избранном, "
                            f"но CR в контакт составил {fmt_pct(ad.cr_pct)} ({ad.contacts} контактов)."
                        ),
                        recommendation=(
                            "Усильте призыв к действию, проверьте прозрачность цены/условий доставки "
                            "и запустите скидку или рассылку по Избранному."
                        ),
                        metrics={
                            "ad_id": ad.ad_id,
                            "city": ad.city,
                            "category": ad.category,
                            "views": ad.views,
                            "favorites": ad.favorites,
                            "contacts": ad.contacts,
                            "cr_pct": fmt_dec(ad.cr_pct) or None,
                        },
                    ),
                )

    # Axis 2: City x Category summary
    by_city_category: list[dict[str, Any]] = []
    for (city_key, category), group_ads in sorted(
        by_city_cat_ads.items(),
        key=lambda item: sum((a.spend for a in item[1]), ZERO),
        reverse=True,
    ):
        agg = aggregate_group(group_ads)
        agg.pop("spend_dec", None)
        by_city_category.append(
            {
                "city": city_display_by_key.get(city_key, city_key),
                "category": category,
                **agg,
            }
        )

    # Axis 3: Promo summary
    by_promo_ads: dict[str, list[AdRecord]] = defaultdict(list)
    for ad in ads:
        by_promo_ads[ad.promo].append(ad)

    by_promo: list[dict[str, Any]] = []
    for promo, group_ads in sorted(
        by_promo_ads.items(),
        key=lambda item: sum((a.spend for a in item[1]), ZERO),
        reverse=True,
    ):
        agg = aggregate_group(group_ads)
        p_spend = agg.pop("spend_dec")
        share = q2((p_spend / total_spend) * HUNDRED) if total_spend > ZERO else ZERO
        by_promo.append(
            {
                "promo": promo,
                "share_of_spend_pct": fmt_dec(share),
                **agg,
            }
        )

    # Optional ATS/CRM calls reconciliation & AVCPL005
    calls_reconciliation: list[dict[str, Any]] = []
    if calls:
        has_phone_contacts = any(a.phone_contacts is not None for a in ads)
        total_phone_contacts = sum(a.phone_contacts or 0 for a in ads) if has_phone_contacts else 0

        avito_by_city: dict[str, dict[str, Any]] = {}
        for ad in ads:
            ck = normalize_key(ad.city)
            if ck not in avito_by_city:
                avito_by_city[ck] = {
                    "city": ad.city,
                    "contacts": 0,
                    "phone_contacts": 0,
                    "spend": ZERO,
                }
            avito_by_city[ck]["contacts"] += ad.contacts
            if ad.phone_contacts is not None:
                avito_by_city[ck]["phone_contacts"] += ad.phone_contacts
            avito_by_city[ck]["spend"] += ad.spend

        calls_grouped: dict[str, dict[str, Any]] = {}
        for rec in calls:
            ck = normalize_key(rec.city_or_source)
            if ck not in calls_grouped:
                calls_grouped[ck] = {
                    "label": rec.city_or_source,
                    "calls_total": 0,
                    "calls_answered": 0,
                    "calls_missed": 0,
                }
            calls_grouped[ck]["calls_total"] += rec.calls_total
            calls_grouped[ck]["calls_answered"] += rec.calls_answered
            calls_grouped[ck]["calls_missed"] += rec.calls_missed

        for ck, cdata in calls_grouped.items():
            matched_city = avito_by_city.get(ck)
            if matched_city is not None:
                avito_contacts = int(matched_city["contacts"])
                avito_phone = int(matched_city["phone_contacts"])
                avito_spend = q2(matched_city["spend"])
                match_scope = "city"
            elif ck in AGGREGATE_CALL_KEYS:
                avito_contacts = total_contacts
                avito_phone = total_phone_contacts
                avito_spend = total_spend
                match_scope = "total"
            else:
                avito_contacts = 0
                avito_phone = 0
                avito_spend = ZERO
                match_scope = "unmatched"

            comparison_basis = "phone_contacts" if has_phone_contacts else "all_contacts"
            baseline_contacts = avito_phone if has_phone_contacts else avito_contacts

            c_total = int(cdata["calls_total"])
            c_answered = int(cdata["calls_answered"])
            c_missed = int(cdata["calls_missed"])

            missed_rate_pct = (
                q2((Decimal(c_missed) / Decimal(c_total)) * HUNDRED) if c_total > 0 else None
            )
            contact_gap = baseline_contacts - c_answered if baseline_contacts > 0 else 0
            contact_gap_pct = (
                q2((Decimal(contact_gap) / Decimal(baseline_contacts)) * HUNDRED)
                if baseline_contacts > 0
                else None
            )
            avito_cpl = calc_cpl(avito_spend, baseline_contacts)
            real_cpl = calc_cpl(avito_spend, c_answered) if avito_spend > ZERO else None

            reasons: list[str] = []
            if missed_rate_pct is not None and missed_rate_pct >= CALLS_MISSED_RATE_THRESHOLD_PCT:
                reasons.append(f"высокая доля пропущенных звонков ({fmt_pct(missed_rate_pct)})")
            if (
                baseline_contacts > 0
                and contact_gap_pct is not None
                and contact_gap_pct >= CALLS_CONTACT_GAP_THRESHOLD_PCT
            ):
                if has_phone_contacts:
                    reasons.append(
                        f"разрыв между запросами телефона Авито ({baseline_contacts}) и принятыми звонками "
                        f"({c_answered}): {fmt_pct(contact_gap_pct)}"
                    )
                else:
                    reasons.append(
                        f"разрыв между контактами Авито ({baseline_contacts}; метрика 'Контакты' включает звонки и чаты Авито) "
                        f"и принятыми звонками ({c_answered}): {fmt_pct(contact_gap_pct)}"
                    )

            rec_entry = {
                "city_or_source": cdata["label"],
                "match_scope": match_scope,
                "comparison_basis": comparison_basis,
                "avito_contacts": avito_contacts,
                "avito_phone_contacts": avito_phone if has_phone_contacts else None,
                "avito_spend": fmt_dec(avito_spend),
                "calls_total": c_total,
                "calls_answered": c_answered,
                "calls_missed": c_missed,
                "missed_rate_pct": fmt_dec(missed_rate_pct) or None,
                "contact_to_answered_gap_pct": fmt_dec(contact_gap_pct) or None,
                "avito_cpl": fmt_dec(avito_cpl) or None,
                "real_cpl_per_answered_call": fmt_dec(real_cpl) or None,
                "has_issue": bool(reasons),
            }
            calls_reconciliation.append(rec_entry)

            if reasons:
                findings.append(
                    Finding(
                        rule_id="AVCPL005",
                        severity="high",
                        scope="calls",
                        entity=cdata["label"],
                        title=f"АТС/CRM: {cdata['label']}",
                        message=(
                            f"Потери на телефонии/чатах ({cdata['label']}): "
                            + "; ".join(reasons)
                            + (
                                f". Реальный CPL по принятым звонкам: {fmt_rub(real_cpl)} "
                                f"против {fmt_rub(avito_cpl)} в Авито Pro."
                                if real_cpl is not None and avito_cpl is not None
                                else "."
                            )
                        ),
                        recommendation=(
                            "Проверьте SLA ответа на звонки (автоперезвон/распределение очереди) "
                            "и подключите фиксацию чатов Авито в CRM, чтобы не терять обращения."
                        ),
                        metrics={
                            "city_or_source": cdata["label"],
                            "match_scope": match_scope,
                            "comparison_basis": comparison_basis,
                            "avito_contacts": avito_contacts,
                            "avito_phone_contacts": avito_phone if has_phone_contacts else None,
                            "calls_total": c_total,
                            "calls_answered": c_answered,
                            "calls_missed": c_missed,
                            "missed_rate_pct": fmt_dec(missed_rate_pct) or None,
                            "contact_to_answered_gap_pct": fmt_dec(contact_gap_pct) or None,
                            "avito_cpl": fmt_dec(avito_cpl) or None,
                            "real_cpl_per_answered_call": fmt_dec(real_cpl) or None,
                            "reasons": reasons,
                        },
                    )
                )

    # Sort findings by severity desc, then rule_id, then entity
    findings.sort(key=lambda f: (-severity_rank(f.severity), f.rule_id, f.entity))

    by_severity: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    by_rule: dict[str, int] = {
        "AVCPL001": 0,
        "AVCPL002": 0,
        "AVCPL003": 0,
        "AVCPL004": 0,
        "AVCPL005": 0,
    }
    for f in findings:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1

    by_ad_output = [
        {
            "ad_id": a.ad_id,
            "title": a.title,
            "category": a.category,
            "city": a.city,
            "promo": a.promo,
            "impressions": a.impressions,
            "views": a.views,
            "contacts": a.contacts,
            "favorites": a.favorites,
            "spend": fmt_dec(a.spend),
            "ctr_pct": fmt_dec(a.ctr_pct) or None,
            "cr_pct": fmt_dec(a.cr_pct) or None,
            "cpl": fmt_dec(a.cpl) or None,
            "max_severity": a.max_severity,
            "rule_codes": a.rule_codes,
        }
        for a in ads
    ]

    summary = {
        "total_ads": len(ads),
        "total_impressions": total_impressions,
        "total_views": total_views,
        "total_contacts": total_contacts,
        "total_favorites": total_favorites,
        "total_spend": fmt_dec(total_spend),
        "waste_spend": fmt_dec(waste_spend),
        "waste_share_pct": fmt_dec(waste_share_pct),
        "avg_ctr_pct": fmt_dec(calc_ctr(total_views, total_impressions)) or None,
        "avg_cr_pct": fmt_dec(calc_cr(total_contacts, total_views)) or None,
        "avg_cpl": fmt_dec(calc_cpl(total_spend, total_contacts)) or None,
        "findings_count": len(findings),
        "has_blocking_issues": (by_severity["critical"] + by_severity["high"]) > 0,
        "by_severity": by_severity,
        "by_rule": by_rule,
    }

    return {
        "summary": summary,
        "by_city_category": by_city_category,
        "by_promo": by_promo,
        "calls_reconciliation": calls_reconciliation,
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity,
                "scope": f.scope,
                "entity": f.entity,
                "title": f.title,
                "message": f.message,
                "recommendation": f.recommendation,
                "metrics": f.metrics,
            }
            for f in findings
        ],
        "by_ad": by_ad_output,
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Render management Markdown report (strictly without em-dash)."""
    s = report["summary"]
    meta = report["meta"]
    lines: list[str] = []

    lines.append("# Аудит рекламного бюджета и CPL в Авито Pro")
    lines.append("")
    lines.append(f"- Источник статистики: `{meta['input_file']}` ({meta['input_format']['encoding']}, разделитель `{meta['input_format']['delimiter']}`)")
    if meta.get("calls_file"):
        lines.append(f"- Источник звонков АТС/CRM: `{meta['calls_file']}`")
    lines.append(f"- Порог слива без контактов (`AVCPL001`): `{meta['min_spend_no_contacts']} ₽`")
    if meta.get("target_cpl") is not None:
        lines.append(f"- Целевой CPL (`AVCPL002`): `{meta['target_cpl']} ₽`")
    else:
        lines.append("- Целевой CPL (`AVCPL002`): авто-режим (`> 2x` среднего CPL по категории)")
    lines.append("")

    lines.append("## 1. Сводка")
    lines.append("")
    lines.append("| Показатель | Значение |")
    lines.append("| --- | ---: |")
    lines.append(f"| Объявлений в анализе | {s['total_ads']} |")
    lines.append(f"| Показы | {s['total_impressions']} |")
    lines.append(f"| Просмотры | {s['total_views']} |")
    lines.append(f"| Контакты | {s['total_contacts']} |")
    lines.append(f"| Избранное | {s['total_favorites']} |")
    lines.append(f"| Расходы всего | {fmt_rub(Decimal(s['total_spend']))} |")
    lines.append(f"| Расходы без контактов (слив) | {fmt_rub(Decimal(s['waste_spend']))} ({fmt_pct(Decimal(s['waste_share_pct']))}) |")
    lines.append(f"| Средний CTR | {fmt_pct(Decimal(s['avg_ctr_pct'])) if s['avg_ctr_pct'] else 'н/д'} |")
    lines.append(f"| Средний CR (просмотр -> контакт) | {fmt_pct(Decimal(s['avg_cr_pct'])) if s['avg_cr_pct'] else 'н/д'} |")
    lines.append(f"| Средний CPL | {fmt_rub(Decimal(s['avg_cpl'])) if s['avg_cpl'] else 'н/д'} |")
    lines.append(
        f"| Находки (critical / high / medium) | {s['by_severity']['critical']} / "
        f"{s['by_severity']['high']} / {s['by_severity']['medium']} |"
    )
    lines.append("")

    lines.append("## 2. Выявленные проблемы (`AVCPL001`..`AVCPL005`)")
    lines.append("")
    if not report["findings"]:
        lines.append("Нарушений по правилам `AVCPL001`..`AVCPL005` не обнаружено.")
        lines.append("")
    else:
        lines.append("| Правило | Уровень | Объект | Описание | Рекомендация |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in report["findings"]:
            msg = f["message"].replace("|", "/")
            rec = f["recommendation"].replace("|", "/")
            ent = str(f["entity"]).replace("|", "/")
            lines.append(f"| `{f['rule_id']}` | `{f['severity']}` | {ent} | {msg} | {rec} |")
        lines.append("")

    lines.append("## 3. Сводка по услугам продвижения")
    lines.append("")
    lines.append("| Услуга продвижения | Объявлений | Расходы | Доля бюджета | Просмотры | Контакты | CR | CPL |")
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for row in report["by_promo"]:
        lines.append(
            f"| {row['promo']} | {row['ads_count']} | {fmt_rub(Decimal(row['spend']))} | "
            f"{fmt_pct(Decimal(row['share_of_spend_pct']))} | {row['views']} | {row['contacts']} | "
            f"{fmt_pct(Decimal(row['cr_pct'])) if row['cr_pct'] else 'н/д'} | "
            f"{fmt_rub(Decimal(row['cpl'])) if row['cpl'] else 'н/д'} |"
        )
    lines.append("")

    lines.append("## 4. Сводка: Город x Категория")
    lines.append("")
    lines.append("| Город | Категория | Объявлений | Расходы | Слив (0 конт.) | Просмотры | Контакты | CR | CPL |")
    lines.append("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for row in report["by_city_category"]:
        lines.append(
            f"| {row['city']} | {row['category']} | {row['ads_count']} | "
            f"{fmt_rub(Decimal(row['spend']))} | {fmt_rub(Decimal(row['waste_spend']))} | "
            f"{row['views']} | {row['contacts']} | "
            f"{fmt_pct(Decimal(row['cr_pct'])) if row['cr_pct'] else 'н/д'} | "
            f"{fmt_rub(Decimal(row['cpl'])) if row['cpl'] else 'н/д'} |"
        )
    lines.append("")

    if report["calls_reconciliation"]:
        lines.append("## 5. Сверка контактов Авито Pro и звонков АТС/CRM (`AVCPL005`)")
        lines.append("")
        lines.append(
            "| Город / Источник | Контакты Авито | Звонки всего | Принятые | Пропущенные | "
            "Доля пропущ. | Разрыв конт./прин. | CPL Авито | Реальный CPL |"
        )
        lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for row in report["calls_reconciliation"]:
            contacts_cell = (
                f"{row['avito_contacts']} (тел: {row['avito_phone_contacts']})"
                if row.get("avito_phone_contacts") is not None
                else str(row["avito_contacts"])
            )
            lines.append(
                f"| {row['city_or_source']} | {contacts_cell} | {row['calls_total']} | "
                f"{row['calls_answered']} | {row['calls_missed']} | "
                f"{fmt_pct(Decimal(row['missed_rate_pct'])) if row['missed_rate_pct'] else 'н/д'} | "
                f"{fmt_pct(Decimal(row['contact_to_answered_gap_pct'])) if row['contact_to_answered_gap_pct'] else 'н/д'} | "
                f"{fmt_rub(Decimal(row['avito_cpl'])) if row['avito_cpl'] else 'н/д'} | "
                f"{fmt_rub(Decimal(row['real_cpl_per_answered_call'])) if row['real_cpl_per_answered_call'] else 'н/д'} |"
            )
        lines.append("")

    return "\n".join(lines) + "\n"


def write_csv_report(path: Path, by_ad: list[dict[str, Any]]) -> None:
    """Write UTF-8-sig CSV report with CSV Formula Injection protection."""
    fieldnames = [
        "ad_id",
        "title",
        "category",
        "city",
        "promo",
        "impressions",
        "views",
        "contacts",
        "favorites",
        "spend",
        "ctr_pct",
        "cr_pct",
        "cpl",
        "max_severity",
        "rule_codes",
    ]
    with path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, delimiter=";")
        writer.writeheader()
        for row in by_ad:
            safe_row = {
                k: csv_safe(",".join(row[k]) if k == "rule_codes" else row.get(k, ""))
                for k in fieldnames
            }
            writer.writerow(safe_row)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Детерминированный аудит рекламного бюджета и CPL в Авито Pro (CSV/TSV/XLSX)."
    )
    parser.add_argument(
        "--input",
        required=True,
        type=Path,
        help="Путь к выгрузке статистики объявлений Авито Pro (.csv, .tsv, .xlsx).",
    )
    parser.add_argument(
        "--out-dir",
        required=True,
        type=Path,
        help="Каталог для сохранения отчётов avito_cpl_audit.{json,md,csv}.",
    )
    parser.add_argument(
        "--calls-csv",
        type=Path,
        default=None,
        help="Опциональный CSV/TSV/XLSX звонков АТС/CRM (Город/Источник, Звонки всего, Принятые, Пропущенные).",
    )
    parser.add_argument(
        "--target-cpl",
        type=str,
        default=None,
        help="Целевой CPL в рублях (Decimal). Если не задан, используется порог 2x среднего CPL по категории.",
    )
    parser.add_argument(
        "--min-spend-no-contacts",
        type=str,
        default=str(DEFAULT_MIN_SPEND_NO_CONTACTS),
        help="Порог расхода без контактов в рублях для правила AVCPL001 (по умолчанию 1000).",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Вернуть код выхода 2, если найдены нарушения уровня critical или high.",
    )
    return parser.parse_args(argv)


def _format_path_display(path: Path) -> str:
    if not path.is_absolute():
        return path.as_posix()
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.name


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
    except SystemExit as exc:
        if exc.code == 0 or exc.code is None:
            return 0
        return 1

    try:
        min_spend = q2(parse_ru_decimal(args.min_spend_no_contacts, "min-spend-no-contacts"))
        if min_spend < ZERO:
            raise ValueError("--min-spend-no-contacts не может быть отрицательным")

        target_cpl: Decimal | None = None
        if args.target_cpl is not None:
            target_cpl = q2(parse_ru_decimal(args.target_cpl, "target-cpl"))
            if target_cpl <= ZERO:
                raise ValueError("--target-cpl должен быть строго больше 0")

        ads, input_fmt = load_avito_ads(args.input)
        calls: list[CallRecord] | None = None
        calls_fmt: dict[str, str] | None = None
        if args.calls_csv is not None:
            calls, calls_fmt = load_calls_csv(args.calls_csv)

        audit_data = run_audit(
            ads,
            calls=calls,
            target_cpl=target_cpl,
            min_spend_no_contacts=min_spend,
        )

        report = {
            "meta": {
                "skill": "avito-pro-ads-cpl-audit",
                "version": "1.0.0",
                "input_file": _format_path_display(args.input),
                "input_format": input_fmt,
                "calls_file": _format_path_display(args.calls_csv) if args.calls_csv else None,
                "calls_format": calls_fmt,
                "target_cpl": fmt_dec(target_cpl) if target_cpl is not None else None,
                "min_spend_no_contacts": fmt_dec(min_spend),
                "strict": bool(args.strict),
            },
            **audit_data,
        }

        args.out_dir.mkdir(parents=True, exist_ok=True)
        json_path = args.out_dir / "avito_cpl_audit.json"
        md_path = args.out_dir / "avito_cpl_audit.md"
        csv_path = args.out_dir / "avito_cpl_audit.csv"

        json_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        md_path.write_text(render_markdown(report), encoding="utf-8")
        write_csv_report(csv_path, report["by_ad"])

        if args.strict and report["summary"]["has_blocking_issues"]:
            return 2
        return 0
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Ошибка аудита Авито Pro: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
