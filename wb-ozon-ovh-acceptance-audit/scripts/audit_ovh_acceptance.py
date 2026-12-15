#!/usr/bin/env python3
"""Deterministic Wildberries & Ozon OVH (dimensions/volume) and acceptance audit tool.

Stdlib-only (Python 3.10+), supports CSV/TSV (UTF-8-sig, UTF-8, CP1251) and native XLSX
via zipfile + xml.etree.ElementTree. All volume, fee, penalty, and shortage calculations
use decimal.Decimal with ROUND_HALF_UP.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import io
import json
import re
import sys
import zipfile
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

Q_LITERS = Decimal("0.001")
Q_RUB = Decimal("0.01")
Q_COEF = Decimal("0.01")
ZERO = Decimal("0")
ONE = Decimal("1")
THOUSAND = Decimal("1000")

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

UNKNOWN_BARCODE_MARKERS = {
    "",
    "unknown",
    "none",
    "null",
    "n/a",
    "#n/a",
    "#н/д",
    "н/д",
    "-",
    "обезличка",
    "без шк",
    "без баркода",
    "неизвестный",
    "не определен",
    "не определён",
    "без артикула",
}

DEFAULT_CLAIM_WINDOW_DAYS = {
    "wb": 7,
    "wildberries": 7,
    "вб": 7,
    "ozon": 7,
    "озон": 7,
}

DIM_TOLERANCE_CM = Decimal("0.5")

# Column alias maps (normalized: lowercased, ё->е, punctuation stripped to spaces)
CATALOG_ALIASES: dict[str, tuple[str, ...]] = {
    "sku": (
        "sku",
        "артикул",
        "артикул продавца",
        "артикул поставщика",
        "код номенклатуры",
        "артикул wb",
        "артикул ozon",
        "ozon id",
        "vendor code",
        "offer id",
        "nm id",
    ),
    "barcode": ("barcode", "баркод", "шк", "штрихкод", "штрих код", "ean"),
    "title": ("title", "name", "наименование", "товар", "название", "наименование товара"),
    "real_l_cm": (
        "real l cm",
        "real length cm",
        "length cm",
        "l cm",
        "длина",
        "длина см",
        "длина мм",
        "длина упаковки",
        "длина упаковки см",
        "длина упаковки мм",
        "реальная длина",
        "длина факт",
        "длина товара см",
        "длина товара мм",
    ),
    "real_w_cm": (
        "real w cm",
        "real width cm",
        "width cm",
        "w cm",
        "ширина",
        "ширина см",
        "ширина мм",
        "ширина упаковки",
        "ширина упаковки см",
        "ширина упаковки мм",
        "реальная ширина",
        "ширина факт",
        "ширина товара см",
        "ширина товара мм",
    ),
    "real_h_cm": (
        "real h cm",
        "real height cm",
        "height cm",
        "h cm",
        "высота",
        "высота см",
        "высота мм",
        "высота упаковки",
        "высота упаковки см",
        "высота упаковки мм",
        "реальная высота",
        "высота факт",
        "высота товара см",
        "высота товара мм",
    ),
    "real_liters": ("real liters", "liters", "volume l", "объем л", "реальный объем", "объем"),
    "card_l_cm": ("card l cm", "declared l cm", "card length cm", "длина карточки", "заявленная длина", "длина карточки см", "длина карточки мм"),
    "card_w_cm": ("card w cm", "declared w cm", "card width cm", "ширина карточки", "заявленная ширина", "ширина карточки см", "ширина карточки мм"),
    "card_h_cm": ("card h cm", "declared h cm", "card height cm", "высота карточки", "заявленная высота", "высота карточки см", "высота карточки мм"),
    "card_liters": ("card liters", "declared liters", "объем карточки", "заявленный объем"),
    "expected_fee_rub": ("expected fee rub", "expected fee", "base fee rub", "ожидаемая логистика", "тариф по каталогу"),
    "unit_cost_rub": ("unit cost rub", "unit cost", "cost rub", "cogs", "себестоимость", "закупочная цена"),
}

MEASUREMENT_ALIASES: dict[str, tuple[str, ...]] = {
    "marketplace": ("marketplace", "mp", "площадка", "маркетплейс"),
    "warehouse": ("warehouse", "склад", "склад обмера"),
    "measurement_date": ("measurement date", "date", "дата", "дата обмера"),
    "sku": (
        "sku",
        "артикул",
        "артикул продавца",
        "артикул поставщика",
        "код номенклатуры",
        "артикул wb",
        "артикул ozon",
        "ozon id",
        "vendor code",
        "offer id",
        "nm id",
    ),
    "barcode": ("barcode", "баркод", "шк", "штрихкод", "штрих код"),
    "measured_l_cm": (
        "measured l cm",
        "wb l cm",
        "ozon l cm",
        "fact l cm",
        "l cm",
        "длина обмера",
        "длина склада",
        "длина упаковки",
        "длина упаковки см",
        "длина упаковки мм",
        "длина см",
        "длина мм",
        "длина",
        "длина факт см",
        "длина факт мм",
    ),
    "measured_w_cm": (
        "measured w cm",
        "wb w cm",
        "ozon w cm",
        "fact w cm",
        "w cm",
        "ширина обмера",
        "ширина склада",
        "ширина упаковки",
        "ширина упаковки см",
        "ширина упаковки мм",
        "ширина см",
        "ширина мм",
        "ширина",
        "ширина факт см",
        "ширина факт мм",
    ),
    "measured_h_cm": (
        "measured h cm",
        "wb h cm",
        "ozon h cm",
        "fact h cm",
        "h cm",
        "высота обмера",
        "высота склада",
        "высота упаковки",
        "высота упаковки см",
        "высота упаковки мм",
        "высота см",
        "высота мм",
        "высота",
        "высота факт см",
        "высота факт мм",
    ),
    "measured_liters": ("measured liters", "wb liters", "fact liters", "объем обмера", "объем склада", "объем л"),
    "card_l_cm": ("card l cm", "declared l cm", "длина карточки", "заявленная длина", "длина карточки см", "длина карточки мм"),
    "card_w_cm": ("card w cm", "declared w cm", "ширина карточки", "заявленная ширина", "ширина карточки см", "ширина карточки мм"),
    "card_h_cm": ("card h cm", "declared h cm", "высота карточки", "заявленная высота", "высота карточки см", "высота карточки мм"),
    "card_liters": ("card liters", "declared liters", "объем карточки", "заявленный объем"),
    "actual_fee_rub": (
        "actual fee rub",
        "actual fee",
        "charged fee rub",
        "факт логистика",
        "начислено за логистику",
        "логистика факт",
        "логистика",
        "логистика и хранение",
        "логистика руб",
        "стоимость логистики",
        "стоимость логистики руб",
    ),
    "expected_fee_rub": ("expected fee rub", "expected fee", "base fee rub", "ожидаемая логистика", "логистика план"),
    "units": ("units", "qty", "quantity", "orders", "количество", "шт", "кол во"),
    "coef": (
        "coef",
        "coefficient",
        "ovh coef",
        "коэффициент обмера",
        "коэффициент",
        "коэф обмера",
        "коэффициент логистики и хранения",
        "коэффициент логистики",
    ),
    "penalty_rub": (
        "penalty rub",
        "penalty",
        "fine rub",
        "fine",
        "штраф",
        "штраф руб",
        "штраф за габариты",
        "общая сумма штрафов",
        "сумма штрафов",
        "штрафы",
    ),
    "act_id": ("act id", "report id", "документ", "номер акта", "номер отчета", "id обмера"),
}

ACCEPTANCE_ALIASES: dict[str, tuple[str, ...]] = {
    "marketplace": ("marketplace", "mp", "площадка", "маркетплейс"),
    "shipment_id": ("shipment id", "supply id", "act id", "поставка", "номер поставки", "акт", "номер акта"),
    "warehouse": ("warehouse", "склад", "склад приемки"),
    "acceptance_date": ("acceptance date", "act date", "date", "дата приемки", "дата акта", "дата"),
    "claim_window_days": ("claim window days", "window days", "dispute days", "срок оспаривания", "окно претензии"),
    "deadline_date": ("deadline date", "claim deadline", "дедлайн", "крайний срок"),
    "sku": (
        "sku",
        "артикул",
        "артикул wb",
        "артикул ozon",
        "артикул продавца",
        "артикул поставщика",
        "код номенклатуры",
        "ozon id",
        "nm id",
        "vendor code",
        "offer id",
    ),
    "barcode": ("barcode", "баркод", "шк", "штрихкод", "штрих код"),
    "shipped_qty": (
        "shipped qty",
        "sent qty",
        "planned qty",
        "отгружено",
        "отгружено шт",
        "заявлено",
        "заявлено шт",
        "по плану",
        "отправлено",
        "плановое количество",
        "плановое количество шт",
        "заявленное количество",
    ),
    "accepted_qty": (
        "accepted qty",
        "fact qty",
        "received qty",
        "принято",
        "принято шт",
        "по факту",
        "принято складом",
        "фактическое количество",
        "фактическое количество шт",
        "принятое количество",
    ),
    "unit_cost_rub": ("unit cost rub", "unit cost", "cost rub", "price rub", "себестоимость", "цена", "стоимость единицы"),
    "status": ("status", "статус", "примечание", "comment"),
}

DIM_FIELDS = {
    "real_l_cm",
    "real_w_cm",
    "real_h_cm",
    "card_l_cm",
    "card_w_cm",
    "card_h_cm",
    "measured_l_cm",
    "measured_w_cm",
    "measured_h_cm",
}


def q_liters(val: Decimal) -> Decimal:
    return val.quantize(Q_LITERS, rounding=ROUND_HALF_UP)


def q_rub(val: Decimal) -> Decimal:
    return val.quantize(Q_RUB, rounding=ROUND_HALF_UP)


def q_coef(val: Decimal) -> Decimal:
    return val.quantize(Q_COEF, rounding=ROUND_HALF_UP)


def fmt_dec(val: Decimal, places: int = 2) -> str:
    quant = Decimal("1." + "0" * places) if places > 0 else Decimal("1")
    return str(val.quantize(quant, rounding=ROUND_HALF_UP))


NUMERIC_CELL_RE = re.compile(r"^[+-]?\d+(?:[.,]\d+)?$")


def sanitize_csv_cell(value: Any) -> str:
    """Protect CSV cells from formula injection (Excel / LibreOffice / Sheets).

    Plain numbers such as "-6" or "-12.50" are left untouched; only real formula
    prefixes (=, +, -, @, tab, CR followed by non-numeric text) get a leading quote.
    """
    text = "" if value is None else str(value)
    stripped = text.strip()
    if stripped and NUMERIC_CELL_RE.match(stripped) and not stripped.startswith("+"):
        return text
    if text and (text[0] in FORMULA_PREFIXES or text.lstrip(" ").startswith(FORMULA_PREFIXES)):
        return "'" + text
    return text


def parse_decimal(raw: Any, default: Decimal | None = None) -> Decimal | None:
    if raw is None:
        return default
    text = str(raw).strip()
    if not text or text.lower() in (
        "none",
        "null",
        "n/a",
        "#n/a",
        "#н/д",
        "н/д",
        "#value!",
        "#ref!",
        "#div/0!",
        "#name?",
        "-",
        "--",
    ):
        return default
    cleaned = text.replace("\u00a0", "").replace("\u202f", "").replace(" ", "")
    cleaned = re.sub(r"(?i)(руб\.?|р\.?|₽|см\.?|мм\.?|шт\.?|%|x|х)$", "", cleaned).strip()
    cleaned = cleaned.replace("₽", "").replace("%", "")
    if "," in cleaned and "." in cleaned:
        if cleaned.rfind(",") > cleaned.rfind("."):
            cleaned = cleaned.replace(".", "").replace(",", ".")
        else:
            cleaned = cleaned.replace(",", "")
    elif "," in cleaned:
        cleaned = cleaned.replace(",", ".")
    try:
        return Decimal(cleaned)
    except InvalidOperation:
        return default


def parse_int(raw: Any, default: int | None = None) -> int | None:
    dec = parse_decimal(raw, None)
    if dec is None:
        return default
    return int(dec.to_integral_value(rounding=ROUND_HALF_UP))


def parse_date(raw: Any) -> dt.date | None:
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    # Strip time part if ISO timestamp
    if "T" in text and len(text) >= 10:
        text = text.split("T", 1)[0]
    elif " " in text and len(text.split(" ", 1)[0]) >= 8:
        text = text.split(" ", 1)[0]
    for fmt in ("%Y-%m-%d", "%d.%m.%Y", "%Y/%m/%d", "%d/%m/%Y"):
        try:
            return dt.datetime.strptime(text, fmt).date()
        except ValueError:
            continue
    # Excel serial date fallback (e.g. 46367)
    dec = parse_decimal(text, None)
    if dec is not None and Decimal("20000") <= dec <= Decimal("80000"):
        days = int(dec.to_integral_value(rounding=ROUND_HALF_UP))
        return dt.date(1899, 12, 30) + dt.timedelta(days=days)
    return None


def compute_liters(
    length_cm: Decimal | None,
    width_cm: Decimal | None,
    height_cm: Decimal | None,
    explicit_liters: Decimal | None = None,
) -> Decimal | None:
    if length_cm is not None and width_cm is not None and height_cm is not None:
        if length_cm > ZERO and width_cm > ZERO and height_cm > ZERO:
            return q_liters((length_cm * width_cm * height_cm) / THOUSAND)
    if explicit_liters is not None and explicit_liters > ZERO:
        return q_liters(explicit_liters)
    return None


def _col_letters_to_index(col_ref: str) -> int:
    """Convert Excel column letters (e.g., 'A' -> 0, 'Z' -> 25, 'AA' -> 26)."""
    idx = 0
    for ch in col_ref:
        if "A" <= ch <= "Z":
            idx = idx * 26 + (ord(ch) - ord("A") + 1)
        elif "a" <= ch <= "z":
            idx = idx * 26 + (ord(ch) - ord("a") + 1)
    return max(0, idx - 1)


def _strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def normalize_header_key(raw: str) -> str:
    """Normalize header by lowercasing, ё->е, and stripping punctuation to single spaces."""
    s = raw.strip().lower().replace("ё", "е")
    s = re.sub(r"[^\w\s]+", " ", s, flags=re.UNICODE)
    s = s.replace("_", " ")
    s = re.sub(r"\s+", " ", s).strip()
    return s


def _strip_header_unit(norm: str) -> str:
    return re.sub(r"\s+(?:см|мм|шт|руб|р|л|cm|mm|pcs|rub)$", "", norm).strip()


def is_mm_header(raw_header: str) -> bool:
    norm = normalize_header_key(raw_header)
    tokens = norm.split()
    return "мм" in tokens or "mm" in tokens


def _match_alias_for_header(raw_header: str, alias_map: dict[str, tuple[str, ...]]) -> str | None:
    norm = normalize_header_key(raw_header)
    if not norm:
        return None
    for canonical, aliases in alias_map.items():
        if norm in aliases:
            return canonical
    stripped = _strip_header_unit(norm)
    if stripped and stripped != norm:
        for canonical, aliases in alias_map.items():
            if stripped in aliases:
                return canonical
    return None


def _score_raw_header_row(row: list[str], alias_map: dict[str, tuple[str, ...]]) -> tuple[int, dict[str, int]]:
    mapped: dict[str, int] = {}
    for idx, cell in enumerate(row):
        canonical = _match_alias_for_header(cell, alias_map)
        if canonical and canonical not in mapped:
            mapped[canonical] = idx
    return len(mapped), mapped


def _extract_records_with_header_scan(
    raw_rows: list[list[str]],
    alias_map: dict[str, tuple[str, ...]] | None,
) -> tuple[list[dict[str, str]], list[str], int]:
    """Scan first 20 rows for the best header matching alias_map; return (records, headers, best_score)."""
    if not raw_rows:
        return [], [], 0
    best_idx = 0
    best_score = 0
    if alias_map:
        scan_limit = min(20, len(raw_rows))
        for i in range(scan_limit):
            score, _ = _score_raw_header_row(raw_rows[i], alias_map)
            if score > best_score:
                best_score = score
                best_idx = i
    headers = [h.strip() for h in raw_rows[best_idx]]
    records: list[dict[str, str]] = []
    for r in raw_rows[best_idx + 1 :]:
        rec: dict[str, str] = {}
        for idx, h in enumerate(headers):
            if not h:
                continue
            rec[h] = r[idx].strip() if idx < len(r) else ""
        if any(v != "" for v in rec.values()):
            records.append(rec)
    return records, headers, best_score


def _extract_xlsx_text(el: ET.Element) -> str:
    parts: list[str] = []

    def walk(node: ET.Element) -> None:
        local = _strip_ns(node.tag)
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


def _parse_xlsx_sheet(sheet_bytes: bytes, shared_strings: list[str]) -> list[list[str]]:
    sheet_root = ET.fromstring(sheet_bytes)
    raw_rows: list[list[str]] = []
    for elem in sheet_root.iter():
        if _strip_ns(elem.tag) != "row":
            continue
        row_map: dict[int, str] = {}
        max_col = -1
        next_col = 0
        for cell in elem:
            if _strip_ns(cell.tag) != "c":
                continue
            ref = cell.attrib.get("r", "")
            col_letters = "".join(ch for ch in ref if ch.isalpha())
            col_idx = _col_letters_to_index(col_letters) if col_letters else next_col
            next_col = col_idx + 1
            if col_idx > max_col:
                max_col = col_idx

            cell_type = cell.attrib.get("t", "")
            val = ""
            if cell_type == "inlineStr":
                is_el = next((ch for ch in cell if _strip_ns(ch.tag) == "is"), None)
                val = _extract_xlsx_text(is_el) if is_el is not None else _extract_xlsx_text(cell)
            else:
                v_el = None
                for child in cell:
                    if _strip_ns(child.tag) == "v":
                        v_el = child
                        break
                raw_v = "" if (v_el is None or v_el.text is None) else v_el.text
                if cell_type == "s":
                    try:
                        s_idx = int(raw_v)
                        val = shared_strings[s_idx] if 0 <= s_idx < len(shared_strings) else ""
                    except ValueError:
                        val = ""
                elif cell_type == "b":
                    val = "TRUE" if raw_v == "1" else "FALSE"
                else:
                    val = raw_v
            row_map[col_idx] = val.strip()

        if max_col >= 0:
            row_list = [row_map.get(i, "") for i in range(max_col + 1)]
            if any(cell != "" for cell in row_list):
                raw_rows.append(row_list)
    return raw_rows


def read_xlsx_rows(
    path: Path,
    alias_map: dict[str, tuple[str, ...]] | None = None,
) -> tuple[list[dict[str, str]], list[str]]:
    """Read all worksheets of an .xlsx file (stdlib only) and select the best matching sheet + header row."""
    if not zipfile.is_zipfile(path):
        raise ValueError(f"File is not a valid XLSX archive: {path}")
    with zipfile.ZipFile(path, "r") as zf:
        names = set(zf.namelist())
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in names:
            sst_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in sst_root:
                if _strip_ns(si.tag) != "si":
                    continue
                shared_strings.append(_extract_xlsx_text(si))

        sheet_targets: list[str] = []
        if "xl/workbook.xml" in names and "xl/_rels/workbook.xml.rels" in names:
            wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
            rels_root = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
            rel_map: dict[str, str] = {}
            for rel in rels_root.iter():
                if _strip_ns(rel.tag) == "Relationship":
                    rid = rel.attrib.get("Id", "")
                    target = rel.attrib.get("Target", "")
                    if rid and target:
                        rel_map[rid] = target
            for sh in wb_root.iter():
                if _strip_ns(sh.tag) == "sheet":
                    rid = ""
                    for k, v in sh.attrib.items():
                        if k.endswith("}id") or k in ("r:id", "id"):
                            rid = v
                            break
                    if rid and rid in rel_map:
                        target = rel_map[rid].lstrip("/")
                        if not target.startswith("xl/"):
                            target = "xl/" + target
                        if target in names and target not in sheet_targets:
                            sheet_targets.append(target)

        if not sheet_targets:
            sheet_targets = sorted(
                n for n in names if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")
            )
        if not sheet_targets:
            raise ValueError(f"No worksheets found in XLSX file: {path}")

        best_records: list[dict[str, str]] = []
        best_headers: list[str] = []
        best_score = -1
        for target in sheet_targets:
            raw_rows = _parse_xlsx_sheet(zf.read(target), shared_strings)
            recs, hdrs, score = _extract_records_with_header_scan(raw_rows, alias_map)
            if score > best_score or (score == best_score and len(recs) > len(best_records)):
                best_score = score
                best_records = recs
                best_headers = hdrs
        return best_records, best_headers


def decode_text_bytes(raw: bytes) -> str:
    for enc in ("utf-8-sig", "utf-8", "cp1251"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    raise ValueError("Unable to decode CSV/TSV file as UTF-8-sig, UTF-8, or CP1251")


def detect_delimiter(sample_lines: list[str] | str) -> str:
    if isinstance(sample_lines, str):
        lines = [sample_lines]
    else:
        lines = sample_lines[:20]
    best_delim = ","
    best_score = 0
    for d in (";", "\t", ","):
        score = sum(ln.count(d) for ln in lines if ln.count(d) > 0)
        if score > best_score:
            best_score = score
            best_delim = d
    return best_delim


def read_tabular_file(
    path: Path,
    alias_map: dict[str, tuple[str, ...]] | None = None,
) -> tuple[list[dict[str, str]], list[str]]:
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Input file not found: {path}")
    suffix = path.suffix.lower()
    if suffix == ".xlsx":
        return read_xlsx_rows(path, alias_map=alias_map)
    raw = path.read_bytes()
    text = decode_text_bytes(raw)
    non_empty = [ln for ln in text.splitlines() if ln.strip()]
    if not non_empty:
        return [], []
    delim = detect_delimiter(non_empty)
    raw_rows = [r for r in csv.reader(io.StringIO(text), delimiter=delim) if any(c.strip() for c in r)]
    recs, hdrs, _ = _extract_records_with_header_scan(raw_rows, alias_map)
    return recs, hdrs


def normalize_row(
    row: dict[str, str],
    alias_map: dict[str, tuple[str, ...]],
) -> tuple[dict[str, str], set[str]]:
    """Map raw row columns to canonical keys and track which dimension fields are in millimeters."""
    norm_entries: list[tuple[str, str, str]] = []
    for k, v in row.items():
        nk = normalize_header_key(k)
        norm_entries.append((k, nk, v.strip()))

    out: dict[str, str] = {}
    mm_fields: set[str] = set()

    for canonical, aliases in alias_map.items():
        matched_val: str | None = None
        matched_raw_h = ""
        for raw_h, nk, val in norm_entries:
            if nk in aliases and val != "":
                matched_val = val
                matched_raw_h = raw_h
                break
        if matched_val is None:
            for raw_h, nk, val in norm_entries:
                stripped = _strip_header_unit(nk)
                if stripped in aliases and val != "":
                    matched_val = val
                    matched_raw_h = raw_h
                    break
        out[canonical] = matched_val if matched_val is not None else ""
        if canonical in DIM_FIELDS and matched_raw_h and is_mm_header(matched_raw_h):
            mm_fields.add(canonical)
    return out, mm_fields


def parse_dim_cm(raw: str, is_mm: bool) -> Decimal | None:
    val = parse_decimal(raw)
    if val is None:
        return None
    if is_mm:
        return val / Decimal("10")
    return val


def is_unknown_barcode(barcode: str) -> bool:
    return barcode.strip().lower() in UNKNOWN_BARCODE_MARKERS


def default_claim_window(marketplace: str) -> int:
    key = marketplace.strip().lower()
    for prefix, days in DEFAULT_CLAIM_WINDOW_DAYS.items():
        if prefix in key:
            return days
    return 14


@dataclass
class CatalogItem:
    sku: str
    barcode: str
    title: str
    real_liters: Decimal | None
    card_liters: Decimal | None
    expected_fee_rub: Decimal | None
    unit_cost_rub: Decimal | None
    real_l_cm: Decimal | None = None
    real_w_cm: Decimal | None = None
    real_h_cm: Decimal | None = None


@dataclass
class Finding:
    rule_id: str
    severity: str
    marketplace: str
    document_id: str
    sku: str
    barcode: str
    title: str
    impact_rub: Decimal
    deadline_date: str
    days_left: int | None
    summary: str
    action: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "marketplace": self.marketplace,
            "document_id": self.document_id,
            "sku": self.sku,
            "barcode": self.barcode,
            "title": self.title,
            "impact_rub": fmt_dec(self.impact_rub, 2),
            "deadline_date": self.deadline_date,
            "days_left": self.days_left,
            "summary": self.summary,
            "action": self.action,
            "details": self.details,
        }


def _mapped_canonical_columns(headers: list[str], alias_map: dict[str, tuple[str, ...]]) -> set[str]:
    mapped: set[str] = set()
    for h in headers:
        canonical = _match_alias_for_header(h, alias_map)
        if canonical:
            mapped.add(canonical)
    return mapped


def load_catalog(path: Path) -> tuple[dict[str, CatalogItem], dict[str, CatalogItem]]:
    rows, headers = read_tabular_file(path, alias_map=CATALOG_ALIASES)
    mapped_cols = _mapped_canonical_columns(headers, CATALOG_ALIASES)
    if not (mapped_cols & {"sku", "barcode"}):
        raise ValueError(
            f"Catalog file '{path.name}' is missing required identifier columns (sku/barcode). "
            f"Detected headers: {headers}"
        )
    by_sku: dict[str, CatalogItem] = {}
    by_barcode: dict[str, CatalogItem] = {}
    for raw in rows:
        r, mm_fields = normalize_row(raw, CATALOG_ALIASES)
        sku = r["sku"]
        barcode = r["barcode"]
        if not sku and not barcode:
            continue
        real_l = parse_dim_cm(r["real_l_cm"], "real_l_cm" in mm_fields)
        real_w = parse_dim_cm(r["real_w_cm"], "real_w_cm" in mm_fields)
        real_h = parse_dim_cm(r["real_h_cm"], "real_h_cm" in mm_fields)
        real_liters = compute_liters(real_l, real_w, real_h, parse_decimal(r["real_liters"]))
        card_l = parse_dim_cm(r["card_l_cm"], "card_l_cm" in mm_fields)
        card_w = parse_dim_cm(r["card_w_cm"], "card_w_cm" in mm_fields)
        card_h = parse_dim_cm(r["card_h_cm"], "card_h_cm" in mm_fields)
        card_liters = compute_liters(card_l, card_w, card_h, parse_decimal(r["card_liters"]))
        item = CatalogItem(
            sku=sku,
            barcode=barcode,
            title=r["title"],
            real_liters=real_liters,
            card_liters=card_liters,
            expected_fee_rub=parse_decimal(r["expected_fee_rub"]),
            unit_cost_rub=parse_decimal(r["unit_cost_rub"]),
            real_l_cm=real_l,
            real_w_cm=real_w,
            real_h_cm=real_h,
        )
        if sku:
            by_sku[sku.lower()] = item
        if barcode and not is_unknown_barcode(barcode):
            by_barcode[barcode.lower()] = item
    return by_sku, by_barcode


def lookup_catalog(
    sku: str,
    barcode: str,
    by_sku: dict[str, CatalogItem],
    by_barcode: dict[str, CatalogItem],
) -> CatalogItem | None:
    if sku and sku.lower() in by_sku:
        return by_sku[sku.lower()]
    if barcode and barcode.lower() in by_barcode:
        return by_barcode[barcode.lower()]
    return None


def _within_dimension_tolerance(
    measured: tuple[Decimal | None, Decimal | None, Decimal | None],
    real: tuple[Decimal | None, Decimal | None, Decimal | None],
) -> bool:
    if all(v is not None for v in measured) and all(v is not None for v in real):
        m_sorted = sorted(v for v in measured if v is not None)
        r_sorted = sorted(v for v in real if v is not None)
        return all(abs(m - r) <= DIM_TOLERANCE_CM for m, r in zip(m_sorted, r_sorted))
    return False


def audit_measurements(
    measurements_path: Path,
    by_sku: dict[str, CatalogItem],
    by_barcode: dict[str, CatalogItem],
) -> tuple[list[Finding], dict[str, Decimal], int]:
    rows, headers = read_tabular_file(measurements_path, alias_map=MEASUREMENT_ALIASES)
    mapped_cols = _mapped_canonical_columns(headers, MEASUREMENT_ALIASES)
    has_id = bool(mapped_cols & {"sku", "barcode"})
    dim_cols = {"measured_l_cm", "measured_w_cm", "measured_h_cm"}
    has_full_dims = dim_cols.issubset(mapped_cols)
    has_partial_dims = bool(mapped_cols & dim_cols) and not has_full_dims
    has_measurement = has_full_dims or "measured_liters" in mapped_cols
    has_penalty_data = bool(mapped_cols & {"coef", "penalty_rub"})
    if not has_id:
        raise ValueError(
            f"Файл обмеров '{measurements_path.name}': не найдена колонка артикула или баркода "
            f"(например 'Артикул поставщика', 'Код номенклатуры', 'Ozon ID', 'Баркод'). "
            f"Найденные заголовки: {headers}"
        )
    if has_partial_dims and "measured_liters" not in mapped_cols:
        missing = sorted(dim_cols - mapped_cols)
        raise ValueError(
            f"Файл обмеров '{measurements_path.name}': найдены не все габариты замера, "
            f"не хватает колонок {missing} (нужны длина, ширина и высота в см или мм, либо объем в литрах). "
            f"Найденные заголовки: {headers}"
        )
    if not has_measurement and not has_penalty_data:
        raise ValueError(
            f"Файл обмеров '{measurements_path.name}': не удалось сопоставить колонки замеров "
            f"(длина/ширина/высота или объем) и колонки штрафа/коэффициента. "
            f"Проверка без них дала бы пустой отчет. Найденные заголовки: {headers}"
        )

    findings: list[Finding] = []
    totals = {
        "logistics_overcharge_rub": ZERO,
        "penalty_rub": ZERO,
    }
    checked_rows = 0

    for idx, raw in enumerate(rows, start=1):
        r, mm_fields = normalize_row(raw, MEASUREMENT_ALIASES)
        sku = r["sku"]
        barcode = r["barcode"]
        if not sku and not barcode:
            continue
        checked_rows += 1
        marketplace = r["marketplace"] or "WB/Ozon"
        doc_id = r["act_id"] or f"OVH-{idx}"
        warehouse = r["warehouse"]

        cat = lookup_catalog(sku, barcode, by_sku, by_barcode)
        title = cat.title if cat else ""
        real_liters = cat.real_liters if cat else None

        meas_l = parse_dim_cm(r["measured_l_cm"], "measured_l_cm" in mm_fields)
        meas_w = parse_dim_cm(r["measured_w_cm"], "measured_w_cm" in mm_fields)
        meas_h = parse_dim_cm(r["measured_h_cm"], "measured_h_cm" in mm_fields)
        measured_liters = compute_liters(meas_l, meas_w, meas_h, parse_decimal(r["measured_liters"]))

        card_l = parse_dim_cm(r["card_l_cm"], "card_l_cm" in mm_fields)
        card_w = parse_dim_cm(r["card_w_cm"], "card_w_cm" in mm_fields)
        card_h = parse_dim_cm(r["card_h_cm"], "card_h_cm" in mm_fields)
        card_liters = compute_liters(card_l, card_w, card_h, parse_decimal(r["card_liters"]))
        if card_liters is None and cat is not None:
            card_liters = cat.card_liters

        actual_fee = parse_decimal(r["actual_fee_rub"], ZERO) or ZERO
        expected_fee = parse_decimal(r["expected_fee_rub"], None)
        if expected_fee is None and cat is not None:
            expected_fee = cat.expected_fee_rub
        units = parse_decimal(r["units"], ONE) or ONE
        coef = parse_decimal(r["coef"], ONE) or ONE
        penalty = parse_decimal(r["penalty_rub"], ZERO) or ZERO

        if penalty > ZERO:
            totals["penalty_rub"] += q_rub(penalty)

        # OVH001: Warehouse dimension inflation (measured_liters > baseline_liters)
        # Respect 0.5 cm dimension tolerance. When an explicit fee column is present, require overcharge > 0 RUB;
        # when no fee column is present, still emit OVH001 volume-inflation finding with 0.00 RUB impact.
        has_fee_col = "actual_fee_rub" in mapped_cols
        baseline_liters = real_liters if real_liters is not None else card_liters
        baseline_dims = (
            (cat.real_l_cm, cat.real_w_cm, cat.real_h_cm)
            if (cat is not None and real_liters is not None)
            else (card_l, card_w, card_h)
        )
        within_tol = _within_dimension_tolerance((meas_l, meas_w, meas_h), baseline_dims)
        if measured_liters is not None and baseline_liters is not None and measured_liters > baseline_liters and not within_tol:
            if expected_fee is None and actual_fee > ZERO and measured_liters > ZERO:
                expected_fee = q_rub(actual_fee * baseline_liters / measured_liters)
            eff_expected = expected_fee if expected_fee is not None else ZERO
            unit_overcharge = actual_fee - eff_expected
            if unit_overcharge < ZERO:
                unit_overcharge = ZERO
            logistics_overcharge = q_rub(unit_overcharge * units)
            if logistics_overcharge > ZERO or not has_fee_col:
                totals["logistics_overcharge_rub"] += logistics_overcharge
                excess_liters = q_liters(measured_liters - baseline_liters)
                excess_pct = q_coef((excess_liters / baseline_liters) * Decimal("100"))
                fee_note = (
                    f"Переплата логистики {fmt_dec(logistics_overcharge, 2)} руб."
                    if has_fee_col
                    else "Тариф логистики не указан в выгрузке (зафиксировано завышение объема)."
                )
                findings.append(
                    Finding(
                        rule_id="OVH001",
                        severity="critical",
                        marketplace=marketplace,
                        document_id=doc_id,
                        sku=sku or (cat.sku if cat else ""),
                        barcode=barcode or (cat.barcode if cat else ""),
                        title=title,
                        impact_rub=logistics_overcharge,
                        deadline_date="",
                        days_left=None,
                        summary=(
                            f"Завышение замеров склада ({warehouse or 'склад МП'}): "
                            f"замер {fmt_dec(measured_liters, 3)} л против эталона {fmt_dec(baseline_liters, 3)} л "
                            f"(+{fmt_dec(excess_liters, 3)} л / +{fmt_dec(excess_pct, 2)}%). "
                            f"{fee_note}"
                        ),
                        action="Подать заявку на повторный контрольный обмер и перерасчет логистики с фото/видео замера рулеткой.",
                        details={
                            "warehouse": warehouse,
                            "measured_liters": fmt_dec(measured_liters, 3),
                            "real_liters": fmt_dec(baseline_liters, 3),
                            "excess_liters": fmt_dec(excess_liters, 3),
                            "actual_fee_rub": fmt_dec(actual_fee, 2),
                            "expected_fee_rub": fmt_dec(eff_expected, 2),
                            "units": str(units),
                            "logistics_overcharge_rub": fmt_dec(logistics_overcharge, 2),
                            "penalty_rub": fmt_dec(penalty, 2),
                        },
                    )
                )

        # OVH002: Direct WB/Ozon dimension penalty (coef > 1 or penalty > 0)
        # OR seller declared card dimensions smaller than real SKU dimensions (card_liters < real_liters)
        has_direct_penalty = coef > ONE or penalty > ZERO
        has_card_underdeclaration = (
            card_liters is not None and real_liters is not None and card_liters < real_liters
        )
        if has_direct_penalty or has_card_underdeclaration:
            reasons: list[str] = []
            if has_direct_penalty:
                reasons.append(
                    f"коэффициент обмера {fmt_dec(coef, 2)} / прямой штраф {fmt_dec(penalty, 2)} руб."
                )
            if has_card_underdeclaration and card_liters is not None and real_liters is not None:
                deficit_liters = q_liters(real_liters - card_liters)
                reasons.append(
                    f"габариты в карточке занижены ({fmt_dec(card_liters, 3)} л < реальных {fmt_dec(real_liters, 3)} л, "
                    f"разница -{fmt_dec(deficit_liters, 3)} л: риск штрафа x5-x10)"
                )
            action = (
                "Срочно исправить габариты в карточке товара до реальных значений и оспорить штраф при наличии фотофиксации."
                if has_card_underdeclaration
                else "Проверить акт обмера, приложить фото товара с линейкой и оспорить штраф/коэффициент в поддержке."
            )
            summary_body = "; ".join(reasons)
            if not summary_body.endswith("."):
                summary_body += "."
            findings.append(
                Finding(
                    rule_id="OVH002",
                    severity="critical",
                    marketplace=marketplace,
                    document_id=doc_id,
                    sku=sku or (cat.sku if cat else ""),
                    barcode=barcode or (cat.barcode if cat else ""),
                    title=title,
                    impact_rub=q_rub(penalty),
                    deadline_date="",
                    days_left=None,
                    summary="Штраф/риск штрафа за габариты ОВХ: " + summary_body,
                    action=action,
                    details={
                        "warehouse": warehouse,
                        "coef": fmt_dec(coef, 2),
                        "penalty_rub": fmt_dec(penalty, 2),
                        "card_liters": fmt_dec(card_liters, 3) if card_liters is not None else "",
                        "real_liters": fmt_dec(real_liters, 3) if real_liters is not None else "",
                        "has_direct_penalty": has_direct_penalty,
                        "has_card_underdeclaration": has_card_underdeclaration,
                    },
                )
            )

    return findings, totals, checked_rows


def audit_acceptance(
    acceptance_path: Path,
    as_of: dt.date,
    by_sku: dict[str, CatalogItem],
    by_barcode: dict[str, CatalogItem],
) -> tuple[list[Finding], dict[str, Decimal], int]:
    rows, headers = read_tabular_file(acceptance_path, alias_map=ACCEPTANCE_ALIASES)
    mapped_cols = _mapped_canonical_columns(headers, ACCEPTANCE_ALIASES)
    if not {"shipped_qty", "accepted_qty"}.issubset(mapped_cols):
        missing = sorted({"shipped_qty", "accepted_qty"} - mapped_cols)
        raise ValueError(
            f"Файл приемки '{acceptance_path.name}': не найдены колонки количества {missing} "
            f"(например 'Плановое количество' / 'Заявлено, шт' и 'Фактическое количество' / 'Принято, шт.'). "
            f"Найденные заголовки: {headers}"
        )
    if not (mapped_cols & {"sku", "barcode"}):
        raise ValueError(
            f"Файл приемки '{acceptance_path.name}': не найдена колонка артикула или баркода "
            f"(например 'Артикул WB', 'Артикул Ozon', 'Артикул продавца', 'NM ID', 'Баркод'). "
            f"Найденные заголовки: {headers}"
        )
    findings: list[Finding] = []
    totals = {
        "shortage_rub": ZERO,
        "shortage_units": ZERO,
        "surplus_units": ZERO,
    }
    checked_rows = 0

    for idx, raw in enumerate(rows, start=1):
        r, _mm = normalize_row(raw, ACCEPTANCE_ALIASES)
        sku = r["sku"]
        barcode = r["barcode"]
        shipped = parse_int(r["shipped_qty"], None)
        accepted = parse_int(r["accepted_qty"], None)
        if not sku and not barcode and shipped is None and accepted is None:
            continue
        checked_rows += 1
        if shipped is None or accepted is None:
            # One of the quantities is empty or an Excel error (#N/A): do not invent a shortage.
            continue

        marketplace = r["marketplace"] or "WB/Ozon"
        shipment_id = r["shipment_id"] or f"ACC-{idx}"
        warehouse = r["warehouse"]
        shipped_qty = shipped if shipped is not None else 0
        accepted_qty = accepted if accepted is not None else 0

        cat = lookup_catalog(sku, barcode, by_sku, by_barcode)
        title = cat.title if cat else ""
        unit_cost = parse_decimal(r["unit_cost_rub"], None)
        if unit_cost is None and cat is not None:
            unit_cost = cat.unit_cost_rub
        if unit_cost is None:
            unit_cost = ZERO

        acc_date = parse_date(r["acceptance_date"])
        explicit_deadline = parse_date(r["deadline_date"])
        window_days = parse_int(r["claim_window_days"], None)
        if window_days is None:
            window_days = default_claim_window(marketplace)

        deadline_date: dt.date | None = explicit_deadline
        if deadline_date is None and acc_date is not None:
            deadline_date = acc_date + dt.timedelta(days=window_days)

        days_left: int | None = (deadline_date - as_of).days if deadline_date is not None else None
        deadline_str = deadline_date.isoformat() if deadline_date is not None else ""

        has_discrepancy = False

        # OVH003: Acceptance shortage (shipped_qty > accepted_qty)
        if shipped_qty > accepted_qty:
            has_discrepancy = True
            shortage_qty = shipped_qty - accepted_qty
            shortage_rub = q_rub(Decimal(shortage_qty) * unit_cost)
            totals["shortage_rub"] += shortage_rub
            totals["shortage_units"] += Decimal(shortage_qty)
            findings.append(
                Finding(
                    rule_id="OVH003",
                    severity="critical",
                    marketplace=marketplace,
                    document_id=shipment_id,
                    sku=sku or (cat.sku if cat else ""),
                    barcode=barcode or (cat.barcode if cat else ""),
                    title=title,
                    impact_rub=shortage_rub,
                    deadline_date=deadline_str,
                    days_left=days_left,
                    summary=(
                        f"Недостача при приемке поставки {shipment_id} ({warehouse or 'склад МП'}): "
                        f"отгружено {shipped_qty} шт., принято {accepted_qty} шт., "
                        f"недостача {shortage_qty} шт. на сумму {fmt_dec(shortage_rub, 2)} руб."
                    ),
                    action="Открыть претензию по акту приемки, приложить УПД/ТТН, транспортную накладную и видео упаковки.",
                    details={
                        "warehouse": warehouse,
                        "shipped_qty": shipped_qty,
                        "accepted_qty": accepted_qty,
                        "shortage_qty": shortage_qty,
                        "unit_cost_rub": fmt_dec(unit_cost, 2),
                        "shortage_rub": fmt_dec(shortage_rub, 2),
                        "acceptance_date": acc_date.isoformat() if acc_date else "",
                    },
                )
            )

        # OVH005: Surplus / nameless "обезличка"
        unknown_bc = is_unknown_barcode(barcode)
        catalog_unknown = bool(by_barcode or by_sku) and (cat is None) and (accepted_qty > 0)
        is_surplus = accepted_qty > shipped_qty
        if is_surplus or unknown_bc or catalog_unknown:
            has_discrepancy = True
            surplus_qty = max(0, accepted_qty - shipped_qty)
            totals["surplus_units"] += Decimal(surplus_qty)
            reasons_005: list[str] = []
            if is_surplus:
                reasons_005.append(
                    f"излишек при приемке: отгружено {shipped_qty} шт., принято {accepted_qty} шт. (+{surplus_qty} шт.)"
                )
            if unknown_bc:
                reasons_005.append("обезличка (пустой или нераспознанный баркод)")
            elif catalog_unknown:
                reasons_005.append("товар/баркод отсутствует в эталонном справочнике SKU")
            findings.append(
                Finding(
                    rule_id="OVH005",
                    severity="medium",
                    marketplace=marketplace,
                    document_id=shipment_id,
                    sku=sku or "(не определен)",
                    barcode=barcode or "(без ШК)",
                    title=title,
                    impact_rub=ZERO,
                    deadline_date=deadline_str,
                    days_left=days_left,
                    summary=f"Излишек / обезличка по поставке {shipment_id}: " + "; ".join(reasons_005) + ".",
                    action="Сверить пересорт с недостачами в этой же поставке и оформить заявку на идентификацию/вывоз обезлички.",
                    details={
                        "warehouse": warehouse,
                        "shipped_qty": shipped_qty,
                        "accepted_qty": accepted_qty,
                        "surplus_qty": surplus_qty,
                        "unknown_barcode": unknown_bc,
                        "not_in_catalog": catalog_unknown,
                    },
                )
            )

        # OVH004: Dispute claim deadline alert (urgent <= 3 days left or expired)
        if has_discrepancy and deadline_date is not None and days_left is not None and days_left <= 3:
            if days_left < 0:
                status_text = f"окно оспаривания ({window_days} дн.) ИСТЕКЛО {-days_left} дн. назад (дедлайн {deadline_str})"
                action_text = "Срок стандартной претензии истек: эскалировать тикет с актом расхождений и досудебной претензией."
                urgency = "expired"
            elif days_left == 0:
                status_text = f"СЕГОДНЯ последний день окна оспаривания ({window_days} дн., дедлайн {deadline_str})"
                action_text = "Немедленно подать претензию в личном кабинете сегодня до 23:59."
                urgency = "urgent"
            else:
                status_text = f"срочно: осталось {days_left} дн. до дедлайна {deadline_str} (окно {window_days} дн.)"
                action_text = f"Подать претензию по поставке {shipment_id} в ближайшие {days_left} дн., не дожидаясь закрытия окна."
                urgency = "urgent"
            findings.append(
                Finding(
                    rule_id="OVH004",
                    severity="high",
                    marketplace=marketplace,
                    document_id=shipment_id,
                    sku=sku or (cat.sku if cat else ""),
                    barcode=barcode or (cat.barcode if cat else ""),
                    title=title,
                    impact_rub=ZERO,
                    deadline_date=deadline_str,
                    days_left=days_left,
                    summary=f"Контроль срока претензии по поставке {shipment_id}: {status_text}.",
                    action=action_text,
                    details={
                        "acceptance_date": acc_date.isoformat() if acc_date else "",
                        "claim_window_days": window_days,
                        "deadline_date": deadline_str,
                        "days_left": days_left,
                        "urgency": urgency,
                    },
                )
            )

    return findings, totals, checked_rows


def build_report(
    findings: list[Finding],
    as_of: dt.date,
    measurements_rows: int,
    acceptance_rows: int,
    logistics_overcharge_rub: Decimal,
    penalty_rub: Decimal,
    shortage_rub: Decimal,
    shortage_units: Decimal,
    surplus_units: Decimal,
) -> dict[str, Any]:
    severity_counts = {"critical": 0, "high": 0, "medium": 0}
    rule_counts = {f"OVH00{i}": 0 for i in range(1, 6)}
    for f in findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
        rule_counts[f.rule_id] = rule_counts.get(f.rule_id, 0) + 1

    total_claim_rub = q_rub(logistics_overcharge_rub + penalty_rub + shortage_rub)

    claims = [
        f.to_dict()
        for f in findings
        if f.rule_id in ("OVH001", "OVH002", "OVH003", "OVH005")
    ]

    return {
        "as_of": as_of.isoformat(),
        "summary": {
            "measurements_rows_checked": measurements_rows,
            "acceptance_rows_checked": acceptance_rows,
            "total_findings": len(findings),
            "by_severity": severity_counts,
            "by_rule": rule_counts,
            "logistics_overcharge_rub": fmt_dec(logistics_overcharge_rub, 2),
            "penalty_rub": fmt_dec(penalty_rub, 2),
            "shortage_rub": fmt_dec(shortage_rub, 2),
            "total_claim_rub": fmt_dec(total_claim_rub, 2),
            "shortage_units": str(int(shortage_units)),
            "surplus_units": str(int(surplus_units)),
        },
        "findings": [f.to_dict() for f in findings],
        "claims": claims,
    }


def render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines: list[str] = [
        "# Аудит габаритов ОВХ и приемки поставок (Wildberries / Ozon)",
        "",
        f"- Дата аудита (`--as-of`): **{report['as_of']}**",
        f"- Проверено строк обмеров/логистики: **{s['measurements_rows_checked']}**",
        f"- Проверено строк актов приемки: **{s['acceptance_rows_checked']}**",
        f"- Всего находок: **{s['total_findings']}** "
        f"(critical: {s['by_severity']['critical']}, high: {s['by_severity']['high']}, medium: {s['by_severity']['medium']})",
        "",
        "## Финансовый итог к возврату и оспариванию",
        "",
        "| Статья потерь | Сумма / объем |",
        "| :--- | ---: |",
        f"| Переплата логистики и хранения из-за завышения ОВХ (`OVH001`) | {s['logistics_overcharge_rub']} руб. |",
        f"| Прямые штрафы за габариты (`OVH002`) | {s['penalty_rub']} руб. |",
        f"| Недостача при приемке поставок (`OVH003`, {s['shortage_units']} шт.) | {s['shortage_rub']} руб. |",
        f"| **Итого сумма к претензии** | **{s['total_claim_rub']} руб.** |",
        f"| Излишки / обезличка (`OVH005`) | {s['surplus_units']} шт. |",
        "",
    ]

    if not report["findings"]:
        lines.extend(
            [
                "## Результат проверки",
                "",
                "Нарушений и расхождений не выявлено.",
                "",
            ]
        )
        return "\n".join(lines)

    lines.extend(
        [
            "## Готовая таблица претензий в поддержку WB / Ozon",
            "",
            "| Площадка | Поставка / Акт | SKU | Баркод | Правило | Серьезность | Сумма (руб.) | Дедлайн | Суть расхождения | Действие |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | ---: | :--- | :--- | :--- |",
        ]
    )
    for item in report["findings"]:
        deadline_cell = item["deadline_date"] or "-"
        if item["days_left"] is not None:
            deadline_cell = f"{deadline_cell} ({item['days_left']} дн.)"
        row_cells = [
            item["marketplace"],
            item["document_id"],
            item["sku"] or "-",
            item["barcode"] or "-",
            item["rule_id"],
            item["severity"],
            item["impact_rub"],
            deadline_cell,
            item["summary"].replace("|", "/"),
            item["action"].replace("|", "/"),
        ]
        lines.append("| " + " | ".join(row_cells) + " |")
    lines.append("")
    return "\n".join(lines)


def write_outputs(out_dir: Path, report: dict[str, Any]) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "ovh_acceptance_audit.json"
    md_path = out_dir / "ovh_acceptance_audit.md"
    csv_path = out_dir / "ovh_acceptance_audit.csv"

    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")

    fieldnames = [
        "rule_id",
        "severity",
        "marketplace",
        "document_id",
        "sku",
        "barcode",
        "title",
        "impact_rub",
        "deadline_date",
        "days_left",
        "summary",
        "action",
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, delimiter=";")
        writer.writeheader()
        for item in report["findings"]:
            safe_row = {k: sanitize_csv_cell(item.get(k, "")) for k in fieldnames}
            writer.writerow(safe_row)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Deterministic WB/Ozon OVH dimensions & shipment acceptance audit (stdlib-only)."
    )
    parser.add_argument("--measurements", type=Path, help="Path to OVH logistics/measurements CSV or XLSX.")
    parser.add_argument("--catalog", type=Path, help="Path to reference SKU catalog CSV or XLSX.")
    parser.add_argument("--acceptance", type=Path, help="Path to shipment acceptance acts CSV or XLSX.")
    parser.add_argument(
        "--as-of",
        type=str,
        default=None,
        help="Audit reference date YYYY-MM-DD for claim deadline calculations (default: today).",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("ovh_audit_output"),
        help="Output directory for JSON, Markdown, and CSV reports.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 2 if any critical or high severity findings are detected.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        # --help exits with 0; any argparse usage error (code 2) maps to 1.
        return 0 if exc.code in (0, None) else 1

    has_ovh_pair = args.measurements is not None and args.catalog is not None
    has_partial_ovh = (args.measurements is not None) ^ (args.catalog is not None)
    has_acceptance = args.acceptance is not None

    if has_partial_ovh:
        if args.measurements is not None and args.catalog is None:
            print("Error: --measurements requires --catalog.", file=sys.stderr)
            return 1
        if args.catalog is not None and args.measurements is None and not has_acceptance:
            print("Error: --catalog requires --measurements (or --acceptance).", file=sys.stderr)
            return 1

    if not has_ovh_pair and not has_acceptance:
        print(
            "Error: provide (--measurements and --catalog) and/or --acceptance.",
            file=sys.stderr,
        )
        return 1

    if args.as_of:
        as_of = parse_date(args.as_of)
        if as_of is None:
            print(f"Error: invalid --as-of date '{args.as_of}'. Expected YYYY-MM-DD.", file=sys.stderr)
            return 1
    else:
        as_of = dt.date.today()

    try:
        by_sku: dict[str, CatalogItem] = {}
        by_barcode: dict[str, CatalogItem] = {}
        if args.catalog is not None:
            by_sku, by_barcode = load_catalog(args.catalog)
            if has_ovh_pair:
                items = list(by_sku.values()) + list(by_barcode.values())
                if items and all(i.real_liters is None for i in items):
                    raise ValueError(
                        f"Каталог '{args.catalog.name}': не найдены реальные габариты товара "
                        f"(длина/ширина/высота в см или мм, либо объем), сравнивать замеры склада не с чем."
                    )

        findings: list[Finding] = []
        meas_rows = 0
        acc_rows = 0
        logistics_overcharge_rub = ZERO
        penalty_rub = ZERO
        shortage_rub = ZERO
        shortage_units = ZERO
        surplus_units = ZERO

        if has_ovh_pair:
            ovh_findings, ovh_totals, meas_rows = audit_measurements(
                args.measurements, by_sku, by_barcode
            )
            findings.extend(ovh_findings)
            logistics_overcharge_rub += ovh_totals["logistics_overcharge_rub"]
            penalty_rub += ovh_totals["penalty_rub"]

        if has_acceptance:
            acc_findings, acc_totals, acc_rows = audit_acceptance(
                args.acceptance, as_of, by_sku, by_barcode
            )
            findings.extend(acc_findings)
            shortage_rub += acc_totals["shortage_rub"]
            shortage_units += acc_totals["shortage_units"]
            surplus_units += acc_totals["surplus_units"]

        report = build_report(
            findings=findings,
            as_of=as_of,
            measurements_rows=meas_rows,
            acceptance_rows=acc_rows,
            logistics_overcharge_rub=logistics_overcharge_rub,
            penalty_rub=penalty_rub,
            shortage_rub=shortage_rub,
            shortage_units=shortage_units,
            surplus_units=surplus_units,
        )
        write_outputs(args.out_dir, report)
    except (FileNotFoundError, ValueError, zipfile.BadZipFile, ET.ParseError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.strict:
        sev = report["summary"]["by_severity"]
        if sev.get("critical", 0) > 0 or sev.get("high", 0) > 0:
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
