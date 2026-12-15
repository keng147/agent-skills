#!/usr/bin/env python3
"""Deterministic stock and valuation reconciliation between MoySklad and 1C (OSV 41 / stock report).

Stdlib only (Python 3.10+), including built-in .xlsx reader via zipfile + xml.etree.ElementTree.
All financial and quantity calculations use decimal.Decimal (ROUND_HALF_UP).
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any

ZERO = Decimal("0")
QTY_QUANT = Decimal("0.001")
RUB_QUANT = Decimal("0.01")
PACK_SUM_TOLERANCE_RATIO = Decimal("0.05")
SWAP_PRICE_BAND_RATIO = Decimal("0.15")

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

SUMMARY_PREFIXES = (
    "итого",
    "всего",
    "итог",
    "общий итог",
    "итого по",
    "всего по",
    "total",
    "grand total",
    "subtotal",
)

HEADER_ALIASES: dict[str, tuple[str, ...]] = {
    "external_code": (
        "внешний код",
        "внешнийкод",
        "external code",
        "external_code",
        "externalcode",
        "guid",
        "uuid",
        "код 1с",
        "код1с",
        "id 1c",
    ),
    "code": (
        "код",
        "код товара",
        "код номенклатуры",
        "code",
        "item_code",
    ),
    "sku": (
        "артикул",
        "арт.",
        "арт",
        "sku",
        "article",
        "код артикула",
        "артикул товара",
    ),
    "barcode": (
        "штрихкод",
        "штрих-код",
        "штрих код",
        "barcode",
        "ean",
        "ean13",
        "ean-13",
        "gtin",
    ),
    "name": (
        "номенклатура",
        "наименование",
        "субконто",
        "счет / субконто",
        "счёт / субконто",
        "субконто 1",
        "товар",
        "название",
        "номенклатура, характеристика",
        "товар / услуга",
        "name",
        "item",
        "product",
    ),
    "indicator": (
        "показатели",
        "показатель",
        "вид учета",
        "вид учёта",
        "данные",
        "indicator",
    ),
    "warehouse": (
        "склад",
        "склад / подразделение",
        "подразделение",
        "партия",
        "серия",
        "warehouse",
        "batch",
    ),
    "uom": (
        "ед. изм.",
        "ед.изм.",
        "ед изм",
        "единица измерения",
        "единица",
        "ед.",
        "ед",
        "uom",
        "unit",
    ),
    "qty": (
        "остаток",
        "количество",
        "кол-во",
        "кол.",
        "конечный остаток",
        "остаток на конец",
        "сальдо на конец (кол-во)",
        "сальдо на конец кол-во",
        "остаток (кол-во)",
        "остаток, кол-во",
        "доступно",
        "фактический остаток",
        "qty",
        "quantity",
        "stock",
        "ending_qty",
    ),
    "sum_rub": (
        "сумма",
        "сумма остатка",
        "сумма себестоимости",
        "себестоимость остатка",
        "стоимость остатка",
        "стоимость",
        "итого сумма",
        "сумма, руб",
        "сумма (руб)",
        "сальдо на конец (сумма)",
        "сальдо на конец сумма",
        "сальдо дебет",
        "сумма на конец",
        "sum",
        "amount",
        "total_cost",
        "valuation",
        "ending_sum",
    ),
    "unit_cost": (
        "себестоимость",
        "себестоимость ед.",
        "себестоимость ед",
        "цена себестоимости",
        "цена закупки",
        "закупочная цена",
        "учетная цена",
        "учётная цена",
        "цена",
        "цена ед.",
        "цена, руб",
        "unit_cost",
        "cost",
        "price",
    ),
}

SUBHEADER_TOKENS = {
    "количество",
    "кол-во",
    "кол.",
    "кол",
    "сумма",
    "дебет",
    "кредит",
    "приход",
    "расход",
    "показатели",
    "qty",
    "amount",
    "sum",
}

SUBCONTO_STACK_TOKENS = {
    "номенклатура",
    "склады",
    "склад",
    "партии",
    "партия",
    "характеристики",
    "характеристика",
    "серии",
    "серия",
    "субконто",
}

EXCLUDED_METRIC_TOKENS = (
    "начал",
    "оборот",
    "приход",
    "расход",
    "поступлен",
    "выбыт",
    "списан",
)

ENDING_METRIC_TOKENS = (
    "сальдо на конец",
    "конечный остаток",
    "остаток на конец",
    "на конец",
    "ending",
)

GROUP_HEADER_TOKENS = (
    "сальдо",
    "оборот",
    "остаток",
    "приход",
    "расход",
)

PIECE_UOM_KEYWORDS = {
    "шт",
    "штука",
    "штук",
    "ед",
    "единица",
    "pc",
    "pcs",
    "ea",
    "each",
    "unit",
}

PACK_UOM_KEYWORDS = {
    "уп",
    "упак",
    "упаковка",
    "кор",
    "короб",
    "коробка",
    "компл",
    "комплект",
    "пач",
    "пачка",
    "бл",
    "блок",
    "наб",
    "набор",
    "ящ",
    "ящик",
    "pack",
    "box",
    "case",
    "set",
}

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def q_rub(val: Decimal) -> Decimal:
    return val.quantize(RUB_QUANT, rounding=ROUND_HALF_UP)


def q_qty(val: Decimal) -> Decimal:
    return val.quantize(QTY_QUANT, rounding=ROUND_HALF_UP)


def fmt_dec(val: Decimal, places: int = 2) -> str:
    quant = Decimal("10") ** (-places)
    return str(val.quantize(quant, rounding=ROUND_HALF_UP))


def fmt_qty(val: Decimal) -> str:
    q = q_qty(val)
    if q == q.to_integral_value():
        return str(int(q))
    return format(q.normalize(), "f")


def sanitize_csv_cell(value: Any, allow_signed_number: bool = False) -> str:
    """Neutralize CSV Formula Injection (DDE / Excel formula prefixes)."""
    text = "" if value is None else str(value)
    if not text:
        return ""
    stripped = text.lstrip(" ")
    if allow_signed_number:
        try:
            Decimal(stripped)
            return text
        except InvalidOperation:
            pass
    if text[0] in FORMULA_PREFIXES or (stripped and stripped[0] in FORMULA_PREFIXES):
        return "'" + text
    return text


def parse_decimal(raw: Any) -> Decimal | None:
    """Parse Russian and English formatted numbers into Decimal."""
    if raw is None:
        return None
    s = str(raw).strip()
    if not s or s in ("-", "--", "н/д", "n/a", "none", "null"):
        return None

    negative = False
    if s.startswith("(") and s.endswith(")"):
        negative = True
        s = s[1:-1].strip()

    s = s.replace("\u00a0", "").replace("\u202f", "").replace(" ", "")
    s = s.replace("\u2212", "-")
    s = re.sub(r"(?i)(руб\.?|р\.?|₽|шт\.?)$", "", s).strip()

    if "," in s and "." in s:
        if s.rfind(",") > s.rfind("."):
            s = s.replace(".", "").replace(",", ".")
        else:
            s = s.replace(",", "")
    elif "," in s:
        s = s.replace(",", ".")

    try:
        val = Decimal(s)
    except InvalidOperation:
        return None

    if negative and val > ZERO:
        val = -val
    return val


def normalize_header(text: str) -> str:
    cleaned = text.strip().lower().replace("ё", "е")
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned


def normalize_code(text: str) -> str:
    return re.sub(r"\s+", "", text.strip().lower())


def normalize_sku(text: str) -> str:
    s = text.strip().upper().replace("Ё", "Е")
    return re.sub(r"[\s\-_./\\]+", "", s)


SCI_BARCODE_RE = re.compile(r"^[+-]?\d+(?:[.,]\d+)?[eE][+-]?\d+$")


def is_scientific_corrupted_barcode(text: str) -> bool:
    """Return True if barcode is Excel scientific notation with lost EAN-13 precision (e.g. 4.607E+12)."""
    s = text.strip()
    if not s or not SCI_BARCODE_RE.fullmatch(s):
        return False
    mantissa, exp_str = re.split(r"[eE]", s, maxsplit=1)
    try:
        exp = int(exp_str)
        dec = Decimal(s.replace(",", "."))
    except (ValueError, InvalidOperation):
        return True
    sig_digits = re.sub(r"[^0-9]", "", mantissa).lstrip("0")
    # Every integer digit must be written explicitly in the mantissa; otherwise trailing
    # digits were lost by Excel and reconstructing them would produce a bogus barcode.
    if exp >= 7 and (len(sig_digits) < exp + 1 or dec != dec.to_integral_value()):
        return True
    return False


def normalize_barcode(text: str) -> str:
    s = text.strip()
    if not s:
        return ""
    if SCI_BARCODE_RE.fullmatch(s):
        if is_scientific_corrupted_barcode(s):
            return ""
        try:
            dec = Decimal(s.replace(",", "."))
            if dec == dec.to_integral_value() and dec > ZERO:
                digits = str(int(dec))
                return digits if len(digits) >= 6 else ""
        except InvalidOperation:
            return ""
        return ""
    # Handle trailing .0 on numeric barcodes from Excel
    if re.fullmatch(r"\d+\.0+", s):
        s = s.split(".")[0]
    digits = re.sub(r"\D+", "", s)
    return digits if len(digits) >= 6 else ""


def normalize_name(text: str) -> str:
    s = text.strip().lower().replace("ё", "е")
    s = re.sub(r"[^\w\s]+", " ", s, flags=re.UNICODE)
    s = re.sub(r"\s+", " ", s).strip()
    return s


def normalize_uom(text: str) -> str:
    s = text.strip().lower().replace("ё", "е").rstrip(".")
    return re.sub(r"\s+", " ", s)


def _col_letters_to_index(ref: str) -> int:
    letters = ""
    for ch in ref:
        if ch.isalpha():
            letters += ch.upper()
        else:
            break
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
        for sheet in wb_root.iter():
            if _xml_local_name(sheet.tag) != "sheet":
                continue
            rid = ""
            for k, v in sheet.attrib.items():
                if k.endswith("}id") or k == "id":
                    rid = v
                    break
            if rid and rid in rel_map:
                target = rel_map[rid].lstrip("/")
                if target.startswith("../"):
                    target = target[3:]
                if not target.startswith("xl/"):
                    target = "xl/" + target
                if target in names and target not in sheet_paths:
                    sheet_paths.append(target)
    if not sheet_paths:
        sheet_paths = sorted(
            n for n in names if n.startswith("xl/worksheets/") and n.endswith(".xml")
        )
    return sheet_paths


def _read_xlsx_sheet_rows(sheet_bytes: bytes, shared_strings: list[str]) -> list[list[str]]:
    sheet_root = ET.fromstring(sheet_bytes)
    rows: list[list[str]] = []
    for row_el in sheet_root.iter():
        if _xml_local_name(row_el.tag) != "row":
            continue
        cells: dict[int, str] = {}
        seq_idx = 0
        for c_el in row_el:
            if _xml_local_name(c_el.tag) != "c":
                continue
            ref = c_el.attrib.get("r", "")
            col_idx = _col_letters_to_index(ref) if ref else seq_idx
            seq_idx = col_idx + 1
            ctype = c_el.attrib.get("t", "")

            value = ""
            if ctype == "s":
                v_el = next((el for el in c_el if _xml_local_name(el.tag) == "v"), None)
                if v_el is not None and v_el.text is not None:
                    try:
                        s_idx = int(v_el.text.strip())
                        value = shared_strings[s_idx] if 0 <= s_idx < len(shared_strings) else ""
                    except ValueError:
                        value = ""
            elif ctype == "inlineStr":
                is_el = next((el for el in c_el if _xml_local_name(el.tag) == "is"), None)
                if is_el is not None:
                    value = _extract_xlsx_text(is_el)
            elif ctype == "b":
                v_el = next((el for el in c_el if _xml_local_name(el.tag) == "v"), None)
                value = "TRUE" if (v_el is not None and v_el.text == "1") else "FALSE"
            else:
                v_el = next((el for el in c_el if _xml_local_name(el.tag) == "v"), None)
                if v_el is not None and v_el.text is not None:
                    value = v_el.text
            cells[col_idx] = value

        if cells:
            max_col = max(cells.keys())
            row_vals = [cells.get(i, "") for i in range(max_col + 1)]
            rows.append(row_vals)
        else:
            rows.append([])
    return rows


def read_xlsx_rows(path: Path) -> list[list[str]]:
    """Read the best matching worksheet of an .xlsx file using Python stdlib only."""
    try:
        zf = zipfile.ZipFile(path, "r")
    except (zipfile.BadZipFile, OSError) as exc:
        raise ValueError(f"Invalid .xlsx file '{path}': {exc}") from exc

    with zf:
        names = set(zf.namelist())
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in names:
            ss_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in ss_root:
                if _xml_local_name(si.tag) == "si":
                    shared_strings.append(_extract_xlsx_text(si))

        sheet_paths = _discover_xlsx_sheets(zf, names)
        if not sheet_paths:
            raise ValueError(f"No worksheets found in '{path}'")

        first_non_empty: list[list[str]] | None = None
        best_rows: list[list[str]] | None = None
        best_score = -1
        for sp in sheet_paths:
            sheet_rows = _read_xlsx_sheet_rows(zf.read(sp), shared_strings)
            if first_non_empty is None and any(any(c.strip() for c in r) for r in sheet_rows):
                first_non_empty = sheet_rows
            try:
                _start, col_map = detect_header_and_columns(sheet_rows, "xlsx")
                score = len(col_map) * 2
                if "name" in col_map:
                    score += 3
                if "qty" in col_map:
                    score += 3
                if "sum_rub" in col_map:
                    score += 3
                if score > best_score:
                    best_score = score
                    best_rows = sheet_rows
            except ValueError:
                continue

        if best_rows is not None:
            return best_rows
        return first_non_empty if first_non_empty is not None else []


def decode_text_file(path: Path) -> tuple[str, str]:
    raw = path.read_bytes()
    for enc in ("utf-8-sig", "utf-8", "cp1251", "cp866"):
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue
    raise ValueError(f"Could not decode '{path}' with utf-8 or cp1251")


def detect_delimiter(text: str, suffix: str) -> str:
    if suffix.lower() == ".tsv":
        return "\t"
    sample_lines = [ln for ln in text.splitlines()[:30] if ln.strip()]
    if not sample_lines:
        return ";"

    best_delim = ";"
    best_score = -1
    for delim in (";", "\t", ","):
        multi_col_lines = 0
        total_cols = 0
        header_bonus = 0
        for ln in sample_lines:
            cnt = ln.count(delim)
            if cnt >= 1:
                multi_col_lines += 1
                total_cols += cnt
                low = ln.lower()
                if any(kw in low for kw in ("номенклатура", "наименование", "артикул", "количество", "остаток", "сумма")):
                    header_bonus += cnt * 3
        score = multi_col_lines * 10 + total_cols + header_bonus
        if score > best_score:
            best_score = score
            best_delim = delim
    return best_delim


def read_tabular_rows(path: Path) -> tuple[list[list[str]], str]:
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"File not found: '{path}'")
    suffix = path.suffix.lower()
    if suffix == ".xlsx":
        return read_xlsx_rows(path), "xlsx"
    if suffix in (".csv", ".tsv", ".txt"):
        text, enc = decode_text_file(path)
        delim = detect_delimiter(text, suffix)
        rows = list(csv.reader(text.splitlines(), delimiter=delim))
        return rows, f"{enc} (delim={delim!r})"
    raise ValueError(f"Unsupported file extension '{suffix}' for '{path}'. Use .csv, .tsv, or .xlsx.")


def _is_excluded_metric_header(norm: str) -> bool:
    return any(tok in norm for tok in EXCLUDED_METRIC_TOKENS)


def _is_ending_metric_header(norm: str) -> bool:
    return any(tok in norm for tok in ENDING_METRIC_TOKENS)


def _match_header_field(cell_text: str) -> tuple[str | None, int]:
    """Return (field_name, priority). Higher priority wins for qty/sum_rub."""
    norm = normalize_header(cell_text)
    if not norm:
        return None, 0

    is_excluded = _is_excluded_metric_header(norm)
    is_ending = _is_ending_metric_header(norm)

    # Explicit 1C OSV ending debit / credit columns
    if is_ending and not is_excluded:
        if "кредит" in norm:
            return "credit_sum_rub", 3
        if "дебет" in norm:
            return "sum_rub", 3
        if any(tok in norm for tok in ("количеств", "кол-во", "кол.", "кол", "qty")):
            return "qty", 3
        if any(tok in norm for tok in ("сумм", "стоимост", "руб", "amount", "sum")):
            return "sum_rub", 3
        if "остаток" in norm:
            return "qty", 3

    for field_name, aliases in HEADER_ALIASES.items():
        if norm in aliases:
            if field_name in ("qty", "sum_rub") and is_excluded:
                return None, 0
            if field_name == "name" and "номенклатур" in norm:
                return "name", 3
            prio = 3 if (field_name in ("qty", "sum_rub") and is_ending) else 2
            return field_name, prio

    # Substring fallbacks for 1C multi-word headers (e.g. "Сальдо на конец периода (Количество)")
    if "внешний код" in norm or "external" in norm:
        return "external_code", 1
    if "артикул" in norm or norm.startswith("арт "):
        return "sku", 1
    if "штрих" in norm or "ean" in norm or "gtin" in norm:
        return "barcode", 1
    if "показател" in norm or "вид учет" in norm:
        return "indicator", 1
    if "номенклатур" in norm:
        return "name", 3
    if "наименован" in norm or "субконто" in norm:
        return "name", 1
    if "ед." in norm or "единиц" in norm:
        return "uom", 1
    if "склад" in norm or "партия" in norm or "серия" in norm:
        return "warehouse", 1

    if is_excluded or "кредит" in norm:
        return None, 0

    if "количеств" in norm or "кол-во" in norm or "остаток" in norm:
        if "сумм" not in norm and "стоимост" not in norm and "себестоим" not in norm:
            return "qty", 3 if is_ending else 1
    if "сумм" in norm or "стоимост" in norm or "дебет" in norm:
        return "sum_rub", 3 if is_ending else 1
    if "себестоим" in norm or "цена" in norm:
        if "остатк" in norm or "итого" in norm:
            return "sum_rub", 3 if is_ending else 1
        return "unit_cost", 1
    return None, 0


def _score_header_row(row: list[str]) -> tuple[int, dict[str, int]]:
    mapping: dict[str, int] = {}
    priorities: dict[str, int] = {}
    score = 0
    for idx, cell in enumerate(row):
        matched, prio = _match_header_field(cell)
        if not matched:
            continue
        if matched not in mapping:
            mapping[matched] = idx
            priorities[matched] = prio
            score += 2 if matched in ("name", "sku", "qty", "sum_rub") else 1
            if matched in ("qty", "sum_rub") and prio >= 3:
                score += 2
        elif prio > priorities[matched]:
            mapping[matched] = idx
            priorities[matched] = prio
            if matched in ("qty", "sum_rub") and prio >= 3:
                score += 2
    return score, mapping


def _is_subheader_row(row: list[str]) -> bool:
    non_empty = [normalize_header(c) for c in row if c.strip()]
    if not non_empty:
        return False
    hits = sum(
        1
        for c in non_empty
        if any(tok in c for tok in SUBHEADER_TOKENS) or any(tok == c or tok in c for tok in SUBCONTO_STACK_TOKENS)
    )
    has_numbers = any(parse_decimal(c) is not None for c in non_empty)
    return hits >= 1 and not has_numbers


def _combine_merged_header_rows(top_row: list[str], sub_row: list[str]) -> list[str]:
    """Forward-fill blank merged cells in the top header row (e.g. Сальдо на начало / Обороты / Сальдо на конец)."""
    combined_len = max(len(top_row), len(sub_row))
    combined_row: list[str] = []
    active_group = ""
    for col in range(combined_len):
        top = top_row[col].strip() if col < len(top_row) else ""
        sub = sub_row[col].strip() if col < len(sub_row) else ""
        norm_top = normalize_header(top)
        if top:
            if sub or any(tok in norm_top for tok in GROUP_HEADER_TOKENS):
                active_group = top
            else:
                active_group = ""
            combined_row.append(f"{top} {sub}".strip())
        elif sub and active_group:
            combined_row.append(f"{active_group} {sub}".strip())
        else:
            combined_row.append(sub)
    return combined_row


def detect_header_and_columns(rows: list[list[str]], source_label: str) -> tuple[int, dict[str, int]]:
    """Scan first 25 rows to locate the actual header row (supports 1-, 2-, and 3-row 1C 8.3 headers)."""
    scan_limit = min(25, len(rows))
    best_idx = -1
    best_score = 0
    best_map: dict[str, int] = {}
    best_data_start = 0

    for i in range(scan_limit):
        score, mapping = _score_header_row(rows[i])
        data_start = i + 1
        # Check 2-row merged 1C OSV header with forward-fill of merged top group cells
        if i + 1 < len(rows) and _is_subheader_row(rows[i + 1]):
            combined_2 = _combine_merged_header_rows(rows[i], rows[i + 1])
            sub_score, sub_map = _score_header_row(combined_2)
            if sub_score >= score:
                score = sub_score
                mapping = sub_map
                data_start = i + 2
            # Check 3-row 1C 8.3 OSV Account 41 header (e.g. Счет / Склады / Номенклатура subconto stack)
            if i + 2 < len(rows) and _is_subheader_row(rows[i + 2]):
                combined_3 = _combine_merged_header_rows(combined_2, rows[i + 2])
                sub3_score, sub3_map = _score_header_row(combined_3)
                if sub3_score >= score:
                    score = sub3_score
                    mapping = sub3_map
                    data_start = i + 3
        if score > best_score:
            best_score = score
            best_idx = i
            best_map = mapping
            best_data_start = data_start

    if best_idx < 0 or best_score < 2:
        raise ValueError(
            f"Could not detect header row in {source_label} within first {scan_limit} rows. "
            "Expected columns such as Номенклатура/Наименование/Субконто, Артикул, Количество/Остаток, Сумма."
        )

    has_identity = any(k in best_map for k in ("name", "sku", "external_code", "code", "barcode"))
    has_metric = any(k in best_map for k in ("qty", "sum_rub"))
    if not has_identity or not has_metric:
        raise ValueError(
            f"Incomplete columns detected in {source_label} (found: {sorted(best_map.keys())}). "
            "Need at least one identifier (Наименование/Субконто/Артикул/Код) and Количество/Остаток or Сумма."
        )
    return best_data_start, best_map


def is_summary_row(row: list[str], name_val: str) -> bool:
    candidates = [name_val]
    for cell in row[:3]:
        if cell.strip():
            candidates.append(cell)
            break
    for cand in candidates:
        norm = normalize_header(cand)
        if not norm:
            continue
        for prefix in SUMMARY_PREFIXES:
            if norm == prefix or norm.startswith(prefix + " ") or norm.startswith(prefix + ":"):
                return True
    return False


@dataclass
class StockItem:
    source: str
    row_num: int
    external_code: str
    code: str
    sku: str
    barcode: str
    name: str
    uom: str
    qty: Decimal
    sum_rub: Decimal
    unit_cost: Decimal
    has_explicit_sum: bool = True

    @property
    def norm_ext(self) -> str:
        return normalize_code(self.external_code)

    @property
    def norm_code(self) -> str:
        return normalize_code(self.code)

    @property
    def norm_sku(self) -> str:
        return normalize_sku(self.sku)

    @property
    def norm_barcode(self) -> str:
        return normalize_barcode(self.barcode)

    @property
    def norm_name(self) -> str:
        return normalize_name(self.name)

    @property
    def display_key(self) -> str:
        return self.sku or self.external_code or self.code or self.barcode or self.name or f"row:{self.row_num}"


@dataclass
class MatchedRecord:
    match_method: str
    match_key: str
    ms: StockItem
    onec: StockItem
    delta_qty: Decimal
    delta_rub: Decimal
    rule_codes: list[str] = field(default_factory=list)


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    details: str
    recommendation: str
    sku: str = ""
    name: str = ""
    ms_qty: Decimal | None = None
    onec_qty: Decimal | None = None
    delta_qty: Decimal | None = None
    ms_sum_rub: Decimal | None = None
    onec_sum_rub: Decimal | None = None
    delta_rub: Decimal | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "sku": self.sku,
            "name": self.name,
            "details": self.details,
            "recommendation": self.recommendation,
        }
        if self.ms_qty is not None:
            out["ms_qty"] = fmt_qty(self.ms_qty)
        if self.onec_qty is not None:
            out["onec_qty"] = fmt_qty(self.onec_qty)
        if self.delta_qty is not None:
            out["delta_qty"] = fmt_qty(self.delta_qty)
        if self.ms_sum_rub is not None:
            out["ms_sum_rub"] = fmt_dec(self.ms_sum_rub, 2)
        if self.onec_sum_rub is not None:
            out["onec_sum_rub"] = fmt_dec(self.onec_sum_rub, 2)
        if self.delta_rub is not None:
            out["delta_rub"] = fmt_dec(self.delta_rub, 2)
        if self.extra:
            out["extra"] = self.extra
        return out


ACCOUNT_ROW_RE = re.compile(r"^(?:сч(?:ет|ёт)\.?\s*)?(?:10|41|43|45)(?:\.\d{1,2})?(?:\s|$)")

GROUP_ROW_PREFIXES = (
    "склад",
    "основной склад",
    "розничный склад",
    "оптовый склад",
    "центральный склад",
    "торговый зал",
    "группа",
    "папка",
    "категория",
    "товары на складах",
    "товары в розничной торговле",
    "готовая продукция",
)


def is_group_or_account_row(name_val: str, sku: str, ext_code: str, barcode: str) -> bool:
    """Detect 1C OSV account (41, 41.01), warehouse, or folder subtotal rows."""
    if sku or ext_code or barcode:
        return False
    norm = normalize_header(name_val)
    if not norm:
        return False
    if ACCOUNT_ROW_RE.match(norm):
        return True
    if norm.endswith(" склад"):
        return True
    for prefix in GROUP_ROW_PREFIXES:
        if norm == prefix or norm.startswith(prefix + " ") or norm.startswith(prefix + ":"):
            return True
    return False


def _leading_indent(raw: str) -> int:
    expanded = raw.replace("\t", "    ")
    return len(expanded) - len(expanded.lstrip(" "))


def _indicator_kind(raw: str) -> str:
    norm = normalize_header(raw)
    if norm in ("бу", "бух", "бух.", "сумма", "сумм"):
        return "bu"
    if norm in ("кол.", "кол", "кол-во", "количество", "qty", "колич."):
        return "qty"
    if norm in ("ну", "пр", "вр", "контроль"):
        return "ignore"
    return ""


def _read_ending_metric(row: list[str], col_map: dict[str, int], primary_key: str) -> Decimal | None:
    idx = col_map.get(primary_key)
    val = parse_decimal(row[idx].strip()) if (idx is not None and idx < len(row)) else None
    if val is not None:
        return val
    c_idx = col_map.get("credit_sum_rub")
    if c_idx is not None and c_idx < len(row):
        c_val = parse_decimal(row[c_idx].strip())
        if c_val is not None:
            return -abs(c_val) if c_val > ZERO else c_val
    return None


def _can_aggregate_same_item(a: StockItem, b: StockItem) -> bool:
    """Return True if two rows represent the exact same item across multiple warehouses/batches."""
    has_shared_key = False
    for va, vb in (
        (a.norm_ext, b.norm_ext),
        (a.norm_barcode, b.norm_barcode),
        (a.norm_sku, b.norm_sku),
        (a.norm_name, b.norm_name),
    ):
        if va and vb:
            if va != vb:
                return False
            has_shared_key = True
    return has_shared_key


def aggregate_multi_warehouse_items(items: list[StockItem]) -> tuple[list[StockItem], int]:
    """Aggregate repeated rows of the same item (e.g. multiple warehouses/batches) before matching."""
    aggregated: list[StockItem] = []
    merged_count = 0
    for item in items:
        target: StockItem | None = None
        for existing in aggregated:
            if _can_aggregate_same_item(existing, item):
                target = existing
                break
        if target is None:
            aggregated.append(item)
        else:
            merged_count += 1
            target.qty = q_qty(target.qty + item.qty)
            target.sum_rub = q_rub(target.sum_rub + item.sum_rub)
            target.has_explicit_sum = target.has_explicit_sum or item.has_explicit_sum
            if target.qty != ZERO and target.has_explicit_sum:
                target.unit_cost = q_rub(target.sum_rub / target.qty)
            if not target.external_code and item.external_code:
                target.external_code = item.external_code
            if not target.barcode and item.barcode:
                target.barcode = item.barcode
            if not target.sku and item.sku:
                target.sku = item.sku
            if not target.name and item.name:
                target.name = item.name
            if not target.uom and item.uom:
                target.uom = item.uom
    return aggregated, merged_count


def _activity_col_indices(rows: list[list[str]], data_start: int, col_map: dict[str, int]) -> list[int]:
    """Return column indices for opening balance or debit/credit turnover columns."""
    non_metric = {
        col_map[k]
        for k in ("name", "sku", "external_code", "code", "barcode", "uom", "warehouse", "indicator")
        if k in col_map
    }
    ending_cols = {
        col_map[k]
        for k in ("qty", "sum_rub", "credit_sum_rub", "unit_cost")
        if k in col_map
    }
    header_start = max(0, data_start - 3)
    header_rows = rows[header_start:data_start]
    if not header_rows:
        return []
    combined = list(header_rows[0])
    for nxt in header_rows[1:]:
        combined = _combine_merged_header_rows(combined, nxt)

    activity_tokens = (
        "начал",
        "оборот",
        "приход",
        "расход",
        "поступлен",
        "выбыт",
        "списан",
        "дебет",
        "кредит",
    )
    indices: list[int] = []
    for idx, cell in enumerate(combined):
        if idx in non_metric or idx in ending_cols:
            continue
        norm = normalize_header(cell)
        if any(tok in norm for tok in activity_tokens):
            indices.append(idx)
    return indices


def _row_has_prior_activity(row: list[str], activity_cols: list[int]) -> bool:
    for idx in activity_cols:
        if idx < len(row) and parse_decimal(row[idx]) is not None:
            return True
    return False


def load_stock_items(path: Path, source: str) -> tuple[list[StockItem], dict[str, Any]]:
    rows, fmt_info = read_tabular_rows(path)
    data_start, col_map = detect_header_and_columns(rows, source)
    activity_cols = _activity_col_indices(rows, data_start, col_map)

    def get_cell(row: list[str], key: str) -> str:
        idx = col_map.get(key)
        if idx is None or idx >= len(row):
            return ""
        return row[idx].strip()

    def get_raw_cell(row: list[str], key: str) -> str:
        idx = col_map.get(key)
        if idx is None or idx >= len(row):
            return ""
        return row[idx]

    has_indicator_col = "indicator" in col_map
    raw_entries: list[tuple[int, StockItem]] = []
    skipped_summary = 0
    skipped_groups = 0

    if has_indicator_col:
        # Support 1C OSV 41 2-row stacked layout: БУ (ruble sum) + Кол. (quantity) per item
        pending: dict[str, Any] | None = None

        def flush_pending() -> None:
            nonlocal pending, skipped_summary, skipped_groups
            if pending is None:
                return
            p = pending
            pending = None
            if p["is_summary"]:
                skipped_summary += 1
                return
            if is_group_or_account_row(p["name"], p["sku"], p["ext_code"], p["barcode"]):
                skipped_groups += 1
                return
            qty_raw = p["qty_raw"]
            sum_raw = p["sum_raw"]
            unit_raw = p["unit_raw"]
            if qty_raw is None and sum_raw is None and unit_raw is None:
                if p.get("has_activity"):
                    qty_raw = ZERO
                    sum_raw = ZERO
                else:
                    return
            qty = q_qty(qty_raw if qty_raw is not None else ZERO)
            has_explicit_sum = sum_raw is not None
            if sum_raw is not None:
                sum_rub = q_rub(sum_raw)
            elif unit_raw is not None:
                sum_rub = q_rub(qty * unit_raw)
                has_explicit_sum = True
            else:
                sum_rub = ZERO
            if unit_raw is not None:
                unit_cost = q_rub(unit_raw)
            elif qty != ZERO and has_explicit_sum:
                unit_cost = q_rub(sum_rub / qty)
            else:
                unit_cost = ZERO
            raw_entries.append(
                (
                    p["indent"],
                    StockItem(
                        source=source,
                        row_num=p["row_num"],
                        external_code=p["ext_code"],
                        code=p["code"],
                        sku=p["sku"],
                        barcode=p["barcode"],
                        name=p["name"],
                        uom=p["uom"],
                        qty=qty,
                        sum_rub=sum_rub,
                        unit_cost=unit_cost,
                        has_explicit_sum=has_explicit_sum,
                    ),
                )
            )

        for idx in range(data_start, len(rows)):
            row = rows[idx]
            if not any(c.strip() for c in row):
                continue
            raw_name = get_raw_cell(row, "name")
            name = raw_name.strip()
            ext_code = get_cell(row, "external_code")
            code = get_cell(row, "code")
            sku = get_cell(row, "sku")
            barcode = get_cell(row, "barcode")
            uom = get_cell(row, "uom")
            ind_kind = _indicator_kind(get_cell(row, "indicator"))

            has_id = any((name, sku, ext_code, code, barcode))
            if has_id:
                flush_pending()
                pending = {
                    "row_num": idx + 1,
                    "indent": _leading_indent(raw_name),
                    "is_summary": is_summary_row(row, name),
                    "ext_code": ext_code,
                    "code": code,
                    "sku": sku,
                    "barcode": barcode,
                    "name": name,
                    "uom": uom,
                    "qty_raw": None,
                    "sum_raw": None,
                    "unit_raw": parse_decimal(get_cell(row, "unit_cost")),
                    "has_activity": False,
                }
            if pending is None:
                continue
            if ind_kind == "ignore":
                continue
            if _row_has_prior_activity(row, activity_cols):
                pending["has_activity"] = True
            if ind_kind == "qty":
                q_val = _read_ending_metric(row, col_map, "qty")
                if q_val is None:
                    q_val = _read_ending_metric(row, col_map, "sum_rub")
                if q_val is not None:
                    pending["qty_raw"] = q_val
            elif ind_kind == "bu":
                s_val = _read_ending_metric(row, col_map, "sum_rub")
                if s_val is not None:
                    pending["sum_raw"] = s_val
                if "qty" in col_map:
                    q_val = parse_decimal(get_cell(row, "qty"))
                    if q_val is not None and pending["qty_raw"] is None:
                        pending["qty_raw"] = q_val
            else:
                q_val = _read_ending_metric(row, col_map, "qty") if "qty" in col_map else None
                s_val = _read_ending_metric(row, col_map, "sum_rub") if "sum_rub" in col_map else None
                if q_val is not None:
                    pending["qty_raw"] = q_val
                if s_val is not None:
                    pending["sum_raw"] = s_val
        flush_pending()
    else:
        for idx in range(data_start, len(rows)):
            row = rows[idx]
            if not any(c.strip() for c in row):
                continue
            raw_name = get_raw_cell(row, "name")
            name = raw_name.strip()
            if is_summary_row(row, name):
                skipped_summary += 1
                continue

            ext_code = get_cell(row, "external_code")
            code = get_cell(row, "code")
            sku = get_cell(row, "sku")
            barcode = get_cell(row, "barcode")
            uom = get_cell(row, "uom")

            if not any((name, sku, ext_code, code, barcode)):
                continue

            if is_group_or_account_row(name, sku, ext_code, barcode):
                skipped_groups += 1
                continue

            qty_raw = _read_ending_metric(row, col_map, "qty") if "qty" in col_map else None
            sum_raw = _read_ending_metric(row, col_map, "sum_rub") if "sum_rub" in col_map else None
            unit_raw = parse_decimal(get_cell(row, "unit_cost"))

            # Skip section/group header rows inside 1C OSV that have a name but no numeric metrics at all;
            # keep items whose ending balance is blank (zero in 1C) when opening/turnover numbers exist.
            if qty_raw is None and sum_raw is None and unit_raw is None:
                if _row_has_prior_activity(row, activity_cols):
                    qty_raw = ZERO
                    sum_raw = ZERO
                else:
                    continue

            qty = q_qty(qty_raw if qty_raw is not None else ZERO)
            has_explicit_sum = sum_raw is not None
            if sum_raw is not None:
                sum_rub = q_rub(sum_raw)
            elif unit_raw is not None:
                sum_rub = q_rub(qty * unit_raw)
                has_explicit_sum = True
            else:
                sum_rub = ZERO

            if unit_raw is not None:
                unit_cost = q_rub(unit_raw)
            elif qty != ZERO and has_explicit_sum:
                unit_cost = q_rub(sum_rub / qty)
            else:
                unit_cost = ZERO

            raw_entries.append(
                (
                    _leading_indent(raw_name),
                    StockItem(
                        source=source,
                        row_num=idx + 1,
                        external_code=ext_code,
                        code=code,
                        sku=sku,
                        barcode=barcode,
                        name=name,
                        uom=uom,
                        qty=qty,
                        sum_rub=sum_rub,
                        unit_cost=unit_cost,
                        has_explicit_sum=has_explicit_sum,
                    ),
                )
            )

    # Filter out indented parent folder subtotal rows (e.g. folder at indent 0 followed by items at indent > 0)
    filtered_items: list[StockItem] = []
    for i, (indent, item) in enumerate(raw_entries):
        if i + 1 < len(raw_entries):
            next_indent = raw_entries[i + 1][0]
            if next_indent > indent and not (item.sku or item.external_code or item.barcode):
                skipped_groups += 1
                continue
        filtered_items.append(item)

    items, merged_rows = aggregate_multi_warehouse_items(filtered_items)

    meta = {
        "file": path.as_posix(),
        "format": fmt_info,
        "header_row_1based": data_start,
        "columns_detected": col_map,
        "rows_loaded": len(items),
        "summary_rows_skipped": skipped_summary,
        "group_rows_skipped": skipped_groups,
        "multi_warehouse_rows_aggregated": merged_rows,
    }
    return items, meta


def detect_catalog_duplicates(items: list[StockItem], source_label: str) -> list[Finding]:
    findings: list[Finding] = []
    by_sku: dict[str, list[StockItem]] = {}
    by_barcode: dict[str, list[StockItem]] = {}
    for item in items:
        if item.norm_sku:
            by_sku.setdefault(item.norm_sku, []).append(item)
        if item.norm_barcode:
            by_barcode.setdefault(item.norm_barcode, []).append(item)

    for norm_sku, group in sorted(by_sku.items()):
        if len(group) > 1:
            rows_str = ", ".join(str(it.row_num) for it in group)
            names_str = "; ".join(it.name or it.display_key for it in group[:4])
            findings.append(
                Finding(
                    rule_id="STK005",
                    severity="medium",
                    title=f"Дубль артикула в {source_label}: {group[0].sku}",
                    sku=group[0].sku,
                    name=names_str,
                    details=(
                        f"В каталоге {source_label} найдено {len(group)} позиций с одинаковым "
                        f"артикулом '{group[0].sku}' (строки: {rows_str}). Это вызывает коллизии синхронизации."
                    ),
                    recommendation="Объедините дубли карточек номенклатуры или назначьте уникальные артикулы.",
                    extra={"collision_type": "duplicate_sku", "source": source_label, "rows": [it.row_num for it in group]},
                )
            )

    for norm_bc, group in sorted(by_barcode.items()):
        if len(group) > 1:
            # Avoid duplicate alert if exact same row group already alerted on SKU
            skus = {it.norm_sku for it in group if it.norm_sku}
            if len(skus) == 1 and len(by_sku.get(next(iter(skus)), [])) == len(group):
                continue
            rows_str = ", ".join(str(it.row_num) for it in group)
            names_str = "; ".join(it.name or it.display_key for it in group[:4])
            findings.append(
                Finding(
                    rule_id="STK005",
                    severity="medium",
                    title=f"Дубль штрихкода в {source_label}: {norm_bc}",
                    sku=group[0].sku or norm_bc,
                    name=names_str,
                    details=(
                        f"В каталоге {source_label} найдено {len(group)} позиций с одинаковым "
                        f"штрихкодом '{norm_bc}' (строки: {rows_str})."
                    ),
                    recommendation="Проверьте штрихкоды (EAN-13/GTIN) и устраните дубли перед обменом.",
                    extra={"collision_type": "duplicate_barcode", "source": source_label, "rows": [it.row_num for it in group]},
                )
            )
    for item in items:
        if item.barcode and is_scientific_corrupted_barcode(item.barcode):
            findings.append(
                Finding(
                    rule_id="STK005",
                    severity="medium",
                    title=f"Поврежденный штрихкод в научной нотации ({source_label}): {item.display_key}",
                    sku=item.sku or item.display_key,
                    name=item.name,
                    details=(
                        f"В {source_label} (строка {item.row_num}) штрихкод '{item.barcode}' сохранен в научной "
                        "нотации Excel с потерей точности EAN-13. Позиция исключена из сопоставления по штрихкоду."
                    ),
                    recommendation="Выгрузите штрихкоды в текстовом формате (без экспоненциальной записи Excel) и повторите сверку.",
                    extra={"collision_type": "corrupted_barcode", "source": source_label, "raw_barcode": item.barcode, "row": item.row_num},
                )
            )
    return findings


def match_items(
    ms_items: list[StockItem],
    onec_items: list[StockItem],
) -> tuple[list[MatchedRecord], list[StockItem], list[StockItem]]:
    """Deterministic waterfall matching: external_code -> barcode -> sku -> name."""
    matched: list[MatchedRecord] = []
    used_ms: set[int] = set()
    used_onec: set[int] = set()

    stages: list[tuple[str, Any]] = [
        ("external_code", lambda it: it.norm_ext),
        ("barcode", lambda it: it.norm_barcode),
        ("sku", lambda it: it.norm_sku),
        ("name", lambda it: it.norm_name),
    ]

    for method, key_fn in stages:
        onec_index: dict[str, list[int]] = {}
        for j, o_item in enumerate(onec_items):
            if j in used_onec:
                continue
            k = key_fn(o_item)
            if k:
                onec_index.setdefault(k, []).append(j)

        for i, m_item in enumerate(ms_items):
            if i in used_ms:
                continue
            k = key_fn(m_item)
            if not k or k not in onec_index:
                continue
            candidates = [j for j in onec_index[k] if j not in used_onec]
            if not candidates:
                continue
            j = candidates[0]
            o_item = onec_items[j]
            used_ms.add(i)
            used_onec.add(j)
            matched.append(
                MatchedRecord(
                    match_method=method,
                    match_key=k,
                    ms=m_item,
                    onec=o_item,
                    delta_qty=q_qty(m_item.qty - o_item.qty),
                    delta_rub=q_rub(m_item.sum_rub - o_item.sum_rub),
                )
            )

    orphans_ms = [it for i, it in enumerate(ms_items) if i not in used_ms]
    orphans_onec = [it for j, it in enumerate(onec_items) if j not in used_onec]
    return matched, orphans_ms, orphans_onec


def _article_prefix(sku: str) -> str:
    raw = sku.strip().upper().replace("Ё", "Е")
    if not raw:
        return ""
    for sep in ("-", "_", "/", "."):
        if sep in raw:
            prefix = raw.rsplit(sep, 1)[0]
            if len(prefix) >= 3:
                return prefix
    norm = normalize_sku(raw)
    return norm[:-2] if len(norm) >= 6 else ""


def _common_prefix_len(a: str, b: str) -> int:
    n = min(len(a), len(b))
    i = 0
    while i < n and a[i] == b[i]:
        i += 1
    return i


def _name_tokens(name: str) -> set[str]:
    norm = normalize_name(name)
    return {tok for tok in norm.split() if len(tok) >= 3}


def _effective_unit_cost(rec: MatchedRecord) -> Decimal:
    for item in (rec.onec, rec.ms):
        if item.unit_cost > ZERO:
            return item.unit_cost
        if item.qty > ZERO and item.sum_rub > ZERO:
            return q_rub(item.sum_rub / item.qty)
    return ZERO


def _swap_similarity_score(a: MatchedRecord, b: MatchedRecord) -> tuple[int, list[str], Decimal]:
    reasons: list[str] = []
    score = 0
    has_lexical_match = False

    sku_a = a.ms.sku or a.onec.sku
    sku_b = b.ms.sku or b.onec.sku
    pref_a = _article_prefix(sku_a)
    pref_b = _article_prefix(sku_b)
    norm_a = normalize_sku(sku_a)
    norm_b = normalize_sku(sku_b)
    if pref_a and pref_b and pref_a == pref_b:
        score += 3
        has_lexical_match = True
        reasons.append(f"общий префикс артикула '{pref_a}'")
    elif norm_a and norm_b:
        cpl = _common_prefix_len(norm_a, norm_b)
        min_len = min(len(norm_a), len(norm_b))
        if cpl >= 4 and min_len > 0 and Decimal(cpl) / Decimal(min_len) >= Decimal("0.5"):
            score += 2
            has_lexical_match = True
            reasons.append(f"общий префикс артикула '{norm_a[:cpl]}'")

    toks_a = _name_tokens(a.ms.name or a.onec.name)
    toks_b = _name_tokens(b.ms.name or b.onec.name)
    shared: set[str] = set()
    if toks_a and toks_b:
        shared = toks_a & toks_b
        union = toks_a | toks_b
        if len(shared) >= 2 or (len(shared) >= 1 and Decimal(len(shared)) / Decimal(len(union)) >= Decimal("0.3")):
            score += 2
            has_lexical_match = True
            reasons.append(f"общая основа наименования ({', '.join(sorted(shared)[:3])})")

    price_a = _effective_unit_cost(a)
    price_b = _effective_unit_cost(b)
    price_diff_pct = Decimal("999")
    if price_a > ZERO and price_b > ZERO:
        hi = max(price_a, price_b)
        price_diff_pct = (abs(price_a - price_b) / hi).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)
        if price_diff_pct <= SWAP_PRICE_BAND_RATIO and has_lexical_match:
            score += 1
            pct_str = fmt_dec(price_diff_pct * Decimal("100"), 1)
            reasons.append(f"близкая себестоимость (разница {pct_str}%)")

    if not has_lexical_match:
        return 0, [], price_diff_pct

    return score, reasons, price_diff_pct


def _is_pack_uom(uom: str) -> bool:
    norm = normalize_uom(uom)
    if not norm:
        return False
    if norm in PACK_UOM_KEYWORDS:
        return True
    first_tok = norm.split()[0]
    return first_tok in PACK_UOM_KEYWORDS


def _is_piece_uom(uom: str) -> bool:
    norm = normalize_uom(uom)
    if not norm:
        return False
    if norm in PIECE_UOM_KEYWORDS:
        return True
    first_tok = norm.split()[0]
    return first_tok in PIECE_UOM_KEYWORDS


def detect_pack_multiplier(rec: MatchedRecord) -> int | None:
    """Detect STK004: integer ratio 2..100 in qty while total ruble valuation matches within 5% and UOMs reflect pack vs piece."""
    if rec.ms.qty <= ZERO or rec.onec.qty <= ZERO or rec.ms.qty == rec.onec.qty:
        return None
    hi_qty = max(rec.ms.qty, rec.onec.qty)
    lo_qty = min(rec.ms.qty, rec.onec.qty)
    if lo_qty <= ZERO:
        return None
    ratio = hi_qty / lo_qty
    if ratio != ratio.to_integral_value():
        return None
    mult = int(ratio)
    if not (2 <= mult <= 100):
        return None

    if rec.ms.sum_rub <= ZERO or rec.onec.sum_rub <= ZERO:
        return None
    hi_sum = max(rec.ms.sum_rub, rec.onec.sum_rub)
    if abs(rec.ms.sum_rub - rec.onec.sum_rub) > hi_sum * PACK_SUM_TOLERANCE_RATIO:
        return None

    uom_ms = normalize_uom(rec.ms.uom)
    uom_1c = normalize_uom(rec.onec.uom)
    hi_uom = uom_ms if rec.ms.qty >= rec.onec.qty else uom_1c
    lo_uom = uom_1c if rec.ms.qty >= rec.onec.qty else uom_ms

    # Require actual pack vs piece UOM mismatch (e.g. уп/кор/компл vs шт)
    if uom_ms and uom_1c and uom_ms == uom_1c:
        return None
    if not _is_pack_uom(lo_uom):
        return None
    if hi_uom and not (_is_piece_uom(hi_uom) or not _is_pack_uom(hi_uom)):
        return None

    return mult


def reconcile_stocks(
    ms_path: Path,
    onec_path: Path,
    tolerance_qty: Decimal = ZERO,
    tolerance_rub: Decimal = Decimal("1.00"),
) -> dict[str, Any]:
    ms_items, ms_meta = load_stock_items(ms_path, "МойСклад")
    onec_items, onec_meta = load_stock_items(onec_path, "1С")

    findings: list[Finding] = []
    # Duplicate SKU / Barcode collisions within each catalog (STK005)
    findings.extend(detect_catalog_duplicates(ms_items, "МойСклад"))
    findings.extend(detect_catalog_duplicates(onec_items, "1С"))

    matched, orphans_ms, orphans_onec = match_items(ms_items, onec_items)

    # STK001: Negative stock quantity OR negative accounting valuation (sum < 0 with qty >= 0)
    def check_negative(item: StockItem, paired_other: StockItem | None = None) -> list[str]:
        triggered: list[str] = []
        src_label = item.source
        if item.qty < ZERO:
            triggered.append("STK001")
            findings.append(
                Finding(
                    rule_id="STK001",
                    severity="critical",
                    title=f"Отрицательный остаток в {src_label}: {item.display_key}",
                    sku=item.sku or item.display_key,
                    name=item.name,
                    ms_qty=item.qty if src_label == "МойСклад" else (paired_other.qty if paired_other else None),
                    onec_qty=item.qty if src_label == "1С" else (paired_other.qty if paired_other else None),
                    ms_sum_rub=item.sum_rub if src_label == "МойСклад" else (paired_other.sum_rub if paired_other else None),
                    onec_sum_rub=item.sum_rub if src_label == "1С" else (paired_other.sum_rub if paired_other else None),
                    details=(
                        f"В {src_label} зафиксировано отрицательное количество {fmt_qty(item.qty)} "
                        f"(сумма {fmt_dec(item.sum_rub, 2)} руб., строка {item.row_num})."
                    ),
                    recommendation="Проверьте хронологию приходов/расходов и проведите восстановление последовательности документов.",
                    extra={"issue_type": "negative_qty", "source": src_label, "row": item.row_num},
                )
            )
        elif item.sum_rub < ZERO and item.qty >= ZERO:
            triggered.append("STK001")
            findings.append(
                Finding(
                    rule_id="STK001",
                    severity="critical",
                    title=f"Отрицательная стоимостная оценка в {src_label}: {item.display_key}",
                    sku=item.sku or item.display_key,
                    name=item.name,
                    ms_qty=item.qty if src_label == "МойСклад" else (paired_other.qty if paired_other else None),
                    onec_qty=item.qty if src_label == "1С" else (paired_other.qty if paired_other else None),
                    ms_sum_rub=item.sum_rub if src_label == "МойСклад" else (paired_other.sum_rub if paired_other else None),
                    onec_sum_rub=item.sum_rub if src_label == "1С" else (paired_other.sum_rub if paired_other else None),
                    details=(
                        f"В {src_label} при неотрицательном остатке {fmt_qty(item.qty)} зафиксирована "
                        f"отрицательная себестоимость {fmt_dec(item.sum_rub, 2)} руб. (строка {item.row_num}). "
                        "Типичный сбой партионного учета / списания себестоимости в ОСВ 41."
                    ),
                    recommendation="Перепроведите документы закрытия месяца и расчет себестоимости партий по счету 41.",
                    extra={"issue_type": "negative_valuation", "source": src_label, "row": item.row_num},
                )
            )
        return triggered

    for rec in matched:
        codes_ms = check_negative(rec.ms, rec.onec)
        codes_1c = check_negative(rec.onec, rec.ms)
        for code in set(codes_ms + codes_1c):
            rec.rule_codes.append(code)

    for item in orphans_ms:
        check_negative(item)
    for item in orphans_onec:
        check_negative(item)

    # STK004: Unit-of-measure pack multiplier mismatch
    pack_matched_indices: set[int] = set()
    for idx, rec in enumerate(matched):
        mult = detect_pack_multiplier(rec)
        if mult is not None:
            pack_matched_indices.add(idx)
            rec.rule_codes.append("STK004")
            uom_ms = rec.ms.uom or "ед."
            uom_1c = rec.onec.uom or "ед."
            findings.append(
                Finding(
                    rule_id="STK004",
                    severity="high",
                    title=f"Несовпадение кратности упаковки (x{mult}): {rec.ms.display_key}",
                    sku=rec.ms.sku or rec.onec.sku or rec.ms.display_key,
                    name=rec.ms.name or rec.onec.name,
                    ms_qty=rec.ms.qty,
                    onec_qty=rec.onec.qty,
                    delta_qty=rec.delta_qty,
                    ms_sum_rub=rec.ms.sum_rub,
                    onec_sum_rub=rec.onec.sum_rub,
                    delta_rub=rec.delta_rub,
                    details=(
                        f"Количество отличается ровно в {mult} раз "
                        f"(МойСклад: {fmt_qty(rec.ms.qty)} {uom_ms}, 1С: {fmt_qty(rec.onec.qty)} {uom_1c}), "
                        f"при этом суммовая оценка совпадает в пределах 5% "
                        f"({fmt_dec(rec.ms.sum_rub, 2)} vs {fmt_dec(rec.onec.sum_rub, 2)} руб.)."
                    ),
                    recommendation="Приведите базовую единицу измерения и коэффициент упаковки (шт / уп / кор) к единому стандарту в МойСклад и 1С.",
                    extra={"multiplier": mult, "uom_ms": uom_ms, "uom_1c": uom_1c},
                )
            )

    # STK003: Pairwise cross-SKU swap ("пересорт -N / +N")
    shortage_indices: list[int] = []
    surplus_indices: list[int] = []
    for idx, rec in enumerate(matched):
        if idx in pack_matched_indices:
            continue
        if abs(rec.delta_qty) > tolerance_qty:
            if rec.delta_qty < ZERO:
                shortage_indices.append(idx)
            elif rec.delta_qty > ZERO:
                surplus_indices.append(idx)

    candidate_pairs: list[tuple[int, Decimal, int, int, list[str]]] = []
    for s_idx in shortage_indices:
        s_rec = matched[s_idx]
        for p_idx in surplus_indices:
            p_rec = matched[p_idx]
            if abs(s_rec.delta_qty) != abs(p_rec.delta_qty):
                continue
            score, reasons, price_diff = _swap_similarity_score(s_rec, p_rec)
            if score > 0:
                candidate_pairs.append((score, price_diff, s_idx, p_idx, reasons))

    # Deterministic greedy pairing: highest similarity score, lowest price diff, lowest indices
    candidate_pairs.sort(key=lambda item: (-item[0], item[1], item[2], item[3]))
    swapped_indices: set[int] = set()
    swap_pairs: list[dict[str, Any]] = []
    for score, _price_diff, s_idx, p_idx, reasons in candidate_pairs:
        if s_idx in swapped_indices or p_idx in swapped_indices:
            continue
        swapped_indices.add(s_idx)
        swapped_indices.add(p_idx)
        s_rec = matched[s_idx]
        p_rec = matched[p_idx]
        s_rec.rule_codes.append("STK003")
        p_rec.rule_codes.append("STK003")
        swap_qty = abs(s_rec.delta_qty)
        s_key = s_rec.ms.sku or s_rec.onec.sku or s_rec.ms.display_key
        p_key = p_rec.ms.sku or p_rec.onec.sku or p_rec.ms.display_key
        net_rub = q_rub(s_rec.delta_rub + p_rec.delta_rub)
        pair_info = {
            "shortage_sku": s_key,
            "shortage_name": s_rec.ms.name or s_rec.onec.name,
            "surplus_sku": p_key,
            "surplus_name": p_rec.ms.name or p_rec.onec.name,
            "swap_qty": fmt_qty(swap_qty),
            "net_rub_diff": fmt_dec(net_rub, 2),
            "reasons": reasons,
        }
        swap_pairs.append(pair_info)
        findings.append(
            Finding(
                rule_id="STK003",
                severity="high",
                title=f"Пересорт (-{fmt_qty(swap_qty)} / +{fmt_qty(swap_qty)}): {s_key} <-> {p_key}",
                sku=f"{s_key} / {p_key}",
                name=f"{pair_info['shortage_name']} <-> {pair_info['surplus_name']}",
                delta_qty=ZERO,
                delta_rub=net_rub,
                details=(
                    f"Обнаружен парный пересорт на {fmt_qty(swap_qty)} ед.: "
                    f"недостача в МойСклад по '{s_key}' ({fmt_qty(s_rec.delta_qty)}) "
                    f"и зеркальный излишек по '{p_key}' (+{fmt_qty(p_rec.delta_qty)}). "
                    f"Основание связи: {', '.join(reasons)}. Нетто-разница по сумме: {fmt_dec(net_rub, 2)} руб."
                ),
                recommendation="Оформите зачет пересортицы (списание и оприходование) после физической проверки обеих позиций на складе.",
                extra=pair_info,
            )
        )

    # STK002: Quantity or ruble valuation discrepancy exceeding tolerances
    for idx, rec in enumerate(matched):
        if idx in pack_matched_indices or idx in swapped_indices:
            continue
        qty_exceeds = abs(rec.delta_qty) > tolerance_qty
        rub_exceeds = abs(rec.delta_rub) > tolerance_rub
        if qty_exceeds or rub_exceeds:
            rec.rule_codes.append("STK002")
            parts: list[str] = []
            if qty_exceeds:
                parts.append(
                    f"количество: МойСклад {fmt_qty(rec.ms.qty)} vs 1С {fmt_qty(rec.onec.qty)} "
                    f"(дельта {fmt_qty(rec.delta_qty)}, допуск {fmt_qty(tolerance_qty)})"
                )
            if rub_exceeds:
                parts.append(
                    f"сумма: МойСклад {fmt_dec(rec.ms.sum_rub, 2)} vs 1С {fmt_dec(rec.onec.sum_rub, 2)} руб. "
                    f"(дельта {fmt_dec(rec.delta_rub, 2)} руб., допуск {fmt_dec(tolerance_rub, 2)} руб.)"
                )
            findings.append(
                Finding(
                    rule_id="STK002",
                    severity="high",
                    title=f"Расхождение остатков/оценки: {rec.ms.display_key}",
                    sku=rec.ms.sku or rec.onec.sku or rec.ms.display_key,
                    name=rec.ms.name or rec.onec.name,
                    ms_qty=rec.ms.qty,
                    onec_qty=rec.onec.qty,
                    delta_qty=rec.delta_qty,
                    ms_sum_rub=rec.ms.sum_rub,
                    onec_sum_rub=rec.onec.sum_rub,
                    delta_rub=rec.delta_rub,
                    details="; ".join(parts) + ".",
                    recommendation=(
                        "Проведите выборочную инвентаризацию и проверьте непроведенные отгрузки, возвраты или корректировки себестоимости."
                    ),
                    extra={"match_method": rec.match_method},
                )
            )

    # STK005: Orphan SKUs with non-zero stock or valuation
    orphan_records: list[dict[str, Any]] = []
    for item in orphans_ms:
        is_nonzero = item.qty != ZERO or item.sum_rub != ZERO
        orphan_records.append(
            {
                "source": "МойСклад",
                "sku": item.sku or item.display_key,
                "name": item.name,
                "uom": item.uom,
                "qty": fmt_qty(item.qty),
                "sum_rub": fmt_dec(item.sum_rub, 2),
                "nonzero": is_nonzero,
            }
        )
        if is_nonzero:
            findings.append(
                Finding(
                    rule_id="STK005",
                    severity="medium",
                    title=f"Позиция только в МойСклад (нет в 1С): {item.display_key}",
                    sku=item.sku or item.display_key,
                    name=item.name,
                    ms_qty=item.qty,
                    onec_qty=ZERO,
                    delta_qty=item.qty,
                    ms_sum_rub=item.sum_rub,
                    onec_sum_rub=ZERO,
                    delta_rub=item.sum_rub,
                    details=(
                        f"Позиция с ненулевым остатком ({fmt_qty(item.qty)}, {fmt_dec(item.sum_rub, 2)} руб.) "
                        "присутствует в МойСклад, но не сопоставлена с 1С."
                    ),
                    recommendation="Проверьте внешний код / артикул и настройте сопоставление номенклатуры в модуле обмена 1С.",
                    extra={"orphan_source": "МойСклад", "row": item.row_num},
                )
            )

    for item in orphans_onec:
        is_nonzero = item.qty != ZERO or item.sum_rub != ZERO
        orphan_records.append(
            {
                "source": "1С",
                "sku": item.sku or item.display_key,
                "name": item.name,
                "uom": item.uom,
                "qty": fmt_qty(item.qty),
                "sum_rub": fmt_dec(item.sum_rub, 2),
                "nonzero": is_nonzero,
            }
        )
        if is_nonzero:
            findings.append(
                Finding(
                    rule_id="STK005",
                    severity="medium",
                    title=f"Позиция только в 1С (нет в МойСклад): {item.display_key}",
                    sku=item.sku or item.display_key,
                    name=item.name,
                    ms_qty=ZERO,
                    onec_qty=item.qty,
                    delta_qty=-item.qty,
                    ms_sum_rub=ZERO,
                    onec_sum_rub=item.sum_rub,
                    delta_rub=-item.sum_rub,
                    details=(
                        f"Позиция с ненулевым остатком ({fmt_qty(item.qty)}, {fmt_dec(item.sum_rub, 2)} руб.) "
                        "присутствует в 1С, но не найдена в МойСклад."
                    ),
                    recommendation="Проверьте архивные карточки и выгрузку номенклатуры в МойСклад.",
                    extra={"orphan_source": "1С", "row": item.row_num},
                )
            )

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.rule_id, f.sku, f.title))

    total_qty_ms = q_qty(sum((it.qty for it in ms_items), ZERO))
    total_qty_1c = q_qty(sum((it.qty for it in onec_items), ZERO))
    total_sum_ms = q_rub(sum((it.sum_rub for it in ms_items), ZERO))
    total_sum_1c = q_rub(sum((it.sum_rub for it in onec_items), ZERO))

    exact_matches = sum(
        1 for rec in matched if abs(rec.delta_qty) <= tolerance_qty and abs(rec.delta_rub) <= tolerance_rub and not rec.rule_codes
    )
    severity_counts = {sev: sum(1 for f in findings if f.severity == sev) for sev in ("critical", "high", "medium", "low")}
    rule_counts: dict[str, int] = {}
    for f in findings:
        rule_counts[f.rule_id] = rule_counts.get(f.rule_id, 0) + 1

    match_method_counts: dict[str, int] = {}
    for rec in matched:
        match_method_counts[rec.match_method] = match_method_counts.get(rec.match_method, 0) + 1

    matched_rows_out: list[dict[str, Any]] = []
    for rec in matched:
        matched_rows_out.append(
            {
                "match_method": rec.match_method,
                "sku": rec.ms.sku or rec.onec.sku or rec.ms.display_key,
                "name": rec.ms.name or rec.onec.name,
                "uom_ms": rec.ms.uom,
                "uom_1c": rec.onec.uom,
                "ms_qty": fmt_qty(rec.ms.qty),
                "onec_qty": fmt_qty(rec.onec.qty),
                "delta_qty": fmt_qty(rec.delta_qty),
                "ms_sum_rub": fmt_dec(rec.ms.sum_rub, 2),
                "onec_sum_rub": fmt_dec(rec.onec.sum_rub, 2),
                "delta_rub": fmt_dec(rec.delta_rub, 2),
                "rule_codes": sorted(set(rec.rule_codes)),
            }
        )

    return {
        "meta": {
            "moysklad": ms_meta,
            "onec": onec_meta,
            "tolerances": {
                "tolerance_qty": fmt_qty(tolerance_qty),
                "tolerance_rub": fmt_dec(tolerance_rub, 2),
            },
        },
        "summary": {
            "ms_sku_count": len(ms_items),
            "onec_sku_count": len(onec_items),
            "matched_count": len(matched),
            "exact_match_count": exact_matches,
            "discrepancy_count": len(matched) - exact_matches,
            "orphan_ms_count": len(orphans_ms),
            "orphan_onec_count": len(orphans_onec),
            "swap_pairs_count": len(swap_pairs),
            "total_qty_ms": fmt_qty(total_qty_ms),
            "total_qty_1c": fmt_qty(total_qty_1c),
            "total_qty_delta": fmt_qty(total_qty_ms - total_qty_1c),
            "total_sum_ms_rub": fmt_dec(total_sum_ms, 2),
            "total_sum_1c_rub": fmt_dec(total_sum_1c, 2),
            "total_sum_delta_rub": fmt_dec(total_sum_ms - total_sum_1c, 2),
            "match_methods": match_method_counts,
            "findings_total": len(findings),
            "findings_by_severity": severity_counts,
            "findings_by_rule": rule_counts,
        },
        "findings": [f.to_dict() for f in findings],
        "swap_pairs": swap_pairs,
        "matched_items": matched_rows_out,
        "orphan_items": orphan_records,
    }


def write_markdown_report(report: dict[str, Any], out_path: Path) -> None:
    s = report["summary"]
    tol = report["meta"]["tolerances"]
    lines: list[str] = [
        "# Отчет сверки остатков МойСклад и 1С (ОСВ 41)",
        "",
        "## Сводка KPI",
        "",
        "| Показатель | Значение |",
        "| --- | --- |",
        f"| Позиций в МойСклад | {s['ms_sku_count']} |",
        f"| Позиций в 1С | {s['onec_sku_count']} |",
        f"| Сопоставлено позиций | {s['matched_count']} (без расхождений: {s['exact_match_count']}) |",
        f"| Позиций с расхождениями | {s['discrepancy_count']} |",
        f"| Несопоставленных (сирот) | МойСклад: {s['orphan_ms_count']}, 1С: {s['orphan_onec_count']} |",
        f"| Пар пересорта (`STK003`) | {s['swap_pairs_count']} |",
        f"| Итого количество (МойСклад / 1С / дельта) | {s['total_qty_ms']} / {s['total_qty_1c']} / {s['total_qty_delta']} |",
        f"| Итого оценка, руб. (МойСклад / 1С / дельта) | {s['total_sum_ms_rub']} / {s['total_sum_1c_rub']} / {s['total_sum_delta_rub']} |",
        f"| Допуски | кол-во: {tol['tolerance_qty']}, сумма: {tol['tolerance_rub']} руб. |",
        f"| Находки (critical / high / medium) | {s['findings_by_severity']['critical']} / {s['findings_by_severity']['high']} / {s['findings_by_severity']['medium']} |",
        "",
    ]

    if report["swap_pairs"]:
        lines.extend(
            [
                "## Обнаруженные пары пересорта (`STK003`)",
                "",
                "| Недостача (МойСклад < 1С) | Излишек (МойСклад > 1С) | Кол-во | Нетто-разница, руб. | Основание |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for pair in report["swap_pairs"]:
            reasons = ", ".join(pair["reasons"])
            lines.append(
                f"| {pair['shortage_sku']} ({pair['shortage_name']}) "
                f"| {pair['surplus_sku']} ({pair['surplus_name']}) "
                f"| {pair['swap_qty']} | {pair['net_rub_diff']} | {reasons} |"
            )
        lines.append("")

    lines.append("## Детальный список находок")
    lines.append("")
    if not report["findings"]:
        lines.append("Расхождений и аномалий не обнаружено. Остатки и стоимостная оценка сходятся в пределах допусков.")
        lines.append("")
    else:
        for idx, f in enumerate(report["findings"], start=1):
            lines.append(f"### {idx}. [{f['severity'].upper()}] {f['rule_id']}: {f['title']}")
            lines.append(f"- **Позиция:** `{f['sku']}` ({f['name']})")
            lines.append(f"- **Суть:** {f['details']}")
            lines.append(f"- **Рекомендация:** {f['recommendation']}")
            lines.append("")

    out_path.write_text("\n".join(lines), encoding="utf-8")


def write_adjustment_csv(report: dict[str, Any], out_path: Path) -> None:
    """Write ready inventory adjustment sheet with CSV Formula Injection protection."""
    fieldnames = [
        "status",
        "rule_codes",
        "match_method",
        "sku",
        "name",
        "uom_ms",
        "uom_1c",
        "ms_qty",
        "onec_qty",
        "delta_qty",
        "ms_sum_rub",
        "onec_sum_rub",
        "delta_rub",
        "action_hint",
    ]
    with out_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, delimiter=";")
        writer.writeheader()

        for row in report["matched_items"]:
            codes = row["rule_codes"]
            status = "discrepancy" if codes else "ok"
            if "STK001" in codes:
                hint = "Проверить отрицательный остаток/себестоимость"
            elif "STK004" in codes:
                hint = "Исправить коэффициент упаковки (шт/уп)"
            elif "STK003" in codes:
                hint = "Провести зачет пересортицы"
            elif "STK002" in codes:
                hint = "Провести инвентаризацию и корректировку остатка"
            else:
                hint = "Расхождений нет"

            writer.writerow(
                {
                    "status": sanitize_csv_cell(status),
                    "rule_codes": sanitize_csv_cell(";".join(codes)),
                    "match_method": sanitize_csv_cell(row["match_method"]),
                    "sku": sanitize_csv_cell(row["sku"]),
                    "name": sanitize_csv_cell(row["name"]),
                    "uom_ms": sanitize_csv_cell(row["uom_ms"]),
                    "uom_1c": sanitize_csv_cell(row["uom_1c"]),
                    "ms_qty": sanitize_csv_cell(row["ms_qty"], allow_signed_number=True),
                    "onec_qty": sanitize_csv_cell(row["onec_qty"], allow_signed_number=True),
                    "delta_qty": sanitize_csv_cell(row["delta_qty"], allow_signed_number=True),
                    "ms_sum_rub": sanitize_csv_cell(row["ms_sum_rub"], allow_signed_number=True),
                    "onec_sum_rub": sanitize_csv_cell(row["onec_sum_rub"], allow_signed_number=True),
                    "delta_rub": sanitize_csv_cell(row["delta_rub"], allow_signed_number=True),
                    "action_hint": sanitize_csv_cell(hint),
                }
            )

        for orph in report["orphan_items"]:
            if not orph["nonzero"]:
                continue
            is_ms = orph["source"] == "МойСклад"
            qty_val = Decimal(orph["qty"])
            sum_val = Decimal(orph["sum_rub"])
            writer.writerow(
                {
                    "status": "orphan_moysklad" if is_ms else "orphan_1c",
                    "rule_codes": "STK005",
                    "match_method": "unmatched",
                    "sku": sanitize_csv_cell(orph["sku"]),
                    "name": sanitize_csv_cell(orph["name"]),
                    "uom_ms": sanitize_csv_cell(orph["uom"] if is_ms else ""),
                    "uom_1c": sanitize_csv_cell("" if is_ms else orph["uom"]),
                    "ms_qty": sanitize_csv_cell(fmt_qty(qty_val) if is_ms else "0", allow_signed_number=True),
                    "onec_qty": sanitize_csv_cell("0" if is_ms else fmt_qty(qty_val), allow_signed_number=True),
                    "delta_qty": sanitize_csv_cell(fmt_qty(qty_val if is_ms else -qty_val), allow_signed_number=True),
                    "ms_sum_rub": sanitize_csv_cell(fmt_dec(sum_val, 2) if is_ms else "0.00", allow_signed_number=True),
                    "onec_sum_rub": sanitize_csv_cell("0.00" if is_ms else fmt_dec(sum_val, 2), allow_signed_number=True),
                    "delta_rub": sanitize_csv_cell(fmt_dec(sum_val if is_ms else -sum_val, 2), allow_signed_number=True),
                    "action_hint": sanitize_csv_cell(
                        "Настроить сопоставление номенклатуры в обмене 1С / МойСклад"
                    ),
                }
            )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Детерминированная сверка складских остатков и себестоимости МойСклад vs 1С (ОСВ 41)."
    )
    parser.add_argument("--moysklad", required=True, help="Путь к выгрузке остатков МойСклад (.csv/.tsv/.xlsx)")
    parser.add_argument("--onec", required=True, help="Путь к выгрузке остатков / ОСВ 41 из 1С (.csv/.tsv/.xlsx)")
    parser.add_argument(
        "--tolerance-qty",
        default="0",
        help="Допустимое отклонение по количеству (Decimal, по умолчанию 0)",
    )
    parser.add_argument(
        "--tolerance-rub",
        default="1.00",
        help="Допустимое отклонение по сумме в рублях (Decimal, по умолчанию 1.00)",
    )
    parser.add_argument("--out-dir", default=".", help="Каталог для сохранения отчетов JSON/MD/CSV")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Возвращать код выхода 2 при наличии находок уровня critical или high",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        return 0 if code == 0 else 1

    tol_qty = parse_decimal(args.tolerance_qty)
    tol_rub = parse_decimal(args.tolerance_rub)
    if tol_qty is None or tol_qty < ZERO or tol_rub is None or tol_rub < ZERO:
        print("Error: --tolerance-qty and --tolerance-rub must be non-negative Decimal numbers.", file=sys.stderr)
        return 1

    ms_path = Path(args.moysklad)
    onec_path = Path(args.onec)
    out_dir = Path(args.out_dir)

    try:
        report = reconcile_stocks(ms_path, onec_path, tolerance_qty=tol_qty, tolerance_rub=tol_rub)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "stock_reconcile_audit.json"
    md_path = out_dir / "stock_reconcile_audit.md"
    csv_path = out_dir / "stock_reconcile_audit.csv"

    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    write_markdown_report(report, md_path)
    write_adjustment_csv(report, csv_path)

    sev = report["summary"]["findings_by_severity"]
    if args.strict and (sev["critical"] > 0 or sev["high"] > 0):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
