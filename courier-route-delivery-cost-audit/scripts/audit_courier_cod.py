#!/usr/bin/env python3
"""Deterministic audit of courier COD registries (CDEK, Boxberry, Russian Post) vs CRM orders.

Zero external dependencies: Python 3.10+ standard library only (including stdlib .xlsx reader).
All financial and margin calculations use decimal.Decimal with ROUND_HALF_UP.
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
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any

MONEY_QUANT = Decimal("0.01")
PCT_QUANT = Decimal("0.01")
COD_SHORTFALL_TOLERANCE = Decimal("1.00")
DEFAULT_MAX_DELIVERY_SHARE_PCT = Decimal("25.0")

SCIENTIFIC_NOTATION_RE = re.compile(
    r"^\s*[+-]?\d+(?:[.,]\d+)?[eE][+-]?\d+\s*$"
)
CELL_REF_RE = re.compile(r"^([A-Za-z]+)(\d+)$")
PURE_NEGATIVE_NUMBER_RE = re.compile(r"^-\d+(?:[.,]\d+)?$")

CARRIER_COLUMN_ALIASES: dict[str, tuple[str, ...]] = {
    "order_id": (
        "номер заказа",
        "заказ",
        "order_id",
        "order",
        "номер заказа клиента",
        "идентификатор заказа",
        "внешний номер",
        "id заказа",
    ),
    "tracking": (
        "трек-номер",
        "трек номер",
        "трек",
        "шпи",
        "рпо",
        "tracking_number",
        "tracking",
        "номер отправления",
        "номер накладной",
        "barcode",
    ),
    "carrier": (
        "служба доставки",
        "перевозчик",
        "курьерская служба",
        "сд",
        "carrier",
        "delivery_service",
        "provider",
    ),
    "city": (
        "город доставки",
        "город",
        "направление",
        "destination_city",
        "city",
        "регион",
    ),
    "status": (
        "статус доставки",
        "статус отправления",
        "статус сд",
        "статус",
        "carrier_status",
        "status",
    ),
    "expected_cod": (
        "наложенный платёж",
        "наложенный платеж",
        "сумма нп",
        "к получению",
        "ожидаемый нп",
        "expected_cod",
        "cod_amount",
        "cod",
    ),
    "payout": (
        "перечислено",
        "выплата",
        "сумма перечисления",
        "выплачено",
        "payout",
        "cod_payout",
        "transferred",
    ),
    "delivery_fee": (
        "тариф доставки",
        "стоимость доставки",
        "прямой тариф",
        "доставка",
        "delivery_fee",
        "forward_fee",
        "tariff",
    ),
    "return_fee": (
        "тариф возврата",
        "стоимость возврата",
        "возврат тариф",
        "возврат",
        "return_fee",
    ),
    "storage_fee": (
        "стоимость хранения",
        "хранение",
        "storage_fee",
    ),
    "cod_commission": (
        "комиссия за нп",
        "комиссия нп",
        "комиссия за приём дс",
        "комиссия за прием дс",
        "cod_commission",
        "commission",
        "cash_fee",
    ),
    "total_carrier_fees": (
        "итого удержания",
        "всего удержано",
        "удержания сд",
        "carrier_fees",
        "total_fees",
    ),
}

CRM_COLUMN_ALIASES: dict[str, tuple[str, ...]] = {
    "order_id": (
        "номер заказа",
        "заказ",
        "order_id",
        "order",
        "id заказа",
        "код заказа",
    ),
    "tracking": (
        "трек-номер",
        "трек номер",
        "трек",
        "шпи",
        "рпо",
        "tracking_number",
        "tracking",
    ),
    "crm_status": (
        "статус заказа",
        "статус crm",
        "статус",
        "crm_status",
        "status",
    ),
    "order_amount": (
        "сумма заказа",
        "сумма",
        "итого",
        "order_amount",
        "amount",
        "выручка",
        "цена",
    ),
    "purchase_price": (
        "закупочная цена",
        "закупочная стоимость",
        "цена закупки",
        "себестоимость товара",
        "себестоимость",
        "purchase_price",
        "cogs",
        "cost",
    ),
    "payment_method": (
        "способ оплаты",
        "тип оплаты",
        "оплата",
        "payment_method",
        "payment_type",
    ),
    "city": (
        "город доставки",
        "город",
        "city",
    ),
    "carrier": (
        "служба доставки",
        "перевозчик",
        "carrier",
    ),
}

CARRIER_PARTIAL_TOKENS = (
    "частичное вручение",
    "частичный выкуп",
    "частично вручен",
    "частично вручён",
    "частично доставлен",
    "частичн",
    "partial",
)

CARRIER_DELIVERED_TOKENS = (
    "вручен",
    "вручён",
    "доставлен",
    "выдан",
    "delivered",
    "issued",
    "completed",
)

CARRIER_RETURNED_TOKENS = (
    "возврат",
    "возвращен",
    "возвращён",
    "не востребован",
    "невостребован",
    "невыкуп",
    "отказ",
    "returned",
    "unclaimed",
    "refused",
    "undelivered",
    "return_to_sender",
)

CRM_COMPLETED_TOKENS = (
    "выполнен",
    "доставлен",
    "завершен",
    "завершён",
    "оплачен",
    "вручен",
    "вручён",
    "отгружен",
    "отправлен",
    "completed",
    "delivered",
    "paid",
    "shipped",
    "closed_won",
)

CRM_CANCELLED_TOKENS = (
    "отменен",
    "отменён",
    "возврат",
    "невыкуп",
    "отказ",
    "cancelled",
    "canceled",
    "returned",
    "refunded",
    "closed_lost",
)

RUSSIAN_POST_PATTERNS = (
    re.compile(r"(?<!\w)почт[аеуыо]?(?!\w)", re.IGNORECASE),
    re.compile(r"(?<!\w)russian\s+post(?!\w)", re.IGNORECASE),
    re.compile(r"(?<!\w)pochta(?!\w)", re.IGNORECASE),
    re.compile(r"(?<!\w)пр(?!\w)", re.IGNORECASE),
    re.compile(r"(?<!\w)ems(?!\w)", re.IGNORECASE),
)

UPU_S10_RE = re.compile(r"^[A-Za-z]{2}\d{9}[A-Za-z]{2}$")
S10_WEIGHTS = (8, 6, 4, 2, 3, 5, 9, 7)

SUMMARY_ROW_PREFIXES = (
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

COD_PAYMENT_TOKENS = ("наложен", "нп", "при получении", "cod", "cash", "наличн", "курьеру")
PREPAID_PAYMENT_TOKENS = ("предоплат", "онлайн", "online", "prepaid", "оплачен на сайте", "безнал")


@dataclass
class Finding:
    rule_id: str
    severity: str
    order_id: str
    tracking: str
    carrier: str
    city: str
    impact_rub: str
    message: str


def q_money(value: Decimal) -> Decimal:
    return value.quantize(MONEY_QUANT, rounding=ROUND_HALF_UP)


def q_pct(value: Decimal) -> Decimal:
    return value.quantize(PCT_QUANT, rounding=ROUND_HALF_UP)


def fmt_dec(value: Decimal) -> str:
    return f"{q_money(value):.2f}"


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize CSV Formula Injection (DDE / Excel formulas) while preserving clean negative numbers."""
    text = "" if value is None else str(value)
    if not text:
        return ""
    stripped = text.lstrip(" ")
    if text[0] in ("=", "+", "@", "\t", "\r"):
        return "'" + text
    if stripped and stripped[0] in ("=", "+", "@"):
        return "'" + text
    if text[0] == "-" or (stripped and stripped[0] == "-"):
        if not PURE_NEGATIVE_NUMBER_RE.match(text.strip()):
            return "'" + text
    return text


def parse_decimal(raw: Any, default: Decimal = Decimal("0.00")) -> Decimal:
    """Parse Russian or international numeric strings into Decimal(0.01)."""
    if raw is None:
        return q_money(default)
    text = str(raw).strip()
    if not text or text in ("-", "n/a", "N/A", "null", "None"):
        return q_money(default)

    negative = False
    if text.startswith("(") and text.endswith(")"):
        negative = True
        text = text[1:-1].strip()

    cleaned = (
        text.replace("\u00a0", "")
        .replace("\u202f", "")
        .replace(" ", "")
        .replace("₽", "")
        .replace("руб.", "")
        .replace("руб", "")
        .replace("RUB", "")
        .replace("%", "")
    )
    if "," in cleaned and "." in cleaned:
        if cleaned.rfind(",") > cleaned.rfind("."):
            cleaned = cleaned.replace(".", "").replace(",", ".")
        else:
            cleaned = cleaned.replace(",", "")
    elif "," in cleaned:
        cleaned = cleaned.replace(",", ".")

    try:
        val = Decimal(cleaned)
    except InvalidOperation as exc:
        raise ValueError(f"Cannot parse decimal value: {raw!r}") from exc

    if negative:
        val = -abs(val)
    return q_money(val)


def is_scientific_notation(tracking: str) -> bool:
    return bool(SCIENTIFIC_NOTATION_RE.match(tracking.strip()))


def compute_rpo_check_digit(prefix13: str) -> int:
    """Compute Russian Post 14-digit RPO (SHPI) mod-10 weighted check digit.

    1-based odd positions (1, 3, 5, 7, 9, 11, 13) are multiplied by 3;
    1-based even positions (2, 4, 6, 8, 10, 12) are multiplied by 1.
    Check digit = (10 - (total % 10)) % 10.
    """
    if len(prefix13) != 13 or not prefix13.isdigit():
        raise ValueError(f"RPO prefix must be 13 digits, got {prefix13!r}")
    sum_odd = sum(int(prefix13[i]) for i in range(0, 13, 2))
    sum_even = sum(int(prefix13[i]) for i in range(1, 13, 2))
    total = sum_odd * 3 + sum_even
    return (10 - (total % 10)) % 10


def validate_rpo_checksum(tracking: str) -> bool:
    """Validate a 14-digit Russian Post RPO (SHPI) tracking number."""
    digits = re.sub(r"[\s\-]", "", tracking.strip())
    if len(digits) != 14 or not digits.isdigit():
        return False
    expected = compute_rpo_check_digit(digits[:13])
    return int(digits[13]) == expected


def compute_s10_check_digit(serial8: str) -> int:
    """Compute the UPU S10 check digit for the 8-digit serial of an international item id.

    Weights 8, 6, 4, 2, 3, 5, 9, 7; check = 11 - (sum % 11); 10 -> 0, 11 -> 5.
    """
    if len(serial8) != 8 or not serial8.isdigit():
        raise ValueError(f"S10 serial must be 8 digits, got {serial8!r}")
    total = sum(int(d) * w for d, w in zip(serial8, S10_WEIGHTS))
    check = 11 - (total % 11)
    if check == 10:
        return 0
    if check == 11:
        return 5
    return check


def validate_s10_tracking(tracking: str) -> bool:
    """Validate an international UPU S10 tracking number like RA123456785RU."""
    compact = re.sub(r"[\s\-]", "", tracking.strip()).upper()
    if not UPU_S10_RE.match(compact):
        return False
    return int(compact[10]) == compute_s10_check_digit(compact[2:10])


def _is_russian_post_carrier(carrier: str) -> bool:
    low = carrier.strip().lower()
    if not low:
        return False
    return any(pat.search(low) is not None for pat in RUSSIAN_POST_PATTERNS)


def _col_letters_to_index(letters: str) -> int:
    idx = 0
    for ch in letters.upper():
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx - 1


def _strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _is_summary_row(row_vals: list[str]) -> bool:
    for cell in row_vals[:4]:
        norm = _normalize_header(cell)
        if not norm:
            continue
        for prefix in SUMMARY_ROW_PREFIXES:
            if norm == prefix or norm.startswith(prefix + " ") or norm.startswith(prefix + ":"):
                return True
        break
    return False


def _extract_table_with_header_scan(
    raw_rows: list[list[str]],
    aliases: dict[str, tuple[str, ...]] | None,
) -> list[dict[str, str]]:
    """Scan first 20 rows for the best header row matching aliases and skip Итого/Всего summary rows."""
    if not raw_rows:
        return []
    best_idx = 0
    if aliases:
        scan_limit = min(20, len(raw_rows))
        best_score = -1
        for i in range(scan_limit):
            mapped = map_columns([c.strip() for c in raw_rows[i] if c.strip()], aliases)
            if len(mapped) > best_score:
                best_score = len(mapped)
                best_idx = i
    headers = [h.strip() for h in raw_rows[best_idx]]
    records: list[dict[str, str]] = []
    for row in raw_rows[best_idx + 1 :]:
        if _is_summary_row(row):
            continue
        rec: dict[str, str] = {}
        for idx, header in enumerate(headers):
            if not header:
                continue
            rec[header] = row[idx].strip() if idx < len(row) else ""
        if any(v for v in rec.values()):
            records.append(rec)
    return records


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


def _discover_xlsx_sheets(zf: zipfile.ZipFile, names: set[str]) -> list[str]:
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
            if _strip_ns(sh.tag) != "sheet":
                continue
            rid = ""
            for k, v in sh.attrib.items():
                if k.endswith("}id") or k == "id":
                    rid = v
                    break
            if rid and rid in rel_map:
                target = rel_map[rid].lstrip("/")
                if target.startswith("../"):
                    target = target[3:]
                if not target.startswith("xl/"):
                    target = "xl/" + target
                if target in names and target not in sheet_targets:
                    sheet_targets.append(target)
    if not sheet_targets:
        sheet_targets = sorted(
            n for n in names if n.startswith("xl/worksheets/") and n.endswith(".xml")
        )
    return sheet_targets


def _parse_xlsx_sheet_rows(sheet_bytes: bytes, shared_strings: list[str]) -> list[list[str]]:
    sheet_root = ET.fromstring(sheet_bytes)
    raw_rows: list[list[str]] = []

    for elem in sheet_root.iter():
        if _strip_ns(elem.tag) != "row":
            continue
        row_cells: dict[int, str] = {}
        next_col = 0
        for cell in elem:
            if _strip_ns(cell.tag) != "c":
                continue
            ref = cell.attrib.get("r", "")
            match = CELL_REF_RE.match(ref)
            if match:
                col_idx = _col_letters_to_index(match.group(1))
            else:
                col_idx = next_col
            next_col = col_idx + 1

            cell_type = cell.attrib.get("t", "")
            val_text = ""
            if cell_type == "inlineStr":
                is_el = next((ch for ch in cell if _strip_ns(ch.tag) == "is"), None)
                val_text = _extract_xlsx_text(is_el) if is_el is not None else _extract_xlsx_text(cell)
            else:
                v_elem = None
                for child in cell:
                    if _strip_ns(child.tag) == "v":
                        v_elem = child
                        break
                if v_elem is not None and v_elem.text is not None:
                    raw_v = v_elem.text
                    if cell_type == "s":
                        try:
                            ss_idx = int(raw_v)
                            val_text = shared_strings[ss_idx] if 0 <= ss_idx < len(shared_strings) else ""
                        except ValueError:
                            val_text = raw_v
                    elif cell_type == "b":
                        val_text = "TRUE" if raw_v == "1" else "FALSE"
                    else:
                        val_text = raw_v
            row_cells[col_idx] = val_text

        if row_cells:
            max_col = max(row_cells.keys())
            row_list = [row_cells.get(i, "") for i in range(max_col + 1)]
            if any(c.strip() for c in row_list):
                raw_rows.append(row_list)
    return raw_rows


def read_xlsx_rows(
    path: Path,
    aliases: dict[str, tuple[str, ...]] | None = None,
) -> list[dict[str, str]]:
    """Read the best matching worksheet of an .xlsx file using stdlib zipfile + xml.etree.ElementTree."""
    if not zipfile.is_zipfile(path):
        raise ValueError(f"Invalid .xlsx archive: {path}")

    with zipfile.ZipFile(path, "r") as zf:
        names = set(zf.namelist())

        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in names:
            ss_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in ss_root:
                if _strip_ns(si.tag) != "si":
                    continue
                shared_strings.append(_extract_xlsx_text(si))

        sheet_targets = _discover_xlsx_sheets(zf, names)
        if not sheet_targets:
            raise ValueError(f"No worksheet XML found in {path}")

        best_records: list[dict[str, str]] = []
        best_score = -1
        for target in sheet_targets:
            raw_rows = _parse_xlsx_sheet_rows(zf.read(target), shared_strings)
            recs = _extract_table_with_header_scan(raw_rows, aliases)
            score = 0
            if recs and aliases:
                score = len(map_columns(list(recs[0].keys()), aliases))
            elif recs:
                score = len(recs[0])
            if score > best_score or (score == best_score and len(recs) > len(best_records)):
                best_score = score
                best_records = recs
        return best_records


def _decode_text_file(path: Path) -> tuple[str, str]:
    raw = path.read_bytes()
    for encoding in ("utf-8-sig", "utf-8", "cp1251", "cp866"):
        try:
            return raw.decode(encoding), encoding
        except UnicodeDecodeError:
            continue
    raise ValueError(f"Unable to decode {path} with UTF-8-sig, UTF-8, CP1251, or CP866")


def _detect_delimiter(sample_text: str) -> str:
    lines = [line for line in sample_text.splitlines() if line.strip()][:20]
    if not lines:
        return ";"
    best_delim = ";"
    best_score = 0
    for delim in (";", "\t", ","):
        score = sum(ln.count(delim) for ln in lines if ln.count(delim) > 0)
        if score > best_score:
            best_score = score
            best_delim = delim
    if best_score > 0:
        return best_delim
    try:
        dialect = csv.Sniffer().sniff("\n".join(lines), delimiters=";,\t")
        return dialect.delimiter
    except csv.Error:
        return ";"


def read_csv_rows(
    path: Path,
    aliases: dict[str, tuple[str, ...]] | None = None,
) -> tuple[list[dict[str, str]], str, str]:
    text, encoding = _decode_text_file(path)
    delimiter = _detect_delimiter(text)
    raw_rows = [
        row for row in csv.reader(io.StringIO(text), delimiter=delimiter) if any(c.strip() for c in row)
    ]
    records = _extract_table_with_header_scan(raw_rows, aliases)
    return records, encoding, delimiter


def load_table(
    path: Path,
    aliases: dict[str, tuple[str, ...]] | None = None,
) -> tuple[list[dict[str, str]], dict[str, str]]:
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Input file not found: {path}")
    suffix = path.suffix.lower()
    if suffix == ".xlsx":
        rows = read_xlsx_rows(path, aliases=aliases)
        return rows, {"format": "xlsx", "encoding": "xlsx-xml", "delimiter": "n/a"}
    if suffix in (".csv", ".tsv", ".txt"):
        rows, encoding, delimiter = read_csv_rows(path, aliases=aliases)
        return rows, {"format": suffix.lstrip("."), "encoding": encoding, "delimiter": delimiter}
    raise ValueError(f"Unsupported file format {suffix!r} for {path}. Use .csv or .xlsx.")


def _normalize_header(name: str) -> str:
    return re.sub(r"\s+", " ", name.strip().lower().replace("ё", "е"))


def map_columns(
    headers: list[str],
    aliases: dict[str, tuple[str, ...]],
) -> dict[str, str]:
    """Map raw headers to canonical fields: exact matches globally first, then guarded substring matches."""
    norm_to_orig = {_normalize_header(h): h for h in headers}
    resolved: dict[str, str] = {}
    used_orig: set[str] = set()

    # Pass 1: exact matches across ALL canonical fields first
    for canonical, candidates in aliases.items():
        for cand in candidates:
            norm_cand = _normalize_header(cand)
            if norm_cand in norm_to_orig and norm_to_orig[norm_cand] not in used_orig:
                resolved[canonical] = norm_to_orig[norm_cand]
                used_orig.add(norm_to_orig[norm_cand])
                break

    # Pass 2: substring matches only for remaining unmapped fields, guarding against date columns hijacking order_id
    for canonical, candidates in aliases.items():
        if canonical in resolved:
            continue
        for cand in candidates:
            norm_cand = _normalize_header(cand)
            if len(norm_cand) < 3:
                continue
            for norm_h, orig_h in norm_to_orig.items():
                if orig_h in used_orig:
                    continue
                if canonical == "order_id" and any(tok in norm_h for tok in ("дата", "date", "время", "time", "статус", "сумма")):
                    continue
                if norm_cand in norm_h:
                    resolved[canonical] = orig_h
                    used_orig.add(orig_h)
                    break
            if canonical in resolved:
                break
    return resolved


def normalize_carrier_status(raw: str) -> str:
    low = raw.strip().lower()
    if not low:
        return "unknown"
    if any(tok in low for tok in CARRIER_PARTIAL_TOKENS):
        return "partial_delivery"
    if any(tok in low for tok in CARRIER_RETURNED_TOKENS):
        return "returned"
    if any(tok in low for tok in CARRIER_DELIVERED_TOKENS):
        return "delivered"
    return "in_transit"


def normalize_crm_status(raw: str) -> str:
    low = raw.strip().lower()
    if not low:
        return "unknown"
    if any(tok in low for tok in CRM_CANCELLED_TOKENS):
        return "cancelled_or_returned"
    if any(tok in low for tok in CRM_COMPLETED_TOKENS):
        return "completed"
    return "in_progress"


def _is_cod_payment(payment_method: str) -> bool:
    low = payment_method.strip().lower()
    if not low:
        return True
    if any(tok in low for tok in PREPAID_PAYMENT_TOKENS):
        return False
    return any(tok in low for tok in COD_PAYMENT_TOKENS)


def _norm_tracking(tracking: str) -> str:
    return re.sub(r"[\s\-]", "", tracking.strip()).upper()


def audit_courier_cod(
    carrier_path: Path,
    orders_path: Path,
    max_delivery_share_pct: Decimal = DEFAULT_MAX_DELIVERY_SHARE_PCT,
) -> dict[str, Any]:
    """Run deterministic COD, status, non-redemption, and unit-margin audit."""
    carrier_rows, carrier_meta = load_table(carrier_path, aliases=CARRIER_COLUMN_ALIASES)
    crm_rows, crm_meta = load_table(orders_path, aliases=CRM_COLUMN_ALIASES)

    if not carrier_rows:
        raise ValueError(f"Carrier registry is empty: {carrier_path}")
    if not crm_rows:
        raise ValueError(f"CRM orders file is empty: {orders_path}")

    c_cols = map_columns(list(carrier_rows[0].keys()), CARRIER_COLUMN_ALIASES)
    o_cols = map_columns(list(crm_rows[0].keys()), CRM_COLUMN_ALIASES)

    if "order_id" not in c_cols and "tracking" not in c_cols:
        raise ValueError(
            "Carrier registry must contain an order_id or tracking column "
            f"(found headers: {list(carrier_rows[0].keys())})"
        )
    if "order_id" not in o_cols:
        raise ValueError(
            "CRM orders file must contain an order_id column "
            f"(found headers: {list(crm_rows[0].keys())})"
        )

    crm_by_order: dict[str, dict[str, Any]] = {}
    crm_by_tracking: dict[str, dict[str, Any]] = {}
    for row in crm_rows:
        order_id = row.get(o_cols["order_id"], "").strip()
        tracking = row.get(o_cols["tracking"], "").strip() if "tracking" in o_cols else ""
        crm_status_raw = row.get(o_cols["crm_status"], "").strip() if "crm_status" in o_cols else ""
        order_amount = (
            parse_decimal(row.get(o_cols["order_amount"], "0"))
            if "order_amount" in o_cols
            else Decimal("0.00")
        )
        has_purchase_price = "purchase_price" in o_cols and bool(
            row.get(o_cols["purchase_price"], "").strip()
        )
        purchase_price = (
            parse_decimal(row.get(o_cols["purchase_price"], "0"))
            if has_purchase_price
            else Decimal("0.00")
        )
        payment_method = (
            row.get(o_cols["payment_method"], "").strip() if "payment_method" in o_cols else ""
        )
        city = row.get(o_cols["city"], "").strip() if "city" in o_cols else ""
        carrier = row.get(o_cols["carrier"], "").strip() if "carrier" in o_cols else ""

        rec = {
            "order_id": order_id,
            "tracking": tracking,
            "crm_status_raw": crm_status_raw,
            "crm_status_bucket": normalize_crm_status(crm_status_raw),
            "order_amount": order_amount,
            "purchase_price": purchase_price,
            "has_purchase_price": has_purchase_price,
            "payment_method": payment_method,
            "city": city,
            "carrier": carrier,
        }
        if order_id:
            crm_by_order[order_id] = rec
        if tracking:
            norm_tr = _norm_tracking(tracking)
            if norm_tr:
                crm_by_tracking[norm_tr] = rec

    findings: list[Finding] = []
    non_redemption_by_carrier: dict[str, Decimal] = defaultdict(lambda: Decimal("0.00"))
    non_redemption_by_city: dict[str, Decimal] = defaultdict(lambda: Decimal("0.00"))
    non_redemption_counts_by_carrier: dict[str, int] = defaultdict(int)
    non_redemption_counts_by_city: dict[str, int] = defaultdict(int)

    total_expected_cod = Decimal("0.00")
    total_payout = Decimal("0.00")
    total_carrier_fees_all = Decimal("0.00")
    total_cod_shortfall = Decimal("0.00")
    total_non_redemption_loss = Decimal("0.00")
    total_negative_margin_loss = Decimal("0.00")

    order_details: list[dict[str, Any]] = []
    matched_crm_orders: set[str] = set()

    for idx, row in enumerate(carrier_rows, start=1):
        order_id = row.get(c_cols["order_id"], "").strip() if "order_id" in c_cols else ""
        tracking = row.get(c_cols["tracking"], "").strip() if "tracking" in c_cols else ""
        carrier = row.get(c_cols["carrier"], "").strip() if "carrier" in c_cols else ""
        city = row.get(c_cols["city"], "").strip() if "city" in c_cols else ""
        carrier_status_raw = row.get(c_cols["status"], "").strip() if "status" in c_cols else ""
        carrier_bucket = normalize_carrier_status(carrier_status_raw)

        expected_cod = (
            parse_decimal(row.get(c_cols["expected_cod"], "0"))
            if "expected_cod" in c_cols
            else Decimal("0.00")
        )
        payout = (
            parse_decimal(row.get(c_cols["payout"], "0"))
            if "payout" in c_cols
            else Decimal("0.00")
        )
        delivery_fee = (
            parse_decimal(row.get(c_cols["delivery_fee"], "0"))
            if "delivery_fee" in c_cols
            else Decimal("0.00")
        )
        return_fee = (
            parse_decimal(row.get(c_cols["return_fee"], "0"))
            if "return_fee" in c_cols
            else Decimal("0.00")
        )
        storage_fee = (
            parse_decimal(row.get(c_cols["storage_fee"], "0"))
            if "storage_fee" in c_cols
            else Decimal("0.00")
        )
        cod_commission = (
            parse_decimal(row.get(c_cols["cod_commission"], "0"))
            if "cod_commission" in c_cols
            else Decimal("0.00")
        )
        if "total_carrier_fees" in c_cols and row.get(c_cols["total_carrier_fees"], "").strip():
            total_fees = parse_decimal(row.get(c_cols["total_carrier_fees"], "0"))
        else:
            total_fees = q_money(delivery_fee + return_fee + storage_fee + cod_commission)

        crm = crm_by_order.get(order_id) or (
            crm_by_tracking.get(_norm_tracking(tracking)) if tracking else None
        )
        if crm and crm["order_id"]:
            matched_crm_orders.add(crm["order_id"])
        if not order_id and crm:
            order_id = crm["order_id"]
        if not order_id:
            order_id = f"ROW-{idx}"
        if not carrier and crm and crm["carrier"]:
            carrier = crm["carrier"]
        if not carrier:
            carrier = "Не указан"
        if not city and crm and crm["city"]:
            city = crm["city"]
        if not city:
            city = "Не указан"

        # Exclude returned orders from total_expected_cod
        if carrier_bucket != "returned":
            total_expected_cod = q_money(total_expected_cod + expected_cod)
        total_payout = q_money(total_payout + payout)
        total_carrier_fees_all = q_money(total_carrier_fees_all + total_fees)

        # Rule COD001: Scientific notation corruption, Russian Post RPO checksum / alphanumeric typo,
        # OR CRM-vs-Carrier tracking mismatch
        cod001_flagged = False
        if tracking:
            if is_scientific_notation(tracking):
                cod001_flagged = True
                findings.append(
                    Finding(
                        rule_id="COD001",
                        severity="critical",
                        order_id=order_id,
                        tracking=tracking,
                        carrier=carrier,
                        city=city,
                        impact_rub=fmt_dec(expected_cod),
                        message=(
                            f"Трек-номер {tracking} повреждён экспоненциальной записью Excel "
                            "(потеряны младшие разряды ШПИ/РПО)."
                        ),
                    )
                )
            else:
                compact = re.sub(r"[\s\-]", "", tracking).upper()
                is_ru_post = _is_russian_post_carrier(carrier)
                is_s10 = bool(UPU_S10_RE.match(compact))
                if is_s10 and (is_ru_post or compact.endswith("RU")):
                    if not validate_s10_tracking(compact):
                        cod001_flagged = True
                        expected_cd = compute_s10_check_digit(compact[2:10])
                        findings.append(
                            Finding(
                                rule_id="COD001",
                                severity="critical",
                                order_id=order_id,
                                tracking=tracking,
                                carrier=carrier,
                                city=city,
                                impact_rub=fmt_dec(expected_cod),
                                message=(
                                    f"Международный ШПИ {compact} не прошёл контрольную цифру формата S10 "
                                    f"(ожидалась {expected_cd}, получена {compact[10]}): вероятна опечатка в трек-номере."
                                ),
                            )
                        )
                elif is_ru_post:
                    if compact.isdigit() and len(compact) == 14:
                        if not validate_rpo_checksum(compact):
                            cod001_flagged = True
                            expected_cd = compute_rpo_check_digit(compact[:13])
                            findings.append(
                                Finding(
                                    rule_id="COD001",
                                    severity="critical",
                                    order_id=order_id,
                                    tracking=tracking,
                                    carrier=carrier,
                                    city=city,
                                    impact_rub=fmt_dec(expected_cod),
                                    message=(
                                        f"14-значный ШПИ Почты России {compact} не прошёл контрольную сумму "
                                        f"mod-10 (ожидалась контрольная цифра {expected_cd}, получена {compact[13]})."
                                    ),
                                )
                            )
                    elif compact.isdigit() and len(compact) != 14:
                        cod001_flagged = True
                        findings.append(
                            Finding(
                                rule_id="COD001",
                                severity="critical",
                                order_id=order_id,
                                tracking=tracking,
                                carrier=carrier,
                                city=city,
                                impact_rub=fmt_dec(expected_cod),
                                message=(
                                    f"Некорректная длина ШПИ Почты России {compact}: "
                                    f"получено {len(compact)} цифр вместо 14."
                                ),
                            )
                        )
                    elif not UPU_S10_RE.match(compact):
                        cod001_flagged = True
                        findings.append(
                            Finding(
                                rule_id="COD001",
                                severity="critical",
                                order_id=order_id,
                                tracking=tracking,
                                carrier=carrier,
                                city=city,
                                impact_rub=fmt_dec(expected_cod),
                                message=(
                                    f"Некорректный формат ШПИ Почты России '{tracking}': "
                                    "обнаружены нецифровые символы / опечатка в трек-номере."
                                ),
                            )
                        )

            if (
                not cod001_flagged
                and crm
                and crm["tracking"]
                and _norm_tracking(tracking) != _norm_tracking(crm["tracking"])
            ):
                findings.append(
                    Finding(
                        rule_id="COD001",
                        severity="critical",
                        order_id=order_id,
                        tracking=tracking,
                        carrier=carrier,
                        city=city,
                        impact_rub=fmt_dec(expected_cod),
                        message=(
                            f"Расхождение трек-номера между реестром СД ('{tracking}') "
                            f"и CRM ('{crm['tracking']}')."
                        ),
                    )
                )

        # Rule COD002: COD payout shortfall on delivered/partial parcel AND expected_cod vs CRM order_amount check
        shortfall = Decimal("0.00")
        if carrier_bucket == "delivered":
            crm_cod_target = (
                crm["order_amount"]
                if (crm and crm["order_amount"] > Decimal("0.00") and _is_cod_payment(crm["payment_method"]))
                else Decimal("0.00")
            )
            effective_expected = max(expected_cod, crm_cod_target) if expected_cod > Decimal("0.00") else (
                crm_cod_target if (crm and _is_cod_payment(crm["payment_method"]) and crm["payment_method"]) else Decimal("0.00")
            )
            if effective_expected > Decimal("0.00"):
                reconciled_total = q_money(payout + total_fees)
                diff = q_money(effective_expected - reconciled_total)
                zero_payout_violation = payout == Decimal("0.00")
                shortfall_violation = reconciled_total < q_money(effective_expected - COD_SHORTFALL_TOLERANCE)
                cod_vs_crm_mismatch = (
                    crm_cod_target > Decimal("0.00")
                    and expected_cod < q_money(crm_cod_target - COD_SHORTFALL_TOLERANCE)
                )
                if zero_payout_violation or shortfall_violation:
                    shortfall = max(diff, Decimal("0.00"))
                    if zero_payout_violation and shortfall == Decimal("0.00"):
                        shortfall = effective_expected
                    total_cod_shortfall = q_money(total_cod_shortfall + shortfall)
                    if zero_payout_violation:
                        reason = "нулевая выплата по оплаченному наложенному платежу"
                    elif cod_vs_crm_mismatch:
                        reason = (
                            f"заниженный НП в реестре СД ({fmt_dec(expected_cod)} руб.) относительно суммы заказа в CRM "
                            f"({fmt_dec(crm_cod_target)} руб.), недоплата {fmt_dec(shortfall)} руб."
                        )
                    else:
                        reason = f"недоплата наложенного платежа {fmt_dec(shortfall)} руб."
                    findings.append(
                        Finding(
                            rule_id="COD002",
                            severity="critical",
                            order_id=order_id,
                            tracking=tracking,
                            carrier=carrier,
                            city=city,
                            impact_rub=fmt_dec(shortfall),
                            message=(
                                f"Заказ доставлен ({carrier_status_raw}), но обнаружена {reason}: "
                                f"ожидаемый НП {fmt_dec(effective_expected)} руб., выплата {fmt_dec(payout)} руб., "
                                f"удержания СД {fmt_dec(total_fees)} руб."
                            ),
                        )
                    )
        elif carrier_bucket == "partial_delivery" and expected_cod > Decimal("0.00"):
            # Partial delivery / partial redemption: only flag COD002 if zero payout (no false full-shortfall error)
            if payout == Decimal("0.00"):
                shortfall = expected_cod
                total_cod_shortfall = q_money(total_cod_shortfall + shortfall)
                findings.append(
                    Finding(
                        rule_id="COD002",
                        severity="critical",
                        order_id=order_id,
                        tracking=tracking,
                        carrier=carrier,
                        city=city,
                        impact_rub=fmt_dec(shortfall),
                        message=(
                            f"Заказ с частичным вручением ({carrier_status_raw}), но выплата НП равна 0.00 руб. "
                            f"(заявленный НП {fmt_dec(expected_cod)} руб., удержания СД {fmt_dec(total_fees)} руб.)."
                        ),
                    )
                )

        # Rule COD003: Carrier vs CRM status desync
        crm_status_raw = crm["crm_status_raw"] if crm else ""
        crm_bucket = crm["crm_status_bucket"] if crm else "missing"
        if crm:
            if carrier_bucket == "delivered" and crm_bucket == "cancelled_or_returned":
                impact = expected_cod if expected_cod > Decimal("0.00") else crm["order_amount"]
                findings.append(
                    Finding(
                        rule_id="COD003",
                        severity="high",
                        order_id=order_id,
                        tracking=tracking,
                        carrier=carrier,
                        city=city,
                        impact_rub=fmt_dec(impact),
                        message=(
                            f"Рассинхрон статусов СД и CRM: перевозчик '{carrier_status_raw}' (доставлен), "
                            f"а в CRM '{crm_status_raw}' (отменён/возврат)."
                        ),
                    )
                )
            elif carrier_bucket == "returned" and crm_bucket == "completed":
                impact = crm["order_amount"] if crm["order_amount"] > Decimal("0.00") else expected_cod
                findings.append(
                    Finding(
                        rule_id="COD003",
                        severity="high",
                        order_id=order_id,
                        tracking=tracking,
                        carrier=carrier,
                        city=city,
                        impact_rub=fmt_dec(impact),
                        message=(
                            f"Рассинхрон статусов СД и CRM: в CRM '{crm_status_raw}' (выполнен), "
                            f"а у перевозчика '{carrier_status_raw}' (возврат/невыкуп)."
                        ),
                    )
                )

        # Rule COD004: Non-redemption double-tariff bleed ("невыкуп")
        if carrier_bucket == "returned" and total_fees > Decimal("0.00"):
            non_redemption_loss = total_fees
            total_non_redemption_loss = q_money(total_non_redemption_loss + non_redemption_loss)
            non_redemption_by_carrier[carrier] = q_money(
                non_redemption_by_carrier[carrier] + non_redemption_loss
            )
            non_redemption_by_city[city] = q_money(
                non_redemption_by_city[city] + non_redemption_loss
            )
            non_redemption_counts_by_carrier[carrier] += 1
            non_redemption_counts_by_city[city] += 1
            findings.append(
                Finding(
                    rule_id="COD004",
                    severity="high",
                    order_id=order_id,
                    tracking=tracking,
                    carrier=carrier,
                    city=city,
                    impact_rub=fmt_dec(non_redemption_loss),
                    message=(
                        f"Потери на невыкупе ({carrier_status_raw}): прямой тариф {fmt_dec(delivery_fee)} руб. + "
                        f"хранение {fmt_dec(storage_fee)} руб. + возврат {fmt_dec(return_fee)} руб. = "
                        f"{fmt_dec(non_redemption_loss)} руб. ({carrier}, {city})."
                    ),
                )
            )

        # Rule COD005: Excessive delivery share or negative net order margin
        order_amount = crm["order_amount"] if crm else expected_cod
        purchase_price = crm["purchase_price"] if crm else Decimal("0.00")
        delivery_share_pct = (
            q_pct((total_fees / order_amount) * Decimal("100"))
            if order_amount > Decimal("0.00")
            else Decimal("0.00")
        )
        net_margin = q_money(order_amount - purchase_price - total_fees)
        if carrier_bucket != "returned" and order_amount > Decimal("0.00"):
            exceeds_share = delivery_share_pct > max_delivery_share_pct
            negative_margin = net_margin < Decimal("0.00")
            if exceeds_share or negative_margin:
                loss_impact = abs(net_margin) if negative_margin else total_fees
                if negative_margin:
                    total_negative_margin_loss = q_money(total_negative_margin_loss + abs(net_margin))
                reasons = []
                if exceeds_share:
                    reasons.append(
                        f"доля доставки {delivery_share_pct:.2f}% превышает порог {q_pct(max_delivery_share_pct):.2f}%"
                    )
                if negative_margin:
                    reasons.append(
                        f"отрицательная чистая маржа {fmt_dec(net_margin)} руб. "
                        f"(выручка {fmt_dec(order_amount)} - закупочная цена {fmt_dec(purchase_price)} - СД {fmt_dec(total_fees)})"
                    )
                findings.append(
                    Finding(
                        rule_id="COD005",
                        severity="medium",
                        order_id=order_id,
                        tracking=tracking,
                        carrier=carrier,
                        city=city,
                        impact_rub=fmt_dec(loss_impact),
                        message="Убыточная экономика доставки: " + "; ".join(reasons) + ".",
                    )
                )

        order_details.append(
            {
                "order_id": order_id,
                "tracking": tracking,
                "carrier": carrier,
                "city": city,
                "carrier_status": carrier_status_raw,
                "crm_status": crm_status_raw,
                "order_amount_rub": fmt_dec(order_amount),
                "purchase_price_rub": fmt_dec(purchase_price),
                "expected_cod_rub": fmt_dec(expected_cod),
                "payout_rub": fmt_dec(payout),
                "delivery_fee_rub": fmt_dec(delivery_fee),
                "storage_fee_rub": fmt_dec(storage_fee),
                "return_fee_rub": fmt_dec(return_fee),
                "cod_commission_rub": fmt_dec(cod_commission),
                "total_carrier_fees_rub": fmt_dec(total_fees),
                "delivery_share_pct": f"{delivery_share_pct:.2f}",
                "net_margin_rub": fmt_dec(net_margin),
            }
        )

    # Two-way full outer join: detect delivered/shipped CRM COD orders missing from carrier payout registry
    for crm_oid, crm in crm_by_order.items():
        if crm_oid in matched_crm_orders:
            continue
        # Only delivered/shipped CRM orders must be present in the carrier payout act
        if crm["crm_status_bucket"] != "completed":
            continue
        if crm["order_amount"] <= Decimal("0.00"):
            continue
        if not _is_cod_payment(crm["payment_method"]):
            continue
        missing_cod = crm["order_amount"]
        total_expected_cod = q_money(total_expected_cod + missing_cod)
        total_cod_shortfall = q_money(total_cod_shortfall + missing_cod)
        c_carrier = crm["carrier"] or "Не указан"
        c_city = crm["city"] or "Не указан"
        findings.append(
            Finding(
                rule_id="COD002",
                severity="critical",
                order_id=crm_oid,
                tracking=crm["tracking"],
                carrier=c_carrier,
                city=c_city,
                impact_rub=fmt_dec(missing_cod),
                message=(
                    f"Заказ CRM ({crm['crm_status_raw'] or 'отгружен/доставлен'}) с наложенным платежом "
                    f"{fmt_dec(missing_cod)} руб. отсутствует в реестре выплат СД (неперечисленный НП)."
                ),
            )
        )
        order_details.append(
            {
                "order_id": crm_oid,
                "tracking": crm["tracking"],
                "carrier": c_carrier,
                "city": c_city,
                "carrier_status": "Отсутствует в реестре СД",
                "crm_status": crm["crm_status_raw"],
                "order_amount_rub": fmt_dec(missing_cod),
                "purchase_price_rub": fmt_dec(crm["purchase_price"]),
                "expected_cod_rub": fmt_dec(missing_cod),
                "payout_rub": "0.00",
                "delivery_fee_rub": "0.00",
                "storage_fee_rub": "0.00",
                "return_fee_rub": "0.00",
                "cod_commission_rub": "0.00",
                "total_carrier_fees_rub": "0.00",
                "delivery_share_pct": "0.00",
                "net_margin_rub": fmt_dec(q_money(missing_cod - crm["purchase_price"])),
            }
        )

    severity_counts = {"critical": 0, "high": 0, "medium": 0}
    rule_counts: dict[str, int] = defaultdict(int)
    for item in findings:
        severity_counts[item.severity] = severity_counts.get(item.severity, 0) + 1
        rule_counts[item.rule_id] += 1

    nr_by_carrier_list = [
        {
            "carrier": k,
            "returned_orders": non_redemption_counts_by_carrier[k],
            "loss_rub": fmt_dec(v),
        }
        for k, v in sorted(non_redemption_by_carrier.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    nr_by_city_list = [
        {
            "city": k,
            "returned_orders": non_redemption_counts_by_city[k],
            "loss_rub": fmt_dec(v),
        }
        for k, v in sorted(non_redemption_by_city.items(), key=lambda kv: (-kv[1], kv[0]))
    ]

    return {
        "meta": {
            "carrier_file": carrier_path.as_posix(),
            "orders_file": orders_path.as_posix(),
            "carrier_format": carrier_meta,
            "orders_format": crm_meta,
            "max_delivery_share_pct": f"{q_pct(max_delivery_share_pct):.2f}",
        },
        "summary": {
            "carrier_rows_analyzed": len(carrier_rows),
            "crm_orders_loaded": len(crm_rows),
            "findings_total": len(findings),
            "critical_count": severity_counts["critical"],
            "high_count": severity_counts["high"],
            "medium_count": severity_counts["medium"],
            "rules_triggered": dict(sorted(rule_counts.items())),
            "total_expected_cod_rub": fmt_dec(total_expected_cod),
            "total_payout_rub": fmt_dec(total_payout),
            "total_carrier_fees_rub": fmt_dec(total_carrier_fees_all),
            "total_cod_shortfall_rub": fmt_dec(total_cod_shortfall),
            "total_non_redemption_loss_rub": fmt_dec(total_non_redemption_loss),
            "total_negative_margin_loss_rub": fmt_dec(total_negative_margin_loss),
        },
        "non_redemption_by_carrier": nr_by_carrier_list,
        "non_redemption_by_city": nr_by_city_list,
        "findings": [asdict(f) for f in findings],
        "orders": order_details,
    }


def render_markdown_report(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines: list[str] = [
        "# Аудит наложенных платежей и стоимости курьерской доставки",
        "",
        "## Сводка",
        "",
        f"- Проверено отправлений в реестре СД: **{s['carrier_rows_analyzed']}**",
        f"- Загружено заказов из CRM: **{s['crm_orders_loaded']}**",
        f"- Всего выявлено нарушений: **{s['findings_total']}** "
        f"(critical: **{s['critical_count']}**, high: **{s['high_count']}**, medium: **{s['medium_count']}**)",
        f"- Порог доли доставки: **{report['meta']['max_delivery_share_pct']}%**",
        f"- Ожидаемый наложенный платёж (НП): **{s['total_expected_cod_rub']} руб.**",
        f"- Фактически перечислено СД: **{s['total_payout_rub']} руб.**",
        f"- Всего удержаний СД: **{s['total_carrier_fees_rub']} руб.**",
        f"- Недоплата НП (`COD002`): **{s['total_cod_shortfall_rub']} руб.**",
        f"- Потери на невыкупах (`COD004`): **{s['total_non_redemption_loss_rub']} руб.**",
        f"- Убыток по заказам с отрицательной маржой (`COD005`): **{s['total_negative_margin_loss_rub']} руб.**",
        "",
    ]

    if report["non_redemption_by_carrier"]:
        lines.extend(
            [
                "## Потери на невыкупах по службам доставки (`COD004`)",
                "",
                "| Служба доставки | Возвратов | Потери (руб.) |",
                "|---|---:|---:|",
            ]
        )
        for row in report["non_redemption_by_carrier"]:
            lines.append(f"| {row['carrier']} | {row['returned_orders']} | {row['loss_rub']} |")
        lines.append("")

    if report["non_redemption_by_city"]:
        lines.extend(
            [
                "## Потери на невыкупах по городам (`COD004`)",
                "",
                "| Город | Возвратов | Потери (руб.) |",
                "|---|---:|---:|",
            ]
        )
        for row in report["non_redemption_by_city"]:
            lines.append(f"| {row['city']} | {row['returned_orders']} | {row['loss_rub']} |")
        lines.append("")

    lines.extend(["## Детализация нарушений", ""])
    if not report["findings"]:
        lines.append("Нарушений не обнаружено.")
    else:
        lines.extend(
            [
                "| Правило | Важность | Заказ | Трек / ШПИ | СД | Город | Сумма влияния (руб.) | Описание |",
                "|---|---|---|---|---|---|---:|---|",
            ]
        )
        for f in report["findings"]:
            msg = f["message"].replace("|", "/")
            lines.append(
                f"| `{f['rule_id']}` | `{f['severity']}` | {f['order_id']} | "
                f"`{f['tracking']}` | {f['carrier']} | {f['city']} | {f['impact_rub']} | {msg} |"
            )
    lines.append("")
    return "\n".join(lines)


def write_outputs(report: dict[str, Any], out_dir: Path) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "courier_cod_audit.json"
    md_path = out_dir / "courier_cod_audit.md"
    csv_path = out_dir / "courier_cod_audit.csv"

    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown_report(report), encoding="utf-8")

    csv_fields = [
        "rule_id",
        "severity",
        "order_id",
        "tracking",
        "carrier",
        "city",
        "impact_rub",
        "message",
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=csv_fields, delimiter=";")
        writer.writeheader()
        for finding in report["findings"]:
            writer.writerow({k: sanitize_csv_cell(finding.get(k, "")) for k in csv_fields})

    return {"json": json_path, "md": md_path, "csv": csv_path}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Deterministic audit of Russian courier COD registries "
            "(CDEK, Boxberry, Russian Post) against CRM orders."
        )
    )
    parser.add_argument(
        "--carrier",
        required=True,
        type=Path,
        help="Path to carrier COD registry (.csv or .xlsx)",
    )
    parser.add_argument(
        "--orders",
        required=True,
        type=Path,
        help="Path to CRM orders export (.csv or .xlsx)",
    )
    parser.add_argument(
        "--max-delivery-share-pct",
        type=str,
        default="25.0",
        help="Max allowed carrier fees share of order amount in percent (default: 25.0)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("out_courier_cod_audit"),
        help="Output directory for JSON, Markdown, and CSV reports",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 2 when any critical or high finding is detected",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        return 0 if code == 0 else 1

    try:
        max_share = parse_decimal(args.max_delivery_share_pct)
        if max_share < Decimal("0.00"):
            raise ValueError("--max-delivery-share-pct must be non-negative")
        report = audit_courier_cod(
            carrier_path=args.carrier,
            orders_path=args.orders,
            max_delivery_share_pct=max_share,
        )
        paths = write_outputs(report, args.out_dir)
    except (FileNotFoundError, ValueError, OSError, ET.ParseError, zipfile.BadZipFile) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    summary = report["summary"]
    print(
        json.dumps(
            {
                "status": "ok",
                "summary": summary,
                "outputs": {k: v.as_posix() for k, v in paths.items()},
            },
            ensure_ascii=False,
            indent=2,
        )
    )

    if args.strict and (summary["critical_count"] > 0 or summary["high_count"] > 0):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
