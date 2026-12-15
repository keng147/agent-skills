#!/usr/bin/env python3
"""Deterministic audit of Russian leasing payment schedules (CSV/TSV/XLSX).

Computes exact Decimal metrics, pre-tax and after-tax XIRR, tax shields
(OSNO VAT 22%/20%/7%/5%/0% + profit tax 25%, USN 15%, USN 6%), flags
LEAS001..LEAS005 risks, and ranks multiple leasing proposals side-by-side.
"""
from __future__ import annotations

import argparse
import calendar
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

Q2 = Decimal("0.01")
ZERO = Decimal("0.00")
HUNDRED = Decimal("100")

SUPPORTED_EXTENSIONS = {".csv", ".tsv", ".xlsx"}
VALID_TAX_REGIMES = ("osno", "usn_income_expense_15", "usn_income_6")
VALID_VAT_RATES = ("22", "20", "7", "5", "0")

HEADER_ALIASES: dict[str, set[str]] = {
    "date": {
        "дата",
        "дата платежа",
        "дата графика",
        "дата оплаты",
        "срок оплаты",
        "date",
        "payment_date",
        "due_date",
    },
    "period": {
        "№ платежа",
        "номер платежа",
        "период",
        "месяц",
        "этап",
        "№ п/п",
        "period",
        "month",
        "month_num",
    },
    "payment_gross": {
        "платеж",
        "платёж",
        "сумма",
        "сумма платежа",
        "сумма с ндс",
        "платеж с ндс",
        "платёж с ндс",
        "лизинговый платеж",
        "лизинговый платёж",
        "всего с ндс",
        "итого с ндс",
        "payment",
        "payment_gross",
        "amount",
        "amount_gross",
        "gross",
    },
    "vat": {
        "ндс",
        "сумма ндс",
        "в т.ч. ндс",
        "в том числе ндс",
        "vat",
        "vat_amount",
        "nds",
    },
    "payment_net": {
        "без ндс",
        "сумма без ндс",
        "платеж без ндс",
        "платёж без ндс",
        "net",
        "payment_net",
        "amount_net",
    },
    "payment_type": {
        "тип",
        "тип платежа",
        "вид",
        "вид платежа",
        "назначение",
        "комментарий",
        "примечание",
        "type",
        "payment_type",
        "kind",
        "description",
        "comment",
    },
    "buyout": {
        "выкуп",
        "выкупной платеж",
        "выкупной платёж",
        "выкупная стоимость",
        "выкуп с ндс",
        "buyout",
        "buyout_gross",
        "residual",
    },
}

TOTAL_ROW_KEYWORDS = ("итого", "всего", "total", "summary")
BUYOUT_KEYWORDS = ("выкуп", "buyout", "residual")
ADVANCE_KEYWORDS = ("аванс", "advance", "down_payment", "первоначальн")
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
PLAIN_NEG_NUMBER_RE = re.compile(r"^-\d+(?:\.\d+)?$")


@dataclass
class ScheduleRow:
    row_number: int
    payment_date: date
    payment_gross: Decimal
    explicit_vat: Decimal | None
    explicit_net: Decimal | None
    payment_type: str
    is_buyout: bool = False
    is_advance: bool = False
    buyout_gross: Decimal = ZERO
    computed_vat: Decimal = ZERO
    computed_net: Decimal = ZERO
    period_num: int | None = None


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    details: str
    schedule_name: str
    metric_value: str = ""


@dataclass
class ScheduleAuditResult:
    schedule_name: str
    source_path: str
    row_count: int
    start_date: str
    end_date: str
    term_days: int
    asset_price_gross: Decimal
    tax_regime: str
    vat_rate_pct: Decimal
    profit_tax_rate_pct: Decimal
    loan_rate_pct: Decimal | None
    loan_rate_after_tax_pct: Decimal | None
    total_payments_gross: Decimal
    total_vat: Decimal
    total_payments_net: Decimal
    nominal_overpayment_rub: Decimal
    nominal_annual_appreciation_pct: Decimal
    xirr_pre_tax_pct: Decimal
    tax_shield_vat_rub: Decimal
    tax_shield_profit_rub: Decimal
    xirr_after_tax_pct: Decimal
    effective_cost_after_tax_rub: Decimal
    outright_purchase_after_tax_rub: Decimal
    net_overpayment_vs_purchase_after_tax_rub: Decimal
    buyout_gross: Decimal
    front_loaded_share_pct: Decimal
    advance_rub: Decimal = ZERO
    financed_principal_rub: Decimal = ZERO
    findings: list[Finding] = field(default_factory=list)
    rank: int = 1


def q2(value: Decimal) -> Decimal:
    return value.quantize(Q2, rounding=ROUND_HALF_UP)


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize CSV Formula Injection (DDE / Excel formula execution)."""
    text = "" if value is None else str(value)
    if not text:
        return ""
    stripped = text.lstrip(" ")
    if text[0] in FORMULA_PREFIXES or (stripped and stripped[0] in FORMULA_PREFIXES):
        if PLAIN_NEG_NUMBER_RE.match(text.strip()):
            return text
        return "'" + text
    return text


def parse_decimal(raw: Any) -> Decimal | None:
    if raw is None:
        return None
    text = str(raw).strip()
    if not text or text in ("-", "--", "n/a", "N/A", "null", "None"):
        return None
    cleaned = (
        text.replace("\u00a0", "")
        .replace("\u202f", "")
        .replace(" ", "")
        .replace("₽", "")
        .replace("руб.", "")
        .replace("руб", "")
        .replace("RUB", "")
        .replace("RUR", "")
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
        return Decimal(cleaned)
    except InvalidOperation:
        return None


def _add_months(base: date, months: int) -> date:
    total_months = (base.year * 12 + (base.month - 1)) + months
    year, zero_month = divmod(total_months, 12)
    month = zero_month + 1
    day = min(base.day, calendar.monthrange(year, month)[1])
    return date(year, month, day)


def _subtract_one_month(d: date) -> date:
    return _add_months(d, -1)


def parse_date(raw: Any) -> date | None:
    if raw is None:
        return None
    if isinstance(raw, datetime):
        return raw.date()
    if isinstance(raw, date):
        return raw
    text = str(raw).strip()
    if not text:
        return None
    # Excel serial date number (e.g. 46023 -> 2026-01-01)
    if re.fullmatch(r"\d{5}(?:\.\d+)?", text):
        serial = int(float(text))
        if 20000 <= serial <= 80000:
            return date(1899, 12, 30) + timedelta(days=serial)
    for fmt in (
        "%Y-%m-%d",
        "%d.%m.%Y",
        "%d/%m/%Y",
        "%Y.%m.%d",
        "%Y/%m/%d",
        "%d-%m-%Y",
    ):
        try:
            return datetime.strptime(text[:10], fmt).date()
        except ValueError:
            continue
    # Month-year formats: MM.YYYY (e.g. 02.2026) or YYYY-MM (e.g. 2026-02)
    m_ru = re.fullmatch(r"(\d{1,2})\.(\d{4})", text)
    if m_ru:
        mo, yr = int(m_ru.group(1)), int(m_ru.group(2))
        if 1 <= mo <= 12 and 1990 <= yr <= 2100:
            return date(yr, mo, 1)
    m_iso = re.fullmatch(r"(\d{4})-(\d{1,2})", text)
    if m_iso:
        yr, mo = int(m_iso.group(1)), int(m_iso.group(2))
        if 1 <= mo <= 12 and 1990 <= yr <= 2100:
            return date(yr, mo, 1)
    return None


def _parse_relative_month_label(raw: str) -> tuple[str, int] | None:
    """Parse relative schedule labels like 'Аванс', '0', '0 мес', 'Месяц 1..36', 'Month 1', 'Выкуп'."""
    low = (raw or "").strip().lower()
    if not low:
        return None
    if any(kw in low for kw in ADVANCE_KEYWORDS):
        return ("advance", 0)
    if any(kw in low for kw in BUYOUT_KEYWORDS):
        return ("buyout", -1)
    m = re.search(r"(?:месяц|мес\.?|month|платеж|платёж|период)\s*№?\s*(\d+)", low)
    if m:
        num = int(m.group(1))
        return ("advance", 0) if num == 0 else ("month", num)
    m_rev = re.search(r"^(\d+)\s*(?:-\s*й|й)?\s*(?:месяц|мес\.?)", low)
    if m_rev:
        num = int(m_rev.group(1))
        return ("advance", 0) if num == 0 else ("month", num)
    if re.fullmatch(r"\d{1,3}", low):
        num = int(low)
        if num == 0:
            return ("advance", 0)
        if 1 <= num <= 120:
            return ("month", num)
    return None


def _extract_si_text(elem: ET.Element) -> str:
    """Extract visible text from OOXML <si> or <is> elements, skipping <rPh> phonetic runs."""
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


def _col_letters_to_index(col_ref: str) -> int:
    letters = "".join(ch for ch in col_ref if ch.isalpha()).upper()
    idx = 0
    for ch in letters:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return max(0, idx - 1)


def _parse_xlsx_worksheet(ws_bytes: bytes, shared_strings: list[str]) -> list[list[str]]:
    ws_root = ET.fromstring(ws_bytes)
    rows: list[list[str]] = []
    for row_el in ws_root.iter():
        if not (row_el.tag.endswith("}row") or row_el.tag == "row"):
            continue
        cell_map: dict[int, str] = {}
        max_col = -1
        col_cursor = 0
        for cell_el in row_el:
            if not (cell_el.tag.endswith("}c") or cell_el.tag == "c"):
                continue
            ref = cell_el.attrib.get("r", "")
            col_idx = _col_letters_to_index(ref) if ref else col_cursor
            col_cursor = col_idx + 1
            cell_type = cell_el.attrib.get("t", "")
            val = ""
            if cell_type == "inlineStr":
                val = _extract_si_text(cell_el)
            else:
                v_el = None
                for child in cell_el:
                    if child.tag.endswith("}v") or child.tag == "v":
                        v_el = child
                        break
                if v_el is not None and v_el.text is not None:
                    if cell_type == "s":
                        s_idx = int(v_el.text)
                        val = shared_strings[s_idx] if 0 <= s_idx < len(shared_strings) else ""
                    else:
                        val = v_el.text
            cell_map[col_idx] = val
            if col_idx > max_col:
                max_col = col_idx
        if max_col >= 0:
            row_vals = [cell_map.get(i, "") for i in range(max_col + 1)]
            if any(v.strip() for v in row_vals):
                rows.append(row_vals)
    return rows


def read_xlsx_all_sheets(path: Path) -> list[tuple[str, list[list[str]]]]:
    """Read all worksheets from an .xlsx workbook using stdlib zipfile + ElementTree."""
    with zipfile.ZipFile(path, "r") as zf:
        names = set(zf.namelist())
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in names:
            ss_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in ss_root.iter():
                if si.tag.endswith("}si") or si.tag == "si":
                    shared_strings.append(_extract_si_text(si))

        sheets_meta: list[tuple[str, str]] = []
        if "xl/workbook.xml" in names and "xl/_rels/workbook.xml.rels" in names:
            wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
            rels_root = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
            rel_map: dict[str, str] = {}
            for rel in rels_root.iter():
                if rel.tag.endswith("}Relationship") or rel.tag == "Relationship":
                    rid = rel.attrib.get("Id", "")
                    target = rel.attrib.get("Target", "")
                    if rid and target:
                        rel_map[rid] = target.lstrip("/")
            for sheet in wb_root.iter():
                if sheet.tag.endswith("}sheet") or sheet.tag == "sheet":
                    s_name = sheet.attrib.get("name", "Sheet")
                    rid = ""
                    for k, v in sheet.attrib.items():
                        if k.endswith("}id") or k == "id" or k == "r:id":
                            rid = v
                            break
                    target = rel_map.get(rid, "")
                    if target:
                        candidate = target if target.startswith("xl/") else f"xl/{target}"
                        if candidate in names:
                            sheets_meta.append((s_name, candidate))

        if not sheets_meta:
            sheet_candidates = sorted(
                n for n in names if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")
            )
            if not sheet_candidates:
                raise ValueError(f"No worksheet XML found in {path}")
            sheets_meta = [(Path(sc).stem, sc) for sc in sheet_candidates]

        result: list[tuple[str, list[list[str]]]] = []
        for s_name, s_path in sheets_meta:
            result.append((s_name, _parse_xlsx_worksheet(zf.read(s_path), shared_strings)))
        return result


def read_xlsx_rows(path: Path) -> list[list[str]]:
    """Stdlib-only .xlsx reader returning first worksheet rows."""
    sheets = read_xlsx_all_sheets(path)
    return sheets[0][1] if sheets else []


def decode_text_bytes(raw_bytes: bytes) -> str:
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        return raw_bytes.decode("utf-8-sig")
    for encoding in ("utf-8", "cp1251"):
        try:
            return raw_bytes.decode(encoding)
        except UnicodeDecodeError:
            continue
    return raw_bytes.decode("utf-8", errors="replace")


def detect_delimiter(text: str) -> str:
    first_lines = [line for line in text.splitlines()[:50] if line.strip()]
    sample = "\n".join(first_lines)
    counts = {delim: sample.count(delim) for delim in (";", ",", "\t")}
    best_delim = max(counts, key=lambda d: counts[d])
    if counts[best_delim] > 0:
        return best_delim
    return ","


def read_tabular_rows(path: Path) -> list[list[str]]:
    suffix = path.suffix.lower()
    if suffix == ".xlsx":
        return read_xlsx_rows(path)
    if suffix in (".csv", ".tsv"):
        text = decode_text_bytes(path.read_bytes())
        delim = "\t" if suffix == ".tsv" else detect_delimiter(text)
        reader = csv.reader(io.StringIO(text), delimiter=delim)
        return [row for row in reader if any(cell.strip() for cell in row)]
    raise ValueError(f"Unsupported file format: {path.suffix}")


def _normalize_header(text: str) -> str:
    return re.sub(r"\s+", " ", text.strip().lower().replace("\ufeff", ""))


def map_columns(header_row: list[str]) -> dict[str, int]:
    mapping: dict[str, int] = {}
    norm_headers = [_normalize_header(h) for h in header_row]
    for idx, h in enumerate(norm_headers):
        for canonical, aliases in HEADER_ALIASES.items():
            if canonical in mapping:
                continue
            if h in aliases:
                mapping[canonical] = idx
                break
    # Substring fallback for non-standard headers (never overwrite already-mapped columns)
    used_indices = set(mapping.values())
    for idx, h in enumerate(norm_headers):
        if idx in used_indices:
            continue
        if "date" not in mapping and ("дат" in h or "date" in h):
            mapping["date"] = idx
            used_indices.add(idx)
        elif "period" not in mapping and (
            "период" in h
            or "месяц" in h
            or "этап" in h
            or "№ платеж" in h
            or "номер платеж" in h
            or "period" in h
            or "month" in h
        ):
            mapping["period"] = idx
            used_indices.add(idx)
        elif "buyout" not in mapping and ("выкуп" in h or "buyout" in h):
            mapping["buyout"] = idx
            used_indices.add(idx)
        elif "payment_net" not in mapping and ("без ндс" in h or "net" in h):
            mapping["payment_net"] = idx
            used_indices.add(idx)
        elif "vat" not in mapping and ("ндс" in h or "vat" in h) and "с ндс" not in h:
            mapping["vat"] = idx
            used_indices.add(idx)
        elif "payment_gross" not in mapping and (
            "с ндс" in h or "платеж" in h or "платёж" in h or "сумма" in h or "amount" in h or "payment" in h
        ):
            mapping["payment_gross"] = idx
            used_indices.add(idx)
        elif "payment_type" not in mapping and (
            "тип" in h or "вид" in h or "назнач" in h or "type" in h or "comment" in h
        ):
            mapping["payment_type"] = idx
            used_indices.add(idx)
    return mapping


ASSET_PRICE_KEYWORDS = (
    "стоимость предмета лизинга",
    "стоимость имущества",
    "стоимость актива",
    "стоимость тс",
    "стоимость оборудования",
    "цена автомобиля",
    "цена предмета лизинга",
    "цена имущества",
    "цена с ндс",
    "asset price",
)


def extract_asset_price_from_preamble(preamble_rows: list[list[str]]) -> Decimal | None:
    """Extract per-file gross asset price from preamble/cover-sheet rows if present."""
    for row in preamble_rows:
        for idx, cell in enumerate(row):
            low = _normalize_header(cell)
            if not low:
                continue
            if any(kw in low for kw in ASSET_PRICE_KEYWORDS):
                # 1. Try numeric part after ':' or '=' in the same cell
                if ":" in cell or "=" in cell:
                    tail = re.split(r"[:=]", cell, maxsplit=1)[1]
                    val = parse_decimal(tail)
                    if val is not None and val >= Decimal("10000"):
                        return q2(val)
                # 2. Try subsequent cells in the same row
                for nxt in row[idx + 1 :]:
                    val = parse_decimal(nxt)
                    if val is not None and val >= Decimal("10000"):
                        return q2(val)
    return None


def _select_schedule_sheet(path: Path) -> tuple[list[list[str]], list[list[str]], int, dict[str, int]]:
    """Return (selected_sheet_rows, all_preamble_rows, header_idx, col_map).

    Scans up to 45 preamble rows across all .xlsx sheets (preferring 'График платежей').
    """
    suffix = path.suffix.lower()
    if suffix == ".xlsx":
        sheets = read_xlsx_all_sheets(path)
        if not sheets:
            raise ValueError(f"Schedule file {path.name} has no worksheets")

        def sheet_priority(item: tuple[str, list[list[str]]]) -> int:
            name_low = item[0].lower()
            if "график" in name_low or "платеж" in name_low or "schedule" in name_low:
                return 0
            return 1

        ordered = sorted(sheets, key=sheet_priority)
        all_preamble_rows: list[list[str]] = []
        for _, s_rows in sheets:
            all_preamble_rows.extend(s_rows[:45])

        for _, s_rows in ordered:
            for idx, row in enumerate(s_rows[:45]):
                candidate_map = map_columns(row)
                if ("date" in candidate_map or "period" in candidate_map) and (
                    "payment_gross" in candidate_map or "payment_net" in candidate_map
                ):
                    return s_rows, all_preamble_rows, idx, candidate_map
        raise ValueError(f"Could not detect required columns (date/period, payment_gross) in {path.name}")

    raw_rows = read_tabular_rows(path)
    if len(raw_rows) < 2:
        raise ValueError(f"Schedule file {path.name} has fewer than 2 rows")
    for idx, row in enumerate(raw_rows[:45]):
        candidate_map = map_columns(row)
        if ("date" in candidate_map or "period" in candidate_map) and (
            "payment_gross" in candidate_map or "payment_net" in candidate_map
        ):
            return raw_rows, raw_rows[:idx], idx, candidate_map
    raise ValueError(f"Could not detect required columns (date/period, payment_gross) in {path.name}")


def parse_schedule_file(
    path: Path,
    start_date: date | None = None,
) -> tuple[list[ScheduleRow], Decimal | None, Decimal | None]:
    raw_rows, preamble_rows, header_idx, col_map = _select_schedule_sheet(path)
    preamble_asset_price = extract_asset_price_from_preamble(preamble_rows)

    schedule_rows: list[ScheduleRow] = []
    declared_total_gross: Decimal | None = None
    relative_base_date = start_date or date.today().replace(day=1)
    last_relative_month = 0

    for raw_idx, row in enumerate(raw_rows[header_idx + 1 :], start=header_idx + 2):
        def _cell(key: str) -> str:
            ci = col_map.get(key)
            if ci is None or ci >= len(row):
                return ""
            return row[ci].strip()

        row_joined = " ".join(c.strip().lower() for c in row if c.strip())
        date_str = _cell("date")
        period_str = _cell("period")
        type_str = _cell("payment_type")

        # Calendar date column ALWAYS takes precedence over period number column when both exist
        parsed_dt = parse_date(date_str) if "date" in col_map else None
        if parsed_dt is None and period_str:
            parsed_dt = parse_date(period_str)

        period_rel = _parse_relative_month_label(period_str) if period_str else None
        period_num: int | None = None
        if period_rel is not None:
            if period_rel[0] == "advance":
                period_num = 0
            elif period_rel[0] == "month":
                period_num = period_rel[1]

        rel_label = None
        if parsed_dt is None:
            rel_label = _parse_relative_month_label(date_str) if date_str else None
            if rel_label is None:
                rel_label = period_rel

        is_total_row = (
            parsed_dt is None
            and rel_label is None
            and any(
                kw in date_str.lower() or kw in period_str.lower() or kw in type_str.lower() or kw in row_joined
                for kw in TOTAL_ROW_KEYWORDS
            )
        )
        if is_total_row:
            gross_val = parse_decimal(_cell("payment_gross"))
            if gross_val is not None:
                declared_total_gross = q2(gross_val)
            # Stop immediately at Итого/Всего so secondary accrual tables below are never double-summed
            if schedule_rows:
                break
            continue

        rel_is_advance = period_rel is not None and period_rel[0] == "advance"
        rel_is_buyout = period_rel is not None and period_rel[0] == "buyout"
        if parsed_dt is None and rel_label is not None:
            kind, offset = rel_label
            if kind == "advance":
                parsed_dt = relative_base_date
                rel_is_advance = True
            elif kind == "month":
                last_relative_month = max(last_relative_month, offset)
                parsed_dt = _add_months(relative_base_date, offset)
            elif kind == "buyout":
                parsed_dt = _add_months(relative_base_date, max(last_relative_month, 1))
                rel_is_buyout = True

        if parsed_dt is None:
            continue

        gross_val = parse_decimal(_cell("payment_gross"))
        vat_val = parse_decimal(_cell("vat")) if "vat" in col_map else None
        net_val = parse_decimal(_cell("payment_net")) if "payment_net" in col_map else None
        buyout_col_val = parse_decimal(_cell("buyout")) if "buyout" in col_map else None

        if gross_val is None and net_val is not None:
            gross_val = net_val + (vat_val or ZERO)
        if gross_val is None:
            continue

        gross_q = q2(gross_val)
        vat_q = q2(vat_val) if vat_val is not None else None
        net_q = q2(net_val) if net_val is not None else None
        buyout_q = q2(buyout_col_val) if buyout_col_val is not None and buyout_col_val > 0 else ZERO

        type_lower = type_str.lower()
        is_buyout = rel_is_buyout or any(kw in type_lower for kw in BUYOUT_KEYWORDS) or buyout_q > 0
        is_advance = rel_is_advance or any(kw in type_lower for kw in ADVANCE_KEYWORDS)

        if is_buyout and buyout_q == ZERO and (rel_is_buyout or any(kw in type_lower for kw in BUYOUT_KEYWORDS)):
            buyout_q = gross_q

        schedule_rows.append(
            ScheduleRow(
                row_number=raw_idx,
                payment_date=parsed_dt,
                payment_gross=gross_q,
                explicit_vat=vat_q,
                explicit_net=net_q,
                payment_type=type_str or ("Аванс" if rel_is_advance else ("Выкупной платеж" if rel_is_buyout else "Лизинговый платеж")),
                is_buyout=is_buyout,
                is_advance=is_advance,
                buyout_gross=buyout_q,
                period_num=period_num,
            )
        )

    if not schedule_rows:
        raise ValueError(f"No valid payment rows parsed from {path.name}")

    schedule_rows.sort(key=lambda r: (r.payment_date, r.row_number))
    return schedule_rows, declared_total_gross, preamble_asset_price


def solve_xirr_pct(cashflows: list[tuple[date, Decimal]]) -> Decimal:
    """Deterministic XIRR solver using exact day-counts / 365.0 and safeguarded bisection/Newton."""
    aggregated: dict[date, Decimal] = {}
    for dt, amt in cashflows:
        aggregated[dt] = aggregated.get(dt, ZERO) + amt

    items = sorted((dt, float(amt)) for dt, amt in aggregated.items() if amt != ZERO)
    if len(items) < 2:
        raise ValueError("XIRR requires at least two non-zero cashflows on different dates")

    has_pos = any(amt > 0 for _, amt in items)
    has_neg = any(amt < 0 for _, amt in items)
    if not (has_pos and has_neg):
        raise ValueError("XIRR requires both positive and negative cashflows")

    d0 = items[0][0]
    times_amounts = [((dt - d0).days / 365.0, amt) for dt, amt in items]

    def npv(rate: float) -> float:
        base = 1.0 + rate
        if base <= 0.0:
            return float("inf")
        total = 0.0
        for t, amt in times_amounts:
            total += amt / (base ** t)
        return total

    def d_npv(rate: float) -> float:
        base = 1.0 + rate
        if base <= 0.0:
            return 0.0
        total = 0.0
        for t, amt in times_amounts:
            if t != 0.0:
                total += -t * amt / (base ** (t + 1.0))
        return total

    grid = [
        -0.99, -0.95, -0.8, -0.5, -0.25, -0.1, 0.0, 0.05, 0.1, 0.15,
        0.2, 0.3, 0.4, 0.5, 0.75, 1.0, 1.5, 2.0, 3.0, 5.0, 10.0, 25.0, 100.0,
    ]
    lo: float | None = None
    hi: float | None = None
    prev_r = grid[0]
    prev_f = npv(prev_r)
    if abs(prev_f) < 1e-10:
        return q2(Decimal(str(prev_r * 100.0)))

    for r in grid[1:]:
        f = npv(r)
        if abs(f) < 1e-10:
            return q2(Decimal(str(r * 100.0)))
        if (prev_f > 0 and f < 0) or (prev_f < 0 and f > 0):
            lo, hi = prev_r, r
            break
        prev_r, prev_f = r, f

    if lo is None or hi is None:
        raise ValueError("Unable to bracket XIRR root in [-99%, +10000%]")

    f_lo = npv(lo)
    x = 0.5 * (lo + hi)
    for _ in range(120):
        f_x = npv(x)
        if abs(f_x) < 1e-10 or abs(hi - lo) < 1e-12:
            break
        if (f_lo > 0 and f_x > 0) or (f_lo < 0 and f_x < 0):
            lo = x
            f_lo = f_x
        else:
            hi = x
        df_x = d_npv(x)
        if df_x != 0.0:
            newton_x = x - f_x / df_x
            if lo < newton_x < hi:
                x = newton_x
                continue
        x = 0.5 * (lo + hi)

    return q2(Decimal(str(x * 100.0)))


def audit_single_schedule(
    path: Path,
    asset_price_gross: Decimal | None,
    tax_regime: str,
    vat_rate_pct: Decimal,
    profit_tax_rate_pct: Decimal,
    loan_rate_pct: Decimal | None,
    start_date: date | None = None,
    prefer_preamble_asset_price: bool = False,
) -> ScheduleAuditResult:
    rows, declared_total_gross, preamble_asset_price = parse_schedule_file(
        path, start_date=start_date
    )
    if prefer_preamble_asset_price and preamble_asset_price is not None:
        effective_asset_price = preamble_asset_price
    elif asset_price_gross is not None:
        effective_asset_price = q2(asset_price_gross)
    elif preamble_asset_price is not None:
        effective_asset_price = preamble_asset_price
    else:
        raise ValueError(
            f"Asset price is required for {path.name}: pass --asset-price-gross or include it in the preamble"
        )
    if effective_asset_price <= ZERO:
        raise ValueError(f"Asset price must be positive for {path.name}")

    asset_price_gross = effective_asset_price
    schedule_name = path.name
    findings: list[Finding] = []

    vat_mismatch_rows: list[str] = []
    arithmetic_mismatch_rows: list[str] = []

    for row in rows:
        expected_vat = (
            q2(row.payment_gross * vat_rate_pct / (HUNDRED + vat_rate_pct))
            if vat_rate_pct > ZERO
            else ZERO
        )
        if row.explicit_vat is not None:
            row.computed_vat = row.explicit_vat
            if abs(row.explicit_vat - expected_vat) > Decimal("1.00"):
                vat_mismatch_rows.append(
                    f"строка {row.row_number} ({row.payment_date.isoformat()}): "
                    f"НДС {row.explicit_vat} vs расчетный {expected_vat} по ставке {vat_rate_pct}%"
                )
        else:
            row.computed_vat = expected_vat

        if row.explicit_net is not None and row.explicit_vat is not None:
            if abs((row.explicit_net + row.explicit_vat) - row.payment_gross) > Decimal("1.00"):
                arithmetic_mismatch_rows.append(
                    f"строка {row.row_number}: без НДС ({row.explicit_net}) + НДС ({row.explicit_vat}) != с НДС ({row.payment_gross})"
                )
            row.computed_net = row.explicit_net
        elif row.explicit_net is not None:
            row.computed_net = row.explicit_net
        else:
            row.computed_net = q2(row.payment_gross - row.computed_vat)

    total_payments_gross = q2(sum((r.payment_gross for r in rows), ZERO))
    total_vat = q2(sum((r.computed_vat for r in rows), ZERO))
    total_payments_net = q2(sum((r.computed_net for r in rows), ZERO))

    if declared_total_gross is not None and abs(total_payments_gross - declared_total_gross) > Decimal("1.00"):
        arithmetic_mismatch_rows.append(
            f"итоговая строка ({declared_total_gross} RUB) != сумма строк ({total_payments_gross} RUB)"
        )

    if vat_mismatch_rows or arithmetic_mismatch_rows:
        combined = "; ".join((vat_mismatch_rows + arithmetic_mismatch_rows)[:5])
        findings.append(
            Finding(
                rule_id="LEAS002",
                severity="high",
                title="Арифметическое расхождение или ошибка НДС в графике",
                details=combined,
                schedule_name=schedule_name,
                metric_value=f"{len(vat_mismatch_rows) + len(arithmetic_mismatch_rows)} расхожд.",
            )
        )

    # Detect unlabeled Day-0 advance when the schedule lacks an explicit 'Вид платежа' label
    if not any(r.is_advance for r in rows) and len(rows) >= 2:
        first_row = rows[0]
        if first_row.period_num == 0:
            first_row.is_advance = True
        else:
            periodic_amts = sorted(
                r.payment_gross for r in rows[1:] if not r.is_buyout and r.payment_gross > ZERO
            )
            if periodic_amts:
                mid = len(periodic_amts) // 2
                if len(periodic_amts) % 2 == 1:
                    median_periodic = periodic_amts[mid]
                else:
                    median_periodic = (periodic_amts[mid - 1] + periodic_amts[mid]) / Decimal("2")
                is_on_contract_date = (
                    start_date is not None and abs((first_row.payment_date - start_date).days) <= 5
                )
                gap_to_next = (rows[1].payment_date - first_row.payment_date).days
                expected_day0 = _subtract_one_month(rows[1].payment_date)
                is_day0_cadence = (
                    0 <= gap_to_next <= 5
                    or abs((first_row.payment_date - expected_day0).days) <= 5
                )
                if (
                    median_periodic > ZERO
                    and first_row.payment_gross >= median_periodic * Decimal("2.5")
                    and (is_on_contract_date or is_day0_cadence)
                ):
                    first_row.is_advance = True

    advance_rub = q2(sum((r.payment_gross for r in rows if r.is_advance), ZERO))
    financed_principal_rub = q2(max(asset_price_gross - advance_rub, ZERO))

    first_dt = rows[0].payment_date
    has_day0_advance = any(r.is_advance for r in rows if r.payment_date == first_dt)
    if start_date is not None:
        start_dt = start_date
    elif has_day0_advance:
        start_dt = first_dt
    else:
        # 0%-advance arrears schedule: infer origination 1 month before first payment
        start_dt = _subtract_one_month(first_dt)

    end_dt = rows[-1].payment_date
    term_days = (end_dt - start_dt).days
    term_years = Decimal(term_days) / Decimal("365") if term_days > 0 else Decimal("1")

    nominal_overpayment_rub = q2(total_payments_gross - asset_price_gross)
    nominal_annual_appreciation_pct = q2(
        (nominal_overpayment_rub / asset_price_gross / term_years) * HUNDRED
    )

    # Pre-tax XIRR cashflows: +asset_price_gross on start_dt, -payment_gross on each date
    pre_tax_cfs: list[tuple[date, Decimal]] = [(start_dt, asset_price_gross)]
    for row in rows:
        pre_tax_cfs.append((row.payment_date, -row.payment_gross))
    xirr_pre_tax_pct = solve_xirr_pct(pre_tax_cfs)

    # Separate lessor invoice VAT (vat_rate_pct) from lessee tax regime (osno / usn_15 / usn_6).
    # Spread advance profit-tax/USN shield over the accrual schedule (Art. 270(14) & 346.17 NK RF),
    # never as a Day-0 lump deduction.
    accrual_indices = [
        idx for idx, r in enumerate(rows) if not r.is_advance and not r.is_buyout
    ]
    if not accrual_indices:
        accrual_indices = [idx for idx, r in enumerate(rows) if not r.is_advance]
    if not accrual_indices:
        accrual_indices = list(range(len(rows)))

    def _distribute_financing_shield(
        base_amounts: list[Decimal],
        total_shield: Decimal,
    ) -> list[Decimal]:
        shields = [ZERO for _ in base_amounts]
        if total_shield <= ZERO or not accrual_indices:
            return shields
        advance_total = sum(
            (base_amounts[i] for i, r in enumerate(rows) if r.is_advance), ZERO
        )
        per_accrual_advance = advance_total / Decimal(len(accrual_indices))
        weights = [base_amounts[i] + per_accrual_advance for i in accrual_indices]
        total_weight = sum(weights, ZERO)
        if total_weight <= ZERO:
            equal_share = q2(total_shield / Decimal(len(accrual_indices)))
            allocated = ZERO
            for pos, row_idx in enumerate(accrual_indices):
                if pos == len(accrual_indices) - 1:
                    shields[row_idx] = q2(total_shield - allocated)
                else:
                    shields[row_idx] = equal_share
                    allocated += equal_share
            return shields
        allocated = ZERO
        for pos, (row_idx, w) in enumerate(zip(accrual_indices, weights)):
            if pos == len(accrual_indices) - 1:
                shields[row_idx] = q2(total_shield - allocated)
            else:
                share = q2(total_shield * w / total_weight)
                shields[row_idx] = share
                allocated += share
        return shields

    if tax_regime == "osno":
        tax_shield_vat_rub = total_vat
        tax_shield_profit_rub = q2(total_payments_net * profit_tax_rate_pct / HUNDRED)
        effective_cost_after_tax_rub = q2(
            total_payments_gross - tax_shield_vat_rub - tax_shield_profit_rub
        )
        asset_price_net = (
            q2(asset_price_gross * HUNDRED / (HUNDRED + vat_rate_pct))
            if vat_rate_pct > ZERO
            else asset_price_gross
        )
        purchase_dep_shield = q2(asset_price_net * profit_tax_rate_pct / HUNDRED)
        outright_purchase_after_tax_rub = q2(asset_price_net - purchase_dep_shield)
        net_overpayment = total_payments_net - asset_price_net
        fin_shield_total = (
            q2(net_overpayment * profit_tax_rate_pct / HUNDRED)
            if net_overpayment > ZERO
            else ZERO
        )
        base_outflows = [row.computed_net for row in rows]
        row_shields = _distribute_financing_shield(base_outflows, fin_shield_total)
        after_tax_cfs: list[tuple[date, Decimal]] = [(start_dt, asset_price_net)]
        for row, base_amt, shield_amt in zip(rows, base_outflows, row_shields):
            after_tax_cfs.append((row.payment_date, -q2(base_amt - shield_amt)))
        xirr_after_tax_pct = solve_xirr_pct(after_tax_cfs)
        loan_rate_after_tax_pct = (
            q2(loan_rate_pct * (HUNDRED - profit_tax_rate_pct) / HUNDRED)
            if loan_rate_pct is not None
            else None
        )
    elif tax_regime == "usn_income_expense_15":
        tax_shield_vat_rub = ZERO
        usn_rate = Decimal("15")
        tax_shield_profit_rub = q2(total_payments_gross * usn_rate / HUNDRED)
        effective_cost_after_tax_rub = q2(total_payments_gross - tax_shield_profit_rub)
        purchase_usn_shield = q2(asset_price_gross * usn_rate / HUNDRED)
        outright_purchase_after_tax_rub = q2(asset_price_gross - purchase_usn_shield)
        fin_shield_total = (
            q2(nominal_overpayment_rub * usn_rate / HUNDRED)
            if nominal_overpayment_rub > ZERO
            else ZERO
        )
        base_outflows = [row.payment_gross for row in rows]
        row_shields = _distribute_financing_shield(base_outflows, fin_shield_total)
        after_tax_cfs = [(start_dt, asset_price_gross)]
        for row, base_amt, shield_amt in zip(rows, base_outflows, row_shields):
            after_tax_cfs.append((row.payment_date, -q2(base_amt - shield_amt)))
        xirr_after_tax_pct = solve_xirr_pct(after_tax_cfs)
        loan_rate_after_tax_pct = (
            q2(loan_rate_pct * (HUNDRED - usn_rate) / HUNDRED)
            if loan_rate_pct is not None
            else None
        )
    else:
        # usn_income_6: zero VAT shield, zero profit/USN tax shield
        tax_shield_vat_rub = ZERO
        tax_shield_profit_rub = ZERO
        effective_cost_after_tax_rub = total_payments_gross
        outright_purchase_after_tax_rub = q2(asset_price_gross)
        xirr_after_tax_pct = xirr_pre_tax_pct
        loan_rate_after_tax_pct = q2(loan_rate_pct) if loan_rate_pct is not None else None

    net_overpayment_vs_purchase_after_tax_rub = q2(
        effective_cost_after_tax_rub - outright_purchase_after_tax_rub
    )

    # LEAS001 (critical): Hidden true effective rate
    spread_pp = q2(xirr_pre_tax_pct - nominal_annual_appreciation_pct)
    if xirr_pre_tax_pct > Decimal("35.00") or spread_pp > Decimal("12.00"):
        reasons: list[str] = []
        if xirr_pre_tax_pct > Decimal("35.00"):
            reasons.append(f"XIRR до налогов {xirr_pre_tax_pct}% > 35.00%")
        if spread_pp > Decimal("12.00"):
            reasons.append(
                f"разрыв XIRR ({xirr_pre_tax_pct}%) и маркетингового удорожания "
                f"({nominal_annual_appreciation_pct}%) составляет {spread_pp} п.п. > 12.00 п.п."
            )
        findings.append(
            Finding(
                rule_id="LEAS001",
                severity="critical",
                title="Скрытая завышенная эффективная ставка (XIRR)",
                details="; ".join(reasons),
                schedule_name=schedule_name,
                metric_value=f"XIRR {xirr_pre_tax_pct}% (разрыв {spread_pp} п.п.)",
            )
        )

    # LEAS003 (high): Buyout payment risk
    explicit_buyout_sum = q2(sum((r.buyout_gross for r in rows if r.buyout_gross > ZERO), ZERO))
    if explicit_buyout_sum > ZERO:
        buyout_gross = explicit_buyout_sum
    else:
        last_amt = rows[-1].payment_gross
        if ZERO < last_amt < Decimal("1000.00") or last_amt > q2(asset_price_gross * Decimal("0.25")):
            buyout_gross = last_amt
        else:
            buyout_gross = ZERO

    balloon_threshold = q2(asset_price_gross * Decimal("0.25"))
    if ZERO < buyout_gross < Decimal("1000.00"):
        findings.append(
            Finding(
                rule_id="LEAS003",
                severity="high",
                title="Риск переквалификации аванса ФНС из-за номинального выкупа",
                details=(
                    f"Выкупной платеж {buyout_gross} RUB меньше 1000.00 RUB: "
                    "налоговые органы могут оспорить выделение выкупной стоимости и "
                    "переквалифицировать часть лизинговых платежей в авансы."
                ),
                schedule_name=schedule_name,
                metric_value=f"{buyout_gross} RUB",
            )
        )
    elif buyout_gross > balloon_threshold:
        buyout_pct = q2(buyout_gross / asset_price_gross * HUNDRED)
        findings.append(
            Finding(
                rule_id="LEAS003",
                severity="high",
                title="Баллонный выкупной платеж (> 25% стоимости актива)",
                details=(
                    f"Выкупной платеж {buyout_gross} RUB ({buyout_pct}% от стоимости актива) "
                    f"превышает порог 25% ({balloon_threshold} RUB): высокий риск кассового разрыва в конце срока."
                ),
                schedule_name=schedule_name,
                metric_value=f"{buyout_gross} RUB ({buyout_pct}%)",
            )
        )

    # LEAS004 (high): Heavily front-loaded schedule (> 60% in first 35% of term)
    if term_days > 0 and total_payments_gross > ZERO:
        cutoff_days = term_days * 0.35
        front_sum = q2(
            sum(
                (r.payment_gross for r in rows if (r.payment_date - start_dt).days <= cutoff_days),
                ZERO,
            )
        )
        front_loaded_share_pct = q2(front_sum / total_payments_gross * HUNDRED)
        if front_loaded_share_pct > Decimal("60.00"):
            findings.append(
                Finding(
                    rule_id="LEAS004",
                    severity="high",
                    title="Перегруженный старт графика (front-loading)",
                    details=(
                        f"За первые 35% срока договора уплачивается {front_loaded_share_pct}% "
                        f"({front_sum} RUB из {total_payments_gross} RUB), что превышает порог 60.00%."
                    ),
                    schedule_name=schedule_name,
                    metric_value=f"{front_loaded_share_pct}%",
                )
            )
    else:
        front_loaded_share_pct = ZERO

    # LEAS005 (medium): Tax-shield mismatch & apples-to-apples bank loan comparison
    leas005_reasons: list[str] = []
    if tax_regime == "usn_income_6":
        leas005_reasons.append(
            "на режиме УСН 6% (Доходы) налоговый щит по НДС (0.00 RUB) и налогу на прибыль (0.00 RUB) отсутствует"
        )
    if loan_rate_pct is not None and loan_rate_after_tax_pct is not None:
        if xirr_after_tax_pct > loan_rate_after_tax_pct:
            leas005_reasons.append(
                f"эффективная ставка после налогов ({xirr_after_tax_pct}%) выше ставки банковского кредита после налогов ({loan_rate_after_tax_pct}%)"
            )
        if xirr_pre_tax_pct > loan_rate_pct:
            leas005_reasons.append(
                f"ставка до налогов ({xirr_pre_tax_pct}%) выше ставки банковского кредита до налогов ({q2(loan_rate_pct)}%)"
            )
    if leas005_reasons:
        findings.append(
            Finding(
                rule_id="LEAS005",
                severity="medium",
                title="Неэффективность налогового щита или проигрыш кредиту",
                details="; ".join(leas005_reasons),
                schedule_name=schedule_name,
                metric_value=f"XIRR после налогов {xirr_after_tax_pct}%",
            )
        )

    return ScheduleAuditResult(
        schedule_name=schedule_name,
        source_path=path.name if path.is_absolute() else path.as_posix(),
        row_count=len(rows),
        start_date=start_dt.isoformat(),
        end_date=end_dt.isoformat(),
        term_days=term_days,
        asset_price_gross=q2(asset_price_gross),
        tax_regime=tax_regime,
        vat_rate_pct=q2(vat_rate_pct),
        profit_tax_rate_pct=q2(profit_tax_rate_pct),
        loan_rate_pct=q2(loan_rate_pct) if loan_rate_pct is not None else None,
        loan_rate_after_tax_pct=loan_rate_after_tax_pct,
        total_payments_gross=total_payments_gross,
        total_vat=total_vat,
        total_payments_net=total_payments_net,
        nominal_overpayment_rub=nominal_overpayment_rub,
        nominal_annual_appreciation_pct=nominal_annual_appreciation_pct,
        xirr_pre_tax_pct=xirr_pre_tax_pct,
        tax_shield_vat_rub=tax_shield_vat_rub,
        tax_shield_profit_rub=tax_shield_profit_rub,
        xirr_after_tax_pct=xirr_after_tax_pct,
        effective_cost_after_tax_rub=effective_cost_after_tax_rub,
        outright_purchase_after_tax_rub=outright_purchase_after_tax_rub,
        net_overpayment_vs_purchase_after_tax_rub=net_overpayment_vs_purchase_after_tax_rub,
        buyout_gross=buyout_gross,
        front_loaded_share_pct=front_loaded_share_pct,
        advance_rub=advance_rub,
        financed_principal_rub=financed_principal_rub,
        findings=findings,
    )


def collect_input_files(input_path: Path) -> list[Path]:
    if not input_path.exists():
        raise FileNotFoundError(f"Input path does not exist: {input_path}")
    if input_path.is_file():
        if input_path.suffix.lower() not in SUPPORTED_EXTENSIONS:
            raise ValueError(f"Unsupported file extension: {input_path.suffix}")
        return [input_path]
    if input_path.is_dir():
        files = sorted(
            p
            for p in input_path.iterdir()
            if p.is_file() and p.suffix.lower() in SUPPORTED_EXTENSIONS
        )
        if not files:
            raise ValueError(f"No supported schedule files (.csv/.tsv/.xlsx) found in {input_path}")
        return files
    raise ValueError(f"Invalid input path: {input_path}")


def result_to_dict(res: ScheduleAuditResult) -> dict[str, Any]:
    return {
        "rank": res.rank,
        "schedule_name": res.schedule_name,
        "source_path": res.source_path,
        "row_count": res.row_count,
        "start_date": res.start_date,
        "end_date": res.end_date,
        "term_days": res.term_days,
        "asset_price_gross": str(res.asset_price_gross),
        "tax_regime": res.tax_regime,
        "vat_rate_pct": str(res.vat_rate_pct),
        "profit_tax_rate_pct": str(res.profit_tax_rate_pct),
        "loan_rate_pct": str(res.loan_rate_pct) if res.loan_rate_pct is not None else None,
        "loan_rate_after_tax_pct": (
            str(res.loan_rate_after_tax_pct) if res.loan_rate_after_tax_pct is not None else None
        ),
        "total_payments_gross": str(res.total_payments_gross),
        "total_vat": str(res.total_vat),
        "total_payments_net": str(res.total_payments_net),
        "nominal_overpayment_rub": str(res.nominal_overpayment_rub),
        "nominal_annual_appreciation_pct": str(res.nominal_annual_appreciation_pct),
        "xirr_pre_tax_pct": str(res.xirr_pre_tax_pct),
        "tax_shield_vat_rub": str(res.tax_shield_vat_rub),
        "tax_shield_profit_rub": str(res.tax_shield_profit_rub),
        "xirr_after_tax_pct": str(res.xirr_after_tax_pct),
        "effective_cost_after_tax_rub": str(res.effective_cost_after_tax_rub),
        "outright_purchase_after_tax_rub": str(res.outright_purchase_after_tax_rub),
        "net_overpayment_vs_purchase_after_tax_rub": str(
            res.net_overpayment_vs_purchase_after_tax_rub
        ),
        "buyout_gross": str(res.buyout_gross),
        "front_loaded_share_pct": str(res.front_loaded_share_pct),
        "advance_rub": str(res.advance_rub),
        "financed_principal_rub": str(res.financed_principal_rub),
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity,
                "title": f.title,
                "details": f.details,
                "metric_value": f.metric_value,
            }
            for f in res.findings
        ],
    }


def write_outputs(results: list[ScheduleAuditResult], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    all_findings = [f for r in results for f in r.findings]
    severity_counts = {
        "critical": sum(1 for f in all_findings if f.severity == "critical"),
        "high": sum(1 for f in all_findings if f.severity == "high"),
        "medium": sum(1 for f in all_findings if f.severity == "medium"),
    }

    payload = {
        "tool": "ru-lease-lizing-schedule-audit",
        "version": "1.0.0",
        "schedules_count": len(results),
        "best_schedule": results[0].schedule_name if results else None,
        "severity_counts": severity_counts,
        "schedules": [result_to_dict(r) for r in results],
    }

    (out_dir / "leasing_schedule_audit.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    # Write CSV with formula injection protection
    csv_path = out_dir / "leasing_schedule_audit.csv"
    fieldnames = [
        "rank",
        "schedule_name",
        "tax_regime",
        "asset_price_gross",
        "total_payments_gross",
        "total_vat",
        "total_payments_net",
        "nominal_overpayment_rub",
        "nominal_annual_appreciation_pct",
        "xirr_pre_tax_pct",
        "tax_shield_vat_rub",
        "tax_shield_profit_rub",
        "xirr_after_tax_pct",
        "loan_rate_pct",
        "loan_rate_after_tax_pct",
        "effective_cost_after_tax_rub",
        "outright_purchase_after_tax_rub",
        "net_overpayment_vs_purchase_after_tax_rub",
        "buyout_gross",
        "front_loaded_share_pct",
        "findings_codes",
        "findings_summary",
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, delimiter=";")
        writer.writeheader()
        for r in results:
            codes = ", ".join(f.rule_id for f in r.findings)
            summary = " | ".join(f"[{f.rule_id}/{f.severity}] {f.details}" for f in r.findings)
            row_dict = {
                "rank": r.rank,
                "schedule_name": r.schedule_name,
                "tax_regime": r.tax_regime,
                "asset_price_gross": str(r.asset_price_gross),
                "total_payments_gross": str(r.total_payments_gross),
                "total_vat": str(r.total_vat),
                "total_payments_net": str(r.total_payments_net),
                "nominal_overpayment_rub": str(r.nominal_overpayment_rub),
                "nominal_annual_appreciation_pct": str(r.nominal_annual_appreciation_pct),
                "xirr_pre_tax_pct": str(r.xirr_pre_tax_pct),
                "tax_shield_vat_rub": str(r.tax_shield_vat_rub),
                "tax_shield_profit_rub": str(r.tax_shield_profit_rub),
                "xirr_after_tax_pct": str(r.xirr_after_tax_pct),
                "loan_rate_pct": str(r.loan_rate_pct) if r.loan_rate_pct is not None else "",
                "loan_rate_after_tax_pct": (
                    str(r.loan_rate_after_tax_pct) if r.loan_rate_after_tax_pct is not None else ""
                ),
                "effective_cost_after_tax_rub": str(r.effective_cost_after_tax_rub),
                "outright_purchase_after_tax_rub": str(r.outright_purchase_after_tax_rub),
                "net_overpayment_vs_purchase_after_tax_rub": str(
                    r.net_overpayment_vs_purchase_after_tax_rub
                ),
                "buyout_gross": str(r.buyout_gross),
                "front_loaded_share_pct": str(r.front_loaded_share_pct),
                "findings_codes": codes,
                "findings_summary": summary,
            }
            writer.writerow({k: sanitize_csv_cell(v) for k, v in row_dict.items()})

    # Write Markdown report
    md_lines: list[str] = [
        "# Отчет аудита графика лизинговых платежей",
        "",
        f"- Проверено графиков: **{len(results)}**",
        f"- Лучшее предложение по XIRR после налогов: **{results[0].schedule_name}** ({results[0].xirr_after_tax_pct}%)",
        f"- Нарушения: `critical={severity_counts['critical']}`, `high={severity_counts['high']}`, `medium={severity_counts['medium']}`",
        "",
        "## Сводная таблица предложений (ранжирование по XIRR после налогов)",
        "",
        "| Ранг | График | Итого с НДС, RUB | Удорожание %/год | XIRR до налогов, % | Щит НДС, RUB | Щит прибыль/УСН, RUB | XIRR после налогов, % | Эфф. стоимость, RUB | Риски |",
        "|---:|---|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for r in results:
        codes = ", ".join(f.rule_id for f in r.findings) if r.findings else "OK"
        md_lines.append(
            f"| {r.rank} | {r.schedule_name} | {r.total_payments_gross} | "
            f"{r.nominal_annual_appreciation_pct}% | {r.xirr_pre_tax_pct}% | "
            f"{r.tax_shield_vat_rub} | {r.tax_shield_profit_rub} | "
            f"{r.xirr_after_tax_pct}% | {r.effective_cost_after_tax_rub} | {codes} |"
        )

    md_lines.append("")
    md_lines.append("## Детализация по графикам")
    for r in results:
        md_lines.extend(
            [
                "",
                f"### {r.rank}. {r.schedule_name}",
                f"- Период: `{r.start_date}` .. `{r.end_date}` ({r.term_days} дн., строк: {r.row_count})",
                f"- Стоимость предмета лизинга с НДС: **{r.asset_price_gross} RUB**",
                f"- Налоговый режим лизингополучателя: `{r.tax_regime}` (ставка НДС лизингодателя в графике `{r.vat_rate_pct}%`, налог на прибыль `{r.profit_tax_rate_pct}%`)",
                f"- Сумма платежей с НДС: **{r.total_payments_gross} RUB** (в т.ч. НДС **{r.total_vat} RUB**, без НДС **{r.total_payments_net} RUB**)",
                f"- Номинальная переплата: **{r.nominal_overpayment_rub} RUB** (маркетинговое удорожание **{r.nominal_annual_appreciation_pct}% в год**)",
                f"- Честный XIRR до налогов: **{r.xirr_pre_tax_pct}%**",
                f"- Налоговый щит: НДС **{r.tax_shield_vat_rub} RUB**, прибыль/УСН **{r.tax_shield_profit_rub} RUB** (аванс распределен по графику начислений, ст. 270(14) и 346.17 НК РФ)",
                f"- Честный XIRR после налогов: **{r.xirr_after_tax_pct}%**",
                f"- Эффективная стоимость лизинга после налоговых щитов: **{r.effective_cost_after_tax_rub} RUB**",
                f"- Покупка за собственные средства после налогов (вычет НДС + амортизация): **{r.outright_purchase_after_tax_rub} RUB**",
                f"- Чистая переплата лизинга vs покупка (после налогов): **{r.net_overpayment_vs_purchase_after_tax_rub} RUB**",
                f"- Выкупной платеж: **{r.buyout_gross} RUB** | Доля платежей за первые 35% срока: **{r.front_loaded_share_pct}%**",
            ]
        )
        if r.loan_rate_pct is not None:
            md_lines.append(
                f"- Бенчмарк банковского кредита: **{r.loan_rate_pct}%** до налогов / **{r.loan_rate_after_tax_pct}%** после налогов"
            )
        if r.findings:
            md_lines.append("- Выявленные замечания:")
            for f in r.findings:
                md_lines.append(f"  - **`{f.rule_id}` ({f.severity})**: {f.title} - {f.details}")
        else:
            md_lines.append("- Выявленные замечания: **не обнаружены**")

    (out_dir / "leasing_schedule_audit.md").write_text(
        "\n".join(md_lines) + "\n",
        encoding="utf-8",
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Детерминированный аудит графиков лизинговых платежей (РФ): XIRR, налоговые щиты и правила LEAS001..LEAS005."
    )
    parser.add_argument("--input", required=True, type=Path, help="Путь к файлу (.csv/.tsv/.xlsx) или папке с графиками")
    parser.add_argument(
        "--asset-price-gross",
        default=None,
        type=str,
        help="Стоимость предмета лизинга с НДС (Decimal; опционально, если указана в преамбуле файла)",
    )
    parser.add_argument(
        "--start-date",
        "--contract-date",
        dest="start_date",
        default=None,
        type=str,
        help="Опциональная дата начала/выдачи договора YYYY-MM-DD (если не задана на графике без аванса, вычисляется за 1 месяц до 1-го платежа)",
    )
    parser.add_argument("--tax-regime", default="osno", choices=VALID_TAX_REGIMES, help="Налоговый режим лизингополучателя (default: osno)")
    parser.add_argument("--vat-rate", default="22", choices=VALID_VAT_RATES, help="Ставка НДС лизингодателя в счетах/графике в %% (default: 22)")
    parser.add_argument("--profit-tax-rate", default="25", type=str, help="Ставка налога на прибыль в %% (default: 25)")
    parser.add_argument("--loan-rate-pct", default=None, type=str, help="Опциональная ставка банковского кредита в %% годовых (до налогов)")
    parser.add_argument("--out-dir", default=Path("leasing_audit_out"), type=Path, help="Директория для отчетов JSON/MD/CSV")
    parser.add_argument("--strict", action="store_true", help="Вернуть код 2 при наличии critical или high замечаний")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 1

    asset_price: Decimal | None = None
    if args.asset_price_gross is not None:
        asset_price = parse_decimal(args.asset_price_gross)
        if asset_price is None or asset_price <= ZERO:
            print("Error: --asset-price-gross must be a positive number.", file=sys.stderr)
            return 1

    start_date_val: date | None = None
    if args.start_date is not None:
        try:
            start_date_val = date.fromisoformat(args.start_date.strip())
        except ValueError:
            print("Error: --start-date must be in YYYY-MM-DD format.", file=sys.stderr)
            return 1

    profit_tax_rate = parse_decimal(args.profit_tax_rate)
    if profit_tax_rate is None or profit_tax_rate < ZERO or profit_tax_rate > HUNDRED:
        print("Error: --profit-tax-rate must be between 0 and 100.", file=sys.stderr)
        return 1

    loan_rate_pct: Decimal | None = None
    if args.loan_rate_pct is not None:
        loan_rate_pct = parse_decimal(args.loan_rate_pct)
        if loan_rate_pct is None or loan_rate_pct < ZERO:
            print("Error: --loan-rate-pct must be a non-negative number.", file=sys.stderr)
            return 1

    vat_rate_pct = Decimal(args.vat_rate)

    try:
        files = collect_input_files(args.input)
        is_dir_mode = args.input.is_dir()
        results = [
            audit_single_schedule(
                path=f,
                asset_price_gross=asset_price,
                tax_regime=args.tax_regime,
                vat_rate_pct=vat_rate_pct,
                profit_tax_rate_pct=profit_tax_rate,
                loan_rate_pct=loan_rate_pct,
                start_date=start_date_val,
                prefer_preamble_asset_price=is_dir_mode,
            )
            for f in files
        ]
    except (OSError, ValueError, zipfile.BadZipFile, ET.ParseError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    results.sort(
        key=lambda r: (r.xirr_after_tax_pct, r.effective_cost_after_tax_rub, r.schedule_name)
    )
    for idx, res in enumerate(results, start=1):
        res.rank = idx

    write_outputs(results, args.out_dir)

    has_blocking = any(
        f.severity in ("critical", "high") for r in results for f in r.findings
    )
    if args.strict and has_blocking:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
