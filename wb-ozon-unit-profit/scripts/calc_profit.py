#!/usr/bin/env python3
"""Deterministic real net profit & unit-economics calculator for Wildberries and Ozon seller reports."""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any
from zipfile import BadZipFile

try:
    import openpyxl  # type: ignore
    from openpyxl.utils.exceptions import InvalidFileException  # type: ignore
except ImportError:  # pragma: no cover - optional dependency
    openpyxl = None
    InvalidFileException = ValueError  # type: ignore


QUANT = Decimal("0.01")
ZERO = Decimal("0.00")
HUNDRED = Decimal("100.00")
ENCODINGS = ("utf-8-sig", "utf-8", "cp1251", "cp866")

REPORT_ALIASES: dict[str, tuple[str, ...]] = {
    "sku": (
        "артикул поставщика", "артикул продавца", "артикул", "код товара",
        "offer_id", "sa_name", "sku", "vendor_code",
    ),
    "marketplace": ("маркетплейс", "площадка", "мп", "marketplace", "channel"),
    "title": ("наименование", "название товара", "предмет", "товар", "title", "name"),
    "op_type": (
        "обоснование для оплаты", "тип документа", "тип начисления",
        "тип операции", "операция", "op_type", "operation",
    ),
    "qty": ("кол-во", "количество", "продано шт", "продажи шт", "qty", "quantity", "sold_qty"),
    "returns_qty": ("возвраты шт", "количество возвратов", "возврат шт", "returns_qty"),
    "gross_sales": (
        "вайлдберриз реализовал товар (пр)", "реализовано", "сумма продаж",
        "выручка", "начислено за продажу", "розничная сумма", "gross_sales", "revenue",
    ),
    "returns_amount": ("сумма возвратов", "возвраты руб", "возвраты", "returns_amount"),
    "commission": (
        "комиссия", "вознаграждение вб", "вознаграждение маркетплейса",
        "комиссия мп", "commission", "mp_commission",
    ),
    "ppvz_for_pay": (
        "к перечислению продавцу за реализованный товар",
        "к перечислению за товар", "ppvz_for_pay",
    ),
    "logistics": (
        "услуги по доставке товара покупателю", "логистика", "доставка",
        "стоимость логистики", "logistics", "delivery",
    ),
    "storage": ("хранение", "стоимость хранения", "storage"),
    "acquiring": ("эквайринг", "вознаграждение за эквайринг", "acquiring"),
    "penalties": ("общая сумма штрафов", "штрафы", "прочие удержания", "удержания", "penalties"),
    "ads": ("реклама", "продвижение", "трафареты", "автореклама", "расход на рекламу", "ads", "ads_spend"),
}

COGS_ALIASES: dict[str, tuple[str, ...]] = {
    "sku": ("артикул поставщика", "артикул продавца", "артикул", "offer_id", "sku"),
    "unit_cogs": ("себестоимость ед.", "себестоимость", "закупка", "закупочная цена", "unit_cogs", "cogs"),
    "packaging": ("упаковка", "фулфилмент", "маркировка", "упаковка и фф", "packaging", "fulfillment"),
    "ads_spend": ("реклама", "расход на рекламу", "продвижение", "ads_spend", "ads"),
}


@dataclass
class SkuBucket:
    marketplace: str
    sku: str
    title: str = ""
    sold_qty: int = 0
    returned_qty: int = 0
    gross_revenue: Decimal = ZERO
    returns_revenue: Decimal = ZERO
    commission: Decimal = ZERO
    logistics: Decimal = ZERO
    storage: Decimal = ZERO
    acquiring: Decimal = ZERO
    penalties: Decimal = ZERO
    ads: Decimal = ZERO


def q2(value: Decimal) -> Decimal:
    return value.quantize(QUANT, rounding=ROUND_HALF_UP)


def csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
        return "'" + text
    return text


def normalize_header(header: Any) -> str:
    return re.sub(r"\s+", " ", str(header or "").strip().casefold())


def normalize_sku(value: Any) -> str:
    return str(value or "").strip()


def parse_decimal(value: Any, default_zero: bool = False) -> Decimal:
    if value is None or (isinstance(value, str) and not value.strip()):
        if default_zero:
            return ZERO
        raise ValueError("пустое числовое значение")
    if isinstance(value, (int, float, Decimal)):
        return q2(Decimal(str(value)))

    text = str(value).strip()
    negative = False
    if text.startswith("(") and text.endswith(")"):
        negative = True
        text = text[1:-1].strip()
    text = re.sub(r"(?:руб\.?|₽|р\.?|%)", "", text, flags=re.IGNORECASE)
    text = text.replace("\u00a0", "").replace("\u202f", "").replace(" ", "")
    if not text or text in ("-", "\u2014", "\u2013", "--"):
        if default_zero:
            return ZERO
        raise ValueError(f"некорректное число: {value!r}")
    if "," in text and "." in text:
        if text.rfind(",") > text.rfind("."):
            text = text.replace(".", "").replace(",", ".")
        else:
            text = text.replace(",", "")
    elif "," in text:
        text = text.replace(",", ".")
    try:
        dec = Decimal(text)
    except InvalidOperation as exc:
        raise ValueError(f"некорректная сумма: {value!r}") from exc
    if negative:
        dec = -abs(dec)
    return q2(dec)


def parse_int(value: Any, default: int = 0) -> int:
    if value is None or (isinstance(value, str) and not value.strip()):
        return default
    return int(parse_decimal(value, default_zero=True))


def read_table(path: Path) -> tuple[list[str], list[dict[str, Any]], str]:
    if not path.exists():
        raise FileNotFoundError(f"Файл не найден: {path}")
    suffix = path.suffix.casefold()
    if suffix in (".xlsx", ".xlsm"):
        if openpyxl is None:
            raise RuntimeError("Для чтения .xlsx требуется пакет openpyxl (pip install openpyxl).")
        try:
            wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
        except (BadZipFile, InvalidFileException, KeyError, ET.ParseError, OSError) as exc:
            raise ValueError(f"Не удалось прочитать XLSX-файл {path}: {exc}") from exc
        try:
            ws = wb.active
            if ws is None:
                raise ValueError(f"XLSX-файл не содержит активного листа: {path}")
            rows_iter = ws.iter_rows(values_only=True)
            header_row = next(rows_iter, None)
            if not header_row:
                raise ValueError(f"Пустой XLSX-файл: {path}")
            headers = [str(c).strip() if c is not None else f"col_{i}" for i, c in enumerate(header_row)]
            records = []
            for row in rows_iter:
                if row is None or all(v is None or str(v).strip() == "" for v in row):
                    continue
                records.append({headers[i]: (row[i] if i < len(row) else None) for i in range(len(headers))})
            return headers, records, "xlsx"
        except (BadZipFile, InvalidFileException, KeyError, ET.ParseError, OSError) as exc:
            raise ValueError(f"Ошибка чтения XLSX-файла {path}: {exc}") from exc
        finally:
            wb.close()

    raw_bytes = path.read_bytes()
    decoded: str | None = None
    used_enc = "utf-8"
    for enc in ENCODINGS:
        try:
            decoded = raw_bytes.decode(enc)
            used_enc = enc
            break
        except UnicodeDecodeError:
            continue
    if decoded is None:
        raise ValueError(f"Не удалось декодировать файл {path} (проверены {', '.join(ENCODINGS)})")

    lines = [ln for ln in decoded.splitlines() if ln.strip()]
    if not lines:
        raise ValueError(f"Пустой CSV-файл: {path}")
    sample = "\n".join(lines[:10])
    delimiter = ";" if sample.count(";") >= sample.count(",") and sample.count(";") >= sample.count("\t") else (
        "\t" if sample.count("\t") > sample.count(",") else ","
    )
    reader = csv.DictReader(lines, delimiter=delimiter)
    if not reader.fieldnames:
        raise ValueError(f"Не найдены заголовки столбцов в {path}")
    headers = [h.strip() for h in reader.fieldnames if h is not None]
    records = []
    for row in reader:
        cleaned = {k.strip(): v for k, v in row.items() if k is not None}
        if any(str(v or "").strip() for v in cleaned.values()):
            records.append(cleaned)
    return headers, records, f"{used_enc} (sep={delimiter!r})"


def parse_override_map(spec: str | None) -> dict[str, str]:
    if not spec:
        return {}
    mapping: dict[str, str] = {}
    for pair in spec.split(","):
        if "=" not in pair:
            raise ValueError(f"Некорректный формат маппинга: {pair!r}; ожидается field=ColumnName")
        key, col = pair.split("=", 1)
        mapping[key.strip()] = col.strip()
    return mapping


def resolve_columns(
    headers: list[str],
    aliases: dict[str, tuple[str, ...]],
    overrides: dict[str, str] | None = None,
) -> dict[str, str]:
    norm_to_orig = {normalize_header(h): h for h in headers}
    resolved: dict[str, str] = {}
    for field_name, user_col in (overrides or {}).items():
        if user_col in headers:
            resolved[field_name] = user_col
        elif normalize_header(user_col) in norm_to_orig:
            resolved[field_name] = norm_to_orig[normalize_header(user_col)]
        else:
            raise ValueError(f"Колонка {user_col!r} для поля {field_name!r} не найдена в {headers}")

    used = set(resolved.values())
    for field_name, cands in aliases.items():
        if field_name in resolved:
            continue
        for cand in cands:
            orig = norm_to_orig.get(normalize_header(cand))
            if orig and orig not in used:
                resolved[field_name] = orig
                used.add(orig)
                break
    return resolved


def load_cogs(path: Path | None, overrides: dict[str, str] | None = None) -> tuple[dict[str, dict[str, Decimal]], str]:
    if path is None:
        return {}, "not_provided"
    headers, rows, fmt = read_table(path)
    cols = resolve_columns(headers, COGS_ALIASES, overrides)
    for req in ("sku", "unit_cogs"):
        if req not in cols:
            raise ValueError(f"В справочнике себестоимости не найдена колонка {req!r}. Заголовки: {headers}")
    catalog: dict[str, dict[str, Decimal]] = {}
    for row in rows:
        sku = normalize_sku(row.get(cols["sku"]))
        if not sku:
            continue
        catalog[sku.casefold()] = {
            "unit_cogs": abs(parse_decimal(row.get(cols["unit_cogs"]), default_zero=True)),
            "packaging": abs(parse_decimal(row.get(cols["packaging"]), default_zero=True)) if "packaging" in cols else ZERO,
            "ads_spend": abs(parse_decimal(row.get(cols["ads_spend"]), default_zero=True)) if "ads_spend" in cols else ZERO,
        }
    return catalog, fmt


def infer_marketplace(raw_mp: Any, headers: list[str], default_mp: str) -> str:
    text = str(raw_mp or "").strip()
    if text:
        low = text.casefold()
        if "wb" in low or "wildberries" in low or "вб" in low or "вайлд" in low:
            return "WB"
        if "ozon" in low or "озон" in low:
            return "Ozon"
        return text
    if default_mp != "auto":
        return default_mp.upper() if default_mp.casefold() == "wb" else default_mp.capitalize()
    joined = " ".join(normalize_header(h) for h in headers)
    if "вайлдберриз" in joined or "ppvz" in joined or "обоснование для оплаты" in joined:
        return "WB"
    if "озон" in joined or "ozon" in joined or "тип начисления" in joined:
        return "Ozon"
    return "MP"


def load_report(
    path: Path,
    *,
    overrides: dict[str, str] | None = None,
    default_marketplace: str = "auto",
) -> tuple[dict[tuple[str, str], SkuBucket], str]:
    headers, rows, fmt = read_table(path)
    cols = resolve_columns(headers, REPORT_ALIASES, overrides)
    if "sku" not in cols:
        raise ValueError(f"В отчёте реализации не найдена обязательная колонка артикула ('sku'). Заголовки: {headers}")
    if "gross_sales" not in cols and "ppvz_for_pay" not in cols:
        raise ValueError(f"В отчёте реализации не найдена колонка выручки/продаж ('gross_sales'). Заголовки: {headers}")

    buckets: dict[tuple[str, str], SkuBucket] = {}
    for row in rows:
        sku = normalize_sku(row.get(cols["sku"]))
        if not sku:
            continue
        mp = infer_marketplace(row.get(cols["marketplace"]) if "marketplace" in cols else None, headers, default_marketplace)
        key = (mp, sku)
        bucket = buckets.get(key)
        if bucket is None:
            bucket = SkuBucket(marketplace=mp, sku=sku)
            buckets[key] = bucket
        if "title" in cols and not bucket.title:
            bucket.title = str(row.get(cols["title"], "") or "").strip()

        op_raw = str(row.get(cols["op_type"], "") or "").strip().casefold() if "op_type" in cols else ""
        qty = abs(parse_int(row.get(cols["qty"]), 0)) if "qty" in cols else 0
        ret_qty_col = abs(parse_int(row.get(cols["returns_qty"]), 0)) if "returns_qty" in cols else 0
        gross_col = parse_decimal(row.get(cols["gross_sales"]), default_zero=True) if "gross_sales" in cols else ZERO
        ret_amt_col = abs(parse_decimal(row.get(cols["returns_amount"]), default_zero=True)) if "returns_amount" in cols else ZERO
        comm_col = parse_decimal(row.get(cols["commission"]), default_zero=True) if "commission" in cols else ZERO
        ppvz_col = parse_decimal(row.get(cols["ppvz_for_pay"]), default_zero=True) if "ppvz_for_pay" in cols else ZERO
        log_col = abs(parse_decimal(row.get(cols["logistics"]), default_zero=True)) if "logistics" in cols else ZERO
        stor_col = abs(parse_decimal(row.get(cols["storage"]), default_zero=True)) if "storage" in cols else ZERO
        acq_col = abs(parse_decimal(row.get(cols["acquiring"]), default_zero=True)) if "acquiring" in cols else ZERO
        pen_col = abs(parse_decimal(row.get(cols["penalties"]), default_zero=True)) if "penalties" in cols else ZERO
        ads_col = abs(parse_decimal(row.get(cols["ads"]), default_zero=True)) if "ads" in cols else ZERO

        is_return_row = bool(op_raw) and ("возврат" in op_raw or "return" in op_raw or "сторно" in op_raw)
        is_sale_row = (not op_raw) or ("продаж" in op_raw or "sale" in op_raw or "реализ" in op_raw)

        if is_return_row:
            bucket.returned_qty += qty if qty > 0 else (ret_qty_col if ret_qty_col > 0 else 1)
            ret_val = abs(gross_col) if abs(gross_col) > ZERO else ret_amt_col
            bucket.returns_revenue += ret_val
            if "commission" in cols:
                bucket.commission -= abs(comm_col)
            elif "ppvz_for_pay" in cols and abs(ppvz_col) > ZERO and ret_val > ZERO:
                bucket.commission -= max(ZERO, ret_val - abs(ppvz_col))
        elif is_sale_row:
            bucket.sold_qty += qty
            bucket.returned_qty += ret_qty_col
            bucket.gross_revenue += abs(gross_col)
            bucket.returns_revenue += ret_amt_col
            if "commission" in cols:
                bucket.commission += abs(comm_col)
            elif "ppvz_for_pay" in cols and ppvz_col > ZERO and abs(gross_col) > ZERO:
                bucket.commission += max(ZERO, abs(gross_col) - ret_amt_col - ppvz_col)

        bucket.logistics += log_col
        bucket.storage += stor_col
        bucket.acquiring += acq_col
        bucket.penalties += pen_col
        bucket.ads += ads_col

    if not buckets:
        raise ValueError(f"В файле {path} не найдено ни одной валидной строки с артикулом.")
    return buckets, fmt


def _pct(num: Decimal, denom: Decimal) -> Decimal | None:
    if denom == ZERO:
        return None
    return q2((num / denom) * HUNDRED)


def _primary_cost_driver(row: dict[str, Decimal]) -> str:
    drivers = {
        "логистика/возвраты": row["logistics"],
        "комиссия МП": row["commission"],
        "реклама (ДРР)": row["ads"],
        "себестоимость и упаковка": row["cogs_total"],
        "хранение/штрафы": row["storage"] + row["penalties"],
        "налог": row["tax_amount"],
    }
    return max(drivers.items(), key=lambda kv: kv[1])[0]


def calculate_unit_profit(
    buckets: dict[tuple[str, str], SkuBucket],
    cogs_catalog: dict[str, dict[str, Decimal]],
    *,
    tax_mode: str = "usn_income",
    tax_rate: Decimal = Decimal("6.00"),
    target_margin: Decimal = Decimal("15.00"),
) -> dict[str, Any]:
    if tax_mode not in ("usn_income", "usn_profit", "none"):
        raise ValueError(f"Неизвестный режим налогообложения: {tax_mode!r}")

    sku_rows: list[dict[str, Any]] = []
    alerts: list[dict[str, Any]] = []
    rate_frac = tax_rate / HUNDRED

    totals = defaultdict(lambda: ZERO)
    total_sold = 0
    total_returned = 0

    for key in sorted(buckets.keys()):
        b = buckets[key]
        net_qty = b.sold_qty - b.returned_qty
        buyout_pct = _pct(Decimal(net_qty), Decimal(b.sold_qty)) if b.sold_qty > 0 else None
        net_revenue = q2(b.gross_revenue - b.returns_revenue)

        cogs_entry = cogs_catalog.get(b.sku.casefold())
        missing_cogs = cogs_entry is None
        unit_cogs = cogs_entry["unit_cogs"] if cogs_entry else ZERO
        packaging = cogs_entry["packaging"] if cogs_entry else ZERO
        extra_ads = cogs_entry["ads_spend"] if cogs_entry else ZERO

        ads_total = q2(b.ads + extra_ads)
        commission = q2(max(ZERO, b.commission))
        logistics = q2(b.logistics)
        storage = q2(b.storage)
        acquiring = q2(b.acquiring)
        penalties = q2(b.penalties)

        mp_deductions = q2(commission + logistics + storage + acquiring + penalties + ads_total)
        mp_payout = q2(net_revenue - mp_deductions)
        cogs_total = q2(Decimal(net_qty) * (unit_cogs + packaging)) if not missing_cogs else ZERO

        if tax_mode == "usn_income":
            tax_amount = q2(max(ZERO, net_revenue) * rate_frac)
        elif tax_mode == "usn_profit":
            tax_amount = q2(max(ZERO, mp_payout - cogs_total) * rate_frac)
        else:
            tax_amount = ZERO

        net_profit = q2(mp_payout - cogs_total - tax_amount)
        unit_profit = q2(net_profit / Decimal(net_qty)) if net_qty > 0 else None
        net_margin_pct = _pct(net_profit, net_revenue)
        drr_pct = _pct(ads_total, net_revenue)
        logistics_share_pct = _pct(logistics, net_revenue)

        status = "ok"
        if missing_cogs:
            status = "missing_cogs"
            alerts.append({
                "type": "missing_cogs",
                "severity": "high",
                "marketplace": b.marketplace,
                "sku": b.sku,
                "message": f"{b.marketplace} / {b.sku}: нет себестоимости в справочнике --cogs, чистая прибыль неполная.",
            })
        elif net_profit < ZERO:
            status = "loss_making"
            driver = _primary_cost_driver({
                "logistics": logistics, "commission": commission, "ads": ads_total,
                "cogs_total": cogs_total, "storage": storage, "penalties": penalties, "tax_amount": tax_amount,
            })
            alerts.append({
                "type": "loss_making_sku",
                "severity": "critical",
                "marketplace": b.marketplace,
                "sku": b.sku,
                "net_profit": str(net_profit),
                "driver": driver,
                "message": f"{b.marketplace} / {b.sku}: убыток {net_profit} руб. (маржа {net_margin_pct}%); главный драйвер затрат - {driver}.",
            })
        elif net_margin_pct is not None and net_margin_pct < target_margin:
            status = "low_margin"
            alerts.append({
                "type": "low_margin_sku",
                "severity": "medium",
                "marketplace": b.marketplace,
                "sku": b.sku,
                "net_margin_pct": str(net_margin_pct),
                "message": f"{b.marketplace} / {b.sku}: низкая маржа {net_margin_pct}% (цель >= {target_margin}%).",
            })

        if buyout_pct is not None and b.sold_qty >= 5 and buyout_pct < Decimal("50.00"):
            alerts.append({
                "type": "high_return_rate",
                "severity": "medium",
                "marketplace": b.marketplace,
                "sku": b.sku,
                "buyout_pct": str(buyout_pct),
                "message": f"{b.marketplace} / {b.sku}: низкий выкуп {buyout_pct}% ({b.returned_qty} возвратов из {b.sold_qty}).",
            })
        if drr_pct is not None and drr_pct > Decimal("20.00"):
            alerts.append({
                "type": "high_drr",
                "severity": "medium",
                "marketplace": b.marketplace,
                "sku": b.sku,
                "drr_pct": str(drr_pct),
                "message": f"{b.marketplace} / {b.sku}: высокий ДРР {drr_pct}% (реклама {ads_total} руб.).",
            })

        sku_rows.append({
            "marketplace": b.marketplace,
            "sku": b.sku,
            "title": b.title,
            "status": status,
            "sold_qty": b.sold_qty,
            "returned_qty": b.returned_qty,
            "net_qty": net_qty,
            "buyout_pct": str(buyout_pct) if buyout_pct is not None else None,
            "gross_revenue": str(q2(b.gross_revenue)),
            "returns_revenue": str(q2(b.returns_revenue)),
            "net_revenue": str(net_revenue),
            "commission": str(commission),
            "logistics": str(logistics),
            "storage": str(storage),
            "acquiring": str(acquiring),
            "penalties": str(penalties),
            "ads": str(ads_total),
            "mp_deductions": str(mp_deductions),
            "mp_payout": str(mp_payout),
            "cogs_total": str(cogs_total),
            "missing_cogs": missing_cogs,
            "tax_amount": str(tax_amount),
            "net_profit": str(net_profit),
            "unit_profit": str(unit_profit) if unit_profit is not None else None,
            "net_margin_pct": str(net_margin_pct) if net_margin_pct is not None else None,
            "drr_pct": str(drr_pct) if drr_pct is not None else None,
            "logistics_share_pct": str(logistics_share_pct) if logistics_share_pct is not None else None,
        })

        total_sold += b.sold_qty
        total_returned += b.returned_qty
        for k, v in (
            ("gross_revenue", b.gross_revenue),
            ("returns_revenue", b.returns_revenue),
            ("net_revenue", net_revenue),
            ("commission", commission),
            ("logistics", logistics),
            ("storage", storage),
            ("acquiring", acquiring),
            ("penalties", penalties),
            ("ads", ads_total),
            ("mp_deductions", mp_deductions),
            ("mp_payout", mp_payout),
            ("cogs_total", cogs_total),
            ("tax_amount", tax_amount),
            ("net_profit", net_profit),
        ):
            totals[k] = q2(totals[k] + v)

    sku_rows.sort(key=lambda r: Decimal(r["net_profit"]))
    loss_count = sum(1 for r in sku_rows if r["status"] == "loss_making")
    missing_cogs_count = sum(1 for r in sku_rows if r["missing_cogs"])
    missing_cogs_units = sum(int(r["net_qty"]) for r in sku_rows if r["missing_cogs"])
    confirmed_net_profit = q2(
        sum((Decimal(r["net_profit"]) for r in sku_rows if not r["missing_cogs"]), ZERO)
    )
    unconfirmed_profit_missing_cogs = q2(
        sum((Decimal(r["net_profit"]) for r in sku_rows if r["missing_cogs"]), ZERO)
    )
    is_complete_calculation = missing_cogs_count == 0
    low_margin_count = sum(1 for r in sku_rows if r["status"] == "low_margin")
    total_margin = _pct(totals["net_profit"], totals["net_revenue"])
    total_drr = _pct(totals["ads"], totals["net_revenue"])

    return {
        "summary": {
            "sku_count": len(sku_rows),
            "sold_qty": total_sold,
            "returned_qty": total_returned,
            "net_qty": total_sold - total_returned,
            "gross_revenue": str(totals["gross_revenue"]),
            "returns_revenue": str(totals["returns_revenue"]),
            "net_revenue": str(totals["net_revenue"]),
            "mp_deductions": str(totals["mp_deductions"]),
            "mp_payout": str(totals["mp_payout"]),
            "cogs_total": str(totals["cogs_total"]),
            "tax_mode": tax_mode,
            "tax_rate_pct": str(q2(tax_rate)),
            "tax_amount": str(totals["tax_amount"]),
            "net_profit": str(totals["net_profit"]),
            "confirmed_net_profit": str(confirmed_net_profit),
            "unconfirmed_profit_missing_cogs": str(unconfirmed_profit_missing_cogs),
            "missing_cogs_units": missing_cogs_units,
            "is_complete_calculation": is_complete_calculation,
            "net_margin_pct": str(total_margin) if total_margin is not None else None,
            "drr_pct": str(total_drr) if total_drr is not None else None,
            "loss_making_count": loss_count,
            "low_margin_count": low_margin_count,
            "missing_cogs_count": missing_cogs_count,
            "alerts_count": len(alerts),
            "has_critical_issues": (loss_count + missing_cogs_count) > 0,
        },
        "skus": sku_rows,
        "alerts": alerts,
    }


def render_markdown(report: dict[str, Any], report_fmt: str, cogs_fmt: str) -> str:
    s = report["summary"]
    lines = [
        "# Отчёт по реальной прибыли и юнит-экономике (WB / Ozon)",
        "",
        f"- **Формат отчёта реализации:** `{report_fmt}`",
        f"- **Справочник себестоимости:** `{cogs_fmt}`",
        f"- **Налоговый режим:** `{s['tax_mode']}` ({s['tax_rate_pct']}%)",
        "",
        "## Сводка по портфелю",
        "",
    ]
    if s["missing_cogs_count"] > 0:
        lines.extend([
            (
                f"> **ВНИМАНИЕ: РАСЧЁТ НЕПОЛНЫЙ.** Не заполнена себестоимость по **{s['missing_cogs_count']} SKU** "
                f"({s['missing_cogs_units']} шт.). Из общего итога ещё не вычтена закупка этих позиций."
            ),
            "",
        ])
    profit_label = (
        f"**Предварительный итог (неполный расчёт, без COGS по {s['missing_cogs_count']} SKU)**"
        if s["missing_cogs_count"] > 0
        else "**Реальная чистая прибыль**"
    )
    lines.extend([
        "| Показатель | Значение |",
        "|---|---:|",
        f"| Артикулов (SKU) | {s['sku_count']} |",
        f"| Продано / Возвратов / Чистый выкуп (шт.) | {s['sold_qty']} / {s['returned_qty']} / **{s['net_qty']}** |",
        f"| Реализовано за вычетом возвратов (`net_revenue`) | **{s['net_revenue']}** руб. |",
        f"| Удержания маркетплейса + реклама | {s['mp_deductions']} руб. |",
        f"| К перечислению на р/с (`mp_payout`) | {s['mp_payout']} руб. |",
        f"| Себестоимость и упаковка (`cogs_total`) | {s['cogs_total']} руб. |",
        f"| Налог (`{s['tax_mode']}` {s['tax_rate_pct']}%) | {s['tax_amount']} руб. |",
        f"| {profit_label} | **{s['net_profit']}** руб. (маржа **{s['net_margin_pct'] or 'N/A'}%**) |",
    ])
    if s["missing_cogs_count"] > 0:
        lines.extend([
            f"| Подтверждённая чистая прибыль (по SKU с известной закупкой) | **{s['confirmed_net_profit']}** руб. |",
            f"| Неподтверждённый остаток по SKU без себестоимости ({s['missing_cogs_units']} шт.) | {s['unconfirmed_profit_missing_cogs']} руб. |",
        ])
    lines.extend([
        f"| Убыточных SKU / Низкая маржа / Без COGS | {s['loss_making_count']} / {s['low_margin_count']} / {s['missing_cogs_count']} |",
        "",
        "## Разбивка по SKU (от худших к лучшим)",
        "",
        "| МП | SKU | Статус | Выкуп | Реализовано | Комиссия | Логистика | Реклама | COGS | Налог | Чистая прибыль | Маржа % |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ])
    for r in report["skus"]:
        lines.append(
            f"| {r['marketplace']} | {r['sku']} | {r['status']} | {r['net_qty']} ({r['buyout_pct'] or 'N/A'}%) | "
            f"{r['net_revenue']} | {r['commission']} | {r['logistics']} | {r['ads']} | {r['cogs_total']} | "
            f"{r['tax_amount']} | **{r['net_profit']}** | {r['net_margin_pct'] or 'N/A'}% |"
        )
    lines.append("")

    if report["alerts"]:
        lines.extend(["## Проблемные зоны и предупреждения", ""])
        for a in report["alerts"]:
            lines.append(f"- **[{a['severity'].upper()} / {a['type']}]** {a['message']}")
        lines.append("")

    return "\n".join(lines)


def write_outputs(report: dict[str, Any], out_dir: Path, report_fmt: str, cogs_fmt: str, write_xlsx: bool) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    json_path = out_dir / "unit_profit.json"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    written.append(json_path)

    md_path = out_dir / "unit_profit.md"
    md_path.write_text(render_markdown(report, report_fmt, cogs_fmt), encoding="utf-8")
    written.append(md_path)

    fields = [
        "marketplace", "sku", "title", "status", "sold_qty", "returned_qty", "net_qty", "buyout_pct",
        "net_revenue", "commission", "logistics", "storage", "acquiring", "penalties", "ads",
        "mp_payout", "cogs_total", "tax_amount", "net_profit", "unit_profit", "net_margin_pct", "drr_pct",
    ]
    csv_path = out_dir / "unit_profit.csv"
    with csv_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields, delimiter=";")
        writer.writeheader()
        writer.writerows({k: csv_safe(row.get(k, "")) for k in fields} for row in report["skus"])
    written.append(csv_path)

    if write_xlsx:
        if openpyxl is None:
            raise RuntimeError("Для записи .xlsx требуется пакет openpyxl.")
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Юнит-экономика"
        ws.append(fields)
        for row in report["skus"]:
            ws.append([csv_safe(row.get(k, "")) for k in fields])

        s = report["summary"]
        ws_sum = wb.create_sheet(title="Сводка")
        ws_sum.append(["Показатель", "Значение"])
        if s["missing_cogs_count"] > 0:
            ws_sum.append([
                "ВНИМАНИЕ",
                f"РАСЧЁТ НЕПОЛНЫЙ: не заполнена себестоимость по {s['missing_cogs_count']} SKU ({s['missing_cogs_units']} шт.)",
            ])
        ws_sum.append(["Реализовано за вычетом возвратов (net_revenue)", s["net_revenue"]])
        ws_sum.append(["К перечислению на р/с (mp_payout)", s["mp_payout"]])
        ws_sum.append(["Себестоимость и упаковка (cogs_total)", s["cogs_total"]])
        ws_sum.append(["Налог", s["tax_amount"]])
        ws_sum.append([
            "Предварительный итог (неполный расчёт)" if s["missing_cogs_count"] > 0 else "Реальная чистая прибыль",
            s["net_profit"],
        ])
        if s["missing_cogs_count"] > 0:
            ws_sum.append(["Подтверждённая чистая прибыль (по SKU с COGS)", s["confirmed_net_profit"]])
            ws_sum.append(["Неподтверждённый остаток без COGS", s["unconfirmed_profit_missing_cogs"]])

        xlsx_path = out_dir / "unit_profit.xlsx"
        wb.save(xlsx_path)
        written.append(xlsx_path)

    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True, help="Отчёт реализации WB/Ozon (CSV/XLSX)")
    parser.add_argument("--cogs", type=Path, help="Справочник себестоимости и упаковки по SKU (CSV/XLSX)")
    parser.add_argument("--out-dir", type=Path, default=Path("unit_profit_out"), help="Папка для отчётов")
    parser.add_argument("--marketplace", type=str, default="auto", choices=("auto", "wb", "ozon"))
    parser.add_argument("--tax-mode", type=str, default="usn_income", choices=("usn_income", "usn_profit", "none"))
    parser.add_argument("--tax-rate", type=str, default="6.0", help="Ставка налога в процентах")
    parser.add_argument("--target-margin", type=str, default="15.0", help="Целевая чистая маржа в процентах")
    parser.add_argument("--report-cols", type=str, help="Маппинг колонок отчёта: field=ColName,...")
    parser.add_argument("--cogs-cols", type=str, help="Маппинг колонок COGS: field=ColName,...")
    parser.add_argument("--xlsx", action="store_true", help="Сохранить дополнительно unit_profit.xlsx")
    parser.add_argument("--strict", action="store_true", help="Вернуть код 2 при убыточных SKU или пропусках COGS")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code in (0, None) else 1

    try:
        buckets, report_fmt = load_report(
            args.report,
            overrides=parse_override_map(args.report_cols),
            default_marketplace=args.marketplace,
        )
        cogs_catalog, cogs_fmt = load_cogs(args.cogs, overrides=parse_override_map(args.cogs_cols))

        report = calculate_unit_profit(
            buckets,
            cogs_catalog,
            tax_mode=args.tax_mode,
            tax_rate=abs(parse_decimal(args.tax_rate)),
            target_margin=abs(parse_decimal(args.target_margin)),
        )
        report["metadata"] = {
            "report_file": str(args.report),
            "cogs_file": str(args.cogs) if args.cogs else None,
            "report_format": report_fmt,
            "cogs_format": cogs_fmt,
        }
        write_outputs(report, args.out_dir, report_fmt, cogs_fmt, args.xlsx)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Unit profit calculation failed: {exc}", file=sys.stderr)
        return 1
    s = report["summary"]
    print(
        f"SKUs: {s['sku_count']}, NetRev: {s['net_revenue']}, Payout: {s['mp_payout']}, "
        f"NetProfit: {s['net_profit']} ({s['net_margin_pct']}%), "
        f"LossSKUs: {s['loss_making_count']}, MissingCOGS: {s['missing_cogs_count']}. Output: {args.out_dir}"
    )
    if args.strict and s["has_critical_issues"]:
        return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Unit profit calculation failed: {exc}", file=sys.stderr)
        sys.exit(1)
