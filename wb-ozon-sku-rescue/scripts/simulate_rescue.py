#!/usr/bin/env python3
"""Deterministic breakeven & rescue-lever simulator for Wildberries and Ozon SKUs."""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import xml.etree.ElementTree as ET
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
ONE = Decimal("1.00")
TWO = Decimal("2.00")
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

VERDICT_LABELS = {
    "ok": "В норме (выше целевой маржи)",
    "missing_cogs": "Неполные данные (укажите COGS)",
    "cut_ads": "Снизить ДРР / оптимизировать рекламу",
    "fix_buyout_or_price": "Поднять выкуп или скорректировать цену",
    "kill_or_reprice_hard": "Структурный убыток: жёсткий репрайсинг или вывод из матрицы",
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
            raise RuntimeError("Для чтения .xlsx требуется пакет openpyxl.")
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
        raise ValueError(f"Не удалось декодировать файл {path}")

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
            raise ValueError(f"Некорректный формат маппинга: {pair!r}")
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
            raise ValueError(f"В справочнике себестоимости не найдена колонка {req!r}.")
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
        raise ValueError(f"Не найдена обязательная колонка артикула ('sku'). Заголовки: {headers}")
    if "gross_sales" not in cols and "ppvz_for_pay" not in cols:
        raise ValueError(f"Не найдена колонка выручки ('gross_sales'). Заголовки: {headers}")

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
        raise ValueError(f"В файле {path} не найдено валидных строк с артикулом.")
    return buckets, fmt


def _pct(num: Decimal, denom: Decimal) -> Decimal | None:
    if denom == ZERO:
        return None
    return q2((num / denom) * HUNDRED)


def _solve_price(
    fixed_unit_cost: Decimal,
    pct_fee_frac: Decimal,
    tax_mode: str,
    tax_frac: Decimal,
    margin_frac: Decimal,
) -> Decimal | None:
    if tax_mode == "usn_income":
        denom = ONE - pct_fee_frac - tax_frac - margin_frac
        if denom <= ZERO:
            return None
        return q2(fixed_unit_cost / denom)
    if tax_mode == "usn_profit":
        # (P*(1 - pct_fee_frac) - fixed_unit_cost) * (1 - tax_frac) = margin_frac * P
        one_minus_t = ONE - tax_frac
        denom = (ONE - pct_fee_frac) * one_minus_t - margin_frac
        if denom <= ZERO:
            return None
        return q2((fixed_unit_cost * one_minus_t) / denom)
    denom = ONE - pct_fee_frac - margin_frac
    if denom <= ZERO:
        return None
    return q2(fixed_unit_cost / denom)


def _solve_buyout_pct(
    unit_price: Decimal,
    pct_fee_frac: Decimal,
    tax_mode: str,
    tax_frac: Decimal,
    non_log_unit_cost: Decimal,
    leg_cost: Decimal,
    margin_frac: Decimal,
) -> Decimal | None:
    """Solve minimum buyout fraction b in (0, 1] such that logistics_per_buyout = leg_cost * (2 - b) / b fits headroom."""
    if unit_price <= ZERO or leg_cost <= ZERO:
        return None
    if tax_mode == "usn_income":
        headroom = unit_price * (ONE - pct_fee_frac - tax_frac - margin_frac) - non_log_unit_cost
    elif tax_mode == "usn_profit":
        one_minus_t = ONE - tax_frac
        if one_minus_t <= ZERO:
            return None
        headroom = unit_price * (ONE - pct_fee_frac) - non_log_unit_cost - (margin_frac * unit_price) / one_minus_t
    else:
        headroom = unit_price * (ONE - pct_fee_frac - margin_frac) - non_log_unit_cost

    # Need leg_cost * (2 - b) / b <= headroom  =>  2 * leg_cost <= b * (headroom + leg_cost)
    denom = headroom + leg_cost
    if denom <= ZERO:
        return None
    b = (TWO * leg_cost) / denom
    if b > ONE:
        return None
    if b <= ZERO:
        return Decimal("0.01")
    return q2(b * HUNDRED)


def simulate_sku_rescue(
    buckets: dict[tuple[str, str], SkuBucket],
    cogs_catalog: dict[str, dict[str, Decimal]],
    *,
    tax_mode: str = "usn_income",
    tax_rate: Decimal = Decimal("6.00"),
    target_margin: Decimal = Decimal("15.00"),
) -> dict[str, Any]:
    if tax_mode not in ("usn_income", "usn_profit", "none"):
        raise ValueError(f"Неизвестный режим налогообложения: {tax_mode!r}")

    tax_frac = tax_rate / HUNDRED
    target_frac = target_margin / HUNDRED
    results: list[dict[str, Any]] = []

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

        mp_deductions_no_ads = q2(commission + logistics + storage + acquiring + penalties)
        mp_deductions = q2(mp_deductions_no_ads + ads_total)
        mp_payout = q2(net_revenue - mp_deductions)
        cogs_total = q2(Decimal(net_qty) * (unit_cogs + packaging)) if not missing_cogs else ZERO

        if tax_mode == "usn_income":
            tax_amount = q2(max(ZERO, net_revenue) * tax_frac)
            tax_zero_ads = tax_amount
        elif tax_mode == "usn_profit":
            tax_amount = q2(max(ZERO, mp_payout - cogs_total) * tax_frac)
            tax_zero_ads = q2(max(ZERO, net_revenue - mp_deductions_no_ads - cogs_total) * tax_frac)
        else:
            tax_amount = ZERO
            tax_zero_ads = ZERO

        net_profit = q2(mp_payout - cogs_total - tax_amount)
        profit_at_zero_ads = q2(net_revenue - mp_deductions_no_ads - cogs_total - tax_zero_ads)
        net_margin_pct = _pct(net_profit, net_revenue)
        zero_ads_margin_pct = _pct(profit_at_zero_ads, net_revenue)
        drr_pct = _pct(ads_total, net_revenue)

        unit_price = q2(net_revenue / Decimal(net_qty)) if net_qty > 0 else ZERO
        pct_fee_frac = ((commission + acquiring) / net_revenue) if net_revenue > ZERO else ZERO
        unit_log = (logistics / Decimal(net_qty)) if net_qty > 0 else ZERO
        unit_other = ((storage + penalties) / Decimal(net_qty)) if net_qty > 0 else ZERO
        unit_ads = (ads_total / Decimal(net_qty)) if net_qty > 0 else ZERO
        unit_c = (unit_cogs + packaging) if not missing_cogs else ZERO
        total_legs = b.sold_qty + b.returned_qty
        leg_cost = (logistics / Decimal(total_legs)) if total_legs > 0 else ZERO

        if missing_cogs:
            verdict = "missing_cogs"
            breakeven_price = target_price = price_delta_pct = None
            breakeven_buyout = target_buyout = None
            max_drr_breakeven = max_drr_target = None
            structural_loss = False
            recommendation = "Заполните закупочную цену в --cogs: без себестоимости расчёт рычагов невозможен."
        else:
            fixed_unit_with_ads = unit_log + unit_other + unit_ads + unit_c
            breakeven_price = _solve_price(fixed_unit_with_ads, pct_fee_frac, tax_mode, tax_frac, ZERO)
            target_price = _solve_price(fixed_unit_with_ads, pct_fee_frac, tax_mode, tax_frac, target_frac)
            price_delta_pct = (
                q2(((target_price - unit_price) / unit_price) * HUNDRED)
                if (target_price is not None and unit_price > ZERO)
                else None
            )

            # Buyout thresholds evaluated with current ad spend (and also realistic if ads cut -> handled via zero-ads check)
            non_log_no_ads = unit_other + unit_c
            breakeven_buyout = _solve_buyout_pct(
                unit_price, pct_fee_frac, tax_mode, tax_frac, non_log_no_ads, leg_cost, ZERO
            )
            target_buyout = _solve_buyout_pct(
                unit_price, pct_fee_frac, tax_mode, tax_frac, non_log_no_ads, leg_cost, target_frac
            )

            # Max viable DRR (% of net_revenue)
            if net_revenue > ZERO:
                if tax_mode == "usn_profit" and (ONE - tax_frac) > ZERO:
                    max_ads_be = max(ZERO, net_revenue - mp_deductions_no_ads - cogs_total)
                    req_pretax = (target_frac * net_revenue) / (ONE - tax_frac)
                    max_ads_tgt = max(ZERO, net_revenue - mp_deductions_no_ads - cogs_total - req_pretax)
                else:
                    max_ads_be = max(ZERO, profit_at_zero_ads)
                    max_ads_tgt = max(ZERO, profit_at_zero_ads - q2(net_revenue * target_frac))
                max_drr_breakeven = _pct(max_ads_be, net_revenue)
                max_drr_target = _pct(max_ads_tgt, net_revenue)
            else:
                max_drr_breakeven = ZERO
                max_drr_target = ZERO

            structural_loss = profit_at_zero_ads < ZERO

            if net_margin_pct is not None and net_margin_pct >= target_margin:
                verdict = "ok"
                recommendation = (
                    f"SKU в целевой марже ({net_margin_pct}%). Потолок ДРР для сохранения цели {target_margin}%: "
                    f"{max_drr_target}%."
                )
            elif zero_ads_margin_pct is not None and zero_ads_margin_pct >= target_margin:
                verdict = "cut_ads"
                recommendation = (
                    f"Без рекламы товар даёт +{profit_at_zero_ads} руб. ({zero_ads_margin_pct}%). "
                    f"Снизьте ДРР с {drr_pct}% до <= {max_drr_target}%."
                )
            elif not structural_loss or (price_delta_pct is not None and price_delta_pct <= Decimal("25.00")):
                verdict = "fix_buyout_or_price"
                be_b_txt = f"{breakeven_buyout}%" if breakeven_buyout is not None else "недостижимо"
                recommendation = (
                    f"При ДРР 0% прибыль {profit_at_zero_ads} руб. Поднимите цену до {target_price} руб. "
                    f"(+{price_delta_pct}%) или доведите выкуп минимум до {be_b_txt} (при ДРР 0%)."
                )
            else:
                verdict = "kill_or_reprice_hard"
                be_b_txt = f"{breakeven_buyout}%" if breakeven_buyout is not None else "недостижимо даже при 100%"
                recommendation = (
                    f"Структурный убыток: даже при ДРР 0% минус {profit_at_zero_ads} руб. "
                    f"Для цели {target_margin}% нужна цена {target_price} руб. (+{price_delta_pct}%) "
                    f"или выкуп от {be_b_txt} без рекламы. Рассмотрите вывод из матрицы."
                )

        results.append({
            "marketplace": b.marketplace,
            "sku": b.sku,
            "title": b.title,
            "verdict": verdict,
            "verdict_label": VERDICT_LABELS[verdict],
            "sold_qty": b.sold_qty,
            "returned_qty": b.returned_qty,
            "net_qty": net_qty,
            "buyout_pct": str(buyout_pct) if buyout_pct is not None else None,
            "current_price": str(unit_price),
            "net_revenue": str(net_revenue),
            "net_profit": str(net_profit),
            "net_margin_pct": str(net_margin_pct) if net_margin_pct is not None else None,
            "current_drr_pct": str(drr_pct) if drr_pct is not None else None,
            "profit_at_zero_ads": str(profit_at_zero_ads),
            "structural_loss": structural_loss,
            "breakeven_price": str(breakeven_price) if breakeven_price is not None else None,
            "target_margin_price": str(target_price) if target_price is not None else None,
            "price_change_to_target_pct": str(price_delta_pct) if price_delta_pct is not None else None,
            "breakeven_buyout_pct_zero_ads": str(breakeven_buyout) if breakeven_buyout is not None else None,
            "target_buyout_pct_zero_ads": str(target_buyout) if target_buyout is not None else None,
            "max_drr_breakeven_pct": str(max_drr_breakeven) if max_drr_breakeven is not None else None,
            "max_drr_target_pct": str(max_drr_target) if max_drr_target is not None else None,
            "recommendation": recommendation,
        })

    results.sort(key=lambda r: Decimal(r["net_profit"]))
    counts = {k: sum(1 for r in results if r["verdict"] == k) for k in VERDICT_LABELS}
    return {
        "summary": {
            "sku_count": len(results),
            "tax_mode": tax_mode,
            "tax_rate_pct": str(q2(tax_rate)),
            "target_margin_pct": str(q2(target_margin)),
            "verdict_counts": counts,
            "structural_loss_count": sum(1 for r in results if r["structural_loss"]),
            "has_actionable_issues": any(r["verdict"] != "ok" for r in results),
        },
        "skus": results,
    }


def render_markdown(report: dict[str, Any], report_fmt: str, cogs_fmt: str) -> str:
    s = report["summary"]
    vc = s["verdict_counts"]
    lines = [
        "# Симулятор спасения убыточных SKU (WB / Ozon)",
        "",
        f"- **Формат отчёта:** `{report_fmt}` | **COGS:** `{cogs_fmt}`",
        f"- **Налог:** `{s['tax_mode']}` ({s['tax_rate_pct']}%) | **Целевая маржа:** `{s['target_margin_pct']}%`",
        f"- **Итог по матрице:** всего SKU **{s['sku_count']}**, структурно убыточных (минус даже при ДРР 0%): **{s['structural_loss_count']}**, "
        f"вывод/жёсткий репрайсинг: **{vc['kill_or_reprice_hard']}**, чинить выкуп/цену: **{vc['fix_buyout_or_price']}**, "
        f"резать рекламу: **{vc['cut_ads']}**, без COGS: **{vc['missing_cogs']}**, в норме: **{vc['ok']}**.",
        "",
        "## Расчёт рычагов спасения по каждому SKU",
        "",
        "| МП | SKU | Вердикт | Тек. прибыль | При ДРР 0% | Тек. цена | Цена в 0 / цель | Выкуп тек. / в 0 (ДРР 0%) | Потолок ДРР (0 / цель) |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for r in report["skus"]:
        p_pair = f"{r['breakeven_price'] or 'N/A'} / {r['target_margin_price'] or 'N/A'}"
        b_pair = f"{r['buyout_pct'] or 'N/A'}% / {r['breakeven_buyout_pct_zero_ads'] or 'недост.'}%"
        d_pair = f"{r['max_drr_breakeven_pct'] or 'N/A'}% / {r['max_drr_target_pct'] or 'N/A'}%"
        lines.append(
            f"| {r['marketplace']} | {r['sku']} | `{r['verdict']}` | **{r['net_profit']}** | {r['profit_at_zero_ads']} | "
            f"{r['current_price']} | {p_pair} | {b_pair} | {d_pair} |"
        )
    lines.extend(["", "## Конкретные рекомендации по артикулам", ""])
    for r in report["skus"]:
        lines.append(f"- **{r['marketplace']} / {r['sku']} (`{r['verdict']}`):** {r['recommendation']}")
    lines.append("")
    return "\n".join(lines)


def write_outputs(report: dict[str, Any], out_dir: Path, report_fmt: str, cogs_fmt: str, write_xlsx: bool) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    json_path = out_dir / "sku_rescue.json"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    written.append(json_path)

    md_path = out_dir / "sku_rescue.md"
    md_path.write_text(render_markdown(report, report_fmt, cogs_fmt), encoding="utf-8")
    written.append(md_path)

    fields = [
        "marketplace", "sku", "title", "verdict", "net_profit", "profit_at_zero_ads", "structural_loss",
        "current_price", "breakeven_price", "target_margin_price", "price_change_to_target_pct",
        "buyout_pct", "breakeven_buyout_pct_zero_ads", "target_buyout_pct_zero_ads",
        "current_drr_pct", "max_drr_breakeven_pct", "max_drr_target_pct", "recommendation",
    ]
    csv_path = out_dir / "sku_rescue.csv"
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
        ws.title = "Симулятор спасения SKU"
        ws.append(fields)
        for row in report["skus"]:
            ws.append([csv_safe(row.get(k, "")) for k in fields])
        xlsx_path = out_dir / "sku_rescue.xlsx"
        wb.save(xlsx_path)
        written.append(xlsx_path)

    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True, help="Отчёт реализации WB/Ozon (CSV/XLSX)")
    parser.add_argument("--cogs", type=Path, help="Справочник себестоимости по SKU (CSV/XLSX)")
    parser.add_argument("--out-dir", type=Path, default=Path("sku_rescue_out"), help="Папка для отчётов")
    parser.add_argument("--marketplace", type=str, default="auto", choices=("auto", "wb", "ozon"))
    parser.add_argument("--tax-mode", type=str, default="usn_income", choices=("usn_income", "usn_profit", "none"))
    parser.add_argument("--tax-rate", type=str, default="6.0", help="Ставка налога в %%")
    parser.add_argument("--target-margin", type=str, default="15.0", help="Целевая чистая маржа в %%")
    parser.add_argument("--report-cols", type=str, help="Маппинг колонок отчёта")
    parser.add_argument("--cogs-cols", type=str, help="Маппинг колонок COGS")
    parser.add_argument("--xlsx", action="store_true", help="Сохранить sku_rescue.xlsx")
    parser.add_argument("--strict", action="store_true", help="Код выхода 2 при проблемных SKU или пропусках COGS")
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

        report = simulate_sku_rescue(
            buckets,
            cogs_catalog,
            tax_mode=args.tax_mode,
            tax_rate=abs(parse_decimal(args.tax_rate)),
            target_margin=abs(parse_decimal(args.target_margin)),
        )
        write_outputs(report, args.out_dir, report_fmt, cogs_fmt, args.xlsx)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"SKU rescue simulation failed: {exc}", file=sys.stderr)
        return 1
    s = report["summary"]
    print(
        f"SKUs: {s['sku_count']}, StructuralLoss: {s['structural_loss_count']}, "
        f"Verdicts: {s['verdict_counts']}. Output: {args.out_dir}"
    )
    if args.strict and s["has_actionable_issues"]:
        return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"SKU rescue simulation failed: {exc}", file=sys.stderr)
        sys.exit(1)
