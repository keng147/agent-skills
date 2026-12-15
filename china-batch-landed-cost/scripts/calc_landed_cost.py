#!/usr/bin/env python3
"""Deterministic China per-batch landed COGS calculator for WB/Ozon sellers."""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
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

BATCH_ALIASES: dict[str, tuple[str, ...]] = {
    "batch_id": ("партия", "номер партии", "код партии", "поставка", "batch_id", "batch", "shipment_id"),
    "payment_date": ("дата оплаты", "дата перевода", "дата закупки", "дата партии", "payment_date", "paid_at", "date"),
    "sku": ("артикул поставщика", "артикул продавца", "артикул", "код товара", "offer_id", "sa_name", "sku", "vendor_code"),
    "title": ("наименование", "название товара", "предмет", "товар", "title", "name"),
    "qty": ("кол-во", "количество", "заказано шт", "партия шт", "шт", "qty", "quantity"),
    "defect_units": ("брак шт", "некондиция шт", "бой шт", "defect_units", "defects_qty"),
    "remaining_qty": ("остаток шт", "остаток партии шт", "на складе шт", "remaining_qty", "stock_qty"),
    "unit_price_cny": ("цена юань", "цена cny", "закупка юань", "цена фабрики юань", "цена в валюте", "unit_price_cny", "price_cny", "unit_price_fx"),
    "fx_rate": ("курс юаня", "курс оплаты", "курс cny", "курс валюты", "курс", "fx_rate", "cny_rate", "exchange_rate"),
    "domestic_cn_cny": ("доставка по китаю юань", "логистика по китаю cny", "доставка по китаю", "domestic_cn_cny", "china_shipping_cny"),
    "transfer_fee_pct": ("комиссия за перевод %", "комиссия перевода %", "комиссия платежного агента %", "комиссия агента %", "transfer_fee_pct", "payment_fee_pct"),
    "line_transfer_fee_rub": ("комиссия за перевод руб", "комиссия перевода руб", "фикс комиссия позиции руб", "line_transfer_fee_rub", "transfer_fee_rub"),
    "batch_shared_transfer_fee_rub": ("общая комиссия перевода партии руб", "комиссия партии руб", "batch_transfer_fee_rub"),
    "line_freight_rub": ("доставка позиции руб", "карго позиции руб", "логистика позиции руб", "доставка руб", "line_freight_rub", "freight_rub"),
    "batch_shared_freight_rub": ("общая доставка партии руб", "доставка всей партии руб", "фрахт партии руб", "карго партии руб", "batch_freight_rub", "shared_freight_rub"),
    "line_customs_rub": ("пошлина позиции руб", "таможня позиции руб", "сертификация позиции руб", "пошлина и брокер руб", "line_customs_rub", "customs_rub"),
    "batch_shared_customs_rub": ("общая таможня партии руб", "брокер партии руб", "декларация партии руб", "batch_customs_rub"),
    "unit_weight_kg": ("вес ед кг", "вес кг", "вес шт кг", "unit_weight_kg", "weight_kg"),
    "unit_volume_cbm": ("объем ед м3", "объём ед м3", "объем м3", "кубатура ед", "unit_volume_cbm", "volume_cbm"),
    "packaging_unit_rub": ("упаковка ед руб", "упаковка", "фулфилмент", "маркировка", "упаковка и фф", "packaging_unit_rub", "packaging"),
}

COGS_ALIASES: dict[str, tuple[str, ...]] = {
    "sku": ("артикул поставщика", "артикул продавца", "артикул", "offer_id", "sku"),
    "unit_cogs": ("себестоимость ед.", "себестоимость", "закупка", "закупочная цена", "unit_cogs", "cogs"),
    "packaging": ("упаковка", "фулфилмент", "маркировка", "упаковка и фф", "packaging", "fulfillment"),
    "ads_spend": ("реклама", "расход на рекламу", "продвижение", "ads_spend", "ads"),
}


@dataclass
class RawBatchRow:
    row_index: int
    batch_id: str
    payment_date_iso: str
    sku: str
    title: str
    qty: int
    defect_units: int
    sellable_qty: int
    remaining_qty: int | None
    unit_price_cny: Decimal
    fx_rate: Decimal
    domestic_cn_cny: Decimal
    transfer_fee_pct: Decimal
    line_transfer_fee_rub: Decimal
    batch_shared_transfer_fee_rub: Decimal | None
    line_freight_rub: Decimal
    batch_shared_freight_rub: Decimal | None
    line_customs_rub: Decimal
    batch_shared_customs_rub: Decimal | None
    unit_weight_kg: Decimal
    unit_volume_cbm: Decimal
    packaging_unit_rub: Decimal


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


def parse_decimal(value: Any, default_zero: bool = False, quantize_2: bool = True) -> Decimal:
    if value is None or (isinstance(value, str) and not value.strip()):
        if default_zero:
            return ZERO
        raise ValueError("пустое числовое значение")
    if isinstance(value, (int, float, Decimal)):
        dec = Decimal(str(value))
        return q2(dec) if quantize_2 else dec

    text = str(value).strip()
    negative = False
    if text.startswith("(") and text.endswith(")"):
        negative = True
        text = text[1:-1].strip()
    text = re.sub(r"(?:руб\.?|₽|р\.?|¥|cny|юан[ейяь]*|кг|kg|м3|cbm|%)", "", text, flags=re.IGNORECASE)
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
    return q2(dec) if quantize_2 else dec


def parse_optional_decimal(value: Any) -> Decimal | None:
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    text = str(value).strip()
    if text in ("-", "\u2014", "\u2013", "--"):
        return None
    return parse_decimal(value, default_zero=False, quantize_2=True)


def parse_int(value: Any, default: int = 0) -> int:
    if value is None or (isinstance(value, str) and not value.strip()):
        return default
    dec = parse_decimal(value, default_zero=True, quantize_2=False)
    if dec != int(dec):
        raise ValueError(f"ожидается целое количество, получено: {value!r}")
    return int(dec)


def parse_date_key(value: Any) -> str:
    if value is None:
        return "0000-00-00"
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d")
    text = str(value).strip()
    if not text:
        return "0000-00-00"
    for fmt in ("%Y-%m-%d", "%d.%m.%Y", "%d/%m/%Y", "%Y/%m/%d", "%Y.%m.%d"):
        try:
            return datetime.strptime(text[:10], fmt).strftime("%Y-%m-%d")
        except ValueError:
            continue
    return text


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
    overrides = overrides or {}
    for field, alias_list in aliases.items():
        if field in overrides:
            target = overrides[field]
            if target in headers:
                resolved[field] = target
                continue
            nt = normalize_header(target)
            if nt in norm_to_orig:
                resolved[field] = norm_to_orig[nt]
                continue
            raise ValueError(f"Столбец {target!r} для поля {field!r} не найден. Заголовки: {headers}")
        for alias in alias_list:
            na = normalize_header(alias)
            if na in norm_to_orig:
                resolved[field] = norm_to_orig[na]
                break
    return resolved


def load_batches(
    path: Path,
    overrides: dict[str, str] | None = None,
) -> tuple[list[RawBatchRow], bool, str]:
    headers, records, fmt = read_table(path)
    cols = resolve_columns(headers, BATCH_ALIASES, overrides=overrides)
    required = ("sku", "qty", "unit_price_cny", "fx_rate")
    missing = [f for f in required if f not in cols]
    if missing:
        raise ValueError(f"В файле партий отсутствуют обязательные колонки: {missing}. Найдены: {headers}")

    has_remaining_col = "remaining_qty" in cols
    rows: list[RawBatchRow] = []
    for idx, rec in enumerate(records, start=2):
        sku = normalize_sku(rec.get(cols["sku"]))
        if not sku:
            raise ValueError(f"Строка {idx}: пустой артикул (sku)")
        batch_id = str(rec.get(cols["batch_id"]) or "").strip() if "batch_id" in cols else f"BATCH-{idx - 1}"
        if not batch_id:
            batch_id = f"BATCH-{idx - 1}"
        payment_date_iso = parse_date_key(rec.get(cols["payment_date"])) if "payment_date" in cols else "0000-00-00"
        title = str(rec.get(cols["title"]) or "").strip() if "title" in cols else ""

        qty = parse_int(rec.get(cols["qty"]), default=0)
        if qty <= 0:
            raise ValueError(f"Строка {idx} ({sku}): количество должно быть > 0, получено {qty}")
        defect_units = parse_int(rec.get(cols["defect_units"]), default=0) if "defect_units" in cols else 0
        if defect_units < 0 or defect_units >= qty:
            raise ValueError(
                f"Строка {idx} ({sku}): брак ({defect_units}) должен быть в диапазоне 0..{qty - 1}"
            )
        sellable_qty = qty - defect_units

        remaining_qty: int | None = None
        if has_remaining_col:
            raw_rem = rec.get(cols["remaining_qty"])
            if raw_rem is None or (isinstance(raw_rem, str) and not raw_rem.strip()):
                remaining_qty = 0
            else:
                remaining_qty = parse_int(raw_rem, default=0)
            if remaining_qty < 0 or remaining_qty > sellable_qty:
                raise ValueError(
                    f"Строка {idx} ({sku}): остаток ({remaining_qty}) должен быть в диапазоне 0..{sellable_qty}"
                )

        unit_price_cny = parse_decimal(rec.get(cols["unit_price_cny"]), default_zero=False, quantize_2=False)
        if unit_price_cny < ZERO:
            raise ValueError(f"Строка {idx} ({sku}): цена закупки не может быть отрицательной")
        fx_rate = parse_decimal(rec.get(cols["fx_rate"]), default_zero=False, quantize_2=False)
        if fx_rate <= ZERO:
            raise ValueError(f"Строка {idx} ({sku}): курс оплаты должен быть > 0")

        domestic_cn_cny = (
            parse_decimal(rec.get(cols["domestic_cn_cny"]), default_zero=True)
            if "domestic_cn_cny" in cols
            else ZERO
        )
        transfer_fee_pct = (
            parse_decimal(rec.get(cols["transfer_fee_pct"]), default_zero=True, quantize_2=False)
            if "transfer_fee_pct" in cols
            else ZERO
        )
        line_transfer_fee_rub = (
            parse_decimal(rec.get(cols["line_transfer_fee_rub"]), default_zero=True)
            if "line_transfer_fee_rub" in cols
            else ZERO
        )
        batch_shared_transfer_fee_rub = (
            parse_optional_decimal(rec.get(cols["batch_shared_transfer_fee_rub"]))
            if "batch_shared_transfer_fee_rub" in cols
            else None
        )
        line_freight_rub = (
            parse_decimal(rec.get(cols["line_freight_rub"]), default_zero=True)
            if "line_freight_rub" in cols
            else ZERO
        )
        batch_shared_freight_rub = (
            parse_optional_decimal(rec.get(cols["batch_shared_freight_rub"]))
            if "batch_shared_freight_rub" in cols
            else None
        )
        line_customs_rub = (
            parse_decimal(rec.get(cols["line_customs_rub"]), default_zero=True)
            if "line_customs_rub" in cols
            else ZERO
        )
        batch_shared_customs_rub = (
            parse_optional_decimal(rec.get(cols["batch_shared_customs_rub"]))
            if "batch_shared_customs_rub" in cols
            else None
        )
        unit_weight_kg = (
            parse_decimal(rec.get(cols["unit_weight_kg"]), default_zero=True, quantize_2=False)
            if "unit_weight_kg" in cols
            else ZERO
        )
        unit_volume_cbm = (
            parse_decimal(rec.get(cols["unit_volume_cbm"]), default_zero=True, quantize_2=False)
            if "unit_volume_cbm" in cols
            else ZERO
        )
        packaging_unit_rub = (
            parse_decimal(rec.get(cols["packaging_unit_rub"]), default_zero=True)
            if "packaging_unit_rub" in cols
            else ZERO
        )

        rows.append(
            RawBatchRow(
                row_index=idx,
                batch_id=batch_id,
                payment_date_iso=payment_date_iso,
                sku=sku,
                title=title,
                qty=qty,
                defect_units=defect_units,
                sellable_qty=sellable_qty,
                remaining_qty=remaining_qty,
                unit_price_cny=unit_price_cny,
                fx_rate=fx_rate,
                domestic_cn_cny=domestic_cn_cny,
                transfer_fee_pct=transfer_fee_pct,
                line_transfer_fee_rub=line_transfer_fee_rub,
                batch_shared_transfer_fee_rub=batch_shared_transfer_fee_rub,
                line_freight_rub=line_freight_rub,
                batch_shared_freight_rub=batch_shared_freight_rub,
                line_customs_rub=line_customs_rub,
                batch_shared_customs_rub=batch_shared_customs_rub,
                unit_weight_kg=unit_weight_kg,
                unit_volume_cbm=unit_volume_cbm,
                packaging_unit_rub=packaging_unit_rub,
            )
        )
    if not rows:
        raise ValueError(f"В файле партий нет строк данных: {path}")
    return rows, has_remaining_col, fmt


def load_old_cogs(path: Path) -> tuple[dict[str, dict[str, Decimal]], str]:
    headers, records, fmt = read_table(path)
    cols = resolve_columns(headers, COGS_ALIASES)
    if "sku" not in cols or "unit_cogs" not in cols:
        raise ValueError(
            f"В файле старой себестоимости нужны колонки SKU и Себестоимость. Найдены: {headers}"
        )
    catalog: dict[str, dict[str, Decimal]] = {}
    for rec in records:
        sku = normalize_sku(rec.get(cols["sku"]))
        if not sku:
            continue
        catalog[sku] = {
            "unit_cogs": parse_decimal(rec.get(cols["unit_cogs"]), default_zero=True),
            "packaging": parse_decimal(rec.get(cols["packaging"]), default_zero=True) if "packaging" in cols else ZERO,
            "ads_spend": parse_decimal(rec.get(cols["ads_spend"]), default_zero=True) if "ads_spend" in cols else ZERO,
        }
    return catalog, fmt


def _extract_batch_shared_total(
    batch_id: str,
    field_label: str,
    values: list[Decimal | None],
) -> Decimal:
    positive = [v for v in values if v is not None and v > ZERO]
    if not positive:
        return ZERO
    first = positive[0]
    for v in positive[1:]:
        if v != first:
            raise ValueError(
                f"Партия {batch_id!r}: противоречивые значения в {field_label} ({first} и {v}). "
                f"Укажите единую общую сумму на партию или используйте построчную колонку."
            )
    return q2(first)


def _allocate_exact(total: Decimal, weights: list[Decimal]) -> list[Decimal]:
    n = len(weights)
    if n == 0:
        return []
    if total == ZERO:
        return [ZERO] * n
    weight_sum = sum(weights, Decimal("0"))
    if weight_sum <= Decimal("0"):
        weights = [Decimal("1")] * n
        weight_sum = Decimal(n)
    shares = [q2(total * w / weight_sum) for w in weights]
    diff = q2(total - sum(shares, ZERO))
    if diff != ZERO:
        max_idx = max(range(n), key=lambda i: (weights[i], i))
        shares[max_idx] = q2(shares[max_idx] + diff)
    return shares


def calculate_landed_costs(
    rows: list[RawBatchRow],
    has_remaining_col: bool,
    old_cogs: dict[str, dict[str, Decimal]] | None = None,
    allocation: str = "auto",
    export_mode: str = "auto",
    drift_threshold_pct: Decimal = Decimal("5.00"),
    keep_unmatched_old: bool = True,
) -> dict[str, Any]:
    old_cogs = old_cogs or {}
    has_old_cogs = bool(old_cogs)

    by_batch: dict[str, list[RawBatchRow]] = defaultdict(list)
    for r in rows:
        by_batch[r.batch_id].append(r)

    batch_lines_out: list[dict[str, Any]] = []

    for batch_id, b_rows in by_batch.items():
        invoice_rubs: list[Decimal] = []
        goods_cnys: list[Decimal] = []
        invoice_cnys: list[Decimal] = []
        for r in b_rows:
            g_cny = q2(Decimal(r.qty) * r.unit_price_cny)
            i_cny = q2(g_cny + r.domestic_cn_cny)
            i_rub = q2(i_cny * r.fx_rate)
            goods_cnys.append(g_cny)
            invoice_cnys.append(i_cny)
            invoice_rubs.append(i_rub)

        shared_freight = _extract_batch_shared_total(
            batch_id, "batch_shared_freight_rub", [r.batch_shared_freight_rub for r in b_rows]
        )
        shared_transfer = _extract_batch_shared_total(
            batch_id, "batch_shared_transfer_fee_rub", [r.batch_shared_transfer_fee_rub for r in b_rows]
        )
        shared_customs = _extract_batch_shared_total(
            batch_id, "batch_shared_customs_rub", [r.batch_shared_customs_rub for r in b_rows]
        )

        # Determine freight allocation basis
        used_freight_basis = "none"
        freight_weights: list[Decimal] = [Decimal(r.qty) for r in b_rows]
        if shared_freight > ZERO:
            all_weight = all(r.unit_weight_kg > Decimal("0") for r in b_rows)
            all_volume = all(r.unit_volume_cbm > Decimal("0") for r in b_rows)
            if allocation == "weight":
                if not all_weight:
                    raise ValueError(
                        f"Партия {batch_id!r}: выбран режим --allocation weight, но не у всех строк указан вес > 0."
                    )
                freight_weights = [Decimal(r.qty) * r.unit_weight_kg for r in b_rows]
                used_freight_basis = "weight"
            elif allocation == "volume":
                if not all_volume:
                    raise ValueError(
                        f"Партия {batch_id!r}: выбран режим --allocation volume, но не у всех строк указан объём > 0."
                    )
                freight_weights = [Decimal(r.qty) * r.unit_volume_cbm for r in b_rows]
                used_freight_basis = "volume"
            elif allocation == "value":
                freight_weights = list(invoice_rubs)
                used_freight_basis = "value"
            elif allocation == "qty":
                freight_weights = [Decimal(r.qty) for r in b_rows]
                used_freight_basis = "qty"
            else:  # auto
                if all_weight:
                    freight_weights = [Decimal(r.qty) * r.unit_weight_kg for r in b_rows]
                    used_freight_basis = "weight"
                elif all_volume:
                    freight_weights = [Decimal(r.qty) * r.unit_volume_cbm for r in b_rows]
                    used_freight_basis = "volume"
                elif sum(invoice_rubs, ZERO) > ZERO:
                    freight_weights = list(invoice_rubs)
                    used_freight_basis = "value"
                else:
                    freight_weights = [Decimal(r.qty) for r in b_rows]
                    used_freight_basis = "qty"

        alloc_freights = _allocate_exact(shared_freight, freight_weights)
        val_basis = list(invoice_rubs) if sum(invoice_rubs, ZERO) > ZERO else [Decimal(r.qty) for r in b_rows]
        alloc_transfers = _allocate_exact(shared_transfer, val_basis)
        alloc_customs = _allocate_exact(shared_customs, val_basis)

        for idx_in_batch, r in enumerate(b_rows):
            goods_cny = goods_cnys[idx_in_batch]
            invoice_cny = invoice_cnys[idx_in_batch]
            invoice_rub = invoice_rubs[idx_in_batch]
            pct_transfer_rub = q2(invoice_rub * r.transfer_fee_pct / HUNDRED)
            transfer_fee_rub = q2(pct_transfer_rub + r.line_transfer_fee_rub + alloc_transfers[idx_in_batch])
            freight_rub = q2(r.line_freight_rub + alloc_freights[idx_in_batch])
            customs_rub = q2(r.line_customs_rub + alloc_customs[idx_in_batch])
            total_landed_rub = q2(invoice_rub + transfer_fee_rub + freight_rub + customs_rub)
            unit_landed_cogs = q2(total_landed_rub / Decimal(r.sellable_qty))
            full_unit_with_pack = q2(unit_landed_cogs + r.packaging_unit_rub)

            batch_lines_out.append(
                {
                    "row_index": r.row_index,
                    "batch_id": r.batch_id,
                    "payment_date": r.payment_date_iso,
                    "sku": r.sku,
                    "title": r.title,
                    "qty": r.qty,
                    "defect_units": r.defect_units,
                    "sellable_qty": r.sellable_qty,
                    "remaining_qty": r.remaining_qty,
                    "unit_price_cny": str(q2(r.unit_price_cny)),
                    "fx_rate": str(q2(r.fx_rate)),
                    "domestic_cn_cny": str(r.domestic_cn_cny),
                    "goods_cny": str(goods_cny),
                    "invoice_cny": str(invoice_cny),
                    "invoice_rub": str(invoice_rub),
                    "transfer_fee_pct": str(q2(r.transfer_fee_pct)),
                    "transfer_fee_rub": str(transfer_fee_rub),
                    "freight_rub": str(freight_rub),
                    "freight_allocation_basis": used_freight_basis,
                    "customs_rub": str(customs_rub),
                    "total_landed_rub": str(total_landed_rub),
                    "unit_landed_cogs_rub": str(unit_landed_cogs),
                    "packaging_unit_rub": str(r.packaging_unit_rub),
                    "full_unit_cost_with_packaging_rub": str(full_unit_with_pack),
                }
            )

    batch_lines_out.sort(key=lambda b: (b["payment_date"], b["row_index"]))

    by_sku: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for b in batch_lines_out:
        by_sku[b["sku"]].append(b)

    effective_export_mode = export_mode
    if export_mode == "auto":
        effective_export_mode = "remaining" if has_remaining_col else "latest"

    skus_out: list[dict[str, Any]] = []
    exported_cogs_rows: list[dict[str, str]] = []

    total_invoice_cny = ZERO
    total_invoice_rub = ZERO
    total_transfer_rub = ZERO
    total_freight_rub = ZERO
    total_customs_rub = ZERO
    total_landed_rub_all = ZERO
    total_hidden_loss_rub = ZERO
    stale_understated_count = 0
    batch_cost_spike_count = 0

    for b in batch_lines_out:
        total_invoice_cny = q2(total_invoice_cny + Decimal(b["invoice_cny"]))
        total_invoice_rub = q2(total_invoice_rub + Decimal(b["invoice_rub"]))
        total_transfer_rub = q2(total_transfer_rub + Decimal(b["transfer_fee_rub"]))
        total_freight_rub = q2(total_freight_rub + Decimal(b["freight_rub"]))
        total_customs_rub = q2(total_customs_rub + Decimal(b["customs_rub"]))
        total_landed_rub_all = q2(total_landed_rub_all + Decimal(b["total_landed_rub"]))

    for sku in sorted(by_sku.keys()):
        s_batches = sorted(by_sku[sku], key=lambda x: (x["payment_date"], x["row_index"]))
        first_b = s_batches[0]
        latest_b = s_batches[-1]
        title = latest_b["title"] or first_b["title"]

        total_sellable = sum(int(b["sellable_qty"]) for b in s_batches)
        total_defects = sum(int(b["defect_units"]) for b in s_batches)
        sku_total_landed = sum((Decimal(b["total_landed_rub"]) for b in s_batches), ZERO)

        first_cogs = Decimal(first_b["unit_landed_cogs_rub"])
        latest_cogs = Decimal(latest_b["unit_landed_cogs_rub"])
        weighted_all = q2(sku_total_landed / Decimal(total_sellable))
        max_cogs = max(Decimal(b["unit_landed_cogs_rub"]) for b in s_batches)

        total_remaining: int | None = None
        if has_remaining_col:
            total_remaining = sum(int(b["remaining_qty"] or 0) for b in s_batches)
            if total_remaining > 0:
                rem_val = sum(
                    (Decimal(b["unit_landed_cogs_rub"]) * Decimal(int(b["remaining_qty"] or 0)) for b in s_batches),
                    ZERO,
                )
                weighted_remaining = q2(rem_val / Decimal(total_remaining))
            else:
                weighted_remaining = latest_cogs
        else:
            weighted_remaining = latest_cogs

        if effective_export_mode == "latest":
            recommended = latest_cogs
        elif effective_export_mode == "weighted":
            recommended = weighted_all
        elif effective_export_mode == "remaining":
            recommended = weighted_remaining
        elif effective_export_mode == "max":
            recommended = max_cogs
        else:
            raise ValueError(f"Неизвестный режим экспорта: {effective_export_mode}")

        batch_jump_rub = q2(latest_cogs - first_cogs)
        batch_jump_pct = (
            q2(batch_jump_rub * HUNDRED / first_cogs)
            if len(s_batches) > 1 and first_cogs > ZERO
            else ZERO
        )

        old_entry = old_cogs.get(sku)
        old_unit = old_entry["unit_cogs"] if old_entry is not None else None
        delta_vs_old_rub: Decimal | None = None
        delta_vs_old_pct: Decimal | None = None
        hidden_loss_rub = ZERO
        active_qty = (
            total_remaining
            if (has_remaining_col and total_remaining is not None and total_remaining > 0)
            else int(latest_b["sellable_qty"])
        )

        if old_unit is not None:
            delta_vs_old_rub = q2(recommended - old_unit)
            delta_vs_old_pct = q2(delta_vs_old_rub * HUNDRED / old_unit) if old_unit > ZERO else ZERO
            if delta_vs_old_rub > ZERO:
                hidden_loss_rub = q2(delta_vs_old_rub * Decimal(active_qty))
                total_hidden_loss_rub = q2(total_hidden_loss_rub + hidden_loss_rub)

        if old_unit is not None and delta_vs_old_pct is not None and delta_vs_old_pct >= drift_threshold_pct:
            status = "stale_understated"
            stale_understated_count += 1
        elif batch_jump_pct >= drift_threshold_pct:
            status = "batch_cost_spike"
            batch_cost_spike_count += 1
        elif has_old_cogs and old_unit is None:
            status = "new_sku_no_old_cogs"
        else:
            status = "stable"

        pack_latest = Decimal(latest_b["packaging_unit_rub"])
        export_packaging = pack_latest if pack_latest > ZERO else (old_entry["packaging"] if old_entry else ZERO)
        export_ads = old_entry["ads_spend"] if old_entry else ZERO

        skus_out.append(
            {
                "sku": sku,
                "title": title,
                "batches_count": len(s_batches),
                "total_sellable_qty": total_sellable,
                "total_defect_units": total_defects,
                "total_remaining_qty": total_remaining,
                "first_batch_id": first_b["batch_id"],
                "first_batch_date": first_b["payment_date"],
                "first_batch_fx_rate": first_b["fx_rate"],
                "first_batch_unit_cogs": str(first_cogs),
                "latest_batch_id": latest_b["batch_id"],
                "latest_batch_date": latest_b["payment_date"],
                "latest_batch_fx_rate": latest_b["fx_rate"],
                "latest_batch_unit_cogs": str(latest_cogs),
                "weighted_all_unit_cogs": str(weighted_all),
                "weighted_remaining_unit_cogs": str(weighted_remaining),
                "max_batch_unit_cogs": str(max_cogs),
                "recommended_unit_cogs": str(recommended),
                "packaging_unit_rub": str(export_packaging),
                "full_unit_cost_with_packaging_rub": str(q2(recommended + export_packaging)),
                "batch_jump_rub": str(batch_jump_rub),
                "batch_jump_pct": str(batch_jump_pct),
                "old_unit_cogs": str(old_unit) if old_unit is not None else None,
                "delta_vs_old_rub": str(delta_vs_old_rub) if delta_vs_old_rub is not None else None,
                "delta_vs_old_pct": str(delta_vs_old_pct) if delta_vs_old_pct is not None else None,
                "active_qty_for_loss": active_qty,
                "hidden_loss_total_rub": str(hidden_loss_rub),
                "status": status,
            }
        )

        exported_cogs_rows.append(
            {
                "Артикул поставщика": csv_safe(sku),
                "Себестоимость": str(recommended),
                "Упаковка": str(export_packaging),
                "Реклама": str(export_ads),
            }
        )

    unmatched_old_skus: list[str] = []
    if keep_unmatched_old and old_cogs:
        for sku in sorted(old_cogs.keys()):
            if sku not in by_sku:
                unmatched_old_skus.append(sku)
                entry = old_cogs[sku]
                exported_cogs_rows.append(
                    {
                        "Артикул поставщика": csv_safe(sku),
                        "Себестоимость": str(entry["unit_cogs"]),
                        "Упаковка": str(entry["packaging"]),
                        "Реклама": str(entry["ads_spend"]),
                    }
                )

    overhead_rub = q2(total_transfer_rub + total_freight_rub + total_customs_rub)
    overhead_share_pct = (
        q2(overhead_rub * HUNDRED / total_landed_rub_all) if total_landed_rub_all > ZERO else ZERO
    )

    return {
        "summary": {
            "sku_count": len(skus_out),
            "batch_line_count": len(batch_lines_out),
            "unique_batch_count": len(by_batch),
            "export_mode_requested": export_mode,
            "export_mode_applied": effective_export_mode,
            "allocation_requested": allocation,
            "drift_threshold_pct": str(q2(drift_threshold_pct)),
            "total_invoice_cny": str(total_invoice_cny),
            "total_invoice_rub": str(total_invoice_rub),
            "total_transfer_fee_rub": str(total_transfer_rub),
            "total_freight_rub": str(total_freight_rub),
            "total_customs_rub": str(total_customs_rub),
            "total_landed_rub": str(total_landed_rub_all),
            "overhead_share_pct": str(overhead_share_pct),
            "stale_understated_count": stale_understated_count,
            "batch_cost_spike_count": batch_cost_spike_count,
            "total_hidden_loss_rub": str(total_hidden_loss_rub),
            "unmatched_old_skus_preserved": unmatched_old_skus,
        },
        "skus": skus_out,
        "batches": batch_lines_out,
        "exported_cogs_rows": exported_cogs_rows,
    }


def render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# Партионный расчёт себестоимости из Китая (Landed Cost)",
        "",
    ]

    if s["stale_understated_count"] > 0:
        lines.extend(
            [
                f"> **ВНИМАНИЕ: ОБНАРУЖЕНО ЗАНИЖЕНИЕ СЕБЕСТОИМОСТИ В СТАРОЙ ТАБЛИЦЕ**",
                f"> У **{s['stale_understated_count']}** из {s['sku_count']} артикулов актуальная партионная себестоимость выше старой таблицы на >={s['drift_threshold_pct']}%. Скрытое занижение себестоимости на активном остатке составляет **{s['total_hidden_loss_rub']} руб.**",
                "",
            ]
        )
    elif s["batch_cost_spike_count"] > 0:
        lines.extend(
            [
                f"> **ВНИМАНИЕ: СКАЧОК СЕБЕСТОИМОСТИ МЕЖДУ ПАРТИЯМИ**",
                f"> У **{s['batch_cost_spike_count']}** артикулов себестоимость последней партии выросла на >={s['drift_threshold_pct']}% к первой партии.",
                "",
            ]
        )

    lines.extend(
        [
            "## Сводка по поставкам",
            f"- Уникальных партий: **{s['unique_batch_count']}** (строк: {s['batch_line_count']}, артикулов: {s['sku_count']})",
            f"- Режим выгрузки в `sku_cogs.csv`: `{s['export_mode_applied']}` (запрошен `{s['export_mode_requested']}`)",
            f"- Сумма закупки и доставки по Китаю: **{s['total_invoice_cny']} CNY** (**{s['total_invoice_rub']} руб.** по фактическим курсам оплаты)",
            f"- Комиссия за переводы: **{s['total_transfer_fee_rub']} руб.**",
            f"- Международная доставка (карго/логистика): **{s['total_freight_rub']} руб.**",
            f"- Таможня, пошлины, сертификация: **{s['total_customs_rub']} руб.**",
            f"- Итого партионная себестоимость на складе РФ: **{s['total_landed_rub']} руб.** (доля накладных расходов поверх инвойса: {s['overhead_share_pct']}%)",
            "",
            "## Сравнение по артикулам (руб. за 1 годную ед., без локальной упаковки РФ)",
            "",
            "| SKU | Партий | Старая COGS | 1-я партия | Последняя | Взвеш. (остаток) | В `sku_cogs.csv` | Упаковка РФ | Дельта к старой | Статус |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---|",
        ]
    )

    for r in report["skus"]:
        old_s = r["old_unit_cogs"] if r["old_unit_cogs"] is not None else "нет"
        delta_s = (
            f"{r['delta_vs_old_rub']} ({r['delta_vs_old_pct']}%)"
            if r["delta_vs_old_rub"] is not None
            else f"{r['batch_jump_rub']} ({r['batch_jump_pct']}%)"
        )
        lines.append(
            f"| `{r['sku']}` | {r['batches_count']} | {old_s} | {r['first_batch_unit_cogs']} | "
            f"{r['latest_batch_unit_cogs']} | {r['weighted_remaining_unit_cogs']} | "
            f"**{r['recommended_unit_cogs']}** | {r['packaging_unit_rub']} | {delta_s} | `{r['status']}` |"
        )

    lines.extend(
        [
            "",
            "## Детализация по партиям",
            "",
            "| Партия | Дата оплаты | SKU | Годных шт (брак) | Цена CNY | Курс | Инвойс руб | Комиссия руб | Доставка руб | Таможня руб | Себест. ед. руб |",
            "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )

    for b in report["batches"]:
        lines.append(
            f"| `{b['batch_id']}` | {b['payment_date']} | `{b['sku']}` | {b['sellable_qty']} ({b['defect_units']}) | "
            f"{b['unit_price_cny']} | {b['fx_rate']} | {b['invoice_rub']} | {b['transfer_fee_rub']} | "
            f"{b['freight_rub']} | {b['customs_rub']} | **{b['unit_landed_cogs_rub']}** |"
        )

    lines.extend(
        [
            "",
            "Готовый файл `sku_cogs.csv` сохранён в этой же папке и совместим напрямую с `wb-ozon-unit-profit` и `wb-ozon-sku-rescue`.",
        ]
    )
    return "\n".join(lines) + "\n"


def write_outputs(report: dict[str, Any], out_dir: Path, write_xlsx: bool = False) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Plug-and-play sku_cogs.csv for wb-ozon-unit-profit and wb-ozon-sku-rescue
    cogs_path = out_dir / "sku_cogs.csv"
    with cogs_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["Артикул поставщика", "Себестоимость", "Упаковка", "Реклама"],
            delimiter=";",
        )
        writer.writeheader()
        for row in report["exported_cogs_rows"]:
            writer.writerow(row)

    # 2. JSON report
    json_payload = {
        "summary": report["summary"],
        "skus": report["skus"],
        "batches": report["batches"],
    }
    (out_dir / "landed_cost_report.json").write_text(
        json.dumps(json_payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    # 3. Markdown report
    (out_dir / "landed_cost_report.md").write_text(render_markdown(report), encoding="utf-8")

    # 4. CSV audit report
    csv_fields = [
        "sku",
        "title",
        "batches_count",
        "total_sellable_qty",
        "total_defect_units",
        "total_remaining_qty",
        "first_batch_unit_cogs",
        "latest_batch_unit_cogs",
        "weighted_all_unit_cogs",
        "weighted_remaining_unit_cogs",
        "recommended_unit_cogs",
        "packaging_unit_rub",
        "full_unit_cost_with_packaging_rub",
        "old_unit_cogs",
        "delta_vs_old_rub",
        "delta_vs_old_pct",
        "hidden_loss_total_rub",
        "batch_jump_rub",
        "batch_jump_pct",
        "status",
    ]
    with (out_dir / "landed_cost_report.csv").open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=csv_fields, delimiter=";")
        writer.writeheader()
        for r in report["skus"]:
            writer.writerow({k: csv_safe(r.get(k, "")) for k in csv_fields})

    # 5. Optional XLSX workbook
    if write_xlsx:
        if openpyxl is None:
            raise RuntimeError("Для выгрузки --xlsx требуется пакет openpyxl (pip install openpyxl).")
        wb = openpyxl.Workbook()

        ws_sum = wb.active
        ws_sum.title = "Сводка"
        s = report["summary"]
        ws_sum.append(["Показатель", "Значение"])
        summary_rows = [
            ("Уникальных партий", s["unique_batch_count"]),
            ("Строк партий", s["batch_line_count"]),
            ("Артикулов", s["sku_count"]),
            ("Режим экспорта в sku_cogs.csv", s["export_mode_applied"]),
            ("Сумма инвойса (CNY)", s["total_invoice_cny"]),
            ("Сумма инвойса по курсам оплаты (руб.)", s["total_invoice_rub"]),
            ("Комиссии за переводы (руб.)", s["total_transfer_fee_rub"]),
            ("Международная доставка (руб.)", s["total_freight_rub"]),
            ("Таможня и сертификация (руб.)", s["total_customs_rub"]),
            ("Итого партионная себестоимость (руб.)", s["total_landed_rub"]),
            ("Доля накладных расходов (%)", s["overhead_share_pct"]),
            ("Артикулов с заниженной старой COGS", s["stale_understated_count"]),
            ("Артикулов со скачком между партиями", s["batch_cost_spike_count"]),
            ("Скрытое занижение на активном остатке (руб.)", s["total_hidden_loss_rub"]),
        ]
        for k, v in summary_rows:
            ws_sum.append([k, csv_safe(v)])

        ws_sku = wb.create_sheet("По артикулам")
        ws_sku.append(csv_fields)
        for r in report["skus"]:
            ws_sku.append([csv_safe(r.get(k, "")) for k in csv_fields])

        ws_batch = wb.create_sheet("Партии")
        batch_cols = [
            "batch_id",
            "payment_date",
            "sku",
            "title",
            "qty",
            "defect_units",
            "sellable_qty",
            "remaining_qty",
            "unit_price_cny",
            "fx_rate",
            "domestic_cn_cny",
            "invoice_rub",
            "transfer_fee_pct",
            "transfer_fee_rub",
            "freight_rub",
            "freight_allocation_basis",
            "customs_rub",
            "total_landed_rub",
            "unit_landed_cogs_rub",
            "packaging_unit_rub",
        ]
        ws_batch.append(batch_cols)
        for b in report["batches"]:
            ws_batch.append([csv_safe(b.get(k, "")) for k in batch_cols])

        wb.save(out_dir / "landed_cost_report.xlsx")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Детерминированный расчёт партионной себестоимости товаров из Китая и генерация sku_cogs.csv."
    )
    parser.add_argument("--batches", type=Path, required=True, help="Путь к таблице партий (CSV/TSV/XLSX)")
    parser.add_argument("--old-cogs", type=Path, default=None, help="Опционально: старый справочник sku_cogs.csv/.xlsx")
    parser.add_argument(
        "--allocation",
        choices=("auto", "weight", "volume", "value", "qty"),
        default="auto",
        help="Способ распределения общей доставки партии (по умолчанию auto)",
    )
    parser.add_argument(
        "--export-mode",
        choices=("auto", "latest", "weighted", "remaining", "max"),
        default="auto",
        help="Какую себестоимость писать в sku_cogs.csv (по умолчанию auto)",
    )
    parser.add_argument(
        "--drift-threshold-pct",
        type=str,
        default="5.0",
        help="Порог роста себестоимости в %% для статуса stale_understated / batch_cost_spike (по умолчанию 5.0)",
    )
    parser.add_argument("--map", type=str, default=None, help="Переопределение колонок: field=ColumnName,...")
    parser.add_argument("--out-dir", type=Path, required=True, help="Папка для сохранения отчётов и sku_cogs.csv")
    parser.add_argument("--xlsx", action="store_true", help="Сохранить также многолистовой Excel-отчёт")
    parser.add_argument(
        "--no-keep-unmatched-old",
        action="store_true",
        help="Не переносить в sku_cogs.csv артикулы из --old-cogs, которых нет в файле партий",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Вернуть код выхода 2, если найдено занижение старой COGS или скачок между партиями",
    )

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code in (0, None) else 1
    try:
        overrides = parse_override_map(args.map)
        drift_threshold = parse_decimal(args.drift_threshold_pct, default_zero=False)
        rows, has_remaining_col, _ = load_batches(args.batches, overrides=overrides)
        old_catalog: dict[str, dict[str, Decimal]] = {}
        if args.old_cogs is not None:
            old_catalog, _ = load_old_cogs(args.old_cogs)
        report = calculate_landed_costs(
            rows=rows,
            has_remaining_col=has_remaining_col,
            old_cogs=old_catalog,
            allocation=args.allocation,
            export_mode=args.export_mode,
            drift_threshold_pct=drift_threshold,
            keep_unmatched_old=not args.no_keep_unmatched_old,
        )
        write_outputs(report, args.out_dir, write_xlsx=args.xlsx)
    except Exception as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1

    s = report["summary"]
    if args.strict and (s["stale_understated_count"] > 0 or s["batch_cost_spike_count"] > 0):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
