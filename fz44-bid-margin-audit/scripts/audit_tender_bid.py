#!/usr/bin/env python3
"""Deterministic 44-FZ tender bid margin, walk-away price, and Art. 37 anti-dumping auditor."""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import zipfile
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any

try:
    import openpyxl  # type: ignore
    from openpyxl.utils.exceptions import InvalidFileException  # type: ignore
except ImportError:  # pragma: no cover - optional dependency
    openpyxl = None
    InvalidFileException = Exception


QUANT = Decimal("0.01")
ZERO = Decimal("0.00")
HUNDRED = Decimal("100.00")
DAYS_IN_YEAR = Decimal("365")
ANTI_DUMPING_THRESHOLD_PCT = Decimal("25.00")
ANTI_DUMPING_MULTIPLIER = Decimal("1.50")
ENCODINGS = ("utf-8-sig", "utf-8", "cp1251", "cp866")

SPEC_ALIASES: dict[str, tuple[str, ...]] = {
    "item": ("позиция", "наименование", "товар", "предмет", "item", "name", "title"),
    "qty": ("кол-во", "количество", "шт", "qty", "quantity"),
    "nmck_unit_price": (
        "нмцк за ед.", "нмцк ед.", "цена нмцк", "нмцк", "nmck_unit_price", "nmck_price", "unit_nmck",
    ),
    "unit_cogs": (
        "себестоимость ед.", "себестоимость", "закупка", "закупочная цена", "unit_cogs", "cogs",
    ),
    "logistics_per_unit": (
        "логистика ед.", "логистика за ед.", "логистика", "доставка", "logistics_per_unit", "logistics",
    ),
}


@dataclass
class SpecItem:
    item: str
    qty: Decimal
    nmck_unit_price: Decimal
    unit_cogs: Decimal
    logistics_per_unit: Decimal


@dataclass
class BidParams:
    bid_drop_pct: Decimal = Decimal("10.00")
    min_margin_pct: Decimal = Decimal("12.00")
    bid_security_pct: Decimal = Decimal("1.00")
    perf_security_pct: Decimal = Decimal("5.00")
    bg_fee_pct: Decimal = Decimal("2.50")
    payment_days: int = 30
    rate_annual_pct: Decimal = Decimal("20.00")
    tax_mode: str = "usn_income"
    tax_rate_pct: Decimal = Decimal("6.00")
    vat_rate_pct: Decimal = Decimal("22.00")


def q2(value: Decimal) -> Decimal:
    return value.quantize(QUANT, rounding=ROUND_HALF_UP)


def csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
        return "'" + text
    return text


def normalize_header(header: Any) -> str:
    return re.sub(r"\s+", " ", str(header or "").strip().casefold())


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


def parse_col_overrides(spec: str | None) -> dict[str, str]:
    result: dict[str, str] = {}
    if not spec:
        return result
    for part in spec.split(","):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        if k.strip() and v.strip():
            result[k.strip()] = v.strip()
    return result


def _detect_delimiter(lines: list[str]) -> str:
    sample = [ln for ln in lines[:10] if ln.strip()]
    best_delim = ";"
    best_cnt = -1
    for d in (";", ",", "\t"):
        cnt = sum(ln.count(d) for ln in sample)
        if cnt > best_cnt:
            best_cnt = cnt
            best_delim = d
    return best_delim


def read_spec_table(path: Path) -> tuple[list[str], list[dict[str, Any]], dict[str, Any]]:
    if not path.exists():
        raise FileNotFoundError(f"Файл не найден: {path}")
    suffix = path.suffix.casefold()
    meta: dict[str, Any] = {"source_file": str(path), "encoding": None, "delimiter": None}

    if suffix in (".xlsx", ".xlsm"):
        if openpyxl is None:
            raise RuntimeError("Для чтения .xlsx требуется пакет openpyxl (pip install openpyxl).")
        try:
            wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
        except (zipfile.BadZipFile, InvalidFileException, KeyError, OSError) as exc:
            raise ValueError(f"Не удалось открыть XLSX-файл {path}: {exc}") from exc
        try:
            ws = wb.active
            if ws is None:
                raise ValueError(f"В XLSX-файле отсутствует активный лист: {path}")
            rows_iter = ws.iter_rows(values_only=True)
            header_row = next(rows_iter, None)
            if not header_row:
                raise ValueError("Пустой XLSX-файл")
            headers = [str(h or "").strip() for h in header_row]
            records: list[dict[str, Any]] = []
            for row in rows_iter:
                if not any(str(c or "").strip() for c in row):
                    continue
                rec = {headers[i]: (row[i] if i < len(row) else "") for i in range(len(headers)) if headers[i]}
                records.append(rec)
        finally:
            wb.close()
        meta["encoding"] = "xlsx"
        return headers, records, meta

    raw_bytes = path.read_bytes()
    text: str | None = None
    for enc in ENCODINGS:
        try:
            text = raw_bytes.decode(enc)
            meta["encoding"] = enc
            break
        except UnicodeDecodeError:
            continue
    if text is None:
        raise UnicodeDecodeError("utf-8", raw_bytes, 0, 1, "Не удалось определить кодировку файла")

    lines = text.splitlines()
    if not lines:
        raise ValueError("Пустой CSV-файл")
    delim = _detect_delimiter(lines)
    meta["delimiter"] = delim
    reader = csv.DictReader(lines, delimiter=delim)
    headers = [str(h or "").strip() for h in (reader.fieldnames or [])]
    records = [
        {str(k or "").strip(): v for k, v in row.items() if k}
        for row in reader
        if any(str(v or "").strip() for v in row.values())
    ]
    return headers, records, meta


def load_spec_items(path: Path, col_overrides: dict[str, str] | None = None) -> tuple[list[SpecItem], dict[str, Any]]:
    headers, records, meta = read_spec_table(path)
    overrides = col_overrides or {}
    norm_to_orig = {normalize_header(h): h for h in headers if h}
    col_map: dict[str, str] = {}

    for field_name, aliases in SPEC_ALIASES.items():
        if field_name in overrides:
            target = normalize_header(overrides[field_name])
            if target not in norm_to_orig:
                raise ValueError(f"Колонка '{overrides[field_name]}' для '{field_name}' не найдена")
            col_map[field_name] = norm_to_orig[target]
            continue
        for alias in aliases:
            if alias in norm_to_orig:
                col_map[field_name] = norm_to_orig[alias]
                break

    for req in ("item", "qty", "nmck_unit_price", "unit_cogs"):
        if req not in col_map:
            raise ValueError(f"Обязательная колонка '{req}' не найдена в заголовках: {headers}")

    items: list[SpecItem] = []
    for rec in records:
        name = str(rec.get(col_map["item"], "") or "").strip()
        if not name or name.casefold() in ("итого", "всего", "total"):
            continue
        qty = parse_decimal(rec.get(col_map["qty"]))
        nmck_u = parse_decimal(rec.get(col_map["nmck_unit_price"]))
        cogs_u = parse_decimal(rec.get(col_map["unit_cogs"]))
        log_u = (
            parse_decimal(rec.get(col_map["logistics_per_unit"]), default_zero=True)
            if "logistics_per_unit" in col_map
            else ZERO
        )
        if qty <= ZERO or nmck_u <= ZERO:
            raise ValueError(f"Некорректные qty/nmck_unit_price для позиции '{name}'")
        items.append(
            SpecItem(
                item=name,
                qty=qty,
                nmck_unit_price=nmck_u,
                unit_cogs=cogs_u,
                logistics_per_unit=log_u,
            )
        )

    if not items:
        raise ValueError("Спецификация не содержит позиций")
    return items, meta


def evaluate_bid(
    nmck_total: Decimal,
    total_cogs: Decimal,
    total_logistics: Decimal,
    bid_price: Decimal,
    params: BidParams,
) -> dict[str, Any]:
    bid_price = q2(bid_price)
    drop_pct = q2(((nmck_total - bid_price) / nmck_total) * HUNDRED) if nmck_total > ZERO else ZERO
    anti_dumping = drop_pct >= ANTI_DUMPING_THRESHOLD_PCT
    perf_mult = ANTI_DUMPING_MULTIPLIER if anti_dumping else Decimal("1.00")

    bid_security_amount = q2(nmck_total * params.bid_security_pct / HUNDRED)
    effective_perf_security_pct = q2(params.perf_security_pct * perf_mult)
    perf_security_amount = q2(nmck_total * effective_perf_security_pct / HUNDRED)
    bg_fee_cost = q2((bid_security_amount + perf_security_amount) * params.bg_fee_pct / HUNDRED)

    direct_cost = q2(total_cogs + total_logistics)
    working_capital_cost = q2(
        direct_cost * (params.rate_annual_pct / HUNDRED) * (Decimal(params.payment_days) / DAYS_IN_YEAR)
    )

    vat_payable = ZERO
    income_tax = ZERO
    if params.tax_mode == "usn_income":
        income_tax = q2(bid_price * params.tax_rate_pct / HUNDRED) if bid_price > ZERO else ZERO
    elif params.tax_mode == "usn_profit":
        taxable = bid_price - direct_cost - bg_fee_cost - working_capital_cost
        income_tax = q2(taxable * params.tax_rate_pct / HUNDRED) if taxable > ZERO else ZERO
    elif params.tax_mode == "osno_vat":
        vat_div = HUNDRED + params.vat_rate_pct
        output_vat = q2(bid_price * params.vat_rate_pct / vat_div)
        input_vat = q2(direct_cost * params.vat_rate_pct / vat_div)
        vat_payable = q2(max(ZERO, output_vat - input_vat))
        rev_ex_vat = bid_price - output_vat
        cost_ex_vat = (direct_cost - input_vat) + bg_fee_cost + working_capital_cost
        taxable = rev_ex_vat - cost_ex_vat
        income_tax = q2(taxable * params.tax_rate_pct / HUNDRED) if taxable > ZERO else ZERO
    else:
        raise ValueError(f"Неизвестный режим налогообложения: {params.tax_mode}")

    total_tax = q2(vat_payable + income_tax)
    total_costs = q2(direct_cost + bg_fee_cost + working_capital_cost + total_tax)
    net_profit = q2(bid_price - total_costs)
    net_margin_pct = q2((net_profit / bid_price) * HUNDRED) if bid_price > ZERO else ZERO

    return {
        "nmck_total": nmck_total,
        "bid_price": bid_price,
        "bid_drop_pct": drop_pct,
        "anti_dumping_triggered": anti_dumping,
        "perf_security_multiplier": perf_mult,
        "bid_security_amount": bid_security_amount,
        "effective_perf_security_pct": effective_perf_security_pct,
        "perf_security_amount": perf_security_amount,
        "bg_fee_cost": bg_fee_cost,
        "total_cogs": total_cogs,
        "total_logistics": total_logistics,
        "working_capital_cost": working_capital_cost,
        "vat_payable": vat_payable,
        "income_tax": income_tax,
        "total_tax": total_tax,
        "total_costs": total_costs,
        "net_profit": net_profit,
        "net_margin_pct": net_margin_pct,
    }


def find_min_viable_bid(
    nmck_total: Decimal,
    total_cogs: Decimal,
    total_logistics: Decimal,
    params: BidParams,
) -> Decimal:
    """Binary-search exact minimum bid price (in 0.01 steps) meeting params.min_margin_pct."""
    lo_cents = 1
    hi_cents = int(q2(nmck_total * Decimal("10")) * 100)
    if hi_cents < 100:
        hi_cents = 100_000_00

    # Ensure upper bound satisfies target margin
    while True:
        ev = evaluate_bid(nmck_total, total_cogs, total_logistics, Decimal(hi_cents) / HUNDRED, params)
        if ev["net_margin_pct"] >= params.min_margin_pct and ev["net_profit"] >= ZERO:
            break
        hi_cents *= 2
        if hi_cents > 10**14:
            return q2(Decimal(hi_cents) / HUNDRED)

    # Note: anti-dumping creates a small step at 75% of NMCK; check both below and above threshold cleanly.
    while lo_cents < hi_cents:
        mid = (lo_cents + hi_cents) // 2
        ev = evaluate_bid(nmck_total, total_cogs, total_logistics, Decimal(mid) / HUNDRED, params)
        if ev["net_margin_pct"] >= params.min_margin_pct and ev["net_profit"] >= ZERO:
            hi_cents = mid
        else:
            lo_cents = mid + 1
    return q2(Decimal(lo_cents) / HUNDRED)


def audit_tender(items: list[SpecItem], params: BidParams) -> dict[str, Any]:
    nmck_total = ZERO
    total_cogs = ZERO
    total_logistics = ZERO

    bid_factor = (HUNDRED - params.bid_drop_pct) / HUNDRED
    item_rows: list[dict[str, Any]] = []

    for it in items:
        line_nmck = q2(it.qty * it.nmck_unit_price)
        line_cogs = q2(it.qty * it.unit_cogs)
        line_log = q2(it.qty * it.logistics_per_unit)
        line_bid = q2(line_nmck * bid_factor)
        line_gross_profit = q2(line_bid - line_cogs - line_log)
        line_gross_margin = q2((line_gross_profit / line_bid) * HUNDRED) if line_bid > ZERO else ZERO

        nmck_total = q2(nmck_total + line_nmck)
        total_cogs = q2(total_cogs + line_cogs)
        total_logistics = q2(total_logistics + line_log)

        item_rows.append({
            "item": it.item,
            "qty": f"{it.qty:.2f}",
            "nmck_unit_price": f"{it.nmck_unit_price:.2f}",
            "nmck_line_total": f"{line_nmck:.2f}",
            "bid_line_total": f"{line_bid:.2f}",
            "unit_cogs": f"{it.unit_cogs:.2f}",
            "cogs_line_total": f"{line_cogs:.2f}",
            "logistics_per_unit": f"{it.logistics_per_unit:.2f}",
            "logistics_line_total": f"{line_log:.2f}",
            "gross_profit": f"{line_gross_profit:.2f}",
            "gross_margin_pct": f"{line_gross_margin:.2f}",
        })

    proposed_bid = q2(nmck_total * bid_factor)
    ev = evaluate_bid(nmck_total, total_cogs, total_logistics, proposed_bid, params)
    min_viable_bid = find_min_viable_bid(nmck_total, total_cogs, total_logistics, params)
    max_viable_drop_pct = q2(((nmck_total - min_viable_bid) / nmck_total) * HUNDRED) if nmck_total > ZERO else ZERO

    warnings: list[dict[str, str]] = []
    if ev["anti_dumping_triggered"]:
        warnings.append({
            "code": "anti_dumping_44fz_art37",
            "severity": "high",
            "message": (
                f"Снижение {ev['bid_drop_pct']:.2f}% >= 25%: срабатывает ст. 37 44-ФЗ (антидемпинг) - "
                f"обеспечение исполнения контракта увеличивается в 1.5 раза "
                f"(до {ev['effective_perf_security_pct']:.2f}% = {ev['perf_security_amount']:.2f} ₽)."
            ),
        })
    if ev["net_profit"] <= ZERO:
        warnings.append({
            "code": "loss_making_bid",
            "severity": "critical",
            "message": f"Заявка убыточна: чистая прибыль {ev['net_profit']:.2f} ₽ ({ev['net_margin_pct']:.2f}%).",
        })
    elif ev["net_margin_pct"] < params.min_margin_pct:
        warnings.append({
            "code": "below_min_margin",
            "severity": "high",
            "message": (
                f"Чистая маржа {ev['net_margin_pct']:.2f}% ниже целевого порога {params.min_margin_pct:.2f}%. "
                f"Минимальная рентабельная цена (walk-away): {min_viable_bid:.2f} ₽."
            ),
        })

    decision = "go" if not warnings else ("no_go" if ev["net_profit"] <= ZERO or ev["net_margin_pct"] < params.min_margin_pct else "caution_antidumping")

    return {
        "parameters": {
            "bid_drop_pct": f"{params.bid_drop_pct:.2f}",
            "min_margin_pct": f"{params.min_margin_pct:.2f}",
            "bid_security_pct": f"{params.bid_security_pct:.2f}",
            "perf_security_pct": f"{params.perf_security_pct:.2f}",
            "bg_fee_pct": f"{params.bg_fee_pct:.2f}",
            "payment_days": params.payment_days,
            "rate_annual_pct": f"{params.rate_annual_pct:.2f}",
            "tax_mode": params.tax_mode,
            "tax_rate_pct": f"{params.tax_rate_pct:.2f}",
            "vat_rate_pct": f"{params.vat_rate_pct:.2f}",
        },
        "summary": {
            "items_count": len(item_rows),
            "nmck_total": f"{ev['nmck_total']:.2f}",
            "proposed_bid": f"{ev['bid_price']:.2f}",
            "bid_drop_pct": f"{ev['bid_drop_pct']:.2f}",
            "anti_dumping_triggered": ev["anti_dumping_triggered"],
            "perf_security_multiplier": f"{ev['perf_security_multiplier']:.2f}",
            "bid_security_amount": f"{ev['bid_security_amount']:.2f}",
            "perf_security_amount": f"{ev['perf_security_amount']:.2f}",
            "bg_fee_cost": f"{ev['bg_fee_cost']:.2f}",
            "total_cogs": f"{ev['total_cogs']:.2f}",
            "total_logistics": f"{ev['total_logistics']:.2f}",
            "working_capital_cost": f"{ev['working_capital_cost']:.2f}",
            "vat_payable": f"{ev['vat_payable']:.2f}",
            "income_tax": f"{ev['income_tax']:.2f}",
            "total_tax": f"{ev['total_tax']:.2f}",
            "total_costs": f"{ev['total_costs']:.2f}",
            "net_profit": f"{ev['net_profit']:.2f}",
            "net_margin_pct": f"{ev['net_margin_pct']:.2f}",
            "min_viable_bid": f"{min_viable_bid:.2f}",
            "max_viable_drop_pct": f"{max_viable_drop_pct:.2f}",
            "decision": decision,
        },
        "warnings": warnings,
        "items": item_rows,
    }


def write_csv(out_path: Path, items: list[dict[str, Any]]) -> None:
    fieldnames = [
        "item", "qty", "nmck_unit_price", "nmck_line_total", "bid_line_total",
        "unit_cogs", "cogs_line_total", "logistics_per_unit", "logistics_line_total",
        "gross_profit", "gross_margin_pct",
    ]
    with out_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, delimiter=";")
        writer.writeheader()
        for it in items:
            row = dict(it)
            row["item"] = csv_safe(row["item"])
            writer.writerow(row)


def write_xlsx(out_path: Path, result: dict[str, Any]) -> None:
    if openpyxl is None:
        raise RuntimeError("Для записи .xlsx требуется пакет openpyxl (pip install openpyxl).")
    wb = openpyxl.Workbook()
    try:
        ws = wb.active
        ws.title = "Summary"
        ws.append(["Показатель", "Значение"])
        for k, v in result["summary"].items():
            ws.append([k, csv_safe(v)])

        ws_items = wb.create_sheet("LotSpec")
        headers = [
            "Позиция", "Кол-во", "НМЦК ед.", "НМЦК итого", "Цена заявки",
            "Себестоимость ед.", "Себестоимость итого", "Логистика ед.",
            "Логистика итого", "Валовая прибыль", "Валовая маржа %",
        ]
        ws_items.append(headers)
        for it in result["items"]:
            ws_items.append([
                csv_safe(it["item"]),
                float(it["qty"]),
                float(it["nmck_unit_price"]),
                float(it["nmck_line_total"]),
                float(it["bid_line_total"]),
                float(it["unit_cogs"]),
                float(it["cogs_line_total"]),
                float(it["logistics_per_unit"]),
                float(it["logistics_line_total"]),
                float(it["gross_profit"]),
                float(it["gross_margin_pct"]),
            ])
        wb.save(out_path)
    finally:
        wb.close()


def render_markdown(result: dict[str, Any]) -> str:
    s = result["summary"]
    p = result["parameters"]
    lines = [
        "# Аудит маржинальности тендерной заявки (44-ФЗ)",
        "",
        f"- **Решение:** `{s['decision']}`",
        f"- **НМЦК лота:** `{s['nmck_total']} ₽`",
        f"- **Предлагаемая цена (снижение {s['bid_drop_pct']}%):** `{s['proposed_bid']} ₽`",
        f"- **Режим налогообложения:** `{p['tax_mode']}` (ставка `{p['tax_rate_pct']}%`)",
        f"- **Чистая прибыль:** `{s['net_profit']} ₽` (**{s['net_margin_pct']}%** при пороге `{p['min_margin_pct']}%`)",
        f"- **Минимальная цена выхода (`min_viable_bid`):** `{s['min_viable_bid']} ₽` (макс. снижение: `{s['max_viable_drop_pct']}%`)",
        f"- **Антидемпинг ст. 37 44-ФЗ (`>= 25%`):** `{'ДА (обеспечение x1.5)' if s['anti_dumping_triggered'] else 'Нет'}`",
        "",
        "## Структура затрат",
        "",
        "| Статья | Сумма, ₽ |",
        "|---|---:|",
        f"| Закупка (COGS) | {s['total_cogs']} |",
        f"| Логистика | {s['total_logistics']} |",
        f"| Банковская гарантия (заявка `{s['bid_security_amount']}` + контракт `{s['perf_security_amount']}`) | {s['bg_fee_cost']} |",
        f"| Стоимость отсрочки платежа ({p['payment_days']} дн. под {p['rate_annual_pct']}% годовых) | {s['working_capital_cost']} |",
        f"| Налоги всего (НДС `{s['vat_payable']}` + налог `{s['income_tax']}`) | {s['total_tax']} |",
        f"| **Итого затраты** | **{s['total_costs']}** |",
        f"| **Чистая прибыль** | **{s['net_profit']}** |",
        "",
        "## Предупреждения",
        "",
    ]
    if result["warnings"]:
        for w in result["warnings"]:
            lines.append(f"- **[{w['severity'].upper()}] `{w['code']}`:** {w['message']}")
    else:
        lines.append("_Критических рисков не выявлено - заявка укладывается в целевую маржу._")

    lines.extend([
        "",
        "## Спецификация лота",
        "",
        "| Позиция | Кол-во | НМЦК итого, ₽ | Цена заявки, ₽ | Закупка, ₽ | Логистика, ₽ | Валовая прибыль, ₽ |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ])
    for it in result["items"]:
        lines.append(
            f"| {it['item']} | {it['qty']} | {it['nmck_line_total']} | {it['bid_line_total']} | "
            f"{it['cogs_line_total']} | {it['logistics_line_total']} | {it['gross_profit']} |"
        )
    lines.append("")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Расчёт маржинальности тендера 44-ФЗ, точки выхода и антидемпинга ст. 37."
    )
    parser.add_argument("--spec", required=True, help="Путь к спецификации лота (.csv/.xlsx)")
    parser.add_argument("--out-dir", default=".", help="Каталог для сохранения отчётов")
    parser.add_argument("--bid-drop-pct", default="10.0", help="Снижение от НМЦК, %% (по умолчанию 10.0)")
    parser.add_argument("--min-margin", default="12.0", help="Минимальная целевая чистая маржа, %% (по умолчанию 12.0)")
    parser.add_argument("--bid-security-pct", default="1.0", help="Обеспечение заявки, %% от НМЦК (по умолчанию 1.0)")
    parser.add_argument("--perf-security-pct", default="5.0", help="Обеспечение контракта, %% от НМЦК (по умолчанию 5.0)")
    parser.add_argument("--bg-fee-pct", default="2.5", help="Комиссия БГ, %% от суммы обеспечений (по умолчанию 2.5)")
    parser.add_argument("--payment-days", type=int, default=30, help="Отсрочка оплаты в днях (по умолчанию 30)")
    parser.add_argument("--rate-annual", default="20.0", help="Годовая стоимость финансирования, %% (по умолчанию 20.0)")
    parser.add_argument(
        "--tax-mode",
        choices=("usn_income", "usn_profit", "osno_vat"),
        default="usn_income",
        help="Режим налогообложения (по умолчанию usn_income)",
    )
    parser.add_argument("--tax-rate", default=None, help="Ставка налога, %% (по умолчанию 6.0 для УСН, 25.0 для osno_vat)")
    parser.add_argument("--vat-rate", default="22.0", help="Ставка НДС для osno_vat, %% (по умолчанию 22.0)")
    parser.add_argument("--cols", default=None, help="Ручной маппинг колонок: item=...,qty=...,nmck_unit_price=...")
    parser.add_argument("--xlsx", action="store_true", help="Сохранить также tender_bid_audit.xlsx (требует openpyxl)")
    parser.add_argument("--strict", action="store_true", help="Вернуть код 2 при низкой марже, убытке или антидемпинге")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code in (0, None) else 1
    try:
        overrides = parse_col_overrides(args.cols)
        effective_tax_rate = args.tax_rate if args.tax_rate is not None else ("25.0" if args.tax_mode == "osno_vat" else "6.0")
        params = BidParams(
            bid_drop_pct=parse_decimal(args.bid_drop_pct),
            min_margin_pct=parse_decimal(args.min_margin),
            bid_security_pct=parse_decimal(args.bid_security_pct),
            perf_security_pct=parse_decimal(args.perf_security_pct),
            bg_fee_pct=parse_decimal(args.bg_fee_pct),
            payment_days=args.payment_days,
            rate_annual_pct=parse_decimal(args.rate_annual),
            tax_mode=args.tax_mode,
            tax_rate_pct=parse_decimal(effective_tax_rate),
            vat_rate_pct=parse_decimal(args.vat_rate),
        )
        if params.bid_drop_pct < ZERO or params.bid_drop_pct >= HUNDRED:
            raise ValueError("bid-drop-pct должен быть в диапазоне [0, 100)")
        if params.payment_days < 0:
            raise ValueError("payment-days не может быть отрицательным")

        items, meta = load_spec_items(Path(args.spec), col_overrides=overrides)
        result = audit_tender(items, params)
        result["meta"] = meta

        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "tender_bid_audit.json").write_text(
            json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        (out_dir / "tender_bid_audit.md").write_text(render_markdown(result), encoding="utf-8")
        write_csv(out_dir / "tender_bid_audit.csv", result["items"])
        if args.xlsx:
            write_xlsx(out_dir / "tender_bid_audit.xlsx", result)
    except Exception as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1

    if args.strict and result["warnings"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
