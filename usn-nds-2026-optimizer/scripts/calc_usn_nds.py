#!/usr/bin/env python3
"""Deterministic USN + NDS 2026 threshold detector and tax-regime optimizer for KUDIR exports."""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import re
import sys
import zipfile
from collections import defaultdict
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

VAT_EXEMPT_LIMIT = Decimal("20000000.00")
VAT_5_LIMIT = Decimal("272500000.00")
USN_LIMIT = Decimal("490500000.00")

ENCODINGS = ("utf-8-sig", "utf-8", "cp1251", "cp866")

KUDIR_ALIASES: dict[str, tuple[str, ...]] = {
    "date": ("дата", "дата операции", "дата документа", "период", "месяц", "date", "op_date", "period"),
    "op_type": ("тип операции", "вид операции", "операция", "тип", "направление", "op_type", "type"),
    "amount": ("сумма", "сумма операции", "сумма руб", "amount", "sum"),
    "has_input_vat": ("с ндс", "входящий ндс флаг", "ндс поставщика", "есть ндс", "has_input_vat", "vat_included"),
    "input_vat_amount": ("входящий ндс", "сумма ндс", "ндс", "input_vat", "input_vat_amount", "vat_amount"),
    "description": ("содержание операции", "назначение", "описание", "комментарий", "контрагент", "description"),
}


@dataclass
class KudirOp:
    month: str
    op_type: str  # "income" | "expense"
    amount: Decimal
    input_vat: Decimal
    description: str = ""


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


def parse_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    text = str(value or "").strip().casefold()
    return text in ("да", "yes", "true", "1", "+", "с ндс", "y")


def parse_month(value: Any) -> str:
    if isinstance(value, dt.datetime):
        return f"{value.year:04d}-{value.month:02d}"
    if isinstance(value, dt.date):
        return f"{value.year:04d}-{value.month:02d}"
    text = str(value or "").strip()
    if not text:
        raise ValueError("пустая дата операции")
    m = re.match(r"^(\d{4})-(\d{2})(?:-\d{2})?", text)
    if m:
        return f"{int(m.group(1)):04d}-{int(m.group(2)):02d}"
    m = re.match(r"^(\d{1,2})[./](\d{1,2})[./](\d{4})", text)
    if m:
        return f"{int(m.group(3)):04d}-{int(m.group(2)):02d}"
    m = re.match(r"^(\d{1,2})[./](\d{4})$", text)
    if m:
        return f"{int(m.group(2)):04d}-{int(m.group(1)):02d}"
    raise ValueError(f"некорректный формат даты: {value!r}")


def classify_op_type(value: Any) -> str:
    text = str(value or "").strip().casefold()
    if any(k in text for k in ("доход", "выруч", "поступлен", "реализац", "income", "revenue", "sale")):
        return "income"
    if any(k in text for k in ("расход", "оплат", "списан", "закуп", "expense", "cost", "purchase")):
        return "expense"
    raise ValueError(f"неизвестный тип операции КУДиР: {value!r}")


def read_table(path: Path) -> tuple[list[str], list[dict[str, Any]], str]:
    if not path.exists():
        raise FileNotFoundError(f"Файл не найден: {path}")
    suffix = path.suffix.casefold()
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
                raise ValueError(f"Пустой XLSX-файл: {path}")
            headers = [str(c).strip() if c is not None else f"col_{i}" for i, c in enumerate(header_row)]
            records = []
            for row in rows_iter:
                if row is None or all(v is None or str(v).strip() == "" for v in row):
                    continue
                records.append({headers[i]: (row[i] if i < len(row) else None) for i in range(len(headers))})
            return headers, records, "xlsx"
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
        raise ValueError(f"Не удалось декодировать файл {path} (пробовались {', '.join(ENCODINGS)}).")

    lines = [ln for ln in decoded.splitlines() if ln.strip()]
    if not lines:
        raise ValueError(f"Пустой CSV-файл: {path}")
    sample = "\n".join(lines[:10])
    delimiter = ";" if sample.count(";") >= sample.count(",") else ","
    if "\t" in lines[0] and lines[0].count("\t") > max(lines[0].count(";"), lines[0].count(",")):
        delimiter = "\t"

    reader = csv.DictReader(lines, delimiter=delimiter)
    if not reader.fieldnames:
        raise ValueError(f"Не найдены заголовки колонок в {path}")
    headers = [h.strip() for h in reader.fieldnames if h is not None]
    records = []
    for row in reader:
        cleaned = {(k.strip() if k is not None else ""): v for k, v in row.items()}
        if all(v is None or str(v).strip() == "" for v in cleaned.values()):
            continue
        records.append(cleaned)
    return headers, records, f"csv:{used_enc}:{delimiter}"


def parse_col_overrides(raw: str | None) -> dict[str, str]:
    result: dict[str, str] = {}
    if not raw:
        return result
    for part in raw.split(","):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        result[k.strip()] = v.strip()
    return result


def resolve_columns(
    headers: list[str],
    aliases: dict[str, tuple[str, ...]],
    overrides: dict[str, str] | None = None,
) -> dict[str, str]:
    norm_to_orig = {normalize_header(h): h for h in headers}
    mapping: dict[str, str] = {}
    overrides = overrides or {}
    for canonical, cand_list in aliases.items():
        if canonical in overrides:
            target = normalize_header(overrides[canonical])
            if target in norm_to_orig:
                mapping[canonical] = norm_to_orig[target]
                continue
            raise ValueError(f"Колонка '{overrides[canonical]}' для поля '{canonical}' не найдена.")
        for alias in cand_list:
            if normalize_header(alias) in norm_to_orig:
                mapping[canonical] = norm_to_orig[normalize_header(alias)]
                break
    return mapping


def load_kudir(
    path: Path,
    standard_vat_rate: Decimal = Decimal("22.00"),
    col_overrides: dict[str, str] | None = None,
) -> tuple[list[KudirOp], dict[str, Any]]:
    headers, records, source_meta = read_table(path)
    col_map = resolve_columns(headers, KUDIR_ALIASES, col_overrides)
    missing = [req for req in ("date", "op_type", "amount") if req not in col_map]
    if missing:
        raise ValueError(f"В выгрузке КУДиР отсутствуют обязательные колонки: {', '.join(missing)}")

    ops: list[KudirOp] = []
    for idx, row in enumerate(records, start=2):
        try:
            month = parse_month(row.get(col_map["date"]))
            op_type = classify_op_type(row.get(col_map["op_type"]))
            amount = abs(parse_decimal(row.get(col_map["amount"])))
        except ValueError as exc:
            raise ValueError(f"Строка {idx}: {exc}") from exc

        input_vat = ZERO
        if op_type == "expense":
            raw_vat = row.get(col_map["input_vat_amount"]) if "input_vat_amount" in col_map else None
            if raw_vat is not None and str(raw_vat).strip():
                input_vat = abs(parse_decimal(raw_vat, default_zero=True))
            elif "has_input_vat" in col_map and parse_bool(row.get(col_map["has_input_vat"])):
                input_vat = q2(amount * standard_vat_rate / (HUNDRED + standard_vat_rate))
            if input_vat > amount:
                input_vat = amount

        desc = str(row.get(col_map["description"], "") or "").strip() if "description" in col_map else ""
        ops.append(KudirOp(month=month, op_type=op_type, amount=amount, input_vat=input_vat, description=desc))

    if not ops:
        raise ValueError("В файле КУДиР не найдено ни одной операции.")
    return ops, {"source": source_meta, "rows": len(ops), "columns": col_map}


def analyze_usn_nds(
    ops: list[KudirOp],
    *,
    prev_year_income: Decimal = ZERO,
    usn_income_rate: Decimal = Decimal("6.00"),
    usn_profit_rate: Decimal = Decimal("15.00"),
    min_tax_rate: Decimal = Decimal("1.00"),
    standard_vat_rate: Decimal = Decimal("22.00"),
) -> dict[str, Any]:
    by_month: dict[str, dict[str, Decimal]] = defaultdict(
        lambda: {"income": ZERO, "expense": ZERO, "input_vat": ZERO}
    )
    for op in ops:
        if op.op_type == "income":
            by_month[op.month]["income"] = q2(by_month[op.month]["income"] + op.amount)
        else:
            by_month[op.month]["expense"] = q2(by_month[op.month]["expense"] + op.amount)
            by_month[op.month]["input_vat"] = q2(by_month[op.month]["input_vat"] + op.input_vat)

    months_sorted = sorted(by_month.keys())
    cum_income = ZERO
    cum_expense = ZERO
    cum_input_vat = ZERO

    vat_20m_crossed: str | None = None
    vat_272_5m_crossed: str | None = None
    usn_490_5m_crossed: str | None = None

    monthly_rows: list[dict[str, Any]] = []
    for month in months_sorted:
        inc = by_month[month]["income"]
        exp = by_month[month]["expense"]
        ivat = by_month[month]["input_vat"]
        cum_income = q2(cum_income + inc)
        cum_expense = q2(cum_expense + exp)
        cum_input_vat = q2(cum_input_vat + ivat)

        events: list[str] = []
        if vat_20m_crossed is None and cum_income > VAT_EXEMPT_LIMIT:
            vat_20m_crossed = month
            events.append("crossed_20m_vat_exemption")
        if vat_272_5m_crossed is None and cum_income > VAT_5_LIMIT:
            vat_272_5m_crossed = month
            events.append("crossed_272_5m_vat_5_to_7")
        if usn_490_5m_crossed is None and cum_income > USN_LIMIT:
            usn_490_5m_crossed = month
            events.append("crossed_490_5m_usn_limit")

        monthly_rows.append({
            "month": month,
            "income": f"{inc:.2f}",
            "expense": f"{exp:.2f}",
            "input_vat": f"{ivat:.2f}",
            "cumulative_income": f"{cum_income:.2f}",
            "cumulative_expense": f"{cum_expense:.2f}",
            "cumulative_input_vat": f"{cum_input_vat:.2f}",
            "events": events,
        })

    # Determine VAT-taxable income and deductible input VAT starting from effective VAT month
    vat_active_from_start = prev_year_income > VAT_EXEMPT_LIMIT
    vat_taxable_income = ZERO
    vat_deductible_input = ZERO
    vat_effective_month: str | None = None

    for month in months_sorted:
        is_vat_month = vat_active_from_start or (vat_20m_crossed is not None and month > vat_20m_crossed)
        if is_vat_month:
            if vat_effective_month is None:
                vat_effective_month = month
            vat_taxable_income = q2(vat_taxable_income + by_month[month]["income"])
            vat_deductible_input = q2(vat_deductible_input + by_month[month]["input_vat"])

    total_income = cum_income
    total_expense = cum_expense
    total_input_vat = cum_input_vat

    vat_configs = [
        ("vat_0", "НДС 0% (Освобождение)", ZERO, False),
        ("vat_5", "НДС 5% (без вычета)", Decimal("5.00"), False),
        ("vat_7", "НДС 7% (без вычета)", Decimal("7.00"), False),
        ("vat_22", f"НДС {standard_vat_rate:g}% (с вычетом входящего НДС)", standard_vat_rate, True),
    ]
    usn_configs = [
        ("usn_6", f"УСН {usn_income_rate:g}% (Доходы)"),
        ("usn_15", f"УСН {usn_profit_rate:g}% (Доходы − Расходы)"),
    ]

    regimes: list[dict[str, Any]] = []
    for usn_code, usn_label in usn_configs:
        for vat_code, vat_label, vat_rate, allows_deduction in vat_configs:
            usn_eligible = total_income <= USN_LIMIT
            if vat_code == "vat_0":
                eligible = usn_eligible and (not vat_active_from_start) and (total_income <= VAT_EXEMPT_LIMIT)
                ineligible_reason = "" if eligible else "Превышен порог освобождения от НДС 20 млн ₽"
            elif vat_code == "vat_5":
                eligible = usn_eligible and (total_income <= VAT_5_LIMIT)
                ineligible_reason = "" if eligible else "Превышен порог ставки НДС 5% (272,5 млн ₽)"
            else:
                eligible = usn_eligible
                ineligible_reason = "" if eligible else "Превышен предельный лимит УСН 490,5 млн ₽"

            if vat_rate == ZERO:
                output_vat = ZERO
                input_vat_credit = ZERO
                vat_payable = ZERO
            else:
                output_vat = q2(vat_taxable_income * vat_rate / (HUNDRED + vat_rate))
                input_vat_credit = vat_deductible_input if allows_deduction else ZERO
                vat_payable = max(ZERO, q2(output_vat - input_vat_credit))

            usn_income_base = q2(total_income - output_vat)
            if usn_code == "usn_6":
                usn_expense_base = ZERO
                usn_tax = q2(usn_income_base * usn_income_rate / HUNDRED)
                min_tax_applied = False
            else:
                usn_expense_base = q2(max(ZERO, total_expense - input_vat_credit))
                taxable_profit = max(ZERO, q2(usn_income_base - usn_expense_base))
                regular_tax = q2(taxable_profit * usn_profit_rate / HUNDRED)
                min_tax = q2(usn_income_base * min_tax_rate / HUNDRED)
                min_tax_applied = min_tax > regular_tax
                usn_tax = max(regular_tax, min_tax)

            total_tax = q2(usn_tax + vat_payable)
            eff_rate = q2(total_tax * HUNDRED / total_income) if total_income > ZERO else ZERO

            regimes.append({
                "regime_id": f"{usn_code}_{vat_code}",
                "usn_mode": usn_code,
                "usn_label": usn_label,
                "vat_mode": vat_code,
                "vat_label": vat_label,
                "eligible": eligible,
                "ineligible_reason": ineligible_reason,
                "usn_income_base": f"{usn_income_base:.2f}",
                "usn_expense_base": f"{usn_expense_base:.2f}",
                "usn_tax": f"{usn_tax:.2f}",
                "min_tax_applied": min_tax_applied,
                "output_vat": f"{output_vat:.2f}",
                "input_vat_credit": f"{input_vat_credit:.2f}",
                "vat_payable": f"{vat_payable:.2f}",
                "total_tax": f"{total_tax:.2f}",
                "effective_rate_pct": f"{eff_rate:.2f}",
            })

    eligible_regimes = [r for r in regimes if r["eligible"]]
    recommended = min(eligible_regimes, key=lambda r: Decimal(r["total_tax"])) if eligible_regimes else None
    worst_eligible = max(eligible_regimes, key=lambda r: Decimal(r["total_tax"])) if eligible_regimes else None
    max_savings = (
        q2(Decimal(worst_eligible["total_tax"]) - Decimal(recommended["total_tax"]))
        if recommended and worst_eligible
        else ZERO
    )

    alerts: list[dict[str, str]] = []
    if vat_active_from_start:
        alerts.append({
            "type": "prev_year_exceeded_20m",
            "severity": "warning",
            "message": f"Доход за прошлый год ({prev_year_income:.2f} ₽) превышает 20 млн ₽: НДС действует с первого месяца.",
        })
    if vat_20m_crossed:
        alerts.append({
            "type": "crossed_20m_vat_exemption",
            "severity": "warning",
            "message": f"Порог 20 млн ₽ превышен в {vat_20m_crossed}; обязанность по НДС возникает со следующего месяца ({vat_effective_month or 'следующий период'}).",
        })
    if vat_272_5m_crossed:
        alerts.append({
            "type": "crossed_272_5m_vat_5_to_7",
            "severity": "warning",
            "message": f"Порог 272,5 млн ₽ превышен в {vat_272_5m_crossed}; ставка НДС 5% недоступна, требуется переход на 7% или {standard_vat_rate:g}%.",
        })
    if usn_490_5m_crossed:
        alerts.append({
            "type": "crossed_490_5m_usn_limit",
            "severity": "critical",
            "message": f"Превышен предельный лимит УСН 490,5 млн ₽ в {usn_490_5m_crossed}; требуется переход на ОСНО.",
        })

    return {
        "summary": {
            "months_count": len(months_sorted),
            "total_income": f"{total_income:.2f}",
            "total_expense": f"{total_expense:.2f}",
            "total_input_vat": f"{total_input_vat:.2f}",
            "prev_year_income": f"{prev_year_income:.2f}",
            "vat_taxable_income": f"{vat_taxable_income:.2f}",
            "vat_deductible_input": f"{vat_deductible_input:.2f}",
            "vat_effective_month": vat_effective_month,
            "thresholds": {
                "vat_20m_crossed_month": vat_20m_crossed,
                "vat_272_5m_crossed_month": vat_272_5m_crossed,
                "usn_490_5m_crossed_month": usn_490_5m_crossed,
            },
            "recommended_regime_id": recommended["regime_id"] if recommended else None,
            "recommended_total_tax": recommended["total_tax"] if recommended else None,
            "max_savings_vs_worst_eligible": f"{max_savings:.2f}",
            "alerts_count": len(alerts),
        },
        "monthly": monthly_rows,
        "regimes": regimes,
        "alerts": alerts,
    }


def write_outputs(result: dict[str, Any], out_dir: Path, write_xlsx: bool = False) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    created: list[Path] = []

    json_path = out_dir / "usn_nds_report.json"
    json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    created.append(json_path)

    csv_path = out_dir / "usn_nds_report.csv"
    fieldnames = [
        "regime_id", "usn_label", "vat_label", "eligible", "ineligible_reason",
        "usn_income_base", "usn_expense_base", "usn_tax", "min_tax_applied",
        "output_vat", "input_vat_credit", "vat_payable", "total_tax", "effective_rate_pct",
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, delimiter=";")
        writer.writeheader()
        for r in result["regimes"]:
            writer.writerow({k: csv_safe(r[k]) for k in fieldnames})
    created.append(csv_path)

    s = result["summary"]
    th = s["thresholds"]
    md_lines = [
        "# Отчёт по оптимизации УСН + НДС 2026",
        "",
        "## Сводка КУДиР и порогов",
        f"- Периодов (месяцев): **{s['months_count']}**",
        f"- Всего доходов: **{s['total_income']} ₽**",
        f"- Всего расходов: **{s['total_expense']} ₽** (в т.ч. входящий НДС: **{s['total_input_vat']} ₽**)",
        f"- Облагаемая НДС выручка (после наступления обязанности): **{s['vat_taxable_income']} ₽**",
        f"- Месяц превышения 20 млн ₽ (НДС): **{th['vat_20m_crossed_month'] or 'не превышен'}**",
        f"- Месяц превышения 272,5 млн ₽ (5%→7% НДС): **{th['vat_272_5m_crossed_month'] or 'не превышен'}**",
        f"- Месяц превышения 490,5 млн ₽ (лимит УСН): **{th['usn_490_5m_crossed_month'] or 'не превышен'}**",
        f"- Рекомендованный режим: **{s['recommended_regime_id'] or 'ОСНО (лимит УСН превышен)'}**"
        + (f" - итого налогов **{s['recommended_total_tax']} ₽** (экономия до **{s['max_savings_vs_worst_eligible']} ₽**)" if s["recommended_regime_id"] else ""),
        "",
        "## Помесячная динамика доходов",
        "| Месяц | Доход | Расход | Входящий НДС | Нарастающий доход | События |",
        "|---|---:|---:|---:|---:|---|",
    ]
    for m in result["monthly"]:
        ev = ", ".join(m["events"]) if m["events"] else "-"
        md_lines.append(
            f"| {m['month']} | {m['income']} | {m['expense']} | {m['input_vat']} | {m['cumulative_income']} | {ev} |"
        )

    md_lines += [
        "",
        "## Сравнение налоговых режимов",
        "| Режим УСН | Режим НДС | Доступен | УСН, ₽ | НДС к уплате, ₽ | Итого налоги, ₽ | Эфф. ставка, % |",
        "|---|---|---|---:|---:|---:|---:|",
    ]
    for r in result["regimes"]:
        elig = "Да" if r["eligible"] else f"Нет ({r['ineligible_reason']})"
        md_lines.append(
            f"| {r['usn_label']} | {r['vat_label']} | {elig} | {r['usn_tax']} | {r['vat_payable']} | {r['total_tax']} | {r['effective_rate_pct']}% |"
        )

    if result["alerts"]:
        md_lines += ["", "## Предупреждения"]
        for a in result["alerts"]:
            md_lines.append(f"- **[{a['severity'].upper()}]** `{a['type']}`: {a['message']}")

    md_path = out_dir / "usn_nds_report.md"
    md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    created.append(md_path)

    if write_xlsx:
        if openpyxl is None:
            raise RuntimeError("Для записи .xlsx требуется пакет openpyxl.")
        wb = openpyxl.Workbook()
        try:
            ws1 = wb.active
            ws1.title = "Regimes"
            ws1.append(fieldnames)
            for r in result["regimes"]:
                ws1.append([csv_safe(r[k]) for k in fieldnames])
            ws2 = wb.create_sheet("Monthly")
            m_cols = ["month", "income", "expense", "input_vat", "cumulative_income", "cumulative_expense", "events"]
            ws2.append(m_cols)
            for m in result["monthly"]:
                ws2.append([csv_safe(", ".join(m[k]) if isinstance(m[k], list) else m[k]) for k in m_cols])
            xlsx_path = out_dir / "usn_nds_report.xlsx"
            wb.save(xlsx_path)
            created.append(xlsx_path)
        finally:
            wb.close()

    return created


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Оптимизатор налоговой нагрузки УСН + НДС 2026 по КУДиР.")
    p.add_argument("--kudir", required=True, help="Путь к файлу КУДиР (.csv или .xlsx)")
    p.add_argument("--out-dir", default="usn_nds_out", help="Каталог для сохранения отчётов")
    p.add_argument("--kudir-cols", default=None, help="Ручной маппинг колонок: date=Дата,op_type=Тип,amount=Сумма")
    p.add_argument("--prev-year-income", default="0", help="Доход за предыдущий год в рублях")
    p.add_argument("--usn-income-rate", default="6.0", help="Ставка УСН Доходы (%%)")
    p.add_argument("--usn-profit-rate", default="15.0", help="Ставка УСН Доходы-Расходы (%%)")
    p.add_argument("--min-tax-rate", default="1.0", help="Минимальный налог УСН 15%% (%%)")
    p.add_argument("--standard-vat-rate", default="22.0", help="Общеустановленная ставка НДС с вычетом (%%)")
    p.add_argument("--xlsx", action="store_true", help="Сохранить также usn_nds_report.xlsx")
    p.add_argument("--strict", action="store_true", help="Вернуть код 2 при превышении любого порога УСН/НДС")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code in (0, None) else 1
    try:
        prev_inc = parse_decimal(args.prev_year_income, default_zero=True)
        usn_inc_rate = parse_decimal(args.usn_income_rate)
        usn_prof_rate = parse_decimal(args.usn_profit_rate)
        min_tax_rate = parse_decimal(args.min_tax_rate)
        std_vat_rate = parse_decimal(args.standard_vat_rate)

        ops, meta = load_kudir(
            Path(args.kudir),
            standard_vat_rate=std_vat_rate,
            col_overrides=parse_col_overrides(args.kudir_cols),
        )
        result = analyze_usn_nds(
            ops,
            prev_year_income=prev_inc,
            usn_income_rate=usn_inc_rate,
            usn_profit_rate=usn_prof_rate,
            min_tax_rate=min_tax_rate,
            standard_vat_rate=std_vat_rate,
        )
        result["meta"] = meta
        write_outputs(result, Path(args.out_dir), write_xlsx=args.xlsx)
    except Exception as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1

    if args.strict and result["alerts"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
