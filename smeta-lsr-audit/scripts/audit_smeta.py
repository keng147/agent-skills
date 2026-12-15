#!/usr/bin/env python3
"""Deterministic audit of Russian local cost estimates (LSR: FER/TER/GESN) and KS-2 completion acts."""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import zipfile
from collections import Counter, defaultdict
from dataclasses import dataclass, field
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
ONE = Decimal("1")
HUNDRED = Decimal("100")
ENCODINGS = ("utf-8-sig", "utf-8", "cp1251", "cp866")

SMETA_ALIASES: dict[str, tuple[str, ...]] = {
    "code": (
        "шифр", "шифр расценки", "код", "код расценки", "расценка",
        "обоснование", "фер", "тер", "гэсн", "code", "rate_code",
    ),
    "name": (
        "наименование", "наименование работ", "наименование работ и затрат",
        "работы", "позиция", "name", "description", "title",
    ),
    "unit": ("ед. изм.", "ед.изм.", "ед изм", "единица измерения", "ед.", "unit"),
    "qty": ("объём", "объем", "кол-во", "количество", "qty", "quantity", "volume"),
    "unit_price": (
        "цена", "цена за ед.", "цена ед.", "стоимость ед.", "расценка руб",
        "базисная цена", "unit_price", "price",
    ),
    "coeff": ("коэффициент", "к-т", "коэф", "коэф.", "coeff", "k"),
    "index": ("индекс", "индекс пересчёта", "индекс пересчета", "index", "idx"),
    "nr_pct": ("нр %", "нр%", "нр", "накладные расходы %", "накладные %", "nr_pct", "nr"),
    "sp_pct": ("сп %", "сп%", "сп", "сметная прибыль %", "прибыль %", "sp_pct", "sp"),
    "row_total": (
        "итого", "итого по строке", "всего", "сумма", "заявленная сумма",
        "стоимость", "row_total", "total", "claimed_total",
    ),
}


@dataclass
class SmetaRow:
    row_num: int
    source: str
    code: str
    name: str
    unit: str
    qty: Decimal
    unit_price: Decimal
    coeff: Decimal
    index: Decimal
    nr_pct: Decimal
    sp_pct: Decimal
    claimed_total: Decimal | None
    direct_cost: Decimal = ZERO
    nr_amount: Decimal = ZERO
    sp_amount: Decimal = ZERO
    calc_total: Decimal = ZERO
    diff: Decimal = ZERO
    issues: list[str] = field(default_factory=list)


def q2(value: Decimal) -> Decimal:
    return value.quantize(QUANT, rounding=ROUND_HALF_UP)


def csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
        return "'" + text
    return text


def normalize_header(header: Any) -> str:
    return re.sub(r"\s+", " ", str(header or "").strip().casefold())


def parse_decimal_raw(value: Any, default: Decimal | None = None) -> Decimal:
    if value is None or (isinstance(value, str) and not value.strip()):
        if default is not None:
            return default
        raise ValueError("пустое числовое значение")
    if isinstance(value, Decimal):
        return value
    if isinstance(value, (int, float)):
        return Decimal(str(value))

    text = str(value).strip()
    negative = False
    if text.startswith("(") and text.endswith(")"):
        negative = True
        text = text[1:-1].strip()
    text = re.sub(r"(?:руб\.?|₽|р\.?|%)", "", text, flags=re.IGNORECASE)
    text = text.replace("\u00a0", "").replace("\u202f", "").replace(" ", "")
    if not text or text in ("-", "\u2014", "\u2013", "--"):
        if default is not None:
            return default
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
        raise ValueError(f"некорректное число: {value!r}") from exc
    if negative:
        dec = -abs(dec)
    return dec


def read_table(path: Path) -> tuple[list[str], list[dict[str, Any]], str]:
    if not path.exists():
        raise FileNotFoundError(f"Файл не найден: {path}")

    suffix = path.suffix.lower()
    if suffix in (".xlsx", ".xlsm"):
        if openpyxl is None:
            raise RuntimeError("Для чтения .xlsx установите openpyxl: pip install openpyxl")
        try:
            wb = openpyxl.load_workbook(path, data_only=True, read_only=True)
        except (zipfile.BadZipFile, InvalidFileException, KeyError, OSError) as exc:
            raise ValueError(f"Не удалось открыть XLSX-файл {path}: {exc}") from exc
        try:
            ws = wb.active
            if ws is None:
                raise ValueError(f"В XLSX-файле отсутствует активный лист: {path}")
            rows_iter = ws.iter_rows(values_only=True)
            raw_headers = next(rows_iter, None)
            if not raw_headers:
                raise ValueError(f"Пустой XLSX-файл: {path}")
            headers = [str(h or "").strip() for h in raw_headers]
            records: list[dict[str, Any]] = []
            for raw in rows_iter:
                if not raw or all(v is None or str(v).strip() == "" for v in raw):
                    continue
                rec = {headers[i]: raw[i] if i < len(raw) else None for i in range(len(headers))}
                records.append(rec)
            return headers, records, "xlsx"
        finally:
            wb.close()

    raw_bytes = path.read_bytes()
    decoded_text: str | None = None
    used_encoding = "utf-8"
    for enc in ENCODINGS:
        try:
            decoded_text = raw_bytes.decode(enc)
            used_encoding = enc
            break
        except UnicodeDecodeError:
            continue
    if decoded_text is None:
        raise ValueError(f"Не удалось декодировать файл {path} (проверены {', '.join(ENCODINGS)})")

    lines = [ln for ln in decoded_text.splitlines() if ln.strip()]
    if not lines:
        raise ValueError(f"Пустой CSV-файл: {path}")

    sample = "\n".join(lines[:10])
    delimiter = ";"
    if sample.count(";") >= sample.count(",") and sample.count(";") >= sample.count("\t"):
        delimiter = ";"
    elif sample.count("\t") > sample.count(","):
        delimiter = "\t"
    else:
        delimiter = ","

    reader = csv.DictReader(decoded_text.splitlines(), delimiter=delimiter)
    if not reader.fieldnames:
        raise ValueError(f"В CSV отсутствуют заголовки: {path}")
    headers = [h.strip() for h in reader.fieldnames if h is not None]
    records = []
    for row in reader:
        if not row or all(v is None or str(v).strip() == "" for v in row.values()):
            continue
        cleaned = {(k.strip() if k else ""): v for k, v in row.items()}
        records.append(cleaned)
    return headers, records, f"csv:{used_encoding}:{delimiter}"


def map_columns(headers: list[str]) -> dict[str, str]:
    norm_to_orig = {normalize_header(h): h for h in headers}
    mapping: dict[str, str] = {}
    for canonical, aliases in SMETA_ALIASES.items():
        for alias in aliases:
            if alias in norm_to_orig:
                mapping[canonical] = norm_to_orig[alias]
                break
    return mapping


def parse_smeta_rows(
    path: Path,
    source: str,
    tolerance: Decimal,
) -> tuple[list[SmetaRow], list[dict[str, Any]], str]:
    headers, records, fmt = read_table(path)
    col_map = map_columns(headers)
    required = ("code", "qty", "unit_price")
    missing = [c for c in required if c not in col_map]
    if missing:
        raise ValueError(
            f"В файле {path.name} не найдены обязательные колонки: {', '.join(missing)}. "
            f"Доступные заголовки: {', '.join(headers)}"
        )

    rows: list[SmetaRow] = []
    findings: list[dict[str, Any]] = []
    code_counter: Counter[str] = Counter()

    for idx, rec in enumerate(records, start=2):
        code = str(rec.get(col_map["code"]) or "").strip()
        name = str(rec.get(col_map["name"]) or "").strip() if "name" in col_map else ""
        unit = str(rec.get(col_map["unit"]) or "").strip() if "unit" in col_map else ""

        qty = parse_decimal_raw(rec.get(col_map["qty"]), default=ZERO)
        unit_price = parse_decimal_raw(rec.get(col_map["unit_price"]), default=ZERO)
        coeff = parse_decimal_raw(rec.get(col_map["coeff"]), default=ONE) if "coeff" in col_map else ONE
        index_val = parse_decimal_raw(rec.get(col_map["index"]), default=ONE) if "index" in col_map else ONE
        nr_pct = parse_decimal_raw(rec.get(col_map["nr_pct"]), default=ZERO) if "nr_pct" in col_map else ZERO
        sp_pct = parse_decimal_raw(rec.get(col_map["sp_pct"]), default=ZERO) if "sp_pct" in col_map else ZERO

        claimed_total: Decimal | None = None
        if "row_total" in col_map:
            raw_total = rec.get(col_map["row_total"])
            if raw_total is not None and str(raw_total).strip() != "":
                claimed_total = q2(parse_decimal_raw(raw_total))

        direct_cost = q2(qty * unit_price * coeff * index_val)
        nr_amount = q2(direct_cost * nr_pct / HUNDRED)
        sp_amount = q2(direct_cost * sp_pct / HUNDRED)
        calc_total = q2(direct_cost + nr_amount + sp_amount)
        diff = q2(claimed_total - calc_total) if claimed_total is not None else ZERO

        row_issues: list[str] = []
        prefix = "ks2_" if source == "ks2" else ""

        if qty <= ZERO:
            issue = f"{prefix}non_positive_qty"
            row_issues.append(issue)
            findings.append({
                "severity": "error",
                "type": issue,
                "source": source,
                "row": idx,
                "code": code,
                "name": name,
                "message": f"Нулевой или отрицательный объём ({qty}) в строке {idx} ({code})",
                "value": str(qty),
            })

        if unit_price < ZERO:
            issue = f"{prefix}negative_price"
            row_issues.append(issue)
            findings.append({
                "severity": "error",
                "type": issue,
                "source": source,
                "row": idx,
                "code": code,
                "name": name,
                "message": f"Отрицательная расценка ({unit_price}) в строке {idx} ({code})",
                "value": str(unit_price),
            })

        if claimed_total is not None and abs(diff) > tolerance:
            issue = f"{prefix}arithmetic_mismatch"
            row_issues.append(issue)
            findings.append({
                "severity": "error",
                "type": issue,
                "source": source,
                "row": idx,
                "code": code,
                "name": name,
                "claimed_total": str(claimed_total),
                "calc_total": str(calc_total),
                "diff": str(diff),
                "message": (
                    f"Арифметическое расхождение в строке {idx} ({code}): "
                    f"заявлено {claimed_total} ₽, расчёт {calc_total} ₽ (разница {diff:+} ₽)"
                ),
            })

        if code:
            code_counter[code] += 1

        rows.append(
            SmetaRow(
                row_num=idx,
                source=source,
                code=code,
                name=name,
                unit=unit,
                qty=qty,
                unit_price=unit_price,
                coeff=coeff,
                index=index_val,
                nr_pct=nr_pct,
                sp_pct=sp_pct,
                claimed_total=claimed_total,
                direct_cost=direct_cost,
                nr_amount=nr_amount,
                sp_amount=sp_amount,
                calc_total=calc_total,
                diff=diff,
                issues=row_issues,
            )
        )

    dup_issue = "ks2_duplicate_rate_code" if source == "ks2" else "duplicate_rate_code"
    for code, count in code_counter.items():
        if count > 1:
            dup_rows = [r for r in rows if r.code == code]
            for r in dup_rows:
                r.issues.append(dup_issue)
            findings.append({
                "severity": "warning",
                "type": dup_issue,
                "source": source,
                "code": code,
                "count": count,
                "rows": [r.row_num for r in dup_rows],
                "message": f"Дубль шифра расценки {code}: встречается {count} раз(а) (строки {[r.row_num for r in dup_rows]})",
            })

    return rows, findings, fmt


def reconcile_ks2(
    lsr_rows: list[SmetaRow],
    ks2_rows: list[SmetaRow],
    tolerance: Decimal,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    lsr_by_code: dict[str, dict[str, Any]] = {}
    for r in lsr_rows:
        if r.code not in lsr_by_code:
            lsr_by_code[r.code] = {
                "code": r.code,
                "name": r.name,
                "unit": r.unit,
                "qty": ZERO,
                "max_unit_price": r.unit_price,
                "calc_total": ZERO,
            }
        bucket = lsr_by_code[r.code]
        bucket["qty"] += r.qty
        if r.unit_price > bucket["max_unit_price"]:
            bucket["max_unit_price"] = r.unit_price
        bucket["calc_total"] = q2(bucket["calc_total"] + r.calc_total)

    ks2_by_code: dict[str, dict[str, Any]] = {}
    for r in ks2_rows:
        if r.code not in ks2_by_code:
            ks2_by_code[r.code] = {
                "code": r.code,
                "name": r.name,
                "unit": r.unit,
                "qty": ZERO,
                "max_unit_price": r.unit_price,
                "calc_total": ZERO,
                "claimed_total": ZERO,
            }
        bucket = ks2_by_code[r.code]
        bucket["qty"] += r.qty
        if r.unit_price > bucket["max_unit_price"]:
            bucket["max_unit_price"] = r.unit_price
        bucket["calc_total"] = q2(bucket["calc_total"] + r.calc_total)
        bucket["claimed_total"] = q2(
            bucket["claimed_total"] + (r.claimed_total if r.claimed_total is not None else r.calc_total)
        )

    comparisons: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    for code, k in ks2_by_code.items():
        if code not in lsr_by_code:
            findings.append({
                "severity": "error",
                "type": "ks2_unplanned_code",
                "source": "ks2",
                "code": code,
                "name": k["name"],
                "ks2_qty": str(k["qty"]),
                "ks2_total": str(k["calc_total"]),
                "message": f"Позиция КС-2 {code} ({k['name']}) отсутствует в утверждённой ЛСР (сумма {k['calc_total']} ₽)",
            })
            comparisons.append({
                "code": code,
                "name": k["name"],
                "lsr_qty": "0",
                "ks2_qty": str(k["qty"]),
                "qty_diff": str(k["qty"]),
                "lsr_unit_price": "0.00",
                "ks2_unit_price": str(q2(k["max_unit_price"])),
                "lsr_total": "0.00",
                "ks2_total": str(k["calc_total"]),
                "amount_diff": str(k["calc_total"]),
                "status": "unplanned",
            })
            continue

        l = lsr_by_code[code]
        qty_diff = k["qty"] - l["qty"]
        price_diff = k["max_unit_price"] - l["max_unit_price"]
        amount_diff = q2(k["calc_total"] - l["calc_total"])
        statuses: list[str] = []

        if qty_diff > ZERO:
            statuses.append("volume_overrun")
            findings.append({
                "severity": "error",
                "type": "ks2_volume_overrun",
                "source": "ks2",
                "code": code,
                "name": k["name"] or l["name"],
                "lsr_qty": str(l["qty"]),
                "ks2_qty": str(k["qty"]),
                "qty_diff": str(qty_diff),
                "message": (
                    f"Превышение объёма в КС-2 по {code}: "
                    f"план {l['qty']}, факт {k['qty']} (+{qty_diff})"
                ),
            })

        if price_diff > tolerance:
            statuses.append("price_overrun")
            findings.append({
                "severity": "error",
                "type": "ks2_price_overrun",
                "source": "ks2",
                "code": code,
                "name": k["name"] or l["name"],
                "lsr_unit_price": str(q2(l["max_unit_price"])),
                "ks2_unit_price": str(q2(k["max_unit_price"])),
                "price_diff": str(q2(price_diff)),
                "message": (
                    f"Завышение расценки в КС-2 по {code}: "
                    f"план {q2(l['max_unit_price'])} ₽, факт {q2(k['max_unit_price'])} ₽ (+{q2(price_diff)} ₽)"
                ),
            })

        if amount_diff > tolerance:
            statuses.append("amount_overrun")
            findings.append({
                "severity": "error",
                "type": "ks2_amount_overrun",
                "source": "ks2",
                "code": code,
                "name": k["name"] or l["name"],
                "lsr_total": str(l["calc_total"]),
                "ks2_total": str(k["calc_total"]),
                "amount_diff": str(amount_diff),
                "message": (
                    f"Перерасход суммы в КС-2 по {code}: "
                    f"план {l['calc_total']} ₽, факт {k['calc_total']} ₽ (+{amount_diff} ₽)"
                ),
            })

        comparisons.append({
            "code": code,
            "name": k["name"] or l["name"],
            "lsr_qty": str(l["qty"]),
            "ks2_qty": str(k["qty"]),
            "qty_diff": str(qty_diff),
            "lsr_unit_price": str(q2(l["max_unit_price"])),
            "ks2_unit_price": str(q2(k["max_unit_price"])),
            "lsr_total": str(l["calc_total"]),
            "ks2_total": str(k["calc_total"]),
            "amount_diff": str(amount_diff),
            "status": ",".join(statuses) if statuses else "ok",
        })

    return comparisons, findings


def summarize_block(rows: list[SmetaRow], vat_rate: Decimal) -> dict[str, str]:
    subtotal_calc = q2(sum((r.calc_total for r in rows), ZERO))
    subtotal_claimed = q2(
        sum(((r.claimed_total if r.claimed_total is not None else r.calc_total) for r in rows), ZERO)
    )
    subtotal_diff = q2(subtotal_claimed - subtotal_calc)
    vat_calc = q2(subtotal_calc * vat_rate / HUNDRED)
    grand_calc = q2(subtotal_calc + vat_calc)
    vat_claimed = q2(subtotal_claimed * vat_rate / HUNDRED)
    grand_claimed = q2(subtotal_claimed + vat_claimed)
    return {
        "rows_count": str(len(rows)),
        "subtotal_calc": str(subtotal_calc),
        "subtotal_claimed": str(subtotal_claimed),
        "subtotal_diff": str(subtotal_diff),
        "vat_rate_pct": str(q2(vat_rate)),
        "vat_calc": str(vat_calc),
        "grand_total_calc": str(grand_calc),
        "vat_claimed": str(vat_claimed),
        "grand_total_claimed": str(grand_claimed),
        "grand_total_diff": str(q2(grand_claimed - grand_calc)),
    }


def serialize_row(r: SmetaRow) -> dict[str, Any]:
    return {
        "row_num": r.row_num,
        "source": r.source,
        "code": r.code,
        "name": r.name,
        "unit": r.unit,
        "qty": str(r.qty),
        "unit_price": str(q2(r.unit_price)),
        "coeff": str(r.coeff),
        "index": str(r.index),
        "nr_pct": str(r.nr_pct),
        "sp_pct": str(r.sp_pct),
        "direct_cost": str(r.direct_cost),
        "nr_amount": str(r.nr_amount),
        "sp_amount": str(r.sp_amount),
        "calc_total": str(r.calc_total),
        "claimed_total": str(r.claimed_total) if r.claimed_total is not None else "",
        "diff": str(r.diff),
        "issues": r.issues,
    }


def write_csv_report(out_path: Path, rows: list[SmetaRow]) -> None:
    fieldnames = [
        "source", "row_num", "code", "name", "unit", "qty", "unit_price",
        "coeff", "index", "nr_pct", "sp_pct", "direct_cost", "nr_amount",
        "sp_amount", "calc_total", "claimed_total", "diff", "issues",
    ]
    with out_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, delimiter=";")
        writer.writeheader()
        for r in rows:
            data = serialize_row(r)
            data["issues"] = ", ".join(r.issues)
            writer.writerow({k: csv_safe(v) for k, v in data.items()})


def write_xlsx_report(
    out_path: Path,
    rows: list[SmetaRow],
    comparisons: list[dict[str, Any]],
    findings: list[dict[str, Any]],
) -> None:
    if openpyxl is None:
        raise RuntimeError("Для экспорта --xlsx установите openpyxl: pip install openpyxl")
    wb = openpyxl.Workbook()
    try:
        ws = wb.active
        ws.title = "Smeta_Lines"
        headers = [
            "source", "row_num", "code", "name", "unit", "qty", "unit_price",
            "coeff", "index", "nr_pct", "sp_pct", "direct_cost", "nr_amount",
            "sp_amount", "calc_total", "claimed_total", "diff", "issues",
        ]
        ws.append(headers)
        for r in rows:
            data = serialize_row(r)
            data["issues"] = ", ".join(r.issues)
            ws.append([csv_safe(data[h]) for h in headers])

        if comparisons:
            ws_ks2 = wb.create_sheet("KS2_vs_LSR")
            c_headers = list(comparisons[0].keys())
            ws_ks2.append(c_headers)
            for c in comparisons:
                ws_ks2.append([csv_safe(c[h]) for h in c_headers])

        ws_f = wb.create_sheet("Findings")
        ws_f.append(["severity", "type", "source", "code", "message"])
        for f in findings:
            ws_f.append([
                csv_safe(f.get("severity", "")),
                csv_safe(f.get("type", "")),
                csv_safe(f.get("source", "")),
                csv_safe(f.get("code", "")),
                csv_safe(f.get("message", "")),
            ])

        wb.save(out_path)
    finally:
        wb.close()


def render_markdown(report: dict[str, Any]) -> str:
    lsr = report["lsr_summary"]
    lines = [
        "# Аудит сметного расчёта ЛСР и КС-2",
        "",
        "## Итоги ЛСР",
        f"- **Позиций проверено:** {lsr['rows_count']}",
        f"- **Итого без НДС (пересчёт):** {lsr['subtotal_calc']} ₽",
        f"- **Итого без НДС (заявлено):** {lsr['subtotal_claimed']} ₽",
        f"- **Расхождение без НДС:** {lsr['subtotal_diff']} ₽",
        f"- **НДС ({lsr['vat_rate_pct']}%):** {lsr['vat_calc']} ₽ (заявлено {lsr['vat_claimed']} ₽)",
        f"- **Итого с НДС (пересчёт):** {lsr['grand_total_calc']} ₽ (заявлено {lsr['grand_total_claimed']} ₽, разница {lsr['grand_total_diff']} ₽)",
        "",
    ]

    if report.get("ks2_summary"):
        ks2 = report["ks2_summary"]
        lines.extend([
            "## Итоги акта КС-2",
            f"- **Позиций проверено:** {ks2['rows_count']}",
            f"- **Итого без НДС (пересчёт):** {ks2['subtotal_calc']} ₽ (заявлено {ks2['subtotal_claimed']} ₽)",
            f"- **Итого с НДС ({ks2['vat_rate_pct']}%):** {ks2['grand_total_calc']} ₽",
            "",
        ])

    findings = report["findings"]
    lines.append(f"## Выявленные замечания ({len(findings)})")
    if not findings:
        lines.append("- Критических замечаний и расхождений не обнаружено.")
    else:
        for f in findings:
            lines.append(f"- **[{f['severity'].upper()} / {f['type']}]** {f['message']}")
    lines.append("")

    if report.get("ks2_reconciliation"):
        lines.extend([
            "## Сверка КС-2 с ЛСР",
            "| Шифр | План объём | Факт объём | План цена | Факт цена | План сумма | Факт сумма | Статус |",
            "|---|---:|---:|---:|---:|---:|---:|---|",
        ])
        for c in report["ks2_reconciliation"]:
            lines.append(
                f"| {c['code']} | {c['lsr_qty']} | {c['ks2_qty']} | "
                f"{c['lsr_unit_price']} | {c['ks2_unit_price']} | "
                f"{c['lsr_total']} | {c['ks2_total']} | {c['status']} |"
            )
        lines.append("")

    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Детерминированный аудит сметы ЛСР (ФЕР/ТЕР/ГЭСН) и сверка КС-2."
    )
    parser.add_argument("--smeta", required=True, help="Путь к файлу ЛСР (.csv или .xlsx)")
    parser.add_argument("--ks2", help="Путь к акту КС-2 (.csv или .xlsx)")
    parser.add_argument("--vat-rate", default="22", help="Ставка НДС в %% (по умолчанию 22)")
    parser.add_argument("--tolerance", default="0.05", help="Допуск округления в рублях (по умолчанию 0.05)")
    parser.add_argument("--out-dir", default=".", help="Папка для сохранения отчётов")
    parser.add_argument("--xlsx", action="store_true", help="Сохранить также smeta_audit.xlsx")
    parser.add_argument("--strict", action="store_true", help="Вернуть код выхода 2 при наличии замечаний")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code in (0, None) else 1

    try:
        vat_rate = parse_decimal_raw(args.vat_rate)
        tolerance = abs(parse_decimal_raw(args.tolerance))
        lsr_path = Path(args.smeta)
        lsr_rows, lsr_findings, lsr_fmt = parse_smeta_rows(lsr_path, "lsr", tolerance)

        ks2_rows: list[SmetaRow] = []
        ks2_findings: list[dict[str, Any]] = []
        ks2_fmt: str | None = None
        comparisons: list[dict[str, Any]] = []
        reconcile_findings: list[dict[str, Any]] = []

        if args.ks2:
            ks2_path = Path(args.ks2)
            ks2_rows, ks2_findings, ks2_fmt = parse_smeta_rows(ks2_path, "ks2", tolerance)
            comparisons, reconcile_findings = reconcile_ks2(lsr_rows, ks2_rows, tolerance)

        all_findings = lsr_findings + ks2_findings + reconcile_findings
        report: dict[str, Any] = {
            "meta": {
                "smeta_file": str(lsr_path),
                "smeta_format": lsr_fmt,
                "ks2_file": str(args.ks2) if args.ks2 else None,
                "ks2_format": ks2_fmt,
                "vat_rate_pct": str(q2(vat_rate)),
                "tolerance": str(q2(tolerance)),
            },
            "lsr_summary": summarize_block(lsr_rows, vat_rate),
            "ks2_summary": summarize_block(ks2_rows, vat_rate) if ks2_rows else None,
            "findings_count": len(all_findings),
            "findings": all_findings,
            "lsr_rows": [serialize_row(r) for r in lsr_rows],
            "ks2_rows": [serialize_row(r) for r in ks2_rows],
            "ks2_reconciliation": comparisons,
        }

        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)

        (out_dir / "smeta_audit.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        (out_dir / "smeta_audit.md").write_text(render_markdown(report), encoding="utf-8")
        write_csv_report(out_dir / "smeta_audit.csv", lsr_rows + ks2_rows)
        if args.xlsx:
            write_xlsx_report(out_dir / "smeta_audit.xlsx", lsr_rows + ks2_rows, comparisons, all_findings)

        if args.strict and all_findings:
            return 2
        return 0
    except Exception as exc:
        print(f"Ошибка аудита сметы: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
