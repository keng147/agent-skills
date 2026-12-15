#!/usr/bin/env python3
"""Deterministic FNS Unified Tax Account (ENS) vs 1C accounting tax accruals reconciler."""
from __future__ import annotations

import argparse
import csv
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
ENCODINGS = ("utf-8-sig", "utf-8", "cp1251", "cp866")

ENS_ALIASES: dict[str, tuple[str, ...]] = {
    "date": ("дата", "дата операции", "дата проводки", "date", "op_date"),
    "kbk": ("кбк", "код бюджетной классификации", "kbk"),
    "period": ("период", "налоговый период", "срок уплаты", "period"),
    "op_type": ("тип операции", "вид операции", "операция", "тип", "op_type", "type"),
    "amount": ("сумма", "сумма операции", "сумма руб", "amount", "sum"),
    "description": ("основание", "документ", "описание", "комментарий", "налог", "description"),
}

ACCRUALS_ALIASES: dict[str, tuple[str, ...]] = {
    "date": ("дата", "дата операции", "дата документа", "date", "op_date"),
    "kbk": ("кбк", "код бюджетной классификации", "kbk"),
    "period": ("период", "налоговый период", "срок уплаты", "period"),
    "op_type": ("тип операции", "вид операции", "операция", "тип", "op_type", "type"),
    "amount": ("сумма", "сумма операции", "сумма руб", "amount", "sum"),
    "tax_name": ("налог", "наименование налога", "основание", "описание", "tax_name", "description"),
}


@dataclass
class TaxOp:
    date: str
    kbk: str
    period: str
    op_type: str  # accrual | payment | penalty | writeoff
    amount: Decimal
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


def normalize_kbk(value: Any) -> str:
    return re.sub(r"\s+", "", str(value or "").strip())


def normalize_period(value: Any) -> str:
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


def classify_op_type(value: Any) -> str:
    text = str(value or "").strip().casefold()
    if any(k in text for k in ("пен", "штраф", "penalty", "fine")):
        return "penalty"
    if any(k in text for k in ("списан", "зачет", "зачёт", "распредел", "writeoff", "debit")):
        return "writeoff"
    if any(k in text for k in ("пополн", "оплат", "уплат", "енп", "зачислен", "платеж", "платёж", "payment")):
        return "payment"
    if any(k in text for k in ("начисл", "обязат", "уменьшен", "уведомл", "accrual")):
        return "accrual"
    raise ValueError(f"неизвестный тип операции ЕНС/1С: {value!r}")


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
        raise ValueError(f"Не удалось декодировать файл {path}.")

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


def load_ops(
    path: Path,
    aliases: dict[str, tuple[str, ...]],
    desc_field: str,
    col_overrides: dict[str, str] | None = None,
) -> tuple[list[TaxOp], dict[str, Any]]:
    headers, records, source_meta = read_table(path)
    col_map = resolve_columns(headers, aliases, col_overrides)
    missing = [req for req in ("date", "kbk", "period", "op_type", "amount") if req not in col_map]
    if missing:
        raise ValueError(f"В файле {path.name} отсутствуют обязательные колонки: {', '.join(missing)}")

    ops: list[TaxOp] = []
    for idx, row in enumerate(records, start=2):
        try:
            date_str = str(row.get(col_map["date"], "") or "").strip()
            kbk = normalize_kbk(row.get(col_map["kbk"]))
            period = normalize_period(row.get(col_map["period"]))
            op_type = classify_op_type(row.get(col_map["op_type"]))
            amount = abs(parse_decimal(row.get(col_map["amount"])))
            if not kbk:
                raise ValueError("пустой КБК")
            if not period:
                raise ValueError("пустой налоговый период")
        except ValueError as exc:
            raise ValueError(f"{path.name}, строка {idx}: {exc}") from exc

        desc = str(row.get(col_map[desc_field], "") or "").strip() if desc_field in col_map else ""
        ops.append(TaxOp(date=date_str, kbk=kbk, period=period, op_type=op_type, amount=amount, description=desc))
    return ops, {"source": source_meta, "rows": len(ops), "columns": col_map}


def reconcile_ens(
    ens_ops: list[TaxOp],
    acc_ops: list[TaxOp],
    *,
    tolerance: Decimal = ZERO,
) -> dict[str, Any]:
    buckets: dict[tuple[str, str], dict[str, Any]] = defaultdict(lambda: {
        "fns_accruals": ZERO,
        "fns_payments": ZERO,
        "fns_penalties": ZERO,
        "fns_writeoffs": ZERO,
        "acc_accruals": ZERO,
        "acc_payments": ZERO,
        "tax_name": "",
        "notes": [],
    })

    for op in ens_ops:
        b = buckets[(op.kbk, op.period)]
        if op.op_type == "accrual":
            b["fns_accruals"] = q2(b["fns_accruals"] + op.amount)
        elif op.op_type == "payment":
            b["fns_payments"] = q2(b["fns_payments"] + op.amount)
        elif op.op_type == "penalty":
            b["fns_penalties"] = q2(b["fns_penalties"] + op.amount)
        elif op.op_type == "writeoff":
            b["fns_writeoffs"] = q2(b["fns_writeoffs"] + op.amount)
        if op.description and op.description not in b["notes"]:
            b["notes"].append(op.description)

    for op in acc_ops:
        b = buckets[(op.kbk, op.period)]
        if op.op_type == "accrual":
            b["acc_accruals"] = q2(b["acc_accruals"] + op.amount)
        elif op.op_type == "payment":
            b["acc_payments"] = q2(b["acc_payments"] + op.amount)
        if op.description and not b["tax_name"]:
            b["tax_name"] = op.description

    rows_out: list[dict[str, Any]] = []
    alerts: list[dict[str, Any]] = []

    tot_fns_acc = ZERO
    tot_fns_pay = ZERO
    tot_fns_pen = ZERO
    tot_fns_wo = ZERO
    tot_acc_acc = ZERO
    tot_acc_pay = ZERO

    for (kbk, period) in sorted(buckets.keys()):
        b = buckets[(kbk, period)]
        fns_acc: Decimal = b["fns_accruals"]
        fns_pay: Decimal = b["fns_payments"]
        fns_pen: Decimal = b["fns_penalties"]
        fns_wo: Decimal = b["fns_writeoffs"]
        acc_acc: Decimal = b["acc_accruals"]
        acc_pay: Decimal = b["acc_payments"]

        tot_fns_acc = q2(tot_fns_acc + fns_acc)
        tot_fns_pay = q2(tot_fns_pay + fns_pay)
        tot_fns_pen = q2(tot_fns_pen + fns_pen)
        tot_fns_wo = q2(tot_fns_wo + fns_wo)
        tot_acc_acc = q2(tot_acc_acc + acc_acc)
        tot_acc_pay = q2(tot_acc_pay + acc_pay)

        fns_saldo = q2(fns_pay - fns_acc - fns_pen - fns_wo)
        acc_saldo = q2(acc_pay - acc_acc)
        saldo_delta = q2(fns_saldo - acc_saldo)
        accrual_diff = q2(fns_acc - acc_acc)
        unpaid_amount = max(ZERO, q2(max(fns_acc, acc_acc) - fns_pay))

        flags: list[str] = []
        if fns_pen > tolerance:
            flags.append("penalty_charge")
            alerts.append({
                "type": "penalty_charge",
                "severity": "warning",
                "kbk": kbk,
                "period": period,
                "amount": f"{fns_pen:.2f}",
                "message": f"ФНС начислила пени/штрафы {fns_pen:.2f} ₽ по КБК {kbk} за период {period}.",
            })

        unexplained_wo = max(ZERO, q2(fns_wo - acc_acc))
        if fns_wo > tolerance and (acc_acc == ZERO or unexplained_wo > tolerance):
            flags.append("unexplained_writeoff")
            alerts.append({
                "type": "unexplained_writeoff",
                "severity": "critical",
                "kbk": kbk,
                "period": period,
                "amount": f"{fns_wo:.2f}",
                "message": f"Необъяснённое списание ФНС {fns_wo:.2f} ₽ по КБК {kbk} за период {period} (в 1С начислено {acc_acc:.2f} ₽).",
            })

        if abs(accrual_diff) > tolerance:
            flags.append("accrual_mismatch")
            alerts.append({
                "type": "accrual_mismatch",
                "severity": "warning",
                "kbk": kbk,
                "period": period,
                "amount": f"{accrual_diff:.2f}",
                "message": f"Расхождение начислений ФНС ({fns_acc:.2f} ₽) и 1С ({acc_acc:.2f} ₽) по КБК {kbk} за {period}.",
            })

        if unpaid_amount > tolerance:
            flags.append("unpaid_accrual")
            alerts.append({
                "type": "unpaid_accrual",
                "severity": "warning",
                "kbk": kbk,
                "period": period,
                "amount": f"{unpaid_amount:.2f}",
                "message": f"Неоплаченное начисление {unpaid_amount:.2f} ₽ по КБК {kbk} за период {period}.",
            })

        status = "ok" if not flags and abs(saldo_delta) <= tolerance else "discrepancy"
        rows_out.append({
            "kbk": kbk,
            "period": period,
            "tax_name": b["tax_name"] or (b["notes"][0] if b["notes"] else ""),
            "fns_accruals": f"{fns_acc:.2f}",
            "fns_payments": f"{fns_pay:.2f}",
            "fns_penalties": f"{fns_pen:.2f}",
            "fns_writeoffs": f"{fns_wo:.2f}",
            "acc_accruals": f"{acc_acc:.2f}",
            "acc_payments": f"{acc_pay:.2f}",
            "fns_saldo": f"{fns_saldo:.2f}",
            "acc_saldo": f"{acc_saldo:.2f}",
            "saldo_delta": f"{saldo_delta:.2f}",
            "unpaid_amount": f"{unpaid_amount:.2f}",
            "status": status,
            "flags": flags,
        })

    total_fns_saldo = q2(tot_fns_pay - tot_fns_acc - tot_fns_pen - tot_fns_wo)
    total_acc_saldo = q2(tot_acc_pay - tot_acc_acc)
    total_saldo_delta = q2(total_fns_saldo - total_acc_saldo)

    if abs(total_saldo_delta) > tolerance:
        alerts.append({
            "type": "saldo_delta",
            "severity": "critical",
            "kbk": "ALL",
            "period": "ALL",
            "amount": f"{total_saldo_delta:.2f}",
            "message": f"Итоговое сальдо ЕНС ФНС ({total_fns_saldo:.2f} ₽) отличается от сальдо 1С ({total_acc_saldo:.2f} ₽) на {total_saldo_delta:.2f} ₽.",
        })

    return {
        "summary": {
            "buckets_count": len(rows_out),
            "discrepancy_buckets_count": sum(1 for r in rows_out if r["status"] != "ok"),
            "fns_total_accruals": f"{tot_fns_acc:.2f}",
            "fns_total_payments": f"{tot_fns_pay:.2f}",
            "fns_total_penalties": f"{tot_fns_pen:.2f}",
            "fns_total_writeoffs": f"{tot_fns_wo:.2f}",
            "acc_total_accruals": f"{tot_acc_acc:.2f}",
            "acc_total_payments": f"{tot_acc_pay:.2f}",
            "fns_saldo": f"{total_fns_saldo:.2f}",
            "acc_saldo": f"{total_acc_saldo:.2f}",
            "saldo_delta": f"{total_saldo_delta:.2f}",
            "alerts_count": len(alerts),
        },
        "items": rows_out,
        "alerts": alerts,
    }


def write_outputs(result: dict[str, Any], out_dir: Path, write_xlsx: bool = False) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    created: list[Path] = []

    json_path = out_dir / "ens_reconcile.json"
    json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    created.append(json_path)

    csv_path = out_dir / "ens_reconcile.csv"
    fieldnames = [
        "kbk", "period", "tax_name",
        "fns_accruals", "fns_payments", "fns_penalties", "fns_writeoffs",
        "acc_accruals", "acc_payments",
        "fns_saldo", "acc_saldo", "saldo_delta", "unpaid_amount", "status", "flags",
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, delimiter=";")
        writer.writeheader()
        for r in result["items"]:
            row = {k: (", ".join(r[k]) if isinstance(r[k], list) else r[k]) for k in fieldnames}
            writer.writerow({k: csv_safe(v) for k, v in row.items()})
    created.append(csv_path)

    s = result["summary"]
    md_lines = [
        "# Отчёт сверки ЕНС ФНС с учётом 1С",
        "",
        "## Сводка сальдо",
        f"- Сверенных позиций (КБК × период): **{s['buckets_count']}** (с расхождениями: **{s['discrepancy_buckets_count']}**)",
        f"- ФНС начисления / пополнения: **{s['fns_total_accruals']} ₽** / **{s['fns_total_payments']} ₽**",
        f"- ФНС пени / списания: **{s['fns_total_penalties']} ₽** / **{s['fns_total_writeoffs']} ₽**",
        f"- 1С начисления / оплаты: **{s['acc_total_accruals']} ₽** / **{s['acc_total_payments']} ₽**",
        f"- Сальдо ЕНС ФНС: **{s['fns_saldo']} ₽**",
        f"- Сальдо по данным 1С: **{s['acc_saldo']} ₽**",
        f"- Расхождение сальдо (`saldo_delta`): **{s['saldo_delta']} ₽**",
        "",
        "## Детализация по КБК и периодам",
        "| КБК | Период | Налог / Основание | ФНС начисл. | ФНС оплат. | Пени | Списания | 1С начисл. | 1С оплат. | Дельта сальдо | Статус |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for r in result["items"]:
        flags_str = ", ".join(r["flags"]) if r["flags"] else "ok"
        md_lines.append(
            f"| {r['kbk']} | {r['period']} | {r['tax_name']} | {r['fns_accruals']} | {r['fns_payments']} | "
            f"{r['fns_penalties']} | {r['fns_writeoffs']} | {r['acc_accruals']} | {r['acc_payments']} | "
            f"{r['saldo_delta']} | {flags_str} |"
        )

    if result["alerts"]:
        md_lines += ["", "## Выявленные расхождения"]
        for a in result["alerts"]:
            md_lines.append(f"- **[{a['severity'].upper()}]** `{a['type']}` (КБК `{a['kbk']}`, {a['period']}): {a['message']}")

    md_path = out_dir / "ens_reconcile.md"
    md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    created.append(md_path)

    if write_xlsx:
        if openpyxl is None:
            raise RuntimeError("Для записи .xlsx требуется пакет openpyxl.")
        wb = openpyxl.Workbook()
        try:
            ws = wb.active
            ws.title = "ENS_Reconcile"
            ws.append(fieldnames)
            for r in result["items"]:
                ws.append([csv_safe(", ".join(r[k]) if isinstance(r[k], list) else r[k]) for k in fieldnames])
            xlsx_path = out_dir / "ens_reconcile.xlsx"
            wb.save(xlsx_path)
            created.append(xlsx_path)
        finally:
            wb.close()

    return created


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Сверка ЕНС ФНС с начислениями и платежами из 1С.")
    p.add_argument("--ens", required=True, help="Путь к выписке ЕНС ФНС (.csv или .xlsx)")
    p.add_argument("--accruals", required=True, help="Путь к выгрузке начислений и платежей 1С (.csv или .xlsx)")
    p.add_argument("--out-dir", default="ens_reconcile_out", help="Каталог для сохранения отчётов")
    p.add_argument("--ens-cols", default=None, help="Ручной маппинг колонок ЕНС")
    p.add_argument("--accruals-cols", default=None, help="Ручной маппинг колонок 1С")
    p.add_argument("--tolerance", default="0.00", help="Допустимая погрешность округления в рублях")
    p.add_argument("--xlsx", action="store_true", help="Сохранить также ens_reconcile.xlsx")
    p.add_argument("--strict", action="store_true", help="Вернуть код 2 при наличии любых расхождений")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code in (0, None) else 1
    try:
        tol = abs(parse_decimal(args.tolerance, default_zero=True))
        ens_ops, ens_meta = load_ops(
            Path(args.ens), ENS_ALIASES, "description", parse_col_overrides(args.ens_cols)
        )
        acc_ops, acc_meta = load_ops(
            Path(args.accruals), ACCRUALS_ALIASES, "tax_name", parse_col_overrides(args.accruals_cols)
        )
        result = reconcile_ens(ens_ops, acc_ops, tolerance=tol)
        result["meta"] = {"ens": ens_meta, "accruals": acc_meta}
        write_outputs(result, Path(args.out_dir), write_xlsx=args.xlsx)
    except Exception as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1

    if args.strict and result["alerts"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
