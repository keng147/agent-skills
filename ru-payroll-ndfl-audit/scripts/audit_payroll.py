#!/usr/bin/env python3
"""Deterministic Russian 5-bracket progressive NDFL and SME social contributions payroll auditor."""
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
WHOLE_RUB = Decimal("1")
ZERO = Decimal("0.00")
ENCODINGS = ("utf-8-sig", "utf-8", "cp1251", "cp866")

DEFAULT_MROT = Decimal("27093.00")

# Russian 5-bracket progressive NDFL scale (cumulative YTD taxable income)
NDFL_BRACKETS: tuple[tuple[Decimal | None, Decimal], ...] = (
    (Decimal("2400000.00"), Decimal("0.13")),
    (Decimal("5000000.00"), Decimal("0.15")),
    (Decimal("20000000.00"), Decimal("0.18")),
    (Decimal("50000000.00"), Decimal("0.20")),
    (None, Decimal("0.22")),
)

REGISTER_ALIASES: dict[str, tuple[str, ...]] = {
    "employee": ("сотрудник", "фио", "работник", "employee", "name", "full_name"),
    "month": ("месяц", "период", "расчетный период", "расчётный период", "month", "period"),
    "gross_salary": ("начислено", "оклад", "доход", "начисленная зарплата", "gross_salary", "gross", "salary"),
    "ytd_prev": (
        "доход с начала года до месяца", "накопленный доход", "база до месяца",
        "доход с начала года", "ytd_prev", "ytd_before",
    ),
    "std_deduction": ("стандартный вычет", "вычет", "вычеты", "налоговый вычет", "std_deduction", "deduction"),
    "withheld_ndfl": ("удержано ндфл", "ндфл удержанный", "ндфл", "withheld_ndfl", "ndfl"),
    "paid_contributions": (
        "страховые взносы", "уплачено взносов", "начислено взносов",
        "взносы", "paid_contributions", "contributions",
    ),
}


@dataclass
class PayrollRow:
    employee: str
    month: str
    gross_salary: Decimal
    ytd_prev: Decimal
    std_deduction: Decimal
    withheld_ndfl: Decimal
    paid_contributions: Decimal


def q2(value: Decimal) -> Decimal:
    return value.quantize(QUANT, rounding=ROUND_HALF_UP)


def q0(value: Decimal) -> Decimal:
    return value.quantize(WHOLE_RUB, rounding=ROUND_HALF_UP).quantize(QUANT)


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


def calc_cumulative_ndfl(ytd_taxable: Decimal) -> Decimal:
    """Exact cumulative NDFL on YTD taxable income across 5 brackets (unrounded exact Decimal)."""
    if ytd_taxable <= ZERO:
        return ZERO
    tax = Decimal("0")
    prev_limit = ZERO
    for upper, rate in NDFL_BRACKETS:
        if upper is None:
            tax += (ytd_taxable - prev_limit) * rate
            break
        if ytd_taxable <= upper:
            tax += (ytd_taxable - prev_limit) * rate
            break
        tax += (upper - prev_limit) * rate
        prev_limit = upper
    return tax


def calc_period_ndfl(ytd_prev: Decimal, taxable_month: Decimal) -> Decimal:
    """Period NDFL rounded to whole rubles per RF Tax Code Art. 52 p. 6."""
    if taxable_month <= ZERO:
        return ZERO
    exact_diff = calc_cumulative_ndfl(ytd_prev + taxable_month) - calc_cumulative_ndfl(ytd_prev)
    return q0(exact_diff)


def calc_contributions(gross_salary: Decimal, mrot: Decimal = DEFAULT_MROT, contrib_mode: str = "sme") -> Decimal:
    """Social insurance contributions: SME (30% up to 1.5*MROT, 15% above) or standard (30%)."""
    if gross_salary <= ZERO:
        return ZERO
    if contrib_mode == "standard":
        return q2(gross_salary * Decimal("0.30"))
    threshold = q2(Decimal("1.5") * mrot)
    base_30 = min(gross_salary, threshold)
    base_15 = max(ZERO, gross_salary - threshold)
    return q2(base_30 * Decimal("0.30") + base_15 * Decimal("0.15"))


def top_marginal_rate_pct(ytd_after: Decimal) -> str:
    for upper, rate in NDFL_BRACKETS:
        if upper is None or ytd_after <= upper:
            return f"{int(rate * 100)}%"
    return "22%"


def load_register(
    path: Path,
    col_overrides: dict[str, str] | None = None,
) -> tuple[list[PayrollRow], dict[str, Any]]:
    headers, records, source_meta = read_table(path)
    col_map = resolve_columns(headers, REGISTER_ALIASES, col_overrides)
    missing = [req for req in ("employee", "gross_salary", "withheld_ndfl", "paid_contributions") if req not in col_map]
    if missing:
        raise ValueError(f"В ведомости отсутствуют обязательные колонки: {', '.join(missing)}")

    rows: list[PayrollRow] = []
    running_ytd: dict[str, Decimal] = {}
    for idx, row in enumerate(records, start=2):
        try:
            emp = str(row.get(col_map["employee"], "") or "").strip()
            if not emp:
                raise ValueError("пустое ФИО сотрудника")
            month = str(row.get(col_map["month"], "") or "").strip() if "month" in col_map else ""
            gross = parse_decimal(row.get(col_map["gross_salary"]))
            std_ded = (
                parse_decimal(row.get(col_map["std_deduction"]), default_zero=True)
                if "std_deduction" in col_map
                else ZERO
            )
            withheld = parse_decimal(row.get(col_map["withheld_ndfl"]), default_zero=True)
            paid_contrib = parse_decimal(row.get(col_map["paid_contributions"]), default_zero=True)

            raw_ytd = row.get(col_map["ytd_prev"]) if "ytd_prev" in col_map else None
            if raw_ytd is not None and str(raw_ytd).strip():
                ytd_prev = parse_decimal(raw_ytd, default_zero=True)
            else:
                ytd_prev = running_ytd.get(emp, ZERO)

            taxable_month = max(ZERO, q2(gross - std_ded))
            running_ytd[emp] = q2(ytd_prev + taxable_month)
        except ValueError as exc:
            raise ValueError(f"Строка {idx}: {exc}") from exc

        rows.append(PayrollRow(
            employee=emp,
            month=month,
            gross_salary=gross,
            ytd_prev=ytd_prev,
            std_deduction=std_ded,
            withheld_ndfl=withheld,
            paid_contributions=paid_contrib,
        ))

    if not rows:
        raise ValueError("Ведомость не содержит ни одной строки.")
    return rows, {"source": source_meta, "rows": len(rows), "columns": col_map}


def audit_payroll(
    rows: list[PayrollRow],
    *,
    mrot: Decimal = DEFAULT_MROT,
    contrib_mode: str = "sme",
    ndfl_tolerance: Decimal = Decimal("1.00"),
    contrib_tolerance: Decimal = Decimal("0.05"),
) -> dict[str, Any]:
    sme_threshold = q2(Decimal("1.5") * mrot)
    audited_rows: list[dict[str, Any]] = []
    alerts: list[dict[str, Any]] = []

    tot_gross = ZERO
    tot_expected_ndfl = ZERO
    tot_withheld_ndfl = ZERO
    tot_expected_contrib = ZERO
    tot_paid_contrib = ZERO

    for r in rows:
        taxable_month = max(ZERO, q2(r.gross_salary - r.std_deduction))
        ytd_after = q2(r.ytd_prev + taxable_month)
        expected_ndfl = calc_period_ndfl(r.ytd_prev, taxable_month)
        ndfl_delta = q2(r.withheld_ndfl - expected_ndfl)

        expected_contrib = calc_contributions(r.gross_salary, mrot=mrot, contrib_mode=contrib_mode)
        contrib_delta = q2(r.paid_contributions - expected_contrib)

        tot_gross = q2(tot_gross + r.gross_salary)
        tot_expected_ndfl = q2(tot_expected_ndfl + expected_ndfl)
        tot_withheld_ndfl = q2(tot_withheld_ndfl + r.withheld_ndfl)
        tot_expected_contrib = q2(tot_expected_contrib + expected_contrib)
        tot_paid_contrib = q2(tot_paid_contrib + r.paid_contributions)

        flags: list[str] = []
        if ndfl_delta < -ndfl_tolerance:
            flags.append("ndfl_underwithheld")
            alerts.append({
                "type": "ndfl_underwithheld",
                "severity": "critical",
                "employee": r.employee,
                "month": r.month,
                "delta": f"{ndfl_delta:.2f}",
                "message": f"{r.employee} ({r.month}): недоудержан НДФЛ на {abs(ndfl_delta):.2f} ₽ (удержано {r.withheld_ndfl:.2f} ₽, ожидалось {expected_ndfl:.2f} ₽).",
            })
        elif ndfl_delta > ndfl_tolerance:
            flags.append("ndfl_overwithheld")
            alerts.append({
                "type": "ndfl_overwithheld",
                "severity": "warning",
                "employee": r.employee,
                "month": r.month,
                "delta": f"{ndfl_delta:.2f}",
                "message": f"{r.employee} ({r.month}): переудержан НДФЛ на {ndfl_delta:.2f} ₽ (удержано {r.withheld_ndfl:.2f} ₽, ожидалось {expected_ndfl:.2f} ₽).",
            })

        if contrib_delta < -contrib_tolerance:
            flags.append("contrib_underpaid")
            alerts.append({
                "type": "contrib_underpaid",
                "severity": "critical",
                "employee": r.employee,
                "month": r.month,
                "delta": f"{contrib_delta:.2f}",
                "message": f"{r.employee} ({r.month}): недоплата страховых взносов на {abs(contrib_delta):.2f} ₽ (уплачено {r.paid_contributions:.2f} ₽, ожидалось {expected_contrib:.2f} ₽).",
            })
        elif contrib_delta > contrib_tolerance:
            flags.append("contrib_overpaid")
            alerts.append({
                "type": "contrib_overpaid",
                "severity": "warning",
                "employee": r.employee,
                "month": r.month,
                "delta": f"{contrib_delta:.2f}",
                "message": f"{r.employee} ({r.month}): переплата страховых взносов на {contrib_delta:.2f} ₽ (уплачено {r.paid_contributions:.2f} ₽, ожидалось {expected_contrib:.2f} ₽).",
            })

        audited_rows.append({
            "employee": r.employee,
            "month": r.month,
            "gross_salary": f"{r.gross_salary:.2f}",
            "ytd_prev": f"{r.ytd_prev:.2f}",
            "std_deduction": f"{r.std_deduction:.2f}",
            "taxable_month": f"{taxable_month:.2f}",
            "ytd_after": f"{ytd_after:.2f}",
            "marginal_ndfl_rate": top_marginal_rate_pct(ytd_after),
            "expected_ndfl": f"{expected_ndfl:.2f}",
            "withheld_ndfl": f"{r.withheld_ndfl:.2f}",
            "ndfl_delta": f"{ndfl_delta:.2f}",
            "expected_contributions": f"{expected_contrib:.2f}",
            "paid_contributions": f"{r.paid_contributions:.2f}",
            "contrib_delta": f"{contrib_delta:.2f}",
            "status": "ok" if not flags else "discrepancy",
            "flags": flags,
        })

    return {
        "summary": {
            "employees_rows": len(audited_rows),
            "discrepancy_rows": sum(1 for x in audited_rows if x["status"] != "ok"),
            "mrot": f"{mrot:.2f}",
            "sme_threshold_1_5x_mrot": f"{sme_threshold:.2f}",
            "contrib_mode": contrib_mode,
            "total_gross_salary": f"{tot_gross:.2f}",
            "total_expected_ndfl": f"{tot_expected_ndfl:.2f}",
            "total_withheld_ndfl": f"{tot_withheld_ndfl:.2f}",
            "total_ndfl_delta": f"{q2(tot_withheld_ndfl - tot_expected_ndfl):.2f}",
            "total_expected_contributions": f"{tot_expected_contrib:.2f}",
            "total_paid_contributions": f"{tot_paid_contrib:.2f}",
            "total_contrib_delta": f"{q2(tot_paid_contrib - tot_expected_contrib):.2f}",
            "alerts_count": len(alerts),
        },
        "employees": audited_rows,
        "alerts": alerts,
    }


def write_outputs(result: dict[str, Any], out_dir: Path, write_xlsx: bool = False) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    created: list[Path] = []

    json_path = out_dir / "payroll_audit.json"
    json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    created.append(json_path)

    csv_path = out_dir / "payroll_audit.csv"
    fieldnames = [
        "employee", "month", "gross_salary", "ytd_prev", "std_deduction",
        "taxable_month", "ytd_after", "marginal_ndfl_rate",
        "expected_ndfl", "withheld_ndfl", "ndfl_delta",
        "expected_contributions", "paid_contributions", "contrib_delta",
        "status", "flags",
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, delimiter=";")
        writer.writeheader()
        for r in result["employees"]:
            row = {k: (", ".join(r[k]) if isinstance(r[k], list) else r[k]) for k in fieldnames}
            writer.writerow({k: csv_safe(v) for k, v in row.items()})
    created.append(csv_path)

    s = result["summary"]
    md_lines = [
        "# Отчёт аудита зарплатной ведомости (НДФЛ + взносы МСП)",
        "",
        "## Сводка",
        f"- Проверено строк ведомости: **{s['employees_rows']}** (с расхождениями: **{s['discrepancy_rows']}**)",
        f"- Параметры взносов: режим `{s['contrib_mode']}`, МРОТ = **{s['mrot']} ₽**, порог `1,5 × МРОТ` = **{s['sme_threshold_1_5x_mrot']} ₽**",
        f"- Фонд оплаты труда (начислено): **{s['total_gross_salary']} ₽**",
        f"- НДФЛ: ожидалось **{s['total_expected_ndfl']} ₽**, удержано **{s['total_withheld_ndfl']} ₽**, дельта **{s['total_ndfl_delta']} ₽**",
        f"- Страховые взносы: ожидалось **{s['total_expected_contributions']} ₽**, уплачено **{s['total_paid_contributions']} ₽**, дельта **{s['total_contrib_delta']} ₽**",
        "",
        "## Детализация по сотрудникам",
        "| Сотрудник | Месяц | Начислено | База YTD после | Макс. ставка | НДФЛ ожид. | НДФЛ факт | Δ НДФЛ | Взносы ожид. | Взносы факт | Δ Взносы | Статус |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for r in result["employees"]:
        fl = ", ".join(r["flags"]) if r["flags"] else "ok"
        md_lines.append(
            f"| {r['employee']} | {r['month']} | {r['gross_salary']} | {r['ytd_after']} | {r['marginal_ndfl_rate']} | "
            f"{r['expected_ndfl']} | {r['withheld_ndfl']} | {r['ndfl_delta']} | "
            f"{r['expected_contributions']} | {r['paid_contributions']} | {r['contrib_delta']} | {fl} |"
        )

    if result["alerts"]:
        md_lines += ["", "## Выявленные расхождения"]
        for a in result["alerts"]:
            md_lines.append(f"- **[{a['severity'].upper()}]** `{a['type']}`: {a['message']}")

    md_path = out_dir / "payroll_audit.md"
    md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    created.append(md_path)

    if write_xlsx:
        if openpyxl is None:
            raise RuntimeError("Для записи .xlsx требуется пакет openpyxl.")
        wb = openpyxl.Workbook()
        try:
            ws = wb.active
            ws.title = "Payroll_Audit"
            ws.append(fieldnames)
            for r in result["employees"]:
                ws.append([csv_safe(", ".join(r[k]) if isinstance(r[k], list) else r[k]) for k in fieldnames])
            xlsx_path = out_dir / "payroll_audit.xlsx"
            wb.save(xlsx_path)
            created.append(xlsx_path)
        finally:
            wb.close()

    return created


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Аудит зарплатной ведомости: 5-ступенчатый НДФЛ и страховые взносы МСП.")
    p.add_argument("--register", required=True, help="Путь к расчётной ведомости (.csv или .xlsx)")
    p.add_argument("--out-dir", default="payroll_audit_out", help="Каталог для сохранения отчётов")
    p.add_argument("--register-cols", default=None, help="Ручной маппинг колонок ведомости")
    p.add_argument("--mrot", default="27093", help="Федеральный МРОТ в рублях (по умолчанию 27093)")
    p.add_argument("--contrib-mode", choices=("sme", "standard"), default="sme", help="Режим расчёта страховых взносов")
    p.add_argument("--ndfl-tolerance", default="1.00", help="Допустимое расхождение НДФЛ в рублях")
    p.add_argument("--contrib-tolerance", default="0.05", help="Допустимое расхождение взносов в рублях")
    p.add_argument("--xlsx", action="store_true", help="Сохранить также payroll_audit.xlsx")
    p.add_argument("--strict", action="store_true", help="Вернуть код 2 при наличии любых расхождений")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code in (0, None) else 1
    try:
        mrot = parse_decimal(args.mrot)
        ndfl_tol = abs(parse_decimal(args.ndfl_tolerance, default_zero=True))
        contrib_tol = abs(parse_decimal(args.contrib_tolerance, default_zero=True))
        rows, meta = load_register(Path(args.register), col_overrides=parse_col_overrides(args.register_cols))
        result = audit_payroll(
            rows,
            mrot=mrot,
            contrib_mode=args.contrib_mode,
            ndfl_tolerance=ndfl_tol,
            contrib_tolerance=contrib_tol,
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
