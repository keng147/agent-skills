#!/usr/bin/env python3
"""Deterministic validator of Russian counterparty details (INN, KPP, OGRN/OGRNIP, BIK, RS, KS)."""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from zipfile import BadZipFile

try:
    import openpyxl  # type: ignore
    from openpyxl.utils.exceptions import InvalidFileException  # type: ignore
except ImportError:  # pragma: no cover - optional dependency
    openpyxl = None
    InvalidFileException = ValueError  # type: ignore


ENCODINGS = ("utf-8-sig", "utf-8", "cp1251", "cp866")

COL_ALIASES: dict[str, tuple[str, ...]] = {
    "name": (
        "наименование", "контрагент", "название", "организация", "компания",
        "name", "counterparty", "company",
    ),
    "inn": ("инн", "inn"),
    "kpp": ("кпп", "kpp"),
    "ogrn": ("огрн", "огрнип", "огрн/огрнип", "ogrn", "ogrnip"),
    "bik": ("бик", "бик банка", "bik"),
    "account": (
        "р/с", "рс", "расчётный счёт", "расчетный счет", "счёт", "счет",
        "account", "rs", "settlement_account",
    ),
    "corr_account": (
        "к/с", "кс", "корр. счёт", "корр. счет", "корреспондентский счёт",
        "корреспондентский счет", "корсчёт", "корсчет", "corr_account", "ks",
    ),
}

KPP_RE = re.compile(r"^\d{4}[\dA-Z]{2}\d{3}$")
BIK_RE = re.compile(r"^04\d{7}$")
BANK_WEIGHTS_23 = (7, 1, 3) * 7 + (7, 1)


@dataclass
class CounterpartyAudit:
    row_num: int
    name: str
    inn: str
    kpp: str
    ogrn: str
    bik: str
    account: str
    corr_account: str
    entity_type: str = "unknown"
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def is_valid(self) -> bool:
        return not self.errors


def csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
        return "'" + text
    return text


def normalize_header(header: Any) -> str:
    return re.sub(r"\s+", " ", str(header or "").strip().casefold())


def clean_id(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    # Handle Excel float artifacts like '7707123458.0'
    if re.fullmatch(r"\d+\.0+", text):
        text = text.split(".", 1)[0]
    text = re.sub(r"[\s\u00a0\u202f\-]+", "", text)
    return text.upper()


def validate_inn(inn: str) -> tuple[bool, str, str]:
    if not inn:
        return False, "unknown", "missing_inn"
    if not inn.isdigit():
        return False, "unknown", "invalid_inn_format"
    if len(inn) == 10:
        weights = (2, 4, 10, 3, 5, 9, 4, 6, 8)
        chk = (sum(int(inn[i]) * weights[i] for i in range(9)) % 11) % 10
        if chk != int(inn[9]):
            return False, "UL", "invalid_inn_checksum"
        return True, "UL", ""
    if len(inn) == 12:
        w10 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        w11 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        c10 = (sum(int(inn[i]) * w10[i] for i in range(10)) % 11) % 10
        c11 = (sum(int(inn[i]) * w11[i] for i in range(11)) % 11) % 10
        if c10 != int(inn[10]) or c11 != int(inn[11]):
            return False, "IP_FL", "invalid_inn_checksum"
        return True, "IP_FL", ""
    return False, "unknown", "invalid_inn_length"


def validate_kpp(kpp: str, entity_type: str) -> tuple[bool, str]:
    if not kpp:
        if entity_type == "UL":
            return True, ""  # optional in some registries; format checked when provided
        return True, ""
    if not KPP_RE.match(kpp):
        return False, "invalid_kpp_format"
    return True, ""


def validate_ogrn(ogrn: str, entity_type: str) -> tuple[bool, str]:
    if not ogrn:
        return True, ""
    if not ogrn.isdigit():
        return False, "invalid_ogrn_format"
    if len(ogrn) == 13:
        chk = (int(ogrn[:12]) % 11) % 10
        if chk != int(ogrn[12]):
            return False, "invalid_ogrn_checksum"
        if entity_type == "IP_FL":
            return False, "ogrn_entity_mismatch"
        return True, ""
    if len(ogrn) == 15:
        chk = (int(ogrn[:14]) % 13) % 10
        if chk != int(ogrn[14]):
            return False, "invalid_ogrnip_checksum"
        if entity_type == "UL":
            return False, "ogrn_entity_mismatch"
        return True, ""
    return False, "invalid_ogrn_length"


def validate_bik(bik: str) -> tuple[bool, str]:
    if not bik:
        return True, ""
    if not BIK_RE.match(bik):
        return False, "invalid_bik_format"
    return True, ""


def validate_settlement_account(account: str, bik: str) -> tuple[bool, str]:
    if not account:
        return True, ""
    if len(account) != 20 or not account.isdigit():
        return False, "invalid_account_format"
    if not bik or not BIK_RE.match(bik):
        return False, "account_missing_valid_bik"
    composed = bik[6:9] + account
    checksum = sum((int(composed[i]) * BANK_WEIGHTS_23[i]) % 10 for i in range(23)) % 10
    if checksum != 0:
        return False, "invalid_account_checksum"
    return True, ""


def validate_corr_account(corr_account: str, bik: str) -> tuple[bool, str]:
    if not corr_account:
        return True, ""
    if len(corr_account) != 20 or not corr_account.isdigit():
        return False, "invalid_corr_account_format"
    if not bik or not BIK_RE.match(bik):
        return False, "corr_account_missing_valid_bik"
    composed = "0" + bik[4:6] + corr_account
    checksum = sum((int(composed[i]) * BANK_WEIGHTS_23[i]) % 10 for i in range(23)) % 10
    if checksum != 0:
        return False, "invalid_corr_account_checksum"
    return True, ""


def read_table(path: Path) -> tuple[list[str], list[dict[str, Any]], str]:
    if not path.exists():
        raise FileNotFoundError(f"Файл не найден: {path}")

    suffix = path.suffix.lower()
    if suffix in (".xlsx", ".xlsm"):
        if openpyxl is None:
            raise RuntimeError("Для чтения .xlsx установите openpyxl: pip install openpyxl")
        try:
            wb = openpyxl.load_workbook(path, data_only=True, read_only=True)
        except (BadZipFile, InvalidFileException, KeyError, ET.ParseError, OSError) as exc:
            raise ValueError(f"Не удалось прочитать XLSX-файл {path}: {exc}") from exc
        try:
            ws = wb.active
            if ws is None:
                raise ValueError(f"XLSX-файл не содержит активного листа: {path}")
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
    delimiter = ";" if sample.count(";") >= sample.count(",") else ","
    if sample.count("\t") > max(sample.count(";"), sample.count(",")):
        delimiter = "\t"

    reader = csv.DictReader(decoded.splitlines(), delimiter=delimiter)
    if not reader.fieldnames:
        raise ValueError(f"В CSV отсутствуют заголовки: {path}")
    headers = [h.strip() for h in reader.fieldnames if h is not None]
    records = []
    for row in reader:
        if not row or all(v is None or str(v).strip() == "" for v in row.values()):
            continue
        records.append({(k.strip() if k else ""): v for k, v in row.items()})
    return headers, records, f"csv:{used_enc}:{delimiter}"


def map_columns(headers: list[str]) -> dict[str, str]:
    norm_to_orig = {normalize_header(h): h for h in headers}
    mapping: dict[str, str] = {}
    for canonical, aliases in COL_ALIASES.items():
        for alias in aliases:
            if alias in norm_to_orig:
                mapping[canonical] = norm_to_orig[alias]
                break
    return mapping


def load_stoplist(path: Path) -> tuple[set[str], set[str], set[str]]:
    headers, records, _ = read_table(path)
    col_map = map_columns(headers)
    stop_inns: set[str] = set()
    stop_ogrns: set[str] = set()
    stop_accounts: set[str] = set()

    for rec in records:
        if "inn" in col_map:
            v = clean_id(rec.get(col_map["inn"]))
            if v:
                stop_inns.add(v)
        if "ogrn" in col_map:
            v = clean_id(rec.get(col_map["ogrn"]))
            if v:
                stop_ogrns.add(v)
        if "account" in col_map:
            v = clean_id(rec.get(col_map["account"]))
            if v:
                stop_accounts.add(v)
        # Fallback: if stoplist has a single generic column, classify by length
        if not col_map and headers:
            v = clean_id(rec.get(headers[0]))
            if len(v) in (10, 12):
                stop_inns.add(v)
            elif len(v) in (13, 15):
                stop_ogrns.add(v)
            elif len(v) == 20:
                stop_accounts.add(v)
    return stop_inns, stop_ogrns, stop_accounts


def serialize_item(item: CounterpartyAudit) -> dict[str, Any]:
    return {
        "row_num": item.row_num,
        "name": item.name,
        "entity_type": item.entity_type,
        "inn": item.inn,
        "kpp": item.kpp,
        "ogrn": item.ogrn,
        "bik": item.bik,
        "account": item.account,
        "corr_account": item.corr_account,
        "status": "OK" if item.is_valid else "ERROR",
        "errors": item.errors,
        "warnings": item.warnings,
    }


def write_csv_report(out_path: Path, items: list[CounterpartyAudit]) -> None:
    fieldnames = [
        "row_num", "name", "entity_type", "inn", "kpp", "ogrn",
        "bik", "account", "corr_account", "status", "errors", "warnings",
    ]
    with out_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, delimiter=";")
        writer.writeheader()
        for item in items:
            d = serialize_item(item)
            d["errors"] = ", ".join(item.errors)
            d["warnings"] = ", ".join(item.warnings)
            writer.writerow({k: csv_safe(v) for k, v in d.items()})


def write_xlsx_report(out_path: Path, items: list[CounterpartyAudit]) -> None:
    if openpyxl is None:
        raise RuntimeError("Для экспорта --xlsx установите openpyxl: pip install openpyxl")
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Rekvizity_Audit"
    headers = [
        "row_num", "name", "entity_type", "inn", "kpp", "ogrn",
        "bik", "account", "corr_account", "status", "errors", "warnings",
    ]
    ws.append(headers)
    for item in items:
        d = serialize_item(item)
        d["errors"] = ", ".join(item.errors)
        d["warnings"] = ", ".join(item.warnings)
        ws.append([csv_safe(d[h]) for h in headers])
    wb.save(out_path)


def render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# Аудит реквизитов контрагентов РФ",
        "",
        "## Сводка",
        f"- **Всего контрагентов проверено:** {s['total_checked']}",
        f"- **Без ошибок:** {s['valid_count']}",
        f"- **С ошибками:** {s['invalid_count']}",
        f"- **Дубликаты ИНН:** {s['duplicate_inn_count']}",
        f"- **Дубликаты р/с:** {s['duplicate_account_count']}",
        f"- **Совпадения со стоп-листом:** {s['stoplist_matches']}",
        "",
    ]

    bad = [it for it in report["items"] if it["errors"]]
    lines.append(f"## Выявленные проблемы ({len(bad)})")
    if not bad:
        lines.append("- Все реквизиты прошли математическую и форматную проверку.")
    else:
        lines.append("| Строка | Контрагент | ИНН | Ошибки |")
        lines.append("|---:|---|---|---|")
        for it in bad:
            lines.append(
                f"| {it['row_num']} | {it['name']} | `{it['inn']}` | {', '.join(it['errors'])} |"
            )
    lines.append("")
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Проверка реквизитов контрагентов РФ (ИНН, КПП, ОГРН/ОГРНИП, БИК, р/с, к/с)."
    )
    parser.add_argument("--input", required=True, help="Путь к реестру контрагентов (.csv или .xlsx)")
    parser.add_argument("--stoplist", help="Путь к файлу стоп-листа (.csv)")
    parser.add_argument("--out-dir", default=".", help="Папка для сохранения отчётов")
    parser.add_argument("--xlsx", action="store_true", help="Сохранить также rekvizity_audit.xlsx")
    parser.add_argument("--strict", action="store_true", help="Вернуть код выхода 2 при ошибках/дублях/стоп-листе")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code in (0, None) else 1

    try:
        in_path = Path(args.input)
        headers, records, fmt = read_table(in_path)
        col_map = map_columns(headers)
        if "inn" not in col_map and "account" not in col_map:
            raise ValueError(
                f"В файле {in_path.name} не найдены колонки ИНН или р/с. "
                f"Доступные заголовки: {', '.join(headers)}"
            )

        stop_inns: set[str] = set()
        stop_ogrns: set[str] = set()
        stop_accounts: set[str] = set()
        if args.stoplist:
            stop_inns, stop_ogrns, stop_accounts = load_stoplist(Path(args.stoplist))

        items: list[CounterpartyAudit] = []
        inn_counter: Counter[str] = Counter()
        acct_counter: Counter[str] = Counter()

        for row_num, rec in enumerate(records, start=2):
            name = str(rec.get(col_map["name"]) or "").strip() if "name" in col_map else ""
            inn = clean_id(rec.get(col_map["inn"])) if "inn" in col_map else ""
            kpp = clean_id(rec.get(col_map["kpp"])) if "kpp" in col_map else ""
            ogrn = clean_id(rec.get(col_map["ogrn"])) if "ogrn" in col_map else ""
            bik = clean_id(rec.get(col_map["bik"])) if "bik" in col_map else ""
            account = clean_id(rec.get(col_map["account"])) if "account" in col_map else ""
            corr_account = clean_id(rec.get(col_map["corr_account"])) if "corr_account" in col_map else ""

            audit = CounterpartyAudit(
                row_num=row_num,
                name=name,
                inn=inn,
                kpp=kpp,
                ogrn=ogrn,
                bik=bik,
                account=account,
                corr_account=corr_account,
            )

            inn_ok, entity_type, inn_err = validate_inn(inn)
            audit.entity_type = entity_type
            if not inn_ok:
                audit.errors.append(inn_err)

            kpp_ok, kpp_err = validate_kpp(kpp, entity_type)
            if not kpp_ok:
                audit.errors.append(kpp_err)

            ogrn_ok, ogrn_err = validate_ogrn(ogrn, entity_type)
            if not ogrn_ok:
                audit.errors.append(ogrn_err)

            bik_ok, bik_err = validate_bik(bik)
            if not bik_ok:
                audit.errors.append(bik_err)

            rs_ok, rs_err = validate_settlement_account(account, bik)
            if not rs_ok:
                audit.errors.append(rs_err)

            ks_ok, ks_err = validate_corr_account(corr_account, bik)
            if not ks_ok:
                audit.errors.append(ks_err)

            if inn and inn in stop_inns:
                audit.errors.append("stoplist_match_inn")
            if ogrn and ogrn in stop_ogrns:
                audit.errors.append("stoplist_match_ogrn")
            if account and account in stop_accounts:
                audit.errors.append("stoplist_match_account")

            if inn:
                inn_counter[inn] += 1
            if account:
                acct_counter[account] += 1

            items.append(audit)

        for item in items:
            if item.inn and inn_counter[item.inn] > 1:
                item.errors.append("duplicate_inn")
            if item.account and acct_counter[item.account] > 1:
                item.errors.append("duplicate_account")

        valid_count = sum(1 for it in items if it.is_valid)
        invalid_count = len(items) - valid_count
        dup_inn_count = sum(1 for c in inn_counter.values() if c > 1)
        dup_acct_count = sum(1 for c in acct_counter.values() if c > 1)
        stoplist_matches = sum(
            1 for it in items if any(e.startswith("stoplist_match_") for e in it.errors)
        )

        report: dict[str, Any] = {
            "meta": {
                "input_file": str(in_path),
                "input_format": fmt,
                "stoplist_file": str(args.stoplist) if args.stoplist else None,
            },
            "summary": {
                "total_checked": len(items),
                "valid_count": valid_count,
                "invalid_count": invalid_count,
                "duplicate_inn_count": dup_inn_count,
                "duplicate_account_count": dup_acct_count,
                "stoplist_matches": stoplist_matches,
            },
            "items": [serialize_item(it) for it in items],
        }

        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)

        (out_dir / "rekvizity_audit.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        (out_dir / "rekvizity_audit.md").write_text(render_markdown(report), encoding="utf-8")
        write_csv_report(out_dir / "rekvizity_audit.csv", items)
        if args.xlsx:
            write_xlsx_report(out_dir / "rekvizity_audit.xlsx", items)

        if args.strict and invalid_count > 0:
            return 2
        return 0
    except Exception as exc:
        print(f"Ошибка проверки реквизитов: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
