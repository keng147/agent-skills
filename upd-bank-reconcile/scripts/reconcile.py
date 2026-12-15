#!/usr/bin/env python3
"""Deterministic reconciliation of Russian primary documents (UPD/invoices/acts) vs bank statements."""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import itertools
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from dataclasses import dataclass, field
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
ENCODINGS = ("utf-8-sig", "utf-8", "cp1251", "cp866")

DOC_ALIASES: dict[str, tuple[str, ...]] = {
    "doc_number": ("номер документа", "номер док", "№ документа", "№ док", "номер", "№", "doc_number", "number"),
    "doc_date": ("дата документа", "дата док", "дата", "doc_date", "date"),
    "doc_type": ("тип документа", "вид документа", "тип", "вид", "doc_type", "type"),
    "counterparty": ("контрагент", "покупатель", "поставщик", "заказчик", "клиент", "наименование контрагента", "counterparty"),
    "inn": ("инн контрагента", "инн", "inn"),
    "amount": ("сумма с ндс", "сумма документа", "сумма", "итого", "всего", "amount", "total"),
    "direction": ("направление", "вид операции", "тип операции", "direction"),
}

BANK_ALIASES: dict[str, tuple[str, ...]] = {
    "payment_number": ("номер п/п", "№ п/п", "номер документа", "номер платежа", "номер", "№", "payment_number", "doc_num"),
    "pay_date": ("дата операции", "дата проводки", "дата списания", "дата поступления", "дата", "pay_date", "date"),
    "counterparty": ("контрагент", "плательщик", "получатель", "наименование контрагента", "counterparty"),
    "inn": ("инн контрагента", "инн плательщика", "инн получателя", "инн", "inn"),
    "amount": ("сумма платежа", "сумма операции", "сумма", "amount"),
    "credit": ("кредит", "поступление", "приход", "зачисление", "credit"),
    "debit": ("дебет", "списание", "расход", "debit"),
    "purpose": ("назначение платежа", "назначение", "описание", "комментарий", "purpose", "description"),
    "direction": ("направление", "вид операции", "тип операции", "direction"),
}

DOC_REF_RE = re.compile(
    r"(?:\b(?:сч[её]т(?:а|у|е)?(?:-фактур[аыеу])?|сч|упд|акт(?:а|у|е)?|инв(?:ойс(?:а|у|е)?)?|накладн(?:ая|ой|ую)|тн|торг-12|дог(?:овор(?:а|у|е)?)?)\b\.?|№|#)"
    r"\s*(?:[-:]\s*)?(?:№|#)?\s*"
    r"(?=[A-Za-zА-Яа-яЁё0-9/-]*\d)([A-Za-zА-Яа-яЁё0-9][A-Za-zА-Яа-яЁё0-9/-]{0,24})",
    re.IGNORECASE,
)


@dataclass
class DocumentRecord:
    row_index: int
    doc_number: str
    norm_number: str
    doc_date: dt.date | None
    doc_type: str
    counterparty: str
    norm_counterparty: str
    inn: str
    amount: Decimal
    direction: str
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class BankRecord:
    row_index: int
    payment_number: str
    pay_date: dt.date | None
    counterparty: str
    norm_counterparty: str
    inn: str
    amount: Decimal
    direction: str
    purpose: str
    extracted_refs: list[str]
    raw: dict[str, Any] = field(default_factory=dict)


def csv_safe(value: Any) -> str:
    """Neutralize spreadsheet formula injection (=, +, -, @, tab, newline)."""
    text = "" if value is None else str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
        return "'" + text
    return text


def normalize_header(header: Any) -> str:
    return re.sub(r"\s+", " ", str(header or "").strip().casefold())


def normalize_inn(value: Any) -> str:
    digits = re.sub(r"\D", "", str(value or ""))
    return digits


def is_valid_inn(inn: str) -> bool:
    return len(inn) in (10, 12)


def normalize_counterparty(name: Any) -> str:
    text = str(name or "").casefold()
    text = re.sub(r'[«»"\'„“]', " ", text)
    text = re.sub(r"\b(ооо|ао|пао|зао|оао|ип|нко|фгуп|муп)\b", " ", text)
    text = re.sub(r"[^a-zа-яё0-9]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def normalize_doc_ref(value: Any) -> str:
    text = str(value or "").strip().casefold()
    text = text.replace("№", "")
    text = re.sub(r"^(упд|сч|счет|счёт|акт|инв|дог|торг-12|тн)\s*[-:]?\s*", "", text)
    text = re.sub(r"[\s]+", "", text)
    return text.lstrip("0") or text


def extract_doc_refs(purpose: str) -> list[str]:
    refs: list[str] = []
    for match in DOC_REF_RE.finditer(purpose or ""):
        token = normalize_doc_ref(match.group(1))
        if token and token not in refs and not re.fullmatch(r"\d{2}\.\d{2}\.\d{4}", token):
            refs.append(token)
    return refs


def parse_decimal(value: Any, default_zero: bool = False) -> Decimal:
    if value is None or (isinstance(value, str) and not value.strip()):
        if default_zero:
            return Decimal("0.00")
        raise ValueError("пустое числовое значение")
    if isinstance(value, (int, float, Decimal)):
        return Decimal(str(value)).quantize(QUANT, rounding=ROUND_HALF_UP)

    text = str(value).strip()
    negative = False
    if text.startswith("(") and text.endswith(")"):
        negative = True
        text = text[1:-1].strip()
    text = re.sub(r"(?:руб\.?|₽|р\.?)", "", text, flags=re.IGNORECASE)
    text = text.replace("\u00a0", "").replace("\u202f", "").replace(" ", "")
    if not text or text in ("-", "\u2014", "\u2013", "--"):
        if default_zero:
            return Decimal("0.00")
        raise ValueError(f"некорректная сумма: {value!r}")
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
    return dec.quantize(QUANT, rounding=ROUND_HALF_UP)


def parse_date(value: Any) -> dt.date | None:
    if value is None:
        return None
    if isinstance(value, dt.datetime):
        return value.date()
    if isinstance(value, dt.date):
        return value
    text = str(value).strip()
    if not text:
        return None
    for fmt in ("%d.%m.%Y", "%Y-%m-%d", "%d/%m/%Y", "%d.%m.%y", "%Y-%m-%d %H:%M:%S"):
        try:
            return dt.datetime.strptime(text[:19], fmt).date()
        except ValueError:
            continue
    return None


def parse_direction(value: Any, default: str = "incoming") -> str:
    text = str(value or "").strip().casefold()
    if not text:
        return default
    if any(k in text for k in ("расход", "списан", "дебет", "исход", "out", "debit", "поставщик")):
        return "outgoing"
    if any(k in text for k in ("приход", "поступ", "кредит", "вход", "in", "credit", "покупател")):
        return "incoming"
    return default


def read_table(path: Path) -> tuple[list[str], list[dict[str, Any]], str]:
    if not path.exists():
        raise FileNotFoundError(f"Файл не найден: {path}")
    suffix = path.suffix.casefold()
    if suffix in (".xlsx", ".xlsm"):
        if openpyxl is None:
            raise RuntimeError("Для чтения .xlsx требуется пакет openpyxl (установите: pip install openpyxl).")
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
                raise ValueError(f"Пустой файл XLSX: {path}")
            headers = [str(c).strip() if c is not None else f"col_{i}" for i, c in enumerate(header_row)]
            records: list[dict[str, Any]] = []
            for row in rows_iter:
                if row is None or all(v is None or str(v).strip() == "" for v in row):
                    continue
                rec = {headers[i]: (row[i] if i < len(row) else None) for i in range(len(headers))}
                records.append(rec)
            return headers, records, "xlsx"
        except (BadZipFile, InvalidFileException, KeyError, ET.ParseError, OSError) as exc:
            raise ValueError(f"Ошибка чтения XLSX-файла {path}: {exc}") from exc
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
        raise ValueError(f"Не удалось декодировать CSV/TSV файл {path} (проверены {', '.join(ENCODINGS)})")

    lines = [ln for ln in decoded_text.splitlines() if ln.strip()]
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
    return headers, records, f"{used_encoding} (sep={delimiter!r})"


def parse_override_map(spec: str | None) -> dict[str, str]:
    if not spec:
        return {}
    mapping: dict[str, str] = {}
    for pair in spec.split(","):
        if "=" not in pair:
            raise ValueError(f"Некорректный формат маппинга колонок: {pair!r}; ожидается field=ColumnName")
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
    for field_name, user_col in overrides.items():
        if user_col in headers:
            resolved[field_name] = user_col
        elif normalize_header(user_col) in norm_to_orig:
            resolved[field_name] = norm_to_orig[normalize_header(user_col)]
        else:
            raise ValueError(f"Указанная колонка {user_col!r} для поля {field_name!r} не найдена среди заголовков {headers}")

    used_headers = set(resolved.values())
    for field_name, candidates in aliases.items():
        if field_name in resolved:
            continue
        for cand in candidates:
            orig = norm_to_orig.get(normalize_header(cand))
            if orig and orig not in used_headers:
                resolved[field_name] = orig
                used_headers.add(orig)
                break
    return resolved


def load_documents(path: Path, col_overrides: dict[str, str] | None = None) -> tuple[list[DocumentRecord], list[dict[str, Any]], str]:
    headers, rows, fmt = read_table(path)
    cols = resolve_columns(headers, DOC_ALIASES, col_overrides)
    for req in ("doc_number", "amount"):
        if req not in cols:
            raise ValueError(f"В реестре документов не найдена обязательная колонка {req!r}. Заголовки: {headers}")
    if "counterparty" not in cols and "inn" not in cols:
        raise ValueError(f"В реестре документов должна быть колонка контрагента или ИНН. Заголовки: {headers}")

    docs: list[DocumentRecord] = []
    warnings: list[dict[str, Any]] = []
    for idx, row in enumerate(rows, start=2):
        doc_num = str(row.get(cols["doc_number"], "") or "").strip()
        if not doc_num:
            warnings.append({"source": "docs", "row": idx, "type": "missing_doc_number", "message": "Пустой номер документа"})
            continue
        try:
            amt = abs(parse_decimal(row.get(cols["amount"])))
        except ValueError as exc:
            warnings.append({"source": "docs", "row": idx, "type": "invalid_amount", "message": f"Документ {doc_num}: {exc}"})
            continue
        inn = normalize_inn(row.get(cols["inn"])) if "inn" in cols else ""
        if inn and not is_valid_inn(inn):
            warnings.append({"source": "docs", "row": idx, "type": "invalid_inn", "message": f"Документ {doc_num}: некорректный ИНН {inn!r}"})
        cp = str(row.get(cols["counterparty"], "") or "").strip() if "counterparty" in cols else ""
        doc_date = parse_date(row.get(cols["doc_date"])) if "doc_date" in cols else None
        doc_type = str(row.get(cols["doc_type"], "Документ") or "Документ").strip() if "doc_type" in cols else "Документ"
        direction = parse_direction(row.get(cols["direction"]), "incoming") if "direction" in cols else "incoming"
        docs.append(
            DocumentRecord(
                row_index=idx,
                doc_number=doc_num,
                norm_number=normalize_doc_ref(doc_num),
                doc_date=doc_date,
                doc_type=doc_type,
                counterparty=cp,
                norm_counterparty=normalize_counterparty(cp),
                inn=inn,
                amount=amt,
                direction=direction,
                raw=row,
            )
        )
    return docs, warnings, fmt


def load_bank(path: Path, col_overrides: dict[str, str] | None = None) -> tuple[list[BankRecord], list[dict[str, Any]], str]:
    headers, rows, fmt = read_table(path)
    cols = resolve_columns(headers, BANK_ALIASES, col_overrides)
    if "amount" not in cols and "credit" not in cols and "debit" not in cols:
        raise ValueError(f"В банковской выписке не найдена колонка суммы (сумма / кредит / дебет). Заголовки: {headers}")
    if "counterparty" not in cols and "inn" not in cols:
        raise ValueError(f"В банковской выписке должна быть колонка контрагента или ИНН. Заголовки: {headers}")

    payments: list[BankRecord] = []
    warnings: list[dict[str, Any]] = []
    for idx, row in enumerate(rows, start=2):
        pay_num = str(row.get(cols["payment_number"], "") or "").strip() if "payment_number" in cols else f"ROW-{idx}"
        direction = "incoming"
        raw_amt: Decimal | None = None
        try:
            if "amount" in cols and str(row.get(cols["amount"], "") or "").strip() != "":
                signed = parse_decimal(row.get(cols["amount"]))
                if "direction" in cols and str(row.get(cols["direction"], "") or "").strip():
                    direction = parse_direction(row.get(cols["direction"]), "incoming" if signed >= 0 else "outgoing")
                else:
                    direction = "outgoing" if signed < 0 else "incoming"
                raw_amt = abs(signed)
            else:
                credit_val = parse_decimal(row.get(cols["credit"]), default_zero=True) if "credit" in cols and str(row.get(cols["credit"], "") or "").strip() else Decimal("0.00")
                debit_val = parse_decimal(row.get(cols["debit"]), default_zero=True) if "debit" in cols and str(row.get(cols["debit"], "") or "").strip() else Decimal("0.00")
                if credit_val > 0 and debit_val == 0:
                    raw_amt = credit_val
                    direction = "incoming"
                elif debit_val > 0 and credit_val == 0:
                    raw_amt = debit_val
                    direction = "outgoing"
                elif credit_val > 0 or debit_val > 0:
                    raw_amt = credit_val if credit_val >= debit_val else debit_val
                    direction = "incoming" if credit_val >= debit_val else "outgoing"
                else:
                    raise ValueError("нулевые дебет и кредит")
        except ValueError as exc:
            warnings.append({"source": "bank", "row": idx, "type": "invalid_amount", "message": f"Платёж {pay_num}: {exc}"})
            continue

        inn = normalize_inn(row.get(cols["inn"])) if "inn" in cols else ""
        if inn and not is_valid_inn(inn):
            warnings.append({"source": "bank", "row": idx, "type": "invalid_inn", "message": f"Платёж {pay_num}: некорректный ИНН {inn!r}"})
        cp = str(row.get(cols["counterparty"], "") or "").strip() if "counterparty" in cols else ""
        purpose = str(row.get(cols["purpose"], "") or "").strip() if "purpose" in cols else ""
        pay_date = parse_date(row.get(cols["pay_date"])) if "pay_date" in cols else None
        payments.append(
            BankRecord(
                row_index=idx,
                payment_number=pay_num,
                pay_date=pay_date,
                counterparty=cp,
                norm_counterparty=normalize_counterparty(cp),
                inn=inn,
                amount=raw_amt,
                direction=direction,
                purpose=purpose,
                extracted_refs=extract_doc_refs(purpose),
                raw=row,
            )
        )
    return payments, warnings, fmt


def same_counterparty(doc: DocumentRecord, pay: BankRecord) -> bool:
    if doc.inn and pay.inn:
        return doc.inn == pay.inn
    if doc.norm_counterparty and pay.norm_counterparty:
        return doc.norm_counterparty == pay.norm_counterparty or (
            doc.norm_counterparty in pay.norm_counterparty or pay.norm_counterparty in doc.norm_counterparty
        )
    return False


def within_date_window(doc: DocumentRecord, pay: BankRecord, max_days: int) -> bool:
    if doc.doc_date is None or pay.pay_date is None:
        return True
    return abs((pay.pay_date - doc.doc_date).days) <= max_days


def find_duplicates(docs: list[DocumentRecord], payments: list[BankRecord]) -> list[dict[str, Any]]:
    anomalies: list[dict[str, Any]] = []
    doc_seen: dict[tuple[str, str, str, str], list[DocumentRecord]] = defaultdict(list)
    for d in docs:
        key = (d.norm_number, str(d.doc_date or ""), str(d.amount), d.inn or d.norm_counterparty)
        doc_seen[key].append(d)
    for group in doc_seen.values():
        if len(group) > 1:
            anomalies.append({
                "type": "duplicate_doc_suspect",
                "severity": "high",
                "rows": [g.row_index for g in group],
                "doc_number": group[0].doc_number,
                "counterparty": group[0].counterparty,
                "amount": str(group[0].amount),
                "message": f"Возможный дубль документа № {group[0].doc_number} на сумму {group[0].amount} ({len(group)} строк)",
            })

    pay_seen: dict[tuple[str, str, str, str], list[BankRecord]] = defaultdict(list)
    for p in payments:
        key = (p.inn or p.norm_counterparty, str(p.pay_date or ""), str(p.amount), p.direction)
        pay_seen[key].append(p)
    for group in pay_seen.values():
        if len(group) > 1:
            anomalies.append({
                "type": "duplicate_payment_suspect",
                "severity": "medium",
                "rows": [g.row_index for g in group],
                "payment_numbers": [g.payment_number for g in group],
                "counterparty": group[0].counterparty,
                "amount": str(group[0].amount),
                "message": f"Повторяющийся платёж {group[0].counterparty} на сумму {group[0].amount} от {group[0].pay_date or 'б/д'} ({len(group)} раз)",
            })
    return anomalies


def reconcile(
    docs: list[DocumentRecord],
    payments: list[BankRecord],
    *,
    tolerance: Decimal = Decimal("0.00"),
    max_days: int = 90,
    initial_warnings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    unmatched_doc_ids = {d.row_index for d in docs}
    unmatched_pay_ids = {p.row_index for p in payments}
    doc_by_id = {d.row_index: d for d in docs}
    pay_by_id = {p.row_index: p for p in payments}

    matched: list[dict[str, Any]] = []
    partial_or_overpaid: list[dict[str, Any]] = []

    def doc_ref_match(d: DocumentRecord, p: BankRecord) -> bool:
        return bool(d.norm_number and d.norm_number in p.extracted_refs)

    # Pass 1: Exact 1-to-1 with doc number reference + same counterparty + amount within tolerance
    for p in payments:
        if p.row_index not in unmatched_pay_ids:
            continue
        candidates = [
            doc_by_id[did]
            for did in sorted(unmatched_doc_ids)
            if doc_by_id[did].direction == p.direction
            and same_counterparty(doc_by_id[did], p)
            and doc_ref_match(doc_by_id[did], p)
            and abs(doc_by_id[did].amount - p.amount) <= tolerance
        ]
        if candidates:
            d = candidates[0]
            unmatched_doc_ids.remove(d.row_index)
            unmatched_pay_ids.remove(p.row_index)
            diff = (p.amount - d.amount).quantize(QUANT)
            matched.append({
                "match_type": "exact_ref_1to1",
                "doc_rows": [d.row_index],
                "payment_rows": [p.row_index],
                "doc_numbers": [d.doc_number],
                "payment_numbers": [p.payment_number],
                "counterparty": d.counterparty or p.counterparty,
                "inn": d.inn or p.inn,
                "docs_total": str(d.amount),
                "payments_total": str(p.amount),
                "delta": str(diff),
            })

    # Pass 2: 1-to-1 by counterparty + exact amount + date window (no explicit ref)
    for p in payments:
        if p.row_index not in unmatched_pay_ids:
            continue
        candidates = [
            doc_by_id[did]
            for did in sorted(unmatched_doc_ids)
            if doc_by_id[did].direction == p.direction
            and same_counterparty(doc_by_id[did], p)
            and abs(doc_by_id[did].amount - p.amount) <= tolerance
            and within_date_window(doc_by_id[did], p, max_days)
        ]
        if len(candidates) >= 1:
            candidates.sort(key=lambda d: abs((p.pay_date - d.doc_date).days) if (p.pay_date and d.doc_date) else 0)
            d = candidates[0]
            unmatched_doc_ids.remove(d.row_index)
            unmatched_pay_ids.remove(p.row_index)
            diff = (p.amount - d.amount).quantize(QUANT)
            matched.append({
                "match_type": "exact_amount_1to1",
                "doc_rows": [d.row_index],
                "payment_rows": [p.row_index],
                "doc_numbers": [d.doc_number],
                "payment_numbers": [p.payment_number],
                "counterparty": d.counterparty or p.counterparty,
                "inn": d.inn or p.inn,
                "docs_total": str(d.amount),
                "payments_total": str(p.amount),
                "delta": str(diff),
            })

    # Pass 3: Consolidated 1 bank payment -> N documents (same counterparty, up to 5 docs)
    for p in payments:
        if p.row_index not in unmatched_pay_ids:
            continue
        pool = [
            doc_by_id[did]
            for did in sorted(unmatched_doc_ids)
            if doc_by_id[did].direction == p.direction
            and same_counterparty(doc_by_id[did], p)
            and doc_by_id[did].amount < p.amount + tolerance
            and within_date_window(doc_by_id[did], p, max_days)
        ]
        if len(pool) < 2:
            continue
        # Prioritize referenced docs first, cap pool at 15 for deterministic bounded search
        pool.sort(key=lambda d: (0 if doc_ref_match(d, p) else 1, d.doc_date or dt.date.min, d.row_index))
        pool = pool[:15]
        found_combo: tuple[DocumentRecord, ...] | None = None
        for r in range(2, min(6, len(pool) + 1)):
            for combo in itertools.combinations(pool, r):
                total = sum((d.amount for d in combo), Decimal("0.00"))
                if abs(total - p.amount) <= tolerance:
                    found_combo = combo
                    break
            if found_combo:
                break
        if found_combo:
            for d in found_combo:
                unmatched_doc_ids.remove(d.row_index)
            unmatched_pay_ids.remove(p.row_index)
            docs_total = sum((d.amount for d in found_combo), Decimal("0.00")).quantize(QUANT)
            matched.append({
                "match_type": "consolidated_1toN",
                "doc_rows": [d.row_index for d in found_combo],
                "payment_rows": [p.row_index],
                "doc_numbers": [d.doc_number for d in found_combo],
                "payment_numbers": [p.payment_number],
                "counterparty": found_combo[0].counterparty or p.counterparty,
                "inn": found_combo[0].inn or p.inn,
                "docs_total": str(docs_total),
                "payments_total": str(p.amount),
                "delta": str((p.amount - docs_total).quantize(QUANT)),
            })

    # Pass 4: Split / Partial / Overpaid payments referencing a document (N payments -> 1 document)
    for did in sorted(list(unmatched_doc_ids)):
        d = doc_by_id[did]
        ref_pays = [
            pay_by_id[pid]
            for pid in sorted(unmatched_pay_ids)
            if pay_by_id[pid].direction == d.direction
            and same_counterparty(d, pay_by_id[pid])
            and doc_ref_match(d, pay_by_id[pid])
        ]
        # Fallback: single partial payment from same counterparty within date window when no ref
        if not ref_pays:
            cp_pays = [
                pay_by_id[pid]
                for pid in sorted(unmatched_pay_ids)
                if pay_by_id[pid].direction == d.direction
                and same_counterparty(d, pay_by_id[pid])
                and within_date_window(d, pay_by_id[pid], max_days)
            ]
            if len(cp_pays) == 1 and len([x for x in unmatched_doc_ids if same_counterparty(doc_by_id[x], cp_pays[0])]) == 1:
                ref_pays = cp_pays

        if not ref_pays:
            continue
        paid_total = sum((p.amount for p in ref_pays), Decimal("0.00")).quantize(QUANT)
        delta = (paid_total - d.amount).quantize(QUANT)
        unmatched_doc_ids.remove(d.row_index)
        for p in ref_pays:
            unmatched_pay_ids.remove(p.row_index)
        if abs(delta) <= tolerance:
            matched.append({
                "match_type": "split_Nto1",
                "doc_rows": [d.row_index],
                "payment_rows": [p.row_index for p in ref_pays],
                "doc_numbers": [d.doc_number],
                "payment_numbers": [p.payment_number for p in ref_pays],
                "counterparty": d.counterparty or ref_pays[0].counterparty,
                "inn": d.inn or ref_pays[0].inn,
                "docs_total": str(d.amount),
                "payments_total": str(paid_total),
                "delta": str(delta),
            })
        else:
            status = "overpaid" if delta > 0 else "partially_paid"
            partial_or_overpaid.append({
                "status": status,
                "doc_row": d.row_index,
                "doc_number": d.doc_number,
                "doc_date": d.doc_date.isoformat() if d.doc_date else None,
                "counterparty": d.counterparty,
                "inn": d.inn,
                "doc_amount": str(d.amount),
                "paid_amount": str(paid_total),
                "delta": str(delta),
                "payment_rows": [p.row_index for p in ref_pays],
                "payment_numbers": [p.payment_number for p in ref_pays],
            })

    unmatched_docs = [
        {
            "row": doc_by_id[did].row_index,
            "doc_number": doc_by_id[did].doc_number,
            "doc_date": doc_by_id[did].doc_date.isoformat() if doc_by_id[did].doc_date else None,
            "doc_type": doc_by_id[did].doc_type,
            "counterparty": doc_by_id[did].counterparty,
            "inn": doc_by_id[did].inn,
            "amount": str(doc_by_id[did].amount),
            "direction": doc_by_id[did].direction,
        }
        for did in sorted(unmatched_doc_ids)
    ]
    unmatched_payments = [
        {
            "row": pay_by_id[pid].row_index,
            "payment_number": pay_by_id[pid].payment_number,
            "pay_date": pay_by_id[pid].pay_date.isoformat() if pay_by_id[pid].pay_date else None,
            "counterparty": pay_by_id[pid].counterparty,
            "inn": pay_by_id[pid].inn,
            "amount": str(pay_by_id[pid].amount),
            "direction": pay_by_id[pid].direction,
            "purpose": pay_by_id[pid].purpose,
        }
        for pid in sorted(unmatched_pay_ids)
    ]

    anomalies = list(initial_warnings or []) + find_duplicates(docs, payments)

    docs_sum = sum((d.amount for d in docs), Decimal("0.00")).quantize(QUANT)
    payments_sum = sum((p.amount for p in payments), Decimal("0.00")).quantize(QUANT)
    unmatched_docs_sum = sum((Decimal(item["amount"]) for item in unmatched_docs), Decimal("0.00")).quantize(QUANT)
    unmatched_pays_sum = sum((Decimal(item["amount"]) for item in unmatched_payments), Decimal("0.00")).quantize(QUANT)

    discrepancy_count = len(partial_or_overpaid) + len(unmatched_docs) + len(unmatched_payments) + len(anomalies)
    return {
        "summary": {
            "total_docs": len(docs),
            "total_payments": len(payments),
            "docs_total_amount": str(docs_sum),
            "payments_total_amount": str(payments_sum),
            "matched_groups": len(matched),
            "partial_or_overpaid_count": len(partial_or_overpaid),
            "unmatched_docs_count": len(unmatched_docs),
            "unmatched_docs_amount": str(unmatched_docs_sum),
            "unmatched_payments_count": len(unmatched_payments),
            "unmatched_payments_amount": str(unmatched_pays_sum),
            "anomalies_count": len(anomalies),
            "has_discrepancies": discrepancy_count > 0,
        },
        "matched": matched,
        "partial_or_overpaid": partial_or_overpaid,
        "unmatched_docs": unmatched_docs,
        "unmatched_payments": unmatched_payments,
        "anomalies": anomalies,
    }


def render_markdown(report: dict[str, Any], docs_fmt: str, bank_fmt: str) -> str:
    s = report["summary"]
    lines = [
        "# Отчёт по сверке первичных документов и банковской выписки",
        "",
        f"- **Формат реестра документов:** `{docs_fmt}`",
        f"- **Формат выписки банка:** `{bank_fmt}`",
        "",
        "## Сводка",
        "",
        "| Показатель | Значение |",
        "|---|---:|",
        f"| Всего документов в реестре | {s['total_docs']} на сумму **{s['docs_total_amount']}** |",
        f"| Всего операций в выписке | {s['total_payments']} на сумму **{s['payments_total_amount']}** |",
        f"| Сведено полностью (групп) | {s['matched_groups']} |",
        f"| Частичная оплата / переплата | {s['partial_or_overpaid_count']} |",
        f"| Не закрыто документов | {s['unmatched_docs_count']} на сумму **{s['unmatched_docs_amount']}** |",
        f"| Неидентифицировано платежей | {s['unmatched_payments_count']} на сумму **{s['unmatched_payments_amount']}** |",
        f"| Аномалии и предупреждения | {s['anomalies_count']} |",
        "",
    ]

    if report["partial_or_overpaid"]:
        lines.extend([
            "## Частичная оплата и переплаты",
            "",
            "| Статус | Документ | Контрагент | Сумма док. | Оплачено | Разница | Платёж(и) |",
            "|---|---|---|---:|---:|---:|---|",
        ])
        for item in report["partial_or_overpaid"]:
            status_ru = "Переплата" if item["status"] == "overpaid" else "Частично оплачен"
            lines.append(
                f"| {status_ru} | {item['doc_number']} ({item['doc_date'] or 'б/д'}) | {item['counterparty']} | "
                f"{item['doc_amount']} | {item['paid_amount']} | {item['delta']} | {', '.join(item['payment_numbers'])} |"
            )
        lines.append("")

    if report["unmatched_docs"]:
        lines.extend([
            "## Неоплаченные / неподтверждённые документы",
            "",
            "| Строка | Документ | Дата | Контрагент | ИНН | Сумма |",
            "|---:|---|---|---|---|---:|",
        ])
        for d in report["unmatched_docs"]:
            lines.append(
                f"| {d['row']} | {d['doc_type']} {d['doc_number']} | {d['doc_date'] or 'б/д'} | "
                f"{d['counterparty']} | {d['inn'] or '-'} | {d['amount']} |"
            )
        lines.append("")

    if report["unmatched_payments"]:
        lines.extend([
            "## Неидентифицированные платежи в выписке",
            "",
            "| Строка | П/П | Дата | Контрагент | ИНН | Сумма | Назначение |",
            "|---:|---|---|---|---|---:|---|",
        ])
        for p in report["unmatched_payments"]:
            lines.append(
                f"| {p['row']} | {p['payment_number']} | {p['pay_date'] or 'б/д'} | "
                f"{p['counterparty']} | {p['inn'] or '-'} | {p['amount']} | {p['purpose']} |"
            )
        lines.append("")

    if report["anomalies"]:
        lines.extend(["## Аномалии и предупреждения", ""])
        for a in report["anomalies"]:
            lines.append(f"- **[{a.get('type')}]** {a.get('message')}")
        lines.append("")

    if report["matched"]:
        lines.extend([
            "## Успешно сведённые группы",
            "",
            "| Тип сверки | Документ(ы) | Платёж(и) | Контрагент | Документы | Оплата |",
            "|---|---|---|---|---:|---:|",
        ])
        for m in report["matched"]:
            lines.append(
                f"| {m['match_type']} | {', '.join(m['doc_numbers'])} | {', '.join(m['payment_numbers'])} | "
                f"{m['counterparty']} | {m['docs_total']} | {m['payments_total']} |"
            )
        lines.append("")

    return "\n".join(lines)


def build_flat_rows(report: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for m in report["matched"]:
        rows.append({
            "status": m["match_type"],
            "doc_numbers": ", ".join(m["doc_numbers"]),
            "payment_numbers": ", ".join(m["payment_numbers"]),
            "counterparty": m["counterparty"],
            "inn": m["inn"],
            "docs_amount": m["docs_total"],
            "paid_amount": m["payments_total"],
            "delta": m["delta"],
            "details": "Сведено",
        })
    for p in report["partial_or_overpaid"]:
        rows.append({
            "status": p["status"],
            "doc_numbers": p["doc_number"],
            "payment_numbers": ", ".join(p["payment_numbers"]),
            "counterparty": p["counterparty"],
            "inn": p["inn"],
            "docs_amount": p["doc_amount"],
            "paid_amount": p["paid_amount"],
            "delta": p["delta"],
            "details": f"Дата документа: {p['doc_date'] or 'б/д'}",
        })
    for d in report["unmatched_docs"]:
        rows.append({
            "status": "unmatched_doc",
            "doc_numbers": d["doc_number"],
            "payment_numbers": "",
            "counterparty": d["counterparty"],
            "inn": d["inn"],
            "docs_amount": d["amount"],
            "paid_amount": "0.00",
            "delta": f"-{d['amount']}",
            "details": f"Нет оплаты ({d['doc_type']}, {d['doc_date'] or 'б/д'})",
        })
    for p in report["unmatched_payments"]:
        rows.append({
            "status": "unmatched_payment",
            "doc_numbers": "",
            "payment_numbers": p["payment_number"],
            "counterparty": p["counterparty"],
            "inn": p["inn"],
            "docs_amount": "0.00",
            "paid_amount": p["amount"],
            "delta": p["amount"],
            "details": p["purpose"],
        })
    return rows


def write_outputs(report: dict[str, Any], out_dir: Path, docs_fmt: str, bank_fmt: str, write_xlsx: bool) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    json_path = out_dir / "reconciliation.json"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    written.append(json_path)

    md_path = out_dir / "reconciliation.md"
    md_path.write_text(render_markdown(report, docs_fmt, bank_fmt), encoding="utf-8")
    written.append(md_path)

    flat = build_flat_rows(report)
    fields = ["status", "doc_numbers", "payment_numbers", "counterparty", "inn", "docs_amount", "paid_amount", "delta", "details"]
    csv_path = out_dir / "reconciliation.csv"
    with csv_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields, delimiter=";")
        writer.writeheader()
        writer.writerows({k: csv_safe(v) for k, v in row.items()} for row in flat)
    written.append(csv_path)

    if write_xlsx:
        if openpyxl is None:
            raise RuntimeError("Для записи .xlsx требуется пакет openpyxl.")
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Сверка"
        ws.append(fields)
        for row in flat:
            ws.append([csv_safe(row[k]) for k in fields])
        xlsx_path = out_dir / "reconciliation.xlsx"
        wb.save(xlsx_path)
        written.append(xlsx_path)

    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--docs", type=Path, required=True, help="Реестр первичных документов (CSV/XLSX)")
    parser.add_argument("--bank", type=Path, required=True, help="Банковская выписка (CSV/XLSX)")
    parser.add_argument("--out-dir", type=Path, default=Path("reconcile_out"), help="Директория для отчётов")
    parser.add_argument("--tolerance", type=str, default="0.00", help="Допуск расхождения суммы в рублях")
    parser.add_argument("--max-days", type=int, default=90, help="Окно дат (дней) для сопоставления без номера")
    parser.add_argument("--docs-cols", type=str, help="Маппинг колонок документов: field=ColName,...")
    parser.add_argument("--bank-cols", type=str, help="Маппинг колонок выписки: field=ColName,...")
    parser.add_argument("--xlsx", action="store_true", help="Сохранить также reconciliation.xlsx")
    parser.add_argument("--strict", action="store_true", help="Вернуть код 2 при наличии расхождений или аномалий")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code in (0, None) else 1

    try:
        tol = abs(parse_decimal(args.tolerance))
        docs_map = parse_override_map(args.docs_cols)
        bank_map = parse_override_map(args.bank_cols)

        docs, doc_warnings, docs_fmt = load_documents(args.docs, docs_map)
        payments, bank_warnings, bank_fmt = load_bank(args.bank, bank_map)

        report = reconcile(
            docs,
            payments,
            tolerance=tol,
            max_days=args.max_days,
            initial_warnings=doc_warnings + bank_warnings,
        )
        report["metadata"] = {
            "docs_file": str(args.docs),
            "bank_file": str(args.bank),
            "docs_format": docs_fmt,
            "bank_format": bank_fmt,
            "tolerance": str(tol),
            "max_days": args.max_days,
        }
        written = write_outputs(report, args.out_dir, docs_fmt, bank_fmt, args.xlsx)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Reconciliation failed: {exc}", file=sys.stderr)
        return 1
    s = report["summary"]
    print(
        f"Docs: {s['total_docs']} ({s['docs_total_amount']}), "
        f"Payments: {s['total_payments']} ({s['payments_total_amount']}), "
        f"Matched: {s['matched_groups']}, Partial/Overpaid: {s['partial_or_overpaid_count']}, "
        f"UnmatchedDocs: {s['unmatched_docs_count']}, UnmatchedPayments: {s['unmatched_payments_count']}, "
        f"Anomalies: {s['anomalies_count']}. Output: {args.out_dir}"
    )
    _ = written
    if args.strict and s["has_discrepancies"]:
        return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Reconciliation failed: {exc}", file=sys.stderr)
        sys.exit(1)
