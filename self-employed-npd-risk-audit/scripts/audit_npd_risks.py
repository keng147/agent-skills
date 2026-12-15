#!/usr/bin/env python3
"""Deterministic tax and labor reclassification risk auditor for Russian self-employed (NPD) payouts.

Supports:
- CSV / XLSX payout registers (UTF-8-sig, UTF-8, CP1251, CP866); .xlsx via pure stdlib (zipfile + xml.etree)
- 1CClientBankExchange bank statements (kl_to_1c.txt, typically CP1251): only real self-employed /
  individual payouts are ingested (12-digit payee INN, NPD/SMZ purpose or 40817 account)
- Optional current/former employees CSV/XLSX for 422-FZ 2-year restriction check

Rules (strictly Decimal):
- NPD001 (critical): Payment to current employee or former employee dismissed < 2 calendar years before payment (422-FZ art. 6 p. 2 sub. 8, leap-year safe).
- NPD002 (critical > 2,400,000 RUB / high >= 2,100,000 RUB): Annual NPD income limit breach or proximity per calendar year.
- NPD003 (critical): Ministry of Labor Order No. 838n company-level macro risk per calendar quarter (> 35 contractors with avg monthly payout > 35,000 RUB and duration > 3 months).
- NPD004 (high): Individual disguised employment profile (>= 3 consecutive months with <= 3% amount spread and/or regular twice-monthly salary rhythm).
- NPD005 (critical): Labor-relation stop-phrases in payment purpose.
- NPD006 (high): Invalid 12-digit individual INN checksum (mod 11), missing NPD receipt number (when column exists), or duplicate receipt numbers across different payments.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from collections import defaultdict
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any

TOOL_NAME = "self-employed-npd-risk-audit"
TOOL_VERSION = "1.0.0"

TWO_PLACES = Decimal("0.01")
NPD_ANNUAL_LIMIT = Decimal("2400000.00")
NPD_ANNUAL_WARN = Decimal("2100000.00")
ORDER_838N_MIN_CONTRACTORS = 35
ORDER_838N_MIN_AVG_MONTHLY = Decimal("35000.00")
ORDER_838N_MIN_MONTHS = 3
FORMER_EMPLOYEE_YEARS = 2
PREAMBLE_HEADER_SCAN_ROWS = 25
FIXED_SPREAD_MAX_PCT = Decimal("3.00")
FIXED_MIN_CONSECUTIVE_MONTHS = 3
RHYTHM_MIN_MONTHS = 3

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}

ENCODINGS_TO_TRY = ("utf-8-sig", "utf-8", "cp1251", "cp866")

EMPTY_RECEIPT_MARKERS = {"", "-", "нет", "none", "null", "n/a", "na", "отсутствует", "б/н"}

STOP_PHRASE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("зарплата", re.compile(r"(?iu)\bзарплат[ауеыой]*\b")),
    ("заработная плата", re.compile(r"(?iu)\bзаработн\w*\s+плат\w*\b")),
    ("оклад", re.compile(r"(?iu)\bоклад[ауеом]*\b")),
    ("премия", re.compile(r"(?iu)\bпреми[яюией]\w*\b")),
    ("отпускные", re.compile(r"(?iu)\bотпускн\w*\b")),
    ("должность", re.compile(r"(?iu)\bдолжност\w*\b")),
    ("штат", re.compile(r"(?iu)\bштат(?:а|у|е|ом|н\w*)?\b(?!\s+режим\w*)")),
    ("за отработанный месяц", re.compile(r"(?iu)\bза\s+отработанн\w*\s+месяц\w*\b")),
    ("за смены", re.compile(r"(?iu)\bза\s+смен[уы]\b")),
]

RE_PLAIN_NUMBER = re.compile(r"^-?\d+(?:[.,]\d+)?$")
RE_TOTAL_ROW = re.compile(r"(?iu)^(итого|всего)\b")
RE_SCIENTIFIC_NOTATION = re.compile(r"^[+-]?\d+(?:[.,]\d+)?[eE][+-]?\d+$")
RE_FNS_TAX_PAYEE = re.compile(
    r"(?iu)(?:\bуфк\b|\bфнс\b|\bифнс\b|\bмифнс\b|казначейств|\bсфр\b|\bпфр\b|\bфсс\b|единый\s+налоговый\s+платеж|\bенп\b)"
)
RE_REGULAR_PAYROLL = re.compile(
    r"(?iu)(?:\bзаработн\w*\s+плат\w*|\bзарплатн\w*\s+(?:проект|реестр)\w*|реестр\w*\s+на\s+зачисление\s+(?:з/?п|зарплат)|больничн\w*\s+лист|пособи\w*\s+по\s+временной\s+нетрудоспособност|расчет\s+при\s+увольнении)"
)
RE_EXPLICIT_NPD = re.compile(
    r"(?iu)(?:\bнпд\b|\bсмз\b|самозанят\w*|422-?фз|мой\s+налог|\b40817\d{15}\b)"
)
RE_LEGAL_ENTITY_PREFIX = re.compile(
    r"""(?iu)(?:^\s*["'«„]*\s*(?:ооо|ао|пао|зао|нао|оао|фгуп|муп|гуп|гбу|фгбу|ано|нко|тсж|жск)\b|общество\s+с\s+ограниченной\s+ответственностью|(?:публичное\s+|закрытое\s+|открытое\s+|непубличное\s+)?акционерное\s+общество)"""
)
RE_VAT_BEARING_PURPOSE = re.compile(
    r"(?iu)(?:в\s*т\.?\s*ч\.?\s*ндс|включая\s+ндс|(?<!без\s)ндс)\s*(?:\(\s*)?(?:5|7|10|20|22)\s*%"
)
RE_ACCOUNTABLE_OR_CORP_CARD = re.compile(
    r"(?iu)(?:\bпод\s+отчет\w*|\bподотчет\w*|корпоративн\w*\s+карт\w*|внесение\s+наличных)"
)

PAYMENT_COLUMN_ALIASES: dict[str, set[str]] = {
    "inn": {
        "инн",
        "inn",
        "инн получателя",
        "получательинн",
        "инн исполнителя",
        "инн самозанятого",
        "инн физлица",
        "contractor_inn",
        "recipient_inn",
    },
    "fio": {
        "фио",
        "fio",
        "получатель",
        "исполнитель",
        "самозанятый",
        "контрагент",
        "ф.и.о.",
        "name",
        "contractor",
        "recipient",
        "full_name",
    },
    "payment_date": {
        "дата",
        "date",
        "дата выплаты",
        "дата платежа",
        "дата списания",
        "дата операции",
        "дата документа",
        "payment_date",
        "payout_date",
    },
    "amount": {
        "сумма",
        "amount",
        "сумма выплаты",
        "сумма платежа",
        "сумма руб",
        "сумма, руб",
        "сумма, руб.",
        "итого",
        "sum",
        "total",
    },
    "purpose": {
        "назначение",
        "purpose",
        "назначение платежа",
        "назначениеплатежа",
        "основание",
        "комментарий",
        "описание",
        "description",
        "payment_purpose",
    },
    "receipt": {
        "номер чека",
        "чек",
        "чек нпд",
        "номер чека нпд",
        "id чека",
        "receipt",
        "receipt_no",
        "receipt_number",
        "npd_receipt",
    },
}

EMPLOYEE_COLUMN_ALIASES: dict[str, set[str]] = {
    "inn": {
        "инн",
        "inn",
        "инн сотрудника",
        "employee_inn",
    },
    "dismissal_date": {
        "дата увольнения",
        "дата_увольнения",
        "увольнение",
        "уволен",
        "dismissal_date",
        "termination_date",
        "end_date",
    },
    "fio": {
        "фио",
        "fio",
        "сотрудник",
        "ф.и.о.",
        "name",
        "employee",
        "full_name",
    },
}


class AuditInputError(Exception):
    """Raised when input files cannot be read or parsed."""


@dataclass(frozen=True)
class PaymentRecord:
    row_number: int
    inn: str
    fio: str
    payment_date: date
    amount: Decimal
    purpose: str
    receipt: str


@dataclass(frozen=True)
class EmployeeRecord:
    inn: str
    dismissal_date: date | None
    fio: str


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    inn: str
    fio: str
    payment_date: str
    amount: Decimal
    title: str
    details: str
    recommendation: str
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "inn": self.inn,
            "fio": self.fio,
            "payment_date": self.payment_date,
            "amount": format_money(self.amount),
            "title": self.title,
            "details": self.details,
            "recommendation": self.recommendation,
            "evidence": self.evidence,
        }


def quantize_money(value: Decimal) -> Decimal:
    return value.quantize(TWO_PLACES, rounding=ROUND_HALF_UP)


def format_money(value: Decimal) -> str:
    return f"{quantize_money(value):.2f}"


def csv_safe(value: Any) -> str:
    """Prevent CSV formula injection (OWASP: leading =, +, -, @, tab, CR)."""
    text = "" if value is None else str(value)
    if not text:
        return ""
    stripped = text.lstrip(" ")
    if RE_PLAIN_NUMBER.fullmatch(stripped):
        # Valid (possibly negative) numbers are not formulas: keep them numeric
        return text
    if text[0] in ("=", "+", "-", "@", "\t", "\r") or (
        stripped and stripped[0] in ("=", "+", "-", "@", "\t", "\r")
    ):
        return "'" + text
    return text


def normalize_header(raw: Any) -> str:
    text = "" if raw is None else str(raw)
    text = text.replace("\ufeff", "").strip().lower()
    text = re.sub(r"\s+", " ", text)
    return text


def _recover_regional_leading_zero(digits: str) -> str:
    """Restore leading '0' on 11-digit numeric regional INNs (01..09) when mod 11 checksum matches."""
    if len(digits) == 11 and digits[0] in "123456789":
        candidate = "0" + digits
        ok, _ = validate_individual_inn_12(candidate)
        if ok:
            return candidate
    return digits


def normalize_inn(raw: Any) -> str:
    if raw is None:
        return ""
    if isinstance(raw, bool):
        return ""
    if isinstance(raw, int):
        return _recover_regional_leading_zero(str(raw))
    if isinstance(raw, float):
        if raw.is_integer():
            return _recover_regional_leading_zero(str(int(raw)))
        return str(raw).strip()
    text = str(raw).strip()
    if not text:
        return ""
    if "/" in text:
        text = text.split("/", 1)[0].strip()
    if not text:
        return ""
    if RE_SCIENTIFIC_NOTATION.fullmatch(text):
        mantissa = text.split("e")[0].split("E")[0].replace(",", ".").lstrip("+-")
        sig_digits = re.sub(r"\D", "", mantissa)
        if len(sig_digits) >= 11:
            try:
                dec = Decimal(text.replace(",", "."))
                if dec == dec.to_integral_value():
                    digits = str(int(dec))
                    return _recover_regional_leading_zero(digits)
            except InvalidOperation:
                pass
        # Keep lossy scientific notation intact so validate_individual_inn_12 flags it explicitly
        return text
    if re.fullmatch(r"\d+\.0+", text):
        text = text.split(".", 1)[0]
    digits = re.sub(r"[\s\-]", "", text)
    if digits.isdigit():
        return _recover_regional_leading_zero(digits)
    return digits


def validate_individual_inn_12(inn: str) -> tuple[bool, str]:
    """Validate 12-digit Russian individual INN using FNS mod 11 checksum."""
    if not inn:
        return False, "ИНН не указан"
    if RE_SCIENTIFIC_NOTATION.fullmatch(inn.strip()):
        return False, "ИНН поврежден экспоненциальной записью Excel (scientific notation)"
    if not re.fullmatch(r"\d{12}", inn):
        return False, f"ожидается 12 цифр для физлица, получено: {len(inn)} симв."
    if inn == "000000000000":
        return False, "нулевой ИНН недопустим"
    digits = [int(ch) for ch in inn]
    w11 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    w12 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    c11 = (sum(d * w for d, w in zip(digits[:10], w11)) % 11) % 10
    c12 = (sum(d * w for d, w in zip(digits[:11], w12)) % 11) % 10
    if digits[10] != c11 or digits[11] != c12:
        return False, f"неверная контрольная сумма mod 11 (ожидалось {c11}{c12}, получено {digits[10]}{digits[11]})"
    return True, "ok"


def add_calendar_years(d: date, years: int) -> date:
    """Add exact calendar years (leap-year safe, Art. 192 GK RF)."""
    target_year = d.year + years
    try:
        return d.replace(year=target_year)
    except ValueError:
        return date(target_year, 2, 28)


def parse_decimal_amount(raw: Any, context: str = "") -> Decimal:
    if isinstance(raw, Decimal):
        return quantize_money(raw)
    if isinstance(raw, (int, float)):
        return quantize_money(Decimal(str(raw)))
    text = "" if raw is None else str(raw).strip()
    if not text:
        raise AuditInputError(f"Пустая сумма ({context})")
    cleaned = text.replace("\u00a0", "").replace(" ", "")
    cleaned = re.sub(r"(?iu)(руб\.?|р\.?|₽)$", "", cleaned)
    if "," in cleaned and "." in cleaned:
        if cleaned.rfind(",") > cleaned.rfind("."):
            cleaned = cleaned.replace(".", "").replace(",", ".")
        else:
            cleaned = cleaned.replace(",", "")
    elif "," in cleaned:
        cleaned = cleaned.replace(",", ".")
    try:
        val = Decimal(cleaned)
    except InvalidOperation as exc:
        raise AuditInputError(f"Некорректная сумма {raw!r} ({context})") from exc
    return quantize_money(val)


def parse_date_value(raw: Any, context: str = "") -> date:
    if isinstance(raw, datetime):
        return raw.date()
    if isinstance(raw, date):
        return raw
    text = "" if raw is None else str(raw).strip()
    if not text:
        raise AuditInputError(f"Пустая дата ({context})")
    for fmt in ("%Y-%m-%d", "%d.%m.%Y", "%d/%m/%Y", "%Y.%m.%d", "%d-%m-%Y"):
        try:
            return datetime.strptime(text, fmt).date()
        except ValueError:
            continue
    try:
        return date.fromisoformat(text[:10])
    except ValueError as exc:
        raise AuditInputError(f"Некорректная дата {raw!r} ({context})") from exc


def read_text_auto_encoding(path: Path) -> tuple[str, str]:
    raw_bytes = path.read_bytes()
    head = raw_bytes[:2048]
    if b"1CClientBankExchange" in head and not raw_bytes.startswith(b"\xef\xbb\xbf"):
        if re.search(rb"(?i)=dos\b", head):
            try:
                decoded_dos = raw_bytes.decode("cp866")
                if "кодировка=dos" in decoded_dos[:2048].lower():
                    return decoded_dos, "cp866"
            except UnicodeDecodeError:
                pass
    for enc in ENCODINGS_TO_TRY:
        try:
            text = raw_bytes.decode(enc)
            return text, enc
        except UnicodeDecodeError:
            continue
    raise AuditInputError(f"Не удалось определить кодировку файла: {path}")


def detect_csv_delimiter(sample: str) -> str:
    first_lines = [line for line in sample.splitlines()[:10] if line.strip()]
    probe = "\n".join(first_lines)
    counts = {sep: probe.count(sep) for sep in (";", ",", "\t")}
    best = max(counts.items(), key=lambda item: item[1])
    return best[0] if best[1] > 0 else ";"


def is_1c_client_bank_exchange(path: Path, text: str) -> bool:
    head = text[:2000]
    if "1CClientBankExchange" in head:
        return True
    if "СекцияДокумент=" in text and "КонецДокумента" in text:
        return True
    return False


def _is_fns_tax_doc(doc_fields: dict[str, str], fio: str, purpose: str) -> bool:
    kbk = doc_fields.get("ПоказательКБК", "").strip()
    if kbk and kbk != "0":
        return True
    status = doc_fields.get("СтатусСоставителя", "").strip()
    if status and status != "0":
        return True
    acct = (
        doc_fields.get("ПолучательСчет", "").strip()
        or doc_fields.get("ПолучательРасчСчет", "").strip()
    )
    if acct.startswith("03100"):
        return True
    if RE_FNS_TAX_PAYEE.search(fio):
        return True
    if RE_FNS_TAX_PAYEE.search(purpose) and not re.fullmatch(r"\d{12}", normalize_inn(doc_fields.get("ПолучательИНН", ""))):
        return True
    return False


def _is_npd_or_individual_payout(doc_fields: dict[str, str], inn: str, fio: str, purpose: str) -> bool:
    if _is_fns_tax_doc(doc_fields, fio, purpose):
        return False
    if RE_REGULAR_PAYROLL.search(purpose):
        return False
    if RE_ACCOUNTABLE_OR_CORP_CARD.search(purpose):
        return False
    # Exclude self-transfers (IP moving own funds between accounts)
    payer_inn = normalize_inn(doc_fields.get("ПлательщикИНН", ""))
    if payer_inn and inn and payer_inn == inn:
        return False
    # Exclude VAT-bearing B2B IP supplier payments (while keeping "Без НДС" in scope)
    if RE_VAT_BEARING_PURPOSE.search(purpose):
        return False
    # Never ingest 10-digit legal entity (OOO/AO/PAO) suppliers
    if re.fullmatch(r"\d{10}", inn):
        return False
    if RE_LEGAL_ENTITY_PREFIX.search(fio):
        return False
    if re.fullmatch(r"\d{12}", inn):
        return True
    acct = (
        doc_fields.get("ПолучательСчет", "").strip()
        or doc_fields.get("ПолучательРасчСчет", "").strip()
    )
    if acct.startswith("40817") or RE_EXPLICIT_NPD.search(purpose):
        return True
    return False


def parse_1c_client_bank_exchange(text: str) -> tuple[list[PaymentRecord], bool]:
    """Parse 1CClientBankExchange (kl_to_1c.txt) outgoing self-employed/individual payouts."""
    records: list[PaymentRecord] = []
    has_receipt_field = False
    in_doc = False
    doc_type = ""
    doc_fields: dict[str, str] = {}
    doc_start_line = 0

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("СекцияДокумент="):
            in_doc = True
            doc_type = line.split("=", 1)[1].strip()
            doc_fields = {}
            doc_start_line = line_no
            continue
        if line == "КонецДокумента":
            if in_doc:
                norm_type = doc_type.lower().replace("ё", "е")
                if "платежное поручение" in norm_type or "платежный ордер" in norm_type:
                    # Skip purely incoming payments if ДатаПоступило is set and ДатаСписано is empty
                    date_out = doc_fields.get("ДатаСписано", "").strip()
                    date_in = doc_fields.get("ДатаПоступило", "").strip()
                    if date_in and not date_out:
                        in_doc = False
                        continue
                    date_raw = date_out or doc_fields.get("Дата", "").strip()
                    amount_raw = doc_fields.get("Сумма", "").strip()
                    inn_raw = doc_fields.get("ПолучательИНН", "").strip()
                    inn_norm = normalize_inn(inn_raw)
                    fio_raw = (
                        doc_fields.get("Получатель", "").strip()
                        or doc_fields.get("Получатель1", "").strip()
                    )
                    purpose_parts = [doc_fields.get("НазначениеПлатежа", "").strip()]
                    for idx_p in range(1, 7):
                        part = doc_fields.get(f"НазначениеПлатежа{idx_p}", "").strip()
                        if part:
                            purpose_parts.append(part)
                    purpose_raw = " ".join(p for p in purpose_parts if p).strip()
                    receipt_raw = doc_fields.get("НомерЧека", "").strip()
                    if not _is_npd_or_individual_payout(doc_fields, inn_norm, fio_raw, purpose_raw):
                        in_doc = False
                        doc_type = ""
                        doc_fields = {}
                        continue
                    if "НомерЧека" in doc_fields:
                        has_receipt_field = True
                    if not date_raw or not amount_raw:
                        raise AuditInputError(
                            f"В секции {doc_type} (строка {doc_start_line}) отсутствует ДатаСписано/Дата или Сумма"
                        )
                    records.append(
                        PaymentRecord(
                            row_number=doc_start_line,
                            inn=inn_norm,
                            fio=fio_raw or f"ИНН {inn_norm}",
                            payment_date=parse_date_value(date_raw, f"строка {doc_start_line}"),
                            amount=parse_decimal_amount(amount_raw, f"строка {doc_start_line}"),
                            purpose=purpose_raw,
                            receipt=receipt_raw,
                        )
                    )
            in_doc = False
            doc_type = ""
            doc_fields = {}
            continue
        if in_doc and "=" in line:
            key, val = line.split("=", 1)
            doc_fields[key.strip()] = val.strip()

    if not records:
        raise AuditInputError(
            "В файле 1CClientBankExchange не найдено ни одного исходящего платежа физлицам/самозанятым."
        )
    return records, has_receipt_field


def map_columns(headers: list[Any], aliases: dict[str, set[str]]) -> dict[str, int]:
    mapping: dict[str, int] = {}
    norm_headers = [normalize_header(h) for h in headers]
    for canonical, variants in aliases.items():
        for idx, h in enumerate(norm_headers):
            if h in variants:
                mapping[canonical] = idx
                break
    return mapping


def _col_letters_to_index(letters: str) -> int:
    idx = 0
    for ch in letters:
        if "A" <= ch <= "Z":
            idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx - 1


def _excel_serial_to_date(serial: float) -> date:
    # Excel 1900 date system (with 1900 leap year bug offset -> 1899-12-30)
    return date(1899, 12, 30) + timedelta(days=int(serial))


def _load_xlsx_date_style_indices(zf: zipfile.ZipFile) -> set[int]:
    date_styles: set[int] = set()
    if "xl/styles.xml" not in zf.namelist():
        return date_styles
    try:
        root = ET.fromstring(zf.read("xl/styles.xml"))
    except ET.ParseError:
        return date_styles
    ns = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
    custom_date_fmts: set[int] = set()
    for nf in root.findall(".//m:numFmts/m:numFmt", ns):
        fmt_id = nf.attrib.get("numFmtId", "")
        code = nf.attrib.get("formatCode", "").lower()
        cleaned = re.sub(r'"[^"]*"', "", code)
        if fmt_id.isdigit() and any(tok in cleaned for tok in ("dd", "mm", "yy", "yyyy")):
            custom_date_fmts.add(int(fmt_id))
    builtin_date_fmts = set(range(14, 23)) | {45, 46, 47}
    xfs = root.find("m:cellXfs", ns)
    if xfs is not None:
        for idx, xf in enumerate(xfs.findall("m:xf", ns)):
            nf_id = xf.attrib.get("numFmtId", "")
            if nf_id.isdigit() and int(nf_id) in (builtin_date_fmts | custom_date_fmts):
                date_styles.add(idx)
    return date_styles


def _find_first_sheet_path(zf: zipfile.ZipFile) -> str:
    names = set(zf.namelist())
    if "xl/workbook.xml" in names and "xl/_rels/workbook.xml.rels" in names:
        try:
            wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
            rels_root = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
            rel_map: dict[str, str] = {}
            for rel in rels_root:
                rid = rel.attrib.get("Id")
                target = rel.attrib.get("Target")
                if rid and target:
                    rel_map[rid] = target
            for elem in wb_root.iter():
                if elem.tag.endswith("}sheet") or elem.tag == "sheet":
                    rid = next(
                        (v for k, v in elem.attrib.items() if k.endswith("}id") or k in ("id", "r:id")),
                        None,
                    )
                    if rid and rid in rel_map:
                        target = rel_map[rid].lstrip("/")
                        if not target.startswith("xl/"):
                            target = "xl/" + target
                        if target in names:
                            return target
        except ET.ParseError:
            pass
    for candidate in sorted(names):
        if candidate.startswith("xl/worksheets/sheet") and candidate.endswith(".xml"):
            return candidate
    raise AuditInputError("В файле .xlsx не найден ни один лист (xl/worksheets/sheet*.xml).")


def _extract_xlsx_text(elem: ET.Element) -> str:
    """Extract text from <si> or inlineStr cell, skipping <rPh> phonetic runs."""
    parts: list[str] = []

    def _walk(node: ET.Element) -> None:
        tag = node.tag.rsplit("}", 1)[-1] if "}" in node.tag else node.tag
        if tag == "rPh":
            return
        if tag == "t" and node.text:
            parts.append(node.text)
        for child in node:
            _walk(child)

    _walk(elem)
    return "".join(parts)


def read_xlsx_rows_stdlib(path: Path) -> list[list[Any]]:
    """Pure-stdlib .xlsx reader using zipfile + xml.etree.ElementTree (no openpyxl)."""
    try:
        zf_ctx = zipfile.ZipFile(path, "r")
    except (zipfile.BadZipFile, OSError) as exc:
        raise AuditInputError(f"Не удалось открыть .xlsx файл {path.name}: {exc}") from exc

    with zf_ctx as zf:
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in zf.namelist():
            try:
                ss_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
                for si in ss_root:
                    if si.tag.endswith("}si") or si.tag == "si":
                        shared_strings.append(_extract_xlsx_text(si))
            except ET.ParseError as exc:
                raise AuditInputError(f"Ошибка чтения sharedStrings.xml в {path.name}: {exc}") from exc

        date_styles = _load_xlsx_date_style_indices(zf)
        sheet_path = _find_first_sheet_path(zf)
        try:
            sheet_root = ET.fromstring(zf.read(sheet_path))
        except ET.ParseError as exc:
            raise AuditInputError(f"Ошибка чтения листа {sheet_path} в {path.name}: {exc}") from exc

        rows: list[list[Any]] = []
        for row_el in sheet_root.iter():
            if not (row_el.tag.endswith("}row") or row_el.tag == "row"):
                continue
            row_vals: list[Any] = []
            for cell_el in row_el:
                if not (cell_el.tag.endswith("}c") or cell_el.tag == "c"):
                    continue
                ref = cell_el.attrib.get("r", "")
                m_col = re.match(r"([A-Z]+)", ref)
                if m_col:
                    col_idx = _col_letters_to_index(m_col.group(1))
                    while len(row_vals) < col_idx:
                        row_vals.append("")
                cell_type = cell_el.attrib.get("t", "")
                style_attr = cell_el.attrib.get("s", "")
                style_idx = int(style_attr) if style_attr.isdigit() else -1

                val: Any = ""
                if cell_type == "inlineStr":
                    val = _extract_xlsx_text(cell_el)
                else:
                    v_el = next(
                        (ch for ch in cell_el if ch.tag.endswith("}v") or ch.tag == "v"),
                        None,
                    )
                    raw_v = "" if (v_el is None or v_el.text is None) else v_el.text
                    if cell_type == "s" and raw_v.isdigit():
                        s_idx = int(raw_v)
                        val = shared_strings[s_idx] if s_idx < len(shared_strings) else ""
                    elif cell_type == "b":
                        val = raw_v == "1"
                    elif cell_type in ("str", "e"):
                        val = raw_v
                    elif raw_v != "":
                        if style_idx in date_styles:
                            try:
                                val = _excel_serial_to_date(float(raw_v))
                            except ValueError:
                                val = raw_v
                        else:
                            val = raw_v
                row_vals.append(val)
            if any(str(v or "").strip() for v in row_vals):
                rows.append(row_vals)
        return rows


def read_tabular_rows(path: Path) -> tuple[list[list[Any]], str]:
    suffix = path.suffix.lower()
    if suffix == ".xlsx":
        return read_xlsx_rows_stdlib(path), "xlsx"

    text, _enc = read_text_auto_encoding(path)
    delimiter = detect_csv_delimiter(text)
    reader = csv.reader(text.splitlines(), delimiter=delimiter)
    rows = [row for row in reader if any(str(cell).strip() for cell in row)]
    return rows, "csv"


def _find_header_row(
    rows: list[list[Any]],
    aliases: dict[str, set[str]],
    required: tuple[str, ...],
    max_scan: int = PREAMBLE_HEADER_SCAN_ROWS,
) -> tuple[int, dict[str, int]]:
    limit = min(len(rows), max_scan)
    for idx in range(limit):
        col_map = map_columns(rows[idx], aliases)
        if all(k in col_map for k in required):
            return idx, col_map
    return 0, map_columns(rows[0], aliases)


def _is_total_summary_row(row: list[Any], inn_val: Any, fio_val: Any) -> bool:
    for candidate in (inn_val, fio_val):
        text = "" if candidate is None else str(candidate).strip()
        if text and RE_TOTAL_ROW.match(text):
            return True
    for cell in row:
        text = "" if cell is None else str(cell).strip()
        if text:
            if RE_TOTAL_ROW.match(text):
                return True
            break
    return False


def load_payments(path: Path) -> tuple[list[PaymentRecord], bool, str]:
    if not path.exists():
        raise AuditInputError(f"Файл выплат не найден: {path}")

    suffix = path.suffix.lower()
    if suffix != ".xlsx":
        text, _enc = read_text_auto_encoding(path)
        if is_1c_client_bank_exchange(path, text):
            records, has_receipt = parse_1c_client_bank_exchange(text)
            return records, has_receipt, "1c_client_bank_exchange"

    rows, fmt = read_tabular_rows(path)
    if len(rows) < 2:
        raise AuditInputError(f"Файл выплат пуст или содержит только заголовок: {path}")

    required = ("inn", "payment_date", "amount")
    header_idx, col_map = _find_header_row(rows, PAYMENT_COLUMN_ALIASES, required)
    missing = [k for k in required if k not in col_map]
    if missing:
        raise AuditInputError(
            f"Не найдены обязательные колонки в {path.name}: {', '.join(missing)}"
        )

    has_receipt_col = "receipt" in col_map
    records: list[PaymentRecord] = []
    for row_idx, row in enumerate(rows[header_idx + 1 :], start=header_idx + 2):
        def cell(key: str) -> Any:
            idx = col_map.get(key)
            if idx is None or idx >= len(row):
                return ""
            return row[idx]

        if not any(str(v or "").strip() for v in row):
            continue

        raw_inn = cell("inn")
        raw_fio = cell("fio")
        if _is_total_summary_row(row, raw_inn, raw_fio):
            continue

        inn = normalize_inn(raw_inn)
        fio = str(raw_fio or "").strip() or (f"ИНН {inn}" if inn else f"Строка {row_idx}")
        pdate = parse_date_value(cell("payment_date"), f"строка {row_idx}")
        amount = parse_decimal_amount(cell("amount"), f"строка {row_idx}")
        purpose = str(cell("purpose") or "").strip()
        receipt = str(cell("receipt") or "").strip()

        records.append(
            PaymentRecord(
                row_number=row_idx,
                inn=inn,
                fio=fio,
                payment_date=pdate,
                amount=amount,
                purpose=purpose,
                receipt=receipt,
            )
        )

    if not records:
        raise AuditInputError(f"Не найдено ни одной строки выплат в {path}")
    return records, has_receipt_col, fmt


def load_former_employees(path: Path | None) -> dict[str, EmployeeRecord]:
    if path is None:
        return {}
    if not path.exists():
        raise AuditInputError(f"Файл текущих/бывших сотрудников не найден: {path}")

    rows, _fmt = read_tabular_rows(path)
    if len(rows) < 2:
        return {}

    header_idx, col_map = _find_header_row(rows, EMPLOYEE_COLUMN_ALIASES, ("inn",))
    if "inn" not in col_map:
        raise AuditInputError(f"В файле сотрудников {path.name} отсутствует обязательная колонка ИНН")

    employees: dict[str, EmployeeRecord] = {}
    for row_idx, row in enumerate(rows[header_idx + 1 :], start=header_idx + 2):
        if not any(str(v or "").strip() for v in row):
            continue
        inn_idx = col_map["inn"]
        raw_inn = row[inn_idx] if inn_idx < len(row) else ""
        raw_fio = row[col_map["fio"]] if ("fio" in col_map and col_map["fio"] < len(row)) else ""
        if _is_total_summary_row(row, raw_inn, raw_fio):
            continue
        inn = normalize_inn(raw_inn)
        if not inn:
            continue
        dismissal_raw = ""
        if "dismissal_date" in col_map and col_map["dismissal_date"] < len(row):
            dismissal_raw = row[col_map["dismissal_date"]]
        dismissal_str = "" if dismissal_raw is None else str(dismissal_raw).strip()
        dismissal_date = (
            None
            if not dismissal_str or dismissal_str.lower() in ("-", "нет", "none", "действующий", "работает")
            else parse_date_value(dismissal_raw, f"сотрудники строка {row_idx}")
        )
        fio = str(raw_fio or "").strip()

        # If duplicate INN in employee list, prefer active (None) or latest dismissal date
        existing = employees.get(inn)
        if existing is None:
            employees[inn] = EmployeeRecord(inn=inn, dismissal_date=dismissal_date, fio=fio)
        elif existing.dismissal_date is not None:
            if dismissal_date is None or dismissal_date > existing.dismissal_date:
                employees[inn] = EmployeeRecord(inn=inn, dismissal_date=dismissal_date, fio=fio or existing.fio)
    return employees


def month_index(ym: tuple[int, int]) -> int:
    return ym[0] * 12 + (ym[1] - 1)


def find_consecutive_fixed_run(monthly_totals: dict[tuple[int, int], Decimal]) -> tuple[list[tuple[int, int]], Decimal] | None:
    """Return longest run of >= 3 consecutive calendar months with monthly total spread <= 3%."""
    months = sorted(monthly_totals.keys())
    if len(months) < FIXED_MIN_CONSECUTIVE_MONTHS:
        return None

    # Split into contiguous month runs first
    contiguous_runs: list[list[tuple[int, int]]] = []
    cur_run: list[tuple[int, int]] = [months[0]]
    for ym in months[1:]:
        if month_index(ym) == month_index(cur_run[-1]) + 1:
            cur_run.append(ym)
        else:
            contiguous_runs.append(cur_run)
            cur_run = [ym]
    contiguous_runs.append(cur_run)

    best_run: list[tuple[int, int]] | None = None
    best_spread: Decimal = Decimal("999.99")

    for run in contiguous_runs:
        n = len(run)
        if n < FIXED_MIN_CONSECUTIVE_MONTHS:
            continue
        for i in range(n):
            for j in range(i + FIXED_MIN_CONSECUTIVE_MONTHS, n + 1):
                window = run[i:j]
                amounts = [monthly_totals[m] for m in window]
                max_a = max(amounts)
                min_a = min(amounts)
                if max_a <= Decimal("0.00"):
                    continue
                spread_pct = ((max_a - min_a) * Decimal("100") / max_a).quantize(
                    TWO_PLACES, rounding=ROUND_HALF_UP
                )
                if spread_pct <= FIXED_SPREAD_MAX_PCT:
                    if best_run is None or len(window) > len(best_run) or (
                        len(window) == len(best_run) and spread_pct < best_spread
                    ):
                        best_run = window
                        best_spread = spread_pct
    if best_run is None:
        return None
    return best_run, best_spread


def find_twice_monthly_salary_rhythm(payments: list[PaymentRecord]) -> list[tuple[int, int]]:
    """Detect months with salary-like 2x/month payout rhythm (distinct dates, 1st half + 2nd half or >=10 days apart)."""
    by_month: dict[tuple[int, int], list[date]] = defaultdict(list)
    for p in payments:
        by_month[(p.payment_date.year, p.payment_date.month)].append(p.payment_date)

    rhythm_months: list[tuple[int, int]] = []
    for ym, dates in sorted(by_month.items()):
        distinct_days = sorted({d.day for d in dates})
        if len(distinct_days) == 2:
            d1, d2 = distinct_days
            if (d1 <= 15 and d2 >= 16) or (d2 - d1 >= 10):
                rhythm_months.append(ym)
    return rhythm_months


def audit_payments(
    payments: list[PaymentRecord],
    former_employees: dict[str, EmployeeRecord],
    has_receipt_col: bool,
    audit_date: date,
    input_file: str,
    input_format: str,
) -> dict[str, Any]:
    findings: list[Finding] = []

    by_inn: dict[str, list[PaymentRecord]] = defaultdict(list)
    for p in payments:
        key = p.inn if p.inn else f"NO_INN_ROW_{p.row_number}"
        by_inn[key].append(p)

    # Track receipt duplicates across different payment rows
    receipt_rows: dict[str, list[PaymentRecord]] = defaultdict(list)
    for p in payments:
        norm_rcpt = p.receipt.strip()
        if norm_rcpt.lower() not in EMPTY_RECEIPT_MARKERS:
            receipt_rows[norm_rcpt].append(p)

    # Per-contractor stats and rules
    contractors_summary: list[dict[str, Any]] = []
    order_838n_by_quarter: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for key, plist in sorted(by_inn.items()):
        plist_sorted = sorted(plist, key=lambda x: (x.payment_date, x.row_number))
        inn = plist_sorted[0].inn
        fio = plist_sorted[0].fio
        total_amount = quantize_money(sum((p.amount for p in plist_sorted), Decimal("0.00")))

        monthly_totals: dict[tuple[int, int], Decimal] = defaultdict(lambda: Decimal("0.00"))
        annual_totals: dict[int, Decimal] = defaultdict(lambda: Decimal("0.00"))
        quarterly_months: dict[tuple[int, int], set[tuple[int, int]]] = defaultdict(set)
        quarterly_totals: dict[tuple[int, int], Decimal] = defaultdict(lambda: Decimal("0.00"))
        for p in plist_sorted:
            ym = (p.payment_date.year, p.payment_date.month)
            yq = (p.payment_date.year, (p.payment_date.month - 1) // 3 + 1)
            monthly_totals[ym] = quantize_money(monthly_totals[ym] + p.amount)
            annual_totals[p.payment_date.year] = quantize_money(annual_totals[p.payment_date.year] + p.amount)
            quarterly_months[yq].add(ym)
            quarterly_totals[yq] = quantize_money(quarterly_totals[yq] + p.amount)

        active_months = len(monthly_totals)
        avg_monthly = (
            quantize_money(total_amount / Decimal(active_months))
            if active_months > 0
            else Decimal("0.00")
        )
        qualifies_838n_any_quarter = False
        if inn:
            all_months_sorted = sorted(monthly_totals.keys())
            for yq, q_months in sorted(quarterly_months.items()):
                q_end_month = yq[1] * 3
                cum_active_months = sum(
                    1 for (yy, mm) in all_months_sorted if (yy, mm) <= (yq[0], q_end_month)
                )
                q_avg_monthly = quantize_money(quarterly_totals[yq] / Decimal(len(q_months)))
                if (
                    cum_active_months > ORDER_838N_MIN_MONTHS
                    and q_avg_monthly > ORDER_838N_MIN_AVG_MONTHLY
                ):
                    qualifies_838n_any_quarter = True
                    q_label = f"{yq[0]}-Q{yq[1]}"
                    order_838n_by_quarter[q_label].append(
                        {
                            "inn": inn,
                            "fio": fio,
                            "active_months": cum_active_months,
                            "avg_monthly_amount": format_money(q_avg_monthly),
                            "quarter_total_amount": format_money(quarterly_totals[yq]),
                            "total_amount": format_money(total_amount),
                        }
                    )
        qualifies_838n = qualifies_838n_any_quarter

        contractor_rules: set[str] = set()

        # NPD001: Current or former employee (< 2 calendar years before payment, Art. 6 p. 2 sub. 8 422-FZ)
        if inn and inn in former_employees:
            emp = former_employees[inn]
            violating: list[tuple[PaymentRecord, int | None]] = []
            for p in plist_sorted:
                if emp.dismissal_date is None:
                    violating.append((p, None))
                else:
                    cutoff_date = add_calendar_years(emp.dismissal_date, FORMER_EMPLOYEE_YEARS)
                    if p.payment_date < cutoff_date:
                        delta_days = (p.payment_date - emp.dismissal_date).days
                        violating.append((p, delta_days))
            if violating:
                contractor_rules.add("NPD001")
                viol_sum = quantize_money(sum((v[0].amount for v in violating), Decimal("0.00")))
                first_date = violating[0][0].payment_date.isoformat()
                last_date = violating[-1][0].payment_date.isoformat()
                if emp.dismissal_date is None:
                    reason = "действующий штатный сотрудник компании"
                else:
                    cutoff_date = add_calendar_years(emp.dismissal_date, FORMER_EMPLOYEE_YEARS)
                    min_days = min(v[1] for v in violating if v[1] is not None)
                    if min_days <= 0:
                        reason = (
                            f"выплата произведена до даты увольнения ({emp.dismissal_date.isoformat()})"
                        )
                    else:
                        reason = (
                            f"уволен {emp.dismissal_date.isoformat()}, 2-летний запрет действует до "
                            f"{cutoff_date.isoformat()} (до первой выплаты прошло {min_days} дн.)"
                        )
                findings.append(
                    Finding(
                        rule_id="NPD001",
                        severity="critical",
                        inn=inn,
                        fio=fio,
                        payment_date=first_date if first_date == last_date else f"{first_date}..{last_date}",
                        amount=viol_sum,
                        title="Запрещенная выплата НПД текущему или бывшему сотруднику (< 2 лет)",
                        details=(
                            f"Прямое нарушение п. 8 ч. 2 ст. 6 422-ФЗ: {reason}. "
                            f"Нарушающих выплат: {len(violating)} на сумму {format_money(viol_sum)} руб."
                        ),
                        recommendation=(
                            "Остановить выплаты по договору НПД; доначислить НДФЛ и страховые взносы "
                            "как по договору ГПХ с физлицом и подать уточненные расчеты 6-НДФЛ и РСВ."
                        ),
                        evidence={
                            "dismissal_date": emp.dismissal_date.isoformat() if emp.dismissal_date else None,
                            "violating_payments_count": len(violating),
                            "violating_amount": format_money(viol_sum),
                            "payment_dates": [v[0].payment_date.isoformat() for v in violating],
                        },
                    )
                )

        # NPD002: Annual NPD income limit (> 2.4M critical, >= 2.1M high)
        for year, y_total in sorted(annual_totals.items()):
            if y_total > NPD_ANNUAL_LIMIT:
                contractor_rules.add("NPD002")
                pct = quantize_money(y_total * Decimal("100") / NPD_ANNUAL_LIMIT)
                excess = quantize_money(y_total - NPD_ANNUAL_LIMIT)
                findings.append(
                    Finding(
                        rule_id="NPD002",
                        severity="critical",
                        inn=inn,
                        fio=fio,
                        payment_date=f"{year}",
                        amount=y_total,
                        title=f"Превышен годовой лимит дохода НПД 2,4 млн руб. за {year} год",
                        details=(
                            f"Сумма выплат за {year} год составила {format_money(y_total)} руб. "
                            f"({pct}% лимита; превышение {format_money(excess)} руб.). "
                            "Исполнитель утратил право на НПД."
                        ),
                        recommendation=(
                            "Проверить статус плательщика НПД на дату каждой выплаты после превышения; "
                            "с даты утраты статуса удержать НДФЛ и начислить страховые взносы."
                        ),
                        evidence={
                            "year": year,
                            "annual_total": format_money(y_total),
                            "limit": format_money(NPD_ANNUAL_LIMIT),
                            "excess": format_money(excess),
                            "limit_usage_pct": format_money(pct),
                        },
                    )
                )
            elif y_total >= NPD_ANNUAL_WARN:
                contractor_rules.add("NPD002")
                pct = quantize_money(y_total * Decimal("100") / NPD_ANNUAL_LIMIT)
                remaining = quantize_money(NPD_ANNUAL_LIMIT - y_total)
                findings.append(
                    Finding(
                        rule_id="NPD002",
                        severity="high",
                        inn=inn,
                        fio=fio,
                        payment_date=f"{year}",
                        amount=y_total,
                        title=f"Приближение к годовому лимиту НПД 2,4 млн руб. за {year} год",
                        details=(
                            f"Сумма выплат за {year} год составила {format_money(y_total)} руб. "
                            f"({pct}% лимита; остаток до порога {format_money(remaining)} руб.)."
                        ),
                        recommendation=(
                            "Взять под ручной контроль следующие выплаты исполнителю и запрашивать "
                            "справку о доходах НПД (КНД 1122036) перед каждым платежом."
                        ),
                        evidence={
                            "year": year,
                            "annual_total": format_money(y_total),
                            "limit": format_money(NPD_ANNUAL_LIMIT),
                            "remaining": format_money(remaining),
                            "limit_usage_pct": format_money(pct),
                        },
                    )
                )

        # NPD004: Disguised employment profile (fixed amount >= 3 consecutive months and/or 2x/month salary rhythm)
        fixed_run = find_consecutive_fixed_run(monthly_totals)
        rhythm_months = find_twice_monthly_salary_rhythm(plist_sorted)
        has_fixed = fixed_run is not None
        has_rhythm = len(rhythm_months) >= RHYTHM_MIN_MONTHS
        if has_fixed or has_rhythm:
            contractor_rules.add("NPD004")
            parts: list[str] = []
            ev: dict[str, Any] = {}
            if fixed_run is not None:
                run_months, spread_pct = fixed_run
                run_labels = [f"{y:04d}-{m:02d}" for y, m in run_months]
                parts.append(
                    f"фиксированные ежемесячные выплаты {len(run_months)} мес. подряд "
                    f"({run_labels[0]}..{run_labels[-1]}, разброс {format_money(spread_pct)}% <= 3.00%)"
                )
                ev["fixed_months"] = run_labels
                ev["fixed_spread_pct"] = format_money(spread_pct)
            if has_rhythm:
                rhythm_labels = [f"{y:04d}-{m:02d}" for y, m in rhythm_months]
                parts.append(
                    f"регулярный зарплатный ритм 2 раза в месяц ({len(rhythm_months)} мес.: {', '.join(rhythm_labels)})"
                )
                ev["twice_monthly_months"] = rhythm_labels
            findings.append(
                Finding(
                    rule_id="NPD004",
                    severity="high",
                    inn=inn,
                    fio=fio,
                    payment_date=f"{plist_sorted[0].payment_date.isoformat()}..{plist_sorted[-1].payment_date.isoformat()}",
                    amount=total_amount,
                    title="Признаки подмены трудовых отношений (регулярность / фиксированная сумма)",
                    details="Выявлен индивидуальный профиль риска переквалификации: " + "; ".join(parts) + ".",
                    recommendation=(
                        "Привязать оплату к конкретным закрытым актам и измеримому результату работ/услуг, "
                        "избегать фиксированных ежемесячных сумм и выплат в зарплатные даты."
                    ),
                    evidence=ev,
                )
            )

        # NPD005: Stop-phrases in payment purpose
        for p in plist_sorted:
            if not p.purpose:
                continue
            matched = [label for label, pat in STOP_PHRASE_PATTERNS if pat.search(p.purpose)]
            if matched:
                contractor_rules.add("NPD005")
                snippet = p.purpose if len(p.purpose) <= 160 else p.purpose[:157] + "..."
                findings.append(
                    Finding(
                        rule_id="NPD005",
                        severity="critical",
                        inn=inn,
                        fio=fio,
                        payment_date=p.payment_date.isoformat(),
                        amount=p.amount,
                        title="Трудовая формулировка в назначении платежа",
                        details=(
                            f"Строка {p.row_number}: обнаружены стоп-слова [{', '.join(matched)}]. "
                            f"Назначение: \"{snippet}\"."
                        ),
                        recommendation=(
                            "Исключить трудовую терминологию из договоров, актов и платежных поручений; "
                            "указывать номер договора ГПХ, акт и конкретный объем оказанных услуг."
                        ),
                        evidence={
                            "row_number": p.row_number,
                            "matched_phrases": matched,
                            "purpose": p.purpose,
                        },
                    )
                )

        # NPD006 (part 1): Invalid 12-digit INN checksum
        inn_valid, inn_reason = validate_individual_inn_12(inn)
        if not inn_valid:
            contractor_rules.add("NPD006")
            findings.append(
                Finding(
                    rule_id="NPD006",
                    severity="high",
                    inn=inn or "(пусто)",
                    fio=fio,
                    payment_date=plist_sorted[0].payment_date.isoformat(),
                    amount=total_amount,
                    title="Невалидный 12-значный ИНН физлица (mod 11)",
                    details=(
                        f"ИНН '{inn or '(пусто)'}' не прошел проверку ФНС для физлица: {inn_reason}. "
                        f"Затронуто выплат: {len(plist_sorted)}."
                    ),
                    recommendation=(
                        "Сверить ИНН исполнителя с паспортом, договором и чеками из приложения 'Мой налог'."
                    ),
                    evidence={
                        "inn": inn,
                        "reason": inn_reason,
                        "payments_count": len(plist_sorted),
                    },
                )
            )

        # NPD006 (part 2): Missing receipt number (when receipt column exists)
        if has_receipt_col:
            missing_receipts = [
                p for p in plist_sorted if p.receipt.strip().lower() in EMPTY_RECEIPT_MARKERS
            ]
            if missing_receipts:
                contractor_rules.add("NPD006")
                miss_sum = quantize_money(sum((p.amount for p in missing_receipts), Decimal("0.00")))
                findings.append(
                    Finding(
                        rule_id="NPD006",
                        severity="high",
                        inn=inn,
                        fio=fio,
                        payment_date=missing_receipts[0].payment_date.isoformat(),
                        amount=miss_sum,
                        title="Отсутствует номер чека НПД",
                        details=(
                            f"Нет номера чека из 'Мой налог' по {len(missing_receipts)} выплатам "
                            f"на сумму {format_money(miss_sum)} руб. (строки: "
                            f"{', '.join(str(p.row_number) for p in missing_receipts)})."
                        ),
                        recommendation=(
                            "Запросить чеки НПД у исполнителя; без чека расходы нельзя учесть в базе "
                            "по налогу на прибыль/УСН (ч. 8-10 ст. 15 422-ФЗ)."
                        ),
                        evidence={
                            "missing_count": len(missing_receipts),
                            "rows": [p.row_number for p in missing_receipts],
                            "amount": format_money(miss_sum),
                        },
                    )
                )

        contractors_summary.append(
            {
                "inn": inn,
                "inn_valid": inn_valid,
                "fio": fio,
                "payments_count": len(plist_sorted),
                "total_amount": format_money(total_amount),
                "active_months": active_months,
                "avg_monthly_amount": format_money(avg_monthly),
                "annual_totals": {str(y): format_money(v) for y, v in sorted(annual_totals.items())},
                "order_838n_qualifying": qualifies_838n,
                "rules_triggered": sorted(contractor_rules),
            }
        )

    # NPD006 (part 3): Duplicate receipt numbers across different payments
    # Allow consolidated monthly receipt per single INN within the same calendar month (Art. 14 422-FZ)
    contractors_by_inn = {c["inn"]: c for c in contractors_summary if c["inn"]}
    for rcpt_no, rlist in sorted(receipt_rows.items()):
        if len(rlist) > 1:
            distinct_inns = {p.inn for p in rlist}
            distinct_months = {(p.payment_date.year, p.payment_date.month) for p in rlist}
            if len(distinct_inns) == 1 and next(iter(distinct_inns)) and len(distinct_months) == 1:
                continue
            dup_sum = quantize_money(sum((p.amount for p in rlist), Decimal("0.00")))
            inns = sorted({p.inn for p in rlist if p.inn})
            fios = sorted({p.fio for p in rlist if p.fio})
            for dup_inn in inns:
                c_entry = contractors_by_inn.get(dup_inn)
                if c_entry is not None and "NPD006" not in c_entry["rules_triggered"]:
                    c_entry["rules_triggered"] = sorted(set(c_entry["rules_triggered"]) | {"NPD006"})
            findings.append(
                Finding(
                    rule_id="NPD006",
                    severity="high",
                    inn=", ".join(inns) if inns else "(пусто)",
                    fio=", ".join(fios[:3]) + ("..." if len(fios) > 3 else ""),
                    payment_date=rlist[0].payment_date.isoformat(),
                    amount=dup_sum,
                    title=f"Дублирование номера чека НПД '{rcpt_no}'",
                    details=(
                        f"Один и тот же номер чека '{rcpt_no}' указан для {len(rlist)} разных выплат "
                        f"(разные ИНН или разные календарные месяцы; строки: "
                        f"{', '.join(str(p.row_number) for p in rlist)}) на общую сумму {format_money(dup_sum)} руб. "
                        "(Сводный чек по ст. 14 422-ФЗ допускается только в рамках одного месяца по одному ИНН.)"
                    ),
                    recommendation=(
                        "Проверить подлинность и уникальность чеков в реестре ФНС; запросить отдельные чеки на каждую выплату."
                    ),
                    evidence={
                        "receipt": rcpt_no,
                        "rows": [p.row_number for p in rlist],
                        "inns": inns,
                        "payments_count": len(rlist),
                        "total_amount": format_money(dup_sum),
                    },
                )
            )

    # NPD003: Company-level macro risk indicator (Ministry of Labor Order No. 838n) evaluated per calendar quarter
    quarter_counts = {q: len(items) for q, items in sorted(order_838n_by_quarter.items())}
    max_quarter_count = max(quarter_counts.values()) if quarter_counts else 0
    triggered_quarters = [q for q, cnt in sorted(quarter_counts.items()) if cnt > ORDER_838N_MIN_CONTRACTORS]
    order_838n_triggered = len(triggered_quarters) > 0
    if order_838n_triggered:
        worst_q = max(triggered_quarters, key=lambda q: quarter_counts[q])
        worst_items = order_838n_by_quarter[worst_q]
        macro_sum = quantize_money(
            sum((Decimal(c["quarter_total_amount"]) for c in worst_items), Decimal("0.00"))
        )
        findings.append(
            Finding(
                rule_id="NPD003",
                severity="critical",
                inn="COMPANY",
                fio="Вся организация (Приказ Минтруда № 838н)",
                payment_date=worst_q,
                amount=macro_sum,
                title=f"Сработал макро-индикатор риска Приказа Минтруда России № 838н ({worst_q})",
                details=(
                    f"В квартале {worst_q} выявлено {len(worst_items)} самозанятых (порог > {ORDER_838N_MIN_CONTRACTORS}) "
                    f"со среднемесячной выплатой > {format_money(ORDER_838N_MIN_AVG_MONTHLY)} руб. "
                    f"и длительностью сотрудничества > {ORDER_838N_MIN_MONTHS} мес. "
                    f"Сумма выплат этой группе за квартал: {format_money(macro_sum)} руб. "
                    "Примечание по Приказу № 838н: дополнительный критерий доли дохода от организации >= 75% "
                    "требует проверки по данным ФНС / справкам КНД 1122036."
                ),
                recommendation=(
                    "Компания попадает в зону приоритетного контроля межведомственной комиссии и ГИТ/ФНС. "
                    "Проверить долю дохода исполнителей от организации (>= 75% по Приказу № 838н), "
                    "провести аудит договоров ГПХ и актов, рассмотреть перевод части исполнителей в штат."
                ),
                evidence={
                    "triggered_quarters": triggered_quarters,
                    "peak_quarter": worst_q,
                    "qualifying_contractors_count": len(worst_items),
                    "by_quarter_counts": quarter_counts,
                    "threshold_contractors": ORDER_838N_MIN_CONTRACTORS,
                    "threshold_avg_monthly": format_money(ORDER_838N_MIN_AVG_MONTHLY),
                    "threshold_months": ORDER_838N_MIN_MONTHS,
                    "income_share_threshold_pct": 75,
                    "income_share_note": "Доля дохода от организации >= 75% не определяется только по внутреннему реестру выплат и подлежит сверке с ФНС / КНД 1122036.",
                    "group_total_amount": format_money(macro_sum),
                },
            )
        )

    # Sort findings deterministically
    findings.sort(
        key=lambda f: (SEVERITY_RANK.get(f.severity, 99), f.rule_id, f.inn, f.payment_date, f.title)
    )

    total_payments_amount = quantize_money(sum((p.amount for p in payments), Decimal("0.00")))
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    rule_counts: dict[str, int] = {f"NPD00{i}": 0 for i in range(1, 7)}
    for f in findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        rule_counts[f.rule_id] = rule_counts.get(f.rule_id, 0) + 1

    # Risk exposure: sum of distinct contractor totals who triggered critical or high rules
    risky_inns: set[str] = set()
    for f in findings:
        if f.severity in ("critical", "high") and f.inn != "COMPANY":
            ev_inns = f.evidence.get("inns") if isinstance(f.evidence, dict) else None
            if isinstance(ev_inns, list) and ev_inns:
                risky_inns.update(str(x) for x in ev_inns if x)
            else:
                risky_inns.add(f.inn)
    risk_exposure = quantize_money(
        sum(
            (Decimal(c["total_amount"]) for c in contractors_summary if c["inn"] in risky_inns),
            Decimal("0.00"),
        )
    )

    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "audit_date": audit_date.isoformat(),
        "input_file": input_file,
        "input_format": input_format,
        "summary": {
            "payments_count": len(payments),
            "contractors_count": len(contractors_summary),
            "total_amount": format_money(total_payments_amount),
            "risk_exposure_amount": format_money(risk_exposure),
            "findings_total": len(findings),
            "findings_by_severity": sev_counts,
            "findings_by_rule": rule_counts,
            "order_838n_qualifying_count": max_quarter_count,
            "order_838n_by_quarter": quarter_counts,
            "order_838n_triggered": order_838n_triggered,
            "has_receipt_column": has_receipt_col,
        },
        "contractors": contractors_summary,
        "findings": [f.to_dict() for f in findings],
    }


def render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    sev = s["findings_by_severity"]
    lines: list[str] = [
        "# Аудит рисков работы с самозанятыми (НПД / 422-ФЗ / Приказ № 838н)",
        "",
        f"- **Дата аудита:** `{report['audit_date']}`",
        f"- **Источник данных:** `{report['input_file']}` (`{report['input_format']}`)",
        f"- **Проверено выплат:** `{s['payments_count']}` на общую сумму `{s['total_amount']} руб.`",
        f"- **Уникальных исполнителей:** `{s['contractors_count']}`",
        f"- **Сумма выплат исполнителям с рисками (critical/high):** `{s['risk_exposure_amount']} руб.`",
        f"- **Выявлено нарушений / рисков:** `{s['findings_total']}` (critical: `{sev['critical']}`, high: `{sev['high']}`)",
        "",
        "## Макро-индикатор Приказа Минтруда России № 838н",
        "",
        f"- Самозанятых с доходом > 35 000 руб./мес и длительностью > 3 мес. (пик за календарный квартал): **{s['order_838n_qualifying_count']}** (порог: `> 35`).",
        f"- Примечание по Приказу № 838н: дополнительное условие доли дохода от организации `>= 75%` оценивается ФНС по совокупным чекам НПД.",
        f"- Статус индикатора `NPD003`: **{'СРАБОТАЛ (CRITICAL)' if s['order_838n_triggered'] else 'В пределах порога (OK)'}**.",
        "",
        "## Сводка по правилам",
        "",
        "| Правило | Описание | Находок |",
        "| --- | --- | ---: |",
        f"| `NPD001` | Запрет 422-ФЗ: текущий или бывший сотрудник (< 2 календарных лет) | {s['findings_by_rule']['NPD001']} |",
        f"| `NPD002` | Годовой лимит дохода НПД (2,4 млн руб. / предупреждение 2,1 млн) | {s['findings_by_rule']['NPD002']} |",
        f"| `NPD003` | Макро-индикатор Приказа Минтруда № 838н (> 35 НПД) | {s['findings_by_rule']['NPD003']} |",
        f"| `NPD004` | Подмена трудовых отношений (фикс >= 3 мес. / ритм 2 раза в мес.) | {s['findings_by_rule']['NPD004']} |",
        f"| `NPD005` | Стоп-формулировки трудовых отношений в назначении платежа | {s['findings_by_rule']['NPD005']} |",
        f"| `NPD006` | Невалидный ИНН (mod 11), отсутствие или дубли чеков НПД | {s['findings_by_rule']['NPD006']} |",
        "",
        "## Детализация выявленных рисков",
        "",
    ]

    findings = report["findings"]
    if not findings:
        lines.append("Нарушений и рисков по правилам `NPD001`-`NPD006` не обнаружено.")
    else:
        lines.append("| Правило | Уровень | ИНН | Исполнитель | Период / Дата | Сумма, руб. | Описание |")
        lines.append("| --- | --- | --- | --- | --- | ---: | --- |")
        for f in findings:
            desc = f["details"].replace("|", "/").replace("\n", " ")
            fio = f["fio"].replace("|", "/")
            lines.append(
                f"| `{f['rule_id']}` | `{f['severity']}` | `{f['inn']}` | {fio} | "
                f"`{f['payment_date']}` | `{f['amount']}` | {desc} |"
            )

    lines.extend(
        [
            "",
            "## Реестр исполнителей (топ по сумме выплат)",
            "",
            "| ИНН | ФИО | Выплат | Активных мес. | Ср./мес., руб. | Всего, руб. | 838н | Правила |",
            "| --- | --- | ---: | ---: | ---: | ---: | --- | --- |",
        ]
    )
    top_contractors = sorted(
        report["contractors"],
        key=lambda c: Decimal(c["total_amount"]),
        reverse=True,
    )[:50]
    for c in top_contractors:
        rules_str = ", ".join(c["rules_triggered"]) if c["rules_triggered"] else "OK"
        flag_838 = "ДА" if c["order_838n_qualifying"] else "нет"
        fio = c["fio"].replace("|", "/")
        lines.append(
            f"| `{c['inn'] or '(пусто)'}` | {fio} | {c['payments_count']} | {c['active_months']} | "
            f"`{c['avg_monthly_amount']}` | `{c['total_amount']}` | {flag_838} | `{rules_str}` |"
        )

    lines.append("")
    return "\n".join(lines)


def write_outputs(report: dict[str, Any], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / "npd_risk_audit.json"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    md_path = out_dir / "npd_risk_audit.md"
    md_path.write_text(render_markdown(report), encoding="utf-8")

    csv_path = out_dir / "npd_risk_audit.csv"
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.writer(fh, delimiter=";")
        writer.writerow(
            [
                "rule_id",
                "severity",
                "inn",
                "fio",
                "payment_date",
                "amount",
                "title",
                "details",
                "recommendation",
            ]
        )
        for f in report["findings"]:
            writer.writerow(
                [
                    csv_safe(f["rule_id"]),
                    csv_safe(f["severity"]),
                    csv_safe(f["inn"]),
                    csv_safe(f["fio"]),
                    csv_safe(f["payment_date"]),
                    csv_safe(f["amount"]),
                    csv_safe(f["title"]),
                    csv_safe(f["details"]),
                    csv_safe(f["recommendation"]),
                ]
            )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="audit_npd_risks.py",
        description="Аудит рисков переквалификации и нарушений при работе с самозанятыми (НПД / 422-ФЗ / Приказ № 838н).",
    )
    parser.add_argument(
        "--payments",
        required=True,
        help="Путь к реестру выплат НПД (.csv/.xlsx) или банковской выписке 1CClientBankExchange (kl_to_1c.txt).",
    )
    parser.add_argument(
        "--out-dir",
        required=True,
        help="Директория для сохранения отчетов npd_risk_audit.{json,md,csv}.",
    )
    parser.add_argument(
        "--former-employees",
        default=None,
        help="Опциональный CSV/XLSX текущих и бывших сотрудников (колонки ИНН, Дата увольнения).",
    )
    parser.add_argument(
        "--audit-date",
        default=None,
        help="Дата аудита в формате YYYY-MM-DD (по умолчанию текущая дата).",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Вернуть код выхода 2 при наличии критических (critical) или высоких (high) рисков.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 1 if exc.code != 0 else 0

    try:
        audit_dt = (
            parse_date_value(args.audit_date, "--audit-date")
            if args.audit_date
            else date.today()
        )
        payments_path = Path(args.payments)
        former_path = Path(args.former_employees) if args.former_employees else None
        out_dir = Path(args.out_dir)

        payments, has_receipt_col, input_format = load_payments(payments_path)
        former_employees = load_former_employees(former_path)

        report = audit_payments(
            payments=payments,
            former_employees=former_employees,
            has_receipt_col=has_receipt_col,
            audit_date=audit_dt,
            input_file=payments_path.name,
            input_format=input_format,
        )
        write_outputs(report, out_dir)
    except AuditInputError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"[ERROR] Непредвиденная ошибка аудита: {exc}", file=sys.stderr)
        return 1

    sev = report["summary"]["findings_by_severity"]
    has_severe = (sev.get("critical", 0) + sev.get("high", 0)) > 0
    if args.strict and has_severe:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
