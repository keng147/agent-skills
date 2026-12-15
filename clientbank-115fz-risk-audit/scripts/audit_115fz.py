#!/usr/bin/env python3
"""Multi-bank Client-Bank (1CClientBankExchange / CSV / XLSX) 115-FZ & CBR ZSK risk auditor.

Python 3.10+ stdlib only. All monetary, ratio, and threshold calculations use
decimal.Decimal with ROUND_HALF_UP.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import io
import json
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any

ZERO = Decimal("0.00")
HUNDRED = Decimal("100")
MONEY_Q = Decimal("0.01")
PCT_Q = Decimal("0.01")

THRESHOLD_TAX_CRITICAL = Decimal("0.90")
THRESHOLD_TAX_HIGH = Decimal("1.50")
THRESHOLD_TRANSIT_PCT = Decimal("80.00")
THRESHOLD_TRANSIT_MAX_DAYS = 2
THRESHOLD_TRANSIT_RETAINED_PCT = Decimal("20.00")
THRESHOLD_VAT_IN_PCT = Decimal("50.00")
THRESHOLD_VAT_OUT_NO_VAT_PCT = Decimal("70.00")
THRESHOLD_VAT_TAX_NEGLIGIBLE_PCT = Decimal("1.00")
THRESHOLD_CASH_P2P_PCT = Decimal("30.00")
THRESHOLD_NDFL_COMMENSURATE_RATIO = Decimal("0.10")
THRESHOLD_SMURF_LOW = Decimal("550000.00")
THRESHOLD_SMURF_HIGH = Decimal("599999.99")
THRESHOLD_SMURF_CLUSTER_DAYS = 7
THRESHOLD_ACTIVE_TURNOVER = Decimal("500000.00")
SHORT_PERIOD_TAX_CALENDAR_DAYS = 90

SUPPORTED_EXTENSIONS = {".txt", ".csv", ".xlsx"}
CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
PURE_NEGATIVE_NUMBER_RE = re.compile(r"^-\d+(?:\.\d+)?$")
RU_PHONE_RE = re.compile(r"^\+7(?:[\s\-()]*\d){10}$")

SEVERITY_WEIGHTS = {
    "critical": 35,
    "high": 20,
    "medium": 10,
    "low": 5,
}

# Regexes for classification
RE_INN = re.compile(r"^\d{10}$|^\d{12}$")
RE_DIGITS = re.compile(r"\D+")
RE_DATE_DMY = re.compile(r"\b(\d{2})[./-](\d{2})[./-](\d{4}|\d{2})\b")
RE_DATE_YMD = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b")

RE_TAX_PAYEE = re.compile(
    r"(казначейств|уфк\b|мифнс|ифнс|фнс\s+россии|уфнс|сфр\b|пфр\b|фсс\b|федеральн\w+\s+налогов|таможн|фтс\b)",
    re.IGNORECASE,
)
RE_TAX_PURPOSE = re.compile(
    r"(единый\s+налоговый|(?<!\w)енп(?!\w)|(?<!\w)енс(?!\w)|(?<!\w)ндфл(?!\w)|"
    r"уплата\s+ндс|налог\s+ндс|ндс\s+за\s+\d|налог\s+усн|упрощенн\w+\s+систем|(?<!\w)усн(?!\w)|"
    r"налог\s+на\s+прибыль|страхов\w+\s+взнос|взнос\w*\s+на\s+обязательн|взнос\w*\s+на\s+травматизм|"
    r"в\s+бюджет\s+рф|налоговый\s+платеж|авансовый\s+платеж\s+по\s+налогу|транспортный\s+налог|налог\s+на\s+имущество)",
    re.IGNORECASE,
)
RE_VAT_OR_ENS_TAX = re.compile(
    r"(единый\s+налоговый|(?<!\w)енп(?!\w)|(?<!\w)енс(?!\w)|уплата\s+ндс|налог\s+ндс|ндс\s+за\s+\d|18210301|18201061201)",
    re.IGNORECASE,
)
RE_NDFL_PAYROLL_TAX = re.compile(
    r"((?<!\w)ндфл(?!\w)|страхов\w+\s+взнос|взнос\w*\s+на\s+обязательн|взнос\w*\s+на\s+травматизм|"
    r"единый\s+налоговый|(?<!\w)енп(?!\w)|(?<!\w)енс(?!\w)|1821010201|18210201|797102)",
    re.IGNORECASE,
)
RE_VAT_INCLUDED = re.compile(
    r"(в\s*т\.?\s*ч\.?\s*ндс|в\s+том\s+числе\s+ндс|с\s+ндс|включая\s+ндс|ндс\s*(?:20|22|10|7|5)\s*%)",
    re.IGNORECASE,
)
RE_NO_VAT = re.compile(
    r"(без\s+ндс|ндс\s+не\s+облагается|без\s+налога\s*\(?ндс\)?|не\s+облагается\s+ндс)",
    re.IGNORECASE,
)
RE_IP_OR_NPD_OR_PERSON = re.compile(
    r"(^\s*ип\s+|индивидуальн\w+\s+предпринимател|самозанят|(?<!\w)нпд(?!\w)|физ\.?\s*лиц|физическ\w+\s+лиц|"
    r"на\s+карту|перевод\s+по\s+сбп|(?<!\w)сбп(?!\w))",
    re.IGNORECASE,
)
RE_CASH_WITHDRAWAL = re.compile(
    r"(снятие\s+наличн|выдача\s+наличн|получение\s+наличн|по\s+чеку\s+наличн|банкомат|"
    r"наличные\s+денежн|выдача\s+по\s+денежному\s+чеку)",
    re.IGNORECASE,
)
RE_P2P_CARD_SBP = re.compile(
    r"(перевод\s+на\s+карту|на\s+личную\s+карту|перевод\s+физ|физическому\s+лицу|физлиц|"
    r"(?<!\w)сбп(?!\w)|по\s+номеру\s+телефона|самозанят|(?<!\w)нпд(?!\w)|подотчет|под\s+отчет|"
    r"займ\s+физ|возврат\s+займа\s+физ|договор\w*\s+гпх)",
    re.IGNORECASE,
)
RE_PAYROLL_PURPOSE = re.compile(
    r"(заработн\w+\s+плат|зарплат|аванс\s+по\s+з/?п|отпускн|больничн|преми\w+\s+сотрудник|реестр\w*\s+на\s+выплату\s+зп)",
    re.IGNORECASE,
)
RE_OPERATING_EXPENSE = re.compile(
    r"(аренд|коммунальн|электроэнерг|водоснабжен|теплоснабжен|услуги\s+связи|мобильн\w+\s+связ|"
    r"интернет|телефони|заработн\w+\s+плат|зарплат|аванс\s+по\s+з/?п|офис\w*|канцтовар|хозтовар|"
    r"обслуживание\s+1с|сопровождение\s+1с|бухгалтерск|(?<!\w)эдо(?!\w)|почтов\w+\s+услуг|охран\w+\s+помещен|"
    r"клининг|уборка\s+офис|складск\w+\s+аренд|хостинг|сервер\w*)",
    re.IGNORECASE,
)
RE_BANK_FEE = re.compile(
    r"(комисси\w+\s+банка|комиссия\s+за\s+|плата\s+за\s+ведение\s+счета|обслуживание\s+счета|"
    r"тариф\w*\s+банка|рко\b|sms-информирование|смс-информирование)",
    re.IGNORECASE,
)
RE_INTERNAL_PURPOSE = re.compile(
    r"(перевод\s+собственных\s+средств|пополнение\s+собственного\s+счета|"
    r"перевод\s+между\s+своими\s+счетами|перевод\s+между\s+собственными\s+счетами)",
    re.IGNORECASE,
)
RE_DOC_REF = re.compile(
    r"(договор|дог\.|счет|счёт|упд|акт\b|накладн|инвойс|спецификац|заказ|квитанц|№|n\s*\d+|#\s*\d+)",
    re.IGNORECASE,
)


def q_money(val: Decimal) -> Decimal:
    return val.quantize(MONEY_Q, rounding=ROUND_HALF_UP)


def q_pct(val: Decimal) -> Decimal:
    return val.quantize(PCT_Q, rounding=ROUND_HALF_UP)


def fmt_dec(val: Decimal) -> str:
    return str(q_money(val))


def sanitize_csv_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    if not text:
        return ""
    if PURE_NEGATIVE_NUMBER_RE.match(text) or RU_PHONE_RE.match(text):
        return text
    if text[0] in CSV_FORMULA_PREFIXES or text.lstrip(" ")[0:1] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def normalize_inn(raw: Any) -> str:
    if raw is None or isinstance(raw, bool):
        return ""
    if isinstance(raw, float):
        if not raw.is_integer():
            return ""
        text = str(int(raw))
    else:
        text = str(raw).strip()
    if not text:
        return ""
    if "/" in text:
        text = text.split("/", 1)[0].strip()
    if "." in text:
        if re.fullmatch(r"\d+\.0+", text):
            text = text.split(".", 1)[0]
        elif re.fullmatch(r"\d+\.\d+", text):
            return ""
    digits = RE_DIGITS.sub("", text)
    if RE_INN.match(digits):
        return digits
    return ""


def parse_decimal(raw: Any) -> Decimal | None:
    if raw is None:
        return None
    if isinstance(raw, Decimal):
        return q_money(raw)
    text = str(raw).strip()
    if not text:
        return None
    text = text.replace("\u00a0", "").replace(" ", "").replace("'", "")
    # Handle Russian format like 1234,56 or 1.234,56
    if "," in text and "." in text:
        if text.rfind(",") > text.rfind("."):
            text = text.replace(".", "").replace(",", ".")
        else:
            text = text.replace(",", "")
    elif "," in text:
        text = text.replace(",", ".")
    if re.fullmatch(r"[+-]?\d+(?:\.\d+)?[eE][+-]?\d+", text):
        try:
            return q_money(Decimal(text))
        except InvalidOperation:
            return None
    text = re.sub(r"[^\d.\-]", "", text)
    if not text or text in ("-", ".", "-."):
        return None
    try:
        return q_money(Decimal(text))
    except InvalidOperation:
        return None


def parse_date(raw: Any) -> dt.date | None:
    if raw is None:
        return None
    if isinstance(raw, dt.datetime):
        return raw.date()
    if isinstance(raw, dt.date):
        return raw
    text = str(raw).strip()
    if not text:
        return None
    # Excel serial date as numeric string? Only convert if 5-digit reasonable serial (1980..2050)
    if re.fullmatch(r"\d{5}(?:\.\d+)?", text):
        try:
            serial = int(float(text))
            if 29221 <= serial <= 55000:
                return dt.date(1899, 12, 30) + dt.timedelta(days=serial)
        except ValueError:
            pass
    m_ymd = RE_DATE_YMD.search(text)
    if m_ymd:
        try:
            return dt.date(int(m_ymd.group(1)), int(m_ymd.group(2)), int(m_ymd.group(3)))
        except ValueError:
            pass
    m_dmy = RE_DATE_DMY.search(text)
    if m_dmy:
        day, month, year = int(m_dmy.group(1)), int(m_dmy.group(2)), int(m_dmy.group(3))
        if year < 100:
            year += 2000
        try:
            return dt.date(year, month, day)
        except ValueError:
            pass
    return None


@dataclass
class Transaction:
    source_file: str
    bank_name: str
    doc_number: str
    op_date: dt.date
    amount: Decimal
    direction: str  # "debit", "credit", "internal", "unknown"
    payer_inn: str = ""
    payer_name: str = ""
    payer_account: str = ""
    payee_inn: str = ""
    payee_name: str = ""
    payee_account: str = ""
    purpose: str = ""
    kbk: str = ""
    payer_status: str = ""
    queue: str = ""
    date_debited: dt.date | None = None
    date_credited: dt.date | None = None


@dataclass
class StatementMeta:
    source_file: str
    bank_name: str
    accounts: list[str] = field(default_factory=list)
    opening_balance: Decimal | None = None
    closing_balance: Decimal | None = None
    account_opening_balances: dict[str, tuple[dt.date | None, Decimal]] = field(default_factory=dict)
    account_closing_balances: dict[str, tuple[dt.date | None, Decimal]] = field(default_factory=dict)


@dataclass
class Finding:
    rule_id: str
    severity: str  # critical | high | medium | low
    title: str
    metric_name: str
    metric_value: str
    threshold: str
    summary: str
    recommendation: str
    evidence: list[dict[str, Any]] = field(default_factory=list)


def decode_text_bytes(raw: bytes) -> str:
    head = raw[:512]
    for probe_enc in ("cp866", "cp1251", "utf-8"):
        try:
            head_txt = head.decode(probe_enc, errors="ignore").lower()
        except Exception:
            head_txt = ""
        if "кодировка=dos" in head_txt:
            return raw.decode("cp866", errors="replace")
    for enc in ("utf-8-sig", "utf-8"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("cp1251", errors="replace")


def parse_1c_clientbank(path: Path) -> tuple[list[Transaction], StatementMeta]:
    text = decode_text_bytes(path.read_bytes())
    lines = text.splitlines()
    bank_name = path.stem
    accounts: list[str] = []
    header_account = ""
    account_opening_balances: dict[str, tuple[dt.date | None, Decimal]] = {}
    account_closing_balances: dict[str, tuple[dt.date | None, Decimal]] = {}

    in_account_section = False
    current_acc_sec: dict[str, str] = {}
    in_doc_section = False
    current_doc: dict[str, str] = {}
    txs: list[Transaction] = []

    def _finalize_account_section(sec: dict[str, str]) -> None:
        acc_num = sec.get("РасчСчет") or header_account or "_default"
        if acc_num != "_default":
            accounts.append(acc_num)
        d_start = parse_date(sec.get("ДатаНачала"))
        d_end = parse_date(sec.get("ДатаКонца"))
        open_val = parse_decimal(sec.get("НачальныйОстаток"))
        close_val = parse_decimal(sec.get("КонечныйОстаток"))
        if open_val is not None:
            prev = account_opening_balances.get(acc_num)
            if prev is None:
                account_opening_balances[acc_num] = (d_start, open_val)
            else:
                prev_d, _ = prev
                if d_start is not None and (prev_d is None or d_start < prev_d):
                    account_opening_balances[acc_num] = (d_start, open_val)
        if close_val is not None:
            prev_c = account_closing_balances.get(acc_num)
            if prev_c is None:
                account_closing_balances[acc_num] = (d_end, close_val)
            else:
                prev_cd, _ = prev_c
                if d_end is not None and (prev_cd is None or d_end >= prev_cd):
                    account_closing_balances[acc_num] = (d_end, close_val)

    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        lower = line.lower()

        if lower == "секциярасчсчет":
            in_account_section = True
            current_acc_sec = {}
            continue
        if lower == "конецрасчсчет":
            if in_account_section:
                _finalize_account_section(current_acc_sec)
            in_account_section = False
            current_acc_sec = {}
            continue
        if lower.startswith("секциядокумент="):
            in_doc_section = True
            current_doc = {"ТипДокумента": line.split("=", 1)[1].strip()}
            continue
        if lower == "конецдокумента":
            if in_doc_section and current_doc:
                tx = _doc_dict_to_tx(current_doc, path.name, bank_name)
                if tx is not None:
                    txs.append(tx)
            in_doc_section = False
            current_doc = {}
            continue

        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()

        if in_doc_section:
            current_doc[key] = val
        elif in_account_section:
            current_acc_sec[key] = val
        else:
            if key == "Отправитель" and val:
                bank_name = val
            elif key == "РасчСчет" and val:
                header_account = val
                accounts.append(val)

    unique_accounts = list(dict.fromkeys(accounts))
    opening_balance = (
        q_money(sum((v for _, v in account_opening_balances.values()), ZERO))
        if account_opening_balances
        else None
    )
    closing_balance = (
        q_money(sum((v for _, v in account_closing_balances.values()), ZERO))
        if account_closing_balances
        else None
    )
    meta = StatementMeta(
        source_file=path.name,
        bank_name=bank_name,
        accounts=unique_accounts,
        opening_balance=opening_balance,
        closing_balance=closing_balance,
        account_opening_balances=account_opening_balances,
        account_closing_balances=account_closing_balances,
    )
    return txs, meta


def _doc_dict_to_tx(doc: dict[str, str], source_file: str, default_bank: str) -> Transaction | None:
    amount = parse_decimal(doc.get("Сумма"))
    if amount is None or amount <= ZERO:
        return None
    date_debited = parse_date(doc.get("ДатаСписано"))
    date_credited = parse_date(doc.get("ДатаПоступило"))
    doc_date = parse_date(doc.get("Дата"))
    op_date = date_debited or date_credited or doc_date
    if op_date is None:
        return None

    payer_name = doc.get("Плательщик1") or doc.get("Плательщик") or ""
    payee_name = doc.get("Получатель1") or doc.get("Получатель") or ""
    payer_inn = normalize_inn(doc.get("ПлательщикИНН"))
    payee_inn = normalize_inn(doc.get("ПолучательИНН"))
    payer_account = doc.get("ПлательщикСчет") or doc.get("ПлательщикРасчСчет") or ""
    payee_account = doc.get("ПолучательСчет") or doc.get("ПолучательРасчСчет") or ""
    bank_name = default_bank
    if bank_name == Path(source_file).stem:
        bank_hint = doc.get("ПлательщикБанк1") or doc.get("ПолучательБанк1") or ""
        if bank_hint:
            bank_name = bank_hint

    direction = "unknown"
    if date_debited and not date_credited:
        direction = "debit"
    elif date_credited and not date_debited:
        direction = "credit"

    purpose_parts: list[str] = []
    main_purpose = doc.get("НазначениеПлатежа", "").strip()
    if main_purpose:
        purpose_parts.append(main_purpose)
    for idx_p in range(1, 7):
        part = doc.get(f"НазначениеПлатежа{idx_p}", "").strip()
        if part and part not in purpose_parts:
            purpose_parts.append(part)
    full_purpose = " ".join(purpose_parts)

    return Transaction(
        source_file=source_file,
        bank_name=bank_name,
        doc_number=doc.get("Номер", ""),
        op_date=op_date,
        amount=abs(amount),
        direction=direction,
        payer_inn=payer_inn,
        payer_name=payer_name,
        payer_account=payer_account,
        payee_inn=payee_inn,
        payee_name=payee_name,
        payee_account=payee_account,
        purpose=full_purpose,
        kbk=RE_DIGITS.sub("", doc.get("ПоказательКБК", "")),
        payer_status=doc.get("СтатусСоставителя", "").strip(),
        queue=doc.get("Очередность", "").strip(),
        date_debited=date_debited,
        date_credited=date_credited,
    )


def _col_letters_to_index(col_ref: str) -> int:
    idx = 0
    for ch in col_ref:
        if "A" <= ch <= "Z":
            idx = idx * 26 + (ord(ch) - ord("A") + 1)
        elif "a" <= ch <= "z":
            idx = idx * 26 + (ord(ch) - ord("a") + 1)
    return max(0, idx - 1)


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _extract_xlsx_text(elem: ET.Element) -> str:
    """Extract text from <si> or inlineStr cell, skipping <rPh> phonetic runs."""
    parts: list[str] = []

    def _walk(node: ET.Element) -> None:
        tag = _local_name(node.tag)
        if tag == "rPh":
            return
        if tag == "t" and node.text:
            parts.append(node.text)
        for child in node:
            _walk(child)

    _walk(elem)
    return "".join(parts)


def read_xlsx_rows(path: Path) -> list[list[str]]:
    """Stdlib-only XLSX reader using zipfile + xml.etree.ElementTree."""
    try:
        zf = zipfile.ZipFile(path, "r")
    except zipfile.BadZipFile as exc:
        raise ValueError(f"Invalid XLSX archive: {path}") from exc

    with zf:
        names = set(zf.namelist())
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in names:
            ss_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in ss_root:
                if _local_name(si.tag) != "si":
                    continue
                shared_strings.append(_extract_xlsx_text(si))

        # Locate first worksheet via workbook.xml + rels
        sheet_path = "xl/worksheets/sheet1.xml"
        if "xl/workbook.xml" in names and "xl/_rels/workbook.xml.rels" in names:
            wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
            rels_root = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
            rel_map: dict[str, str] = {}
            for rel in rels_root:
                if _local_name(rel.tag) == "Relationship":
                    rid = rel.attrib.get("Id", "")
                    target = rel.attrib.get("Target", "")
                    if rid and target:
                        rel_map[rid] = target
            for elem in wb_root.iter():
                if _local_name(elem.tag) == "sheet":
                    rid = ""
                    for k, v in elem.attrib.items():
                        if k.endswith("}id") or k in ("id", "r:id"):
                            rid = v
                            break
                    if rid and rid in rel_map:
                        target = rel_map[rid].lstrip("/")
                        if not target.startswith("xl/"):
                            target = "xl/" + target
                        if target in names:
                            sheet_path = target
                            break

        if sheet_path not in names:
            sheet_candidates = sorted(n for n in names if n.startswith("xl/worksheets/sheet") and n.endswith(".xml"))
            if not sheet_candidates:
                raise ValueError(f"No worksheets found in XLSX: {path}")
            sheet_path = sheet_candidates[0]

        # Identify date style indexes from styles.xml if present
        date_style_ids: set[int] = set()
        if "xl/styles.xml" in names:
            styles_root = ET.fromstring(zf.read("xl/styles.xml"))
            custom_date_numfmts: set[int] = set()
            for elem in styles_root.iter():
                if _local_name(elem.tag) == "numFmt":
                    fmt_id = elem.attrib.get("numFmtId")
                    fmt_code = elem.attrib.get("formatCode", "").lower()
                    if fmt_id and any(tok in fmt_code for tok in ("yy", "dd", "mm")):
                        try:
                            custom_date_numfmts.add(int(fmt_id))
                        except ValueError:
                            pass
            builtin_date_ids = {14, 15, 16, 17, 18, 19, 20, 21, 22, 45, 46, 47}
            for elem in styles_root.iter():
                if _local_name(elem.tag) == "cellXfs":
                    idx = 0
                    for xf in elem:
                        if _local_name(xf.tag) == "xf":
                            nf = xf.attrib.get("numFmtId")
                            if nf is not None:
                                try:
                                    nf_int = int(nf)
                                    if nf_int in builtin_date_ids or nf_int in custom_date_numfmts:
                                        date_style_ids.add(idx)
                                except ValueError:
                                    pass
                            idx += 1

        sheet_root = ET.fromstring(zf.read(sheet_path))
        rows: list[list[str]] = []
        for row_elem in sheet_root.iter():
            if _local_name(row_elem.tag) != "row":
                continue
            row_cells: dict[int, str] = {}
            max_col = -1
            next_col = 0
            for cell in row_elem:
                if _local_name(cell.tag) != "c":
                    continue
                ref = cell.attrib.get("r", "")
                if ref:
                    letters = re.sub(r"\d+", "", ref)
                    col_idx = _col_letters_to_index(letters)
                else:
                    col_idx = next_col
                next_col = col_idx + 1
                max_col = max(max_col, col_idx)

                cell_type = cell.attrib.get("t", "")
                style_idx_str = cell.attrib.get("s", "")
                val_str = ""
                if cell_type == "inlineStr":
                    val_str = _extract_xlsx_text(cell)
                else:
                    v_elem = None
                    for child in cell:
                        if _local_name(child.tag) == "v":
                            v_elem = child
                            break
                    raw_v = v_elem.text if (v_elem is not None and v_elem.text is not None) else ""
                    if cell_type == "s":
                        try:
                            val_str = shared_strings[int(raw_v)]
                        except (ValueError, IndexError):
                            val_str = raw_v
                    elif cell_type == "b":
                        val_str = "TRUE" if raw_v == "1" else "FALSE"
                    else:
                        if style_idx_str.isdigit() and int(style_idx_str) in date_style_ids and raw_v:
                            try:
                                serial = int(float(raw_v))
                                d = dt.date(1899, 12, 30) + dt.timedelta(days=serial)
                                val_str = d.strftime("%d.%m.%Y")
                            except ValueError:
                                val_str = raw_v
                        else:
                            val_str = raw_v
                row_cells[col_idx] = val_str.strip()

            if max_col >= 0:
                row_list = [row_cells.get(i, "") for i in range(max_col + 1)]
                if any(cell != "" for cell in row_list):
                    rows.append(row_list)
        return rows


def read_csv_rows(path: Path) -> list[list[str]]:
    text = decode_text_bytes(path.read_bytes())
    sample = "\n".join(text.splitlines()[:10])
    delimiter = ";"
    counts = {sep: sample.count(sep) for sep in (";", ",", "\t")}
    best_sep = max(counts, key=lambda k: counts[k])
    if counts[best_sep] > 0:
        delimiter = best_sep
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    return [[cell.strip() for cell in row] for row in reader if any(cell.strip() for cell in row)]


COLUMN_ALIASES: dict[str, tuple[str, ...]] = {
    "date": ("дата операции", "дата документа", "дата платежа", "дата", "date", "op_date"),
    "amount": ("сумма операции", "сумма платежа", "сумма", "amount"),
    "debit": ("дебет", "списание", "расход", "debit"),
    "credit": ("кредит", "поступление", "приход", "credit"),
    "direction": ("направление", "тип операции", "тип", "операция", "direction"),
    "payer_inn": ("инн плательщика", "плательщик инн", "плательщикинн", "payer_inn"),
    "payee_inn": ("инн получателя", "получатель инн", "получательинн", "payee_inn"),
    "counterparty_inn": ("инн контрагента", "инн", "counterparty_inn", "inn"),
    "payer_name": ("плательщик", "наименование плательщика", "payer", "payer_name"),
    "payee_name": ("получатель", "наименование получателя", "payee", "payee_name"),
    "counterparty": ("контрагент", "наименование контрагента", "counterparty"),
    "payer_account": ("счет плательщика", "счёт плательщика", "плательщиксчет", "payer_account"),
    "payee_account": ("счет получателя", "счёт получателя", "получательсчет", "payee_account"),
    "purpose": ("назначение платежа", "назначение", "описание", "комментарий", "purpose"),
    "kbk": ("кбк", "показателькбк", "kbk"),
    "doc_number": ("номер документа", "номер п/п", "номер", "№", "doc_number"),
    "bank": ("банк", "наименование банка", "bank"),
    "payer_status": ("статус составителя", "статуссоставителя", "payer_status"),
    "queue": ("очередность", "очерёдность", "queue"),
}


def _match_column_map(header: list[str]) -> dict[str, int]:
    norm_header = [re.sub(r"\s+", " ", h.strip().lower()) for h in header]
    mapping: dict[str, int] = {}
    for field_name, aliases in COLUMN_ALIASES.items():
        for alias in aliases:
            for idx, col in enumerate(norm_header):
                if col == alias and idx not in mapping.values():
                    mapping[field_name] = idx
                    break
            if field_name in mapping:
                break
        if field_name not in mapping:
            for alias in aliases:
                if len(alias) < 4:
                    continue
                for idx, col in enumerate(norm_header):
                    if alias in col and idx not in mapping.values():
                        mapping[field_name] = idx
                        break
                if field_name in mapping:
                    break
    return mapping


def parse_tabular_statement(path: Path) -> tuple[list[Transaction], StatementMeta]:
    rows = read_xlsx_rows(path) if path.suffix.lower() == ".xlsx" else read_csv_rows(path)
    if len(rows) < 2:
        return [], StatementMeta(source_file=path.name, bank_name=path.stem)

    # Find header row within first 10 rows
    header_idx = 0
    col_map: dict[str, int] = {}
    for i in range(min(10, len(rows))):
        candidate = _match_column_map(rows[i])
        if "date" in candidate and any(k in candidate for k in ("amount", "debit", "credit")):
            header_idx = i
            col_map = candidate
            break

    if not col_map:
        return [], StatementMeta(source_file=path.name, bank_name=path.stem)

    def get_val(row: list[str], key: str) -> str:
        idx = col_map.get(key)
        if idx is None or idx >= len(row):
            return ""
        return row[idx].strip()

    txs: list[Transaction] = []
    banks_seen: Counter[str] = Counter()

    for row in rows[header_idx + 1 :]:
        op_date = parse_date(get_val(row, "date"))
        if op_date is None:
            continue

        debit_val = parse_decimal(get_val(row, "debit"))
        credit_val = parse_decimal(get_val(row, "credit"))
        amount_val = parse_decimal(get_val(row, "amount"))
        dir_raw = get_val(row, "direction").lower()

        direction = "unknown"
        amount: Decimal | None = None

        if debit_val is not None and debit_val > ZERO:
            amount = debit_val
            direction = "debit"
        elif credit_val is not None and credit_val > ZERO:
            amount = credit_val
            direction = "credit"
        elif amount_val is not None and amount_val != ZERO:
            if amount_val < ZERO:
                amount = abs(amount_val)
                direction = "debit"
            else:
                amount = amount_val
                if any(tok in dir_raw for tok in ("дебет", "списан", "расход", "debit", "out")):
                    direction = "debit"
                elif any(tok in dir_raw for tok in ("кредит", "поступл", "приход", "credit", "in")):
                    direction = "credit"
                elif any(tok in dir_raw for tok in ("внутр", "internal")):
                    direction = "internal"

        if amount is None or amount <= ZERO:
            continue

        payer_inn = normalize_inn(get_val(row, "payer_inn"))
        payee_inn = normalize_inn(get_val(row, "payee_inn"))
        cp_inn = normalize_inn(get_val(row, "counterparty_inn"))
        payer_name = get_val(row, "payer_name")
        payee_name = get_val(row, "payee_name")
        cp_name = get_val(row, "counterparty")

        if cp_inn:
            if direction == "debit" and not payee_inn:
                payee_inn = cp_inn
            elif direction == "credit" and not payer_inn:
                payer_inn = cp_inn
        if cp_name:
            if direction == "debit" and not payee_name:
                payee_name = cp_name
            elif direction == "credit" and not payer_name:
                payer_name = cp_name

        bank = get_val(row, "bank") or path.stem
        banks_seen[bank] += 1

        txs.append(
            Transaction(
                source_file=path.name,
                bank_name=bank,
                doc_number=get_val(row, "doc_number"),
                op_date=op_date,
                amount=q_money(amount),
                direction=direction,
                payer_inn=payer_inn,
                payer_name=payer_name,
                payer_account=get_val(row, "payer_account"),
                payee_inn=payee_inn,
                payee_name=payee_name,
                payee_account=get_val(row, "payee_account"),
                purpose=get_val(row, "purpose"),
                kbk=RE_DIGITS.sub("", get_val(row, "kbk")),
                payer_status=get_val(row, "payer_status"),
                queue=get_val(row, "queue"),
            )
        )

    main_bank = banks_seen.most_common(1)[0][0] if banks_seen else path.stem
    return txs, StatementMeta(source_file=path.name, bank_name=main_bank)


def discover_input_files(raw_inputs: list[str]) -> list[Path]:
    files: list[Path] = []
    seen: set[Path] = set()
    for item in raw_inputs:
        for token in item.split(","):
            part = token.strip()
            if not part:
                continue
            p = Path(part)
            if not p.exists():
                raise FileNotFoundError(f"Input path does not exist: {p}")
            if p.is_dir():
                found = sorted(
                    f for f in p.iterdir()
                    if f.is_file() and f.suffix.lower() in SUPPORTED_EXTENSIONS
                )
                for f in found:
                    res = f.resolve()
                    if res not in seen:
                        seen.add(res)
                        files.append(f)
            else:
                if p.suffix.lower() not in SUPPORTED_EXTENSIONS:
                    raise ValueError(f"Unsupported file extension '{p.suffix}' for {p}")
                res = p.resolve()
                if res not in seen:
                    seen.add(res)
                    files.append(p)
    if not files:
        raise FileNotFoundError("No supported statement files (.txt, .csv, .xlsx) found in inputs.")
    return files


def detect_own_inn(
    transactions: list[Transaction],
    metas: list[StatementMeta],
    explicit_own_inn: str | None,
) -> tuple[str, set[str]]:
    own_accounts: set[str] = set()
    for meta in metas:
        for acc in meta.accounts:
            if acc:
                own_accounts.add(acc)

    if explicit_own_inn:
        norm = normalize_inn(explicit_own_inn)
        if not norm:
            raise ValueError(f"Invalid --own-inn value: {explicit_own_inn!r} (expected 10 or 12 digits)")
        for tx in transactions:
            if tx.payer_inn == norm and tx.payer_account:
                own_accounts.add(tx.payer_account)
            if tx.payee_inn == norm and tx.payee_account:
                own_accounts.add(tx.payee_account)
        return norm, own_accounts

    # Priority 1: INN linked to statement accounts (СекцияРасчСчет)
    acc_inn_counts: Counter[str] = Counter()
    if own_accounts:
        for tx in transactions:
            if tx.payer_account in own_accounts and tx.payer_inn:
                acc_inn_counts[tx.payer_inn] += 1
            if tx.payee_account in own_accounts and tx.payee_inn:
                acc_inn_counts[tx.payee_inn] += 1
    if acc_inn_counts:
        detected = acc_inn_counts.most_common(1)[0][0]
        for tx in transactions:
            if tx.payer_inn == detected and tx.payer_account:
                own_accounts.add(tx.payer_account)
            if tx.payee_inn == detected and tx.payee_account:
                own_accounts.add(tx.payee_account)
        return detected, own_accounts

    # Priority 2: Highest frequency INN across two-sided transactions (payer_inn AND payee_inn both present).
    # Never pick a counterparty INN from single-sided tabular exports where one side is empty!
    inn_counts: Counter[str] = Counter()
    for tx in transactions:
        if tx.payer_inn and tx.payee_inn:
            inn_counts[tx.payer_inn] += 1
            inn_counts[tx.payee_inn] += 1
    if inn_counts:
        detected = inn_counts.most_common(1)[0][0]
        for tx in transactions:
            if tx.payer_inn == detected and tx.payer_account:
                own_accounts.add(tx.payer_account)
            if tx.payee_inn == detected and tx.payee_account:
                own_accounts.add(tx.payee_account)
        return detected, own_accounts

    return "", own_accounts


def classify_directions(transactions: list[Transaction], own_inn: str, own_accounts: set[str]) -> None:
    for tx in transactions:
        both_own_inn = bool(own_inn and tx.payer_inn == own_inn and tx.payee_inn == own_inn)
        both_own_acc = bool(
            tx.payer_account and tx.payee_account
            and tx.payer_account in own_accounts
            and tx.payee_account in own_accounts
        )
        internal_wording = bool(
            RE_INTERNAL_PURPOSE.search(tx.purpose)
            and (
                not own_inn
                or tx.payer_inn in ("", own_inn) and tx.payee_inn in ("", own_inn)
            )
        )
        if tx.direction == "internal" or both_own_inn or both_own_acc or internal_wording:
            tx.direction = "internal"
            continue

        # Never overwrite an explicit debit/credit direction already determined from tabular columns
        if tx.direction in ("debit", "credit"):
            continue

        if own_inn:
            if tx.payer_inn == own_inn and tx.payee_inn != own_inn:
                tx.direction = "debit"
                continue
            if tx.payee_inn == own_inn and tx.payer_inn != own_inn:
                tx.direction = "credit"
                continue

        if own_accounts:
            if tx.payer_account in own_accounts and tx.payee_account not in own_accounts:
                tx.direction = "debit"
                continue
            if tx.payee_account in own_accounts and tx.payer_account not in own_accounts:
                tx.direction = "credit"
                continue

        if tx.direction == "unknown":
            if tx.date_debited and not tx.date_credited:
                tx.direction = "debit"
            elif tx.date_credited and not tx.date_debited:
                tx.direction = "credit"


def is_tax_payment(tx: Transaction) -> bool:
    if tx.direction != "debit":
        return False
    # Require actual budget/FNS indicators (KBK, treasury account 03100..., FNS/UFK/Treasury payee, or payer status)
    # so commercial payments like "Оплата по счету. Без НДС (УСН)" are never counted as FNS tax.
    if tx.kbk.startswith(("182", "797", "153")):
        return True
    if tx.payee_account.startswith("03100"):
        return True
    if RE_TAX_PAYEE.search(tx.payee_name):
        return True
    if tx.payer_status in {"01", "02", "08", "09", "13"}:
        return True
    return False


def is_vat_or_ens_tax(tx: Transaction) -> bool:
    if not is_tax_payment(tx):
        return False
    combined = f"{tx.kbk} {tx.purpose} {tx.payee_name}"
    return bool(RE_VAT_OR_ENS_TAX.search(combined))


def is_ndfl_or_payroll_tax(tx: Transaction) -> bool:
    if not is_tax_payment(tx):
        return False
    combined = f"{tx.kbk} {tx.purpose}"
    return bool(RE_NDFL_PAYROLL_TAX.search(combined))


def is_cash_or_p2p(tx: Transaction) -> bool:
    if tx.direction != "debit" or is_tax_payment(tx):
        return False
    if RE_PAYROLL_PURPOSE.search(tx.purpose):
        return False
    if RE_BANK_FEE.search(tx.purpose) or RE_BANK_FEE.search(tx.payee_name):
        return False
    if RE_CASH_WITHDRAWAL.search(tx.purpose) or RE_CASH_WITHDRAWAL.search(tx.payee_name):
        return True
    if RE_P2P_CARD_SBP.search(tx.purpose) or RE_P2P_CARD_SBP.search(tx.payee_name):
        return True
    if tx.payee_account.startswith(("40817", "40820", "423")):
        return True
    return False


def is_incoming_with_vat(tx: Transaction) -> bool:
    if tx.direction != "credit":
        return False
    if RE_NO_VAT.search(tx.purpose):
        return False
    return bool(RE_VAT_INCLUDED.search(tx.purpose))


def is_outgoing_without_vat(tx: Transaction) -> bool:
    if tx.direction != "debit" or is_tax_payment(tx):
        return False
    if RE_PAYROLL_PURPOSE.search(tx.purpose):
        return False
    if RE_BANK_FEE.search(tx.purpose) or RE_BANK_FEE.search(tx.payee_name):
        return False
    if RE_NO_VAT.search(tx.purpose):
        return True
    if not RE_VAT_INCLUDED.search(tx.purpose):
        if RE_IP_OR_NPD_OR_PERSON.search(tx.payee_name) or RE_IP_OR_NPD_OR_PERSON.search(tx.purpose):
            return True
        if tx.payee_account.startswith(("40817", "40820", "423")):
            return True
    return False


def is_vague_purpose(tx: Transaction) -> bool:
    if tx.direction != "debit" or is_tax_payment(tx):
        return False
    if RE_BANK_FEE.search(tx.purpose) or RE_BANK_FEE.search(tx.payee_name):
        return False
    if RE_CASH_WITHDRAWAL.search(tx.purpose) or RE_PAYROLL_PURPOSE.search(tx.purpose):
        return False
    purpose = tx.purpose.strip()
    if not purpose:
        return True
    has_doc_ref = bool(RE_DOC_REF.search(purpose))
    has_date = bool(RE_DATE_DMY.search(purpose) or RE_DATE_YMD.search(purpose))
    return not has_doc_ref and not has_date


def compute_transit_metrics(
    credits: list[Transaction],
    non_tax_debits: list[Transaction],
    all_external_debits: list[Transaction],
    opening_balance_total: Decimal,
) -> tuple[Decimal, Decimal, Decimal]:
    """Return (transit_matched_amount, transit_ratio_pct, avg_eod_retained_pct)."""
    total_credits = sum((t.amount for t in credits), ZERO)
    if total_credits <= ZERO:
        return ZERO, ZERO, HUNDRED

    # FIFO match each outgoing non-tax debit against credits received 0..2 days earlier
    credit_lots = sorted(
        [(t.op_date, t.amount) for t in credits],
        key=lambda x: x[0],
    )
    remaining_lots = [[d, amt] for d, amt in credit_lots]
    sorted_debits = sorted(non_tax_debits, key=lambda t: t.op_date)

    matched = ZERO
    for deb in sorted_debits:
        to_match = deb.amount
        for lot in remaining_lots:
            if to_match <= ZERO:
                break
            lot_date: dt.date = lot[0]
            lot_rem: Decimal = lot[1]
            if lot_rem <= ZERO:
                continue
            delta = (deb.op_date - lot_date).days
            if 0 <= delta <= THRESHOLD_TRANSIT_MAX_DAYS:
                take = min(to_match, lot_rem)
                lot[1] = lot_rem - take
                to_match -= take
                matched += take

    transit_ratio_pct = q_pct((matched / total_credits) * HUNDRED)

    # Daily EOD retained balance ratio measured at end of the 0-2 day window for each credit day
    daily_credits: dict[dt.date, Decimal] = defaultdict(lambda: ZERO)
    daily_debits: dict[dt.date, Decimal] = defaultdict(lambda: ZERO)
    all_dates: set[dt.date] = set()
    for t in credits:
        daily_credits[t.op_date] += t.amount
        all_dates.add(t.op_date)
    for t in all_external_debits:
        daily_debits[t.op_date] += t.amount
        all_dates.add(t.op_date)

    sorted_dates = sorted(all_dates)
    running_bal = opening_balance_total
    eod_by_date: dict[dt.date, Decimal] = {}
    for d in sorted_dates:
        running_bal = running_bal + daily_credits.get(d, ZERO) - daily_debits.get(d, ZERO)
        eod_by_date[d] = running_bal

    eod_ratios: list[Decimal] = []
    for d in sorted(k for k, v in daily_credits.items() if v > ZERO):
        window_end = d + dt.timedelta(days=THRESHOLD_TRANSIT_MAX_DAYS)
        window_dates = [x for x in sorted_dates if d <= x <= window_end]
        check_date = window_dates[-1] if window_dates else d
        bal = max(ZERO, eod_by_date[check_date])
        ratio = (bal / daily_credits[d]) * HUNDRED
        eod_ratios.append(min(HUNDRED, ratio))

    if eod_ratios:
        avg_eod_pct = q_pct(sum(eod_ratios, ZERO) / Decimal(len(eod_ratios)))
    else:
        avg_eod_pct = HUNDRED

    return q_money(matched), transit_ratio_pct, avg_eod_pct


def run_audit(
    transactions: list[Transaction],
    metas: list[StatementMeta],
    own_inn: str,
    own_accounts: set[str],
) -> dict[str, Any]:
    classify_directions(transactions, own_inn, own_accounts)

    external_debits = [t for t in transactions if t.direction == "debit"]
    external_credits = [t for t in transactions if t.direction == "credit"]
    internal_txs = [t for t in transactions if t.direction == "internal"]
    non_tax_debits = [t for t in external_debits if not is_tax_payment(t)]
    tax_debits = [t for t in external_debits if is_tax_payment(t)]

    ext_debit_total = q_money(sum((t.amount for t in external_debits), ZERO))
    ext_credit_total = q_money(sum((t.amount for t in external_credits), ZERO))
    # Count internal_total once (debit leg only) so multi-bank sweeps are not double-counted
    internal_debit_legs = [t for t in internal_txs if t.date_debited is not None]
    if internal_debit_legs:
        internal_total = q_money(sum((t.amount for t in internal_debit_legs), ZERO))
    else:
        seen_internal: set[tuple[dt.date, Decimal, str, str]] = set()
        internal_acc = ZERO
        for t in internal_txs:
            if t.date_credited is not None and t.date_debited is None:
                continue
            key = (t.op_date, t.amount, t.payer_account, t.payee_account)
            if key not in seen_internal:
                seen_internal.add(key)
                internal_acc += t.amount
        internal_total = q_money(internal_acc)
    tax_total = q_money(sum((t.amount for t in tax_debits), ZERO))
    non_tax_debit_total = q_money(sum((t.amount for t in non_tax_debits), ZERO))

    dates = [t.op_date for t in transactions]
    period_start = min(dates).isoformat() if dates else ""
    period_end = max(dates).isoformat() if dates else ""
    period_days = (max(dates) - min(dates)).days + 1 if dates else 0
    short_period_note = (
        f"Примечание налогового календаря: период выписки составляет {period_days} дн. (< {SHORT_PERIOD_TAX_CALENDAR_DAYS} дн.); "
        "квартальные налоги (НДС, УСН, налог на прибыль) уплачиваются раз в квартал до 28-го числа следующего месяца, "
        "поэтому короткая выписка может занижать фактическую налоговую нагрузку."
        if 0 < period_days < SHORT_PERIOD_TAX_CALENDAR_DAYS
        else ""
    )

    # Per-bank breakdown
    banks_summary: dict[str, dict[str, Any]] = {}
    for t in transactions:
        b = banks_summary.setdefault(
            t.bank_name,
            {
                "bank": t.bank_name,
                "transactions_count": 0,
                "external_debit": ZERO,
                "external_credit": ZERO,
                "internal_transfers": ZERO,
                "tax_payments": ZERO,
            },
        )
        b["transactions_count"] += 1
        if t.direction == "debit":
            b["external_debit"] += t.amount
            if is_tax_payment(t):
                b["tax_payments"] += t.amount
        elif t.direction == "credit":
            b["external_credit"] += t.amount
        elif t.direction == "internal":
            b["internal_transfers"] += t.amount

    banks_list = []
    for item in sorted(banks_summary.values(), key=lambda x: x["bank"]):
        banks_list.append(
            {
                "bank": item["bank"],
                "transactions_count": item["transactions_count"],
                "external_debit": fmt_dec(item["external_debit"]),
                "external_credit": fmt_dec(item["external_credit"]),
                "internal_transfers": fmt_dec(item["internal_transfers"]),
                "tax_payments": fmt_dec(item["tax_payments"]),
            }
        )

    findings: list[Finding] = []

    # --- FZ115_001: Consolidated Tax Load ---
    tax_load_pct = q_pct((tax_total / ext_debit_total) * HUNDRED) if ext_debit_total > ZERO else ZERO
    if ext_debit_total > ZERO:
        if tax_load_pct < THRESHOLD_TAX_CRITICAL:
            findings.append(
                Finding(
                    rule_id="FZ115_001",
                    severity="critical",
                    title="Критически низкая консолидированная налоговая нагрузка (< 0.90%)",
                    metric_name="consolidated_tax_load_pct",
                    metric_value=f"{tax_load_pct}%",
                    threshold=f">= {THRESHOLD_TAX_CRITICAL}% (целевой ориентир >= {THRESHOLD_TAX_HIGH}%)",
                    summary=(
                        f"Консолидированная налоговая нагрузка по всем банкам составила {tax_load_pct}% "
                        f"({fmt_dec(tax_total)} руб. налогов и взносов от {fmt_dec(ext_debit_total)} руб. "
                        f"внешнего дебетового оборота; исключено внутренних переводов: {fmt_dec(internal_total)} руб.). "
                        f"Это ниже критического порога ЦБ РФ 18-МР (0.90%)."
                        + (f" {short_period_note}" if short_period_note else "")
                    ),
                    recommendation=(
                        "Проверить полноту уплаты ЕНП/НДС/НДФЛ/взносов, убедиться что налоги не уплачены "
                        "с другого незагруженного счета, и при запросе банка подготовить справку о сальдо ЕНС и декларации."
                    ),
                    evidence=[
                        {
                            "tax_payments_rub": fmt_dec(tax_total),
                            "external_debit_turnover_rub": fmt_dec(ext_debit_total),
                            "internal_transfers_excluded_rub": fmt_dec(internal_total),
                            "tax_payments_count": len(tax_debits),
                        }
                    ],
                )
            )
        elif tax_load_pct < THRESHOLD_TAX_HIGH:
            findings.append(
                Finding(
                    rule_id="FZ115_001",
                    severity="high",
                    title="Пониженная консолидированная налоговая нагрузка (0.90% - 1.49%)",
                    metric_name="consolidated_tax_load_pct",
                    metric_value=f"{tax_load_pct}%",
                    threshold=f">= {THRESHOLD_TAX_HIGH}%",
                    summary=(
                        f"Консолидированная налоговая нагрузка составила {tax_load_pct}% "
                        f"({fmt_dec(tax_total)} руб. от {fmt_dec(ext_debit_total)} руб. внешнего дебетового оборота). "
                        f"Показатель выше критического минимума 0.90%, но находится в зоне повышенного внимания банков (< 1.50%)."
                        + (f" {short_period_note}" if short_period_note else "")
                    ),
                    recommendation=(
                        "Сверить налоговую нагрузку со среднеотраслевыми значениями ФНС и распределить "
                        "уплату ЕНП пропорционально оборотам между банками."
                    ),
                    evidence=[
                        {
                            "tax_payments_rub": fmt_dec(tax_total),
                            "external_debit_turnover_rub": fmt_dec(ext_debit_total),
                            "internal_transfers_excluded_rub": fmt_dec(internal_total),
                            "tax_payments_count": len(tax_debits),
                        }
                    ],
                )
            )

    # --- FZ115_002: Rapid Transit Pattern ---
    # Take opening balance once per unique РасчСчет (earliest date block) across all files
    merged_acc_opening: dict[str, tuple[dt.date | None, Decimal]] = {}
    fallback_opening = ZERO
    for m in metas:
        if m.account_opening_balances:
            for acc, (d_s, val) in m.account_opening_balances.items():
                prev = merged_acc_opening.get(acc)
                if prev is None:
                    merged_acc_opening[acc] = (d_s, val)
                else:
                    prev_d, _ = prev
                    if d_s is not None and (prev_d is None or d_s < prev_d):
                        merged_acc_opening[acc] = (d_s, val)
        elif m.opening_balance is not None:
            fallback_opening += m.opening_balance
    opening_bal = q_money(sum((v for _, v in merged_acc_opening.values()), ZERO) + fallback_opening)
    transit_matched, transit_ratio_pct, avg_eod_retained_pct = compute_transit_metrics(
        external_credits, non_tax_debits, external_debits, opening_bal
    )
    net_retained_pct = (
        q_pct(((ext_credit_total - ext_debit_total) / ext_credit_total) * HUNDRED)
        if ext_credit_total > ZERO
        else ZERO
    )
    minimal_retained = (avg_eod_retained_pct < THRESHOLD_TRANSIT_RETAINED_PCT) or (
        net_retained_pct < Decimal("15.00")
    )
    if ext_credit_total > ZERO and transit_ratio_pct >= THRESHOLD_TRANSIT_PCT and minimal_retained:
        findings.append(
            Finding(
                rule_id="FZ115_002",
                severity="critical",
                title="Признак быстрого транзита денежных средств (>= 80% за 0-2 дня)",
                metric_name="transit_ratio_pct",
                metric_value=f"{transit_ratio_pct}%",
                threshold=f"< {THRESHOLD_TRANSIT_PCT}% (средний остаток на конец дня: {avg_eod_retained_pct}%)",
                summary=(
                    f"{transit_ratio_pct}% входящих поступлений ({fmt_dec(transit_matched)} руб. из "
                    f"{fmt_dec(ext_credit_total)} руб.) списывается контрагентам в течение 0-2 календарных дней "
                    f"при минимальном остатке на конец дня ({avg_eod_retained_pct}%)."
                ),
                recommendation=(
                    "Поддерживать неснижаемый операционный остаток на расчетных счетах, не перечислять "
                    "выручку день-в-день в полном объеме и иметь полный пакет договоров/УПД по цепочке поставок."
                ),
                evidence=[
                    {
                        "transit_matched_rub": fmt_dec(transit_matched),
                        "external_credit_turnover_rub": fmt_dec(ext_credit_total),
                        "avg_eod_retained_pct": str(avg_eod_retained_pct),
                        "net_retained_pct": str(net_retained_pct),
                    }
                ],
            )
        )

    # --- FZ115_003: VAT Break ("НДС-разрыв") ---
    credits_with_vat = [t for t in external_credits if is_incoming_with_vat(t)]
    debits_no_vat = [t for t in non_tax_debits if is_outgoing_without_vat(t)]
    vat_ens_tax_debits = [t for t in tax_debits if is_vat_or_ens_tax(t)]

    credits_with_vat_total = q_money(sum((t.amount for t in credits_with_vat), ZERO))
    debits_no_vat_total = q_money(sum((t.amount for t in debits_no_vat), ZERO))
    vat_ens_tax_total = q_money(sum((t.amount for t in vat_ens_tax_debits), ZERO))

    in_vat_pct = (
        q_pct((credits_with_vat_total / ext_credit_total) * HUNDRED) if ext_credit_total > ZERO else ZERO
    )
    out_no_vat_pct = (
        q_pct((debits_no_vat_total / non_tax_debit_total) * HUNDRED) if non_tax_debit_total > ZERO else ZERO
    )
    vat_ens_tax_pct = (
        q_pct((vat_ens_tax_total / ext_debit_total) * HUNDRED) if ext_debit_total > ZERO else ZERO
    )

    if (
        ext_credit_total > ZERO
        and non_tax_debit_total > ZERO
        and in_vat_pct >= THRESHOLD_VAT_IN_PCT
        and out_no_vat_pct >= THRESHOLD_VAT_OUT_NO_VAT_PCT
        and vat_ens_tax_pct < THRESHOLD_VAT_TAX_NEGLIGIBLE_PCT
    ):
        findings.append(
            Finding(
                rule_id="FZ115_003",
                severity="critical",
                title="Риск НДС-разрыва (вход с НДС, выход «Без НДС» при минимальной уплате НДС/ЕНС)",
                metric_name="vat_break_in_vs_out_pct",
                metric_value=f"in_vat={in_vat_pct}% / out_no_vat={out_no_vat_pct}% / vat_tax={vat_ens_tax_pct}%",
                threshold=(
                    f"in_vat >= {THRESHOLD_VAT_IN_PCT}%, out_no_vat >= {THRESHOLD_VAT_OUT_NO_VAT_PCT}%, "
                    f"vat_tax < {THRESHOLD_VAT_TAX_NEGLIGIBLE_PCT}%"
                ),
                summary=(
                    f"{in_vat_pct}% входящих средств ({fmt_dec(credits_with_vat_total)} руб.) поступило с НДС, "
                    f"тогда как {out_no_vat_pct}% исходящих коммерческих платежей ({fmt_dec(debits_no_vat_total)} руб.) "
                    f"ушло «Без НДС» (ИП/НПД/карты) при уплате НДС/ЕНС всего {vat_ens_tax_pct}%."
                ),
                recommendation=(
                    "Проверить книгу покупок и продаж, обосновать экономический смысл закупок у контрагентов без НДС "
                    "и зарезервировать средства на уплату НДС в составе ЕНП."
                ),
                evidence=[
                    {
                        "incoming_with_vat_rub": fmt_dec(credits_with_vat_total),
                        "incoming_with_vat_pct": str(in_vat_pct),
                        "outgoing_no_vat_rub": fmt_dec(debits_no_vat_total),
                        "outgoing_no_vat_pct": str(out_no_vat_pct),
                        "vat_ens_tax_rub": fmt_dec(vat_ens_tax_total),
                        "vat_ens_tax_pct": str(vat_ens_tax_pct),
                    }
                ],
            )
        )

    # --- FZ115_004: Cash & P2P / Card / SBP Share ---
    cash_p2p_txs = [t for t in external_debits if is_cash_or_p2p(t)]
    cash_p2p_total = q_money(sum((t.amount for t in cash_p2p_txs), ZERO))
    cash_p2p_pct = (
        q_pct((cash_p2p_total / ext_debit_total) * HUNDRED) if ext_debit_total > ZERO else ZERO
    )
    ndfl_payroll_tax_total = q_money(
        sum((t.amount for t in tax_debits if is_ndfl_or_payroll_tax(t)), ZERO)
    )
    commensurate_ndfl = ndfl_payroll_tax_total >= q_money(cash_p2p_total * THRESHOLD_NDFL_COMMENSURATE_RATIO)

    if ext_debit_total > ZERO and cash_p2p_pct > THRESHOLD_CASH_P2P_PCT and not commensurate_ndfl:
        findings.append(
            Finding(
                rule_id="FZ115_004",
                severity="high",
                title="Высокая доля снятия наличных и переводов физлицам/на карты/СБП (> 30%)",
                metric_name="cash_p2p_share_pct",
                metric_value=f"{cash_p2p_pct}%",
                threshold=f"<= {THRESHOLD_CASH_P2P_PCT}% (или соразмерный НДФЛ/взносы)",
                summary=(
                    f"Снятие наличных и переводы физлицам/на карты/СБП составили {cash_p2p_pct}% "
                    f"({fmt_dec(cash_p2p_total)} руб., {len(cash_p2p_txs)} оп.) от внешнего дебетового оборота "
                    f"при уплате НДФЛ/страховых взносов/ЕНС {fmt_dec(ndfl_payroll_tax_total)} руб."
                ),
                recommendation=(
                    "Сократить долю наличных и P2P-выплат ниже 30%, оформлять выплаты физлицам через зарплатный "
                    "проект с уплатой НДФЛ/взносов либо хранить акты, чеки НПД и авансовые отчеты."
                ),
                evidence=[
                    {
                        "date": t.op_date.isoformat(),
                        "bank": t.bank_name,
                        "amount_rub": fmt_dec(t.amount),
                        "payee": t.payee_name or t.payee_inn,
                        "purpose": t.purpose[:140],
                    }
                    for t in cash_p2p_txs[:10]
                ],
            )
        )

    # --- FZ115_005: Threshold Structuring / Smurfing below 600,000 RUB (<= 7-day clusters) ---
    smurf_by_cp: dict[str, list[Transaction]] = defaultdict(list)
    for t in non_tax_debits:
        if THRESHOLD_SMURF_LOW <= t.amount <= THRESHOLD_SMURF_HIGH:
            cp_key = t.payee_inn or t.payee_name.strip().lower() or t.payee_account or "unknown"
            smurf_by_cp[cp_key].append(t)

    smurf_groups: dict[str, list[Transaction]] = {}
    for cp_key, cand_txs in smurf_by_cp.items():
        if len(cand_txs) < 2:
            continue
        ordered = sorted(cand_txs, key=lambda x: x.op_date)
        clustered_indices: set[int] = set()
        for i in range(len(ordered)):
            for j in range(i + 1, len(ordered)):
                if (ordered[j].op_date - ordered[i].op_date).days <= THRESHOLD_SMURF_CLUSTER_DAYS:
                    clustered_indices.add(i)
                    clustered_indices.add(j)
                else:
                    break
        if len(clustered_indices) >= 2:
            smurf_groups[cp_key] = [ordered[idx] for idx in sorted(clustered_indices)]
    if smurf_groups:
        total_smurf_count = sum(len(v) for v in smurf_groups.values())
        total_smurf_amount = q_money(sum((t.amount for v in smurf_groups.values() for t in v), ZERO))
        ev_list: list[dict[str, Any]] = []
        for cp_key, txs_list in sorted(smurf_groups.items()):
            cp_label = txs_list[0].payee_name or cp_key
            ev_list.append(
                {
                    "counterparty_key": cp_key,
                    "counterparty_name": cp_label,
                    "payments_count": len(txs_list),
                    "total_amount_rub": fmt_dec(sum((x.amount for x in txs_list), ZERO)),
                    "payments": [
                        {
                            "date": x.op_date.isoformat(),
                            "doc_number": x.doc_number,
                            "amount_rub": fmt_dec(x.amount),
                            "bank": x.bank_name,
                        }
                        for x in sorted(txs_list, key=lambda z: z.op_date)
                    ],
                }
            )
        findings.append(
            Finding(
                rule_id="FZ115_005",
                severity="high",
                title="Признак дробления платежей под порог обязательного контроля 600 000 руб.",
                metric_name="near_600k_structured_payments",
                metric_value=f"{total_smurf_count} платеж(а/ей) на {fmt_dec(total_smurf_amount)} руб.",
                threshold="< 2 платежей одному контрагенту в диапазоне 550 000.00 - 599 999.99 руб.",
                summary=(
                    f"Выявлено {len(smurf_groups)} контрагент(а/ов) с повторяющимися платежами "
                    f"в диапазоне 550 000.00 - 599 999.99 руб. (всего {total_smurf_count} оп. на сумму "
                    f"{fmt_dec(total_smurf_amount)} руб.), что выглядит как уход от порога ст. 6 115-ФЗ."
                ),
                recommendation=(
                    "Не разбивать крупные расчеты на суммы чуть ниже 600 000 руб.; при поэтапной оплате "
                    "зафиксировать график платежей в договоре и указывать номер этапа/счета в назначении платежа."
                ),
                evidence=ev_list,
            )
        )

    # --- FZ115_006: Missing Operating Expenses OR Vague Payment Purposes ---
    operating_txs = [
        t for t in non_tax_debits
        if RE_OPERATING_EXPENSE.search(t.purpose) or RE_OPERATING_EXPENSE.search(t.payee_name)
    ]
    missing_operating = ext_debit_total >= THRESHOLD_ACTIVE_TURNOVER and len(operating_txs) == 0

    commercial_debits = [
        t for t in non_tax_debits
        if not RE_BANK_FEE.search(t.purpose)
        and not RE_BANK_FEE.search(t.payee_name)
        and not RE_CASH_WITHDRAWAL.search(t.purpose)
    ]
    vague_txs = [t for t in commercial_debits if is_vague_purpose(t)]
    vague_share_pct = (
        q_pct((Decimal(len(vague_txs)) / Decimal(len(commercial_debits))) * HUNDRED)
        if commercial_debits
        else ZERO
    )
    has_vague_issue = len(vague_txs) >= 2 or (len(vague_txs) >= 1 and vague_share_pct >= Decimal("20.00"))

    if missing_operating or has_vague_issue:
        reasons: list[str] = []
        if missing_operating:
            reasons.append(
                f"отсутствуют типовые хозяйственные расходы (аренда, связь, интернет, коммунальные, зарплата, офис) "
                f"при внешнем дебетовом обороте {fmt_dec(ext_debit_total)} руб."
            )
        if has_vague_issue:
            reasons.append(
                f"обнаружено {len(vague_txs)} платеж(а/ей) ({vague_share_pct}% коммерческих списаний) "
                f"с размытым назначением без номера и даты договора/счета/УПД"
            )
        ev_006: list[dict[str, Any]] = [
            {
                "missing_operating_expenses": missing_operating,
                "operating_expenses_count": len(operating_txs),
                "vague_payments_count": len(vague_txs),
                "vague_payments_share_pct": str(vague_share_pct),
            }
        ]
        for t in vague_txs[:8]:
            ev_006.append(
                {
                    "date": t.op_date.isoformat(),
                    "bank": t.bank_name,
                    "amount_rub": fmt_dec(t.amount),
                    "payee": t.payee_name or t.payee_inn,
                    "purpose": t.purpose[:140],
                }
            )
        findings.append(
            Finding(
                rule_id="FZ115_006",
                severity="medium",
                title="Недостаточность признаков хоздеятельности или размытые назначения платежей",
                metric_name="operating_and_purpose_hygiene",
                metric_value=f"хозрасходов={len(operating_txs)}, размытых_назначений={len(vague_txs)}",
                threshold=">= 1 хозрасход при активном обороте; номера/даты документов в назначениях",
                summary="Выявлены признаки слабого профиля хоздеятельности: " + "; ".join(reasons) + ".",
                recommendation=(
                    "Оплачивать аренду, связь, интернет, 1С/ЭДО и зарплату с расчетного счета компании "
                    "и указывать в каждом платеже конкретный вид товаров/услуг, номер и дату договора или счета."
                ),
                evidence=ev_006,
            )
        )

    # Risk score and ZSK zone
    raw_score = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    risk_score = min(100, raw_score)
    has_critical = any(f.severity == "critical" for f in findings)
    has_high = any(f.severity == "high" for f in findings)

    if has_critical or risk_score >= 60:
        zsk_risk_zone = "RED"
    elif has_high or findings:
        zsk_risk_zone = "YELLOW"
    else:
        zsk_risk_zone = "GREEN"

    return {
        "schema_version": "1.0.0",
        "skill": "clientbank-115fz-risk-audit",
        "own_inn": own_inn,
        "own_accounts": sorted(own_accounts),
        "period": {"start": period_start, "end": period_end, "days": period_days},
        "zsk_risk_zone": zsk_risk_zone,
        "risk_score": risk_score,
        "summary": {
            "files_processed": len(metas),
            "banks_count": len(banks_list),
            "total_transactions": len(transactions),
            "external_debit_count": len(external_debits),
            "external_credit_count": len(external_credits),
            "internal_transfers_count": len(internal_txs),
            "external_debit_turnover_rub": fmt_dec(ext_debit_total),
            "external_credit_turnover_rub": fmt_dec(ext_credit_total),
            "internal_transfers_excluded_rub": fmt_dec(internal_total),
            "tax_payments_rub": fmt_dec(tax_total),
            "consolidated_tax_load_pct": str(tax_load_pct),
            "short_period_tax_calendar_note": short_period_note,
            "transit_ratio_pct": str(transit_ratio_pct),
            "avg_eod_retained_pct": str(avg_eod_retained_pct),
            "incoming_with_vat_pct": str(in_vat_pct),
            "outgoing_no_vat_pct": str(out_no_vat_pct),
            "cash_p2p_share_pct": str(cash_p2p_pct),
            "operating_expenses_count": len(operating_txs),
            "vague_purpose_count": len(vague_txs),
            "findings_count": len(findings),
            "critical_count": sum(1 for f in findings if f.severity == "critical"),
            "high_count": sum(1 for f in findings if f.severity == "high"),
            "medium_count": sum(1 for f in findings if f.severity == "medium"),
        },
        "banks": banks_list,
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity,
                "title": f.title,
                "metric_name": f.metric_name,
                "metric_value": f.metric_value,
                "threshold": f.threshold,
                "summary": f.summary,
                "recommendation": f.recommendation,
                "evidence": f.evidence,
            }
            for f in findings
        ],
    }


def render_markdown_report(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines: list[str] = [
        "# Мультибанковский аудит 115-ФЗ и ЗСК ЦБ РФ",
        "",
        f"- **Зона риска ЗСК («Светофор»):** `{report['zsk_risk_zone']}` (балл риска: `{report['risk_score']}/100`)",
        f"- **ИНН компании:** `{report['own_inn'] or 'не определен'}`",
        f"- **Период выписок:** `{report['period']['start']}` .. `{report['period']['end']}`",
        f"- **Банков / файлов обработано:** `{s['banks_count']}` / `{s['files_processed']}`",
        "",
        "## Консолидированные показатели",
        "",
        "| Показатель | Значение |",
        "| --- | --- |",
        f"| Внешний кредитовый оборот (поступления) | {s['external_credit_turnover_rub']} руб. ({s['external_credit_count']} оп.) |",
        f"| Внешний дебетовый оборот (списания) | {s['external_debit_turnover_rub']} руб. ({s['external_debit_count']} оп.) |",
        f"| Исключено внутренних переводов между своими счетами | {s['internal_transfers_excluded_rub']} руб. ({s['internal_transfers_count']} оп.) |",
        f"| Уплачено налогов и взносов (ФНС/ЕНС/СФР) | {s['tax_payments_rub']} руб. |",
        f"| Консолидированная налоговая нагрузка | {s['consolidated_tax_load_pct']}% |",
        f"| Доля быстрого транзита (0-2 дня) | {s['transit_ratio_pct']}% (остаток EOD: {s['avg_eod_retained_pct']}%) |",
        f"| Вход с НДС / Выход без НДС | {s['incoming_with_vat_pct']}% / {s['outgoing_no_vat_pct']}% |",
        f"| Доля наличных и переводов физлицам/картам/СБП | {s['cash_p2p_share_pct']}% |",
        f"| Хозяйственные расходы / Размытые назначения | {s['operating_expenses_count']} оп. / {s['vague_purpose_count']} оп. |",
        "",
    ]
    if s.get("short_period_tax_calendar_note"):
        lines.extend([f"> {s['short_period_tax_calendar_note']}", ""])
    lines.extend([
        "## Разбивка по банкам",
        "",
        "| Банк | Операций | Внешний приход, руб. | Внешний расход, руб. | Внутренние переводы, руб. | Налоги, руб. |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ])
    for b in report["banks"]:
        lines.append(
            f"| {b['bank']} | {b['transactions_count']} | {b['external_credit']} | "
            f"{b['external_debit']} | {b['internal_transfers']} | {b['tax_payments']} |"
        )

    lines.extend(["", "## Выявленные риски (FZ115_001 .. FZ115_006)", ""])
    if not report["findings"]:
        lines.append("Нарушений по правилам `FZ115_001`..`FZ115_006` не выявлено. Профиль соответствует зеленой зоне ЗСК.")
    else:
        for f in report["findings"]:
            lines.extend(
                [
                    f"### [{f['severity'].upper()}] {f['rule_id']}: {f['title']}",
                    f"- **Факт:** `{f['metric_value']}` (норма: `{f['threshold']}`)",
                    f"- **Описание:** {f['summary']}",
                    f"- **Рекомендация:** {f['recommendation']}",
                    "",
                ]
            )
    return "\n".join(lines).rstrip() + "\n"


def write_outputs(report: dict[str, Any], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / "clientbank_115fz_audit.json"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    md_path = out_dir / "clientbank_115fz_audit.md"
    md_path.write_text(render_markdown_report(report), encoding="utf-8")

    csv_path = out_dir / "clientbank_115fz_audit.csv"
    fieldnames = [
        "rule_id",
        "severity",
        "zsk_risk_zone",
        "title",
        "metric_name",
        "metric_value",
        "threshold",
        "summary",
        "recommendation",
        "evidence_json",
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, delimiter=";")
        writer.writeheader()
        for f in report["findings"]:
            row = {
                "rule_id": f["rule_id"],
                "severity": f["severity"],
                "zsk_risk_zone": report["zsk_risk_zone"],
                "title": f["title"],
                "metric_name": f["metric_name"],
                "metric_value": f["metric_value"],
                "threshold": f["threshold"],
                "summary": f["summary"],
                "recommendation": f["recommendation"],
                "evidence_json": json.dumps(f["evidence"], ensure_ascii=False),
            }
            writer.writerow({k: sanitize_csv_cell(v) for k, v in row.items()})


def load_statements(files: list[Path]) -> tuple[list[Transaction], list[StatementMeta]]:
    all_txs: list[Transaction] = []
    all_metas: list[StatementMeta] = []
    for path in files:
        ext = path.suffix.lower()
        if ext == ".txt":
            txs, meta = parse_1c_clientbank(path)
        elif ext in (".csv", ".xlsx"):
            txs, meta = parse_tabular_statement(path)
        else:
            raise ValueError(f"Unsupported file format: {path}")
        all_txs.extend(txs)
        all_metas.append(meta)
    return all_txs, all_metas


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Multi-bank Client-Bank 115-FZ & CBR ZSK risk self-audit (stdlib only)."
    )
    parser.add_argument(
        "--input",
        action="append",
        required=True,
        help="Path to statement file (.txt/.csv/.xlsx), directory, or comma-separated list. Can be repeated.",
    )
    parser.add_argument(
        "--own-inn",
        type=str,
        default=None,
        help="Own company/IP INN (10 or 12 digits). Auto-detected if omitted.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("audit_115fz_out"),
        help="Output directory for JSON, Markdown, and CSV reports.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Return exit code 2 if any critical or high severity findings are detected.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 1

    try:
        files = discover_input_files(args.input)
        transactions, metas = load_statements(files)
        if not transactions:
            print("Error: no valid bank transactions found in provided inputs.", file=sys.stderr)
            return 1
        own_inn, own_accounts = detect_own_inn(transactions, metas, args.own_inn)
        report = run_audit(transactions, metas, own_inn, own_accounts)
        write_outputs(report, args.out_dir)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(
        json.dumps(
            {
                "zsk_risk_zone": report["zsk_risk_zone"],
                "risk_score": report["risk_score"],
                "own_inn": report["own_inn"],
                "findings_count": report["summary"]["findings_count"],
                "out_dir": str(args.out_dir),
            },
            ensure_ascii=False,
        )
    )

    if args.strict and (
        report["summary"]["critical_count"] > 0 or report["summary"]["high_count"] > 0
    ):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
