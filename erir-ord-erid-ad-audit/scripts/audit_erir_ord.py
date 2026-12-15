#!/usr/bin/env python3
"""Deterministic ERIR / ORD / erid ad marking & 3% quarterly levy auditor (38-FZ Art. 18.1 & 18.2).

Python 3.10+ stdlib only (including built-in .xlsx reader via zipfile + xml.etree.ElementTree).
All monetary calculations use decimal.Decimal with ROUND_HALF_UP.
"""
from __future__ import annotations

import argparse
import calendar
import csv
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import io
import json
from pathlib import Path
import re
import sys
from typing import Any
import xml.etree.ElementTree as ET
import zipfile

Q2 = Decimal("0.01")
LEVY_RATE = Decimal("0.03")
HUNDRED = Decimal("100")
DEALLOCATION_TOLERANCE = Decimal("0.01")
KOAP_FINE_MIN_RUB = Decimal("200000.00")
KOAP_FINE_MAX_RUB = Decimal("500000.00")
MAX_NORMAL_CPM_RUB = Decimal("50000.00")
MIN_NORMAL_CPM_RUB = Decimal("1.00")

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

ACTIVE_STATUSES = {
    "active", "running", "live", "on", "enabled", "published", "shown",
    "активен", "активна", "активно", "активный", "показ", "идет", "идёт", "размещен", "размещён", "в работе",
}
INACTIVE_STATUSES = {
    "archived", "stopped", "paused", "draft", "deleted", "off", "disabled", "inactive", "completed",
    "moderation", "pending", "rejected", "declined",
    "архив", "остановлен", "остановлена", "пауза", "черновик", "удален", "удалена", "неактивен",
    "завершен", "завершена", "модерация", "на модерации", "отклонен", "отклонена", "отклонено",
}
AGENT_ROLES = {
    "agent", "intermediary", "agency", "broker", "mediator",
    "агент", "посредник", "агентство", "рекламное агентство", "рекламный агент",
}
ADVERTISER_ROLES = {
    "advertiser", "рекламодатель",
    "конечный рекламодатель", "изначальный рекламодатель",
    "end advertiser", "initial advertiser",
}
PLACEHOLDER_ERIDS = {
    "none", "null", "nan", "n/a", "na", "нет", "test", "demo", "erid", "token",
    "placeholder", "tbd", "xxx", "sample", "00000000", "12345678",
}
# Stems of non-live statuses (draft / moderation / rejected / archived ...): matched as substrings,
# so 'На модерации ОРД', 'Черновик креатива', 'Отклонён ОРД' are never treated as live for ERIR001.
INACTIVE_STATUS_STEM_RE = re.compile(
    r"(?iu)(черновик|модерац|отклон|архив|останов|приостанов|удален|неактив|заверш|пауз|"
    r"draft|moderat|pending|reject|declin|archiv|stopped|paused|deleted|inactive|disabled|completed)"
)
ERID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
PURE_NEGATIVE_NUMBER_RE = re.compile(r"^-\d+(?:\.\d+)?$")


def q2(value: Decimal) -> Decimal:
    return value.quantize(Q2, rounding=ROUND_HALF_UP)


def sanitize_csv_cell(value: Any) -> str:
    """Protect CSV output from Formula Injection (OWASP CSV Injection)."""
    text = "" if value is None else str(value)
    if not text:
        return ""
    stripped = text.lstrip(" ")
    if text[0] in ("=", "+", "-", "@", "\t", "\r") or (stripped and stripped[0] in ("=", "+", "-", "@")):
        if PURE_NEGATIVE_NUMBER_RE.match(text):
            return text
        return "'" + text
    return text


def is_live_status(status: Any) -> bool:
    """Return True when a placement status means the ad is (or may be) shown to users."""
    s = str(status or "").strip().lower().replace("ё", "е")
    if not s:
        return True
    if s in INACTIVE_STATUSES or INACTIVE_STATUS_STEM_RE.search(s):
        return False
    return True


def normalize_header(name: str) -> str:
    s = name.strip().lower().replace("\ufeff", "")
    s = s.replace("ё", "е")
    s = re.sub(r"[\s\-/().]+", "_", s)
    s = re.sub(r"_+", "_", s).strip("_")
    return s


def parse_decimal(raw: Any, default: Decimal | None = None) -> Decimal | None:
    if raw is None:
        return default
    s = str(raw).strip()
    if not s or s in ("-", "--", "н/д", "n/a", "null", "none"):
        return default
    s = s.replace("\u00a0", "").replace(" ", "").replace("₽", "").replace("руб.", "").replace("руб", "").replace("%", "")
    # Handle Russian comma decimals vs thousand separators
    if "," in s and "." in s:
        if s.rfind(",") > s.rfind("."):
            s = s.replace(".", "").replace(",", ".")
        else:
            s = s.replace(",", "")
    elif "," in s:
        s = s.replace(",", ".")
    try:
        return Decimal(s)
    except InvalidOperation:
        return default


def parse_int_decimal(raw: Any, default: int | None = None) -> int | None:
    dec = parse_decimal(raw, default=None)
    if dec is None:
        return default
    return int(dec.quantize(Decimal("1"), rounding=ROUND_HALF_UP))


def parse_bool(raw: Any, default: bool | None = None) -> bool | None:
    if raw is None:
        return default
    s = str(raw).strip().lower()
    if not s:
        return default
    if s in ("1", "true", "yes", "y", "да", "д", "подана", "есть", "ok", "ок"):
        return True
    if s in ("0", "false", "no", "n", "нет", "н", "не подана", "отсутствует"):
        return False
    return default


def parse_date(raw: Any) -> date | None:
    if raw is None:
        return None
    s = str(raw).strip()
    if not s or s in ("-", "--", "н/д", "n/a", "null", "none"):
        return None
    # Excel serial date/datetime number (e.g. 45780 or 46132.604166)
    if re.fullmatch(r"\d{5}(?:\.\d+)?", s):
        fval = float(s)
        if 30000 <= fval <= 80000:
            return date(1899, 12, 30) + timedelta(days=int(fval))
    for fmt in ("%Y-%m-%d", "%d.%m.%Y", "%Y/%m/%d", "%d/%m/%Y", "%Y-%m-%d %H:%M:%S", "%d.%m.%Y %H:%M:%S"):
        try:
            return datetime.strptime(s, fmt).date()
        except ValueError:
            continue
    return None


def parse_display_month(raw: Any, fallback_date: date | None = None) -> tuple[int, int] | None:
    if raw is not None:
        s = str(raw).strip()
        if s:
            m = re.fullmatch(r"(\d{4})[-./](\d{1,2})(?:[-./]\d{1,2})?", s)
            if m:
                yr, mo = int(m.group(1)), int(m.group(2))
                if 2000 <= yr <= 2100 and 1 <= mo <= 12:
                    return (yr, mo)
            m = re.fullmatch(r"(\d{1,2})[-./](\d{4})", s)
            if m:
                mo, yr = int(m.group(1)), int(m.group(2))
                if 2000 <= yr <= 2100 and 1 <= mo <= 12:
                    return (yr, mo)
            d = parse_date(s)
            if d is not None:
                return (d.year, d.month)
    if fallback_date is not None:
        return (fallback_date.year, fallback_date.month)
    return None


def end_of_month(year: int, month: int) -> date:
    last_day = calendar.monthrange(year, month)[1]
    return date(year, month, last_day)


def ord_submission_deadline(year: int, month: int) -> date:
    d = end_of_month(year, month) + timedelta(days=30)
    # Art. 193 GK RF: if deadline falls on weekend (Sat/Sun), shift to next working day (Mon)
    if d.weekday() == 5:
        return d + timedelta(days=2)
    if d.weekday() == 6:
        return d + timedelta(days=1)
    return d


def quarter_label(year: int, month: int) -> str:
    q = (month - 1) // 3 + 1
    return f"{year}-Q{q}"


def normalize_act_number(raw: str) -> str:
    s = str(raw or "").strip().lower()
    s = re.sub(r"^(?:(?:акт|act|№|no\.?|#)\s*)+", "", s)
    s = re.sub(r"\s+", "", s)
    return s


def normalize_inn(raw: Any) -> str:
    if raw is None:
        return ""
    s = str(raw).strip()
    if s.endswith(".0") and s[:-2].isdigit():
        s = s[:-2]
    return re.sub(r"\s+", "", s)


def validate_fns_inn(inn: str) -> tuple[bool, str]:
    """Validate 10-digit (legal entity) or 12-digit (IP/individual) Russian FNS INN checksum."""
    cleaned = normalize_inn(inn)
    if not cleaned:
        return False, "ИНН не указан"
    if not cleaned.isdigit():
        return False, f"ИНН '{cleaned}' содержит недопустимые символы"
    if len(cleaned) == 10:
        if cleaned == "0" * 10:
            return False, "ИНН состоит из нулей"
        weights = (2, 4, 10, 3, 5, 9, 4, 6, 8)
        checksum = (sum(int(cleaned[i]) * weights[i] for i in range(9)) % 11) % 10
        if checksum != int(cleaned[9]):
            return False, f"Неверная контрольная цифра 10-значного ИНН '{cleaned}'"
        return True, "ok"
    if len(cleaned) == 12:
        if cleaned == "0" * 12:
            return False, "ИНН состоит из нулей"
        w11 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        w12 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        c11 = (sum(int(cleaned[i]) * w11[i] for i in range(10)) % 11) % 10
        c12 = (sum(int(cleaned[i]) * w12[i] for i in range(11)) % 11) % 10
        if c11 != int(cleaned[10]) or c12 != int(cleaned[11]):
            return False, f"Неверные контрольные цифры 12-значного ИНН '{cleaned}'"
        return True, "ok"
    return False, f"Неверная длина ИНН '{cleaned}' ({len(cleaned)} цифр вместо 10 или 12)"


def validate_erid(erid: str) -> tuple[bool, str]:
    cleaned = str(erid or "").strip()
    if not cleaned:
        return False, "Отсутствует erid-токен"
    if cleaned.lower() in PLACEHOLDER_ERIDS:
        return False, f"Недопустимый заглушечный erid '{cleaned}'"
    if not ERID_RE.match(cleaned):
        return False, f"Некорректный формат erid '{cleaned}' (ожидается 8-64 латинских/цифровых символа)"
    return True, "ok"


def _col_ref_to_index(ref: str) -> int | None:
    m = re.match(r"^([A-Za-z]+)", ref)
    if not m:
        return None
    letters = m.group(1).upper()
    idx = 0
    for ch in letters:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx - 1


def _strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _extract_xlsx_text(elem: ET.Element) -> str:
    """Extract text from <si> or inlineStr cell, skipping <rPh> phonetic runs."""
    parts: list[str] = []

    def _walk(node: ET.Element) -> None:
        tag = _strip_ns(node.tag)
        if tag == "rPh":
            return
        if tag == "t" and node.text:
            parts.append(node.text)
        for child in node:
            _walk(child)

    _walk(elem)
    return "".join(parts)


def read_xlsx_rows(path: Path) -> list[list[str]]:
    """Read first worksheet of an .xlsx file using Python stdlib only (zipfile + ElementTree)."""
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")
    try:
        zf = zipfile.ZipFile(path, "r")
    except zipfile.BadZipFile as exc:
        raise ValueError(f"Invalid .xlsx archive: {path}") from exc

    with zf:
        names = set(zf.namelist())
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in names:
            ss_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in ss_root:
                if _strip_ns(si.tag) != "si":
                    continue
                shared_strings.append(_extract_xlsx_text(si))

        sheet_target: str | None = None
        if "xl/workbook.xml" in names and "xl/_rels/workbook.xml.rels" in names:
            wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
            rels_root = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
            rel_map: dict[str, str] = {}
            for rel in rels_root:
                if _strip_ns(rel.tag) == "Relationship":
                    rid = rel.attrib.get("Id", "")
                    tgt = rel.attrib.get("Target", "")
                    if rid and tgt:
                        rel_map[rid] = tgt
            for elem in wb_root.iter():
                if _strip_ns(elem.tag) == "sheet":
                    rid = ""
                    for k, v in elem.attrib.items():
                        if k.endswith("}id") or k in ("id", "r:id"):
                            rid = v
                            break
                    if rid and rid in rel_map:
                        tgt = rel_map[rid].lstrip("/")
                        sheet_target = tgt if tgt.startswith("xl/") else f"xl/{tgt}"
                        break

        if not sheet_target or sheet_target not in names:
            candidates = sorted(n for n in names if n.startswith("xl/worksheets/sheet") and n.endswith(".xml"))
            if not candidates:
                raise ValueError(f"No worksheet found in .xlsx: {path}")
            sheet_target = candidates[0]

        sheet_root = ET.fromstring(zf.read(sheet_target))
        rows: list[list[str]] = []
        for row_elem in sheet_root.iter():
            if _strip_ns(row_elem.tag) != "row":
                continue
            row_cells: dict[int, str] = {}
            seq_idx = 0
            for cell in row_elem:
                if _strip_ns(cell.tag) != "c":
                    continue
                ref = cell.attrib.get("r", "")
                col_idx = _col_ref_to_index(ref) if ref else None
                if col_idx is None:
                    col_idx = seq_idx
                seq_idx = col_idx + 1
                ctype = cell.attrib.get("t", "")
                val_text = ""
                if ctype == "s":
                    v_elem = next((c for c in cell if _strip_ns(c.tag) == "v"), None)
                    if v_elem is not None and v_elem.text is not None:
                        s_idx = int(v_elem.text.strip())
                        if 0 <= s_idx < len(shared_strings):
                            val_text = shared_strings[s_idx]
                elif ctype == "inlineStr":
                    val_text = _extract_xlsx_text(cell)
                elif ctype == "b":
                    v_elem = next((c for c in cell if _strip_ns(c.tag) == "v"), None)
                    val_text = "true" if (v_elem is not None and v_elem.text == "1") else "false"
                else:
                    v_elem = next((c for c in cell if _strip_ns(c.tag) == "v"), None)
                    if v_elem is not None and v_elem.text is not None:
                        val_text = v_elem.text
                row_cells[col_idx] = val_text
            if row_cells:
                max_col = max(row_cells.keys())
                row_list = [row_cells.get(i, "") for i in range(max_col + 1)]
                if any(c.strip() for c in row_list):
                    rows.append(row_list)
        return rows


def detect_encoding_and_read(path: Path) -> tuple[str, str]:
    raw = path.read_bytes()
    for enc in ("utf-8-sig", "utf-8", "cp1251", "cp866"):
        try:
            text = raw.decode(enc)
            return text, enc
        except UnicodeDecodeError:
            continue
    raise ValueError(f"Unsupported file encoding for {path} (tried utf-8-sig, utf-8, cp1251, cp866)")


def detect_delimiter(sample_text: str) -> str:
    lines = [ln for ln in sample_text.splitlines() if ln.strip()][:10]
    if not lines:
        return ","
    header = lines[0]
    counts = {delim: header.count(delim) for delim in (";", "\t", ",")}
    best = max(counts.items(), key=lambda kv: kv[1])
    if best[1] > 0:
        return best[0]
    return ","


def read_tabular_file(path: Path) -> tuple[list[dict[str, str]], dict[str, str]]:
    """Read CSV/TSV or XLSX into list of normalized-header dicts plus metadata."""
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")
    suffix = path.suffix.lower()
    if suffix == ".xlsx":
        rows = read_xlsx_rows(path)
        meta = {"format": "xlsx", "encoding": "utf-8", "delimiter": "xlsx"}
    else:
        text, enc = detect_encoding_and_read(path)
        delim = detect_delimiter(text)
        reader = csv.reader(io.StringIO(text), delimiter=delim)
        rows = [row for row in reader if any(cell.strip() for cell in row)]
        meta = {"format": "csv", "encoding": enc, "delimiter": delim}

    if len(rows) < 2:
        raise ValueError(f"File {path} must contain a header row and at least one data row")

    headers = [normalize_header(h) for h in rows[0]]
    records: list[dict[str, str]] = []
    for row_num, row in enumerate(rows[1:], start=2):
        rec: dict[str, str] = {"_row": str(row_num)}
        for idx, h in enumerate(headers):
            if not h:
                continue
            rec[h] = row[idx].strip() if idx < len(row) else ""
        records.append(rec)
    return records, meta


def pick_field(row: dict[str, str], aliases: tuple[str, ...]) -> str:
    for alias in aliases:
        if alias in row and row[alias] != "":
            return row[alias]
    return ""


def has_any_column(rows: list[dict[str, str]], aliases: tuple[str, ...]) -> bool:
    if not rows:
        return False
    keys = set(rows[0].keys())
    return any(alias in keys for alias in aliases)


CREATIVE_ALIASES = {
    "record_type": ("record_type", "тип_записи", "тип"),
    "creative_id": ("creative_id", "id_креатива", "код_креатива", "креатив_id"),
    "placement_id": ("placement_id", "id_размещения", "размещение_id", "размещение", "campaign_id", "кампания"),
    "erid": ("erid", "erid_токен", "токен", "маркировка", "token", "erid_token"),
    "creative_name": ("creative_name", "название_креатива", "креатив", "объявление", "название"),
    "platform": ("platform", "площадка", "канал", "ресурс"),
    "status": ("status", "статус", "состояние"),
    "display_month": ("display_month", "месяц_показа", "отчетный_месяц", "период", "месяц"),
    "impressions": ("impressions", "показы", "количество_показов", "просмотры"),
    "cost": ("cost", "расход", "стоимость", "сумма", "spend", "бюджет"),
    "stats_submitted": ("stats_submitted", "статистика_подана", "подана_статистика", "has_stats", "статистика"),
    "stats_submitted_date": ("stats_submitted_date", "дата_подачи_статистики", "дата_статистики", "submitted_date"),
    "is_registered": ("is_registered", "зарегистрирован_в_орд", "в_реестре_креативов", "registered", "зарегистрирован"),
    "act_number": ("act_number", "номер_акта", "акт"),
}

ORD_ACT_ALIASES = {
    "act_number": ("act_number", "номер_акта", "акт", "номер_документа"),
    "act_date": ("act_date", "дата_акта", "дата_документа", "дата"),
    "display_month": ("display_month", "месяц_показа", "отчетный_месяц", "период", "месяц"),
    "submitted_date": ("submitted_date", "дата_подачи", "дата_подачи_в_орд", "дата_отправки_орд", "дата_отправки"),
    "role": ("role", "роль", "роль_участника", "тип_участника"),
    "contractor_name": ("contractor_name", "контрагент", "наименование_контрагента", "исполнитель"),
    "contractor_inn": ("contractor_inn", "инн_контрагента", "инн_исполнителя", "инн"),
    "client_inn": ("client_inn", "инн_заказчика", "инн_клиента"),
    "initial_contract_number": ("initial_contract_number", "изначальный_договор", "номер_изначального_договора", "договор_рекламодателя", "исходный_договор"),
    "initial_advertiser_inn": ("initial_advertiser_inn", "инн_рекламодателя", "инн_изначального_рекламодателя", "рекламодатель_инн"),
    "act_amount": ("act_amount", "сумма_акта", "сумма", "итого_акт", "ord_act_amount", "amount"),
    "vat_rate": ("vat_rate", "ставка_ндс", "ндс_ставка", "ндс_процент"),
    "vat_amount": ("vat_amount", "сумма_ндс", "ндс"),
    "deallocated_amounts": ("deallocated_amounts", "разаллокации", "суммы_разаллокации", "deallocated_sum", "сумма_разаллокации", "разаллокация"),
    "agency_commission": ("agency_commission", "комиссия_агента", "агентское_вознаграждение", "вознаграждение", "commission"),
}

ACCOUNTING_ACT_ALIASES = {
    "act_number": ("act_number", "номер_акта", "номер_документа", "документ", "акт"),
    "act_date": ("act_date", "дата_акта", "дата_документа", "дата"),
    "contractor_inn": ("contractor_inn", "инн_контрагента", "инн_исполнителя", "инн"),
    "contractor_name": ("contractor_name", "контрагент", "наименование_контрагента", "исполнитель"),
    "amount": ("amount", "сумма", "сумма_акта", "сумма_1с", "total", "итого"),
    "vat_amount": ("vat_amount", "сумма_ндс", "ндс"),
}


@dataclass
class Finding:
    rule_id: str
    severity: str
    entity_type: str
    entity_id: str
    contractor_name: str
    period: str
    message: str
    amount_impact_rub: Decimal
    recommendation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "entity_type": self.entity_type,
            "entity_id": self.entity_id,
            "contractor_name": self.contractor_name,
            "period": self.period,
            "message": self.message,
            "amount_impact_rub": f"{q2(self.amount_impact_rub):.2f}",
            "recommendation": self.recommendation,
        }


def parse_deallocated_amounts(raw: str) -> tuple[list[Decimal], Decimal] | None:
    s = str(raw or "").strip()
    if not s or s in ("-", "--", "н/д", "n/a", "null", "none"):
        return None
    parts = [p.strip() for p in re.split(r"[|+;/]", s) if p.strip()]
    values: list[Decimal] = []
    for part in parts:
        val = parse_decimal(part, default=None)
        if val is None:
            return None
        values.append(q2(val))
    if not values:
        return None
    return values, q2(sum(values, Decimal("0.00")))


def parse_vat_rate(raw: Any) -> Decimal:
    """Parse VAT rate strings including '20/120', '22/122', '5/105', '7/107', 'НДС 20%', '20%', 'без НДС'."""
    if raw is None:
        return Decimal("0")
    s = str(raw).strip().lower().replace("ё", "е")
    if not s or s in ("-", "--", "н/д", "n/a", "null", "none", "нет", "без ндс", "без_ндс", "no vat"):
        return Decimal("0")
    m_frac = re.search(r"(\d+(?:[.,]\d+)?)\s*/\s*(\d+(?:[.,]\d+)?)", s)
    if m_frac:
        num = parse_decimal(m_frac.group(1), default=Decimal("0"))
        return num if num is not None else Decimal("0")
    cleaned = re.sub(r"(?iu)(?:в\s+т\.?\s*ч\.?|ндс|vat|ставка)", "", s)
    m_num = re.search(r"(\d+(?:[.,]\d+)?)", cleaned)
    if m_num:
        val = parse_decimal(m_num.group(1), default=Decimal("0"))
        if val is None:
            return Decimal("0")
        # Excel percentage-formatted numeric cells store 0.2 for 20%, 0.22 for 22%, 0.05 for 5%, 0.07 for 7%
        if Decimal("0") < val < Decimal("1") and "%" not in s:
            pct = val * HUNDRED
            return pct.to_integral_value() if pct == pct.to_integral_value() else pct
        return val
    return Decimal("0")


def strip_vat(
    gross: Decimal,
    vat_rate: Decimal | None,
    explicit_vat: Decimal | None = None,
    fallback_ratio_vat_over_gross: Decimal | None = None,
) -> tuple[Decimal, Decimal]:
    """Return (net_amount, vat_amount) with exact Decimal ROUND_HALF_UP."""
    gross_q = q2(gross)
    if explicit_vat is not None:
        vat_q = q2(explicit_vat)
        net_q = q2(gross_q - vat_q)
        return net_q, vat_q
    if vat_rate is not None and vat_rate > Decimal("0"):
        vat_q = q2(gross_q * vat_rate / (HUNDRED + vat_rate))
        net_q = q2(gross_q - vat_q)
        return net_q, vat_q
    if fallback_ratio_vat_over_gross is not None and fallback_ratio_vat_over_gross > Decimal("0"):
        vat_q = q2(gross_q * fallback_ratio_vat_over_gross)
        net_q = q2(gross_q - vat_q)
        return net_q, vat_q
    return gross_q, Decimal("0.00")


def split_multi_values(raw: str) -> list[str]:
    s = str(raw or "").strip()
    if not s:
        return []
    return [part.strip() for part in re.split(r"[|;,]", s) if part.strip()]


def audit_erir_ord(
    creatives_path: Path,
    ord_acts_path: Path,
    accounting_acts_path: Path | None = None,
    as_of: date | None = None,
) -> dict[str, Any]:
    effective_as_of = as_of or date.today()
    creative_rows, creatives_meta = read_tabular_file(creatives_path)
    ord_rows, ord_meta = read_tabular_file(ord_acts_path)

    if not has_any_column(creative_rows, CREATIVE_ALIASES["erid"]) and not has_any_column(creative_rows, CREATIVE_ALIASES["placement_id"]):
        raise ValueError("Creatives/placements file missing required column: erid or placement_id")
    if not has_any_column(ord_rows, ORD_ACT_ALIASES["act_number"]) or not has_any_column(ord_rows, ORD_ACT_ALIASES["act_amount"]):
        raise ValueError("ORD acts file missing required columns: act_number and act_amount")

    acc_rows: list[dict[str, str]] = []
    acc_meta: dict[str, str] | None = None
    if accounting_acts_path is not None:
        acc_rows, acc_meta = read_tabular_file(accounting_acts_path)
        if not has_any_column(acc_rows, ACCOUNTING_ACT_ALIASES["act_number"]) or not has_any_column(acc_rows, ACCOUNTING_ACT_ALIASES["amount"]):
            raise ValueError("Accounting acts file missing required columns: act_number and amount")

    findings: list[Finding] = []

    # Step 1: Collect registered creative erids if record_type distinguishes creatives vs placements
    registered_erids: set[str] = set()
    has_explicit_creative_registry = False
    for row in creative_rows:
        rtype = pick_field(row, CREATIVE_ALIASES["record_type"]).strip().lower()
        erid = pick_field(row, CREATIVE_ALIASES["erid"]).strip()
        if rtype in ("creative", "креатив", "registry", "реестр"):
            has_explicit_creative_registry = True
            if erid:
                registered_erids.add(erid)

    placements_checked = 0
    erir001_count = 0

    for row in creative_rows:
        rtype = pick_field(row, CREATIVE_ALIASES["record_type"]).strip().lower()
        if rtype in ("creative", "креатив", "registry", "реестр"):
            continue
        placements_checked += 1
        row_num = row.get("_row", "?")
        placement_id = pick_field(row, CREATIVE_ALIASES["placement_id"]) or pick_field(row, CREATIVE_ALIASES["creative_id"]) or f"row-{row_num}"
        creative_name = pick_field(row, CREATIVE_ALIASES["creative_name"]) or placement_id
        platform = pick_field(row, CREATIVE_ALIASES["platform"]) or "unknown"
        erid = pick_field(row, CREATIVE_ALIASES["erid"]).strip()
        status_raw = pick_field(row, CREATIVE_ALIASES["status"]).strip().lower().replace("ё", "е")
        is_active = is_live_status(status_raw)
        dm = parse_display_month(pick_field(row, CREATIVE_ALIASES["display_month"]))
        period_str = f"{dm[0]:04d}-{dm[1]:02d}" if dm else "unknown"
        impressions = parse_int_decimal(pick_field(row, CREATIVE_ALIASES["impressions"]), default=0)
        cost = parse_decimal(pick_field(row, CREATIVE_ALIASES["cost"]), default=Decimal("0.00"))
        assert cost is not None
        cost = q2(cost)

        # ERIR001: Active placement missing erid, malformed erid, or absent from registered creatives
        if is_active:
            erid_ok, erid_reason = validate_erid(erid)
            is_reg_flag = parse_bool(pick_field(row, CREATIVE_ALIASES["is_registered"]), default=True)
            not_in_registry = (has_explicit_creative_registry and erid_ok and erid not in registered_erids) or (is_reg_flag is False)
            if not erid_ok:
                erir001_count += 1
                findings.append(Finding(
                    rule_id="ERIR001",
                    severity="critical",
                    entity_type="placement",
                    entity_id=placement_id,
                    contractor_name=f"{creative_name} ({platform})",
                    period=period_str,
                    message=f"Активное размещение без валидного erid: {erid_reason}. Риск штрафа КоАП РФ ст. 14.3 ч. 15-16: 200 000 - 500 000 RUB.",
                    amount_impact_rub=KOAP_FINE_MIN_RUB,
                    recommendation="Немедленно зарегистрировать креатив в ОРД, получить erid-токен и добавить маркировку в рекламный материал и ссылку.",
                ))
            elif not_in_registry:
                erir001_count += 1
                findings.append(Finding(
                    rule_id="ERIR001",
                    severity="critical",
                    entity_type="placement",
                    entity_id=placement_id,
                    contractor_name=f"{creative_name} ({platform})",
                    period=period_str,
                    message=f"Токен erid '{erid}' отсутствует в реестре зарегистрированных креативов ОРД. Риск штрафа КоАП РФ ст. 14.3 ч. 15-16: 200 000 - 500 000 RUB.",
                    amount_impact_rub=KOAP_FINE_MIN_RUB,
                    recommendation="Проверить регистрацию креатива в кабинете ОРД и сопоставить erid с корректной записью креатива.",
                ))

        # ERIR003 (placements): Active placement with impressions > 0 missing monthly statistics ("вечный креатив" leak)
        stats_submitted_flag = parse_bool(pick_field(row, CREATIVE_ALIASES["stats_submitted"]), default=None)
        stats_date = parse_date(pick_field(row, CREATIVE_ALIASES["stats_submitted_date"]))
        if is_active and impressions is not None and impressions > 0:
            deadline = ord_submission_deadline(dm[0], dm[1]) if dm else None
            missing_stats = (stats_submitted_flag is False) or (stats_submitted_flag is None and stats_date is None)
            if missing_stats:
                if deadline is None or effective_as_of > deadline:
                    findings.append(Finding(
                        rule_id="ERIR003",
                        severity="high",
                        entity_type="placement",
                        entity_id=placement_id,
                        contractor_name=f"{creative_name} ({platform})",
                        period=period_str,
                        message=(
                            f"Активный креатив (показы: {impressions}) без поданной помесячной статистики в ОРД "
                            f"(утечка 'вечный креатив'{f', дедлайн {deadline.isoformat()}' if deadline else ''})."
                        ),
                        amount_impact_rub=cost,
                        recommendation="Подать ежемесячную статистику показов в ОРД за отчетный месяц или снять креатив с показа и закрыть статистику.",
                    ))
            elif stats_date is not None and deadline is not None and stats_date > deadline:
                late_days = (stats_date - deadline).days
                findings.append(Finding(
                    rule_id="ERIR003",
                    severity="high",
                    entity_type="placement",
                    entity_id=placement_id,
                    contractor_name=f"{creative_name} ({platform})",
                    period=period_str,
                    message=(
                        f"Статистика по креативу подана с просрочкой на {late_days} дн. "
                        f"(подано {stats_date.isoformat()}, срок до {deadline.isoformat()})."
                    ),
                    amount_impact_rub=cost,
                    recommendation="Соблюдать срок подачи статистики в ОРД: не позднее 30 календарных дней после окончания месяца показа.",
                ))

        # ERIR005: Zero/negative impressions or unit cost anomalies on paid placements
        if cost < Decimal("0.00"):
            findings.append(Finding(
                rule_id="ERIR005",
                severity="medium",
                entity_type="placement",
                entity_id=placement_id,
                contractor_name=f"{creative_name} ({platform})",
                period=period_str,
                message=f"Отрицательная стоимость размещения ({cost:.2f} RUB).",
                amount_impact_rub=abs(cost),
                recommendation="Проверить выгрузку расходов и корректировочные акты перед подачей в ОРД.",
            ))
        elif cost > Decimal("0.00"):
            if impressions is None or impressions <= 0:
                findings.append(Finding(
                    rule_id="ERIR005",
                    severity="medium",
                    entity_type="placement",
                    entity_id=placement_id,
                    contractor_name=f"{creative_name} ({platform})",
                    period=period_str,
                    message=f"Платное размещение ({cost:.2f} RUB) имеет нулевые или отрицательные показы ({impressions}).",
                    amount_impact_rub=cost,
                    recommendation="Сверить фактические показы на площадке: в статистике ОРД платный креатив с 0 показов вызывает вопросы при проверке.",
                ))
            else:
                cpm = q2((cost / Decimal(impressions)) * Decimal("1000"))
                if cpm > MAX_NORMAL_CPM_RUB or cpm < MIN_NORMAL_CPM_RUB:
                    findings.append(Finding(
                        rule_id="ERIR005",
                        severity="medium",
                        entity_type="placement",
                        entity_id=placement_id,
                        contractor_name=f"{creative_name} ({platform})",
                        period=period_str,
                        message=(
                            f"Аномальная стоимость единицы показа на платном размещении: "
                            f"расход {cost:.2f} RUB, показы {impressions}, CPM = {cpm:.2f} RUB."
                        ),
                        amount_impact_rub=cost,
                        recommendation="Проверить корректность единиц измерения (показы vs клики/переходы) и сумму разаллокации.",
                    ))

    # Step 2: Audit ORD acts, deallocations, deadlines, agency chains, INN checksums, duplicates, and 3% levy
    ord_acts_index: dict[tuple[str, str], dict[str, Any]] = {}
    ord_acts_by_num: dict[str, list[dict[str, Any]]] = {}

    total_act_gross = Decimal("0.00")
    total_act_net = Decimal("0.00")
    quarterly_levy_buckets: dict[str, dict[str, Decimal]] = {}
    act_levy_details: list[dict[str, Any]] = []

    # Pre-parse ORD rows and group by (norm_num, contractor_inn) to distinguish
    # multi-row deallocation exports from true duplicate acts.
    parsed_ord_rows: list[dict[str, Any]] = []
    grouped_indices: dict[tuple[str, str], list[int]] = {}
    for row in ord_rows:
        row_num = row.get("_row", "?")
        act_number = pick_field(row, ORD_ACT_ALIASES["act_number"]) or f"row-{row_num}"
        act_date = parse_date(pick_field(row, ORD_ACT_ALIASES["act_date"]))
        dm = parse_display_month(pick_field(row, ORD_ACT_ALIASES["display_month"]), fallback_date=act_date)
        period_str = f"{dm[0]:04d}-{dm[1]:02d}" if dm else "unknown"
        q_label = quarter_label(dm[0], dm[1]) if dm else "unknown"
        submitted_date = parse_date(pick_field(row, ORD_ACT_ALIASES["submitted_date"]))
        role_raw = pick_field(row, ORD_ACT_ALIASES["role"]).strip()
        role_norm = role_raw.lower().replace("ё", "е")
        is_agent = role_norm in AGENT_ROLES
        is_advertiser = role_norm in ADVERTISER_ROLES or (
            not is_agent
            and re.match(r"^(?:(?:конечн\w+|изначальн\w+)\s+)?(?:рекламодатель|advertiser)\b", role_norm) is not None
        )
        contractor_name = pick_field(row, ORD_ACT_ALIASES["contractor_name"]) or "Не указан"
        contractor_inn = normalize_inn(pick_field(row, ORD_ACT_ALIASES["contractor_inn"]))
        client_inn = normalize_inn(pick_field(row, ORD_ACT_ALIASES["client_inn"]))
        initial_contracts = split_multi_values(pick_field(row, ORD_ACT_ALIASES["initial_contract_number"]))
        initial_adv_inns = [normalize_inn(x) for x in split_multi_values(pick_field(row, ORD_ACT_ALIASES["initial_advertiser_inn"]))]

        act_amount_raw = parse_decimal(pick_field(row, ORD_ACT_ALIASES["act_amount"]), default=None)
        if act_amount_raw is None:
            raise ValueError(f"Invalid act_amount at ORD acts row {row_num} (act {act_number})")
        act_amount = q2(act_amount_raw)
        vat_rate = parse_vat_rate(pick_field(row, ORD_ACT_ALIASES["vat_rate"]))
        explicit_vat = parse_decimal(pick_field(row, ORD_ACT_ALIASES["vat_amount"]), default=None)
        net_amount, vat_amount = strip_vat(act_amount, vat_rate, explicit_vat)

        fallback_vat_ratio: Decimal | None = None
        if vat_rate == Decimal("0") and explicit_vat is not None and explicit_vat > Decimal("0") and act_amount > Decimal("0"):
            fallback_vat_ratio = explicit_vat / act_amount

        commission_gross = parse_decimal(pick_field(row, ORD_ACT_ALIASES["agency_commission"]), default=Decimal("0.00"))
        assert commission_gross is not None
        commission_gross = q2(commission_gross)
        commission_net, _ = strip_vat(
            commission_gross,
            vat_rate,
            explicit_vat=None,
            fallback_ratio_vat_over_gross=fallback_vat_ratio,
        )

        dealloc_raw = pick_field(row, ORD_ACT_ALIASES["deallocated_amounts"])
        dealloc_parsed = parse_deallocated_amounts(dealloc_raw)
        norm_num = normalize_act_number(act_number)
        dup_key = (norm_num, contractor_inn)

        idx_pos = len(parsed_ord_rows)
        parsed_ord_rows.append({
            "row_num": row_num,
            "act_number": act_number,
            "norm_num": norm_num,
            "dup_key": dup_key,
            "act_date": act_date,
            "dm": dm,
            "period_str": period_str,
            "q_label": q_label,
            "submitted_date": submitted_date,
            "role_raw": role_raw,
            "is_agent": is_agent,
            "is_advertiser": is_advertiser,
            "contractor_name": contractor_name,
            "contractor_inn": contractor_inn,
            "client_inn": client_inn,
            "initial_contracts": initial_contracts,
            "initial_adv_inns": initial_adv_inns,
            "act_amount": act_amount,
            "vat_rate": vat_rate,
            "explicit_vat": explicit_vat,
            "vat_amount": vat_amount,
            "net_amount": net_amount,
            "fallback_vat_ratio": fallback_vat_ratio,
            "commission_gross": commission_gross,
            "commission_net": commission_net,
            "dealloc_parsed": dealloc_parsed,
        })
        grouped_indices.setdefault(dup_key, []).append(idx_pos)

    # Build logical acts: either a merged multi-row deallocation act or individual acts (with duplicates flagged)
    logical_acts: list[dict[str, Any]] = []
    for dup_key, idxs in grouped_indices.items():
        if len(idxs) == 1:
            rec = dict(parsed_ord_rows[idxs[0]])
            rec["is_duplicate"] = False
            rec["first_row_num"] = rec["row_num"]
            logical_acts.append(rec)
            continue

        group_rows = [parsed_ord_rows[i] for i in idxs]
        first = group_rows[0]
        all_have_dealloc = all(r["dealloc_parsed"] is not None for r in group_rows)
        distinct_act_amounts = sorted({r["act_amount"] for r in group_rows})
        act_amount_inconsistent = False
        sum_slice_act_amounts = False
        if all_have_dealloc:
            row_dealloc_sums = [r["dealloc_parsed"][1] for r in group_rows]
            combined_dealloc_sum = q2(sum(row_dealloc_sums, Decimal("0.00")))
            if len(distinct_act_amounts) == 1:
                all_equal_full_act = all(
                    q2(abs(s - first["act_amount"])) <= DEALLOCATION_TOLERANCE for s in row_dealloc_sums
                )
                any_partial = any(s < first["act_amount"] for s in row_dealloc_sums)
                sum_matches_act = q2(abs(combined_dealloc_sum - first["act_amount"])) <= DEALLOCATION_TOLERANCE
                is_multirow_dealloc = (sum_matches_act or any_partial) and not all_equal_full_act
            else:
                # If each row's act_amount equals its own slice deallocation, sum act_amounts; otherwise flag inconsistency
                all_row_act_equals_slice = all(
                    q2(abs(r["dealloc_parsed"][1] - r["act_amount"])) <= DEALLOCATION_TOLERANCE
                    for r in group_rows
                )
                if all_row_act_equals_slice:
                    is_multirow_dealloc = True
                    sum_slice_act_amounts = True
                else:
                    is_multirow_dealloc = True
                    act_amount_inconsistent = True
        else:
            is_multirow_dealloc = False

        if is_multirow_dealloc:
            merged = dict(first)
            merged["is_duplicate"] = False
            merged["first_row_num"] = first["row_num"]
            merged["act_amount_inconsistent"] = act_amount_inconsistent
            merged["distinct_act_amounts"] = distinct_act_amounts
            if sum_slice_act_amounts:
                total_act_amt = q2(sum((r["act_amount"] for r in group_rows), Decimal("0.00")))
                total_vat_amt = q2(sum((r["vat_amount"] for r in group_rows), Decimal("0.00")))
                total_net_amt = q2(sum((r["net_amount"] for r in group_rows), Decimal("0.00")))
                merged["act_amount"] = total_act_amt
                merged["vat_amount"] = total_vat_amt
                merged["net_amount"] = total_net_amt
            all_vals: list[Decimal] = []
            all_contracts: list[str] = []
            all_adv_inns: list[str] = []
            slice_missing_contracts_rows: list[str] = []
            slice_missing_adv_inns_rows: list[str] = []
            nonzero_comms: list[Decimal] = []
            for r in group_rows:
                if r["dealloc_parsed"] is not None:
                    all_vals.extend(r["dealloc_parsed"][0])
                if not r["initial_contracts"]:
                    slice_missing_contracts_rows.append(str(r["row_num"]))
                else:
                    for c in r["initial_contracts"]:
                        if c not in all_contracts:
                            all_contracts.append(c)
                if not r["initial_adv_inns"]:
                    slice_missing_adv_inns_rows.append(str(r["row_num"]))
                else:
                    for a_inn in r["initial_adv_inns"]:
                        if a_inn not in all_adv_inns:
                            all_adv_inns.append(a_inn)
                if r["commission_gross"] > Decimal("0.00"):
                    nonzero_comms.append(r["commission_gross"])
            merged["dealloc_parsed"] = (all_vals, q2(sum(all_vals, Decimal("0.00"))))
            merged["initial_contracts"] = all_contracts
            merged["initial_adv_inns"] = all_adv_inns
            merged["slice_missing_contracts_rows"] = slice_missing_contracts_rows
            merged["slice_missing_adv_inns_rows"] = slice_missing_adv_inns_rows
            # If commission is repeated identically on each row, take it once; if split across rows, sum it
            if nonzero_comms:
                if len(set(nonzero_comms)) == 1 and len(nonzero_comms) == len(group_rows):
                    eff_comm_gross = nonzero_comms[0]
                elif len(nonzero_comms) == 1:
                    eff_comm_gross = nonzero_comms[0]
                else:
                    eff_comm_gross = q2(sum(nonzero_comms, Decimal("0.00")))
                merged["commission_gross"] = eff_comm_gross
                merged["commission_net"], _ = strip_vat(
                    eff_comm_gross,
                    first["vat_rate"],
                    explicit_vat=None,
                    fallback_ratio_vat_over_gross=first["fallback_vat_ratio"],
                )
            logical_acts.append(merged)
        else:
            for pos, r in enumerate(group_rows):
                rec = dict(r)
                rec["is_duplicate"] = pos > 0
                rec["first_row_num"] = first["row_num"]
                logical_acts.append(rec)

    for rec in logical_acts:
        act_number = rec["act_number"]
        norm_num = rec["norm_num"]
        dup_key = rec["dup_key"]
        dm = rec["dm"]
        period_str = rec["period_str"]
        q_label = rec["q_label"]
        submitted_date = rec["submitted_date"]
        role_raw = rec["role_raw"]
        is_agent = rec["is_agent"]
        is_advertiser = rec["is_advertiser"]
        contractor_name = rec["contractor_name"]
        contractor_inn = rec["contractor_inn"]
        client_inn = rec["client_inn"]
        initial_contracts = rec["initial_contracts"]
        initial_adv_inns = rec["initial_adv_inns"]
        act_amount = rec["act_amount"]
        vat_amount = rec["vat_amount"]
        net_amount = rec["net_amount"]
        commission_net = rec["commission_net"]
        dealloc_parsed = rec["dealloc_parsed"]
        is_duplicate = rec["is_duplicate"]

        # Duplicate check (ERIR004)
        if is_duplicate:
            findings.append(Finding(
                rule_id="ERIR004",
                severity="high",
                entity_type="ord_act",
                entity_id=act_number,
                contractor_name=contractor_name,
                period=period_str,
                message=(
                    f"Дубликат акта ОРД (номер '{act_number}', ИНН '{contractor_inn}', ранее в строке {rec['first_row_num']}): "
                    f"риск двойного начисления сбора 3% по ст. 18.2 38-ФЗ."
                ),
                amount_impact_rub=q2(net_amount * LEVY_RATE),
                recommendation="Удалить дублирующий акт в ОРД, чтобы исключить двойной учет базы рекламного сбора 3%.",
            ))

        # FNS INN checksum validation (ERIR004)
        inn_valid, inn_reason = validate_fns_inn(contractor_inn)
        if not inn_valid:
            findings.append(Finding(
                rule_id="ERIR004",
                severity="high",
                entity_type="ord_act",
                entity_id=act_number,
                contractor_name=contractor_name,
                period=period_str,
                message=f"Некорректный ИНН контрагента в акте ОРД: {inn_reason}.",
                amount_impact_rub=Decimal("0.00"),
                recommendation="Исправить ИНН контрагента по выписке ЕГРЮЛ/ЕГРИП и переподать сведения в ОРД.",
            ))

        if client_inn:
            c_ok, c_reason = validate_fns_inn(client_inn)
            if not c_ok:
                findings.append(Finding(
                    rule_id="ERIR004",
                    severity="high",
                    entity_type="ord_act",
                    entity_id=act_number,
                    contractor_name=contractor_name,
                    period=period_str,
                    message=f"Некорректный ИНН заказчика в акте ОРД: {c_reason}.",
                    amount_impact_rub=Decimal("0.00"),
                    recommendation="Исправить ИНН заказчика в карточке договора ОРД.",
                ))

        # Deallocation check (ERIR002)
        dealloc_mismatch = False
        if rec.get("act_amount_inconsistent"):
            dealloc_mismatch = True
            amts_str = ", ".join(f"{a:.2f}" for a in rec.get("distinct_act_amounts", []))
            findings.append(Finding(
                rule_id="ERIR002",
                severity="critical",
                entity_type="ord_act",
                entity_id=act_number,
                contractor_name=contractor_name,
                period=period_str,
                message=(
                    f"Несогласованная сумма акта ОРД в строках разаллокации ({amts_str} RUB): "
                    f"для одного акта указаны разные итоговые суммы."
                ),
                amount_impact_rub=act_amount,
                recommendation="Привести сумму акта к единому значению во всех строках выгрузки ОРД и сверить с первичным актом.",
            ))
        if dealloc_parsed is not None:
            _, dealloc_sum = dealloc_parsed
            diff = q2(abs(dealloc_sum - act_amount))
            if diff > DEALLOCATION_TOLERANCE:
                dealloc_mismatch = True
                findings.append(Finding(
                    rule_id="ERIR002",
                    severity="critical",
                    entity_type="ord_act",
                    entity_id=act_number,
                    contractor_name=contractor_name,
                    period=period_str,
                    message=(
                        f"Расхождение разаллокации акта ОРД: сумма разаллокаций {dealloc_sum:.2f} RUB != "
                        f"сумма акта {act_amount:.2f} RUB (отклонение {diff:.2f} RUB > 0.01 RUB)."
                    ),
                    amount_impact_rub=diff,
                    recommendation="Выровнять суммы разаллокаций по изначальным договорам в акте ОРД до точного совпадения с суммой акта.",
                ))
        else:
            if is_agent:
                dealloc_mismatch = True
                findings.append(Finding(
                    rule_id="ERIR002",
                    severity="critical",
                    entity_type="ord_act",
                    entity_id=act_number,
                    contractor_name=contractor_name,
                    period=period_str,
                    message="Отсутствует разаллокация по агентскому акту ОРД.",
                    amount_impact_rub=act_amount,
                    recommendation="Заполнить блок разаллокации по изначальным договорам рекламодателей в акте ОРД.",
                ))

        # Late ORD submission check (ERIR003)
        if dm is not None:
            deadline = ord_submission_deadline(dm[0], dm[1])
            if submitted_date is not None:
                if submitted_date > deadline:
                    late_days = (submitted_date - deadline).days
                    findings.append(Finding(
                        rule_id="ERIR003",
                        severity="high",
                        entity_type="ord_act",
                        entity_id=act_number,
                        contractor_name=contractor_name,
                        period=period_str,
                        message=(
                            f"Нарушен срок подачи акта в ОРД (+{late_days} дн.): "
                            f"подано {submitted_date.isoformat()}, предельный срок {deadline.isoformat()} (конец месяца + 30 дн., с учетом ст. 193 ГК РФ)."
                        ),
                        amount_impact_rub=act_amount,
                        recommendation="Подавать акты и статистику в ОРД не позднее 30 календарных дней после окончания месяца показа.",
                    ))
            elif effective_as_of > deadline:
                overdue_days = (effective_as_of - deadline).days
                findings.append(Finding(
                    rule_id="ERIR003",
                    severity="high",
                    entity_type="ord_act",
                    entity_id=act_number,
                    contractor_name=contractor_name,
                    period=period_str,
                    message=(
                        f"Акт ОРД не подан в срок (просрочка {overdue_days} дн. на {effective_as_of.isoformat()}, "
                        f"дедлайн {deadline.isoformat()})."
                    ),
                    amount_impact_rub=act_amount,
                    recommendation="Немедленно загрузить и подписать акт в кабинете ОРД.",
                ))

        # Agency chain check (ERIR004) - validates per-slice initial contracts/INNs and total act commission
        agency_chain_broken = False
        if is_agent:
            missing_parts: list[str] = []
            slice_missing_contracts = rec.get("slice_missing_contracts_rows") or []
            slice_missing_adv_inns = rec.get("slice_missing_adv_inns_rows") or []
            if not initial_contracts:
                missing_parts.append("отсутствует номер изначального договора")
            elif slice_missing_contracts:
                missing_parts.append(
                    f"отсутствует номер изначального договора в строках разаллокации {', '.join(slice_missing_contracts)}"
                )
            if not initial_adv_inns:
                missing_parts.append("отсутствует ИНН изначального рекламодателя")
            else:
                if slice_missing_adv_inns:
                    missing_parts.append(
                        f"отсутствует ИНН изначального рекламодателя в строках разаллокации {', '.join(slice_missing_adv_inns)}"
                    )
                for adv_inn in initial_adv_inns:
                    adv_inn_ok, adv_inn_reason = validate_fns_inn(adv_inn)
                    if not adv_inn_ok:
                        missing_parts.append(f"некорректный ИНН изначального рекламодателя ({adv_inn_reason})")
            if rec["commission_gross"] > act_amount:
                missing_parts.append(
                    f"комиссия агента ({rec['commission_gross']:.2f} RUB) превышает общую сумму акта ({act_amount:.2f} RUB)"
                )
            if missing_parts:
                agency_chain_broken = True
                full_levy = q2(net_amount * LEVY_RATE)
                comm_levy = q2(commission_net * LEVY_RATE)
                overcharge = max(Decimal("0.00"), q2(full_levy - comm_levy))
                findings.append(Finding(
                    rule_id="ERIR004",
                    severity="high",
                    entity_type="ord_act",
                    entity_id=act_number,
                    contractor_name=contractor_name,
                    period=period_str,
                    message=(
                        f"Разрыв агентской цепочки ({'; '.join(missing_parts)}): "
                        f"риск начисления 3% сбора со всего бюджета ({full_levy:.2f} RUB) вместо комиссии ({comm_levy:.2f} RUB)."
                    ),
                    amount_impact_rub=overcharge,
                    recommendation="Указать изначальный договор и валидный ИНН рекламодателя в разаллокации ОРД.",
                ))

        # 3% Quarterly Ad Levy calculation (Art. 18.2 38-FZ)
        # Pure 'Рекламодатель' rows are exempt; quarterly totals rounded once per quarter on accumulated base.
        if not is_duplicate:
            total_act_gross = q2(total_act_gross + act_amount)
            total_act_net = q2(total_act_net + net_amount)
            if is_advertiser and not is_agent:
                levy_base = Decimal("0.00")
                overcharge_base = Decimal("0.00")
                levy_expected_act = Decimal("0.00")
                levy_overcharge_act = Decimal("0.00")
            elif is_agent:
                levy_base = commission_net
                levy_expected_act = q2(commission_net * LEVY_RATE)
                chain_invalid = agency_chain_broken or dealloc_mismatch
                if chain_invalid:
                    overcharge_base = max(Decimal("0.00"), q2(net_amount - commission_net))
                    levy_full = q2(net_amount * LEVY_RATE)
                    levy_overcharge_act = max(Decimal("0.00"), q2(levy_full - levy_expected_act))
                else:
                    overcharge_base = Decimal("0.00")
                    levy_overcharge_act = Decimal("0.00")
            else:
                levy_base = net_amount
                overcharge_base = Decimal("0.00")
                levy_expected_act = q2(net_amount * LEVY_RATE)
                levy_overcharge_act = Decimal("0.00")

            q_bucket = quarterly_levy_buckets.setdefault(
                q_label,
                {
                    "act_gross_rub": Decimal("0.00"),
                    "act_net_rub": Decimal("0.00"),
                    "levy_base_rub": Decimal("0.00"),
                    "overcharge_base_rub": Decimal("0.00"),
                },
            )
            q_bucket["act_gross_rub"] = q2(q_bucket["act_gross_rub"] + act_amount)
            q_bucket["act_net_rub"] = q2(q_bucket["act_net_rub"] + net_amount)
            q_bucket["levy_base_rub"] = q2(q_bucket["levy_base_rub"] + levy_base)
            q_bucket["overcharge_base_rub"] = q2(q_bucket["overcharge_base_rub"] + overcharge_base)

            act_levy_details.append({
                "act_number": act_number,
                "contractor_name": contractor_name,
                "contractor_inn": contractor_inn,
                "role": role_raw or "direct",
                "is_agent": is_agent,
                "is_advertiser_exempt": is_advertiser and not is_agent,
                "quarter": q_label,
                "act_gross_rub": f"{act_amount:.2f}",
                "vat_amount_rub": f"{vat_amount:.2f}",
                "act_net_rub": f"{net_amount:.2f}",
                "agency_commission_net_rub": f"{commission_net:.2f}",
                "levy_3pct_expected_rub": f"{levy_expected_act:.2f}",
                "levy_overcharge_risk_rub": f"{levy_overcharge_act:.2f}",
            })

            rec_info = {
                "act_number": act_number,
                "contractor_inn": contractor_inn,
                "contractor_name": contractor_name,
                "act_amount": act_amount,
                "period": period_str,
                "matched_in_1c": False,
            }
            ord_acts_index[dup_key] = rec_info
            ord_acts_by_num.setdefault(norm_num, []).append(rec_info)

    # Finalize quarterly-rounded levy totals
    quarterly_levy: dict[str, dict[str, Decimal]] = {}
    total_levy_expected = Decimal("0.00")
    total_levy_overcharge_risk = Decimal("0.00")
    for q_label, qb in sorted(quarterly_levy_buckets.items()):
        q_levy = q2(qb["levy_base_rub"] * LEVY_RATE)
        q_over = q2(qb["overcharge_base_rub"] * LEVY_RATE)
        total_levy_expected = q2(total_levy_expected + q_levy)
        total_levy_overcharge_risk = q2(total_levy_overcharge_risk + q_over)
        quarterly_levy[q_label] = {
            "act_gross_rub": qb["act_gross_rub"],
            "act_net_rub": qb["act_net_rub"],
            "levy_3pct_expected_rub": q_levy,
            "levy_overcharge_risk_rub": q_over,
        }

    # Step 3: Optional reconciliation with 1C accounting acts (ERIR002)
    if accounting_acts_path is not None:
        for row in acc_rows:
            row_num = row.get("_row", "?")
            acc_num = pick_field(row, ACCOUNTING_ACT_ALIASES["act_number"]) or f"1c-row-{row_num}"
            acc_date = parse_date(pick_field(row, ACCOUNTING_ACT_ALIASES["act_date"]))
            acc_period = f"{acc_date.year:04d}-{acc_date.month:02d}" if acc_date else "unknown"
            acc_inn = normalize_inn(pick_field(row, ACCOUNTING_ACT_ALIASES["contractor_inn"]))
            acc_name = pick_field(row, ACCOUNTING_ACT_ALIASES["contractor_name"]) or "Не указан"
            acc_amount_raw = parse_decimal(pick_field(row, ACCOUNTING_ACT_ALIASES["amount"]), default=None)
            if acc_amount_raw is None:
                raise ValueError(f"Invalid amount at 1C accounting acts row {row_num} (act {acc_num})")
            acc_amount = q2(acc_amount_raw)

            norm_num = normalize_act_number(acc_num)
            matched = ord_acts_index.get((norm_num, acc_inn))
            if matched is None and norm_num in ord_acts_by_num and len(ord_acts_by_num[norm_num]) == 1:
                candidate = ord_acts_by_num[norm_num][0]
                # Never match by act_number alone when both sides have different non-empty contractor_inns
                if not acc_inn or not candidate["contractor_inn"] or acc_inn == candidate["contractor_inn"]:
                    matched = candidate

            if matched is None:
                findings.append(Finding(
                    rule_id="ERIR002",
                    severity="critical",
                    entity_type="accounting_act",
                    entity_id=acc_num,
                    contractor_name=acc_name,
                    period=acc_period,
                    message=(
                        f"Акт из 1С '{acc_num}' (ИНН '{acc_inn}', сумма {acc_amount:.2f} RUB) "
                        f"отсутствует в реестре актов ОРД."
                    ),
                    amount_impact_rub=acc_amount,
                    recommendation="Проверить, относится ли акт 1С к интернет-рекламе, и загрузить его в ОРД.",
                ))
            else:
                matched["matched_in_1c"] = True
                diff = q2(abs(matched["act_amount"] - acc_amount))
                if diff > DEALLOCATION_TOLERANCE:
                    findings.append(Finding(
                        rule_id="ERIR002",
                        severity="critical",
                        entity_type="accounting_act",
                        entity_id=acc_num,
                        contractor_name=acc_name,
                        period=matched["period"],
                        message=(
                            f"Расхождение суммы акта ОРД и 1С: в ОРД {matched['act_amount']:.2f} RUB, "
                            f"в 1С {acc_amount:.2f} RUB (разница {diff:.2f} RUB)."
                        ),
                        amount_impact_rub=diff,
                        recommendation="Сверить первичный закрывающий акт в 1С с данными ОРД и подать корректировку.",
                    ))

        for ord_info in ord_acts_index.values():
            if not ord_info["matched_in_1c"]:
                findings.append(Finding(
                    rule_id="ERIR002",
                    severity="critical",
                    entity_type="ord_act",
                    entity_id=ord_info["act_number"],
                    contractor_name=ord_info["contractor_name"],
                    period=ord_info["period"],
                    message=(
                        f"Акт ОРД '{ord_info['act_number']}' (ИНН '{ord_info['contractor_inn']}', "
                        f"сумма {ord_info['act_amount']:.2f} RUB) отсутствует в выгрузке 1С."
                    ),
                    amount_impact_rub=ord_info["act_amount"],
                    recommendation="Проверить проведение акта в бухгалтерии 1С или удалить ошибочный акт в ОРД.",
                ))

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.rule_id, f.entity_id))

    counts_by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    counts_by_rule = {"ERIR001": 0, "ERIR002": 0, "ERIR003": 0, "ERIR004": 0, "ERIR005": 0}
    for f in findings:
        counts_by_severity[f.severity] = counts_by_severity.get(f.severity, 0) + 1
        counts_by_rule[f.rule_id] = counts_by_rule.get(f.rule_id, 0) + 1

    koap_fine_min_total = q2(KOAP_FINE_MIN_RUB * Decimal(erir001_count))
    koap_fine_max_total = q2(KOAP_FINE_MAX_RUB * Decimal(erir001_count))

    quarterly_json = {
        q: {k: f"{v:.2f}" for k, v in bucket.items()}
        for q, bucket in sorted(quarterly_levy.items())
    }

    return {
        "meta": {
            "as_of": effective_as_of.isoformat(),
            "creatives_file": str(creatives_path),
            "creatives_format": creatives_meta,
            "ord_acts_file": str(ord_acts_path),
            "ord_acts_format": ord_meta,
            "accounting_acts_file": str(accounting_acts_path) if accounting_acts_path else None,
            "accounting_acts_format": acc_meta,
        },
        "summary": {
            "placements_checked": placements_checked,
            "ord_acts_checked": len(ord_rows),
            "accounting_acts_checked": len(acc_rows),
            "total_findings": len(findings),
            "counts_by_severity": counts_by_severity,
            "counts_by_rule": counts_by_rule,
            "total_act_gross_rub": f"{total_act_gross:.2f}",
            "total_act_net_rub": f"{total_act_net:.2f}",
            "levy_3pct_expected_rub": f"{total_levy_expected:.2f}",
            "levy_overcharge_risk_rub": f"{total_levy_overcharge_risk:.2f}",
            "koap_art14_3_fine_risk_min_rub": f"{koap_fine_min_total:.2f}",
            "koap_art14_3_fine_risk_max_rub": f"{koap_fine_max_total:.2f}",
        },
        "quarterly_levy_3pct": quarterly_json,
        "act_levy_details": act_levy_details,
        "findings": [f.to_dict() for f in findings],
    }


def write_outputs(report: dict[str, Any], out_dir: Path) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "erir_ord_audit.json"
    md_path = out_dir / "erir_ord_audit.md"
    csv_path = out_dir / "erir_ord_audit.csv"

    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # Write CSV with formula injection protection
    csv_fields = [
        "rule_id",
        "severity",
        "entity_type",
        "entity_id",
        "contractor_name",
        "period",
        "amount_impact_rub",
        "message",
        "recommendation",
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.writer(fh, delimiter=";")
        writer.writerow(csv_fields)
        for item in report["findings"]:
            writer.writerow([sanitize_csv_cell(item.get(col, "")) for col in csv_fields])

    # Write Markdown report
    s = report["summary"]
    lines = [
        "# Аудит маркировки рекламы ЕРИР / ОРД / erid и сбора 3% (38-ФЗ ст. 18.1, 18.2)",
        "",
        f"- Дата проверки (`as_of`): `{report['meta']['as_of']}`",
        f"- Проверено размещений: **{s['placements_checked']}**",
        f"- Проверено актов ОРД: **{s['ord_acts_checked']}**",
        f"- Проверено актов 1С: **{s['accounting_acts_checked']}**",
        f"- Всего выявлено нарушений: **{s['total_findings']}** "
        f"(critical: {s['counts_by_severity']['critical']}, high: {s['counts_by_severity']['high']}, "
        f"medium: {s['counts_by_severity']['medium']})",
        "",
        "## Сбор 3% за интернет-рекламу (ст. 18.2 38-ФЗ)",
        "",
        f"- Оборот по актам ОРД (с НДС): **{s['total_act_gross_rub']} RUB**",
        f"- База по актам ОРД (без НДС): **{s['total_act_net_rub']} RUB**",
        f"- Ожидаемый сбор 3% (`levy_3pct_expected_rub`): **{s['levy_3pct_expected_rub']} RUB**",
        f"- Риск переплаты сбора 3% при разрыве агентской цепочки (`levy_overcharge_risk_rub`): **{s['levy_overcharge_risk_rub']} RUB**",
        f"- Риск штрафов КоАП РФ ст. 14.3 ч. 15-16 (ERIR001): **{s['koap_art14_3_fine_risk_min_rub']} - {s['koap_art14_3_fine_risk_max_rub']} RUB**",
        "",
    ]

    if report["quarterly_levy_3pct"]:
        lines.extend([
            "### Поквартальная сводка сбора 3%",
            "",
            "| Квартал | Сумма актов (с НДС) | База (без НДС) | Ожидаемый сбор 3% | Риск переплаты 3% |",
            "|---|---:|---:|---:|---:|",
        ])
        for q, bucket in report["quarterly_levy_3pct"].items():
            lines.append(
                f"| {q} | {bucket['act_gross_rub']} | {bucket['act_net_rub']} | "
                f"{bucket['levy_3pct_expected_rub']} | {bucket['levy_overcharge_risk_rub']} |"
            )
        lines.append("")

    lines.extend([
        "## Нарушения по правилам ERIR001-ERIR005",
        "",
    ])
    if not report["findings"]:
        lines.append("Нарушений не выявлено. Маркировка erid, разаллокации актов и сроки подачи в ОРД в порядке.")
    else:
        lines.extend([
            "| Правило | Уровень | Объект | Период | Влияние (RUB) | Описание |",
            "|---|---|---|---|---:|---|",
        ])
        for f in report["findings"]:
            msg_clean = str(f["message"]).replace("|", "/")
            ent_clean = f"{f['entity_id']} ({f['contractor_name']})".replace("|", "/")
            lines.append(
                f"| {f['rule_id']} | {f['severity']} | {ent_clean} | {f['period']} | "
                f"{f['amount_impact_rub']} | {msg_clean} |"
            )
    lines.append("")
    md_path.write_text("\n".join(lines), encoding="utf-8")

    return {"json": json_path, "md": md_path, "csv": csv_path}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Детерминированный аудит маркировки рекламы ЕРИР/ОРД/erid и 3% сбора (38-ФЗ ст. 18.1, 18.2)."
    )
    parser.add_argument("--creatives", required=True, type=Path, help="Путь к файлу креативов и размещений (.csv/.tsv/.xlsx)")
    parser.add_argument("--ord-acts", required=True, type=Path, help="Путь к файлу актов ОРД и разаллокаций (.csv/.tsv/.xlsx)")
    parser.add_argument("--accounting-acts", type=Path, default=None, help="Опционально: путь к файлу актов из 1С (.csv/.tsv/.xlsx)")
    parser.add_argument("--as-of", type=str, default=None, help="Дата проверки YYYY-MM-DD (по умолчанию сегодня)")
    parser.add_argument("--out-dir", type=Path, default=Path("erir_ord_audit_out"), help="Директория для сохранения отчетов")
    parser.add_argument("--strict", action="store_true", help="Вернуть код выхода 2 при наличии нарушений critical или high")

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 1

    as_of_date: date | None = None
    if args.as_of:
        as_of_date = parse_date(args.as_of)
        if as_of_date is None:
            print(f"Invalid --as-of date: {args.as_of!r} (expected YYYY-MM-DD)", file=sys.stderr)
            return 1

    try:
        report = audit_erir_ord(
            creatives_path=args.creatives,
            ord_acts_path=args.ord_acts,
            accounting_acts_path=args.accounting_acts,
            as_of=as_of_date,
        )
        paths = write_outputs(report, args.out_dir)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"Audit error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001 - any unexpected input problem is a CLI input error
        print(f"Audit error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps({
        "status": "ok",
        "outputs": {k: str(v) for k, v in paths.items()},
        "summary": report["summary"],
    }, ensure_ascii=False, indent=2))

    if args.strict:
        sev = report["summary"]["counts_by_severity"]
        if sev.get("critical", 0) > 0 or sev.get("high", 0) > 0:
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
