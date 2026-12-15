#!/usr/bin/env python3
"""Deterministic audit of Bitrix24 / amoCRM deal & lead exports (CSV, TSV, XLSX)."""
from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
import urllib.parse
import xml.etree.ElementTree as ET
import zipfile
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any

TOOL_NAME = "b24-amo-crm-export-audit"
TOOL_VERSION = "1.0.0"

QUANT_2 = Decimal("0.01")
D_ZERO = Decimal("0.00")

# Regex patterns
SCI_NOTATION_RE = re.compile(r"^[+-]?\d+(?:[.,]\d+)?[eE][+-]?\d+$")
URL_ENCODED_RE = re.compile(r"%[0-9A-Fa-f]{2}")
CYRILLIC_RE = re.compile(r"[\u0400-\u04FF]")
LATIN_RE = re.compile(r"[A-Za-z]")
NEG_NUMBER_RE = re.compile(r"^-?\d+(?:[.,]\d+)?$")
VALID_PHONE_CELL_RE = re.compile(r"^\+\d{10,15}(?:,\s*\+\d{10,15})*$")
CELL_REF_RE = re.compile(r"^([A-Za-z]+)(\d+)$")
PHONE_SPLIT_RE = re.compile(
    r"(?:[;/|\n]+|,(?!\d+[eE][+-]?\d+|\s*(?:доб\.?|вн\.?|ext\.?|extension)\b))",
    re.IGNORECASE,
)
PHONE_EXT_RE = re.compile(r"(?:,?\s*(?:доб\.?|вн\.?|ext\.?|extension)\s*\d+)\s*$", re.IGNORECASE)
PHONE_EXT_ONLY_RE = re.compile(r"^(?:доб\.?|вн\.?|ext\.?|extension)\s*\d+$", re.IGNORECASE)
HEADER_CURRENCY_SUFFIX_RE = re.compile(
    r"(?:,\s*(?:руб\.?|₽|rub|usd|eur|р\.?)|\s*\(\s*(?:руб\.?|₽|rub|usd|eur|р\.?)\s*\))\s*$",
    re.IGNORECASE,
)
CYRILLIC_HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p",
    "с": "c", "у": "y", "х": "x", "к": "k",
    "м": "m", "т": "t", "в": "b", "н": "h",
})
EMAIL_SPLIT_RE = re.compile(r"[,;/|\s]+")
EXCEL_ERROR_TOKENS = frozenset({"#n/a", "#div/0!", "#value!", "#ref!", "#name?", "#num!", "#null!"})

# Canonical column aliases (normalized: lower, stripped, single spaces, ё->е)
HEADER_ALIASES: dict[str, set[str]] = {
    "id": {
        "id", "ид", "код", "номер", "id сделки", "номер сделки", "id лида",
        "deal id", "lead id", "record id",
    },
    "title": {
        "название", "сделка", "название сделки", "наименование", "лид",
        "название лида", "deal", "title", "name", "deal name", "lead name",
    },
    "stage": {
        "стадия", "этап", "этап сделки", "стадия сделки", "статус",
        "статус лида", "stage", "status", "pipeline stage", "stage_id",
    },
    "amount": {
        "сумма", "бюджет", "сумма сделки", "стоимость", "выручка",
        "amount", "budget", "opportunity", "price", "sum",
    },
    "phone": {
        "телефон", "рабочий телефон", "мобильный телефон", "телефон контакта",
        "телефоны", "тел", "тел.", "phone", "work phone", "mobile",
        "mobile phone", "tel", "contact phone",
    },
    "email": {
        "email", "e-mail", "почта", "эл. почта", "электронная почта",
        "рабочий email", "рабочий e-mail", "work email", "mail", "contact email",
    },
    "inn": {
        "инн", "инн компании", "инн клиента", "инн контрагента",
        "inn", "tax id", "company inn",
    },
    "responsible": {
        "ответственный", "менеджер", "ответственный за сделку",
        "ответственный менеджер", "assigned", "responsible", "owner",
        "manager", "assigned_by_id",
    },
    "modified_date": {
        "дата изменения", "дата обновления", "изменено", "обновлено",
        "последнее изменение", "modified", "updated", "date_modify",
        "date modify", "updated_at", "modified_at", "last modified",
    },
    "created_date": {
        "дата создания", "создано", "created", "date_create",
        "date create", "created_at",
    },
    "utm_source": {
        "utm_source", "utm source", "источник utm", "utm-source",
    },
    "utm_medium": {
        "utm_medium", "utm medium", "канал utm", "utm-medium",
    },
    "utm_campaign": {
        "utm_campaign", "utm campaign", "кампания utm", "utm-campaign",
    },
}

CLOSED_WON_KEYWORDS = (
    "успешно реализовано",
    "сделка успешна",
    "выиграна",
    "оплачено",
    "закрыто и реализовано",
    "closed won",
    "closed_won",
    "won",
    "success",
)

CLOSED_LOST_KEYWORDS = (
    "закрыто и не реализовано",
    "сделка провалена",
    "провалена",
    "проиграна",
    "отказ",
    "некачественный лид",
    "спам",
    "closed lost",
    "closed_lost",
    "lost",
    "lose",
    "fail",
    "junk",
)

LATE_STAGE_KEYWORDS = (
    "кп",
    "коммерческое предложение",
    "счет",
    "договор",
    "переговоры",
    "согласование",
    "invoice",
    "proposal",
    "contract",
    "negotiation",
)

UNASSIGNED_TOKENS = {
    "", "-", "--", "none", "null", "n/a", "не назначен", "не указан",
    "без ответственного", "unassigned",
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def q2(value: Decimal) -> Decimal:
    return value.quantize(QUANT_2, rounding=ROUND_HALF_UP)


def normalize_header(raw: str) -> str:
    cleaned = raw.replace("\ufeff", "").strip().lower().replace("ё", "е")
    return re.sub(r"\s+", " ", cleaned)


def _normalize_header_alias(raw: str) -> str:
    norm = normalize_header(raw)
    return HEADER_CURRENCY_SUFFIX_RE.sub("", norm).strip()


def _display_path(path: Path) -> str:
    if path.is_absolute():
        try:
            return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
        except ValueError:
            return path.name
    return path.as_posix()


def sanitize_csv_cell(value: Any) -> str:
    """Protect CSV output from CSV Formula Injection while keeping valid phones and numbers clean."""
    text = "" if value is None else str(value)
    if not text:
        return ""
    if NEG_NUMBER_RE.match(text) or VALID_PHONE_CELL_RE.match(text):
        return text
    if text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def parse_decimal_amount(raw: str) -> Decimal:
    text = (raw or "").strip()
    if not text or text in ("-", "--") or text.lower() in EXCEL_ERROR_TOKENS:
        return D_ZERO
    # Strip Bitrix24 "|RUB", "|USD", "|EUR", "|BYN", "|KZT" currency suffix
    cleaned = re.sub(r"(?i)\|\s*(?:rub|usd|eur|byn|kzt|rur)\b", "", text)
    # Remove currency symbols, non-breaking spaces, regular spaces
    cleaned = re.sub(r"(?i)(руб\.?|р\.?|rub|usd|eur|byn|kzt|₽|\$|€)", "", cleaned)
    cleaned = cleaned.replace("\u00a0", "").replace(" ", "").strip()
    if not cleaned:
        return D_ZERO
    # Handle comma vs dot decimal separator
    if "," in cleaned and "." in cleaned:
        if cleaned.rfind(",") > cleaned.rfind("."):
            cleaned = cleaned.replace(".", "").replace(",", ".")
        else:
            cleaned = cleaned.replace(",", "")
    elif "," in cleaned:
        parts = cleaned.split(",")
        if len(parts) == 2 and len(parts[1]) <= 2:
            cleaned = cleaned.replace(",", ".")
        else:
            cleaned = cleaned.replace(",", "")
    try:
        return q2(Decimal(cleaned))
    except InvalidOperation:
        return D_ZERO


def parse_date_value(raw: str) -> date | None:
    text = (raw or "").strip()
    if not text or text in ("-", "--") or text.lower() in EXCEL_ERROR_TOKENS:
        return None

    # Excel serial date check (e.g. 45658 or 45658.5)
    if re.fullmatch(r"\d{5}(?:\.\d+)?", text):
        serial = int(float(text))
        if 30000 <= serial <= 70000:
            return date(1899, 12, 30) + timedelta(days=serial)

    # ISO-like formats
    iso_candidate = text.replace("T", " ").split(".")[0].rstrip("Z").strip()
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%d",
        "%d.%m.%Y %H:%M:%S",
        "%d.%m.%Y %H:%M",
        "%d.%m.%Y",
        "%d/%m/%Y %H:%M:%S",
        "%d/%m/%Y %H:%M",
        "%d/%m/%Y",
    ):
        try:
            return datetime.strptime(iso_candidate, fmt).date()
        except ValueError:
            continue
    return None


def classify_stage(stage_raw: str) -> tuple[str, bool]:
    """Return (status, is_late_stage) where status is 'won' | 'lost' | 'active'."""
    norm = normalize_header(stage_raw)
    if not norm:
        return "active", False
    for kw in CLOSED_WON_KEYWORDS:
        if kw == norm or kw in norm:
            # Avoid false match like "не реализовано", "не успеш...", or "Счёт (не оплачено)"
            if "не реализовано" in norm or "не успеш" in norm:
                return "lost", False
            if kw == "оплачено" and ("не оплач" in norm or "неоплач" in norm):
                continue
            return "won", False
    for kw in CLOSED_LOST_KEYWORDS:
        if kw == norm or kw in norm:
            return "lost", False
    is_late = False
    for kw in LATE_STAGE_KEYWORDS:
        if kw == "кп":
            if re.search(r"(?<![a-zа-я0-9])кп(?![a-zа-я0-9])", norm):
                is_late = True
                break
        elif kw == "счет":
            if re.search(r"(?<![a-zа-я0-9])счет(?:а|у|ом|е|ов)?(?![a-zа-я0-9])", norm):
                is_late = True
                break
        elif re.search(r"(?<![a-zа-я0-9])" + re.escape(kw), norm):
            is_late = True
            break
    return "active", is_late


def parse_phones_with_notes(raw: str) -> tuple[list[str], list[tuple[str, str]], list[str]]:
    """Parse phone cell (may contain multiple phones and B2B extensions).

    Returns:
        valid_normalized: list of normalized '+7XXXXXXXXXX' (or E.164) strings
        corrupted: list of (raw_token, reason) tuples
        notes: list of preserved extension/unparseable secondary notes
    """
    text = (raw or "").strip()
    if not text or text in ("-", "--") or text.lower() in EXCEL_ERROR_TOKENS:
        return [], [], []
    valid: list[str] = []
    corrupted: list[tuple[str, str]] = []
    notes: list[str] = []
    tokens = [tok.strip() for tok in PHONE_SPLIT_RE.split(text) if tok.strip()]
    for tok in tokens:
        if tok.lower() in EXCEL_ERROR_TOKENS:
            continue
        if PHONE_EXT_ONLY_RE.match(tok) and valid:
            ext_note = re.sub(r"\s+", " ", tok.strip())
            if ext_note not in notes:
                notes.append(ext_note)
            continue
        if SCI_NOTATION_RE.match(tok.replace(" ", "")):
            corrupted.append((tok, "Excel scientific notation (trailing digits lost)"))
            continue
        ext_match = PHONE_EXT_RE.search(tok)
        ext_text = re.sub(r"\s+", " ", ext_match.group(0).lstrip(", ").strip()) if ext_match else ""
        base_tok = PHONE_EXT_RE.sub("", tok).strip()
        stripped_fmt = re.sub(r"[\s\-\(\)\+\.]", "", base_tok)
        if not stripped_fmt or not stripped_fmt.isdigit():
            corrupted.append((tok, "Non-digit characters in phone number"))
            continue
        digits = stripped_fmt
        has_plus = base_tok.lstrip().startswith("+")
        if len(digits) == 11 and digits[0] in ("7", "8"):
            norm = "+7" + digits[1:]
            if norm not in valid:
                valid.append(norm)
            if ext_text and ext_text not in notes:
                notes.append(ext_text)
        elif len(digits) == 10 and digits[0] in ("3", "4", "8", "9"):
            norm = "+7" + digits
            if norm not in valid:
                valid.append(norm)
            if ext_text and ext_text not in notes:
                notes.append(ext_text)
        elif has_plus and 10 <= len(digits) <= 15:
            norm = "+" + digits
            if norm not in valid:
                valid.append(norm)
            if ext_text and ext_text not in notes:
                notes.append(ext_text)
        else:
            corrupted.append((tok, f"Invalid phone digit length ({len(digits)} digits)"))

    if valid and corrupted:
        for bad_tok, _ in corrupted:
            note = f"unparseable: {bad_tok}"
            if note not in notes:
                notes.append(note)
    return valid, corrupted, notes


def parse_phones(raw: str) -> tuple[list[str], list[tuple[str, str]]]:
    """Parse phone cell (may contain multiple phones and B2B extensions)."""
    valid, corrupted, _ = parse_phones_with_notes(raw)
    return valid, corrupted


def parse_emails(raw: str) -> list[str]:
    """Parse email cell supporting multiple addresses separated by comma/semicolon/whitespace."""
    text = (raw or "").strip().lower()
    if not text or text in ("-", "--") or text in EXCEL_ERROR_TOKENS:
        return []
    emails: list[str] = []
    for tok in EMAIL_SPLIT_RE.split(text):
        cand = tok.strip(" <>\"'")
        if not cand or cand in EXCEL_ERROR_TOKENS:
            continue
        if "@" in cand and "." in cand.split("@", 1)[1]:
            if cand not in emails:
                emails.append(cand)
    return emails


def normalize_email(raw: str) -> str:
    emails = parse_emails(raw)
    return emails[0] if emails else ""


def normalize_inn(raw: str) -> str:
    text = (raw or "").strip()
    if not text or text in ("-", "--") or text.lower() in EXCEL_ERROR_TOKENS:
        return ""
    digits = re.sub(r"\D", "", text)
    if len(digits) in (10, 12) and set(digits) != {"0"}:
        return digits
    return ""


def inspect_utm(raw: str) -> tuple[str, list[str]]:
    """Return (cleaned_utm, issues_list)."""
    text = (raw or "").strip()
    if not text or text in ("-", "--"):
        return "", []
    issues: list[str] = []
    cleaned = text
    if URL_ENCODED_RE.search(text):
        issues.append("url_encoded_garbage")
        try:
            decoded = urllib.parse.unquote(text)
            if decoded:
                cleaned = decoded
        except Exception:
            pass
    if CYRILLIC_RE.search(cleaned) and LATIN_RE.search(cleaned):
        issues.append("mixed_cyrillic_latin")
    cleaned = re.sub(r"\s+", "_", cleaned.strip().lower())
    latin_cnt = len(LATIN_RE.findall(cleaned))
    cyr_cnt = len(CYRILLIC_RE.findall(cleaned))
    if latin_cnt > 0 and cyr_cnt > 0 and latin_cnt >= cyr_cnt:
        cleaned = cleaned.translate(CYRILLIC_HOMOGLYPHS)
    return cleaned, issues


def _col_letters_to_index(letters: str) -> int:
    idx = 0
    for ch in letters.upper():
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx - 1


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def _extract_xlsx_text(elem: ET.Element) -> str:
    """Extract visible text from OOXML <si> or <c t='inlineStr'>, skipping phonetic <rPh> runs."""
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


def _resolve_xlsx_sheet_paths(zf: zipfile.ZipFile, names: set[str]) -> list[str]:
    """Resolve worksheet XML paths in xl/workbook.xml order."""
    rel_map: dict[str, str] = {}
    if "xl/_rels/workbook.xml.rels" in names:
        try:
            rels_root = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
            for rel in rels_root:
                if _strip_ns(rel.tag) != "Relationship":
                    continue
                rid = rel.attrib.get("Id", "")
                target = rel.attrib.get("Target", "")
                if rid and target:
                    norm_target = target.lstrip("/")
                    if not norm_target.startswith("xl/"):
                        norm_target = "xl/" + norm_target
                    rel_map[rid] = norm_target
        except ET.ParseError:
            pass

    ordered: list[str] = []
    if "xl/workbook.xml" in names:
        try:
            wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
            for elem in wb_root.iter():
                if _strip_ns(elem.tag) != "sheet":
                    continue
                rid = ""
                for k, v in elem.attrib.items():
                    if _strip_ns(k) == "id":
                        rid = v
                        break
                target = rel_map.get(rid, "")
                if target and target in names:
                    ordered.append(target)
        except ET.ParseError:
            pass

    if ordered:
        return ordered

    if "xl/worksheets/sheet1.xml" in names:
        others = sorted(
            n for n in names
            if n.startswith("xl/worksheets/sheet") and n.endswith(".xml") and n != "xl/worksheets/sheet1.xml"
        )
        return ["xl/worksheets/sheet1.xml"] + others

    return sorted(n for n in names if n.startswith("xl/worksheets/sheet") and n.endswith(".xml"))


def _parse_xlsx_sheet(zf: zipfile.ZipFile, sheet_name: str, shared_strings: list[str]) -> list[list[str]]:
    try:
        sheet_root = ET.fromstring(zf.read(sheet_name))
    except ET.ParseError as exc:
        raise ValueError(f"Corrupted worksheet XML ({sheet_name}): {exc}") from exc

    rows: list[list[str]] = []
    for row_el in sheet_root.iter():
        if not (row_el.tag.endswith("}row") or row_el.tag == "row"):
            continue
        row_map: dict[int, str] = {}
        next_col = 0
        for cell in row_el:
            if not (cell.tag.endswith("}c") or cell.tag == "c"):
                continue
            ref = cell.attrib.get("r", "")
            m = CELL_REF_RE.match(ref)
            if m:
                col_idx = _col_letters_to_index(m.group(1))
            else:
                col_idx = next_col
            next_col = col_idx + 1

            cell_type = cell.attrib.get("t", "")
            val = ""
            if cell_type == "e":
                # Excel formula error (#N/A, #DIV/0!, etc.) -> treat cleanly as empty
                val = ""
            elif cell_type == "s":
                v_el = next((c for c in cell if c.tag.endswith("}v") or c.tag == "v"), None)
                if v_el is not None and v_el.text is not None:
                    try:
                        s_idx = int(v_el.text.strip())
                        val = shared_strings[s_idx] if 0 <= s_idx < len(shared_strings) else ""
                    except ValueError:
                        val = v_el.text.strip()
            elif cell_type == "inlineStr":
                val = _extract_xlsx_text(cell)
            else:
                v_el = next((c for c in cell if c.tag.endswith("}v") or c.tag == "v"), None)
                if v_el is not None and v_el.text is not None:
                    val = "" if v_el.text.strip().lower() in EXCEL_ERROR_TOKENS else v_el.text
            row_map[col_idx] = val

        if row_map:
            width = max(row_map.keys()) + 1
            row_vals = [row_map.get(i, "") for i in range(width)]
            if any(v.strip() for v in row_vals):
                rows.append(row_vals)

    if not rows:
        return []
    header_len = len(rows[0])
    normalized_rows: list[list[str]] = []
    for r in rows:
        if len(r) < header_len:
            normalized_rows.append(r + [""] * (header_len - len(r)))
        else:
            normalized_rows.append(r)
    return normalized_rows


def read_xlsx_stdlib(path: Path) -> list[list[str]]:
    """Minimal stdlib-only XLSX reader using zipfile + xml.etree.ElementTree."""
    try:
        zf = zipfile.ZipFile(path, "r")
    except (OSError, zipfile.BadZipFile) as exc:
        raise ValueError(f"Invalid or unreadable .xlsx file: {exc}") from exc

    with zf:
        names = set(zf.namelist())
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in names:
            try:
                ss_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            except ET.ParseError as exc:
                raise ValueError(f"Corrupted xl/sharedStrings.xml: {exc}") from exc
            for si in ss_root.iter():
                if si.tag.endswith("}si") or si.tag == "si":
                    shared_strings.append(_extract_xlsx_text(si))

        sheet_paths = _resolve_xlsx_sheet_paths(zf, names)
        if not sheet_paths:
            raise ValueError("No worksheet XML found in .xlsx archive")

        first_non_empty: list[list[str]] = []
        for sheet_name in sheet_paths:
            sheet_rows = _parse_xlsx_sheet(zf, sheet_name, shared_strings)
            if not sheet_rows:
                continue
            if not first_non_empty:
                first_non_empty = sheet_rows
            if _count_recognized_headers(sheet_rows[0]) > 0:
                return sheet_rows
        return first_non_empty


def _count_recognized_headers(headers: list[str]) -> int:
    all_aliases = set().union(*HEADER_ALIASES.values())
    return sum(1 for h in headers if _normalize_header_alias(h) in all_aliases)


def _detect_delimiter(text: str, ext: str) -> str:
    sample = text[:8192]
    if not sample.strip():
        return "\t" if ext == ".tsv" else ";"
    candidates = ["\t", ";", ","] if ext == ".tsv" else [";", ",", "\t"]
    best_delim = candidates[0]
    best_score = -1
    for delim in candidates:
        try:
            rows: list[list[str]] = []
            for r in csv.reader(io.StringIO(sample), delimiter=delim):
                if any(cell.strip() for cell in r):
                    rows.append(r)
                if len(rows) >= 10:
                    break
        except csv.Error:
            continue
        if not rows:
            continue
        header_cols = len(rows[0])
        if header_cols <= 1:
            continue
        recognized = _count_recognized_headers(rows[0])
        consistency_penalty = sum(abs(len(r) - header_cols) for r in rows[1:])
        score = recognized * 50 + (header_cols - 1) * 10 - consistency_penalty
        if score > best_score:
            best_score = score
            best_delim = delim
    return best_delim


def read_tabular_file(path: Path) -> tuple[list[list[str]], str, str, str]:
    """Return (rows, detected_format, detected_encoding, detected_delimiter)."""
    if not path.exists() or not path.is_file():
        raise ValueError(f"Input file not found: {path}")
    ext = path.suffix.lower()
    if ext == ".xlsx":
        rows = read_xlsx_stdlib(path)
        return rows, "xlsx", "utf-8", "xlsx"
    if ext not in (".csv", ".tsv", ".txt"):
        raise ValueError(f"Unsupported file format '{ext}'. Expected .csv, .tsv, or .xlsx")

    raw_bytes = path.read_bytes()
    if not raw_bytes.strip():
        raise ValueError("Input file is empty")

    # Try UTF-8-sig (only if BOM present) / UTF-8 first; if failed, compare cp1251 vs cp866 by recognized headers
    decoded_text: str | None = None
    has_utf8_bom = raw_bytes.startswith(b"\xef\xbb\xbf")
    detected_enc = "utf-8-sig" if has_utf8_bom else "utf-8"
    try:
        decoded_text = raw_bytes.decode(detected_enc)
    except UnicodeDecodeError:
        decoded_text = None

    if decoded_text is None:
        best_text: str | None = None
        best_enc = "cp1251"
        best_hits = -1
        for enc in ("cp1251", "cp866"):
            try:
                cand_text = raw_bytes.decode(enc)
            except UnicodeDecodeError:
                continue
            cand_delim = _detect_delimiter(cand_text, ext)
            first_line = next((ln for ln in cand_text.splitlines() if ln.strip()), "")
            cand_headers = next(csv.reader([first_line], delimiter=cand_delim), [])
            hits = _count_recognized_headers(cand_headers)
            if hits > best_hits:
                best_hits = hits
                best_text = cand_text
                best_enc = enc
        if best_text is None:
            raise ValueError("Unable to decode file with utf-8-sig, utf-8, cp1251, or cp866")
        decoded_text = best_text
        detected_enc = best_enc

    delim = _detect_delimiter(decoded_text, ext)
    try:
        reader = csv.reader(io.StringIO(decoded_text), delimiter=delim)
        rows = [r for r in reader if any(cell.strip() for cell in r)]
    except csv.Error as exc:
        raise ValueError(f"Malformed CSV input: {exc}") from exc
    fmt = "tsv" if ext == ".tsv" or delim == "\t" else "csv"
    return rows, fmt, detected_enc, delim


def map_headers(raw_headers: list[str]) -> tuple[dict[str, int], list[int]]:
    """Map canonical field names to column indices; also return all phone column indices."""
    col_map: dict[str, int] = {}
    phone_cols: list[int] = []
    for idx, raw in enumerate(raw_headers):
        norm = _normalize_header_alias(raw)
        for canonical, aliases in HEADER_ALIASES.items():
            if norm in aliases:
                if canonical == "phone":
                    phone_cols.append(idx)
                if canonical not in col_map:
                    col_map[canonical] = idx
                break
    return col_map, phone_cols


def guess_crm_platform(raw_headers: list[str]) -> str:
    joined = " | ".join(normalize_header(h) for h in raw_headers)
    if "этап сделки" in joined or "бюджет" in joined or "рабочий телефон" in joined:
        return "amocrm"
    if "стадия" in joined or "ответственный" in joined or "дата изменения" in joined:
        return "bitrix24"
    return "generic"


class UnionFind:
    def __init__(self, n: int) -> None:
        self.parent = list(range(n))

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            if ra < rb:
                self.parent[rb] = ra
            else:
                self.parent[ra] = rb


@dataclass
class Finding:
    rule_id: str
    severity: str
    row_number: int | None
    deal_title: str
    field: str
    raw_value: str
    message: str
    recommendation: str
    amount: Decimal = D_ZERO

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "row_number": self.row_number,
            "deal_title": self.deal_title,
            "field": self.field,
            "raw_value": self.raw_value,
            "message": self.message,
            "recommendation": self.recommendation,
            "amount": str(q2(self.amount)),
        }


@dataclass
class ParsedRow:
    row_number: int
    raw_cells: list[str]
    malformed: bool = False
    deal_id: str = ""
    title: str = ""
    stage: str = ""
    status: str = "active"
    is_late_stage: bool = False
    amount: Decimal = D_ZERO
    raw_phone: str = ""
    valid_phones: list[str] = field(default_factory=list)
    corrupted_phones: list[tuple[str, str]] = field(default_factory=list)
    phone_notes: list[str] = field(default_factory=list)
    email: str = ""
    emails: list[str] = field(default_factory=list)
    inn: str = ""
    responsible: str = ""
    modified_date: date | None = None
    modified_date_raw: str = ""
    utm_source_raw: str = ""
    utm_medium_raw: str = ""
    utm_campaign_raw: str = ""
    utm_source_clean: str = ""
    utm_medium_clean: str = ""
    utm_campaign_clean: str = ""
    duplicate_cluster_id: str = ""


def audit_crm_export(
    input_path: Path,
    out_dir: Path,
    stale_days: int = 14,
    as_of: date | None = None,
) -> dict[str, Any]:
    if stale_days < 0:
        raise ValueError("--stale-days must be >= 0")

    rows, fmt, enc, delim = read_tabular_file(input_path)
    if not rows:
        raise ValueError("Input file contains no data rows")

    raw_headers = rows[0]
    col_map, phone_cols = map_headers(raw_headers)
    core_keys = {"title", "stage", "amount", "phone", "email", "responsible"}
    if not (set(col_map.keys()) & core_keys):
        raise ValueError(
            "No recognized Bitrix24/amoCRM columns found in header row: "
            + ", ".join(raw_headers[:10])
        )

    platform = guess_crm_platform(raw_headers)
    expected_cols = len(raw_headers)
    data_rows = rows[1:]

    findings: list[Finding] = []
    parsed_rows: list[ParsedRow] = []

    def get_cell(cells: list[str], key: str) -> str:
        idx = col_map.get(key)
        if idx is None or idx >= len(cells):
            return ""
        return cells[idx].strip()

    max_found_date: date | None = None

    for idx, raw_cells in enumerate(data_rows, start=2):
        if len(raw_cells) != expected_cols:
            snippet = " | ".join(raw_cells[:4])[:120]
            findings.append(
                Finding(
                    rule_id="CRM006",
                    severity="medium",
                    row_number=idx,
                    deal_title=raw_cells[col_map["title"]].strip()
                    if "title" in col_map and col_map["title"] < len(raw_cells)
                    else f"Row {idx}",
                    field="row_structure",
                    raw_value=f"cols={len(raw_cells)} expected={expected_cols}",
                    message=(
                        f"Сбой структуры CSV/таблицы: ожидалось {expected_cols} колонок, "
                        f"получено {len(raw_cells)} (вероятно, неэкранированный разделитель). "
                        f"Фрагмент: {snippet}"
                    ),
                    recommendation="Проверьте экранирование кавычек и разделителей в исходной выгрузке перед реимпортом.",
                )
            )
            parsed_rows.append(ParsedRow(row_number=idx, raw_cells=list(raw_cells), malformed=True))
            continue

        deal_id = get_cell(raw_cells, "id")
        title = get_cell(raw_cells, "title") or f"Сделка #{idx}"
        stage = get_cell(raw_cells, "stage")
        status, is_late_stage = classify_stage(stage)
        amount = parse_decimal_amount(get_cell(raw_cells, "amount"))

        # Collect phones across all phone columns
        phone_parts = [raw_cells[p_idx].strip() for p_idx in phone_cols if p_idx < len(raw_cells) and raw_cells[p_idx].strip()]
        raw_phone = "; ".join(phone_parts)
        valid_phones, corrupted_phones, phone_notes = parse_phones_with_notes(raw_phone)

        emails = parse_emails(get_cell(raw_cells, "email"))
        email = emails[0] if emails else ""
        inn = normalize_inn(get_cell(raw_cells, "inn"))
        responsible = get_cell(raw_cells, "responsible")

        mod_raw = get_cell(raw_cells, "modified_date") or get_cell(raw_cells, "created_date")
        mod_date = parse_date_value(mod_raw)
        if mod_date is not None and (max_found_date is None or mod_date > max_found_date):
            max_found_date = mod_date

        utm_src_raw = get_cell(raw_cells, "utm_source")
        utm_med_raw = get_cell(raw_cells, "utm_medium")
        utm_cmp_raw = get_cell(raw_cells, "utm_campaign")

        utm_src_clean, utm_src_issues = inspect_utm(utm_src_raw)
        utm_med_clean, utm_med_issues = inspect_utm(utm_med_raw)
        utm_cmp_clean, utm_cmp_issues = inspect_utm(utm_cmp_raw)

        pr = ParsedRow(
            row_number=idx,
            raw_cells=list(raw_cells),
            malformed=False,
            deal_id=deal_id,
            title=title,
            stage=stage,
            status=status,
            is_late_stage=is_late_stage,
            amount=amount,
            raw_phone=raw_phone,
            valid_phones=valid_phones,
            corrupted_phones=corrupted_phones,
            phone_notes=phone_notes,
            email=email,
            emails=emails,
            inn=inn,
            responsible=responsible,
            modified_date=mod_date,
            modified_date_raw=mod_raw,
            utm_source_raw=utm_src_raw,
            utm_medium_raw=utm_med_raw,
            utm_campaign_raw=utm_cmp_raw,
            utm_source_clean=utm_src_clean,
            utm_medium_clean=utm_med_clean,
            utm_campaign_clean=utm_cmp_clean,
        )
        parsed_rows.append(pr)

        # CRM001: Corrupted phones
        for bad_tok, reason in corrupted_phones:
            findings.append(
                Finding(
                    rule_id="CRM001",
                    severity="critical",
                    row_number=idx,
                    deal_title=title,
                    field="phone",
                    raw_value=bad_tok,
                    message=f"Повреждённый телефон '{bad_tok}': {reason}",
                    recommendation="Восстановите номер из первичного источника (телефония/форма) и импортируйте как текст в формате +7XXXXXXXXXX.",
                    amount=amount,
                )
            )

        # CRM004 (row-level): Broken UTM values
        for utm_field, utm_raw, issues in (
            ("utm_source", utm_src_raw, utm_src_issues),
            ("utm_medium", utm_med_raw, utm_med_issues),
            ("utm_campaign", utm_cmp_raw, utm_cmp_issues),
        ):
            if issues:
                findings.append(
                    Finding(
                        rule_id="CRM004",
                        severity="medium",
                        row_number=idx,
                        deal_title=title,
                        field=utm_field,
                        raw_value=utm_raw,
                        message=(
                            f"Повреждённая UTM-метка {utm_field}='{utm_raw}' "
                            f"({', '.join(issues)})"
                        ),
                        recommendation="Нормализуйте UTM в нижний регистр латиницей без URL-кодирования (%D0%...) и смешения алфавитов.",
                        amount=amount,
                    )
                )
        if not utm_src_clean and (utm_med_clean or utm_cmp_clean):
            findings.append(
                Finding(
                    rule_id="CRM004",
                    severity="medium",
                    row_number=idx,
                    deal_title=title,
                    field="utm_source",
                    raw_value=f"medium={utm_med_raw}; campaign={utm_cmp_raw}",
                    message="Заполнены utm_medium/utm_campaign, но отсутствует utm_source (обрыв сквозной аналитики).",
                    recommendation="Проверьте передачу utm_source из веб-формы/коллтрекинга в CRM.",
                    amount=amount,
                )
            )

        # CRM005: Unassigned responsible or closed-won with amount <= 0
        if "responsible" in col_map and normalize_header(responsible) in UNASSIGNED_TOKENS:
            findings.append(
                Finding(
                    rule_id="CRM005",
                    severity="medium",
                    row_number=idx,
                    deal_title=title,
                    field="responsible",
                    raw_value=responsible,
                    message="У сделки не назначен ответственный менеджер.",
                    recommendation="Назначьте ответственного и настройте автораспределение лидов в CRM.",
                    amount=amount,
                )
            )

        if status == "won" and amount <= D_ZERO:
            findings.append(
                Finding(
                    rule_id="CRM005",
                    severity="medium",
                    row_number=idx,
                    deal_title=title,
                    field="amount",
                    raw_value=str(amount),
                    message=f"Успешно закрытая сделка ('{stage}') имеет сумму {amount} <= 0.",
                    recommendation="Заполните фактическую сумму оплаты и включите обязательность поля Сумма перед закрытием.",
                    amount=amount,
                )
            )

    ref_date = as_of or max_found_date or date.today()

    # CRM003: Stale active deals & late-stage active deals with amount == 0
    stale_count = 0
    late_zero_count = 0
    for pr in parsed_rows:
        if pr.malformed or pr.status != "active":
            continue
        if pr.modified_date is not None:
            age_days = (ref_date - pr.modified_date).days
            if age_days > stale_days:
                stale_count += 1
                findings.append(
                    Finding(
                        rule_id="CRM003",
                        severity="high",
                        row_number=pr.row_number,
                        deal_title=pr.title,
                        field="modified_date",
                        raw_value=pr.modified_date_raw,
                        message=(
                            f"Зависшая активная сделка на стадии '{pr.stage}': без изменений "
                            f"{age_days} дн. (порог {stale_days} дн., дата среза {ref_date.isoformat()})."
                        ),
                        recommendation="Проведите ревизию воронки: поставьте задачу менеджеру или переведите сделку в отказ.",
                        amount=pr.amount,
                    )
                )
        if pr.is_late_stage and pr.amount == D_ZERO:
            late_zero_count += 1
            findings.append(
                Finding(
                    rule_id="CRM003",
                    severity="high",
                    row_number=pr.row_number,
                    deal_title=pr.title,
                    field="amount",
                    raw_value="0.00",
                    message=(
                        f"Активная сделка на поздней стадии '{pr.stage}' имеет нулевую сумму (0.00)."
                    ),
                    recommendation="Укажите сумму КП/счёта/договора, иначе прогноз выручки в воронке занижен.",
                    amount=pr.amount,
                )
            )

    # CRM002: Transitive duplicate clustering via Union-Find (open/active deals only)
    active_dup_indices = [i for i, pr in enumerate(parsed_rows) if not pr.malformed and pr.status == "active"]
    uf = UnionFind(len(parsed_rows))
    key_to_indices: dict[str, list[int]] = defaultdict(list)

    for i in active_dup_indices:
        pr = parsed_rows[i]
        for ph in pr.valid_phones:
            key_to_indices[f"phone:{ph}"].append(i)
        for em in pr.emails:
            key_to_indices[f"email:{em}"].append(i)
        if pr.inn:
            key_to_indices[f"inn:{pr.inn}"].append(i)

    for key, idxs in key_to_indices.items():
        if len(idxs) > 1:
            first = idxs[0]
            for other in idxs[1:]:
                uf.union(first, other)

    clusters_by_root: dict[int, list[int]] = defaultdict(list)
    for i in active_dup_indices:
        clusters_by_root[uf.find(i)].append(i)

    duplicate_clusters: list[dict[str, Any]] = []
    cluster_seq = 0
    for root in sorted(clusters_by_root.keys(), key=lambda r: parsed_rows[clusters_by_root[r][0]].row_number):
        member_idxs = sorted(clusters_by_root[root], key=lambda i: parsed_rows[i].row_number)
        if len(member_idxs) < 2:
            continue
        cluster_seq += 1
        cluster_id = f"DUP-{cluster_seq:03d}"
        member_set = set(member_idxs)
        matched_keys = sorted(
            k for k, idxs in key_to_indices.items()
            if len([x for x in idxs if x in member_set]) >= 2
        )
        cluster_amount = D_ZERO
        row_nums: list[int] = []
        titles: list[str] = []
        for i in member_idxs:
            parsed_rows[i].duplicate_cluster_id = cluster_id
            cluster_amount += parsed_rows[i].amount
            row_nums.append(parsed_rows[i].row_number)
            titles.append(parsed_rows[i].title)

        cluster_info = {
            "cluster_id": cluster_id,
            "cluster_size": len(member_idxs),
            "row_numbers": row_nums,
            "deal_titles": titles,
            "matched_keys": matched_keys,
            "cluster_total_amount": str(q2(cluster_amount)),
        }
        duplicate_clusters.append(cluster_info)

        findings.append(
            Finding(
                rule_id="CRM002",
                severity="high",
                row_number=row_nums[0],
                deal_title=" / ".join(titles[:3]) + (" ..." if len(titles) > 3 else ""),
                field="duplicate_cluster",
                raw_value=", ".join(matched_keys[:5]),
                message=(
                    f"Кластер дублей {cluster_id} ({len(member_idxs)} строк: "
                    f"{', '.join(str(r) for r in row_nums)}), транзитивные ключи: "
                    f"{', '.join(matched_keys)}."
                ),
                recommendation="Объедините дублирующие карточки и сделки по duplicate_cluster_id перед реимпортом.",
                amount=cluster_amount,
            )
        )

    # Aggregate metrics & CRM004 revenue concentration without UTM source
    valid_rows = [pr for pr in parsed_rows if not pr.malformed]
    malformed_count = len(parsed_rows) - len(valid_rows)
    active_deals = [pr for pr in valid_rows if pr.status == "active"]
    won_deals = [pr for pr in valid_rows if pr.status == "won"]
    lost_deals = [pr for pr in valid_rows if pr.status == "lost"]

    total_pipeline = sum((pr.amount for pr in valid_rows), D_ZERO)
    active_pipeline = sum((pr.amount for pr in active_deals), D_ZERO)
    won_revenue = sum((pr.amount for pr in won_deals), D_ZERO)

    has_utm_cols = any(k in col_map for k in ("utm_source", "utm_medium", "utm_campaign"))
    missing_utm_rows = [pr for pr in valid_rows if not pr.utm_source_clean]
    no_utm_revenue = sum((pr.amount for pr in missing_utm_rows), D_ZERO)
    if total_pipeline > D_ZERO:
        no_utm_revenue_share_pct = q2((no_utm_revenue * Decimal("100")) / total_pipeline)
    else:
        no_utm_revenue_share_pct = D_ZERO

    if valid_rows:
        no_utm_deals_share_pct = q2(
            (Decimal(len(missing_utm_rows)) * Decimal("100")) / Decimal(len(valid_rows))
        )
    else:
        no_utm_deals_share_pct = D_ZERO

    if has_utm_cols and missing_utm_rows and (
        no_utm_revenue_share_pct >= Decimal("20.00") or no_utm_deals_share_pct >= Decimal("30.00")
    ):
        findings.append(
            Finding(
                rule_id="CRM004",
                severity="medium",
                row_number=None,
                deal_title="Агрегация по выгрузке",
                field="utm_source",
                raw_value=f"{len(missing_utm_rows)}/{len(valid_rows)} сделок",
                message=(
                    f"Без utm_source осталось {len(missing_utm_rows)} из {len(valid_rows)} сделок "
                    f"({no_utm_deals_share_pct}%), на которые приходится {q2(no_utm_revenue)} "
                    f"({no_utm_revenue_share_pct}% от общей суммы)."
                ),
                recommendation="Настройте сохранение UTM-меток в cookies и скрытых полях всех форм сайта и квизов.",
                amount=no_utm_revenue,
            )
        )

    findings.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(f.severity, 99),
            f.rule_id,
            f.row_number if f.row_number is not None else 10**9,
        )
    )

    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    by_rule = {f"CRM00{i}": 0 for i in range(1, 7)}
    for f in findings:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1

    corrupted_phones_count = sum(len(pr.corrupted_phones) for pr in valid_rows)
    duplicate_rows_count = sum(c["cluster_size"] for c in duplicate_clusters)
    unassigned_count = sum(
        1 for f in findings if f.rule_id == "CRM005" and f.field == "responsible"
    )
    won_zero_count = sum(
        1 for f in findings if f.rule_id == "CRM005" and f.field == "amount"
    )
    broken_utm_count = sum(
        1 for f in findings if f.rule_id == "CRM004" and f.row_number is not None
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "crm_export_audit.json"
    md_path = out_dir / "crm_export_audit.md"
    csv_findings_path = out_dir / "crm_export_audit.csv"
    reimport_path = out_dir / "crm_cleaned_reimport.csv"
    quarantined_path = out_dir / "crm_quarantined_rows.csv"
    malformed_rows = [pr for pr in parsed_rows if pr.malformed]

    summary = {
        "total_rows": len(parsed_rows),
        "valid_rows": len(valid_rows),
        "malformed_rows": malformed_count,
        "quarantined_rows_count": len(malformed_rows),
        "active_deals": len(active_deals),
        "closed_won_deals": len(won_deals),
        "closed_lost_deals": len(lost_deals),
        "total_pipeline_amount": str(q2(total_pipeline)),
        "active_pipeline_amount": str(q2(active_pipeline)),
        "won_revenue_amount": str(q2(won_revenue)),
        "duplicate_clusters_count": len(duplicate_clusters),
        "duplicate_rows_count": duplicate_rows_count,
        "corrupted_phones_count": corrupted_phones_count,
        "stale_deals_count": stale_count,
        "late_stage_zero_amount_count": late_zero_count,
        "unassigned_deals_count": unassigned_count,
        "won_zero_amount_count": won_zero_count,
        "missing_utm_source_count": len(missing_utm_rows),
        "broken_utm_count": broken_utm_count,
        "no_utm_revenue_amount": str(q2(no_utm_revenue)),
        "no_utm_revenue_share_pct": str(no_utm_revenue_share_pct),
        "no_utm_deals_share_pct": str(no_utm_deals_share_pct),
        "findings_total": len(findings),
        "by_severity": by_severity,
        "by_rule": by_rule,
    }

    report: dict[str, Any] = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "input_file": _display_path(input_path),
        "detected_format": fmt,
        "detected_encoding": enc,
        "detected_delimiter": delim,
        "crm_platform_guess": platform,
        "as_of": ref_date.isoformat(),
        "stale_days": stale_days,
        "summary": summary,
        "duplicate_clusters": duplicate_clusters,
        "findings": [f.to_dict() for f in findings],
        "outputs": {
            "json": str(json_path),
            "markdown": str(md_path),
            "findings_csv": str(csv_findings_path),
            "cleaned_reimport_csv": str(reimport_path),
            "quarantined_rows_csv": str(quarantined_path),
        },
    }

    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    _write_findings_csv(csv_findings_path, findings)
    _write_reimport_csv(reimport_path, raw_headers, col_map, phone_cols, valid_rows)
    _write_quarantined_csv(quarantined_path, expected_cols, malformed_rows)
    _write_markdown_report(md_path, report)

    return report


def _write_findings_csv(path: Path, findings: list[Finding]) -> None:
    fieldnames = [
        "rule_id", "severity", "row_number", "deal_title",
        "field", "raw_value", "amount", "message", "recommendation",
    ]
    with path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.writer(fh, delimiter=";")
        writer.writerow(fieldnames)
        for f in findings:
            writer.writerow([
                sanitize_csv_cell(f.rule_id),
                sanitize_csv_cell(f.severity),
                "" if f.row_number is None else str(f.row_number),
                sanitize_csv_cell(f.deal_title),
                sanitize_csv_cell(f.field),
                sanitize_csv_cell(f.raw_value),
                sanitize_csv_cell(str(q2(f.amount))),
                sanitize_csv_cell(f.message),
                sanitize_csv_cell(f.recommendation),
            ])


def _write_quarantined_csv(
    path: Path,
    expected_cols: int,
    malformed_rows: list[ParsedRow],
) -> None:
    max_cols = max((len(pr.raw_cells) for pr in malformed_rows), default=expected_cols)
    max_cols = max(max_cols, expected_cols)
    headers = ["row_number", "expected_columns", "actual_columns"] + [
        f"col_{i}" for i in range(1, max_cols + 1)
    ]
    with path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.writer(fh, delimiter=";")
        writer.writerow(headers)
        for pr in malformed_rows:
            row_out = (
                [str(pr.row_number), str(expected_cols), str(len(pr.raw_cells))]
                + list(pr.raw_cells)
                + [""] * (max_cols - len(pr.raw_cells))
            )
            writer.writerow([sanitize_csv_cell(c) for c in row_out])


def _write_reimport_csv(
    path: Path,
    raw_headers: list[str],
    col_map: dict[str, int],
    phone_cols: list[int],
    valid_rows: list[ParsedRow],
) -> None:
    out_headers = list(raw_headers)
    norm_headers = [normalize_header(h) for h in out_headers]

    has_phone_notes = any(pr.phone_notes for pr in valid_rows)
    phone_notes_idx: int | None = None
    if "phone_notes" in norm_headers:
        phone_notes_idx = norm_headers.index("phone_notes")
    elif has_phone_notes:
        phone_notes_idx = len(out_headers)
        out_headers.append("phone_notes")
        norm_headers.append("phone_notes")

    if "duplicate_cluster_id" in norm_headers:
        dup_col_idx = norm_headers.index("duplicate_cluster_id")
    else:
        dup_col_idx = len(out_headers)
        out_headers.append("duplicate_cluster_id")
        norm_headers.append("duplicate_cluster_id")

    clean_col_indices: dict[str, int] = {}
    for clean_name in ("utm_source_clean", "utm_medium_clean", "utm_campaign_clean", "phone_clean", "email_clean"):
        if clean_name in norm_headers:
            clean_col_indices[clean_name] = norm_headers.index(clean_name)

    primary_phone_idx = col_map.get("phone")
    with path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.writer(fh, delimiter=";")
        writer.writerow([sanitize_csv_cell(h) for h in out_headers])
        for pr in valid_rows:
            if pr.malformed:
                continue
            row_out = list(pr.raw_cells)
            if len(row_out) < len(out_headers):
                row_out.extend([""] * (len(out_headers) - len(row_out)))
            if primary_phone_idx is not None and pr.valid_phones:
                row_out[primary_phone_idx] = ", ".join(pr.valid_phones)
                for p_idx in phone_cols:
                    if p_idx != primary_phone_idx and p_idx < len(row_out):
                        row_out[p_idx] = ""
            if "utm_source" in col_map and pr.utm_source_clean:
                row_out[col_map["utm_source"]] = pr.utm_source_clean
            if "utm_medium" in col_map and pr.utm_medium_clean:
                row_out[col_map["utm_medium"]] = pr.utm_medium_clean
            if "utm_campaign" in col_map and pr.utm_campaign_clean:
                row_out[col_map["utm_campaign"]] = pr.utm_campaign_clean

            if "utm_source_clean" in clean_col_indices:
                row_out[clean_col_indices["utm_source_clean"]] = pr.utm_source_clean
            if "utm_medium_clean" in clean_col_indices:
                row_out[clean_col_indices["utm_medium_clean"]] = pr.utm_medium_clean
            if "utm_campaign_clean" in clean_col_indices:
                row_out[clean_col_indices["utm_campaign_clean"]] = pr.utm_campaign_clean
            if "phone_clean" in clean_col_indices:
                row_out[clean_col_indices["phone_clean"]] = ", ".join(pr.valid_phones)
            if "email_clean" in clean_col_indices:
                row_out[clean_col_indices["email_clean"]] = ", ".join(pr.emails)

            if phone_notes_idx is not None:
                if pr.phone_notes:
                    row_out[phone_notes_idx] = "; ".join(pr.phone_notes)
                elif phone_notes_idx >= len(raw_headers):
                    row_out[phone_notes_idx] = ""
            row_out[dup_col_idx] = pr.duplicate_cluster_id
            writer.writerow([sanitize_csv_cell(c) for c in row_out])


def _write_markdown_report(path: Path, report: dict[str, Any]) -> None:
    s = report["summary"]
    sev = s["by_severity"]
    by_rule = s["by_rule"]
    lines: list[str] = [
        "# Аудит выгрузки CRM (Битрикс24 / amoCRM)",
        "",
        f"- **Файл:** `{report['input_file']}`",
        f"- **Формат / кодировка / разделитель:** `{report['detected_format']}` / `{report['detected_encoding']}` / `{repr(report['detected_delimiter'])}`",
        f"- **Определённая платформа:** `{report['crm_platform_guess']}`",
        f"- **Дата среза (`as_of`):** `{report['as_of']}` (порог зависания: `{report['stale_days']}` дн.)",
        "",
        "## Сводка по базе",
        "",
        "| Показатель | Значение |",
        "| --- | --- |",
        f"| Всего строк данных | {s['total_rows']} (валидных: {s['valid_rows']}, сбойных CRM006: {s['malformed_rows']}) |",
        f"| Активные / Выигранные / Проигранные | {s['active_deals']} / {s['closed_won_deals']} / {s['closed_lost_deals']} |",
        f"| Общая сумма сделок | {s['total_pipeline_amount']} |",
        f"| Активная воронка | {s['active_pipeline_amount']} |",
        f"| Выручка (Closed Won) | {s['won_revenue_amount']} |",
        f"| Повреждённых телефонов (CRM001) | {s['corrupted_phones_count']} |",
        f"| Кластеров дублей / строк в дублях (CRM002) | {s['duplicate_clusters_count']} / {s['duplicate_rows_count']} |",
        f"| Зависших сделок / 0 на поздней стадии (CRM003) | {s['stale_deals_count']} / {s['late_stage_zero_amount_count']} |",
        f"| Сделок без utm_source / доля суммы | {s['missing_utm_source_count']} ({s['no_utm_deals_share_pct']}%) / {s['no_utm_revenue_amount']} ({s['no_utm_revenue_share_pct']}%) |",
        f"| Без ответственного / Won с суммой <= 0 (CRM005) | {s['unassigned_deals_count']} / {s['won_zero_amount_count']} |",
        "",
        "## Нарушения по критичности и правилам",
        "",
        f"- **Critical:** {sev['critical']} | **High:** {sev['high']} | **Medium:** {sev['medium']} | **Low:** {sev['low']} | **Всего:** {s['findings_total']}",
        f"- `CRM001`: {by_rule['CRM001']} | `CRM002`: {by_rule['CRM002']} | `CRM003`: {by_rule['CRM003']} | `CRM004`: {by_rule['CRM004']} | `CRM005`: {by_rule['CRM005']} | `CRM006`: {by_rule['CRM006']}",
        "",
    ]

    clusters = report["duplicate_clusters"]
    if clusters:
        lines.extend([
            "## Кластеры транзитивных дублей (CRM002)",
            "",
            "| Кластер | Строки | Ключи совпадения | Сумма кластера |",
            "| --- | --- | --- | --- |",
        ])
        for c in clusters[:30]:
            r_str = ", ".join(str(r) for r in c["row_numbers"])
            k_str = ", ".join(c["matched_keys"][:4])
            lines.append(f"| {c['cluster_id']} | {r_str} | `{k_str}` | {c['cluster_total_amount']} |")
        lines.append("")

    findings = report["findings"]
    if findings:
        lines.extend([
            "## Детальный список замечаний (топ-50)",
            "",
            "| Правило | Уровень | Строка | Сделка | Детали |",
            "| --- | --- | --- | --- | --- |",
        ])
        for f in findings[:50]:
            row_lbl = "-" if f["row_number"] is None else str(f["row_number"])
            deal_lbl = str(f["deal_title"]).replace("|", "/")
            msg_lbl = str(f["message"]).replace("|", "/")
            lines.append(f"| {f['rule_id']} | {f['severity']} | {row_lbl} | {deal_lbl} | {msg_lbl} |")
        lines.append("")
    else:
        lines.extend(["Нарушений не обнаружено: выгрузка готова к работе и реимпорту.", ""])

    lines.extend([
        "## Сгенерированные файлы",
        "",
        f"- JSON-отчёт: `{report['outputs']['json']}`",
        f"- Таблица замечаний: `{report['outputs']['findings_csv']}`",
        f"- Очищенная таблица для реимпорта: `{report['outputs']['cleaned_reimport_csv']}`",
        f"- Карантин сбойных строк (CRM006): `{report['outputs']['quarantined_rows_csv']}`",
        "",
    ])
    path.write_text("\n".join(lines), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic audit of Bitrix24 / amoCRM exports (CSV/TSV/XLSX)."
    )
    parser.add_argument("--input", required=True, type=Path, help="Path to export (.csv, .tsv, .xlsx)")
    parser.add_argument("--stale-days", type=int, default=14, help="Days without modification for stale active deals (default: 14)")
    parser.add_argument("--as-of", type=str, default=None, help="Reference date YYYY-MM-DD (default: max date in file or today)")
    parser.add_argument("--out-dir", type=Path, default=Path("crm_audit_output"), help="Output directory")
    parser.add_argument("--strict", action="store_true", help="Exit with code 2 if critical or high findings exist")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        if exc.code == 0 or exc.code is None:
            return 0
        return 1

    as_of_date: date | None = None
    if args.as_of:
        try:
            as_of_date = datetime.strptime(args.as_of.strip(), "%Y-%m-%d").date()
        except ValueError:
            print(f"Invalid --as-of date '{args.as_of}'. Expected YYYY-MM-DD.", file=sys.stderr)
            return 1

    try:
        report = audit_crm_export(
            input_path=args.input,
            out_dir=args.out_dir,
            stale_days=args.stale_days,
            as_of=as_of_date,
        )
    except (OSError, ValueError) as exc:
        print(f"Audit failed: {exc}", file=sys.stderr)
        return 1

    sev = report["summary"]["by_severity"]
    print(
        json.dumps(
            {
                "status": "ok",
                "findings_total": report["summary"]["findings_total"],
                "by_severity": sev,
                "outputs": report["outputs"],
            },
            ensure_ascii=False,
        )
    )

    if args.strict and (sev.get("critical", 0) > 0 or sev.get("high", 0) > 0):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
