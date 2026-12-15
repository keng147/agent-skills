#!/usr/bin/env python3
"""Deterministic 152-FZ & Roskomnadzor Order No. 140 PII anonymizer for CSV/TSV/XLSX/JSON/JSONL.

Python 3.10+ standard library only (zero external dependencies).
Features:
- Deterministic HMAC-SHA256 tokenization preserving 100% cross-file referential integrity (FK joins).
- Checksum-valid synthetic Russian PII: 10/12-digit INN (FNS mod 11), SNILS (SFR mod 101),
  bank cards / MIR 2200... (Luhn), Russian phones (+7900XXXXXXX), emails (user_<hash8>@example.ru),
  passports (99 99 XXXXXX), Russian FIO pools, and generalized birthdates (YYYY-01-01).
- Strict Roskomnadzor Order No. 140 (19.06.2025, effective 01.09.2025) enforcement:
  mapping vault (--mapping-dir) MUST be strictly isolated from anonymized output (--out-dir).
- Stdlib-only .xlsx reader (zipfile + xml.etree.ElementTree), outputting anonymized .csv.
- Explicit rejection of raw .sql dumps.
- CSV Formula Injection protection on all CSV/TSV outputs and reports.
- Post-anonymization zero-leak verification (ANON002) and quasi-identifier risk check (ANON003).
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import hmac
import io
import json
import re
import secrets
import sys
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from typing import Any

SUPPORTED_EXTENSIONS = {".csv", ".tsv", ".xlsx", ".json", ".jsonl"}
ENCODINGS = ("utf-8-sig", "utf-8", "cp1251", "cp866")
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")
RE_SAFE_INTL_PHONE = re.compile(r"^\+\d{10,15}$")
RE_SAFE_NUMBER = re.compile(r"^-?\d+(?:[.,]\d+)?$")
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# --- Clean synthetic Russian FIO pools ---
MALE_SURNAMES = (
    "Соколов", "Волков", "Морозов", "Новиков", "Федоров", "Орлов", "Лебедев", "Егоров",
    "Павлов", "Козлов", "Степанов", "Николаев", "Макаров", "Андреев", "Захаров", "Зайцев",
    "Борисов", "Королев", "Герасимов", "Пономарев", "Григорьев", "Лазарев", "Медведев", "Ершов",
    "Никитин", "Соловьев", "Романов", "Тихонов", "Миронов", "Белов", "Комаров", "Киселев",
)
MALE_FIRST_NAMES = (
    "Алексей", "Дмитрий", "Сергей", "Андрей", "Максим", "Евгений", "Владимир", "Николай",
    "Артем", "Илья", "Кирилл", "Михаил", "Роман", "Павел", "Виктор", "Олег",
    "Антон", "Денис", "Игорь", "Константин", "Тимур", "Георгий", "Вадим", "Станислав",
)
MALE_PATRONYMICS = (
    "Александрович", "Сергеевич", "Дмитриевич", "Андреевич", "Алексеевич", "Владимирович",
    "Николаевич", "Михайлович", "Евгеньевич", "Павлович", "Викторович", "Игоревич",
    "Олегович", "Романович", "Максимович", "Константинович",
)

FEMALE_SURNAMES = (
    "Соколова", "Волкова", "Морозова", "Новикова", "Федорова", "Орлова", "Лебедева", "Егорова",
    "Павлова", "Козлова", "Степанова", "Николаева", "Макарова", "Андреева", "Захарова", "Зайцева",
    "Борисова", "Королева", "Герасимова", "Пономарева", "Григорьева", "Лазарева", "Медведева", "Ершова",
    "Никитина", "Соловьева", "Романова", "Тихонова", "Миронова", "Белова", "Комарова", "Киселева",
)
FEMALE_FIRST_NAMES = (
    "Анна", "Мария", "Елена", "Ольга", "Наталья", "Татьяна", "Ирина", "Светлана",
    "Екатерина", "Юлия", "Дарья", "Алина", "Ксения", "Виктория", "Полина", "Валерия",
    "Марина", "Вероника", "Кристина", "Оксана", "Надежда", "Любовь", "Галина", "Лариса",
)
FEMALE_PATRONYMICS = (
    "Александровна", "Сергеевна", "Дмитриевна", "Андреевна", "Алексеевна", "Владимировна",
    "Николаевна", "Михайловна", "Евгеньевна", "Павловна", "Викторовна", "Игоревна",
    "Олеговна", "Романовна", "Максимовна", "Константиновна",
)

SYNTHETIC_SURNAMES = frozenset(MALE_SURNAMES + FEMALE_SURNAMES)
SYNTHETIC_FIRST_NAMES = frozenset(MALE_FIRST_NAMES + FEMALE_FIRST_NAMES)
SYNTHETIC_PATRONYMICS = frozenset(MALE_PATRONYMICS + FEMALE_PATRONYMICS)
SHORT_PII_STEMS = frozenset({"фио", "инн", "имя", "тел", "fio", "inn", "dob", "tel"})

# --- Column name classification ---
COLUMN_HINTS: dict[str, tuple[str, ...]] = {
    "inn": ("inn", "инн", "tax_id", "taxpayer_id", "client_inn", "customer_inn", "payer_inn", "contractor_inn"),
    "snils": ("snils", "снилс", "insurance_number", "pension_id"),
    "bank_card": ("card", "card_number", "card_num", "pan", "карта", "номер_карты", "bank_card", "mir_card"),
    "phone": ("phone", "tel", "telephone", "mobile", "телефон", "моб", "тел", "client_phone", "contact_phone"),
    "email": ("email", "e-mail", "e_mail", "mail", "почта", "эл_почта", "client_email", "contact_email"),
    "passport": ("passport", "паспорт", "passport_num", "passport_number", "паспорт_рф", "серия_номер"),
    "fio": (
        "fio", "фио", "full_name", "fullname", "client_name", "customer_name", "employee_name",
        "сотрудник", "клиент", "владелец", "получатель", "contact_name", "person_name", "фамилия_имя",
        "name",
    ),
    "first_name": ("first_name", "firstname", "given_name", "имя"),
    "last_name": ("last_name", "lastname", "surname", "family_name", "фамилия"),
    "patronymic": ("patronymic", "middle_name", "middlename", "отчество"),
    "address": (
        "address", "адрес", "street", "улица", "residence", "registration_address",
        "адрес_проживания", "адрес_регистрации", "delivery_address", "адрес_доставки",
    ),
    "birthdate": ("birth_date", "birthdate", "dob", "date_of_birth", "дата_рождения", "др", "birthday", "born"),
}

QUASI_IDENTIFIER_TOKENS: dict[str, tuple[str, ...]] = {
    "location": ("city", "город", "region", "регион", "district", "район", "address", "адрес", "branch", "филиал"),
    "birthdate_age": ("birth_date", "birthdate", "dob", "date_of_birth", "дата_рождения", "др", "birthday", "age", "возраст"),
    "position_org": (
        "position", "должность", "job_title", "role", "department", "отдел",
        "company", "компания", "organization", "организация", "profession", "профессия",
    ),
    "gender": ("gender", "sex", "пол"),
}

# --- Regex patterns ---
RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
RE_SNILS_FMT = re.compile(r"\b(\d{3})-(\d{3})-(\d{3})[ -](\d{2})\b")
RE_SNILS_RAW_CONTEXT = re.compile(r"(?i)(снилс|snils|пфр|сфр)([\s:=№#-]*)(\d{11})\b")
RE_CARD_CANDIDATE = re.compile(r"(?<!\d)((?:220[0-4]|4\d{3}|5[1-5]\d{2}|222[1-9]|22[3-9]\d|2[3-6]\d{2}|27[01]\d|2720)(?:[\s-]?\d{4}){3})(?!\d)")
RE_PHONE_INLINE = re.compile(r"(?<!\d)(?:\+7|8)[\s\-()]*[3489]\d{2}[\s\-()]*\d{3}[\s\-()]*\d{2}[\s\-()]*\d{2}(?!\d)")
RE_INN_CONTEXT = re.compile(r"(?i)(инн|inn)([\s:=№#-]*)(\d{10}(?:\d{2})?)\b")
RE_BARE_INN_12 = re.compile(r"(?<!\d)(\d{12})(?!\d)")
RE_PASSPORT_CONTEXT = re.compile(r"(?i)(паспорт|passport|серия)([\s:=№#-]*)(\d{2}\s?\d{2}[\s№#-]*\d{6})\b")
RE_FIO_INLINE = re.compile(
    r"\b([А-ЯЁ][а-яё]{1,25}[ \u00a0]+[А-ЯЁ][а-яё]{1,20}[ \u00a0]+[А-ЯЁ][а-яё]{2,25}(?:ович|евич|ич|овна|евна|ична|инична))\b"
)
RE_FIO_INITIALS_INLINE = re.compile(
    r"\b([А-ЯЁ][а-яё]{1,25}[ \u00a0]+[А-ЯЁ]\.[ \u00a0]?[А-ЯЁ]\.)"
)
RE_FIO_TWO_WORD_INLINE = re.compile(
    r"\b([А-ЯЁ][а-яё]{1,25}(?:ов|ев|ин|ын|ский|цкий|ова|ева|ина|ына|ская|цкая)[ \u00a0]+[А-ЯЁ][а-яё]{2,20})\b"
)
RE_ADDRESS_INLINE = re.compile(
    r"(?i)(?:г\.\s*[А-ЯЁа-яё-]{2,25},\s*)?"
    r"(?:ул\.|улица|пр-т|проспект|пер\.|переулок|бул\.|бульвар|ш\.|шоссе|наб\.|набережная)"
    r"\s*[А-ЯЁа-яё0-9.\-\s]{2,40},\s*(?:д\.|дом)\s*\d+[А-ЯЁа-яё0-9/\-]*"
    r"(?:,\s*(?:кв\.|квартира|оф\.|офис)\s*\d+[А-ЯЁа-яё0-9/\-]*)?"
)
RE_DATE_ISO = re.compile(r"^(\d{4})-(\d{2})-(\d{2})(?:[T\s].*)?$")
RE_DATE_RU = re.compile(r"^(\d{2})[./-](\d{2})[./-](\d{4})$")
RE_EXCEL_SERIAL = re.compile(r"^\d{1,5}(?:\.\d+)?$")
RE_CELL_REF = re.compile(r"^([A-Z]+)(\d+)$")


@dataclass
class Finding:
    rule_id: str
    severity: str
    file: str
    message: str
    details: dict[str, Any]


# --- Decimal helpers ---

def pct_decimal(numerator: int, denominator: int) -> Decimal:
    """Compute percentage with Decimal ROUND_HALF_UP to 2 decimal places."""
    if denominator <= 0:
        return Decimal("0.00")
    val = (Decimal(numerator) * Decimal("100")) / Decimal(denominator)
    return val.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


# --- CSV Formula Injection protection ---

def sanitize_csv_cell(value: Any) -> str:
    """Protect CSV/TSV cells against spreadsheet formula injection (=, +, -, @, tab, CR, LF).

    Preserves valid international phones (+7900...) and plain negative numbers (-12.5)
    so CSV<->JSON FK joins remain 100% verbatim.
    """
    text = str(value) if value is not None else ""
    if not text:
        return ""
    stripped = text.strip()
    if RE_SAFE_INTL_PHONE.match(stripped) or RE_SAFE_NUMBER.match(stripped):
        return text
    if text[0] in ("\t", "\r", "\n") or text.lstrip()[:1] in ("=", "+", "-", "@"):
        return "'" + text
    return text


# --- Checksum validators (FNS INN, SFR SNILS, Luhn) ---

def is_valid_inn(value: str) -> bool:
    """Validate 10-digit or 12-digit Russian INN using FNS mod-11 weights."""
    digits = re.sub(r"\D", "", value)
    if len(digits) == 10:
        nums = [int(c) for c in digits]
        w10 = (2, 4, 10, 3, 5, 9, 4, 6, 8)
        c10 = (sum(nums[i] * w10[i] for i in range(9)) % 11) % 10
        return nums[9] == c10
    if len(digits) == 12:
        nums = [int(c) for c in digits]
        w11 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        w12 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        c11 = (sum(nums[i] * w11[i] for i in range(10)) % 11) % 10
        c12 = (sum(nums[i] * w12[i] for i in range(11)) % 11) % 10
        return nums[10] == c11 and nums[11] == c12
    return False


def is_valid_snils(value: str) -> bool:
    """Validate 11-digit Russian SNILS using SFR (PFR) mod-101 checksum."""
    digits = re.sub(r"\D", "", value)
    if len(digits) != 11:
        return False
    base_num = int(digits[:9])
    if base_num <= 1001998:
        return False
    total = sum(int(digits[i]) * (9 - i) for i in range(9))
    if total < 100:
        expected = total
    elif total in (100, 101):
        expected = 0
    else:
        rem = total % 101
        expected = 0 if rem in (100, 101) else rem
    return expected == int(digits[9:11])


def is_valid_luhn(value: str) -> bool:
    """Validate bank card number using Luhn checksum."""
    digits = re.sub(r"\D", "", value)
    if len(digits) != 16:
        return False
    total = 0
    for idx, ch in enumerate(digits):
        d = int(ch)
        if idx % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# --- Deterministic HMAC-SHA256 Tokenizer ---

class DeterministicAnonymizer:
    """Deterministic HMAC-SHA256 Russian PII anonymizer with checksum-valid synthetic generators."""

    def __init__(self, salt: str, salt_source: str) -> None:
        self.salt = salt
        self.salt_source = salt_source
        self._key = salt.encode("utf-8")
        # category -> {synthetic_token: original_canonical}
        self.mappings: dict[str, dict[str, str]] = {
            "inn": {},
            "snils": {},
            "bank_card": {},
            "phone": {},
            "email": {},
            "passport": {},
            "fio": {},
            "first_name": {},
            "last_name": {},
            "patronymic": {},
            "address": {},
            "birthdate": {},
        }
        # category -> {original_canonical: synthetic_token}
        self._forward: dict[str, dict[str, str]] = {cat: {} for cat in self.mappings}
        # Track raw original PII tokens for zero-leak verification
        self.original_secrets: set[str] = set()
        self.original_digit_secrets: set[str] = set()
        self.category_hits: Counter[str] = Counter()

    def _hmac_bytes(self, category: str, canonical: str, attempt: int = 0) -> bytes:
        msg = f"{category}:{canonical}:{attempt}".encode("utf-8")
        return hmac.new(self._key, msg, hashlib.sha256).digest()

    def _register(self, category: str, canonical: str, synthetic: str, raw_value: str | None = None) -> str:
        self._forward[category][canonical] = synthetic
        self.mappings[category][synthetic] = canonical
        self.category_hits[category] += 1
        if category != "birthdate":
            if raw_value and len(raw_value.strip()) >= 5:
                self.original_secrets.add(raw_value.strip())
            if len(canonical) >= 5:
                self.original_secrets.add(canonical)
            if category in ("inn", "snils", "bank_card", "passport", "phone"):
                digits = re.sub(r"\D", "", canonical)
                if len(digits) >= 10:
                    self.original_digit_secrets.add(digits)
        return synthetic

    def anonymize_inn(self, raw_value: str) -> str:
        digits = re.sub(r"\D", "", raw_value)
        if len(digits) not in (10, 12):
            return raw_value
        if digits in self._forward["inn"]:
            self.category_hits["inn"] += 1
            self.original_secrets.add(raw_value.strip())
            self.original_digit_secrets.add(digits)
            return self._forward["inn"][digits]

        attempt = 0
        while True:
            digest = self._hmac_bytes("inn", digits, attempt)
            num_int = int.from_bytes(digest[:8], "big")
            if len(digits) == 10:
                body = "99" + f"{num_int % 10_000_000:07d}"
                nums = [int(c) for c in body]
                w10 = (2, 4, 10, 3, 5, 9, 4, 6, 8)
                c10 = (sum(nums[i] * w10[i] for i in range(9)) % 11) % 10
                synth = f"{body}{c10}"
            else:
                body = "99" + f"{num_int % 100_000_000:08d}"
                nums = [int(c) for c in body]
                w11 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
                c11 = (sum(nums[i] * w11[i] for i in range(10)) % 11) % 10
                nums11 = nums + [c11]
                w12 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
                c12 = (sum(nums11[i] * w12[i] for i in range(11)) % 11) % 10
                synth = f"{body}{c11}{c12}"

            if synth != digits and synth not in self.mappings["inn"]:
                assert is_valid_inn(synth)
                return self._register("inn", digits, synth, raw_value)
            attempt += 1

    def anonymize_snils(self, raw_value: str) -> str:
        digits = re.sub(r"\D", "", raw_value)
        if len(digits) != 11:
            return raw_value
        if digits in self._forward["snils"]:
            self.category_hits["snils"] += 1
            self.original_secrets.add(raw_value.strip())
            self.original_digit_secrets.add(digits)
            return self._forward["snils"][digits]

        attempt = 0
        while True:
            digest = self._hmac_bytes("snils", digits, attempt)
            num_int = int.from_bytes(digest[:8], "big")
            # Start with 9 so base_num is always > 1001998
            body = "9" + f"{num_int % 100_000_000:08d}"
            # Avoid 3 identical consecutive digits in synthetic SNILS
            if any(body[i] == body[i + 1] == body[i + 2] for i in range(7)):
                attempt += 1
                continue
            total = sum(int(body[i]) * (9 - i) for i in range(9))
            if total < 100:
                cc = total
            elif total in (100, 101):
                cc = 0
            else:
                rem = total % 101
                cc = 0 if rem in (100, 101) else rem
            synth_digits = f"{body}{cc:02d}"
            synth_fmt = f"{body[:3]}-{body[3:6]}-{body[6:9]} {cc:02d}"
            if synth_digits != digits and synth_fmt not in self.mappings["snils"]:
                assert is_valid_snils(synth_fmt)
                return self._register("snils", digits, synth_fmt, raw_value)
            attempt += 1

    def anonymize_bank_card(self, raw_value: str) -> str:
        digits = re.sub(r"\D", "", raw_value)
        if len(digits) != 16:
            return raw_value
        if digits in self._forward["bank_card"]:
            self.category_hits["bank_card"] += 1
            self.original_secrets.add(raw_value.strip())
            self.original_digit_secrets.add(digits)
            return self._forward["bank_card"][digits]

        attempt = 0
        while True:
            digest = self._hmac_bytes("bank_card", digits, attempt)
            num_int = int.from_bytes(digest[:8], "big")
            prefix15 = "2200" + f"{num_int % 100_000_000_000:011d}"
            total = 0
            for idx, ch in enumerate(prefix15):
                d = int(ch)
                if idx % 2 == 0:
                    d *= 2
                    if d > 9:
                        d -= 9
                total += d
            check = (10 - (total % 10)) % 10
            synth = f"{prefix15}{check}"
            if synth != digits and synth not in self.mappings["bank_card"]:
                assert is_valid_luhn(synth)
                return self._register("bank_card", digits, synth, raw_value)
            attempt += 1

    def anonymize_phone(self, raw_value: str) -> str:
        digits = re.sub(r"\D", "", raw_value)
        if len(digits) == 10 and digits[0] in "3489":
            digits = "7" + digits
        elif len(digits) == 11 and digits.startswith("8"):
            digits = "7" + digits[1:]
        if len(digits) != 11 or not digits.startswith("7"):
            return raw_value

        if digits in self._forward["phone"]:
            self.category_hits["phone"] += 1
            self.original_secrets.add(raw_value.strip())
            self.original_digit_secrets.add(digits)
            return self._forward["phone"][digits]

        attempt = 0
        while True:
            digest = self._hmac_bytes("phone", digits, attempt)
            num_int = int.from_bytes(digest[:8], "big")
            tail7 = f"{num_int % 10_000_000:07d}"
            synth = f"+7900{tail7}"
            if f"7900{tail7}" != digits and synth not in self.mappings["phone"]:
                return self._register("phone", digits, synth, raw_value)
            attempt += 1

    def anonymize_email(self, raw_value: str) -> str:
        canonical = raw_value.strip().lower()
        if "@" not in canonical:
            return raw_value
        if canonical in self._forward["email"]:
            self.category_hits["email"] += 1
            self.original_secrets.add(raw_value.strip())
            self.original_secrets.add(canonical)
            return self._forward["email"][canonical]

        attempt = 0
        while True:
            digest = self._hmac_bytes("email", canonical, attempt)
            hash8 = digest.hex()[:8]
            synth = f"user_{hash8}@example.ru"
            if synth != canonical and synth not in self.mappings["email"]:
                return self._register("email", canonical, synth, raw_value)
            attempt += 1

    def anonymize_passport(self, raw_value: str) -> str:
        digits = re.sub(r"\D", "", raw_value)
        if len(digits) != 10:
            return raw_value
        if digits in self._forward["passport"]:
            self.category_hits["passport"] += 1
            self.original_secrets.add(raw_value.strip())
            self.original_digit_secrets.add(digits)
            return self._forward["passport"][digits]

        attempt = 0
        while True:
            digest = self._hmac_bytes("passport", digits, attempt)
            num_int = int.from_bytes(digest[:8], "big")
            num6 = f"{num_int % 1_000_000:06d}"
            synth = f"99 99 {num6}"
            if f"9999{num6}" != digits and synth not in self.mappings["passport"]:
                return self._register("passport", digits, synth, raw_value)
            attempt += 1

    def anonymize_fio(self, raw_value: str) -> str:
        canonical = " ".join(raw_value.strip().split())
        if not canonical:
            return raw_value
        if canonical in self._forward["fio"]:
            self.category_hits["fio"] += 1
            self.original_secrets.add(canonical)
            return self._forward["fio"][canonical]

        parts = canonical.split()
        is_female = False
        if parts:
            last_word = parts[-1].lower()
            first_word = parts[0].lower()
            if last_word.endswith(("овна", "евна", "ична", "инична")) or first_word.endswith(("ова", "ева", "ина", "ская")):
                is_female = True

        is_initials = bool(RE_FIO_INITIALS_INLINE.fullmatch(canonical))
        surnames = FEMALE_SURNAMES if is_female else MALE_SURNAMES
        first_names = FEMALE_FIRST_NAMES if is_female else MALE_FIRST_NAMES
        patronymics = FEMALE_PATRONYMICS if is_female else MALE_PATRONYMICS

        max_pool_attempts = 64
        for attempt in range(max_pool_attempts):
            digest = self._hmac_bytes("fio", canonical, attempt)
            s_idx = int.from_bytes(digest[0:2], "big") % len(surnames)
            f_idx = int.from_bytes(digest[2:4], "big") % len(first_names)
            p_idx = int.from_bytes(digest[4:6], "big") % len(patronymics)
            if is_initials:
                synth = f"{surnames[s_idx]} {first_names[f_idx][0]}.{patronymics[p_idx][0]}."
            elif len(parts) == 2:
                synth = f"{surnames[s_idx]} {first_names[f_idx]}"
            elif len(parts) == 1:
                synth = surnames[s_idx]
            else:
                synth = f"{surnames[s_idx]} {first_names[f_idx]} {patronymics[p_idx]}"

            if synth != canonical and synth not in self.mappings["fio"]:
                return self._register("fio", canonical, synth, raw_value)

        # Deterministic suffixed fallback when fixed pools saturate (never infinite-loops)
        suffix_attempt = 0
        while True:
            digest = self._hmac_bytes("fio_overflow", canonical, suffix_attempt)
            s_idx = int.from_bytes(digest[0:2], "big") % len(surnames)
            f_idx = int.from_bytes(digest[2:4], "big") % len(first_names)
            p_idx = int.from_bytes(digest[4:6], "big") % len(patronymics)
            tag = digest.hex()[:4].upper()
            if is_initials:
                synth = f"{surnames[s_idx]}-{tag} {first_names[f_idx][0]}.{patronymics[p_idx][0]}."
            elif len(parts) == 2:
                synth = f"{surnames[s_idx]}-{tag} {first_names[f_idx]}"
            elif len(parts) == 1:
                synth = f"{surnames[s_idx]}-{tag}"
            else:
                synth = f"{surnames[s_idx]}-{tag} {first_names[f_idx]} {patronymics[p_idx]}"
            if synth != canonical and synth not in self.mappings["fio"]:
                return self._register("fio", canonical, synth, raw_value)
            suffix_attempt += 1

    def anonymize_name_part(self, raw_value: str, part_kind: str) -> str:
        """Deterministically anonymize split name columns (first_name, last_name, patronymic)."""
        canonical = " ".join(raw_value.strip().split())
        if not canonical:
            return raw_value
        if canonical in self._forward[part_kind]:
            self.category_hits[part_kind] += 1
            if len(canonical) >= 5:
                self.original_secrets.add(canonical)
            return self._forward[part_kind][canonical]

        low = canonical.lower()
        is_female = (
            low.endswith(("овна", "евна", "ична", "инична"))
            if part_kind == "patronymic"
            else low.endswith(("ова", "ева", "ина", "ская"))
            if part_kind == "last_name"
            else low.endswith(("а", "я")) and low not in ("илья", "никита", "данила", "фома", "лука")
        )
        pool = (
            (FEMALE_FIRST_NAMES if is_female else MALE_FIRST_NAMES)
            if part_kind == "first_name"
            else (FEMALE_SURNAMES if is_female else MALE_SURNAMES)
            if part_kind == "last_name"
            else (FEMALE_PATRONYMICS if is_female else MALE_PATRONYMICS)
        )

        for attempt in range(64):
            digest = self._hmac_bytes(part_kind, canonical, attempt)
            idx = int.from_bytes(digest[0:2], "big") % len(pool)
            synth = pool[idx]
            if synth != canonical and synth not in self.mappings[part_kind]:
                return self._register(part_kind, canonical, synth, raw_value)

        suffix_attempt = 0
        while True:
            digest = self._hmac_bytes(f"{part_kind}_overflow", canonical, suffix_attempt)
            idx = int.from_bytes(digest[0:2], "big") % len(pool)
            tag = digest.hex()[:4].upper()
            synth = f"{pool[idx]}-{tag}"
            if synth != canonical and synth not in self.mappings[part_kind]:
                return self._register(part_kind, canonical, synth, raw_value)
            suffix_attempt += 1

    def anonymize_address(self, raw_value: str) -> str:
        canonical = " ".join(raw_value.strip().split())
        if not canonical:
            return raw_value
        if canonical in self._forward["address"]:
            self.category_hits["address"] += 1
            self.original_secrets.add(canonical)
            return self._forward["address"][canonical]

        streets = (
            "Тестовая", "Синтетическая", "Примерная", "Учебная",
            "Проектная", "Центральная", "Парковая", "Садовая",
        )
        attempt = 0
        while True:
            digest = self._hmac_bytes("address", canonical, attempt)
            st = streets[int.from_bytes(digest[0:2], "big") % len(streets)]
            house = (int.from_bytes(digest[2:4], "big") % 199) + 1
            apt = (int.from_bytes(digest[4:6], "big") % 299) + 1
            synth = f"ул. {st}, д. {house}, кв. {apt}"
            if synth != canonical and synth not in self.mappings["address"]:
                return self._register("address", canonical, synth, raw_value)
            attempt += 1

    def anonymize_birthdate(self, raw_value: str) -> str:
        text = raw_value.strip()
        if not text:
            return raw_value
        m_iso = RE_DATE_ISO.match(text)
        year: str | None = None
        if m_iso:
            year = m_iso.group(1)
        else:
            m_ru = RE_DATE_RU.match(text)
            if m_ru:
                year = m_ru.group(3)
            elif RE_EXCEL_SERIAL.match(text):
                serial = float(text)
                if 1.0 <= serial <= 73050.0:
                    dt = datetime(1899, 12, 30) + timedelta(days=int(serial))
                    year = str(dt.year)
        if not year:
            return raw_value
        synth = f"{year}-01-01"
        if text not in self._forward["birthdate"]:
            self._forward["birthdate"][text] = synth
            # For birthdates, keep count and generalization note; multiple originals map to YYYY-01-01
            self.mappings["birthdate"].setdefault(synth, "generalized_year_bracket")
        self.category_hits["birthdate"] += 1
        return synth


# --- Column & inline value anonymization ---

def classify_column(col_name: str) -> str | None:
    norm = col_name.strip().lower().replace("-", "_").replace(" ", "_")
    for category, hints in COLUMN_HINTS.items():
        if norm in hints:
            return category
    tokens = [t for t in norm.split("_") if t]
    for category, hints in COLUMN_HINTS.items():
        for h in hints:
            if len(h) >= 4 and (norm.endswith("_" + h) or norm.startswith(h + "_")):
                return category
            if h in SHORT_PII_STEMS and h in tokens:
                return category
    return None


def classify_quasi_identifier(col_name: str) -> str | None:
    norm = col_name.strip().lower().replace("-", "_").replace(" ", "_")
    for group, tokens in QUASI_IDENTIFIER_TOKENS.items():
        if norm in tokens:
            return group
        for tok in tokens:
            if len(tok) >= 4 and (norm.endswith("_" + tok) or norm.startswith(tok + "_")):
                return group
    return None


def anonymize_inline_text(
    text: str,
    anon: DeterministicAnonymizer,
    file_cat_counts: Counter[str],
) -> tuple[str, bool]:
    """Scan generic text cell for inline Russian PII and replace deterministically."""
    out = text
    changed = False

    def _sub_email(m: re.Match[str]) -> str:
        nonlocal changed
        changed = True
        file_cat_counts["email"] += 1
        return anon.anonymize_email(m.group(0))

    out = RE_EMAIL.sub(_sub_email, out)

    def _sub_snils(m: re.Match[str]) -> str:
        nonlocal changed
        val = m.group(0)
        if is_valid_snils(val):
            changed = True
            file_cat_counts["snils"] += 1
            return anon.anonymize_snils(val)
        return val

    out = RE_SNILS_FMT.sub(_sub_snils, out)

    def _sub_snils_raw(m: re.Match[str]) -> str:
        nonlocal changed
        prefix, sep, digits = m.group(1), m.group(2), m.group(3)
        if is_valid_snils(digits):
            changed = True
            file_cat_counts["snils"] += 1
            return f"{prefix}{sep}{anon.anonymize_snils(digits)}"
        return m.group(0)

    out = RE_SNILS_RAW_CONTEXT.sub(_sub_snils_raw, out)

    def _sub_card(m: re.Match[str]) -> str:
        nonlocal changed
        val = m.group(1)
        if is_valid_luhn(val):
            changed = True
            file_cat_counts["bank_card"] += 1
            return anon.anonymize_bank_card(val)
        return val

    out = RE_CARD_CANDIDATE.sub(_sub_card, out)

    def _sub_phone(m: re.Match[str]) -> str:
        nonlocal changed
        val = m.group(0)
        changed = True
        file_cat_counts["phone"] += 1
        return anon.anonymize_phone(val)

    out = RE_PHONE_INLINE.sub(_sub_phone, out)

    def _sub_inn(m: re.Match[str]) -> str:
        nonlocal changed
        prefix, sep, digits = m.group(1), m.group(2), m.group(3)
        if is_valid_inn(digits):
            changed = True
            file_cat_counts["inn"] += 1
            return f"{prefix}{sep}{anon.anonymize_inn(digits)}"
        return m.group(0)

    out = RE_INN_CONTEXT.sub(_sub_inn, out)

    def _sub_passport(m: re.Match[str]) -> str:
        nonlocal changed
        prefix, sep, val = m.group(1), m.group(2), m.group(3)
        if len(re.sub(r"\D", "", val)) == 10:
            changed = True
            file_cat_counts["passport"] += 1
            return f"{prefix}{sep}{anon.anonymize_passport(val)}"
        return m.group(0)

    out = RE_PASSPORT_CONTEXT.sub(_sub_passport, out)

    def _sub_address(m: re.Match[str]) -> str:
        nonlocal changed
        val = m.group(0)
        changed = True
        file_cat_counts["address"] += 1
        return anon.anonymize_address(val)

    out = RE_ADDRESS_INLINE.sub(_sub_address, out)

    def _sub_fio(m: re.Match[str]) -> str:
        nonlocal changed
        val = m.group(1)
        changed = True
        file_cat_counts["fio"] += 1
        return anon.anonymize_fio(val)

    out = RE_FIO_INLINE.sub(_sub_fio, out)
    out = RE_FIO_INITIALS_INLINE.sub(_sub_fio, out)
    # Replace 2-word FIO only when not already part of a synthetic 3-word FIO
    synth_fios = set(anon.mappings["fio"].keys())

    def _sub_fio_two(m: re.Match[str]) -> str:
        nonlocal changed
        val = m.group(1)
        if any(val in sf for sf in synth_fios):
            return val
        changed = True
        file_cat_counts["fio"] += 1
        return anon.anonymize_fio(val)

    out = RE_FIO_TWO_WORD_INLINE.sub(_sub_fio_two, out)

    return out, changed


def anonymize_cell(
    col_name: str,
    value: Any,
    anon: DeterministicAnonymizer,
    file_cat_counts: Counter[str],
    inline_hits: list[str],
) -> tuple[Any, bool]:
    """Anonymize a single field/cell by column hint or value-level detection."""
    if value is None:
        return value, False
    if isinstance(value, bool):
        return value, False

    raw_str = str(value).strip()
    if not raw_str:
        return value, False

    col_cat = classify_column(col_name)
    if col_cat == "inn":
        digits = re.sub(r"\D", "", raw_str)
        if len(digits) in (10, 12):
            file_cat_counts["inn"] += 1
            return anon.anonymize_inn(raw_str), True
    elif col_cat == "snils":
        digits = re.sub(r"\D", "", raw_str)
        if len(digits) == 11:
            file_cat_counts["snils"] += 1
            return anon.anonymize_snils(raw_str), True
    elif col_cat == "bank_card":
        digits = re.sub(r"\D", "", raw_str)
        if len(digits) == 16:
            file_cat_counts["bank_card"] += 1
            return anon.anonymize_bank_card(raw_str), True
    elif col_cat == "phone":
        digits = re.sub(r"\D", "", raw_str)
        if len(digits) in (10, 11):
            file_cat_counts["phone"] += 1
            return anon.anonymize_phone(raw_str), True
    elif col_cat == "email":
        if "@" in raw_str:
            file_cat_counts["email"] += 1
            return anon.anonymize_email(raw_str), True
    elif col_cat == "passport":
        digits = re.sub(r"\D", "", raw_str)
        if len(digits) == 10:
            file_cat_counts["passport"] += 1
            return anon.anonymize_passport(raw_str), True
    elif col_cat == "fio":
        file_cat_counts["fio"] += 1
        return anon.anonymize_fio(raw_str), True
    elif col_cat in ("first_name", "last_name", "patronymic"):
        file_cat_counts[col_cat] += 1
        return anon.anonymize_name_part(raw_str, col_cat), True
    elif col_cat == "address":
        file_cat_counts["address"] += 1
        return anon.anonymize_address(raw_str), True
    elif col_cat == "birthdate":
        synth_date = anon.anonymize_birthdate(raw_str)
        if (
            synth_date != raw_str
            or RE_DATE_ISO.match(raw_str)
            or RE_DATE_RU.match(raw_str)
            or RE_EXCEL_SERIAL.match(raw_str)
        ):
            file_cat_counts["birthdate"] += 1
            return synth_date, True

    # Fallback: value-level detection on unlabeled or free-text fields
    if isinstance(value, str):
        # Direct standalone checks for unlabeled columns
        if RE_EMAIL.fullmatch(raw_str):
            file_cat_counts["email"] += 1
            return anon.anonymize_email(raw_str), True
        if RE_SNILS_FMT.fullmatch(raw_str) and is_valid_snils(raw_str):
            file_cat_counts["snils"] += 1
            return anon.anonymize_snils(raw_str), True
        if RE_CARD_CANDIDATE.fullmatch(raw_str) and is_valid_luhn(raw_str):
            file_cat_counts["bank_card"] += 1
            return anon.anonymize_bank_card(raw_str), True
        if RE_PHONE_INLINE.fullmatch(raw_str):
            file_cat_counts["phone"] += 1
            return anon.anonymize_phone(raw_str), True
        if re.fullmatch(r"\d{11}", raw_str) and not raw_str.startswith(("73", "74", "78", "79", "83", "84", "88", "89")) and is_valid_snils(raw_str):
            file_cat_counts["snils"] += 1
            return anon.anonymize_snils(raw_str), True

        updated, changed = anonymize_inline_text(value, anon, file_cat_counts)
        if changed:
            inline_hits.append(col_name)
            return updated, True

    return value, False


# --- File readers (CSV/TSV/XLSX/JSON/JSONL) ---

def decode_text_file(path: Path) -> tuple[str, str]:
    raw = path.read_bytes()
    for enc in ENCODINGS:
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace"), "utf-8-replace"


def detect_csv_delimiter(sample: str) -> str:
    first_lines = [ln for ln in sample.splitlines()[:10] if ln.strip()]
    if not first_lines:
        return ","
    head = first_lines[0]
    counts = {sep: head.count(sep) for sep in (";", ",", "\t")}
    best = max(counts, key=lambda k: counts[k])
    return best if counts[best] > 0 else ","


def _col_letters_to_index(letters: str) -> int:
    idx = 0
    for ch in letters:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx - 1


def _parse_xlsx_sheet_xml(sheet_bytes: bytes, shared_strings: list[str]) -> list[list[str]]:
    sheet_root = ET.fromstring(sheet_bytes)
    rows: list[list[str]] = []
    max_cols = 0

    for row_el in sheet_root.iter():
        if not (row_el.tag.endswith("}row") or row_el.tag == "row"):
            continue
        row_map: dict[int, str] = {}
        seq_idx = 0
        for cell in row_el:
            if not (cell.tag.endswith("}c") or cell.tag == "c"):
                continue
            ref = cell.attrib.get("r", "")
            m = RE_CELL_REF.match(ref)
            col_idx = _col_letters_to_index(m.group(1)) if m else seq_idx
            seq_idx = col_idx + 1
            ctype = cell.attrib.get("t", "")

            val_str = ""
            if ctype == "inlineStr":
                parts = []
                for elem in cell.iter():
                    if (elem.tag.endswith("}t") or elem.tag == "t") and elem.text:
                        parts.append(elem.text)
                val_str = "".join(parts)
            else:
                v_el = None
                for child in cell:
                    if child.tag.endswith("}v") or child.tag == "v":
                        v_el = child
                        break
                raw_val = v_el.text if (v_el is not None and v_el.text is not None) else ""
                if ctype == "s" and raw_val.isdigit():
                    s_idx = int(raw_val)
                    val_str = shared_strings[s_idx] if 0 <= s_idx < len(shared_strings) else ""
                elif ctype == "b":
                    val_str = "TRUE" if raw_val == "1" else "FALSE"
                else:
                    val_str = raw_val

            row_map[col_idx] = val_str
            if col_idx + 1 > max_cols:
                max_cols = col_idx + 1

        if row_map:
            row_list = [row_map.get(i, "") for i in range(max_cols)]
            rows.append(row_list)

    for r in rows:
        if len(r) < max_cols:
            r.extend([""] * (max_cols - len(r)))
    return rows


def read_xlsx_sheets(path: Path) -> list[tuple[str, list[list[str]]]]:
    """Stdlib-only .xlsx reader returning ALL sheets as (sheet_name, rows)."""
    with zipfile.ZipFile(path, "r") as zf:
        names = set(zf.namelist())
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in names:
            root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in root.iter():
                if si.tag.endswith("}si") or si.tag == "si":
                    parts: list[str] = []
                    for elem in si.iter():
                        if (elem.tag.endswith("}t") or elem.tag == "t") and elem.text:
                            parts.append(elem.text)
                    shared_strings.append("".join(parts))

        sheet_targets: list[tuple[str, str]] = []
        if "xl/workbook.xml" in names and "xl/_rels/workbook.xml.rels" in names:
            wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
            rels_root = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
            rel_map: dict[str, str] = {}
            for rel in rels_root.iter():
                if rel.tag.endswith("}Relationship") or rel.tag == "Relationship":
                    rid = rel.attrib.get("Id")
                    target = rel.attrib.get("Target")
                    if rid and target:
                        rel_map[rid] = target
            for idx, sheet in enumerate(
                (el for el in wb_root.iter() if el.tag.endswith("}sheet") or el.tag == "sheet"),
                start=1,
            ):
                sheet_name = sheet.attrib.get("name", f"sheet{idx}")
                rid = None
                for k, v in sheet.attrib.items():
                    if k.endswith("}id") or k == "r:id":
                        rid = v
                        break
                if rid and rid in rel_map:
                    target = rel_map[rid].lstrip("/")
                    if not target.startswith("xl/"):
                        target = "xl/" + target
                    if target in names:
                        sheet_targets.append((sheet_name, target))

        if not sheet_targets:
            candidates = sorted(n for n in names if n.startswith("xl/worksheets/sheet") and n.endswith(".xml"))
            if not candidates:
                raise ValueError(f"No worksheet XML found in {path.name}")
            sheet_targets = [(Path(c).stem, c) for c in candidates]

        return [
            (sheet_name, _parse_xlsx_sheet_xml(zf.read(sheet_path), shared_strings))
            for sheet_name, sheet_path in sheet_targets
        ]


def read_xlsx_rows(path: Path) -> list[list[str]]:
    """Stdlib-only .xlsx reader returning rows of the first worksheet."""
    sheets = read_xlsx_sheets(path)
    return sheets[0][1] if sheets else []


# --- Quasi-identifier re-identification risk (ANON003) ---

def check_quasi_identifiers(
    rel_file: str,
    headers: list[str],
    records: list[dict[str, Any]],
) -> Finding | None:
    if len(records) < 2:
        return None
    qi_cols: list[str] = []
    qi_groups: set[str] = set()
    for col in headers:
        grp = classify_quasi_identifier(col)
        if grp:
            qi_cols.append(col)
            qi_groups.add(grp)

    if len(qi_cols) < 2:
        return None

    combo_counts: Counter[tuple[str, ...]] = Counter()
    for rec in records:
        key = tuple(str(rec.get(c, "")).strip().lower() for c in qi_cols)
        combo_counts[key] += 1

    unique_rows = sum(1 for c in combo_counts.values() if c == 1)
    if unique_rows == 0:
        return None

    unique_pct = pct_decimal(unique_rows, len(records))
    return Finding(
        rule_id="ANON003",
        severity="medium",
        file=rel_file,
        message=(
            f"Риск косвенной реидентификации по квазиидентификаторам ({', '.join(qi_cols)}): "
            f"{unique_rows} из {len(records)} записей ({unique_pct}%) имеют уникальную комбинацию (k=1)."
        ),
        details={
            "quasi_identifier_columns": qi_cols,
            "unique_k1_rows": unique_rows,
            "total_rows": len(records),
            "unique_k1_pct": str(unique_pct),
        },
    )


# --- Recursive JSON anonymization ---

def anonymize_json_node(
    node: Any,
    parent_key: str,
    anon: DeterministicAnonymizer,
    file_cat_counts: Counter[str],
    inline_hits: list[str],
    cell_stats: dict[str, int],
) -> Any:
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for k, v in node.items():
            if isinstance(v, (dict, list)):
                out[k] = anonymize_json_node(v, str(k), anon, file_cat_counts, inline_hits, cell_stats)
            else:
                cell_stats["total"] += 1
                new_v, changed = anonymize_cell(str(k), v, anon, file_cat_counts, inline_hits)
                if changed:
                    cell_stats["anonymized"] += 1
                out[k] = new_v
        return out
    if isinstance(node, list):
        return [anonymize_json_node(item, parent_key, anon, file_cat_counts, inline_hits, cell_stats) for item in node]
    cell_stats["total"] += 1
    new_v, changed = anonymize_cell(parent_key, node, anon, file_cat_counts, inline_hits)
    if changed:
        cell_stats["anonymized"] += 1
    return new_v


def extract_record_list(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list) and data and all(isinstance(x, dict) for x in data):
        return data
    if isinstance(data, dict):
        for v in data.values():
            if isinstance(v, list) and v and all(isinstance(x, dict) for x in v):
                return v
    return []


# --- File processor ---

def _safe_sheet_slug(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-zА-Яа-яЁё0-9_-]+", "_", name.strip()).strip("_")
    return cleaned or "sheet"


def process_file(
    src_path: Path,
    rel_path: Path,
    out_dir: Path,
    anon: DeterministicAnonymizer,
    findings: list[Finding],
    stats: dict[str, Any],
) -> list[Path]:
    ext = src_path.suffix.lower()
    file_cat_counts: Counter[str] = Counter()
    inline_hits: list[str] = []
    cell_stats = {"total": 0, "anonymized": 0}
    records_for_qi: list[dict[str, Any]] = []
    headers_for_qi: list[str] = []
    rel_str = rel_path.as_posix()
    written_paths: list[Path] = []

    if ext in (".csv", ".tsv"):
        text, enc = decode_text_file(src_path)
        delimiter = "\t" if ext == ".tsv" else detect_csv_delimiter(text)
        reader = csv.reader(io.StringIO(text), delimiter=delimiter)
        rows = list(reader)
        out_path = out_dir / rel_path
        out_path.parent.mkdir(parents=True, exist_ok=True)

        if not rows:
            out_path.write_text("", encoding="utf-8-sig" if ext == ".csv" else "utf-8")
        else:
            headers = rows[0]
            headers_for_qi = headers
            out_rows: list[list[str]] = [[sanitize_csv_cell(h) for h in headers]]
            for row in rows[1:]:
                padded = row + [""] * max(0, len(headers) - len(row))
                new_row: list[str] = []
                rec_dict: dict[str, Any] = {}
                for idx, h in enumerate(headers):
                    val = padded[idx]
                    cell_stats["total"] += 1
                    new_val, changed = anonymize_cell(h, val, anon, file_cat_counts, inline_hits)
                    if changed:
                        cell_stats["anonymized"] += 1
                    rec_dict[h] = new_val
                    new_row.append(sanitize_csv_cell(new_val))
                records_for_qi.append(rec_dict)
                out_rows.append(new_row)

            out_enc = "utf-8-sig" if ext == ".csv" else "utf-8"
            with out_path.open("w", encoding=out_enc, newline="") as fh:
                writer = csv.writer(fh, delimiter=delimiter)
                writer.writerows(out_rows)
        written_paths.append(out_path)
        stats["encodings_seen"].add(enc)

    elif ext == ".xlsx":
        sheets = read_xlsx_sheets(src_path)
        multi = len(sheets) > 1
        for sheet_idx, (sheet_name, rows) in enumerate(sheets, start=1):
            if not multi:
                out_rel = rel_path.with_suffix(".csv")
            else:
                slug = _safe_sheet_slug(sheet_name)
                out_rel = rel_path.with_name(f"{rel_path.stem}__{slug}.csv")
            out_path = out_dir / out_rel
            out_path.parent.mkdir(parents=True, exist_ok=True)
            sheet_records: list[dict[str, Any]] = []
            sheet_headers: list[str] = []

            if not rows:
                out_path.write_text("", encoding="utf-8-sig")
            else:
                headers = rows[0]
                sheet_headers = headers
                out_rows = [[sanitize_csv_cell(h) for h in headers]]
                for row in rows[1:]:
                    padded = row + [""] * max(0, len(headers) - len(row))
                    new_row = []
                    rec_dict = {}
                    for idx, h in enumerate(headers):
                        val = padded[idx]
                        cell_stats["total"] += 1
                        new_val, changed = anonymize_cell(h, val, anon, file_cat_counts, inline_hits)
                        if changed:
                            cell_stats["anonymized"] += 1
                        rec_dict[h] = new_val
                        new_row.append(sanitize_csv_cell(new_val))
                    sheet_records.append(rec_dict)
                    out_rows.append(new_row)

                with out_path.open("w", encoding="utf-8-sig", newline="") as fh:
                    writer = csv.writer(fh, delimiter=",")
                    writer.writerows(out_rows)

            written_paths.append(out_path)
            if multi:
                qi_sheet = check_quasi_identifiers(f"{rel_str}#{sheet_name}", sheet_headers, sheet_records)
                if qi_sheet is not None:
                    findings.append(qi_sheet)
            elif sheet_idx == 1:
                headers_for_qi = sheet_headers
                records_for_qi = sheet_records
        stats["encodings_seen"].add("xlsx-xml")

    elif ext == ".json":
        text, enc = decode_text_file(src_path)
        data = json.loads(text)
        anon_data = anonymize_json_node(data, "", anon, file_cat_counts, inline_hits, cell_stats)
        out_path = out_dir / rel_path
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(anon_data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        written_paths.append(out_path)
        records_for_qi = extract_record_list(anon_data)
        if records_for_qi:
            headers_for_qi = list(records_for_qi[0].keys())
        stats["encodings_seen"].add(enc)

    elif ext == ".jsonl":
        text, enc = decode_text_file(src_path)
        out_path = out_dir / rel_path
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_lines: list[str] = []
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            obj = json.loads(stripped)
            anon_obj = anonymize_json_node(obj, "", anon, file_cat_counts, inline_hits, cell_stats)
            if isinstance(anon_obj, dict):
                records_for_qi.append(anon_obj)
            out_lines.append(json.dumps(anon_obj, ensure_ascii=False))
        out_path.write_text("\n".join(out_lines) + ("\n" if out_lines else ""), encoding="utf-8")
        written_paths.append(out_path)
        if records_for_qi:
            headers_for_qi = list(records_for_qi[0].keys())
        stats["encodings_seen"].add(enc)
    else:
        raise ValueError(f"Unsupported extension: {ext}")

    stats["total_cells"] += cell_stats["total"]
    stats["anonymized_cells"] += cell_stats["anonymized"]
    stats["files_processed"] += 1

    # ANON001: Summary of anonymized direct PII in this file (ZERO raw PII)
    total_file_pii = sum(file_cat_counts.values())
    if total_file_pii > 0:
        sev = "medium" if inline_hits else "info"
        cats_summary = ", ".join(f"{k}={v}" for k, v in sorted(file_cat_counts.items()))
        note_inline = (
            f" Обнаружены неструктурированные ПДн в текстовых полях: {', '.join(sorted(set(inline_hits)))}."
            if inline_hits
            else ""
        )
        findings.append(
            Finding(
                rule_id="ANON001",
                severity=sev,
                file=rel_str,
                message=f"Обезличено {total_file_pii} значений ПДн ({cats_summary}).{note_inline}",
                details={
                    "anonymized_count": total_file_pii,
                    "by_category": dict(sorted(file_cat_counts.items())),
                    "inline_text_columns": sorted(set(inline_hits)),
                    "coverage_pct": str(pct_decimal(cell_stats["anonymized"], cell_stats["total"])),
                },
            )
        )

    # ANON003: Quasi-identifier re-identification risk check
    qi_finding = check_quasi_identifiers(rel_str, headers_for_qi, records_for_qi)
    if qi_finding is not None:
        findings.append(qi_finding)

    return written_paths


# --- Order No. 140 path isolation validation ---

def _paths_overlap(a: Path, b: Path) -> bool:
    a_res = a.resolve()
    b_res = b.resolve()
    return a_res == b_res or a_res in b_res.parents or b_res in a_res.parents


def validate_rkn140_separation(
    out_dir: Path,
    mapping_dir: Path,
    input_path: Path | None = None,
) -> str | None:
    """Enforce Roskomnadzor Order No. 140: mapping vault, out_dir, and input MUST NOT overlap."""
    out_res = out_dir.resolve()
    map_res = mapping_dir.resolve()
    if out_res == map_res:
        return (
            "Нарушение Приказа Роскомнадзора № 140 (от 19.06.2025): "
            "--mapping-dir не может совпадать с --out-dir. Таблицы соответствия должны храниться раздельно."
        )
    if out_res in map_res.parents:
        return (
            "Нарушение Приказа Роскомнадзора № 140 (от 19.06.2025): "
            "--mapping-dir не может находиться внутри --out-dir. Вынесите хранилище соответствий в отдельный каталог."
        )
    if map_res in out_res.parents:
        return (
            "Нарушение Приказа Роскомнадзора № 140 (от 19.06.2025): "
            "--out-dir не может находиться внутри --mapping-dir. Разделите выходной каталог и хранилище соответствий."
        )
    if input_path is not None:
        in_res = input_path.resolve()
        if input_path.is_dir():
            if _paths_overlap(out_res, in_res):
                return (
                    "Нарушение изоляции каталогов: --out-dir не может совпадать с --input "
                    "или перекрываться с ним (риск перезаписи исходных ПДн)."
                )
            if _paths_overlap(map_res, in_res):
                return (
                    "Нарушение Приказа Роскомнадзора № 140: --mapping-dir не может совпадать с --input "
                    "или перекрываться с каталогом исходных данных."
                )
        else:
            if out_res == in_res or out_res == in_res.parent or out_res in in_res.parents or in_res in out_res.parents:
                return (
                    "Нарушение изоляции каталогов: --out-dir не может совпадать с каталогом исходного файла --input "
                    "или содержать его (риск перезаписи исходных ПДн)."
                )
            if map_res == in_res or map_res == in_res.parent or map_res in in_res.parents or in_res in map_res.parents:
                return (
                    "Нарушение Приказа Роскомнадзора № 140: --mapping-dir не может совпадать с каталогом --input "
                    "или содержать исходный файл."
                )
    return None


# --- Post-anonymization Zero-Leak Verification (ANON002) ---

def _is_synthetic_fio_triple(val: str) -> bool:
    """Return True if val is a 3-word FIO composed solely from deterministic synthetic pools."""
    parts = val.split()
    if len(parts) != 3:
        return False
    surname = parts[0].split("-", 1)[0]
    return (
        surname in SYNTHETIC_SURNAMES
        and parts[1] in SYNTHETIC_FIRST_NAMES
        and parts[2] in SYNTHETIC_PATRONYMICS
    )


def _independent_pii_post_scan(content: str, anon: DeterministicAnonymizer) -> int:
    """Independent regex/checksum scan on output content for any un-anonymized PII."""
    synth_emails = set(anon.mappings["email"].keys())
    synth_snils = set(anon.mappings["snils"].keys())
    synth_cards = set(anon.mappings["bank_card"].keys())
    synth_phones = set(anon.mappings["phone"].keys())
    synth_inns = set(anon.mappings["inn"].keys())
    synth_passports = set(anon.mappings["passport"].keys())
    synth_fios = set(anon.mappings["fio"].keys())
    synth_addrs = set(anon.mappings["address"].keys())

    hits = 0
    for m in RE_EMAIL.finditer(content):
        val = m.group(0).lower()
        if val not in synth_emails and not val.endswith("@example.ru"):
            hits += 1
    for m in RE_SNILS_FMT.finditer(content):
        val = m.group(0)
        if is_valid_snils(val) and val not in synth_snils:
            hits += 1
    for m in RE_SNILS_RAW_CONTEXT.finditer(content):
        digits = m.group(3)
        if is_valid_snils(digits):
            hits += 1
    for m in RE_CARD_CANDIDATE.finditer(content):
        val = m.group(1)
        digits = re.sub(r"\D", "", val)
        if is_valid_luhn(digits) and digits not in synth_cards:
            hits += 1
    for m in RE_PHONE_INLINE.finditer(content):
        val = m.group(0).strip()
        if val not in synth_phones and not re.fullmatch(r"\+7900\d{7}", val):
            hits += 1
    seen_inn_spans: set[tuple[int, int]] = set()
    for m in RE_INN_CONTEXT.finditer(content):
        digits = m.group(3)
        seen_inn_spans.add(m.span(3))
        if is_valid_inn(digits) and digits not in synth_inns:
            hits += 1
    for m in RE_BARE_INN_12.finditer(content):
        if m.span(1) in seen_inn_spans:
            continue
        digits = m.group(1)
        if is_valid_inn(digits) and digits not in synth_inns:
            hits += 1
    for m in RE_PASSPORT_CONTEXT.finditer(content):
        val = m.group(3).strip()
        if val not in synth_passports and not val.startswith("99 99 "):
            hits += 1
    for m in RE_FIO_INLINE.finditer(content):
        val = " ".join(m.group(1).split())
        if val not in synth_fios and not _is_synthetic_fio_triple(val):
            hits += 1
    for m in RE_ADDRESS_INLINE.finditer(content):
        val = m.group(0).strip()
        if val not in synth_addrs:
            hits += 1
    return hits


def verify_zero_leaks(
    out_dir: Path,
    written_files: list[Path],
    anon: DeterministicAnonymizer,
    check_independent: bool = True,
) -> list[Finding]:
    """Re-scan all files written to --out-dir via both original-secret check and independent regex/checksum post-scan."""
    leak_findings: list[Finding] = []
    raw_targets = sorted(s for s in anon.original_secrets if len(s) >= 5)
    digit_targets = sorted(d for d in anon.original_digit_secrets if len(d) >= 10)

    for path in written_files:
        if not path.exists():
            continue
        content = path.read_text(encoding="utf-8", errors="replace")
        content_lower = content.lower()
        content_digits_runs = "".join(ch if ch.isdigit() else " " for ch in content)
        leaked_count = 0
        for secret in raw_targets:
            if secret.lower() in content_lower:
                leaked_count += 1
        for d_secret in digit_targets:
            if d_secret in content_digits_runs:
                leaked_count += 1
        independent_hits = _independent_pii_post_scan(content, anon) if check_independent else 0
        total_leaks = leaked_count + independent_hits
        if total_leaks > 0:
            rel_name = path.relative_to(out_dir).as_posix()
            leak_findings.append(
                Finding(
                    rule_id="ANON002",
                    severity="critical",
                    file=rel_name,
                    message=(
                        f"Провалена пост-проверка zero-leak: обнаружено {total_leaks} совпадений "
                        "с необработанными или исходными ПДн в выходном файле (сырые значения скрыты)."
                    ),
                    details={
                        "leaked_matches": total_leaks,
                        "original_secret_matches": leaked_count,
                        "independent_scan_matches": independent_hits,
                    },
                )
            )
    return leak_findings


# --- Report & Mapping writers ---

def write_mapping_vault(mapping_dir: Path, anon: DeterministicAnonymizer) -> Path:
    """Write rkn140_mapping.json ONLY inside the isolated --mapping-dir."""
    mapping_dir.mkdir(parents=True, exist_ok=True)
    vault_path = mapping_dir / "rkn140_mapping.json"
    by_cat = {cat: len(entries) for cat, entries in anon.mappings.items() if entries}
    payload = {
        "schema_version": "1.0.0",
        "standard": "152-FZ / Roskomnadzor Order No. 140 (19.06.2025, effective 01.09.2025)",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "algorithm": "HMAC-SHA256",
        "salt": anon.salt,
        "salt_source": anon.salt_source,
        "summary": {
            "total_unique_tokens": sum(by_cat.values()),
            "by_category": by_cat,
        },
        "mappings": {cat: dict(sorted(entries.items())) for cat, entries in anon.mappings.items() if entries},
    }
    vault_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return vault_path


def write_audit_reports(
    out_dir: Path,
    input_path: Path,
    mapping_dir: Path,
    findings: list[Finding],
    stats: dict[str, Any],
    anon: DeterministicAnonymizer,
    zero_leak_verified: bool,
) -> list[Path]:
    """Write zero-PII audit reports (JSON, Markdown, CSV) into --out-dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    sorted_findings = sorted(
        findings,
        key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.rule_id, f.file),
    )

    coverage_pct = pct_decimal(stats["anonymized_cells"], stats["total_cells"])
    sev_counts = Counter(f.severity for f in sorted_findings)
    summary = {
        "standard": "152-FZ / Roskomnadzor Order No. 140 (19.06.2025, effective 01.09.2025)",
        "input_name": input_path.name,
        "files_processed": stats["files_processed"],
        "files_skipped": stats["files_skipped"],
        "total_cells": stats["total_cells"],
        "anonymized_cells": stats["anonymized_cells"],
        "anonymization_coverage_pct": str(coverage_pct),
        "pii_values_anonymized_by_category": dict(sorted(anon.category_hits.items())),
        "zero_leak_verified": zero_leak_verified,
        "rkn140_separate_storage_confirmed": True,
        "mapping_vault_isolated": str(mapping_dir.name),
        "severity_counts": {k: sev_counts.get(k, 0) for k in ("critical", "high", "medium", "low", "info")},
    }

    # 1. JSON report (ZERO raw PII, ZERO salt)
    json_path = out_dir / "anonymize_152fz_audit.json"
    json_payload = {
        "summary": summary,
        "findings": [asdict(f) for f in sorted_findings],
    }
    json_path.write_text(json.dumps(json_payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # 2. CSV report (UTF-8-sig, ;-delimited for Russian Excel, with CSV Formula Injection protection)
    csv_path = out_dir / "anonymize_152fz_audit.csv"
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.writer(fh, delimiter=";")
        writer.writerow(["rule_id", "severity", "file", "message"])
        for f in sorted_findings:
            writer.writerow([
                sanitize_csv_cell(f.rule_id),
                sanitize_csv_cell(f.severity),
                sanitize_csv_cell(f.file),
                sanitize_csv_cell(f.message),
            ])

    # 3. Markdown report
    md_path = out_dir / "anonymize_152fz_audit.md"
    lines = [
        "# Отчёт об обезличивании ПДн (152-ФЗ и Приказ Роскомнадзора № 140)",
        "",
        "## Сводка",
        f"- Обработано файлов: **{summary['files_processed']}** (пропущено: **{summary['files_skipped']}**)",
        f"- Всего ячеек/полей: **{summary['total_cells']}**, обезличено: **{summary['anonymized_cells']}** (**{summary['anonymization_coverage_pct']}%**)",
        f"- Пост-проверка Zero-Leak (`ANON002`): **{'ПРОЙДЕНА (0 утечек)' if zero_leak_verified else 'ПРОВЕРЬТЕ КРИТИЧЕСКИЕ НАХОДКИ'}**",
        "- Раздельное хранение таблиц соответствия по Приказу РКН № 140 (`ANON005`): **ПОДТВЕРЖДЕНО**",
        "",
        "## Обезличенные категории ПДн",
    ]
    if anon.category_hits:
        lines.append("| Категория | Количество замен |")
        lines.append("| :--- | ---: |")
        for cat, cnt in sorted(anon.category_hits.items()):
            lines.append(f"| `{cat}` | {cnt} |")
    else:
        lines.append("- Прямые ПДн не обнаружены.")

    lines.extend(["", "## Находки и проверки (`ANON001`..`ANON005`)", ""])
    lines.append("| Правило | Уровень | Файл | Описание |")
    lines.append("| :--- | :--- | :--- | :--- |")
    for f in sorted_findings:
        msg_clean = f.message.replace("|", "\\|")
        lines.append(f"| `{f.rule_id}` | `{f.severity}` | `{f.file}` | {msg_clean} |")

    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return [json_path, csv_path, md_path]


# --- CLI entrypoint ---

def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Детерминированное обезличивание CSV/TSV/XLSX/JSON/JSONL по 152-ФЗ "
            "и Приказу Роскомнадзора № 140 (от 19.06.2025, действует с 01.09.2025)."
        )
    )
    parser.add_argument(
        "--input",
        required=True,
        help="Путь к файлу (.csv, .tsv, .xlsx, .json, .jsonl) или каталогу. Файлы .sql отклоняются.",
    )
    parser.add_argument(
        "--out-dir",
        required=True,
        help="Каталог для обезличенных файлов и zero-PII отчётов аудита.",
    )
    parser.add_argument(
        "--mapping-dir",
        required=True,
        help="Изолированный каталог для таблицы соответствия rkn140_mapping.json (Приказ РКН № 140).",
    )
    parser.add_argument(
        "--salt",
        default=None,
        help="Необязательная соль для HMAC-SHA256. Если не указана, генерируется и сохраняется только в --mapping-dir.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Вернуть код выхода 2 при наличии находок уровня critical или high.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        return 0 if code == 0 else 1
    input_path = Path(args.input)
    out_dir = Path(args.out_dir)
    mapping_dir = Path(args.mapping_dir)

    if not input_path.exists():
        print(f"ERROR: Входной путь не найден: {input_path}", file=sys.stderr)
        return 1

    # Enforce Roskomnadzor Order No. 140 separate storage & input isolation BEFORE touching any files
    sep_error = validate_rkn140_separation(out_dir, mapping_dir, input_path=input_path)
    if sep_error:
        print(f"ERROR: {sep_error}", file=sys.stderr)
        return 1

    # Validate input files
    files_to_process: list[tuple[Path, Path]] = []
    skipped_files: list[tuple[Path, str]] = []

    if input_path.is_file():
        ext = input_path.suffix.lower()
        if ext == ".sql":
            print(
                "ERROR: Сырые SQL-дампы (.sql) не поддерживаются и отклоняются с кодом 1. "
                "Причина: SQL-дампы содержат DDL/DML, экранированные строки, триггеры и многострочные INSERT, "
                "где текстовая подмена рискует повредить синтаксис или пропустить ПДн. "
                "Выгрузите таблицы в .csv, .tsv, .xlsx, .json или .jsonl и повторите запуск.",
                file=sys.stderr,
            )
            return 1
        if ext not in SUPPORTED_EXTENSIONS:
            print(
                f"ERROR: Неподдерживаемый формат файла '{ext}'. "
                f"Поддерживаются только: {', '.join(sorted(SUPPORTED_EXTENSIONS))}.",
                file=sys.stderr,
            )
            return 1
        files_to_process.append((input_path, Path(input_path.name)))
    else:
        for p in sorted(input_path.rglob("*")):
            if not p.is_file():
                continue
            ext = p.suffix.lower()
            rel = p.relative_to(input_path)
            if ext in SUPPORTED_EXTENSIONS:
                files_to_process.append((p, rel))
            else:
                skipped_files.append((rel, ext or "<no-ext>"))

        if not files_to_process:
            print(
                "ERROR: В указанном каталоге не найдено поддерживаемых файлов "
                f"({', '.join(sorted(SUPPORTED_EXTENSIONS))}).",
                file=sys.stderr,
            )
            return 1

    # Initialize deterministic HMAC-SHA256 anonymizer
    if args.salt is not None and len(args.salt) > 0:
        salt = args.salt
        salt_source = "provided"
    else:
        salt = secrets.token_hex(32)
        salt_source = "generated"

    anon = DeterministicAnonymizer(salt=salt, salt_source=salt_source)
    findings: list[Finding] = []
    stats: dict[str, Any] = {
        "files_processed": 0,
        "files_skipped": len(skipped_files),
        "total_cells": 0,
        "anonymized_cells": 0,
        "encodings_seen": set(),
    }

    # ANON004: Record skipped/unsupported files in directory scan (e.g. .sql)
    for rel, ext in skipped_files:
        reason = (
            "сырые SQL-дампы (.sql) не поддерживаются во избежание повреждения DDL/DML и утечек ПДн"
            if ext == ".sql"
            else f"расширение '{ext}' не входит в список поддерживаемых форматов"
        )
        findings.append(
            Finding(
                rule_id="ANON004",
                severity="high",
                file=rel.as_posix(),
                message=f"Файл пропущен при сканировании каталога: {reason}.",
                details={"extension": ext},
            )
        )

    out_dir.mkdir(parents=True, exist_ok=True)
    written_data_files: list[Path] = []
    for src_path, rel_path in files_to_process:
        written_data_files.extend(
            process_file(src_path, rel_path, out_dir, anon, findings, stats)
        )

    # ANON005: Confirm Order No. 140 separated storage
    write_mapping_vault(mapping_dir, anon)
    findings.append(
        Finding(
            rule_id="ANON005",
            severity="info",
            file="rkn140_mapping.json",
            message=(
                "Подтверждено раздельное хранение таблицы соответствия (Приказ Роскомнадзора № 140 "
                "от 19.06.2025): хранилище --mapping-dir изолировано от --out-dir."
            ),
            details={"rkn140_compliant": True},
        )
    )

    # ANON002: Post-anonymization zero-leak verification over anonymized data files
    leak_findings = verify_zero_leaks(out_dir, written_data_files, anon)
    findings.extend(leak_findings)
    zero_leak_ok = len(leak_findings) == 0

    # Write zero-PII audit reports
    report_paths = write_audit_reports(
        out_dir=out_dir,
        input_path=input_path,
        mapping_dir=mapping_dir,
        findings=findings,
        stats=stats,
        anon=anon,
        zero_leak_verified=zero_leak_ok,
    )

    # Verify audit reports themselves also contain ZERO raw PII
    report_leaks = verify_zero_leaks(out_dir, report_paths, anon)
    if report_leaks:
        findings.extend(report_leaks)
        zero_leak_ok = False
        write_audit_reports(
            out_dir=out_dir,
            input_path=input_path,
            mapping_dir=mapping_dir,
            findings=findings,
            stats=stats,
            anon=anon,
            zero_leak_verified=False,
        )

    has_critical_or_high = any(f.severity in ("critical", "high") for f in findings)
    if args.strict and has_critical_or_high:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
