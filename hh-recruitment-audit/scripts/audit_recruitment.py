#!/usr/bin/env python3
"""Deterministic HR recruitment auditor for hh.ru, Avito Rabota, and CRM archives.

Features:
- Merges overlapping work-history intervals (YYYY-MM) to compute true total and relevant experience.
- Pre-screens applicants BEFORE spending paid hh.ru contact opens (~500/day limit), flags job-hoppers
  and skill mismatches, outputs OPEN_CONTACT / REVIEW / SKIP_SAVE_LIMIT, and computes RUB saved.
- Deduplicates candidates across hh.ru, Avito Rabota, and crm_candidates_archive.csv by normalized
  +7 phone, email, or full_name + city.
- Computes cross-channel CPH (Cost Per Hire) and cost per probation-passed hire across hh.ru,
  Avito Rabota, and Yandex Direct from hr_channel_spend.csv.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any

QUANT = Decimal("0.01")
QUANT_1 = Decimal("0.1")
ZERO = Decimal("0.00")
HUNDRED = Decimal("100.00")
TWELVE = Decimal("12")
ENCODINGS = ("utf-8-sig", "utf-8", "cp1251", "cp866")

RESPONSE_ALIASES: dict[str, tuple[str, ...]] = {
    "candidate_id": ("candidate_id", "id", "код", "номер", "resume_id", "id резюме"),
    "source": ("source", "канал", "источник", "площадка", "channel"),
    "full_name": ("full_name", "фио", "кандидат", "имя", "name"),
    "city": ("city", "город", "регион", "location"),
    "phone": ("phone", "телефон", "тел", "phone_number"),
    "email": ("email", "e-mail", "почта", "эл. почта"),
    "vacancy": ("vacancy", "вакансия", "должность", "position"),
    "work_history": (
        "work_history",
        "история работы",
        "периоды работы",
        "опыт работы",
        "stints",
        "experience_ranges",
    ),
    "relevant_work_history": (
        "relevant_work_history",
        "релевантный опыт",
        "релевантные периоды",
        "relevant_stints",
    ),
    "skills": ("skills", "навыки", "ключевые навыки", "competencies"),
    "salary_expectation": (
        "salary_expectation",
        "ожидания по зарплате",
        "зарплата",
        "зп",
        "salary",
        "salary_rub",
    ),
    "contact_opened": ("contact_opened", "контакт открыт", "opened"),
}

ARCHIVE_ALIASES: dict[str, tuple[str, ...]] = {
    "crm_id": ("crm_id", "id", "код crm", "lead_id", "contact_id"),
    "full_name": ("full_name", "фио", "кандидат", "имя", "name"),
    "city": ("city", "город", "регион"),
    "phone": ("phone", "телефон", "тел"),
    "email": ("email", "e-mail", "почта"),
    "status": ("status", "статус", "результат", "stage"),
    "last_contact_date": ("last_contact_date", "дата контакта", "дата", "updated_at"),
}

SPEND_ALIASES: dict[str, tuple[str, ...]] = {
    "channel": ("channel", "канал", "источник", "площадка", "source"),
    "spend_rub": ("spend_rub", "расход", "бюджет", "затраты", "расход (руб.)", "spend", "cost"),
    "responses": ("responses", "отклики", "лиды", "заявки", "leads", "candidates"),
    "interviews": ("interviews", "собеседования", "интервью"),
    "hires": ("hires", "наймы", "выходы", "принято", "офферы приняты"),
    "probation_passed_hires": (
        "probation_passed_hires",
        "прошли испытательный",
        "испытательный пройден",
        "probation_passed",
        "retained_hires",
    ),
}

PRESENT_TOKENS = {
    "present",
    "now",
    "current",
    "today",
    "н.в.",
    "н.в",
    "нв",
    "по настоящее время",
    "настоящее время",
}

YM_RE = re.compile(r"(\d{4})[-./](\d{1,2})")


def q2(value: Decimal) -> Decimal:
    return value.quantize(QUANT, rounding=ROUND_HALF_UP)


def q1(value: Decimal) -> Decimal:
    return value.quantize(QUANT_1, rounding=ROUND_HALF_UP)


def csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
        return "'" + text
    return text


def normalize_header(header: Any) -> str:
    return re.sub(r"\s+", " ", str(header or "").strip().casefold())


def normalize_text(text: str) -> str:
    cleaned = str(text or "").strip().casefold().replace("ё", "е")
    return re.sub(r"\s+", " ", cleaned)


def normalize_phone(raw: str) -> str:
    digits = re.sub(r"\D", "", str(raw or ""))
    if not digits:
        return ""
    if len(digits) == 11 and digits.startswith("8"):
        return "+7" + digits[1:]
    if len(digits) == 11 and digits.startswith("7"):
        return "+7" + digits[1:]
    if len(digits) == 10 and digits.startswith("9"):
        return "+7" + digits
    return "+" + digits


def normalize_email(raw: str) -> str:
    val = str(raw or "").strip().casefold()
    return val if "@" in val else ""


def name_city_key(full_name: str, city: str) -> str:
    n = normalize_text(full_name)
    c = normalize_text(city)
    if not n:
        return ""
    return f"{n}|{c}"


SALARY_EMPTY_TOKENS = {
    "не указана",
    "по договоренности",
    "n/a",
    "н/д",
}


def parse_decimal(value: Any, default_zero: bool = True) -> Decimal:
    if value is None:
        if default_zero:
            return ZERO
        raise ValueError("Пустое числовое значение")
    raw = str(value).strip()
    if not raw or raw in ("-", "\u2014", "\u2013", "--"):
        if default_zero:
            return ZERO
        raise ValueError(f"Некорректное число: {value!r}")
    cleaned = raw.replace("\xa0", "").replace("\u202f", "").replace(" ", "").replace("₽", "").replace("руб.", "").replace("руб", "")
    cleaned = cleaned.replace(",", ".")
    if not cleaned or cleaned in ("-", "\u2014", "\u2013", "--"):
        if default_zero:
            return ZERO
        raise ValueError(f"Некорректное число: {value!r}")
    try:
        return Decimal(cleaned)
    except InvalidOperation as exc:
        raise ValueError(f"Некорректное число: {value!r}") from exc


def parse_salary_expectation(value: Any) -> Decimal | None:
    if value is None:
        return None
    raw = str(value).strip()
    if not raw or raw in ("-", "\u2014", "\u2013", "--"):
        return None
    if normalize_text(raw) in SALARY_EMPTY_TOKENS:
        return None
    return parse_decimal(raw, default_zero=False)


def parse_int(value: Any, default: int = 0) -> int:
    if value is None or not str(value).strip():
        return default
    return int(parse_decimal(value))


def parse_bool(value: Any) -> bool:
    return normalize_text(str(value or "")) in {"1", "true", "yes", "да", "y", "opened"}


def parse_ym_index(token: str, as_of_index: int) -> int | None:
    low = normalize_text(token)
    if not low:
        return None
    if low in PRESENT_TOKENS:
        return as_of_index
    m = YM_RE.search(low)
    if not m:
        return None
    year = int(m.group(1))
    month = int(m.group(2))
    if not (1950 <= year <= 2100 and 1 <= month <= 12):
        return None
    return year * 12 + (month - 1)


def parse_as_of_month(raw: str | None) -> tuple[str, int]:
    if not raw:
        today = date.today()
        return f"{today.year:04d}-{today.month:02d}", today.year * 12 + (today.month - 1)
    m = YM_RE.fullmatch(raw.strip())
    if not m:
        raise ValueError(f"Некорректный формат --as-of-month (ожидается YYYY-MM): {raw!r}")
    y, mo = int(m.group(1)), int(m.group(2))
    if not (1950 <= y <= 2100 and 1 <= mo <= 12):
        raise ValueError(f"Некорректный месяц в --as-of-month: {raw!r}")
    return f"{y:04d}-{mo:02d}", y * 12 + (mo - 1)


def parse_work_intervals(raw: str, as_of_index: int) -> list[tuple[int, int]]:
    """Parse semicolon/pipe-separated YYYY-MM..YYYY-MM work stints into inclusive month index tuples."""
    if not raw or not raw.strip():
        return []
    parts = [p.strip() for p in re.split(r"[;|]", raw) if p.strip()]
    intervals: list[tuple[int, int]] = []
    for part in parts:
        # Remove optional bracket tags like [relevant]
        clean_part = re.sub(r"\[[^\]]*\]", "", part).strip()
        if not clean_part:
            continue
        bounds = re.split(r"\.\.|:|\s+-\s+|\s+to\s+", clean_part, maxsplit=1)
        if len(bounds) == 2:
            start_idx = parse_ym_index(bounds[0], as_of_index)
            end_idx = parse_ym_index(bounds[1], as_of_index)
        else:
            matches = list(YM_RE.finditer(clean_part))
            if len(matches) >= 2:
                start_idx = parse_ym_index(matches[0].group(0), as_of_index)
                end_idx = parse_ym_index(matches[1].group(0), as_of_index)
            elif len(matches) == 1:
                start_idx = parse_ym_index(matches[0].group(0), as_of_index)
                end_idx = as_of_index if any(t in normalize_text(clean_part) for t in PRESENT_TOKENS) else start_idx
            else:
                start_idx = None
                end_idx = None
        if start_idx is None or end_idx is None:
            continue
        if end_idx < start_idx:
            start_idx, end_idx = end_idx, start_idx
        intervals.append((start_idx, end_idx))
    return intervals


def merge_intervals(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Merge overlapping or contiguous inclusive month intervals."""
    if not intervals:
        return []
    ordered = sorted(intervals, key=lambda x: (x[0], x[1]))
    merged: list[tuple[int, int]] = [ordered[0]]
    for start, end in ordered[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end + 1:
            merged[-1] = (prev_start, max(prev_end, end))
        else:
            merged.append((start, end))
    return merged


def total_months_from_intervals(intervals: list[tuple[int, int]]) -> int:
    return sum((end - start + 1) for start, end in intervals)


def read_csv_rows(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    if not path.exists():
        raise FileNotFoundError(f"Файл не найден: {path}")
    last_err: Exception | None = None
    for enc in ENCODINGS:
        try:
            text = path.read_text(encoding=enc)
            lines = [ln for ln in text.splitlines() if ln.strip()]
            if not lines:
                return [], []
            sample = "\n".join(lines[:5])
            delimiter = ";" if sample.count(";") >= sample.count(",") else ","
            if sample.count("\t") > max(sample.count(";"), sample.count(",")):
                delimiter = "\t"
            reader = csv.DictReader(lines, delimiter=delimiter)
            headers = list(reader.fieldnames or [])
            rows = [dict(r) for r in reader]
            return headers, rows
        except UnicodeDecodeError as exc:
            last_err = exc
    raise ValueError(f"Не удалось декодировать CSV {path}: {last_err}")


def map_columns(headers: list[str], aliases: dict[str, tuple[str, ...]]) -> dict[str, str]:
    norm_to_orig = {normalize_header(h): h for h in headers if h}
    mapped: dict[str, str] = {}
    for canonical, candidates in aliases.items():
        for cand in candidates:
            nc = normalize_header(cand)
            if nc in norm_to_orig:
                mapped[canonical] = norm_to_orig[nc]
                break
    return mapped


def is_paid_hh_source(source: str) -> bool:
    low = normalize_text(source)
    return "hh" in low or "headhunter" in low or "хх" in low


def parse_skills_list(raw: str) -> list[str]:
    if not raw or not raw.strip():
        return []
    tokens = [normalize_text(x) for x in re.split(r"[,;|/]", raw) if normalize_text(x)]
    seen: set[str] = set()
    out: list[str] = []
    for t in tokens:
        if t not in seen:
            seen.add(t)
            out.append(t)
    return out


@dataclass
class CandidateResult:
    candidate_id: str
    source: str
    full_name: str
    city: str
    phone_norm: str
    email_norm: str
    vacancy: str
    stints_count: int
    raw_stint_months: int
    true_total_months: int
    true_total_years: Decimal
    overlap_inflation_months: int
    true_relevant_months: int
    true_relevant_years: Decimal
    avg_stint_months: Decimal
    short_stints_count: int
    is_job_hopper: bool
    skills_match_pct: Decimal
    matched_skills: list[str] = field(default_factory=list)
    missing_skills: list[str] = field(default_factory=list)
    salary_expectation: Decimal = ZERO
    contact_opened: bool = False
    duplicate_type: str | None = None
    duplicate_of: str | None = None
    duplicate_match_key: str | None = None
    verdict: str = "OPEN_CONTACT"
    reasons: list[str] = field(default_factory=list)
    saves_hh_contact_open: bool = False


def audit_recruitment(
    responses_path: Path,
    archive_path: Path | None = None,
    spend_path: Path | None = None,
    required_skills: list[str] | None = None,
    min_relevant_months: int = 12,
    min_avg_stint_months: Decimal = Decimal("8.0"),
    short_stint_months: int = 6,
    max_short_stints: int = 2,
    max_salary: Decimal | None = None,
    contact_open_cost: Decimal = Decimal("95.00"),
    daily_contact_limit: int = 500,
    as_of_month: str | None = None,
) -> dict[str, Any]:
    as_of_label, as_of_index = parse_as_of_month(as_of_month)
    req_skills = [normalize_text(s) for s in (required_skills or []) if normalize_text(s)]

    # 1. Load CRM archive for cross-source deduplication
    crm_by_phone: dict[str, dict[str, str]] = {}
    crm_by_email: dict[str, dict[str, str]] = {}
    crm_by_name_city: dict[str, dict[str, str]] = {}
    archive_count = 0

    if archive_path is not None:
        arch_headers, arch_rows = read_csv_rows(archive_path)
        arch_map = map_columns(arch_headers, ARCHIVE_ALIASES)
        for idx, row in enumerate(arch_rows, start=1):
            crm_id = str(row.get(arch_map.get("crm_id", ""), "") or f"CRM-{idx}").strip()
            full_name = str(row.get(arch_map.get("full_name", ""), "") or "").strip()
            city = str(row.get(arch_map.get("city", ""), "") or "").strip()
            phone_n = normalize_phone(row.get(arch_map.get("phone", ""), ""))
            email_n = normalize_email(row.get(arch_map.get("email", ""), ""))
            status = str(row.get(arch_map.get("status", ""), "") or "").strip()
            rec = {"crm_id": crm_id, "full_name": full_name, "status": status}
            archive_count += 1
            if phone_n:
                crm_by_phone[phone_n] = rec
            if email_n:
                crm_by_email[email_n] = rec
            nc = name_city_key(full_name, city)
            if nc:
                crm_by_name_city[nc] = rec

    # 2. Load and evaluate responses
    resp_headers, resp_rows = read_csv_rows(responses_path)
    if not resp_rows:
        raise ValueError(f"Файл откликов пуст: {responses_path}")
    resp_map = map_columns(resp_headers, RESPONSE_ALIASES)
    if "full_name" not in resp_map and "candidate_id" not in resp_map:
        raise ValueError("В файле откликов отсутствуют обязательные колонки (full_name / ФИО или candidate_id).")

    seen_phone: dict[str, str] = {}
    seen_email: dict[str, str] = {}
    seen_name_city: dict[str, str] = {}

    results: list[CandidateResult] = []
    for idx, row in enumerate(resp_rows, start=1):
        cand_id = str(row.get(resp_map.get("candidate_id", ""), "") or f"CAND-{idx:03d}").strip()
        source = str(row.get(resp_map.get("source", ""), "") or "hh.ru").strip()
        full_name = str(row.get(resp_map.get("full_name", ""), "") or f"Кандидат {idx}").strip()
        city = str(row.get(resp_map.get("city", ""), "") or "").strip()
        phone_n = normalize_phone(row.get(resp_map.get("phone", ""), ""))
        email_n = normalize_email(row.get(resp_map.get("email", ""), ""))
        vacancy = str(row.get(resp_map.get("vacancy", ""), "") or "").strip()
        wh_raw = str(row.get(resp_map.get("work_history", ""), "") or "")
        rel_wh_raw = str(row.get(resp_map.get("relevant_work_history", ""), "") or "")
        skills_raw = str(row.get(resp_map.get("skills", ""), "") or "")
        salary_exp_opt = parse_salary_expectation(row.get(resp_map.get("salary_expectation", ""), ""))
        salary_exp = salary_exp_opt if salary_exp_opt is not None else ZERO
        contact_opened = parse_bool(row.get(resp_map.get("contact_opened", ""), ""))

        # Work history interval merge
        stints = parse_work_intervals(wh_raw, as_of_index)
        merged_total = merge_intervals(stints)
        raw_months = total_months_from_intervals(stints)
        true_total_months = total_months_from_intervals(merged_total)
        overlap_inflation = max(0, raw_months - true_total_months)
        true_total_years = q1(Decimal(true_total_months) / TWELVE) if true_total_months else Decimal("0.0")

        if rel_wh_raw.strip():
            rel_stints = parse_work_intervals(rel_wh_raw, as_of_index)
            true_rel_months = total_months_from_intervals(merge_intervals(rel_stints))
        else:
            # Check if any stint explicitly tagged [relevant]
            tagged_parts = [p for p in re.split(r"[;|]", wh_raw) if "[relevant]" in p.lower() or "[релевант]" in p.lower()]
            if tagged_parts:
                rel_stints = parse_work_intervals(";".join(tagged_parts), as_of_index)
                true_rel_months = total_months_from_intervals(merge_intervals(rel_stints))
            else:
                true_rel_months = true_total_months
        true_rel_years = q1(Decimal(true_rel_months) / TWELVE) if true_rel_months else Decimal("0.0")

        stint_lengths = [(end - start + 1) for start, end in stints]
        stints_count = len(stint_lengths)
        avg_stint = q1(Decimal(sum(stint_lengths)) / Decimal(stints_count)) if stints_count else Decimal("0.0")
        short_stints_count = sum(1 for ln in stint_lengths if ln < short_stint_months)
        is_job_hopper = bool(
            stints_count >= 2 and (avg_stint < min_avg_stint_months or short_stints_count >= max_short_stints)
        )

        # Skills match
        cand_skills = set(parse_skills_list(skills_raw))
        if req_skills:
            matched = [s for s in req_skills if any(s in cs or cs in s for cs in cand_skills)]
            missing = [s for s in req_skills if s not in matched]
            skills_match_pct = q2((Decimal(len(matched)) / Decimal(len(req_skills))) * HUNDRED)
        else:
            matched = sorted(cand_skills)
            missing = []
            skills_match_pct = HUNDRED

        # Deduplication (CRM archive first, then in-batch cross-channel)
        dup_type: str | None = None
        dup_of: str | None = None
        dup_key: str | None = None
        nc_key = name_city_key(full_name, city)

        if phone_n and phone_n in crm_by_phone:
            dup_type = "crm_archive"
            dup_of = crm_by_phone[phone_n]["crm_id"]
            dup_key = f"phone:{phone_n}"
        elif email_n and email_n in crm_by_email:
            dup_type = "crm_archive"
            dup_of = crm_by_email[email_n]["crm_id"]
            dup_key = f"email:{email_n}"
        elif nc_key and nc_key in crm_by_name_city:
            dup_type = "crm_archive"
            dup_of = crm_by_name_city[nc_key]["crm_id"]
            dup_key = f"name_city:{nc_key}"
        elif phone_n and phone_n in seen_phone:
            dup_type = "cross_channel_batch"
            dup_of = seen_phone[phone_n]
            dup_key = f"phone:{phone_n}"
        elif email_n and email_n in seen_email:
            dup_type = "cross_channel_batch"
            dup_of = seen_email[email_n]
            dup_key = f"email:{email_n}"
        elif nc_key and nc_key in seen_name_city:
            dup_type = "cross_channel_batch"
            dup_of = seen_name_city[nc_key]
            dup_key = f"name_city:{nc_key}"

        if phone_n and phone_n not in seen_phone:
            seen_phone[phone_n] = cand_id
        if email_n and email_n not in seen_email:
            seen_email[email_n] = cand_id
        if nc_key and nc_key not in seen_name_city:
            seen_name_city[nc_key] = cand_id

        # Verdict logic
        reasons: list[str] = []
        hard_skip = False
        soft_review = False

        if dup_type == "crm_archive":
            hard_skip = True
            reasons.append(f"дубль в архиве CRM ({dup_of}, {dup_key}): контакт уже есть")
        elif dup_type == "cross_channel_batch":
            hard_skip = True
            reasons.append(f"дубль отклика в текущей выгрузке ({dup_of}, {dup_key})")

        if overlap_inflation > 0:
            reasons.append(f"пересечение периодов работы: завышение стажа на {overlap_inflation} мес.")
            if overlap_inflation >= 6:
                soft_review = True

        if is_job_hopper:
            reasons.append(
                f"риск «летуна»: средний срок {avg_stint} мес., коротких мест (<{short_stint_months} мес.): {short_stints_count}"
            )
            soft_review = True

        if req_skills:
            if skills_match_pct < Decimal("50.00"):
                hard_skip = True
                reasons.append(f"слабое совпадение навыков ({skills_match_pct}%): нет {', '.join(missing)}")
            elif skills_match_pct < Decimal("80.00"):
                soft_review = True
                reasons.append(f"неполное совпадение навыков ({skills_match_pct}%): нет {', '.join(missing)}")

        if min_relevant_months > 0:
            if true_rel_months < (min_relevant_months // 2):
                hard_skip = True
                reasons.append(
                    f"релевантный стаж {true_rel_months} мес. критично ниже порога {min_relevant_months} мес."
                )
            elif true_rel_months < min_relevant_months:
                soft_review = True
                reasons.append(f"релевантный стаж {true_rel_months} мес. ниже порога {min_relevant_months} мес.")

        if is_job_hopper and (true_rel_months < min_relevant_months or skills_match_pct < Decimal("80.00")):
            hard_skip = True

        if max_salary is not None and max_salary > ZERO and salary_exp > ZERO:
            if salary_exp > q2(max_salary * Decimal("1.25")):
                hard_skip = True
                reasons.append(f"зарплатные ожидания {q2(salary_exp)} руб. выше вилки {q2(max_salary)} руб. более чем на 25%")
            elif salary_exp > max_salary:
                soft_review = True
                reasons.append(f"зарплатные ожидания {q2(salary_exp)} руб. выше вилки {q2(max_salary)} руб.")

        if hard_skip:
            verdict = "SKIP_SAVE_LIMIT"
        elif soft_review:
            verdict = "REVIEW"
        else:
            verdict = "OPEN_CONTACT"
            if not reasons:
                reasons.append("соответствует профилю вакансии, дублей и риска «летуна» нет")

        saves_hh_open = bool(verdict == "SKIP_SAVE_LIMIT" and is_paid_hh_source(source) and not contact_opened)

        results.append(
            CandidateResult(
                candidate_id=cand_id,
                source=source,
                full_name=full_name,
                city=city,
                phone_norm=phone_n,
                email_norm=email_n,
                vacancy=vacancy,
                stints_count=stints_count,
                raw_stint_months=raw_months,
                true_total_months=true_total_months,
                true_total_years=true_total_years,
                overlap_inflation_months=overlap_inflation,
                true_relevant_months=true_rel_months,
                true_relevant_years=true_rel_years,
                avg_stint_months=avg_stint,
                short_stints_count=short_stints_count,
                is_job_hopper=is_job_hopper,
                skills_match_pct=skills_match_pct,
                matched_skills=matched,
                missing_skills=missing,
                salary_expectation=q2(salary_exp),
                contact_opened=contact_opened,
                duplicate_type=dup_type,
                duplicate_of=dup_of,
                duplicate_match_key=dup_key,
                verdict=verdict,
                reasons=reasons,
                saves_hh_contact_open=saves_hh_open,
            )
        )

    # 3. Cross-channel CPH economics
    channels_report: list[dict[str, Any]] = []
    total_spend = ZERO
    total_responses_ch = 0
    total_interviews_ch = 0
    total_hires = 0
    total_probation_passed = 0
    zero_hire_spend_channels: list[str] = []

    if spend_path is not None:
        sp_headers, sp_rows = read_csv_rows(spend_path)
        sp_map = map_columns(sp_headers, SPEND_ALIASES)
        agg: dict[str, dict[str, Any]] = defaultdict(
            lambda: {
                "spend_rub": ZERO,
                "responses": 0,
                "interviews": 0,
                "hires": 0,
                "probation_passed_hires": 0,
            }
        )
        for row in sp_rows:
            ch = str(row.get(sp_map.get("channel", ""), "") or "").strip()
            if not ch:
                continue
            agg[ch]["spend_rub"] += parse_decimal(row.get(sp_map.get("spend_rub", ""), "0"))
            agg[ch]["responses"] += parse_int(row.get(sp_map.get("responses", ""), "0"))
            agg[ch]["interviews"] += parse_int(row.get(sp_map.get("interviews", ""), "0"))
            agg[ch]["hires"] += parse_int(row.get(sp_map.get("hires", ""), "0"))
            agg[ch]["probation_passed_hires"] += parse_int(
                row.get(sp_map.get("probation_passed_hires", ""), "0")
            )

        for ch, d in agg.items():
            sp = q2(d["spend_rub"])
            resp_c = d["responses"]
            int_c = d["interviews"]
            hires_c = d["hires"]
            prob_c = d["probation_passed_hires"]

            total_spend += sp
            total_responses_ch += resp_c
            total_interviews_ch += int_c
            total_hires += hires_c
            total_probation_passed += prob_c

            cph = q2(sp / Decimal(hires_c)) if hires_c > 0 else None
            cph_prob = q2(sp / Decimal(prob_c)) if prob_c > 0 else None
            cpr = q2(sp / Decimal(resp_c)) if resp_c > 0 else None
            prob_rate = q2((Decimal(prob_c) / Decimal(hires_c)) * HUNDRED) if hires_c > 0 else ZERO

            if sp > ZERO and prob_c == 0:
                zero_hire_spend_channels.append(ch)

            channels_report.append(
                {
                    "channel": ch,
                    "spend_rub": f"{sp:.2f}",
                    "responses": resp_c,
                    "interviews": int_c,
                    "hires": hires_c,
                    "probation_passed_hires": prob_c,
                    "probation_pass_rate_pct": f"{prob_rate:.2f}",
                    "cost_per_response_rub": f"{cpr:.2f}" if cpr is not None else None,
                    "cph_rub": f"{cph:.2f}" if cph is not None else None,
                    "cost_per_probation_hire_rub": f"{cph_prob:.2f}" if cph_prob is not None else None,
                }
            )

        channels_report.sort(
            key=lambda x: (
                x["cost_per_probation_hire_rub"] is None,
                Decimal(x["cost_per_probation_hire_rub"]) if x["cost_per_probation_hire_rub"] is not None else Decimal("999999999"),
            )
        )

    # 4. Aggregate summary metrics
    total_candidates = len(results)
    open_count = sum(1 for r in results if r.verdict == "OPEN_CONTACT")
    review_count = sum(1 for r in results if r.verdict == "REVIEW")
    skip_count = sum(1 for r in results if r.verdict == "SKIP_SAVE_LIMIT")
    hh_total = sum(1 for r in results if is_paid_hh_source(r.source))
    saved_hh_opens = sum(1 for r in results if r.saves_hh_contact_open)
    saved_rub = q2(Decimal(saved_hh_opens) * contact_open_cost)
    daily_limit_saved_pct = (
        q2((Decimal(saved_hh_opens) / Decimal(daily_contact_limit)) * HUNDRED)
        if daily_contact_limit > 0
        else ZERO
    )
    job_hoppers_count = sum(1 for r in results if r.is_job_hopper)
    overlap_inflated_count = sum(1 for r in results if r.overlap_inflation_months > 0)
    total_overlap_months = sum(r.overlap_inflation_months for r in results)
    crm_duplicates_count = sum(1 for r in results if r.duplicate_type == "crm_archive")
    batch_duplicates_count = sum(1 for r in results if r.duplicate_type == "cross_channel_batch")

    overall_cph = q2(total_spend / Decimal(total_hires)) if total_hires > 0 else None
    overall_cph_prob = q2(total_spend / Decimal(total_probation_passed)) if total_probation_passed > 0 else None
    best_channel = next((c["channel"] for c in channels_report if c["cost_per_probation_hire_rub"] is not None), None)

    return {
        "meta": {
            "as_of_month": as_of_label,
            "required_skills": req_skills,
            "min_relevant_months": min_relevant_months,
            "min_avg_stint_months": f"{q1(min_avg_stint_months):.1f}",
            "short_stint_months": short_stint_months,
            "max_short_stints": max_short_stints,
            "max_salary_rub": f"{q2(max_salary):.2f}" if max_salary is not None else None,
            "contact_open_cost_rub": f"{q2(contact_open_cost):.2f}",
            "daily_contact_limit": daily_contact_limit,
            "archive_records_loaded": archive_count,
        },
        "summary": {
            "total_candidates": total_candidates,
            "hh_candidates": hh_total,
            "open_contact_count": open_count,
            "review_count": review_count,
            "skip_save_limit_count": skip_count,
            "saved_hh_contact_opens": saved_hh_opens,
            "saved_hh_budget_rub": f"{saved_rub:.2f}",
            "daily_limit_saved_pct": f"{daily_limit_saved_pct:.2f}",
            "job_hoppers_count": job_hoppers_count,
            "overlap_inflated_count": overlap_inflated_count,
            "total_overlap_inflation_months": total_overlap_months,
            "crm_duplicates_count": crm_duplicates_count,
            "batch_duplicates_count": batch_duplicates_count,
            "total_duplicates_count": crm_duplicates_count + batch_duplicates_count,
            "total_hr_spend_rub": f"{q2(total_spend):.2f}",
            "total_hires": total_hires,
            "total_probation_passed_hires": total_probation_passed,
            "overall_cph_rub": f"{overall_cph:.2f}" if overall_cph is not None else None,
            "overall_cost_per_probation_hire_rub": f"{overall_cph_prob:.2f}" if overall_cph_prob is not None else None,
            "best_channel_by_probation_cph": best_channel,
            "zero_probation_hire_channels": zero_hire_spend_channels,
        },
        "candidates": [
            {
                "candidate_id": r.candidate_id,
                "source": r.source,
                "full_name": r.full_name,
                "city": r.city,
                "phone_norm": r.phone_norm,
                "email_norm": r.email_norm,
                "vacancy": r.vacancy,
                "stints_count": r.stints_count,
                "raw_stint_months": r.raw_stint_months,
                "true_total_months": r.true_total_months,
                "true_total_years": f"{r.true_total_years:.1f}",
                "overlap_inflation_months": r.overlap_inflation_months,
                "true_relevant_months": r.true_relevant_months,
                "true_relevant_years": f"{r.true_relevant_years:.1f}",
                "avg_stint_months": f"{r.avg_stint_months:.1f}",
                "short_stints_count": r.short_stints_count,
                "is_job_hopper": r.is_job_hopper,
                "skills_match_pct": f"{r.skills_match_pct:.2f}",
                "matched_skills": r.matched_skills,
                "missing_skills": r.missing_skills,
                "salary_expectation_rub": f"{r.salary_expectation:.2f}",
                "contact_opened": r.contact_opened,
                "duplicate_type": r.duplicate_type,
                "duplicate_of": r.duplicate_of,
                "duplicate_match_key": r.duplicate_match_key,
                "verdict": r.verdict,
                "saves_hh_contact_open": r.saves_hh_contact_open,
                "reasons": r.reasons,
            }
            for r in results
        ],
        "channels_cph": channels_report,
    }


def render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    meta = report["meta"]
    lines = [
        "# Аудит подбора персонала (hh.ru + Авито Работа + CRM)",
        "",
        f"- Расчётный месяц: `{meta['as_of_month']}`",
        f"- Цена 1 открытия контакта `hh.ru`: **{meta['contact_open_cost_rub']} руб.** (дневной лимит: `{meta['daily_contact_limit']}`)",
        "",
        "## 1. Сводка прескрининга до открытия контактов",
        "",
        f"- Всего откликов проверено: **{s['total_candidates']}** (из `hh.ru`: **{s['hh_candidates']}**)",
        f"- `OPEN_CONTACT` (открывать контакт и звать на интервью): **{s['open_contact_count']}**",
        f"- `REVIEW` (ручная проверка рекрутером): **{s['review_count']}**",
        f"- `SKIP_SAVE_LIMIT` (пропустить и сэкономить лимит): **{s['skip_save_limit_count']}**",
        f"- Сэкономлено платных открытий `hh.ru`: **{s['saved_hh_contact_opens']}** (**{s['saved_hh_budget_rub']} руб.**, `{s['daily_limit_saved_pct']}%` дневного лимита)",
        f"- Выявлено кандидатов с завышением стажа из-за параллельных работ: **{s['overlap_inflated_count']}** (срезано **{s['total_overlap_inflation_months']} мес.** наложений)",
        f"- Выявлено «летунов»: **{s['job_hoppers_count']}**",
        f"- Найдено дублей: **{s['total_duplicates_count']}** (в архиве CRM: **{s['crm_duplicates_count']}**, кросс-канальных в выгрузке: **{s['batch_duplicates_count']}**)",
        "",
        "## 2. Таблица прескрининга кандидатов",
        "",
        "| ID | Кандидат | Канал | Стаж (факт/сумма мес.) | Релев. мес. | Ср. срок | Навыки % | Дубль | Вердикт | Причины |",
        "|---|---|---|---:|---:|---:|---:|---|---|---|",
    ]

    for c in report["candidates"]:
        dup_lbl = f"{c['duplicate_type']} ({c['duplicate_of']})" if c["duplicate_type"] else "нет"
        reasons_str = "; ".join(c["reasons"])
        lines.append(
            f"| `{c['candidate_id']}` | {c['full_name']} | {c['source']} | "
            f"{c['true_total_months']}/{c['raw_stint_months']} | {c['true_relevant_months']} | "
            f"{c['avg_stint_months']} | {c['skills_match_pct']}% | {dup_lbl} | "
            f"`{c['verdict']}` | {reasons_str} |"
        )

    if report["channels_cph"]:
        lines.extend(
            [
                "",
                "## 3. Экономика каналов найма (CPH и стоимость прошедшего испытательный срок)",
                "",
                f"- Общий HR-бюджет: **{s['total_hr_spend_rub']} руб.**",
                f"- Всего наймов: **{s['total_hires']}** (прошли испытательный срок: **{s['total_probation_passed_hires']}**)",
                f"- Средний CPH: **{s['overall_cph_rub'] or 'н/д'} руб.**; стоимость 1 прошедшего испытательный: **{s['overall_cost_per_probation_hire_rub'] or 'н/д'} руб.**",
                f"- Лучший канал по стоимости прошедшего испытательный: **{s['best_channel_by_probation_cph'] or 'н/д'}**",
                "",
                "| Канал | Расход (руб.) | Отклики | Собес. | Наймы | Прошли исп. | Доход до конца исп. % | CPH (руб.) | Цена прошедшего исп. (руб.) |",
                "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
            ]
        )
        for ch in report["channels_cph"]:
            lines.append(
                f"| {ch['channel']} | {ch['spend_rub']} | {ch['responses']} | {ch['interviews']} | "
                f"{ch['hires']} | {ch['probation_passed_hires']} | {ch['probation_pass_rate_pct']}% | "
                f"{ch['cph_rub'] or 'н/д'} | {ch['cost_per_probation_hire_rub'] or 'н/д'} |"
            )

    lines.append("")
    return "\n".join(lines)


def write_candidates_csv(report: dict[str, Any], csv_path: Path) -> None:
    fieldnames = [
        "candidate_id",
        "source",
        "full_name",
        "city",
        "phone_norm",
        "email_norm",
        "vacancy",
        "raw_stint_months",
        "true_total_months",
        "overlap_inflation_months",
        "true_relevant_months",
        "avg_stint_months",
        "short_stints_count",
        "is_job_hopper",
        "skills_match_pct",
        "salary_expectation_rub",
        "duplicate_type",
        "duplicate_of",
        "verdict",
        "saves_hh_contact_open",
        "reasons",
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fp:
        writer = csv.DictWriter(fp, fieldnames=fieldnames, delimiter=";")
        writer.writeheader()
        for c in report["candidates"]:
            row = {k: csv_safe(c.get(k, "")) for k in fieldnames if k != "reasons"}
            row["reasons"] = csv_safe("; ".join(c["reasons"]))
            writer.writerow(row)


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="Детерминированный аудит подбора персонала (hh.ru, Авито Работа, архив CRM, CPH)."
    )
    parser.add_argument("--responses", type=Path, required=True, help="CSV с откликами кандидатов")
    parser.add_argument("--archive", type=Path, default=None, help="CSV архива кандидатов из CRM (опционально)")
    parser.add_argument("--spend", type=Path, default=None, help="CSV расходов и наймов по каналам (опционально)")
    parser.add_argument(
        "--required-skills",
        type=str,
        default="",
        help="Обязательные навыки вакансии через запятую (напр. 'битрикс24,b2b,холодные звонки')",
    )
    parser.add_argument("--min-relevant-months", type=int, default=12, help="Мин. релевантный стаж в месяцах (по умолчанию 12)")
    parser.add_argument("--min-avg-stint", type=str, default="8.0", help="Порог среднего срока на 1 месте для флага «летун» (по умолчанию 8.0)")
    parser.add_argument("--short-stint-months", type=int, default=6, help="Порог короткого места работы в месяцах (по умолчанию 6)")
    parser.add_argument("--max-short-stints", type=int, default=2, help="Число коротких мест для флага «летун» (по умолчанию 2)")
    parser.add_argument("--max-salary", type=str, default=None, help="Потолок зарплатной вилки в рублях (опционально)")
    parser.add_argument("--contact-open-cost", type=str, default="95.00", help="Стоимость 1 открытия контакта на hh.ru в рублях")
    parser.add_argument("--daily-contact-limit", type=int, default=500, help="Дневной лимит открытий контактов hh.ru (по умолчанию 500)")
    parser.add_argument("--as-of-month", type=str, default=None, help="Расчётный месяц YYYY-MM для открытых периодов (по умолчанию текущий)")
    parser.add_argument("--out-dir", type=Path, default=Path("out_recruitment_audit"), help="Папка сохранения отчётов")
    parser.add_argument("--strict", action="store_true", help="Вернуть код выхода 2, если найдены отсеянные отклики, дубли или летуны")

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code in (0, None) else 1

    try:
        req_skills = parse_skills_list(args.required_skills)
        report = audit_recruitment(
            responses_path=args.responses,
            archive_path=args.archive,
            spend_path=args.spend,
            required_skills=req_skills,
            min_relevant_months=args.min_relevant_months,
            min_avg_stint_months=parse_decimal(args.min_avg_stint),
            short_stint_months=args.short_stint_months,
            max_short_stints=args.max_short_stints,
            max_salary=parse_decimal(args.max_salary) if args.max_salary else None,
            contact_open_cost=parse_decimal(args.contact_open_cost),
            daily_contact_limit=args.daily_contact_limit,
            as_of_month=args.as_of_month,
        )
    except Exception as exc:
        print(f"Ошибка аудита подбора: {exc}", file=sys.stderr)
        return 1

    args.out_dir.mkdir(parents=True, exist_ok=True)
    json_path = args.out_dir / "recruitment_audit.json"
    md_path = args.out_dir / "recruitment_audit.md"
    csv_path = args.out_dir / "recruitment_candidates.csv"

    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    write_candidates_csv(report, csv_path)

    s = report["summary"]
    print(
        f"OK: Candidates={s['total_candidates']}, Open={s['open_contact_count']}, "
        f"Review={s['review_count']}, Skip={s['skip_save_limit_count']}, "
        f"SavedHH={s['saved_hh_contact_opens']} ({s['saved_hh_budget_rub']} RUB), "
        f"Dups={s['total_duplicates_count']}, Hoppers={s['job_hoppers_count']}."
    )

    if args.strict and (
        s["skip_save_limit_count"] > 0
        or s["total_duplicates_count"] > 0
        or s["job_hoppers_count"] > 0
        or len(s["zero_probation_hire_channels"]) > 0
    ):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
