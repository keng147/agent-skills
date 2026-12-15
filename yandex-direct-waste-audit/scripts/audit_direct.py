#!/usr/bin/env python3
"""Deterministic Yandex Direct search-query & budget waste auditor."""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse
from zipfile import BadZipFile

try:
    import openpyxl  # type: ignore
    from openpyxl.utils.exceptions import InvalidFileException  # type: ignore
except ImportError:  # pragma: no cover - optional dependency
    openpyxl = None
    InvalidFileException = ValueError  # type: ignore


QUANT = Decimal("0.01")
ZERO = Decimal("0.00")
HUNDRED = Decimal("100.00")
ENCODINGS = ("utf-8-sig", "utf-8", "cp1251", "cp866")

REPORT_ALIASES: dict[str, tuple[str, ...]] = {
    "campaign": (
        "кампания", "название кампании", "рекламная кампания", "campaign", "campaign_name", "campaignname",
    ),
    "query": (
        "поисковый запрос", "запрос", "фраза", "ключевая фраза", "search query", "query", "keyword",
    ),
    "impressions": (
        "показы", "число показов", "impressions", "shows",
    ),
    "clicks": (
        "клики", "число кликов", "clicks",
    ),
    "spend": (
        "расход (руб.)", "расход, руб.", "расход всего", "расход", "стоимость", "затраты", "cost", "spend",
    ),
    "conversions": (
        "конверсии", "конверсия", "целевые визиты", "достижения цели", "conversions", "conv", "leads",
    ),
    "url": (
        "url", "целевая страница", "ссылка", "посадочная страница", "landing_page", "landing_url", "href",
    ),
}

REQUIRED_UTM_PARAMS = ("utm_source", "utm_medium", "utm_campaign")
SUMMARY_MARKERS = ("итого", "всего", "total", "summary")
STOP_TOKENS = {
    "в", "во", "на", "по", "с", "со", "к", "ко", "от", "до", "из", "у", "о", "об", "за", "для", "при",
    "и", "или", "но", "а", "не", "ни", "как", "что", "где", "под", "над", "без", "про", "через",
    "the", "and", "for", "with", "from", "to", "in", "on", "of", "at", "by",
}
INFO_WASTE_MARKERS = {
    "бесплатно", "бесплатный", "бесплатная", "бесплатные", "даром", "халява",
    "реферат", "рефераты", "курсовая", "диплом", "шпаргалка", "википедия",
    "скачать", "торрент", "инструкция", "инструкции", "чертеж", "чертёж", "схема",
    "своими", "руками", "самостоятельно", "самому", "форум", "отзывы", "отзыв",
    "авито", "юла", "вакансия", "вакансии", "работа", "зарплата", "резюме",
    "фото", "картинки", "видео", "образец", "пример", "бу",
}


@dataclass
class QueryRow:
    campaign: str
    query: str
    impressions: int = 0
    clicks: int = 0
    spend: Decimal = ZERO
    conversions: int = 0
    urls: list[str] = field(default_factory=list)


def q2(value: Decimal) -> Decimal:
    return value.quantize(QUANT, rounding=ROUND_HALF_UP)


def csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
        return "'" + text
    return text


def normalize_header(header: Any) -> str:
    return re.sub(r"\s+", " ", str(header or "").strip().casefold())


def normalize_query(text: str) -> str:
    return re.sub(r"\s+", " ", text.strip().casefold())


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


def parse_int(value: Any, default: int = 0) -> int:
    if value is None or (isinstance(value, str) and not value.strip()):
        return default
    return int(parse_decimal(value, default_zero=True))


def parse_col_overrides(spec: str | None) -> dict[str, str]:
    result: dict[str, str] = {}
    if not spec:
        return result
    for part in spec.split(","):
        if "=" not in part:
            continue
        key, val = part.split("=", 1)
        key = key.strip()
        val = val.strip()
        if key and val:
            result[key] = val
    return result


def _score_header_row(cells: list[Any], overrides: dict[str, str]) -> int:
    norm_cells = {normalize_header(c) for c in cells if str(c or "").strip()}
    if len(norm_cells) < 2:
        return 0
    matched = 0
    for field_name, aliases in REPORT_ALIASES.items():
        override = overrides.get(field_name)
        if override and normalize_header(override) in norm_cells:
            matched += 2
            continue
        if any(a in norm_cells for a in aliases):
            matched += 1
    return matched


def _detect_delimiter(lines: list[str]) -> str:
    candidates = ("\t", ";", ",")
    best_delim = ";"
    best_score = -1
    sample_lines = [ln for ln in lines[:20] if ln.strip()]
    for delim in candidates:
        counts = [ln.count(delim) for ln in sample_lines if ln.count(delim) >= 2]
        if counts:
            score = max(counts) * 10 + len(counts)
            if score > best_score:
                best_score = score
                best_delim = delim
    return best_delim


def read_direct_table(
    path: Path, overrides: dict[str, str] | None = None
) -> tuple[list[str], list[dict[str, Any]], dict[str, Any]]:
    if not path.exists():
        raise FileNotFoundError(f"Файл не найден: {path}")
    overrides = overrides or {}
    suffix = path.suffix.casefold()
    raw_rows: list[list[Any]] = []
    meta: dict[str, Any] = {"source_file": str(path), "encoding": None, "delimiter": None, "skipped_top_rows": 0}

    if suffix in (".xlsx", ".xlsm"):
        if openpyxl is None:
            raise RuntimeError("Для чтения .xlsx требуется пакет openpyxl (pip install openpyxl).")
        try:
            wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
        except (BadZipFile, InvalidFileException, KeyError, ET.ParseError, OSError) as exc:
            raise ValueError(f"Не удалось прочитать XLSX-файл {path}: {exc}") from exc
        try:
            ws = wb.active
            if ws is None:
                raise ValueError(f"XLSX-файл не содержит активного листа: {path}")
            for row in ws.iter_rows(values_only=True):
                raw_rows.append(list(row))
        except (BadZipFile, InvalidFileException, KeyError, ET.ParseError, OSError) as exc:
            raise ValueError(f"Ошибка чтения XLSX-файла {path}: {exc}") from exc
        finally:
            wb.close()
        meta["encoding"] = "xlsx"
    else:
        raw_bytes = path.read_bytes()
        decoded_text: str | None = None
        for enc in ENCODINGS:
            try:
                decoded_text = raw_bytes.decode(enc)
                meta["encoding"] = enc
                break
            except UnicodeDecodeError:
                continue
        if decoded_text is None:
            raise UnicodeDecodeError("utf-8", raw_bytes, 0, 1, "Не удалось определить кодировку файла")

        lines = decoded_text.splitlines()
        delim = "\t" if suffix == ".tsv" else _detect_delimiter(lines)
        meta["delimiter"] = delim
        reader = csv.reader(lines, delimiter=delim)
        raw_rows = [row for row in reader]

    if not raw_rows:
        raise ValueError("Файл отчёта пустой")

    header_idx = 0
    best_score = -1
    scan_limit = min(len(raw_rows), 20)
    for idx in range(scan_limit):
        score = _score_header_row(raw_rows[idx], overrides)
        if score > best_score:
            best_score = score
            header_idx = idx

    if best_score < 2:
        raise ValueError("Не удалось распознать строку заголовков отчёта Яндекс Директа")

    meta["skipped_top_rows"] = header_idx
    headers = [str(c or "").strip() for c in raw_rows[header_idx]]
    records: list[dict[str, Any]] = []
    for row in raw_rows[header_idx + 1:]:
        if not any(str(c or "").strip() for c in row):
            continue
        rec: dict[str, Any] = {}
        for i, h in enumerate(headers):
            if not h:
                continue
            rec[h] = row[i] if i < len(row) else ""
        records.append(rec)

    return headers, records, meta


def map_columns(headers: list[str], overrides: dict[str, str] | None = None) -> dict[str, str]:
    overrides = overrides or {}
    norm_to_orig = {normalize_header(h): h for h in headers if h}
    mapped: dict[str, str] = {}
    for field_name, aliases in REPORT_ALIASES.items():
        if field_name in overrides:
            target = normalize_header(overrides[field_name])
            if target not in norm_to_orig:
                raise ValueError(f"Указанная колонка '{overrides[field_name]}' для '{field_name}' не найдена")
            mapped[field_name] = norm_to_orig[target]
            continue
        for alias in aliases:
            if alias in norm_to_orig:
                mapped[field_name] = norm_to_orig[alias]
                break

    for req in ("query", "spend"):
        if req not in mapped:
            raise ValueError(f"Обязательная колонка '{req}' не найдена в заголовках: {headers}")
    return mapped


def inspect_utm(url: str) -> list[str]:
    issues: list[str] = []
    cleaned = url.strip()
    if not cleaned:
        return ["missing_url"]
    if cleaned.count("?") > 1:
        issues.append("malformed_query_multiple_qmark")
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        issues.append("invalid_url_format")
    params = parse_qs(parsed.query, keep_blank_values=True)
    for key in REQUIRED_UTM_PARAMS:
        if key not in params:
            issues.append(f"missing_{key}")
        elif not any(v.strip() for v in params[key]):
            issues.append(f"empty_{key}")
    return issues


def load_seed_phrases(spec: str | None) -> list[str]:
    if not spec or not spec.strip():
        return []
    candidate_path = Path(spec.strip())
    if candidate_path.exists() and candidate_path.is_file():
        raw_bytes = candidate_path.read_bytes()
        text = None
        for enc in ENCODINGS:
            try:
                text = raw_bytes.decode(enc)
                break
            except UnicodeDecodeError:
                continue
        if text is None:
            raise ValueError(f"Не удалось декодировать файл эталонных фраз: {candidate_path}")
        phrases = []
        for line in text.splitlines():
            clean = line.strip().strip(";").strip()
            if clean and not clean.startswith("#"):
                phrases.append(clean)
        return phrases
    return [p.strip() for p in re.split(r"[;,\n]+", spec) if p.strip()]


def extract_negative_keywords(
    waste_queries: list[dict[str, Any]],
    converting_queries: list[str],
    seed_phrases: list[str] | None = None,
) -> dict[str, list[str]]:
    converting_tokens: set[str] = set()
    for q in converting_queries:
        for tok in re.findall(r"[а-яёa-z0-9-]+", q.casefold()):
            if len(tok) > 2:
                converting_tokens.add(tok)

    seed_tokens: set[str] = set()
    for q in seed_phrases or []:
        for tok in re.findall(r"[а-яёa-z0-9-]+", q.casefold()):
            if len(tok) > 2 and tok not in STOP_TOKENS:
                seed_tokens.add(tok)

    protected_tokens = converting_tokens | seed_tokens

    negative_phrases: list[str] = []
    review_negative_phrases: list[str] = []
    seen_phrases: set[str] = set()
    safe_token_spend: dict[str, Decimal] = defaultdict(lambda: ZERO)
    review_token_spend: dict[str, Decimal] = defaultdict(lambda: ZERO)
    protected_by_seeds: set[str] = set()

    for item in waste_queries:
        norm_q = normalize_query(item["query"])
        q_tokens = {
            tok
            for tok in re.findall(r"[а-яёa-z0-9-]+", norm_q)
            if len(tok) > 2 and not tok.isdigit() and tok not in STOP_TOKENS
        }
        has_info_marker = bool(q_tokens & INFO_WASTE_MARKERS)
        conflicts_with_protected = (not has_info_marker) and (
            bool(q_tokens & seed_tokens)
            or (bool(q_tokens) and q_tokens <= protected_tokens)
        )
        if norm_q and norm_q not in seen_phrases:
            seen_phrases.add(norm_q)
            if conflicts_with_protected:
                review_negative_phrases.append(norm_q)
            else:
                negative_phrases.append(norm_q)
        spend = Decimal(item["spend"])
        for tok in q_tokens:
            if tok in seed_tokens and tok not in converting_tokens:
                protected_by_seeds.add(tok)
            if tok in protected_tokens:
                continue
            if tok in INFO_WASTE_MARKERS:
                safe_token_spend[tok] += spend
            else:
                review_token_spend[tok] += spend

    safe_negative_words = [
        tok for tok, _ in sorted(safe_token_spend.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    review_candidates = [
        tok for tok, _ in sorted(review_token_spend.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    direct_paste_list = [f"-{w}" for w in safe_negative_words]
    return {
        "negative_phrases": negative_phrases,
        "review_negative_phrases": review_negative_phrases,
        "safe_negative_words": safe_negative_words,
        "direct_paste_list": direct_paste_list,
        "review_candidates": review_candidates,
        "protected_by_seeds": sorted(protected_by_seeds),
    }


def audit_direct_report(
    headers: list[str],
    records: list[dict[str, Any]],
    min_waste_spend: Decimal = Decimal("500.00"),
    target_cpa: Decimal = Decimal("1500.00"),
    col_overrides: dict[str, str] | None = None,
    seed_phrases: list[str] | None = None,
) -> dict[str, Any]:
    col_map = map_columns(headers, col_overrides)
    has_url_col = "url" in col_map
    buckets: dict[tuple[str, str], QueryRow] = {}

    for rec in records:
        campaign = str(rec.get(col_map["campaign"], "") or "").strip() if "campaign" in col_map else "Default"
        query = str(rec.get(col_map["query"], "") or "").strip()
        if not query:
            continue
        if campaign.casefold() in SUMMARY_MARKERS or query.casefold() in SUMMARY_MARKERS:
            continue

        impressions = parse_int(rec.get(col_map["impressions"]), 0) if "impressions" in col_map else 0
        clicks = parse_int(rec.get(col_map["clicks"]), 0) if "clicks" in col_map else 0
        spend = parse_decimal(rec.get(col_map["spend"]), default_zero=True)
        conversions = parse_int(rec.get(col_map["conversions"]), 0) if "conversions" in col_map else 0
        url = str(rec.get(col_map["url"], "") or "").strip() if has_url_col else ""

        key = (campaign, normalize_query(query))
        if key not in buckets:
            buckets[key] = QueryRow(campaign=campaign, query=query)
        b = buckets[key]
        b.impressions += impressions
        b.clicks += clicks
        b.spend = q2(b.spend + spend)
        b.conversions += conversions
        if has_url_col:
            b.urls.append(url)

    rows_out: list[dict[str, Any]] = []
    zero_conv_waste: list[dict[str, Any]] = []
    high_cpa: list[dict[str, Any]] = []
    utm_issues: list[dict[str, Any]] = []
    by_norm_query: dict[str, list[QueryRow]] = defaultdict(list)
    converting_queries: list[str] = []

    total_impressions = 0
    total_clicks = 0
    total_spend = ZERO
    total_conversions = 0
    total_waste_spend = ZERO

    for b in buckets.values():
        total_impressions += b.impressions
        total_clicks += b.clicks
        total_spend = q2(total_spend + b.spend)
        total_conversions += b.conversions
        by_norm_query[normalize_query(b.query)].append(b)
        if b.conversions > 0:
            converting_queries.append(b.query)

        ctr = q2((Decimal(b.clicks) / Decimal(b.impressions)) * HUNDRED) if b.impressions > 0 else ZERO
        cpc = q2(b.spend / Decimal(b.clicks)) if b.clicks > 0 else ZERO
        cpa = q2(b.spend / Decimal(b.conversions)) if b.conversions > 0 else None

        flags: list[str] = []
        if b.conversions == 0 and b.spend >= min_waste_spend:
            flags.append("zero_conversion_waste")
            total_waste_spend = q2(total_waste_spend + b.spend)
        if cpa is not None and cpa > target_cpa:
            flags.append("high_cpa")

        row_utm_problems: list[str] = []
        sample_url = ""
        if has_url_col:
            seen_urls = b.urls or [""]
            sample_url = seen_urls[0]
            for u in dict.fromkeys(seen_urls):
                probs = inspect_utm(u)
                for p in probs:
                    if p not in row_utm_problems:
                        row_utm_problems.append(p)
            if row_utm_problems:
                flags.append("utm_issue")
                utm_issues.append({
                    "campaign": b.campaign,
                    "query": b.query,
                    "url": sample_url,
                    "spend": f"{b.spend:.2f}",
                    "issues": row_utm_problems,
                })

        row_dict = {
            "campaign": b.campaign,
            "query": b.query,
            "impressions": b.impressions,
            "clicks": b.clicks,
            "ctr_pct": f"{ctr:.2f}",
            "spend": f"{b.spend:.2f}",
            "cpc": f"{cpc:.2f}",
            "conversions": b.conversions,
            "cpa": f"{cpa:.2f}" if cpa is not None else "",
            "url": sample_url,
            "flags": flags,
        }
        rows_out.append(row_dict)

        if "zero_conversion_waste" in flags:
            zero_conv_waste.append(row_dict)
        if "high_cpa" in flags:
            high_cpa.append(row_dict)

    duplicate_queries: list[dict[str, Any]] = []
    for norm_q, items in by_norm_query.items():
        campaigns = sorted({i.campaign for i in items})
        if len(campaigns) > 1:
            dup_spend = q2(sum((i.spend for i in items), ZERO))
            dup_clicks = sum(i.clicks for i in items)
            dup_conv = sum(i.conversions for i in items)
            duplicate_queries.append({
                "query": items[0].query,
                "normalized_query": norm_q,
                "campaigns": campaigns,
                "campaign_count": len(campaigns),
                "total_spend": f"{dup_spend:.2f}",
                "total_clicks": dup_clicks,
                "total_conversions": dup_conv,
            })
            for r in rows_out:
                if normalize_query(r["query"]) == norm_q and "duplicate_query" not in r["flags"]:
                    r["flags"].append("duplicate_query")

    zero_conv_waste.sort(key=lambda r: Decimal(r["spend"]), reverse=True)
    high_cpa.sort(key=lambda r: Decimal(r["cpa"]), reverse=True)
    duplicate_queries.sort(key=lambda r: Decimal(r["total_spend"]), reverse=True)
    rows_out.sort(key=lambda r: Decimal(r["spend"]), reverse=True)

    negatives = extract_negative_keywords(zero_conv_waste, converting_queries, seed_phrases=seed_phrases)

    overall_ctr = q2((Decimal(total_clicks) / Decimal(total_impressions)) * HUNDRED) if total_impressions > 0 else ZERO
    overall_cpc = q2(total_spend / Decimal(total_clicks)) if total_clicks > 0 else ZERO
    overall_cpa = q2(total_spend / Decimal(total_conversions)) if total_conversions > 0 else None
    waste_share = q2((total_waste_spend / total_spend) * HUNDRED) if total_spend > ZERO else ZERO

    return {
        "parameters": {
            "min_waste_spend": f"{q2(min_waste_spend):.2f}",
            "target_cpa": f"{q2(target_cpa):.2f}",
        },
        "summary": {
            "query_rows": len(rows_out),
            "total_impressions": total_impressions,
            "total_clicks": total_clicks,
            "ctr_pct": f"{overall_ctr:.2f}",
            "total_spend": f"{total_spend:.2f}",
            "avg_cpc": f"{overall_cpc:.2f}",
            "total_conversions": total_conversions,
            "avg_cpa": f"{overall_cpa:.2f}" if overall_cpa is not None else "",
            "waste_spend": f"{total_waste_spend:.2f}",
            "waste_share_pct": f"{waste_share:.2f}",
            "zero_conversion_waste_count": len(zero_conv_waste),
            "high_cpa_count": len(high_cpa),
            "duplicate_query_count": len(duplicate_queries),
            "utm_issue_count": len(utm_issues),
        },
        "zero_conversion_waste": zero_conv_waste,
        "high_cpa": high_cpa,
        "duplicate_queries": duplicate_queries,
        "utm_issues": utm_issues,
        "negative_keywords": negatives,
        "rows": rows_out,
    }


def write_csv(out_path: Path, rows: list[dict[str, Any]]) -> None:
    fieldnames = [
        "campaign", "query", "impressions", "clicks", "ctr_pct",
        "spend", "cpc", "conversions", "cpa", "url", "flags",
    ]
    with out_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, delimiter=";")
        writer.writeheader()
        for r in rows:
            writer.writerow({
                "campaign": csv_safe(r["campaign"]),
                "query": csv_safe(r["query"]),
                "impressions": r["impressions"],
                "clicks": r["clicks"],
                "ctr_pct": r["ctr_pct"],
                "spend": r["spend"],
                "cpc": r["cpc"],
                "conversions": r["conversions"],
                "cpa": r["cpa"],
                "url": csv_safe(r["url"]),
                "flags": csv_safe(",".join(r["flags"])),
            })


def write_xlsx(out_path: Path, result: dict[str, Any]) -> None:
    if openpyxl is None:
        raise RuntimeError("Для записи .xlsx требуется пакет openpyxl (pip install openpyxl).")
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Audit"
    headers = [
        "Кампания", "Поисковый запрос", "Показы", "Клики", "CTR %",
        "Расход", "CPC", "Конверсии", "CPA", "URL", "Флаги",
    ]
    ws.append(headers)
    for r in result["rows"]:
        ws.append([
            csv_safe(r["campaign"]),
            csv_safe(r["query"]),
            r["impressions"],
            r["clicks"],
            float(r["ctr_pct"]),
            float(r["spend"]),
            float(r["cpc"]),
            r["conversions"],
            float(r["cpa"]) if r["cpa"] else None,
            csv_safe(r["url"]),
            csv_safe(",".join(r["flags"])),
        ])

    ws_neg = wb.create_sheet("MinusWords")
    ws_neg.append([
        "Безопасные минус-слова (инфо-маркеры)",
        "Кандидаты на ручную проверку",
        "Полные минус-фразы",
        "Фразы с конфликтом по эталонам (на проверку)",
    ])
    words = result["negative_keywords"]["direct_paste_list"]
    candidates = result["negative_keywords"].get("review_candidates", [])
    phrases = result["negative_keywords"]["negative_phrases"]
    review_phrases = result["negative_keywords"].get("review_negative_phrases", [])
    for i in range(max(len(words), len(candidates), len(phrases), len(review_phrases))):
        ws_neg.append([
            csv_safe(words[i]) if i < len(words) else "",
            csv_safe(candidates[i]) if i < len(candidates) else "",
            csv_safe(phrases[i]) if i < len(phrases) else "",
            csv_safe(review_phrases[i]) if i < len(review_phrases) else "",
        ])
    wb.save(out_path)


def render_markdown(result: dict[str, Any]) -> str:
    s = result["summary"]
    p = result["parameters"]
    lines = [
        "# Аудит слива бюджета Яндекс Директа",
        "",
        f"- **Порог слива (0 конверсий):** `{p['min_waste_spend']} ₽`",
        f"- **Целевой CPA:** `{p['target_cpa']} ₽`",
        f"- **Всего строк запросов:** `{s['query_rows']}`",
        f"- **Расход всего:** `{s['total_spend']} ₽` (клики: `{s['total_clicks']}`, конверсии: `{s['total_conversions']}`, средний CPA: `{s['avg_cpa'] or '-'} ₽`)",
        f"- **Слив без конверсий:** `{s['waste_spend']} ₽` (**{s['waste_share_pct']}%** от бюджета, запросов: `{s['zero_conversion_waste_count']}`)",
        f"- **Превышение CPA:** `{s['high_cpa_count']}` | **Кросс-кампанейные дубли:** `{s['duplicate_query_count']}` | **Ошибки UTM:** `{s['utm_issue_count']}`",
        "",
        "## 1. Запросы со сливом бюджета (0 конверсий)",
        "",
    ]
    if result["zero_conversion_waste"]:
        lines.append("| Кампания | Запрос | Клики | Расход, ₽ | CPC, ₽ |")
        lines.append("|---|---|---:|---:|---:|")
        for r in result["zero_conversion_waste"]:
            lines.append(f"| {r['campaign']} | {r['query']} | {r['clicks']} | {r['spend']} | {r['cpc']} |")
    else:
        lines.append("_Запросов с расходом выше порога и нулевыми конверсиями не найдено._")

    lines.extend(["", "## 2. Превышение целевого CPA", ""])
    if result["high_cpa"]:
        lines.append("| Кампания | Запрос | Расход, ₽ | Конверсии | CPA, ₽ |")
        lines.append("|---|---|---:|---:|---:|")
        for r in result["high_cpa"]:
            lines.append(f"| {r['campaign']} | {r['query']} | {r['spend']} | {r['conversions']} | {r['cpa']} |")
    else:
        lines.append("_Запросов с превышением целевого CPA не найдено._")

    lines.extend(["", "## 3. Кросс-кампанейные дубли запросов", ""])
    if result["duplicate_queries"]:
        lines.append("| Запрос | Кампании | Суммарный расход, ₽ | Конверсии |")
        lines.append("|---|---|---:|---:|")
        for d in result["duplicate_queries"]:
            lines.append(f"| {d['query']} | {', '.join(d['campaigns'])} | {d['total_spend']} | {d['total_conversions']} |")
    else:
        lines.append("_Кросс-кампанейных дублей не найдено._")

    lines.extend(["", "## 4. Ошибки UTM-разметки", ""])
    if result["utm_issues"]:
        lines.append("| Кампания | Запрос | Проблемы | URL |")
        lines.append("|---|---|---|---|")
        for u in result["utm_issues"]:
            lines.append(f"| {u['campaign']} | {u['query']} | {', '.join(u['issues'])} | `{u['url'] or '-'}` |")
    else:
        lines.append("_Ошибок UTM-разметки не найдено._")

    neg = result["negative_keywords"]
    lines.extend(["", "## 5. Рекомендуемые минус-слова (две корзины)", ""])
    if neg["direct_paste_list"]:
        lines.append("**Корзина 1. Безопасные инфо-маркеры (готовы к вставке в Директ):**")
        lines.append("")
        lines.append("```text")
        lines.append(" ".join(neg["direct_paste_list"]))
        lines.append("```")
    else:
        lines.append("_Безопасных однословных инфо-минус-слов не выделено._")

    if neg.get("review_candidates"):
        lines.extend(["", "**Корзина 2. Кандидаты на ручную проверку (предметные слова без конверсий в выборке, сверьте с ассортиментом):**", ""])
        lines.append(", ".join(f"`{w}`" for w in neg["review_candidates"]))

    if neg.get("protected_by_seeds"):
        lines.extend(["", "**Защищено эталонными фразами ассортимента (`--seed-phrases`):**", ""])
        lines.append(", ".join(f"`{w}`" for w in neg["protected_by_seeds"]))

    if neg["negative_phrases"]:
        lines.extend(["", "**Полные минус-фразы:**", ""])
        for phrase in neg["negative_phrases"]:
            lines.append(f"- `{phrase}`")
    if neg.get("review_negative_phrases"):
        lines.extend(["", "**Полные фразы с пересечением по эталонам (на ручное решение, не включены в авто-минус):**", ""])
        for phrase in neg["review_negative_phrases"]:
            lines.append(f"- `{phrase}`")
    lines.append("")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Аудит слива бюджета и поисковых запросов Яндекс Директа (CSV/TSV/XLSX)."
    )
    parser.add_argument("--report", required=True, help="Путь к отчёту поисковых запросов (.csv/.tsv/.xlsx)")
    parser.add_argument("--out-dir", default=".", help="Каталог для сохранения отчётов")
    parser.add_argument("--min-waste-spend", default="500", help="Порог расхода без конверсий, ₽ (по умолчанию 500)")
    parser.add_argument("--target-cpa", default="1500", help="Целевой CPA, ₽ (по умолчанию 1500)")
    parser.add_argument("--cols", default=None, help="Ручной маппинг колонок: campaign=...,query=...,spend=...")
    parser.add_argument(
        "--seed-phrases",
        default=None,
        help="Файл (.txt/.csv) или список целевых коммерческих фраз через ';' для защиты слов ассортимента от минусации",
    )
    parser.add_argument("--xlsx", action="store_true", help="Сохранить также direct_audit.xlsx (требует openpyxl)")
    parser.add_argument("--strict", action="store_true", help="Вернуть код 2 при наличии проблем")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code in (0, None) else 1
    try:
        overrides = parse_col_overrides(args.cols)
        min_waste = parse_decimal(args.min_waste_spend)
        target_cpa = parse_decimal(args.target_cpa)
        seeds = load_seed_phrases(args.seed_phrases)
        headers, records, meta = read_direct_table(Path(args.report), overrides=overrides)
        result = audit_direct_report(
            headers,
            records,
            min_waste_spend=min_waste,
            target_cpa=target_cpa,
            col_overrides=overrides,
            seed_phrases=seeds,
        )
        result["meta"] = meta

        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "direct_audit.json").write_text(
            json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        (out_dir / "direct_audit.md").write_text(render_markdown(result), encoding="utf-8")
        write_csv(out_dir / "direct_audit.csv", result["rows"])
        if args.xlsx:
            write_xlsx(out_dir / "direct_audit.xlsx", result)
    except Exception as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1

    s = result["summary"]
    has_issues = any(
        s[k] > 0
        for k in ("zero_conversion_waste_count", "high_cpa_count", "duplicate_query_count", "utm_issue_count")
    )
    if args.strict and has_issues:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
