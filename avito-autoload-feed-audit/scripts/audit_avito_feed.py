#!/usr/bin/env python3
"""Deterministic Avito Autoload feed auditor (XML formatVersion=3, CSV, XLSX)."""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any
from urllib import parse as urllib_parse
from urllib import request as urllib_request
from zipfile import BadZipFile

try:
    import openpyxl  # type: ignore
    from openpyxl.utils.exceptions import InvalidFileException  # type: ignore
except ImportError:  # pragma: no cover - optional dependency
    openpyxl = None
    InvalidFileException = ValueError  # type: ignore


QUANT = Decimal("0.01")
ZERO = Decimal("0.00")
ENCODINGS = ("utf-8-sig", "utf-8", "cp1251", "cp866")

PHONE_RE = re.compile(
    r"(?<!\d)(?:\+7|8)\s*[\(\-]?\s*9\d{2}\s*[\)\-]?\s*\d{3}\s*[\-]?\s*\d{2}\s*[\-]?\s*\d{2}(?!\d)"
    r"|(?<!\d)(?:\+7|8)\s*[\(\-]?\s*\d{3}\s*[\)\-]?\s*\d{3}\s*[\-]?\s*\d{2}\s*[\-]?\s*\d{2}(?!\d)"
)
URL_RE = re.compile(
    r"(?:https?://\S+|www\.[a-zA-Z0-9\-]+\.[a-zA-Z]{2,}\S*|(?<![\w@])(?:t\.me|telegram\.me|wa\.me|vk\.com)/\S+)",
    re.IGNORECASE,
)

COL_ALIASES: dict[str, tuple[str, ...]] = {
    "id": ("id", "код", "артикул", "ad_id", "идентификатор"),
    "category": ("category", "категория"),
    "title": ("title", "заголовок", "название"),
    "description": ("description", "описание"),
    "price": ("price", "цена", "стоимость"),
    "address": ("address", "адрес", "город"),
    "images": ("images", "imageurls", "image_urls", "фото", "изображения", "ссылки на фото"),
    "date_begin": ("datebegin", "date_begin", "дата начала", "начало публикации"),
    "date_end": ("dateend", "date_end", "дата окончания", "окончание публикации"),
}


@dataclass
class AdItem:
    index: int
    ad_id: str
    category: str
    title: str
    description: str
    price_raw: str
    address: str
    images: list[str] = field(default_factory=list)
    date_begin: str = ""
    date_end: str = ""


def parse_feed_date(raw: str) -> date | None:
    text = str(raw or "").strip()
    if not text:
        return None
    head = text[:10]
    for fmt in ("%Y-%m-%d", "%d.%m.%Y", "%Y/%m/%d", "%d/%m/%Y"):
        try:
            return datetime.strptime(head, fmt).date()
        except ValueError:
            continue
    return None


def q2(value: Decimal) -> Decimal:
    return value.quantize(QUANT, rounding=ROUND_HALF_UP)


def csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
        return "'" + text
    return text


def normalize_text(value: str) -> str:
    return re.sub(r"\s+", " ", value.strip().casefold())


def normalize_header(header: Any) -> str:
    return re.sub(r"\s+", " ", str(header or "").strip().casefold())


def parse_price(raw: str) -> Decimal | None:
    text = str(raw or "").strip()
    if not text or text in ("-", "\u2014", "\u2013", "--"):
        return None
    text = re.sub(r"(?:руб\.?|₽|р\.?)", "", text, flags=re.IGNORECASE)
    text = text.replace("\u00a0", "").replace("\u202f", "").replace(" ", "")
    if "," in text and "." in text:
        if text.rfind(",") > text.rfind("."):
            text = text.replace(".", "").replace(",", ".")
        else:
            text = text.replace(",", "")
    elif "," in text:
        text = text.replace(",", ".")
    try:
        return q2(Decimal(text))
    except InvalidOperation:
        return None


def _decode_bytes(raw_bytes: bytes) -> tuple[str, str]:
    for enc in ENCODINGS:
        try:
            return raw_bytes.decode(enc), enc
        except UnicodeDecodeError:
            continue
    raise UnicodeDecodeError("utf-8", raw_bytes, 0, 1, "Не удалось определить кодировку файла")


def _strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def load_xml_feed(path: Path) -> tuple[list[AdItem], dict[str, Any]]:
    raw_text, encoding = _decode_bytes(path.read_bytes())
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", raw_text, flags=re.IGNORECASE):
        raise ValueError("Обнаружены запрещённые конструкции DOCTYPE/ENTITY в XML-фиде")

    root = ET.fromstring(raw_text)
    if _strip_ns(root.tag) != "Ads":
        raise ValueError(f"Ожидался корневой тег <Ads>, получен <{root.tag}>")

    format_version = root.attrib.get("formatVersion", "")
    ads: list[AdItem] = []
    for idx, ad_el in enumerate(root, start=1):
        if _strip_ns(ad_el.tag) != "Ad":
            continue
        fields: dict[str, str] = {}
        images: list[str] = []
        for child in ad_el:
            tag = _strip_ns(child.tag)
            if tag == "Images":
                for img in child:
                    if _strip_ns(img.tag) == "Image":
                        url = (img.attrib.get("url") or (img.text or "")).strip()
                        if url:
                            images.append(url)
            else:
                fields[tag.casefold()] = (child.text or "").strip()

        ads.append(
            AdItem(
                index=idx,
                ad_id=fields.get("id", ""),
                category=fields.get("category", ""),
                title=fields.get("title", ""),
                description=fields.get("description", ""),
                price_raw=fields.get("price", ""),
                address=fields.get("address", ""),
                images=images,
                date_begin=fields.get("datebegin", ""),
                date_end=fields.get("dateend", ""),
            )
        )

    meta = {
        "source_file": str(path),
        "format": "xml",
        "encoding": encoding,
        "format_version": format_version,
    }
    return ads, meta


def _detect_delimiter(lines: list[str]) -> str:
    sample = [ln for ln in lines[:10] if ln.strip()]
    best_delim = ";"
    best_count = -1
    for delim in (";", ",", "\t"):
        cnt = sum(ln.count(delim) for ln in sample)
        if cnt > best_count:
            best_count = cnt
            best_delim = delim
    return best_delim


def load_tabular_feed(path: Path) -> tuple[list[AdItem], dict[str, Any]]:
    suffix = path.suffix.casefold()
    headers: list[str] = []
    raw_records: list[dict[str, Any]] = []
    encoding = "xlsx"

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
            rows_iter = ws.iter_rows(values_only=True)
            header_row = next(rows_iter, None)
            if not header_row:
                raise ValueError("Пустой XLSX-файл")
            headers = [str(h or "").strip() for h in header_row]
            for row in rows_iter:
                if not any(str(c or "").strip() for c in row):
                    continue
                rec = {headers[i]: (row[i] if i < len(row) else "") for i in range(len(headers)) if headers[i]}
                raw_records.append(rec)
        except (BadZipFile, InvalidFileException, KeyError, ET.ParseError, OSError) as exc:
            raise ValueError(f"Ошибка чтения XLSX-файла {path}: {exc}") from exc
        finally:
            wb.close()
    else:
        text, encoding = _decode_bytes(path.read_bytes())
        lines = text.splitlines()
        if not lines:
            raise ValueError("Пустой CSV-файл")
        delim = _detect_delimiter(lines)
        reader = csv.DictReader(lines, delimiter=delim)
        headers = [str(h or "").strip() for h in (reader.fieldnames or [])]
        for row in reader:
            if not any(str(v or "").strip() for v in row.values()):
                continue
            raw_records.append({str(k or "").strip(): v for k, v in row.items() if k})

    norm_to_orig = {normalize_header(h): h for h in headers if h}
    col_map: dict[str, str] = {}
    for canonical, aliases in COL_ALIASES.items():
        for alias in aliases:
            if alias in norm_to_orig:
                col_map[canonical] = norm_to_orig[alias]
                break

    ads: list[AdItem] = []
    for idx, rec in enumerate(raw_records, start=1):
        img_raw = str(rec.get(col_map.get("images", ""), "") or "").strip()
        images = [u.strip() for u in re.split(r"[|,\n]+", img_raw) if u.strip()] if img_raw else []
        ads.append(
            AdItem(
                index=idx,
                ad_id=str(rec.get(col_map.get("id", ""), "") or "").strip(),
                category=str(rec.get(col_map.get("category", ""), "") or "").strip(),
                title=str(rec.get(col_map.get("title", ""), "") or "").strip(),
                description=str(rec.get(col_map.get("description", ""), "") or "").strip(),
                price_raw=str(rec.get(col_map.get("price", ""), "") or "").strip(),
                address=str(rec.get(col_map.get("address", ""), "") or "").strip(),
                images=images,
                date_begin=str(rec.get(col_map.get("date_begin", ""), "") or "").strip(),
                date_end=str(rec.get(col_map.get("date_end", ""), "") or "").strip(),
            )
        )

    meta = {
        "source_file": str(path),
        "format": suffix.lstrip("."),
        "encoding": encoding,
        "format_version": "",
    }
    return ads, meta


def load_feed(path: Path) -> tuple[list[AdItem], dict[str, Any]]:
    if not path.exists():
        raise FileNotFoundError(f"Файл не найден: {path}")
    if path.suffix.casefold() == ".xml":
        return load_xml_feed(path)
    return load_tabular_feed(path)


def audit_ads(
    ads: list[AdItem],
    max_title_len: int = 50,
    reference_date: date | None = None,
) -> dict[str, Any]:
    ref_date = reference_date or date.today()
    id_counts = Counter(ad.ad_id for ad in ads if ad.ad_id)
    title_addr_groups: dict[tuple[str, str], list[str]] = defaultdict(list)
    for ad in ads:
        if ad.title and ad.address:
            key = (normalize_text(ad.title), normalize_text(ad.address))
            title_addr_groups[key].append(ad.ad_id or f"row#{ad.index}")

    duplicate_ids = sorted(ad_id for ad_id, cnt in id_counts.items() if cnt > 1)
    duplicate_title_address_keys = {k for k, ids in title_addr_groups.items() if len(ids) > 1}

    issue_counter: Counter[str] = Counter()
    feed_issues: list[dict[str, str]] = []
    if not ads:
        feed_issues.append({
            "code": "empty_feed_306",
            "detail": "Фид не содержит ни одного объявления (<Ad>): Авито отклонит выгрузку с кодом 306",
        })
        issue_counter["empty_feed_306"] += 1

    results_rows: list[dict[str, Any]] = []
    invalid_ads_count = 0

    for ad in ads:
        issues: list[dict[str, str]] = []

        if not ad.ad_id:
            issues.append({"code": "missing_id", "detail": "Пустой обязательный тег/поле Id"})
        elif ad.ad_id in duplicate_ids:
            issues.append({"code": "duplicate_id", "detail": f"Дублирующийся Id '{ad.ad_id}' ({id_counts[ad.ad_id]} шт.)"})

        if not ad.category:
            issues.append({"code": "missing_category", "detail": "Пустая обязательная категория (Category)"})

        if not ad.title:
            issues.append({"code": "missing_title", "detail": "Пустой заголовок (Title)"})
        elif len(ad.title) > max_title_len:
            issues.append({
                "code": "title_too_long",
                "detail": f"Длина Title {len(ad.title)} символов превышает лимит {max_title_len}",
            })

        if not ad.description:
            issues.append({"code": "missing_description", "detail": "Пустое описание (Description)"})
        else:
            phones = PHONE_RE.findall(ad.description)
            if phones:
                issues.append({
                    "code": "prohibited_phone_in_description",
                    "detail": f"Найден номер телефона в описании: {phones[0]}",
                })
            urls = URL_RE.findall(ad.description)
            if urls:
                issues.append({
                    "code": "prohibited_url_in_description",
                    "detail": f"Найдена внешняя ссылка в описании: {urls[0]}",
                })

        parsed_price = parse_price(ad.price_raw)
        if parsed_price is None or parsed_price <= ZERO:
            issues.append({
                "code": "invalid_price",
                "detail": f"Цена должна быть положительным числом, получено: {ad.price_raw!r}",
            })

        if not ad.images:
            issues.append({"code": "missing_images", "detail": "Отсутствуют изображения (<Images>/<Image>)"})

        if ad.title and ad.address:
            ta_key = (normalize_text(ad.title), normalize_text(ad.address))
            if ta_key in duplicate_title_address_keys:
                issues.append({
                    "code": "duplicate_title_address",
                    "detail": f"Риск спам-дубля Title+Address (совпадает с {', '.join(title_addr_groups[ta_key])})",
                })

        parsed_begin = parse_feed_date(ad.date_begin) if ad.date_begin else None
        parsed_end = parse_feed_date(ad.date_end) if ad.date_end else None
        if ad.date_begin and parsed_begin is None:
            issues.append({
                "code": "invalid_date_begin",
                "detail": f"Некорректный формат DateBegin: {ad.date_begin!r}",
            })
        if ad.date_end:
            if parsed_end is None:
                issues.append({
                    "code": "invalid_date_end",
                    "detail": f"Некорректный формат DateEnd: {ad.date_end!r}",
                })
            elif parsed_end < ref_date:
                issues.append({
                    "code": "expired_date_end_3007",
                    "detail": f"Истёкший DateEnd ({ad.date_end} < {ref_date.isoformat()}): риск ошибки 3007 в Автозагрузке Авито",
                })
        if parsed_begin is not None and parsed_end is not None and parsed_begin > parsed_end:
            issues.append({
                "code": "invalid_date_range",
                "detail": f"DateBegin ({ad.date_begin}) позже DateEnd ({ad.date_end})",
            })

        for iss in issues:
            issue_counter[iss["code"]] += 1

        status = "error" if issues else "ok"
        if issues:
            invalid_ads_count += 1

        results_rows.append({
            "index": ad.index,
            "id": ad.ad_id,
            "category": ad.category,
            "title": ad.title,
            "title_len": len(ad.title),
            "price": f"{parsed_price:.2f}" if parsed_price is not None else "",
            "price_raw": ad.price_raw,
            "address": ad.address,
            "images_count": len(ad.images),
            "status": status,
            "issue_codes": [i["code"] for i in issues],
            "issues": issues,
        })

    total_ads = len(ads)
    valid_ads = total_ads - invalid_ads_count
    return {
        "parameters": {
            "max_title_len": max_title_len,
            "as_of_date": ref_date.isoformat(),
        },
        "summary": {
            "total_ads": total_ads,
            "valid_ads": valid_ads,
            "invalid_ads": invalid_ads_count,
            "feed_issues_count": len(feed_issues),
            "total_issues": sum(issue_counter.values()),
            "duplicate_id_count": len(duplicate_ids),
            "duplicate_title_address_groups": len(duplicate_title_address_keys),
            "issues_by_code": dict(sorted(issue_counter.items())),
        },
        "feed_issues": feed_issues,
        "duplicate_ids": duplicate_ids,
        "duplicate_title_address": [
            {"title": k[0], "address": k[1], "ad_ids": title_addr_groups[k]}
            for k in sorted(duplicate_title_address_keys)
        ],
        "ads": results_rows,
    }


def write_csv(out_path: Path, rows: list[dict[str, Any]]) -> None:
    fieldnames = [
        "index", "id", "category", "title", "title_len", "price",
        "address", "images_count", "status", "issue_codes", "issue_details",
    ]
    with out_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, delimiter=";")
        writer.writeheader()
        for r in rows:
            writer.writerow({
                "index": r["index"],
                "id": csv_safe(r["id"]),
                "category": csv_safe(r["category"]),
                "title": csv_safe(r["title"]),
                "title_len": r["title_len"],
                "price": r["price"],
                "address": csv_safe(r["address"]),
                "images_count": r["images_count"],
                "status": r["status"],
                "issue_codes": csv_safe(",".join(r["issue_codes"])),
                "issue_details": csv_safe(" | ".join(i["detail"] for i in r["issues"])),
            })


def render_markdown(result: dict[str, Any]) -> str:
    s = result["summary"]
    lines = [
        "# Аудит фида Автозагрузки Авито",
        "",
        f"- **Всего объявлений:** `{s['total_ads']}` (дата проверки дат: `{result['parameters'].get('as_of_date', '')}`)",
        f"- **Валидных:** `{s['valid_ads']}` | **С ошибками:** `{s['invalid_ads']}` | **Всего нарушений:** `{s['total_issues']}`",
        f"- **Лимит длины заголовка:** `{result['parameters']['max_title_len']}` символов",
        "",
    ]
    if result.get("feed_issues"):
        lines.append("> **КРИТИЧНАЯ ОШИБКА ФИДА:**")
        for fi in result["feed_issues"]:
            lines.append(f"> - `{fi['code']}`: {fi['detail']}")
        lines.append("")
    lines.extend([
        "## Сводка по типам ошибок",
        "",
    ])
    if s["issues_by_code"]:
        lines.append("| Код нарушения | Количество |")
        lines.append("|---|---:|")
        for code, cnt in s["issues_by_code"].items():
            lines.append(f"| `{code}` | {cnt} |")
    else:
        lines.append("_Нарушений не обнаружено: фид готов к загрузке._")

    bad_ads = [a for a in result["ads"] if a["status"] == "error"]
    lines.extend(["", "## Проблемные объявления", ""])
    if bad_ads:
        lines.append("| # | Id | Заголовок | Цена | Фото | Нарушения |")
        lines.append("|---:|---|---|---:|---:|---|")
        for a in bad_ads:
            details = "; ".join(f"`{i['code']}`: {i['detail']}" for i in a["issues"])
            lines.append(
                f"| {a['index']} | {a['id'] or '-'} | {a['title'] or '-'} | {a['price'] or a['price_raw'] or '-'} | {a['images_count']} | {details} |"
            )
    else:
        lines.append("_Проблемных объявлений нет._")
    lines.append("")
    return "\n".join(lines)


def validate_avito_checker_url(checker_url: str) -> str:
    url = str(checker_url or "").strip()
    parsed = urllib_parse.urlparse(url)
    host = (parsed.hostname or "").rstrip(".").casefold()
    if parsed.scheme.casefold() != "https" or not host or (host != "avito.ru" and not host.endswith(".avito.ru")):
        raise ValueError(
            f"Недопустимый --avito-checker-url {checker_url!r}: требуется https:// и домен avito.ru или *.avito.ru"
        )
    return url


def run_avito_online_check(feed_path: Path, checker_url: str) -> dict[str, Any]:
    validated_url = validate_avito_checker_url(checker_url)
    raw_xml = feed_path.read_bytes()
    req = urllib_request.Request(
        validated_url,
        data=raw_xml,
        headers={"Content-Type": "application/xml; charset=utf-8"},
        method="POST",
    )
    with urllib_request.urlopen(req, timeout=20) as resp:
        body = resp.read().decode("utf-8", errors="replace")
        return {"status_code": resp.status, "response_preview": body[:1000]}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Аудит XML/CSV/XLSX-фидов Автозагрузки Авито до публикации."
    )
    parser.add_argument("--feed", required=True, help="Путь к фиду Авито (.xml, .csv или .xlsx)")
    parser.add_argument("--out-dir", default=".", help="Каталог для сохранения отчётов")
    parser.add_argument("--max-title-len", type=int, default=50, help="Максимальная длина Title (по умолчанию 50)")
    parser.add_argument(
        "--as-of-date",
        default=None,
        help="Дата проверки просроченных DateEnd в формате YYYY-MM-DD (по умолчанию сегодня)",
    )
    parser.add_argument(
        "--avito-xml-check",
        action="store_true",
        help="Опционально отправить XML вторым шагом в публичный чекер схемы Авито (требует сеть)",
    )
    parser.add_argument(
        "--avito-checker-url",
        default="https://www.avito.ru/autoload/xml_checker",
        help="URL публичного XML-чекера Авито для флага --avito-xml-check",
    )
    parser.add_argument("--strict", action="store_true", help="Вернуть код 2, если найдены нарушения")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code in (0, None) else 1
    try:
        if args.avito_xml_check:
            validate_avito_checker_url(args.avito_checker_url)
        ref_date = parse_feed_date(args.as_of_date) if args.as_of_date else date.today()
        if args.as_of_date and ref_date is None:
            raise ValueError(f"Некорректный формат --as-of-date: {args.as_of_date!r} (ожидается YYYY-MM-DD)")
        feed_path = Path(args.feed)
        ads, meta = load_feed(feed_path)
        result = audit_ads(ads, max_title_len=args.max_title_len, reference_date=ref_date)
        result["meta"] = meta
        if args.avito_xml_check and feed_path.suffix.casefold() == ".xml":
            try:
                result["online_check"] = run_avito_online_check(feed_path, args.avito_checker_url)
            except Exception as exc:
                result["online_check"] = {"error": str(exc)}

        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "avito_feed_audit.json").write_text(
            json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        (out_dir / "avito_feed_audit.md").write_text(render_markdown(result), encoding="utf-8")
        write_csv(out_dir / "avito_feed_audit.csv", result["ads"])
    except Exception as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1

    if args.strict and result["summary"]["total_issues"] > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
