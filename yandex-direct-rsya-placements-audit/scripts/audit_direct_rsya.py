#!/usr/bin/env python3
"""Deterministic audit of Yandex Direct RSYA placements (CSV/TSV/XLSX) using Decimal."""
from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any

ZERO = Decimal("0")
TWO_PLACES = Decimal("0.01")
HUNDRED = Decimal("100")
BOUNCE_THRESHOLD_PCT = Decimal("80")

ENCODINGS = ("utf-8-sig", "utf-8", "cp1251")
DELIMITERS = (";", "\t", ",")

YANDEX_OWNED_BASE_DOMAINS = (
    "yandex.ru",
    "yandex.by",
    "yandex.kz",
    "ya.ru",
    "auto.ru",
    "kinopoisk.ru",
)
YANDEX_OWNED_DOMAINS = frozenset(
    {
        "yandex.ru",
        "yandex.by",
        "yandex.kz",
        "ya.ru",
        "auto.ru",
        "kinopoisk.ru",
        "mail.yandex.ru",
        "maps.yandex.ru",
        "music.yandex.ru",
        "weather.yandex.ru",
    }
)

APP_BUNDLE_PREFIXES = ("com.", "ru.", "org.", "io.", "net.", "games.", "app.", "me.")
IOS_APP_ID_RE = re.compile(r"^id\d{6,}$")
DSP_PREFIXES = ("dsp.", "dsp-")
SEARCH_PLACEMENT_MARKERS = frozenset({"яндекс", "поисковая площадка", "yandex", "search"})
MISCLICK_KEYWORDS = (
    "game",
    "puzzle",
    "vpn",
    "flashlight",
    "cleaner",
    "unityads",
    "tapjoy",
    "mintegral",
    "ironsource",
    "appnext",
)

COLUMN_ALIASES: dict[str, tuple[str, ...]] = {
    "placement": (
        "площадка",
        "название площадки",
        "домен",
        "сайт",
        "placement",
        "domain",
        "site",
        "place",
    ),
    "campaign": (
        "кампания",
        "название кампании",
        "campaign",
        "campaign name",
    ),
    "impressions": (
        "показы",
        "impressions",
        "shows",
    ),
    "clicks": (
        "клики",
        "clicks",
    ),
    "ctr": (
        "ctr",
        "ctr (%)",
        "ctr, %",
        "кликабельность",
    ),
    "spend": (
        "расход",
        "расход (руб.)",
        "расход, руб.",
        "расход всего",
        "расход всего (руб.)",
        "сумма расхода",
        "spend",
        "cost",
    ),
    "conversions": (
        "конверсии",
        "целевые визиты",
        "достижения целей",
        "conversions",
        "leads",
        "заявки",
    ),
    "bounce_rate": (
        "отказы",
        "отказы (%)",
        "отказы, %",
        "процент отказов",
        "bounce rate",
        "bounce_rate",
        "bounces",
    ),
    "cpa": (
        "цена цели",
        "цена конверсии",
        "цена цели (руб.)",
        "цена цели, руб.",
        "cpa",
        "cost per conversion",
    ),
    "placement_type": (
        "тип площадки",
        "вид площадки",
        "placement type",
    ),
}

GOAL_SUBHEADER_MARKERS = (
    "конверсии",
    "конверсия",
    "цена цели",
    "цена конверсии",
    "conversions",
    "conversion rate",
    "cpa",
)

SUMMARY_ROW_MARKERS = ("итого", "всего", "total", "summary")
DASH_ZERO_VALUES = frozenset({"", "-", "\u2013", "\u2014", "н/д", "n/a", "na", "null", "none"})


def q2(value: Decimal) -> Decimal:
    return value.quantize(TWO_PLACES, rounding=ROUND_HALF_UP)


def csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{text}"
    return text


def normalize_header(text: Any) -> str:
    cleaned = "" if text is None else str(text)
    cleaned = cleaned.replace("\ufeff", "").strip().lower()
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned


def parse_decimal(raw: Any) -> Decimal:
    if raw is None:
        return ZERO
    if isinstance(raw, Decimal):
        return raw
    if isinstance(raw, (int, float)):
        return Decimal(str(raw))
    text = str(raw).strip()
    if text.lower() in DASH_ZERO_VALUES:
        return ZERO
    cleaned = text.replace("\u00a0", "").replace("\u202f", "").replace(" ", "")
    cleaned = cleaned.replace("%", "").replace("₽", "")
    cleaned = re.sub(r"(?i)(руб\.?|rub|rur)", "", cleaned)
    if not cleaned or cleaned in ("-", "\u2013", "\u2014"):
        return ZERO
    if "," in cleaned and "." in cleaned:
        if cleaned.rfind(",") > cleaned.rfind("."):
            cleaned = cleaned.replace(".", "").replace(",", ".")
        else:
            cleaned = cleaned.replace(",", "")
    elif "," in cleaned:
        cleaned = cleaned.replace(",", ".")
    try:
        return Decimal(cleaned)
    except InvalidOperation as exc:
        raise ValueError(f"Cannot parse numeric value: {raw!r}") from exc


def normalize_placement(raw: str) -> str:
    text = raw.strip().lower()
    text = re.sub(r"^https?://", "", text)
    text = text.split("/", 1)[0]
    if text.startswith("www."):
        text = text[4:]
    return text.strip()


def is_external_dsp(placement: str) -> bool:
    return placement.startswith(DSP_PREFIXES)


def is_yandex_owned(placement: str) -> bool:
    if is_external_dsp(placement):
        return False
    for base in YANDEX_OWNED_BASE_DOMAINS:
        if placement == base or placement.endswith("." + base):
            return True
    return False


def is_misclick_risk_source(placement: str) -> bool:
    if is_yandex_owned(placement):
        return False
    if is_external_dsp(placement):
        return True
    if IOS_APP_ID_RE.match(placement):
        return True
    if placement.startswith(APP_BUNDLE_PREFIXES):
        return True
    return any(keyword in placement for keyword in MISCLICK_KEYWORDS)


def _is_conversion_rate_header(cell: str) -> bool:
    return (
        "%" in cell
        or "conversion rate" in cell
        or cell in {"cr", "cr (%)", "cr, %", "конверсия", "конверсия (%)", "конверсия, %"}
        or "коэффициент" in cell
        or "цена" in cell
        or "стоимост" in cell
        or "cost per" in cell
    )


def _is_placement_type_header(cell: str) -> bool:
    return any(tok in cell for tok in ("тип площадк", "вид площадк", "категория площадк", "placement type"))


def _classify_header_part(part: str) -> str | None:
    """Return canonical field name if a single header part is an exact known metric/column alias."""
    if not part:
        return None
    if _is_conversion_rate_header(part):
        for alias in COLUMN_ALIASES["cpa"]:
            if part == alias:
                return "cpa"
        return "__rate_or_price__"
    for field_name, aliases in COLUMN_ALIASES.items():
        if part in aliases:
            return field_name
    return None


def _select_metric_part(cell: str) -> str:
    """For a 2-row merged header 'row1 | row2', return whichever part carries the metric."""
    if "|" not in cell:
        return cell
    parts = [p.strip() for p in cell.split("|") if p.strip()]
    if not parts:
        return ""
    if len(parts) == 1:
        return parts[0]
    row1_part, row2_part = parts[0], parts[-1]
    c1 = _classify_header_part(row1_part)
    c2 = _classify_header_part(row2_part)
    # Direct Report Wizard: Row 1 = metric ('Конверсии', 'Цена цели', 'Конверсия (%)'), Row 2 = goal name
    if c1 is not None and c2 is None:
        return row1_part
    # Goal-first export: Row 1 = goal name ('Цель: Заявка'), Row 2 = metric ('Конверсии', 'Цена цели')
    if c2 is not None and c1 is None:
        return row2_part
    # Both matched an alias (e.g. Row 1 = 'Цена цели' or 'Конверсия (%)', Row 2 = goal named 'Заявки')
    if c1 is not None and c2 is not None:
        if c1 in ("__rate_or_price__", "cpa"):
            return row1_part
        if c2 in ("__rate_or_price__", "cpa"):
            return row2_part
        if row1_part in {"конверсии", "conversions", "целевые визиты", "достижения целей"}:
            return row1_part
        return row2_part
    # Neither matched exact alias: prefer whichever part contains a metric keyword
    for candidate in (row1_part, row2_part):
        if any(m in candidate for m in GOAL_SUBHEADER_MARKERS):
            return candidate
    return row2_part


def match_column_map(header_row: list[str]) -> dict[str, int]:
    mapping: dict[str, int] = {}
    normalized = [normalize_header(cell) for cell in header_row]
    conv_cols: list[int] = []

    # Pass 1: exact alias matches across both single-row and 2-row merged headers
    for idx, cell in enumerate(normalized):
        if not cell:
            continue
        metric_cell = _select_metric_part(cell)
        for field_name, aliases in COLUMN_ALIASES.items():
            if field_name == "conversions":
                if (cell in aliases or metric_cell in aliases) and not _is_conversion_rate_header(metric_cell):
                    conv_cols.append(idx)
                    if "conversions" not in mapping:
                        mapping["conversions"] = idx
                continue
            if field_name in mapping:
                continue
            if cell in aliases or metric_cell in aliases:
                mapping[field_name] = idx
                break

    # Pass 2: safe fallback substring matching
    for idx, cell in enumerate(normalized):
        if not cell:
            continue
        metric_cell = _select_metric_part(cell)
        if "spend" not in mapping and (
            ("расход" in metric_cell or metric_cell.startswith("spend") or metric_cell.startswith("cost"))
            and "cost per" not in metric_cell
            and "цена" not in metric_cell
        ):
            mapping["spend"] = idx
        if "placement" not in mapping and (
            ("площадк" in metric_cell or "placement" in metric_cell)
            and not _is_placement_type_header(metric_cell)
        ):
            mapping["placement"] = idx
        if (
            idx not in conv_cols
            and ("конверсии" in metric_cell or "conversions" in metric_cell)
            and not _is_conversion_rate_header(metric_cell)
        ):
            conv_cols.append(idx)
            if "conversions" not in mapping:
                mapping["conversions"] = idx
        if "bounce_rate" not in mapping and ("отказ" in metric_cell or "bounce" in metric_cell):
            mapping["bounce_rate"] = idx
        if "ctr" not in mapping and (
            metric_cell == "ctr"
            or metric_cell.startswith("ctr ")
            or metric_cell.startswith("ctr(")
            or metric_cell.startswith("ctr,")
        ):
            mapping["ctr"] = idx

    # Record extra conversion columns for multi-goal exports
    for extra_i, col_idx in enumerate(conv_cols[1:], start=1):
        mapping[f"conversions__{extra_i}"] = col_idx

    return mapping


def is_summary_row(row: list[str], placement_idx: int) -> bool:
    candidates = []
    if row:
        candidates.append(normalize_header(row[0]))
    if placement_idx < len(row):
        candidates.append(normalize_header(row[placement_idx]))
    for val in candidates:
        if not val:
            continue
        if val in SUMMARY_ROW_MARKERS or any(val.startswith(m + " ") or val.startswith(m + ":") for m in SUMMARY_ROW_MARKERS):
            return True
    return False


def _read_delimited_rows(path: Path) -> tuple[list[list[str]], str, str]:
    raw_bytes = path.read_bytes()
    encodings = ("utf-8-sig", "cp1251") if raw_bytes.startswith(b"\xef\xbb\xbf") else ("utf-8", "cp1251")
    last_error: Exception | None = None
    for enc in encodings:
        try:
            text = raw_bytes.decode(enc)
        except UnicodeDecodeError as exc:
            last_error = exc
            continue

        best_delim = ";"
        best_score = (-1, -1)
        best_rows: list[list[str]] = []

        for delim in DELIMITERS:
            parsed = list(csv.reader(io.StringIO(text), delimiter=delim))
            header_hits = 0
            max_cols = 0
            for row in parsed[:40]:
                if len(row) > max_cols:
                    max_cols = len(row)
                cmap = match_column_map(row)
                if "placement" in cmap and "spend" in cmap:
                    header_hits = max(header_hits, len(cmap))
            score = (header_hits, max_cols)
            if score > best_score:
                best_score = score
                best_delim = delim
                best_rows = parsed

        if best_score[0] >= 2:
            return best_rows, enc, best_delim

        if enc == encodings[-1]:
            return best_rows, enc, best_delim

    raise ValueError(f"Failed to decode input file {path}: {last_error}")


def _xlsx_col_to_index(cell_ref: str) -> int:
    col_str = "".join(ch for ch in cell_ref if ch.isalpha()).upper()
    if not col_str:
        return 0
    idx = 0
    for ch in col_str:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx - 1


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def _extract_xlsx_text(elem: ET.Element) -> str:
    """Extract visible text from <si>/<is> element, skipping <rPh> phonetic subtrees."""
    parts: list[str] = []

    def _walk(node: ET.Element) -> None:
        tag = _strip_ns(node.tag)
        if tag == "rPh":
            return
        if tag == "t" and node.text is not None:
            parts.append(node.text)
            return
        for child in node:
            _walk(child)

    _walk(elem)
    return "".join(parts)


def _read_xlsx_shared_strings(zf: zipfile.ZipFile) -> list[str]:
    if "xl/sharedStrings.xml" not in zf.namelist():
        return []
    root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
    strings: list[str] = []
    for si in root:
        if _strip_ns(si.tag) != "si":
            continue
        strings.append(_extract_xlsx_text(si))
    return strings


def _resolve_xlsx_sheet_paths(zf: zipfile.ZipFile) -> list[str]:
    namelist = set(zf.namelist())
    rel_map: dict[str, str] = {}
    if "xl/_rels/workbook.xml.rels" in namelist:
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

    paths: list[str] = []
    if "xl/workbook.xml" in namelist:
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
            if target and target in namelist:
                paths.append(target)

    if not paths:
        paths = sorted(n for n in namelist if re.fullmatch(r"xl/worksheets/sheet\d+\.xml", n))
    return paths


def _parse_xlsx_sheet_rows(zf: zipfile.ZipFile, member: str, shared_strings: list[str]) -> list[list[str]]:
    root = ET.fromstring(zf.read(member))
    rows: list[list[str]] = []
    for row_elem in root.iter():
        if _strip_ns(row_elem.tag) != "row":
            continue
        cells: dict[int, str] = {}
        next_idx = 0
        for c_elem in row_elem:
            if _strip_ns(c_elem.tag) != "c":
                continue
            ref = c_elem.attrib.get("r", "")
            col_idx = _xlsx_col_to_index(ref) if ref else next_idx
            next_idx = col_idx + 1
            cell_type = c_elem.attrib.get("t", "")
            val = ""
            if cell_type == "s":
                v_elem = next((ch for ch in c_elem if _strip_ns(ch.tag) == "v"), None)
                if v_elem is not None and v_elem.text is not None:
                    try:
                        val = shared_strings[int(v_elem.text.strip())]
                    except (ValueError, IndexError):
                        val = ""
            elif cell_type == "inlineStr":
                val = _extract_xlsx_text(c_elem)
            elif cell_type == "b":
                v_elem = next((ch for ch in c_elem if _strip_ns(ch.tag) == "v"), None)
                val = "TRUE" if (v_elem is not None and v_elem.text == "1") else "FALSE"
            else:
                v_elem = next((ch for ch in c_elem if _strip_ns(ch.tag) == "v"), None)
                if v_elem is not None and v_elem.text is not None:
                    val = v_elem.text
            cells[col_idx] = val

        if not cells:
            rows.append([])
            continue
        max_col = max(cells.keys())
        rows.append([cells.get(i, "") for i in range(max_col + 1)])
    return rows


def _read_xlsx_rows(path: Path) -> tuple[list[list[str]], str, str]:
    try:
        with zipfile.ZipFile(path, "r") as zf:
            shared_strings = _read_xlsx_shared_strings(zf)
            sheet_paths = _resolve_xlsx_sheet_paths(zf)
            if not sheet_paths:
                raise ValueError(f"No worksheets found in XLSX file: {path}")

            best_rows: list[list[str]] = []
            for member in sheet_paths:
                sheet_rows = _parse_xlsx_sheet_rows(zf, member, shared_strings)
                if not best_rows and sheet_rows:
                    best_rows = sheet_rows
                for row in sheet_rows[:40]:
                    cmap = match_column_map(row)
                    if "placement" in cmap and "spend" in cmap:
                        return sheet_rows, "xlsx", "xlsx"
            return best_rows, "xlsx", "xlsx"
    except (zipfile.BadZipFile, ET.ParseError, KeyError) as exc:
        raise ValueError(f"Invalid or corrupted XLSX file '{path}': {exc}") from exc


def _is_numeric_like(cell: str) -> bool:
    stripped = cell.strip()
    if not stripped:
        return False
    if stripped.lower() in DASH_ZERO_VALUES:
        return True
    try:
        parse_decimal(stripped)
        return True
    except ValueError:
        return False


def _is_goal_subheader_row(
    row: list[str],
    primary_map: dict[str, int],
    top_row: list[str] | None = None,
) -> bool:
    """Detect Row 2 of a 2-row merged Metrika goal header (both Goal->Metric and Metric->Goal)."""
    if not row or not any(cell.strip() for cell in row):
        return False
    p_idx = primary_map.get("placement", -1)
    s_idx = primary_map.get("spend", -1)
    if p_idx >= 0 and p_idx < len(row) and row[p_idx].strip():
        return False
    if s_idx >= 0 and s_idx < len(row) and row[s_idx].strip():
        return False
    if is_summary_row(row, p_idx if p_idx >= 0 else 0):
        return False

    # Orientation A: Row 1 has goal names, Row 2 has metric names ('Конверсия (%)', 'Цена цели', 'Конверсии')
    hits = 0
    for cell in row:
        norm = normalize_header(cell)
        if not norm:
            continue
        if any(marker in norm for marker in GOAL_SUBHEADER_MARKERS):
            hits += 1
    if hits >= 1:
        return True

    # Orientation B (Direct Report Wizard): Row 1 has metric names ('Конверсия (%)', 'Цена цели', 'Конверсии'),
    # Row 2 has goal names ('Отправка формы', 'Звонок', 'CPA-заявка')
    if top_row:
        top_has_goal_metrics = any(
            any(marker in normalize_header(cell) for marker in GOAL_SUBHEADER_MARKERS)
            for cell in top_row
        )
        if top_has_goal_metrics:
            non_empty_text = [
                cell.strip()
                for cell in row
                if cell.strip() and not _is_numeric_like(cell)
            ]
            if non_empty_text:
                return True

    return False


def _merge_two_row_headers(top_row: list[str], sub_row: list[str]) -> list[str]:
    """Reconstruct combined headers from 2-row merged Metrika goal headers."""
    width = max(len(top_row), len(sub_row))
    merged: list[str] = []
    last_top = ""
    for i in range(width):
        t_val = top_row[i].strip() if i < len(top_row) else ""
        s_val = sub_row[i].strip() if i < len(sub_row) else ""
        if t_val:
            last_top = t_val
        if s_val:
            prefix = t_val or last_top
            merged.append(f"{prefix} | {s_val}" if prefix else s_val)
        else:
            merged.append(t_val)
    return merged


def load_rows(path: Path) -> tuple[list[list[str]], dict[str, int], str, str]:
    if not path.exists():
        raise FileNotFoundError(f"Input file not found: {path}")
    suffix = path.suffix.lower()
    if suffix == ".xlsx":
        all_rows, encoding, delimiter = _read_xlsx_rows(path)
    else:
        all_rows, encoding, delimiter = _read_delimited_rows(path)

    header_idx: int | None = None
    col_map: dict[str, int] = {}
    header_span = 1
    for idx, row in enumerate(all_rows):
        if not any(cell.strip() for cell in row):
            continue
        candidate = match_column_map(row)
        if "placement" in candidate and "spend" in candidate:
            header_idx = idx
            col_map = candidate
            if idx + 1 < len(all_rows) and _is_goal_subheader_row(all_rows[idx + 1], candidate, top_row=row):
                merged_header = _merge_two_row_headers(row, all_rows[idx + 1])
                col_map = match_column_map(merged_header)
                header_span = 2
            break

    if header_idx is None:
        raise ValueError(
            "Could not locate required columns ('Площадка'/'Placement' and 'Расход'/'Spend') in report."
        )

    data_rows = all_rows[header_idx + header_span :]
    return data_rows, col_map, encoding, delimiter


@dataclass
class PlacementMetrics:
    placement: str
    campaigns: set[str] = field(default_factory=set)
    impressions: Decimal = ZERO
    clicks: Decimal = ZERO
    spend: Decimal = ZERO
    conversions: Decimal = ZERO
    _ctr_samples: list[Decimal] = field(default_factory=list)
    _bounce_weighted_sum: Decimal = ZERO
    _bounce_weight: Decimal = ZERO
    _bounce_samples: list[Decimal] = field(default_factory=list)
    rows_count: int = 0

    @property
    def ctr_pct(self) -> Decimal:
        if self.impressions > ZERO:
            return q2((self.clicks * HUNDRED) / self.impressions)
        if self._ctr_samples:
            total = sum(self._ctr_samples, ZERO)
            return q2(total / Decimal(len(self._ctr_samples)))
        return ZERO

    @property
    def bounce_rate_pct(self) -> Decimal:
        if self._bounce_weight > ZERO:
            return q2(self._bounce_weighted_sum / self._bounce_weight)
        if self._bounce_samples:
            total = sum(self._bounce_samples, ZERO)
            return q2(total / Decimal(len(self._bounce_samples)))
        return ZERO

    @property
    def cpa(self) -> Decimal | None:
        if self.conversions > ZERO:
            return q2(self.spend / self.conversions)
        return None


@dataclass
class Finding:
    rule_id: str
    severity: str
    placement: str
    blockable: bool
    spend: Decimal
    conversions: Decimal
    clicks: Decimal
    impressions: Decimal
    ctr_pct: Decimal
    bounce_rate_pct: Decimal
    cpa: Decimal | None
    wasted_spend: Decimal
    over_2x_target_cpa: bool
    campaigns: list[str]
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "placement": self.placement,
            "blockable": self.blockable,
            "spend": str(q2(self.spend)),
            "conversions": str(self.conversions),
            "clicks": str(self.clicks),
            "impressions": str(self.impressions),
            "ctr_pct": str(q2(self.ctr_pct)),
            "bounce_rate_pct": str(q2(self.bounce_rate_pct)),
            "cpa": None if self.cpa is None else str(q2(self.cpa)),
            "wasted_spend": str(q2(self.wasted_spend)),
            "over_2x_target_cpa": self.over_2x_target_cpa,
            "campaigns": self.campaigns,
            "reason": self.reason,
        }


@dataclass
class BlocklistEntry:
    placement: str
    wasted_spend: Decimal
    spend: Decimal
    conversions: Decimal
    cpa: Decimal | None
    ctr_pct: Decimal
    bounce_rate_pct: Decimal
    rules: list[str]
    severity: str
    over_2x_target_cpa: bool
    campaigns: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "placement": self.placement,
            "wasted_spend": str(q2(self.wasted_spend)),
            "spend": str(q2(self.spend)),
            "conversions": str(self.conversions),
            "cpa": None if self.cpa is None else str(q2(self.cpa)),
            "ctr_pct": str(q2(self.ctr_pct)),
            "bounce_rate_pct": str(q2(self.bounce_rate_pct)),
            "rules": self.rules,
            "severity": self.severity,
            "over_2x_target_cpa": self.over_2x_target_cpa,
            "campaigns": self.campaigns,
        }


def aggregate_placements(data_rows: list[list[str]], col_map: dict[str, int]) -> tuple[dict[str, PlacementMetrics], int]:
    placements: dict[str, PlacementMetrics] = {}
    skipped_summary_rows = 0
    placement_idx = col_map["placement"]
    spend_idx = col_map["spend"]
    conv_indices = [col_map["conversions"]] if "conversions" in col_map else []
    for k, v in sorted(col_map.items()):
        if k.startswith("conversions__"):
            conv_indices.append(v)

    for row in data_rows:
        if not any(cell.strip() for cell in row):
            continue
        if is_summary_row(row, placement_idx):
            skipped_summary_rows += 1
            continue
        if placement_idx >= len(row):
            continue
        raw_placement = row[placement_idx].strip()
        if not raw_placement:
            continue

        norm_name = normalize_placement(raw_placement)
        if not norm_name:
            continue

        # Skip Search rows ('Яндекс', 'Поисковая площадка', or placement_type == Поиск/Search)
        if norm_name in SEARCH_PLACEMENT_MARKERS:
            continue
        if "placement_type" in col_map and col_map["placement_type"] < len(row):
            ptype = normalize_header(row[col_map["placement_type"]])
            if ptype in {"поиск", "поисковая площадка", "search"}:
                continue

        spend_val = parse_decimal(row[spend_idx]) if spend_idx < len(row) else ZERO
        impr_val = parse_decimal(row[col_map["impressions"]]) if "impressions" in col_map and col_map["impressions"] < len(row) else ZERO
        clicks_val = parse_decimal(row[col_map["clicks"]]) if "clicks" in col_map and col_map["clicks"] < len(row) else ZERO
        conv_val = ZERO
        for c_idx in conv_indices:
            if c_idx < len(row):
                conv_val += parse_decimal(row[c_idx])

        metrics = placements.get(norm_name)
        if metrics is None:
            metrics = PlacementMetrics(placement=norm_name)
            placements[norm_name] = metrics

        metrics.rows_count += 1
        metrics.impressions += impr_val
        metrics.clicks += clicks_val
        metrics.spend += spend_val
        metrics.conversions += conv_val

        if "campaign" in col_map and col_map["campaign"] < len(row):
            camp = row[col_map["campaign"]].strip()
            if camp:
                metrics.campaigns.add(camp)

        if "ctr" in col_map and col_map["ctr"] < len(row):
            raw_ctr = row[col_map["ctr"]].strip()
            if raw_ctr and raw_ctr.lower() not in DASH_ZERO_VALUES:
                metrics._ctr_samples.append(parse_decimal(raw_ctr))

        if "bounce_rate" in col_map and col_map["bounce_rate"] < len(row):
            raw_bounce = row[col_map["bounce_rate"]].strip()
            if raw_bounce and raw_bounce.lower() not in DASH_ZERO_VALUES:
                b_val = parse_decimal(raw_bounce)
                metrics._bounce_samples.append(b_val)
                if clicks_val > ZERO:
                    metrics._bounce_weighted_sum += b_val * clicks_val
                    metrics._bounce_weight += clicks_val

    return placements, skipped_summary_rows


def audit_placements(
    placements: dict[str, PlacementMetrics],
    target_cpa: Decimal,
    min_spend_zero_conv: Decimal,
    misclick_ctr_pct: Decimal,
    slot_limit: int,
    has_conversions_column: bool = True,
) -> dict[str, Any]:
    findings: list[Finding] = []
    yandex_owned: list[Finding] = []
    blocklist_candidates: list[BlocklistEntry] = []

    total_spend = ZERO
    total_clicks = ZERO
    total_impressions = ZERO
    total_conversions = ZERO
    yandex_owned_spend = ZERO

    for name in sorted(placements.keys()):
        m = placements[name]
        total_spend += m.spend
        total_clicks += m.clicks
        total_impressions += m.impressions
        total_conversions += m.conversions

        campaigns_sorted = sorted(m.campaigns)
        cpa = m.cpa
        ctr = m.ctr_pct
        bounce = m.bounce_rate_pct

        if is_yandex_owned(name):
            yandex_owned_spend += m.spend
            over_2x = cpa is not None and cpa > (target_cpa * Decimal("2"))
            if m.conversions == ZERO:
                owned_waste = q2(m.spend)
                reason = (
                    f"Собственная неотключаемая площадка Яндекса: расход {q2(m.spend)}, "
                    f"0 конверсий. Исключена из блок-листа, чтобы не тратить слоты лимита Директа."
                )
            elif cpa is not None and cpa > target_cpa:
                owned_waste = q2(max(ZERO, m.spend - m.conversions * target_cpa))
                reason = (
                    f"Собственная неотключаемая площадка Яндекса: CPA {cpa} выше целевого {q2(target_cpa)}. "
                    f"Исключена из блок-листа; оптимизируйте ставки, креативы и таргетинги."
                )
            else:
                owned_waste = ZERO
                reason = (
                    "Собственная неотключаемая площадка Яндекса: исключена из списка запрета показов."
                )
            owned_finding = Finding(
                rule_id="RSYA004",
                severity="medium",
                placement=name,
                blockable=False,
                spend=q2(m.spend),
                conversions=m.conversions,
                clicks=m.clicks,
                impressions=m.impressions,
                ctr_pct=ctr,
                bounce_rate_pct=bounce,
                cpa=cpa,
                wasted_spend=owned_waste,
                over_2x_target_cpa=over_2x,
                campaigns=campaigns_sorted,
                reason=reason,
            )
            findings.append(owned_finding)
            yandex_owned.append(owned_finding)
            continue

        triggered_rules: list[str] = []
        highest_severity = "medium"
        over_2x_flag = False

        # RSYA001 (critical): spend >= min_spend_zero_conv and 0 conversions
        if has_conversions_column and m.conversions == ZERO and m.spend >= min_spend_zero_conv:
            triggered_rules.append("RSYA001")
            highest_severity = "critical"
            findings.append(
                Finding(
                    rule_id="RSYA001",
                    severity="critical",
                    placement=name,
                    blockable=True,
                    spend=q2(m.spend),
                    conversions=m.conversions,
                    clicks=m.clicks,
                    impressions=m.impressions,
                    ctr_pct=ctr,
                    bounce_rate_pct=bounce,
                    cpa=None,
                    wasted_spend=q2(m.spend),
                    over_2x_target_cpa=False,
                    campaigns=campaigns_sorted,
                    reason=(
                        f"Слив бюджета без конверсий: расход {q2(m.spend)} >= порога {q2(min_spend_zero_conv)}, "
                        f"конверсий 0."
                    ),
                )
            )

        # RSYA002 (high): mobile apps / games / external DSP with misclick signals
        misclick_signal = ctr >= misclick_ctr_pct or bounce >= BOUNCE_THRESHOLD_PCT
        bad_outcome = m.conversions == ZERO or (cpa is not None and cpa > target_cpa)
        if is_misclick_risk_source(name) and misclick_signal and bad_outcome:
            triggered_rules.append("RSYA002")
            if highest_severity != "critical":
                highest_severity = "high"
            waste_r2 = (
                q2(m.spend)
                if m.conversions == ZERO
                else q2(max(ZERO, m.spend - m.conversions * target_cpa))
            )
            over_2x_r2 = cpa is not None and cpa > (target_cpa * Decimal("2"))
            if over_2x_r2:
                over_2x_flag = True
            signals = []
            if ctr >= misclick_ctr_pct:
                signals.append(f"CTR {ctr}% >= {q2(misclick_ctr_pct)}%")
            if bounce >= BOUNCE_THRESHOLD_PCT:
                signals.append(f"отказы {bounce}% >= 80.00%")
            outcome_txt = "0 конверсий" if m.conversions == ZERO else f"CPA {cpa} > {q2(target_cpa)}"
            findings.append(
                Finding(
                    rule_id="RSYA002",
                    severity="high",
                    placement=name,
                    blockable=True,
                    spend=q2(m.spend),
                    conversions=m.conversions,
                    clicks=m.clicks,
                    impressions=m.impressions,
                    ctr_pct=ctr,
                    bounce_rate_pct=bounce,
                    cpa=cpa,
                    wasted_spend=waste_r2,
                    over_2x_target_cpa=over_2x_r2,
                    campaigns=campaigns_sorted,
                    reason=(
                        f"Приложение/игра/внешняя DSP с признаками мискликов "
                        f"({', '.join(signals)}; {outcome_txt})."
                    ),
                )
            )

        # RSYA003 (high): conversions > 0 and CPA > target_cpa (flag > 2x)
        if m.conversions > ZERO and cpa is not None and cpa > target_cpa:
            triggered_rules.append("RSYA003")
            if highest_severity != "critical":
                highest_severity = "high"
            over_2x_r3 = cpa > (target_cpa * Decimal("2"))
            if over_2x_r3:
                over_2x_flag = True
            excess_spend = q2(max(ZERO, m.spend - m.conversions * target_cpa))
            mult_tag = " [>2x TARGET CPA]" if over_2x_r3 else ""
            findings.append(
                Finding(
                    rule_id="RSYA003",
                    severity="high",
                    placement=name,
                    blockable=True,
                    spend=q2(m.spend),
                    conversions=m.conversions,
                    clicks=m.clicks,
                    impressions=m.impressions,
                    ctr_pct=ctr,
                    bounce_rate_pct=bounce,
                    cpa=cpa,
                    wasted_spend=excess_spend,
                    over_2x_target_cpa=over_2x_r3,
                    campaigns=campaigns_sorted,
                    reason=(
                        f"Дорогой CPA {cpa} выше целевого {q2(target_cpa)}{mult_tag}: "
                        f"переплата {excess_spend} при {m.conversions} конв."
                    ),
                )
            )

        if triggered_rules:
            dedup_waste = (
                q2(m.spend)
                if m.conversions == ZERO
                else q2(max(ZERO, m.spend - m.conversions * target_cpa))
            )
            blocklist_candidates.append(
                BlocklistEntry(
                    placement=name,
                    wasted_spend=dedup_waste,
                    spend=q2(m.spend),
                    conversions=m.conversions,
                    cpa=cpa,
                    ctr_pct=ctr,
                    bounce_rate_pct=bounce,
                    rules=triggered_rules,
                    severity=highest_severity,
                    over_2x_target_cpa=over_2x_flag,
                    campaigns=campaigns_sorted,
                )
            )

    blocklist_candidates.sort(key=lambda x: (-x.wasted_spend, -x.spend, x.placement))
    top_blocklist = blocklist_candidates[:slot_limit]
    tail_over_limit = blocklist_candidates[slot_limit:]

    top_saved = q2(sum((e.wasted_spend for e in top_blocklist), ZERO))
    tail_waste = q2(sum((e.wasted_spend for e in tail_over_limit), ZERO))
    total_blockable_waste = q2(top_saved + tail_waste)

    avg_cpa = q2(total_spend / total_conversions) if total_conversions > ZERO else None
    waste_share_pct = q2((total_blockable_waste * HUNDRED) / total_spend) if total_spend > ZERO else ZERO

    counts_by_rule = {
        "RSYA001": sum(1 for f in findings if f.rule_id == "RSYA001"),
        "RSYA002": sum(1 for f in findings if f.rule_id == "RSYA002"),
        "RSYA003": sum(1 for f in findings if f.rule_id == "RSYA003"),
        "RSYA004": sum(1 for f in findings if f.rule_id == "RSYA004"),
    }
    counts_by_severity = {
        "critical": sum(1 for f in findings if f.severity == "critical"),
        "high": sum(1 for f in findings if f.severity == "high"),
        "medium": sum(1 for f in findings if f.severity == "medium"),
    }

    findings.sort(
        key=lambda f: (
            {"critical": 0, "high": 1, "medium": 2}.get(f.severity, 3),
            -f.wasted_spend,
            -f.spend,
            f.placement,
            f.rule_id,
        )
    )
    yandex_owned.sort(key=lambda f: (-f.spend, f.placement))

    return {
        "parameters": {
            "target_cpa": str(q2(target_cpa)),
            "min_spend_zero_conv": str(q2(min_spend_zero_conv)),
            "misclick_ctr_pct": str(q2(misclick_ctr_pct)),
            "bounce_threshold_pct": str(q2(BOUNCE_THRESHOLD_PCT)),
            "slot_limit": slot_limit,
        },
        "summary": {
            "total_placements": len(placements),
            "total_impressions": str(total_impressions),
            "total_clicks": str(total_clicks),
            "total_spend": str(q2(total_spend)),
            "total_conversions": str(total_conversions),
            "avg_cpa": None if avg_cpa is None else str(avg_cpa),
            "blockable_candidates_count": len(blocklist_candidates),
            "blocklist_top_count": len(top_blocklist),
            "blocklist_tail_count": len(tail_over_limit),
            "blockable_wasted_spend": str(total_blockable_waste),
            "blockable_waste_share_pct": str(waste_share_pct),
            "top_limit_saved_spend": str(top_saved),
            "tail_over_limit_spend": str(tail_waste),
            "yandex_owned_count": len(yandex_owned),
            "yandex_owned_spend": str(q2(yandex_owned_spend)),
            "counts_by_rule": counts_by_rule,
            "counts_by_severity": counts_by_severity,
            "rsya003_over_2x_count": sum(
                1 for f in findings if f.rule_id == "RSYA003" and f.over_2x_target_cpa
            ),
        },
        "blocklist_top": [e.to_dict() for e in top_blocklist],
        "blocklist_tail": [e.to_dict() for e in tail_over_limit],
        "yandex_owned_placements": [f.to_dict() for f in yandex_owned],
        "findings": [f.to_dict() for f in findings],
        "campaign_wizard_note": (
            "Ограничение Мастера кампаний: в Мастере кампаний Яндекс Директа отсутствует ручной список "
            "запрещённых площадок. Файл rsya_blocklist_top1000.txt применяется в кампаниях ЕПК и классических "
            "кампаниях (режим эксперта). В Мастере кампаний оптимизация ведётся через оплату за конверсии, "
            "качество целей и креативный фильтр."
        ),
    }


def render_markdown(report: dict[str, Any], input_name: str) -> str:
    s = report["summary"]
    p = report["parameters"]
    slot_limit = p["slot_limit"]

    lines: list[str] = [
        "# Аудит площадок РСЯ Яндекс Директа",
        "",
        f"- **Источник отчёта:** `{input_name}`",
        f"- **Пороги:** целевой CPA `{p['target_cpa']}`, мин. расход при 0 конверсий `{p['min_spend_zero_conv']}`, CTR мискликов `{p['misclick_ctr_pct']}%`, отказы `>= {p['bounce_threshold_pct']}%`, лимит слотов `{slot_limit}`",
        "",
    ]

    warnings = report.get("meta", {}).get("warnings") or []
    if warnings:
        lines.append("## Предупреждения по данным")
        lines.append("")
        for warn in warnings:
            lines.append(f"- **ВНИМАНИЕ:** {warn}")
        lines.append("")

    lines.extend([
        "## Сводка по бюджету и слотам",
        "",
        "| Метрика | Значение |",
        "| --- | ---: |",
        f"| Всего площадок в отчёте | {s['total_placements']} |",
        f"| Общий расход | {s['total_spend']} |",
        f"| Клики | {s['total_clicks']} |",
        f"| Конверсии | {s['total_conversions']} |",
        f"| Средний CPA | {s['avg_cpa'] if s['avg_cpa'] is not None else 'н/д'} |",
        f"| Отключаемых кандидатов в блок-лист | {s['blockable_candidates_count']} |",
        f"| Общий слитый бюджет (отключаемые) | {s['blockable_wasted_spend']} ({s['blockable_waste_share_pct']}%) |",
        f"| Вошло в `rsya_blocklist_top1000.txt` (лимит {slot_limit}) | {s['blocklist_top_count']} |",
        f"| Спасённый бюджет в топ-{slot_limit} | {s['top_limit_saved_spend']} |",
        f"| Хвост сверх лимита (площадок / бюджет) | {s['blocklist_tail_count']} / {s['tail_over_limit_spend']} |",
        f"| Собственные площадки Яндекса (`RSYA004`, исключены из блок-листа) | {s['yandex_owned_count']} (расход {s['yandex_owned_spend']}) |",
        "",
        "## Срабатывания по правилам",
        "",
        f"- **RSYA001 (`critical`)**: расход `>= {p['min_spend_zero_conv']}` и `0` конверсий: **{s['counts_by_rule']['RSYA001']}**",
        f"- **RSYA002 (`high`)**: приложения/игры/внешние DSP с мискликами: **{s['counts_by_rule']['RSYA002']}**",
        f"- **RSYA003 (`high`)**: CPA выше целевого `{p['target_cpa']}`: **{s['counts_by_rule']['RSYA003']}** (из них `> 2x target CPA`: **{s['rsya003_over_2x_count']}**)",
        f"- **RSYA004 (`medium`)**: собственные неотключаемые площадки Яндекса: **{s['counts_by_rule']['RSYA004']}**",
        "",
        f"## Топ отключаемых площадок (`rsya_blocklist_top1000.txt`, лимит {slot_limit})",
        "",
    ])

    top_entries = report["blocklist_top"]
    if top_entries:
        lines.extend(
            [
                "| # | Площадка | Правила | Расход | Конв. | CPA | CTR (%) | Отказы (%) | Слито | Пометка |",
                "| ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
            ]
        )
        for idx, entry in enumerate(top_entries[:50], start=1):
            cpa_str = entry["cpa"] if entry["cpa"] is not None else "-"
            tag = ">2x CPA" if entry["over_2x_target_cpa"] else entry["severity"]
            lines.append(
                f"| {idx} | `{entry['placement']}` | {', '.join(entry['rules'])} | "
                f"{entry['spend']} | {entry['conversions']} | {cpa_str} | "
                f"{entry['ctr_pct']} | {entry['bounce_rate_pct']} | {entry['wasted_spend']} | {tag} |"
            )
        if len(top_entries) > 50:
            lines.append("")
            lines.append(
                f"Показаны первые 50 из {len(top_entries)} площадок. Полный список сохранён в `rsya_blocklist_top1000.txt`."
            )
    else:
        lines.append("Отключаемых проблемных площадок по заданным порогам не обнаружено.")

    lines.extend(
        [
            "",
            "## Собственные неотключаемые площадки Яндекса (`RSYA004`)",
            "",
            "Эти площадки **исключены** из `rsya_blocklist_top1000.txt`, чтобы не сжигать дефицитные слоты лимита запрета показов в Яндекс Директе.",
            "",
        ]
    )

    owned = report["yandex_owned_placements"]
    if owned:
        lines.extend(
            [
                "| Площадка | Расход | Конв. | CPA | CTR (%) | Отказы (%) | Комментарий |",
                "| --- | ---: | ---: | ---: | ---: | ---: | --- |",
            ]
        )
        for item in owned:
            cpa_str = item["cpa"] if item["cpa"] is not None else "-"
            lines.append(
                f"| `{item['placement']}` | {item['spend']} | {item['conversions']} | "
                f"{cpa_str} | {item['ctr_pct']} | {item['bounce_rate_pct']} | {item['reason']} |"
            )
    else:
        lines.append("Собственные площадки Яндекса в выгрузке не встречались.")

    lines.extend(
        [
            "",
            "## Важно про Мастер кампаний",
            "",
            report["campaign_wizard_note"],
            "",
        ]
    )
    return "\n".join(lines)


def write_outputs(report: dict[str, Any], out_dir: Path, input_name: str) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / "rsya_audit.json"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    md_path = out_dir / "rsya_audit.md"
    md_path.write_text(render_markdown(report, input_name), encoding="utf-8")

    csv_path = out_dir / "rsya_audit.csv"
    fieldnames = [
        "rule_id",
        "severity",
        "placement",
        "blockable",
        "spend",
        "conversions",
        "clicks",
        "impressions",
        "ctr_pct",
        "bounce_rate_pct",
        "cpa",
        "wasted_spend",
        "over_2x_target_cpa",
        "campaigns",
        "reason",
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, delimiter=";")
        writer.writeheader()
        for item in report["findings"]:
            writer.writerow(
                {
                    "rule_id": csv_safe(item["rule_id"]),
                    "severity": csv_safe(item["severity"]),
                    "placement": csv_safe(item["placement"]),
                    "blockable": csv_safe(item["blockable"]),
                    "spend": csv_safe(item["spend"]),
                    "conversions": csv_safe(item["conversions"]),
                    "clicks": csv_safe(item["clicks"]),
                    "impressions": csv_safe(item["impressions"]),
                    "ctr_pct": csv_safe(item["ctr_pct"]),
                    "bounce_rate_pct": csv_safe(item["bounce_rate_pct"]),
                    "cpa": csv_safe("" if item["cpa"] is None else item["cpa"]),
                    "wasted_spend": csv_safe(item["wasted_spend"]),
                    "over_2x_target_cpa": csv_safe(item["over_2x_target_cpa"]),
                    "campaigns": csv_safe("; ".join(item["campaigns"])),
                    "reason": csv_safe(item["reason"]),
                }
            )

    blocklist_path = out_dir / "rsya_blocklist_top1000.txt"
    blocklist_lines = [entry["placement"] for entry in report["blocklist_top"]]
    blocklist_content = ("\n".join(blocklist_lines) + "\n") if blocklist_lines else ""
    blocklist_path.write_text(blocklist_content, encoding="utf-8")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Deterministic Yandex Direct RSYA placements audit (Decimal-only)."
    )
    parser.add_argument(
        "--input",
        required=True,
        help="Path to Yandex Direct RSYA placements report (.csv, .tsv, or .xlsx).",
    )
    parser.add_argument(
        "--out-dir",
        required=True,
        help="Directory for output files (rsya_audit.json, rsya_audit.md, rsya_audit.csv, rsya_blocklist_top1000.txt).",
    )
    parser.add_argument(
        "--target-cpa",
        default="2000",
        help="Target CPA threshold (Decimal, default: 2000).",
    )
    parser.add_argument(
        "--min-spend-zero-conv",
        default="500",
        help="Minimum spend for zero-conversion critical waste RSYA001 (Decimal, default: 500).",
    )
    parser.add_argument(
        "--misclick-ctr-pct",
        default="5.0",
        help="CTR percent threshold for misclick detection RSYA002 (Decimal, default: 5.0).",
    )
    parser.add_argument(
        "--slot-limit",
        type=int,
        default=1000,
        help="Maximum placements in rsya_blocklist_top1000.txt (default: 1000).",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 2 when critical or high findings are detected.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        if exc.code == 0 or exc.code is None:
            return 0
        return 1

    try:
        target_cpa = parse_decimal(args.target_cpa)
        min_spend_zero_conv = parse_decimal(args.min_spend_zero_conv)
        misclick_ctr_pct = parse_decimal(args.misclick_ctr_pct)
        if target_cpa <= ZERO or min_spend_zero_conv < ZERO or misclick_ctr_pct < ZERO:
            raise ValueError("Numeric thresholds must be positive (target-cpa > 0, spend/ctr >= 0).")
        if args.slot_limit < 1:
            raise ValueError("--slot-limit must be >= 1.")

        input_path = Path(args.input)
        out_dir = Path(args.out_dir)

        data_rows, col_map, encoding, delimiter = load_rows(input_path)
        has_conversions_column = "conversions" in col_map
        warnings: list[str] = []
        if not has_conversions_column:
            warnings.append(
                "В исходном отчёте отсутствует колонка конверсий: правило RSYA001 (слив без конверсий) "
                "отключено во избежание ложных рекомендаций по блокировке площадок. "
                "Добавьте колонку «Конверсии» в Мастере отчётов Яндекс Директа."
            )
        placements, skipped_summary_rows = aggregate_placements(data_rows, col_map)
        report = audit_placements(
            placements=placements,
            target_cpa=target_cpa,
            min_spend_zero_conv=min_spend_zero_conv,
            misclick_ctr_pct=misclick_ctr_pct,
            slot_limit=args.slot_limit,
            has_conversions_column=has_conversions_column,
        )
        report["meta"] = {
            "input_file": input_path.name,
            "detected_encoding": encoding,
            "detected_delimiter": delimiter,
            "skipped_summary_rows": skipped_summary_rows,
            "has_conversions_column": has_conversions_column,
            "warnings": warnings,
        }
        write_outputs(report, out_dir, input_path.name)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    counts = report["summary"]["counts_by_severity"]
    has_severe = counts["critical"] > 0 or counts["high"] > 0
    if args.strict and has_severe:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
