#!/usr/bin/env python3
"""Deterministic auditor for Russian fuel card exports and fleet waybills (Mintrans norms).

Zero external dependencies (Python 3.10+ stdlib only, including .xlsx parsing via zipfile + XML).
All fuel volumes, ruble sums, Mintrans norms, and excess losses use decimal.Decimal (ROUND_HALF_UP).
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from collections import defaultdict
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any

Q2 = Decimal("0.01")
MINTRANS_TOLERANCE = Decimal("1.10")
REPEAT_WINDOW_MINUTES = 60
NIGHT_END_MINUTES = 5 * 60  # 05:00 inclusive (00:00 - 05:00)

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

LATIN_TO_CYRILLIC = str.maketrans(
    "ABEKMHOPCTYX",
    "АВЕКМНОРСТУХ",
)

TX_COLUMN_ALIASES: dict[str, tuple[str, ...]] = {
    "card_number": (
        "card_number",
        "card",
        "card_no",
        "card_id",
        "номер карты",
        "карта",
        "топливная карта",
        "№ карты",
        "номер топливной карты",
        "номер тк",
    ),
    "tx_datetime": (
        "tx_datetime",
        "datetime",
        "date_time",
        "timestamp",
        "дата и время",
        "дата/время",
        "время транзакции",
        "дата транзакции",
        "дата операции",
        "дата заправки",
        "дата",
        "date",
    ),
    "tx_time": (
        "tx_time",
        "time",
        "время",
        "время операции",
        "время заправки",
    ),
    "fuel_type": (
        "fuel_type",
        "fuel",
        "product",
        "service",
        "вид топлива",
        "тип топлива",
        "топливо",
        "номенклатура",
        "товар",
        "услуга",
        "марка топлива",
        "наименование товара",
        "наименование услуги",
    ),
    "liters": (
        "liters",
        "volume",
        "qty",
        "quantity",
        "литры",
        "объем",
        "объём",
        "количество",
        "количество, л",
        "количество л",
        "кол-во",
        "кол-во, л",
        "объем, л",
        "объём, л",
        "литров",
    ),
    "amount_rub": (
        "amount_rub",
        "amount",
        "sum",
        "total",
        "cost",
        "сумма",
        "сумма руб",
        "сумма, руб",
        "итого",
        "стоимость",
        "сумма с ндс",
        "сумма операции",
        "сумма, руб.",
    ),
    "price_rub": (
        "price_rub",
        "price",
        "unit_price",
        "цена",
        "цена за литр",
        "цена, руб",
        "цена, руб.",
    ),
    "vehicle_plate": (
        "vehicle_plate",
        "plate",
        "gos_number",
        "vehicle",
        "госномер",
        "гос. номер",
        "гос номер",
        "автомобиль",
        "тс",
        "номер тс",
        "транспортное средство",
    ),
    "driver": (
        "driver",
        "driver_name",
        "holder",
        "водитель",
        "фио водителя",
        "держатель",
        "держатель карты",
        "фио",
    ),
    "station": (
        "station",
        "azs",
        "location",
        "азс",
        "место заправки",
        "адрес азс",
        "станция",
    ),
    "tx_id": (
        "tx_id",
        "id",
        "receipt",
        "номер транзакции",
        "№ транзакции",
        "id операции",
        "чек",
    ),
    "tank_capacity_liters": (
        "tank_capacity_liters",
        "tank_capacity",
        "tank_l",
        "объем бака",
        "объём бака",
        "объем бака, л",
        "объём бака, л",
        "емкость бака",
        "ёмкость бака",
        "емкость бака, л",
        "ёмкость бака, л",
        "бак",
        "бак, л",
    ),
    "expected_fuel_type": (
        "expected_fuel_type",
        "vehicle_fuel_type",
        "allowed_fuel",
        "тип топлива тс",
        "штатное топливо",
        "топливо по паспорту",
    ),
    "night_shift": (
        "night_shift",
        "is_night_shift",
        "shift_mode",
        "ночная смена",
        "режим работы",
        "график",
        "сменность",
    ),
}

FLEET_COLUMN_ALIASES: dict[str, tuple[str, ...]] = {
    "card_number": TX_COLUMN_ALIASES["card_number"],
    "vehicle_plate": TX_COLUMN_ALIASES["vehicle_plate"],
    "vehicle_model": (
        "vehicle_model",
        "model",
        "марка",
        "модель",
        "марка/модель",
        "марка тс",
    ),
    "driver": TX_COLUMN_ALIASES["driver"],
    "tank_capacity_liters": TX_COLUMN_ALIASES["tank_capacity_liters"],
    "expected_fuel_type": (
        "expected_fuel_type",
        "vehicle_fuel_type",
        "allowed_fuel",
        "fuel_type",
        "fuel",
        "вид топлива",
        "тип топлива",
        "тип топлива тс",
        "топливо",
        "штатное топливо",
    ),
    "waybill_number": (
        "waybill_number",
        "waybill_no",
        "waybill",
        "путевой лист",
        "№ путевого листа",
        "номер пл",
        "пл",
    ),
    "waybill_date": (
        "waybill_date",
        "date",
        "дата пл",
        "дата путевого листа",
        "дата",
    ),
    "departure_dt": (
        "departure_dt",
        "departure_datetime",
        "дата выезда",
        "время выезда",
        "дата и время выезда",
    ),
    "waybill_start": (
        "waybill_start",
        "date_from",
        "period_start",
        "дата начала",
        "действует с",
        "с",
    ),
    "waybill_end": (
        "waybill_end",
        "date_to",
        "period_end",
        "дата окончания",
        "действует по",
        "по",
    ),
    "active_dates": (
        "active_dates",
        "working_dates",
        "рабочие даты",
        "даты путевых листов",
        "даты пл",
    ),
    "driver_status": (
        "driver_status",
        "waybill_status",
        "status",
        "статус",
        "статус водителя",
        "статус пл",
    ),
    "mileage_km": (
        "mileage_km",
        "mileage",
        "distance_km",
        "пробег",
        "пробег, км",
        "пробег км",
        "км",
    ),
    "odometer_start": (
        "odometer_start",
        "odo_start",
        "одометр нач",
        "одометр начало",
        "показания одометра нач",
    ),
    "odometer_end": (
        "odometer_end",
        "odo_end",
        "одометр кон",
        "одометр конец",
        "показания одометра кон",
    ),
    "norm_l_100km": (
        "norm_l_100km",
        "mintrans_norm",
        "fuel_norm",
        "norm",
        "норма",
        "норма расхода",
        "норма л/100 км",
        "норма минтранс",
        "л/100 км",
    ),
    "opening_tank_liters": (
        "opening_tank_liters",
        "open_tank_liters",
        "open_tank",
        "tank_start",
        "остаток на начало",
        "остаток топлива на начало",
        "остаток при выезде",
        "бак нач",
        "остаток нач",
    ),
    "closing_tank_liters": (
        "closing_tank_liters",
        "close_tank_liters",
        "close_tank",
        "tank_end",
        "остаток на конец",
        "остаток топлива на конец",
        "остаток при возвращении",
        "бак кон",
        "остаток кон",
    ),
    "night_shift": TX_COLUMN_ALIASES["night_shift"],
}

OFF_DUTY_TOKENS = (
    "off_duty",
    "off-duty",
    "offduty",
    "выходной",
    "отпуск",
    "больничный",
    "ремонт",
    "простой",
    "нет пл",
    "без пл",
    "не на линии",
    "closed",
    "inactive",
)

NIGHT_SHIFT_TRUE_TOKENS = (
    "true",
    "1",
    "yes",
    "да",
    "night",
    "ночь",
    "ночная",
    "ночной",
    "круглосуточно",
    "круглосуточный",
    "24/7",
    "24h",
    "сменный",
    "сменная",
    "shift",
)

UNASSIGNED_TOKENS = (
    "unassigned",
    "orphan",
    "не закреплена",
    "не закреплен",
    "без тс",
    "бесхозная",
    "нет тс",
    "none",
    "n/a",
)


@dataclass
class FuelTransaction:
    row_index: int
    tx_id: str
    card_number: str
    card_key: str
    tx_datetime: dt.datetime
    has_time: bool
    fuel_type: str
    fuel_family: str
    liters: Decimal
    amount_rub: Decimal
    price_rub: Decimal
    vehicle_plate: str = ""
    driver: str = ""
    station: str = ""
    inline_tank_capacity: Decimal | None = None
    inline_expected_fuel: str = ""
    inline_night_shift: bool | None = None


@dataclass
class VehicleProfile:
    key: str
    card_number: str
    card_key: str
    vehicle_plate: str
    plate_key: str
    vehicle_model: str = ""
    driver: str = ""
    tank_capacity_liters: Decimal | None = None
    expected_fuel_type: str = ""
    expected_fuel_family: str = ""
    norm_l_100km: Decimal | None = None
    norm_base_liters: Decimal = Decimal("0")
    mileage_km: Decimal = Decimal("0")
    opening_tank_liters: Decimal | None = None
    closing_tank_liters: Decimal | None = None
    night_shift: bool = False
    has_waybill_schedule: bool = False
    active_dates: set[dt.date] = field(default_factory=set)
    off_duty_dates: set[dt.date] = field(default_factory=set)
    seen_waybills: set[str] = field(default_factory=set)
    odometer_gaps: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class Finding:
    rule_id: str
    severity: str
    card_number: str
    vehicle_plate: str
    driver: str
    tx_datetime: str
    liters: Decimal
    amount_rub: Decimal
    excess_liters: Decimal
    excess_rub: Decimal
    message: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "card_number": self.card_number,
            "vehicle_plate": self.vehicle_plate,
            "driver": self.driver,
            "tx_datetime": self.tx_datetime,
            "liters": str(q2(self.liters)),
            "amount_rub": str(q2(self.amount_rub)),
            "excess_liters": str(q2(self.excess_liters)),
            "excess_rub": str(q2(self.excess_rub)),
            "message": self.message,
            "details": self.details,
        }


def q2(value: Decimal) -> Decimal:
    return value.quantize(Q2, rounding=ROUND_HALF_UP)


NEGATIVE_NUMBER_RE = re.compile(r"^-\d+(?:[.,]\d+)?$")


def sanitize_csv_cell(value: Any) -> str:
    """Protect CSV output from CSV Formula Injection (Excel / Calc).

    Plain negative numbers such as '-12.00' are valid data and are NOT prefixed.
    """
    text = "" if value is None else str(value)
    if not text:
        return ""
    if NEGATIVE_NUMBER_RE.match(text):
        return text
    stripped = text.lstrip(" ")
    if text[0] in FORMULA_PREFIXES or (stripped and stripped[0] in FORMULA_PREFIXES):
        return "'" + text
    return text


def normalize_header(header: str) -> str:
    cleaned = header.strip().lstrip("\ufeff").lower()
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned


def normalize_card_key(card: str) -> str:
    return re.sub(r"[\s\-_]+", "", card.strip()).upper()


def normalize_plate_key(plate: str) -> str:
    raw = re.sub(r"[\s\-_]+", "", plate.strip()).upper()
    return raw.translate(LATIN_TO_CYRILLIC)


def parse_decimal(raw: Any, default: Decimal | None = None) -> Decimal | None:
    if raw is None:
        return default
    text = str(raw).strip()
    if not text:
        return default
    text = text.replace("\u00a0", "").replace(" ", "")
    text = re.sub(r"(руб\.?|р\.?|л\.?|км\.?)$", "", text, flags=re.IGNORECASE).strip()
    if "," in text and "." in text:
        if text.rfind(",") > text.rfind("."):
            text = text.replace(".", "").replace(",", ".")
        else:
            text = text.replace(",", "")
    else:
        text = text.replace(",", ".")
    try:
        return Decimal(text)
    except InvalidOperation:
        return default


def parse_excel_serial_datetime(value: str) -> tuple[dt.datetime, bool] | None:
    try:
        serial = float(value.replace(",", "."))
    except ValueError:
        return None
    if serial < 20000 or serial > 80000:
        return None
    base = dt.datetime(1899, 12, 30)
    delta = dt.timedelta(days=serial)
    parsed = base + delta
    # Round to nearest second to avoid float microseconds noise
    if parsed.microsecond >= 500000:
        parsed = parsed.replace(microsecond=0) + dt.timedelta(seconds=1)
    else:
        parsed = parsed.replace(microsecond=0)
    has_time = (serial % 1.0) > 1e-6
    return parsed, has_time


def parse_datetime_value(raw_dt: str, raw_time: str = "") -> tuple[dt.datetime, bool]:
    dt_str = (raw_dt or "").strip()
    tm_str = (raw_time or "").strip()
    if not dt_str:
        raise ValueError("Пустая дата транзакции")

    if not tm_str and re.fullmatch(r"\d+(?:[.,]\d+)?", dt_str):
        excel_dt = parse_excel_serial_datetime(dt_str)
        if excel_dt is not None:
            return excel_dt

    combined = f"{dt_str} {tm_str}".strip() if tm_str else dt_str
    combined = combined.replace("T", " ")

    datetime_formats = (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%d.%m.%Y %H:%M:%S",
        "%d.%m.%Y %H:%M",
        "%d/%m/%Y %H:%M:%S",
        "%d/%m/%Y %H:%M",
        "%Y.%m.%d %H:%M:%S",
        "%Y.%m.%d %H:%M",
    )
    for fmt in datetime_formats:
        try:
            return dt.datetime.strptime(combined, fmt), True
        except ValueError:
            continue

    date_formats = ("%Y-%m-%d", "%d.%m.%Y", "%d/%m/%Y", "%Y.%m.%d")
    for fmt in date_formats:
        try:
            parsed_date = dt.datetime.strptime(dt_str, fmt)
            return parsed_date, False
        except ValueError:
            continue

    raise ValueError(f"Не удалось распознать дату/время: {combined!r}")


def parse_date_only(raw: str) -> dt.date | None:
    text = (raw or "").strip()
    if not text:
        return None
    if re.fullmatch(r"\d+(?:[.,]\d+)?", text):
        excel_dt = parse_excel_serial_datetime(text)
        if excel_dt is not None:
            return excel_dt[0].date()
    parsed, _ = parse_datetime_value(text)
    return parsed.date()


def parse_bool_shift(raw: str) -> bool:
    token = (raw or "").strip().lower()
    if not token:
        return False
    return any(tok == token or tok in token for tok in NIGHT_SHIFT_TRUE_TOKENS)


def is_off_duty_status(raw: str) -> bool:
    token = (raw or "").strip().lower()
    if not token:
        return False
    return any(tok in token for tok in OFF_DUTY_TOKENS)


def is_unassigned_plate(raw: str) -> bool:
    token = (raw or "").strip().lower()
    if not token:
        return True
    return token in UNASSIGNED_TOKENS


SUMMARY_ROW_PREFIXES = (
    "итого",
    "всего",
    "итог",
    "total",
    "subtotal",
    "сумма итого",
)


def is_summary_row_text(text: str) -> bool:
    low = (text or "").strip().lower()
    if not low:
        return False
    return any(low == p or low.startswith(p + " ") or low.startswith(p + ":") for p in SUMMARY_ROW_PREFIXES)


def extract_petrol_octane(raw_fuel: str) -> int | None:
    """Extract petrol octane number (80, 92, 95, 98, 100) if present."""
    text = (raw_fuel or "").strip().lower()
    if not text:
        return None
    m = re.search(r"(?:аи[-\s]?|ai[-\s]?|g-drive\s*|экто\s*|pulsar\s*|пульсар\s*|атм\s*|\b)(100|98|95|92|80)\b", text)
    if m:
        return int(m.group(1))
    return None


def classify_fuel_family(raw_fuel: str) -> str:
    text = (raw_fuel or "").strip().lower()
    if not text:
        return "unknown"
    # 1. Non-fuel items FIRST so 'Вода газированная' never matches 'газ'
    if any(
        k in text
        for k in (
            "мойк",
            "кофе",
            "вода",
            "газирован",
            "напит",
            "омыв",
            "незамерз",
            "adblue",
            "услуг",
            "товар",
            "кафе",
            "шиномонт",
            "парковк",
            "платная дорога",
            "масло",
            "моторн",
            "антифриз",
            "тосол",
            "стеклоомы",
            "шоколад",
            "сэндвич",
            "хот-дог",
            "снек",
            "сигарет",
            "чай",
        )
    ):
        return "non_fuel"
    # 2. Diesel before petrol/gas so 'ДТ Газпромнефть' / 'ЭКТО Дизель' maps to diesel
    if any(k in text for k in ("дт", "дизел", "diesel", "соляр")) or re.search(r"\bdt\b", text):
        return "diesel"
    # 3. Petrol BEFORE gas so 'АИ-95 Газпромнефть' and 'G-Drive 95 Газпромнефть' map to petrol
    if any(
        k in text for k in ("аи", "бенз", "petrol", "gasoline", "g-drive", "экто", "pulsar", "пульсар")
    ) or re.search(r"\b(80|92|95|98|100)\b", text):
        return "petrol"
    # 4. Gas (LPG / CNG): explicit tokens or standalone word 'газ' (excluding brand 'газпром*')
    cleaned_for_gas = re.sub(r"газпром[а-яa-z0-9]*", "", text)
    if any(k in cleaned_for_gas for k in ("суг", "пропан", "метан", "гбо", "пба", "пбт", "спбт", "lpg", "cng")) or re.search(
        r"\bгаз\b", cleaned_for_gas
    ):
        return "gas"
    return "unknown"


def _col_letters_to_index(cell_ref: str) -> int:
    match = re.match(r"([A-Za-z]+)", cell_ref or "")
    if not match:
        return 0
    letters = match.group(1).upper()
    idx = 0
    for ch in letters:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx - 1


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _extract_si_text(elem: ET.Element) -> str:
    """Extract visible text from OOXML <si> or <is> elements, skipping <rPh> phonetic runs."""
    parts: list[str] = []

    def _walk(node: ET.Element) -> None:
        tag = _local_tag(node.tag)
        if tag == "rPh":
            return
        if tag == "t" and node.text:
            parts.append(node.text)
        for child in node:
            _walk(child)

    _walk(elem)
    return "".join(parts)


def _resolve_all_sheet_paths(zf: zipfile.ZipFile, names: set[str]) -> list[tuple[str, str]]:
    sheets: list[tuple[str, str]] = []
    if "xl/workbook.xml" in names and "xl/_rels/workbook.xml.rels" in names:
        try:
            wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
            rels_root = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
            rel_map: dict[str, str] = {}
            for rel in rels_root:
                if _local_tag(rel.tag) == "Relationship":
                    rid = rel.attrib.get("Id", "")
                    target = rel.attrib.get("Target", "")
                    if rid and target:
                        rel_map[rid] = target
            for elem in wb_root.iter():
                if _local_tag(elem.tag) == "sheet":
                    s_name = elem.attrib.get("name", "Sheet")
                    rid = ""
                    for k, v in elem.attrib.items():
                        if k.endswith("}id") or k == "id" or k == "r:id":
                            rid = v
                            break
                    target = rel_map.get(rid, "")
                    if target:
                        clean = target.lstrip("/")
                        if not clean.startswith("xl/"):
                            clean = f"xl/{clean}"
                        if clean in names:
                            sheets.append((s_name, clean))
        except ET.ParseError:
            pass
    if sheets:
        return sheets
    if "xl/worksheets/sheet1.xml" in names:
        return [("Sheet1", "xl/worksheets/sheet1.xml")]
    sheet_candidates = sorted(n for n in names if n.startswith("xl/worksheets/sheet") and n.endswith(".xml"))
    return [(Path(sc).stem, sc) for sc in sheet_candidates]


def _parse_xlsx_sheet_xml(sheet_bytes: bytes, shared_strings: list[str]) -> list[list[str]]:
    sheet_root = ET.fromstring(sheet_bytes)
    raw_rows: list[list[str]] = []
    for elem in sheet_root.iter():
        if _local_tag(elem.tag) != "row":
            continue
        row_cells: dict[int, str] = {}
        max_col = -1
        auto_col = 0
        for cell in elem:
            if _local_tag(cell.tag) != "c":
                continue
            ref = cell.attrib.get("r", "")
            col_idx = _col_letters_to_index(ref) if ref else auto_col
            auto_col = col_idx + 1
            max_col = max(max_col, col_idx)
            cell_type = cell.attrib.get("t", "")
            val = _extract_xlsx_cell_value(cell, cell_type, shared_strings)
            row_cells[col_idx] = val.strip()
        if max_col >= 0:
            row_list = [row_cells.get(i, "") for i in range(max_col + 1)]
            if any(cell != "" for cell in row_list):
                raw_rows.append(row_list)
    return raw_rows


def read_xlsx_all_sheets(path: Path) -> list[tuple[str, list[list[str]]]]:
    """Pure stdlib .xlsx reader returning all worksheets in workbook order."""
    try:
        zf = zipfile.ZipFile(path, "r")
    except (zipfile.BadZipFile, OSError) as exc:
        raise ValueError(f"Не удалось открыть XLSX файл {path}: {exc}") from exc

    with zf:
        names = set(zf.namelist())
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in names:
            ss_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in ss_root:
                if _local_tag(si.tag) != "si":
                    continue
                shared_strings.append(_extract_si_text(si))

        sheet_targets = _resolve_all_sheet_paths(zf, names)
        if not sheet_targets:
            raise ValueError(f"В XLSX файле {path} не найден рабочий лист")

        result: list[tuple[str, list[list[str]]]] = []
        for s_name, s_path in sheet_targets:
            result.append((s_name, _parse_xlsx_sheet_xml(zf.read(s_path), shared_strings)))
        return result


def read_xlsx_raw_rows(path: Path) -> list[list[str]]:
    """Pure stdlib .xlsx reader returning first worksheet raw 2D rows."""
    sheets = read_xlsx_all_sheets(path)
    return sheets[0][1] if sheets else []


def read_xlsx_rows(path: Path) -> list[dict[str, str]]:
    """Read XLSX rows using first row as header (backward-compatible helper)."""
    raw_rows = read_xlsx_raw_rows(path)
    if not raw_rows:
        return []
    return _rows_to_dicts(raw_rows, 0)


def _resolve_first_sheet_path(zf: zipfile.ZipFile, names: set[str]) -> str | None:
    sheets = _resolve_all_sheet_paths(zf, names)
    return sheets[0][1] if sheets else None


def _extract_xlsx_cell_value(cell: ET.Element, cell_type: str, shared_strings: list[str]) -> str:
    if cell_type == "inlineStr":
        return _extract_si_text(cell)
    v_text = ""
    for child in cell:
        if _local_tag(child.tag) == "v" and child.text is not None:
            v_text = child.text
            break
    if cell_type == "s":
        try:
            return shared_strings[int(v_text)]
        except (ValueError, IndexError):
            return ""
    if cell_type == "b":
        return "1" if v_text == "1" else "0"
    return v_text


def _rows_to_dicts(raw_rows: list[list[str]], header_idx: int) -> list[dict[str, str]]:
    if header_idx >= len(raw_rows):
        return []
    headers = [h.strip() for h in raw_rows[header_idx]]
    result: list[dict[str, str]] = []
    for row in raw_rows[header_idx + 1 :]:
        row_dict: dict[str, str] = {}
        for idx, header in enumerate(headers):
            if not header:
                continue
            row_dict[header] = row[idx].strip() if idx < len(row) else ""
        if any(v != "" for v in row_dict.values()):
            result.append(row_dict)
    return result


def read_csv_raw_rows(path: Path) -> list[list[str]]:
    raw_bytes = path.read_bytes()
    decoded_text: str | None = None
    for enc in ("utf-8-sig", "utf-8", "cp1251"):
        try:
            decoded_text = raw_bytes.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    if decoded_text is None:
        raise ValueError(f"Не удалось определить кодировку файла {path} (поддерживаются UTF-8, UTF-8-sig, CP1251)")

    lines = [ln for ln in decoded_text.splitlines() if ln.strip()]
    if not lines:
        return []

    delimiter = detect_delimiter(lines[:25])
    reader = csv.reader(decoded_text.splitlines(), delimiter=delimiter)
    raw_rows: list[list[str]] = []
    for row in reader:
        cleaned = [c.strip() for c in row]
        if any(c != "" for c in cleaned):
            raw_rows.append(cleaned)
    return raw_rows


def read_csv_rows(path: Path) -> list[dict[str, str]]:
    raw_rows = read_csv_raw_rows(path)
    if not raw_rows:
        return []
    return _rows_to_dicts(raw_rows, 0)


def detect_delimiter(sample_lines: list[str]) -> str:
    candidates = (";", ",", "\t")
    best_delim = ","
    best_score = (-1, -1)
    for delim in candidates:
        counts = [ln.count(delim) for ln in sample_lines if ln.strip()]
        non_zero = [c for c in counts if c > 0]
        if not non_zero:
            continue
        max_c = max(non_zero)
        consistent = sum(1 for c in non_zero if c == max_c)
        score = (max_c, consistent)
        if score > best_score:
            best_score = score
            best_delim = delim
    return best_delim


def read_table_raw_rows(path: Path) -> list[list[str]]:
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Файл не найден: {path}")
    suffix = path.suffix.lower()
    if suffix == ".xlsx":
        return read_xlsx_raw_rows(path)
    if suffix in (".csv", ".tsv", ".txt"):
        return read_csv_raw_rows(path)
    raise ValueError(f"Неподдерживаемый формат файла: {path.suffix} (ожидается .csv, .tsv или .xlsx)")


def read_table_file(
    path: Path,
    aliases: dict[str, tuple[str, ...]] | None = None,
    max_preamble_scan: int = 20,
) -> list[dict[str, str]]:
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Файл не найден: {path}")
    if path.suffix.lower() == ".xlsx":
        sheets = read_xlsx_all_sheets(path)
        if not sheets:
            return []
        if aliases is not None:
            best_rows: list[list[str]] = sheets[0][1]
            best_idx = 0
            best_hits = -1
            for _, s_rows in sheets:
                for i in range(min(max_preamble_scan + 1, len(s_rows))):
                    hits = len(build_column_map(s_rows[i], aliases))
                    if hits > best_hits:
                        best_hits = hits
                        best_idx = i
                        best_rows = s_rows
            return _rows_to_dicts(best_rows, best_idx) if best_rows else []
        for _, s_rows in sheets:
            if s_rows:
                return _rows_to_dicts(s_rows, 0)
        return []

    raw_rows = read_table_raw_rows(path)
    if not raw_rows:
        return []
    header_idx = 0
    if aliases is not None:
        best_idx = 0
        best_hits = -1
        for i in range(min(max_preamble_scan + 1, len(raw_rows))):
            hits = len(build_column_map(raw_rows[i], aliases))
            if hits > best_hits:
                best_hits = hits
                best_idx = i
        header_idx = best_idx
    return _rows_to_dicts(raw_rows, header_idx)


def build_column_map(headers: list[str], aliases: dict[str, tuple[str, ...]]) -> dict[str, str]:
    norm_to_orig = {normalize_header(h): h for h in headers}
    mapping: dict[str, str] = {}
    for canonical, candidates in aliases.items():
        for alias in candidates:
            if alias in norm_to_orig:
                mapping[canonical] = norm_to_orig[alias]
                break
    return mapping


def _net_pump_reversals(transactions: list[FuelTransaction]) -> list[FuelTransaction]:
    """Sort chronologically and net negative pump-reversal / storno rows against the nearest preceding fill within 60 min."""
    # Sort chronologically by (tx_datetime, original_index) - with positive fills before reversals on exact timestamp ties
    ordered = sorted(
        transactions,
        key=lambda t: (t.tx_datetime, 0 if t.liters >= Decimal("0") else 1, t.row_index),
    )
    netted: list[FuelTransaction] = []
    for tx in ordered:
        if tx.liters >= Decimal("0"):
            netted.append(tx)
            continue
        # Negative reversal row: find nearest preceding positive fill on same card within 60 minutes (prefer same fuel_family).
        # A non-fuel reversal never nets against a fuel fill and vice versa.
        tx_is_non_fuel = tx.fuel_family == "non_fuel"
        target_idx: int | None = None
        for i in range(len(netted) - 1, -1, -1):
            cand = netted[i]
            if cand.card_key != tx.card_key or cand.liters <= Decimal("0"):
                continue
            if (cand.fuel_family == "non_fuel") != tx_is_non_fuel:
                continue
            if cand.has_time and tx.has_time:
                delta_sec = (tx.tx_datetime - cand.tx_datetime).total_seconds()
                if delta_sec < 0 or delta_sec > REPEAT_WINDOW_MINUTES * 60:
                    continue
            else:
                if cand.tx_datetime.date() != tx.tx_datetime.date():
                    continue
            if cand.fuel_family == tx.fuel_family:
                target_idx = i
                break
            if target_idx is None and (tx.fuel_family == "unknown" or cand.fuel_family == "unknown"):
                target_idx = i
        if target_idx is not None:
            prev = netted[target_idx]
            new_liters = prev.liters + tx.liters
            # Some processors export the reversal sum as a positive number next to negative liters
            new_amount = prev.amount_rub - abs(tx.amount_rub)
            if new_liters <= Decimal("0"):
                netted.pop(target_idx)
            else:
                prev.liters = new_liters
                prev.amount_rub = max(new_amount, Decimal("0.00"))
                if prev.liters > Decimal("0") and prev.amount_rub > Decimal("0"):
                    prev.price_rub = (prev.amount_rub / prev.liters).quantize(Q2, rounding=ROUND_HALF_UP)
        # Reversal row itself is absorbed and not emitted as a separate fueling event
    return netted


def load_transactions(path: Path) -> list[FuelTransaction]:
    rows = read_table_file(path, aliases=TX_COLUMN_ALIASES, max_preamble_scan=20)
    if not rows:
        raise ValueError(f"Файл транзакций пуст: {path}")

    col_map = build_column_map(list(rows[0].keys()), TX_COLUMN_ALIASES)
    missing = [req for req in ("card_number", "tx_datetime", "liters") if req not in col_map]
    if missing:
        raise ValueError(
            f"В файле транзакций {path} отсутствуют обязательные колонки: {', '.join(missing)}"
        )

    transactions: list[FuelTransaction] = []
    for idx, row in enumerate(rows, start=2):
        # Skip 'Итого' / 'Всего' summary footer rows from OPTI-24 / Likard / Rosneft exports
        if any(is_summary_row_text(v) for v in list(row.values())[:3]):
            continue
        card_raw = row.get(col_map["card_number"], "").strip()
        if not card_raw or is_summary_row_text(card_raw):
            continue
        dt_raw = row.get(col_map["tx_datetime"], "").strip()
        if not dt_raw or is_summary_row_text(dt_raw):
            continue
        tm_raw = row.get(col_map["tx_time"], "").strip() if "tx_time" in col_map else ""
        tx_dt, has_time = parse_datetime_value(dt_raw, tm_raw)

        liters = parse_decimal(row.get(col_map["liters"], ""))
        if liters is None:
            raise ValueError(f"Строка {idx}: некорректное значение литров {row.get(col_map['liters'])!r}")

        amount_raw = row.get(col_map["amount_rub"], "") if "amount_rub" in col_map else ""
        price_raw = row.get(col_map["price_rub"], "") if "price_rub" in col_map else ""
        amount_val = parse_decimal(amount_raw)
        price_val = parse_decimal(price_raw)

        if amount_val is None and price_val is not None:
            amount_val = q2(liters * price_val)
        elif amount_val is None:
            amount_val = Decimal("0.00")

        if price_val is None:
            price_val = (
                (abs(amount_val) / abs(liters)).quantize(Q2, rounding=ROUND_HALF_UP)
                if liters != 0
                else Decimal("0.00")
            )

        fuel_raw = row.get(col_map["fuel_type"], "").strip() if "fuel_type" in col_map else ""
        fuel_family = classify_fuel_family(fuel_raw)

        plate_raw = row.get(col_map["vehicle_plate"], "").strip() if "vehicle_plate" in col_map else ""
        driver_raw = row.get(col_map["driver"], "").strip() if "driver" in col_map else ""
        station_raw = row.get(col_map["station"], "").strip() if "station" in col_map else ""
        tx_id_raw = row.get(col_map["tx_id"], "").strip() if "tx_id" in col_map else f"ROW-{idx}"

        inline_tank = (
            parse_decimal(row.get(col_map["tank_capacity_liters"], ""))
            if "tank_capacity_liters" in col_map
            else None
        )
        inline_expected = (
            row.get(col_map["expected_fuel_type"], "").strip() if "expected_fuel_type" in col_map else ""
        )
        inline_night: bool | None = None
        if "night_shift" in col_map:
            raw_shift = row.get(col_map["night_shift"], "").strip()
            if raw_shift != "":
                inline_night = parse_bool_shift(raw_shift)

        transactions.append(
            FuelTransaction(
                row_index=idx,
                tx_id=tx_id_raw,
                card_number=card_raw,
                card_key=normalize_card_key(card_raw),
                tx_datetime=tx_dt,
                has_time=has_time,
                fuel_type=fuel_raw,
                fuel_family=fuel_family,
                liters=liters,
                amount_rub=amount_val,
                price_rub=price_val,
                vehicle_plate=plate_raw,
                driver=driver_raw,
                station=station_raw,
                inline_tank_capacity=inline_tank,
                inline_expected_fuel=inline_expected,
                inline_night_shift=inline_night,
            )
        )
    return _net_pump_reversals(transactions)


def _expand_date_tokens(raw_dates: str) -> set[dt.date]:
    dates: set[dt.date] = set()
    for token in re.split(r"[;,\s]+", (raw_dates or "").strip()):
        if not token:
            continue
        if ".." in token:
            parts = token.split("..", 1)
            start_d = parse_date_only(parts[0])
            end_d = parse_date_only(parts[1])
            if start_d and end_d and end_d >= start_d:
                cur = start_d
                while cur <= end_d:
                    dates.add(cur)
                    cur += dt.timedelta(days=1)
        else:
            parsed = parse_date_only(token)
            if parsed:
                dates.add(parsed)
    return dates


def load_fleet(
    path: Path,
) -> tuple[dict[str, list[VehicleProfile]], dict[str, VehicleProfile], list[VehicleProfile]]:
    rows = read_table_file(path, aliases=FLEET_COLUMN_ALIASES, max_preamble_scan=20)
    if not rows:
        raise ValueError(f"Файл автопарка/путевых листов пуст: {path}")

    col_map = build_column_map(list(rows[0].keys()), FLEET_COLUMN_ALIASES)
    if "card_number" not in col_map and "vehicle_plate" not in col_map:
        raise ValueError(
            f"В файле автопарка {path} требуется колонка card_number (номер карты) или vehicle_plate (госномер)"
        )

    by_pair: dict[tuple[str, str], VehicleProfile] = {}
    by_card: dict[str, list[VehicleProfile]] = defaultdict(list)
    by_plate: dict[str, VehicleProfile] = {}
    profiles: list[VehicleProfile] = []
    profile_waybills: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for idx, row in enumerate(rows, start=2):
        if any(is_summary_row_text(v) for v in list(row.values())[:3]):
            continue
        card_raw = row.get(col_map["card_number"], "").strip() if "card_number" in col_map else ""
        plate_raw = row.get(col_map["vehicle_plate"], "").strip() if "vehicle_plate" in col_map else ""
        card_key = normalize_card_key(card_raw) if card_raw and not is_summary_row_text(card_raw) else ""
        plate_key = (
            normalize_plate_key(plate_raw)
            if plate_raw and not is_unassigned_plate(plate_raw) and not is_summary_row_text(plate_raw)
            else ""
        )
        if not card_key and not plate_key:
            continue

        # Key profiles by (card_key, plate_key) so pool/rotated cards never overwrite vehicles
        profile: VehicleProfile | None = None
        if card_key and plate_key:
            profile = by_pair.get((card_key, plate_key))
        elif card_key:
            profile = by_pair.get((card_key, ""))
            if profile is None and len(by_card.get(card_key, [])) == 1:
                profile = by_card[card_key][0]
        elif plate_key:
            profile = by_plate.get(plate_key)

        if profile is None:
            profile_key = f"{card_key}|{plate_key}" if (card_key and plate_key) else (card_key or plate_key)
            profile = VehicleProfile(
                key=profile_key,
                card_number=card_raw,
                card_key=card_key,
                vehicle_plate=plate_raw if not is_unassigned_plate(plate_raw) else "",
                plate_key=plate_key,
            )
            profiles.append(profile)
            by_pair[(card_key, plate_key)] = profile
            if card_key and profile not in by_card[card_key]:
                by_card[card_key].append(profile)
            if plate_key:
                by_plate[plate_key] = profile
        else:
            if card_key and not profile.card_number:
                profile.card_number = card_raw
                profile.card_key = card_key
                if profile not in by_card[card_key]:
                    by_card[card_key].append(profile)
            if plate_key and not profile.vehicle_plate:
                profile.vehicle_plate = plate_raw
                profile.plate_key = plate_key
                by_plate[plate_key] = profile

        if "vehicle_model" in col_map and row.get(col_map["vehicle_model"], "").strip():
            profile.vehicle_model = row[col_map["vehicle_model"]].strip()
        if "driver" in col_map and row.get(col_map["driver"], "").strip():
            profile.driver = row[col_map["driver"]].strip()
        if "tank_capacity_liters" in col_map:
            tank = parse_decimal(row.get(col_map["tank_capacity_liters"], ""))
            if tank is not None and tank > 0:
                profile.tank_capacity_liters = tank
        if "expected_fuel_type" in col_map and row.get(col_map["expected_fuel_type"], "").strip():
            profile.expected_fuel_type = row[col_map["expected_fuel_type"]].strip()
            profile.expected_fuel_family = classify_fuel_family(profile.expected_fuel_type)

        row_norm: Decimal | None = None
        if "norm_l_100km" in col_map:
            norm = parse_decimal(row.get(col_map["norm_l_100km"], ""))
            if norm is not None and norm > 0:
                row_norm = norm
                profile.norm_l_100km = norm

        open_val = (
            parse_decimal(row.get(col_map["opening_tank_liters"], ""))
            if "opening_tank_liters" in col_map
            else None
        )
        close_val = (
            parse_decimal(row.get(col_map["closing_tank_liters"], ""))
            if "closing_tank_liters" in col_map
            else None
        )

        if "night_shift" in col_map and row.get(col_map["night_shift"], "").strip():
            if parse_bool_shift(row[col_map["night_shift"]]):
                profile.night_shift = True

        # Waybill dates and driver status
        status_raw = row.get(col_map["driver_status"], "").strip() if "driver_status" in col_map else ""
        off_duty = is_off_duty_status(status_raw)

        sort_dt: dt.datetime | None = None
        if "departure_dt" in col_map:
            raw_dep = row.get(col_map["departure_dt"], "").strip()
            if raw_dep:
                try:
                    sort_dt, _ = parse_datetime_value(raw_dep)
                except ValueError:
                    sort_dt = None

        row_dates: set[dt.date] = set()
        if "waybill_date" in col_map:
            raw_wd = row.get(col_map["waybill_date"], "").strip()
            d_single = parse_date_only(raw_wd)
            if d_single:
                row_dates.add(d_single)
                if sort_dt is None:
                    try:
                        sort_dt, _ = parse_datetime_value(raw_wd)
                    except ValueError:
                        sort_dt = dt.datetime.combine(d_single, dt.time.min)
        if "waybill_start" in col_map or "waybill_end" in col_map:
            raw_ws = row.get(col_map.get("waybill_start", ""), "").strip()
            d_start = parse_date_only(raw_ws)
            d_end = parse_date_only(row.get(col_map.get("waybill_end", ""), ""))
            if d_start and not d_end:
                d_end = d_start
            elif d_end and not d_start:
                d_start = d_end
            if d_start and d_end and d_end >= d_start:
                cur = d_start
                while cur <= d_end:
                    row_dates.add(cur)
                    cur += dt.timedelta(days=1)
                if sort_dt is None:
                    try:
                        sort_dt, _ = parse_datetime_value(raw_ws)
                    except ValueError:
                        sort_dt = dt.datetime.combine(d_start, dt.time.min)
        if "active_dates" in col_map:
            expanded = _expand_date_tokens(row.get(col_map["active_dates"], ""))
            row_dates.update(expanded)
            if sort_dt is None and expanded:
                sort_dt = dt.datetime.combine(min(expanded), dt.time.min)

        if row_dates:
            profile.has_waybill_schedule = True
            if off_duty:
                profile.off_duty_dates.update(row_dates)
            else:
                profile.active_dates.update(row_dates)
        elif off_duty:
            profile.has_waybill_schedule = True

        wb_no = row.get(col_map["waybill_number"], "").strip() if "waybill_number" in col_map else ""
        mileage_val = parse_decimal(row.get(col_map["mileage_km"], "")) if "mileage_km" in col_map else None
        odo_s = parse_decimal(row.get(col_map["odometer_start"], "")) if "odometer_start" in col_map else None
        odo_e = parse_decimal(row.get(col_map["odometer_end"], "")) if "odometer_end" in col_map else None
        if mileage_val is None and odo_s is not None and odo_e is not None and odo_e >= odo_s:
            mileage_val = odo_e - odo_s

        profile_waybills[profile.key].append(
            {
                "sort_dt": sort_dt or dt.datetime.max,
                "wb_no": wb_no,
                "orig_idx": idx,
                "open_val": open_val,
                "close_val": close_val,
                "odo_start": odo_s,
                "odo_end": odo_e,
                "mileage_val": mileage_val,
                "row_norm": row_norm,
            }
        )

    # Sort each vehicle's waybills chronologically before locking opening/closing tank balances,
    # aggregating mileage/norms, and checking sequential odometer gaps.
    for profile in profiles:
        wb_records = sorted(
            profile_waybills.get(profile.key, []),
            key=lambda r: (r["sort_dt"], r["wb_no"], r["orig_idx"]),
        )
        prev_odo_end: Decimal | None = None
        prev_wb_label = ""
        for rec in wb_records:
            wb_no = rec["wb_no"]
            wb_dedup_key = f"{wb_no}" if wb_no else f"ROW-{rec['orig_idx']}"
            if wb_dedup_key in profile.seen_waybills:
                continue
            profile.seen_waybills.add(wb_dedup_key)

            open_val = rec["open_val"]
            if open_val is not None and open_val >= 0 and profile.opening_tank_liters is None:
                profile.opening_tank_liters = open_val
            close_val = rec["close_val"]
            if close_val is not None and close_val >= 0:
                profile.closing_tank_liters = close_val

            mileage_val = rec["mileage_val"]
            if mileage_val is not None and mileage_val > 0:
                profile.mileage_km += mileage_val
                eff_row_norm = rec["row_norm"] if rec["row_norm"] is not None else profile.norm_l_100km
                if eff_row_norm is not None and eff_row_norm > 0:
                    profile.norm_base_liters += (mileage_val / Decimal("100")) * eff_row_norm

            odo_s = rec["odo_start"]
            odo_e = rec["odo_end"]
            if prev_odo_end is not None and odo_s is not None and odo_s != prev_odo_end:
                profile.odometer_gaps.append(
                    {
                        "prev_waybill": prev_wb_label,
                        "curr_waybill": wb_dedup_key,
                        "prev_odometer_end": str(q2(prev_odo_end)),
                        "curr_odometer_start": str(q2(odo_s)),
                        "gap_km": str(q2(odo_s - prev_odo_end)),
                    }
                )
            if odo_e is not None:
                prev_odo_end = odo_e
                prev_wb_label = wb_dedup_key

    return dict(by_card), by_plate, profiles


def _resolve_profile_for_tx(
    tx: FuelTransaction,
    fleet_by_card: dict[str, Any],
    fleet_by_plate: dict[str, VehicleProfile],
) -> VehicleProfile | None:
    tx_plate_key = (
        normalize_plate_key(tx.vehicle_plate)
        if tx.vehicle_plate and not is_unassigned_plate(tx.vehicle_plate)
        else ""
    )
    raw_candidates = fleet_by_card.get(tx.card_key)
    candidates: list[VehicleProfile] = []
    if isinstance(raw_candidates, list):
        candidates = raw_candidates
    elif isinstance(raw_candidates, VehicleProfile):
        candidates = [raw_candidates]

    if candidates:
        # 1. Exact (card, plate) match if transaction carries a plate
        if tx_plate_key:
            for cand in candidates:
                if cand.plate_key == tx_plate_key:
                    return cand
        # 2. For pool/rotated cards (multiple vehicles on one card), match by waybill date:
        #    an active waybill on ANY vehicle wins over an off-duty mark on another vehicle
        if len(candidates) > 1:
            tx_date = tx.tx_datetime.date()
            for cand in candidates:
                if tx_date in cand.active_dates:
                    return cand
            for cand in candidates:
                if tx_date in cand.off_duty_dates:
                    return cand
        # 3. Single profile for this card (or first candidate if plate wasn't specified)
        if not tx_plate_key or len(candidates) == 1:
            return candidates[0]

    if tx_plate_key:
        return fleet_by_plate.get(tx_plate_key)
    return None


def run_audit(
    transactions: list[FuelTransaction],
    fleet_by_card: dict[str, Any] | None = None,
    fleet_by_plate: dict[str, VehicleProfile] | None = None,
    fleet_profiles: list[VehicleProfile] | None = None,
) -> dict[str, Any]:
    has_fleet = fleet_profiles is not None
    fleet_by_card = fleet_by_card or {}
    fleet_by_plate = fleet_by_plate or {}
    fleet_profiles = fleet_profiles or []

    findings: list[Finding] = []
    vehicle_totals_liters: dict[str, Decimal] = defaultdict(lambda: Decimal("0"))
    vehicle_totals_rub: dict[str, Decimal] = defaultdict(lambda: Decimal("0"))
    tx_by_card: dict[str, list[tuple[FuelTransaction, VehicleProfile | None]]] = defaultdict(list)

    # Track per-transaction and per-vehicle deduplicated excess losses
    tx_excess_map: dict[str, tuple[str | None, Decimal, Decimal]] = {}
    vehicle_norm_excess_map: dict[str, tuple[Decimal, Decimal]] = {}

    def record_tx_excess(
        tx_uid: str,
        v_key: str | None,
        exc_l: Decimal,
        exc_r: Decimal,
        cap_l: Decimal,
        cap_r: Decimal,
    ) -> None:
        if exc_l <= Decimal("0") and exc_r <= Decimal("0"):
            return
        clamped_l = min(exc_l, cap_l) if cap_l > Decimal("0") else exc_l
        clamped_r = min(exc_r, cap_r) if cap_r > Decimal("0") else exc_r
        if tx_uid in tx_excess_map:
            old_v, old_l, old_r = tx_excess_map[tx_uid]
            tx_excess_map[tx_uid] = (old_v or v_key, max(old_l, clamped_l), max(old_r, clamped_r))
        else:
            tx_excess_map[tx_uid] = (v_key, clamped_l, clamped_r)

    matched_vehicle_keys: set[str] = set()
    total_liters = Decimal("0")
    total_amount_rub = Decimal("0")

    for tx in transactions:
        profile: VehicleProfile | None = None
        if has_fleet:
            profile = _resolve_profile_for_tx(tx, fleet_by_card, fleet_by_plate)
            if profile is not None:
                matched_vehicle_keys.add(profile.key)

        eff_plate = (profile.vehicle_plate if profile and profile.vehicle_plate else tx.vehicle_plate) or ""
        eff_driver = (profile.driver if profile and profile.driver else tx.driver) or ""
        eff_tank = profile.tank_capacity_liters if (profile and profile.tank_capacity_liters) else tx.inline_tank_capacity
        eff_expected_fuel = (
            profile.expected_fuel_type if (profile and profile.expected_fuel_type) else tx.inline_expected_fuel
        )
        eff_expected_family = (
            profile.expected_fuel_family
            if (profile and profile.expected_fuel_family)
            else classify_fuel_family(tx.inline_expected_fuel)
        )
        eff_night_shift = profile.night_shift if profile is not None else bool(tx.inline_night_shift)

        tx_dt_str = tx.tx_datetime.strftime("%Y-%m-%d %H:%M") if tx.has_time else tx.tx_datetime.strftime("%Y-%m-%d")
        is_fuel_tx = tx.fuel_family != "non_fuel" and tx.liters > 0
        tx_uid = f"{tx.row_index}:{tx.tx_id}"
        v_key = profile.key if profile is not None else None

        if is_fuel_tx:
            total_liters += tx.liters
            total_amount_rub += tx.amount_rub
            tx_by_card[tx.card_key].append((tx, profile))
            if profile is not None:
                vehicle_totals_liters[profile.key] += tx.liters
                vehicle_totals_rub[profile.key] += tx.amount_rub

        unit_price = (tx.amount_rub / tx.liters) if (tx.liters > 0 and tx.amount_rub > 0) else tx.price_rub

        # FUEL001: Single fueling exceeds physical vehicle tank capacity
        if is_fuel_tx and eff_tank is not None and eff_tank > 0 and tx.liters > eff_tank:
            excess_l = q2(tx.liters - eff_tank)
            excess_r = q2(excess_l * unit_price)
            record_tx_excess(tx_uid, v_key, excess_l, excess_r, q2(tx.liters), q2(tx.amount_rub))
            findings.append(
                Finding(
                    rule_id="FUEL001",
                    severity="critical",
                    card_number=tx.card_number,
                    vehicle_plate=eff_plate,
                    driver=eff_driver,
                    tx_datetime=tx_dt_str,
                    liters=tx.liters,
                    amount_rub=tx.amount_rub,
                    excess_liters=excess_l,
                    excess_rub=excess_r,
                    message=(
                        f"Разовая заправка {q2(tx.liters)} л превышает объём бака {q2(eff_tank)} л "
                        f"на {excess_l} л ({excess_r} руб.): признак слива в канистру."
                    ),
                    details={
                        "tx_id": tx.tx_id,
                        "tank_capacity_liters": str(q2(eff_tank)),
                        "station": tx.station,
                    },
                )
            )

        # FUEL002: Wrong fuel grade poured (petrol vs diesel vs gas, or petrol octane mismatch)
        if (
            is_fuel_tx
            and eff_expected_family in ("petrol", "diesel", "gas")
            and tx.fuel_family in ("petrol", "diesel", "gas")
        ):
            if tx.fuel_family != eff_expected_family:
                record_tx_excess(tx_uid, v_key, q2(tx.liters), q2(tx.amount_rub), q2(tx.liters), q2(tx.amount_rub))
                findings.append(
                    Finding(
                        rule_id="FUEL002",
                        severity="critical",
                        card_number=tx.card_number,
                        vehicle_plate=eff_plate,
                        driver=eff_driver,
                        tx_datetime=tx_dt_str,
                        liters=tx.liters,
                        amount_rub=tx.amount_rub,
                        excess_liters=q2(tx.liters),
                        excess_rub=q2(tx.amount_rub),
                        message=(
                            f"Залито несовместимое топливо '{tx.fuel_type}' ({tx.fuel_family}) "
                            f"при штатном топливе ТС '{eff_expected_fuel}' ({eff_expected_family})."
                        ),
                        details={
                            "subrule": "fuel_family_mismatch",
                            "tx_id": tx.tx_id,
                            "poured_fuel": tx.fuel_type,
                            "poured_family": tx.fuel_family,
                            "expected_fuel": eff_expected_fuel,
                            "expected_family": eff_expected_family,
                        },
                    )
                )
            elif tx.fuel_family == "petrol":
                poured_oct = extract_petrol_octane(tx.fuel_type)
                expected_oct = extract_petrol_octane(eff_expected_fuel)
                if poured_oct is not None and expected_oct is not None and poured_oct != expected_oct:
                    record_tx_excess(tx_uid, v_key, q2(tx.liters), q2(tx.amount_rub), q2(tx.liters), q2(tx.amount_rub))
                    findings.append(
                        Finding(
                            rule_id="FUEL002",
                            severity="high",
                            card_number=tx.card_number,
                            vehicle_plate=eff_plate,
                            driver=eff_driver,
                            tx_datetime=tx_dt_str,
                            liters=tx.liters,
                            amount_rub=tx.amount_rub,
                            excess_liters=q2(tx.liters),
                            excess_rub=q2(tx.amount_rub),
                            message=(
                                f"Несоответствие октанового числа бензина: залито '{tx.fuel_type}' (АИ-{poured_oct}) "
                                f"при ограничении карты/ТС '{eff_expected_fuel}' (АИ-{expected_oct})."
                            ),
                            details={
                                "subrule": "octane_grade_mismatch",
                                "tx_id": tx.tx_id,
                                "poured_fuel": tx.fuel_type,
                                "poured_octane": poured_oct,
                                "expected_fuel": eff_expected_fuel,
                                "expected_octane": expected_oct,
                            },
                        )
                    )

        # FUEL003 (Part A): Fueling on date without active waybill / driver off-duty
        if has_fleet and is_fuel_tx and profile is not None and profile.has_waybill_schedule:
            tx_date = tx.tx_datetime.date()
            in_off_duty = tx_date in profile.off_duty_dates
            not_in_active = tx_date not in profile.active_dates
            if in_off_duty or not_in_active:
                reason = "водитель на выходном / в простое" if in_off_duty else "нет действующего путевого листа"
                record_tx_excess(tx_uid, v_key, q2(tx.liters), q2(tx.amount_rub), q2(tx.liters), q2(tx.amount_rub))
                findings.append(
                    Finding(
                        rule_id="FUEL003",
                        severity="critical",
                        card_number=tx.card_number,
                        vehicle_plate=eff_plate,
                        driver=eff_driver,
                        tx_datetime=tx_dt_str,
                        liters=tx.liters,
                        amount_rub=tx.amount_rub,
                        excess_liters=q2(tx.liters),
                        excess_rub=q2(tx.amount_rub),
                        message=(
                            f"Заправка {q2(tx.liters)} л ({q2(tx.amount_rub)} руб.) в дату {tx_date.isoformat()}: {reason}."
                        ),
                        details={
                            "subrule": "no_active_waybill",
                            "tx_id": tx.tx_id,
                            "tx_date": tx_date.isoformat(),
                            "off_duty": in_off_duty,
                        },
                    )
                )

        # FUEL005 (Part A): Suspicious night-time fueling (00:00 - 05:00) on non-shift daytime vehicle
        if is_fuel_tx and tx.has_time:
            mins = tx.tx_datetime.hour * 60 + tx.tx_datetime.minute
            if 0 <= mins <= NIGHT_END_MINUTES and not eff_night_shift:
                findings.append(
                    Finding(
                        rule_id="FUEL005",
                        severity="medium",
                        card_number=tx.card_number,
                        vehicle_plate=eff_plate,
                        driver=eff_driver,
                        tx_datetime=tx_dt_str,
                        liters=tx.liters,
                        amount_rub=tx.amount_rub,
                        excess_liters=Decimal("0.00"),
                        excess_rub=Decimal("0.00"),
                        message=(
                            f"Ночная заправка в {tx.tx_datetime.strftime('%H:%M')} "
                            f"(окно 00:00 - 05:00) на дневном ТС без ночной смены."
                        ),
                        details={
                            "subrule": "night_fueling_daytime_vehicle",
                            "tx_id": tx.tx_id,
                            "station": tx.station,
                        },
                    )
                )

        # FUEL005 (Part B): Orphan / unassigned fuel card
        is_orphan = False
        if has_fleet:
            if profile is None or is_unassigned_plate(profile.vehicle_plate):
                is_orphan = True
        else:
            if tx.vehicle_plate and is_unassigned_plate(tx.vehicle_plate):
                is_orphan = True

        if is_orphan and is_fuel_tx:
            record_tx_excess(tx_uid, v_key, q2(tx.liters), q2(tx.amount_rub), q2(tx.liters), q2(tx.amount_rub))
            findings.append(
                Finding(
                    rule_id="FUEL005",
                    severity="medium",
                    card_number=tx.card_number,
                    vehicle_plate=eff_plate,
                    driver=eff_driver,
                    tx_datetime=tx_dt_str,
                    liters=tx.liters,
                    amount_rub=tx.amount_rub,
                    excess_liters=q2(tx.liters),
                    excess_rub=q2(tx.amount_rub),
                    message=(
                        f"Транзакция по бесхозной (незакреплённой за ТС) топливной карте {tx.card_number}: "
                        f"{q2(tx.liters)} л ({q2(tx.amount_rub)} руб.)."
                    ),
                    details={
                        "subrule": "orphan_card",
                        "tx_id": tx.tx_id,
                    },
                )
            )

    # FUEL004: Rapid repeat fueling on the same card within <= 60 minutes
    for card_key, items in tx_by_card.items():
        timed_items = [(t, p) for t, p in items if t.has_time]
        timed_items.sort(key=lambda pair: (pair[0].tx_datetime, pair[0].row_index))
        for prev_pair, curr_pair in zip(timed_items, timed_items[1:]):
            prev_tx, _ = prev_pair
            curr_tx, curr_prof = curr_pair
            delta_sec = (curr_tx.tx_datetime - prev_tx.tx_datetime).total_seconds()
            delta_min = Decimal(str(delta_sec)) / Decimal("60")
            if Decimal("0") <= delta_min <= Decimal(str(REPEAT_WINDOW_MINUTES)):
                eff_plate = (
                    curr_prof.vehicle_plate if curr_prof and curr_prof.vehicle_plate else curr_tx.vehicle_plate
                ) or ""
                eff_driver = (curr_prof.driver if curr_prof and curr_prof.driver else curr_tx.driver) or ""
                delta_min_q = q2(delta_min)
                curr_uid = f"{curr_tx.row_index}:{curr_tx.tx_id}"
                curr_v_key = curr_prof.key if curr_prof is not None else None
                record_tx_excess(
                    curr_uid,
                    curr_v_key,
                    q2(curr_tx.liters),
                    q2(curr_tx.amount_rub),
                    q2(curr_tx.liters),
                    q2(curr_tx.amount_rub),
                )
                findings.append(
                    Finding(
                        rule_id="FUEL004",
                        severity="high",
                        card_number=curr_tx.card_number,
                        vehicle_plate=eff_plate,
                        driver=eff_driver,
                        tx_datetime=curr_tx.tx_datetime.strftime("%Y-%m-%d %H:%M"),
                        liters=curr_tx.liters,
                        amount_rub=curr_tx.amount_rub,
                        excess_liters=q2(curr_tx.liters),
                        excess_rub=q2(curr_tx.amount_rub),
                        message=(
                            f"Повторная заправка по карте {curr_tx.card_number} через {delta_min_q} мин "
                            f"(порог <= {REPEAT_WINDOW_MINUTES} мин): предыдущая в "
                            f"{prev_tx.tx_datetime.strftime('%Y-%m-%d %H:%M')}."
                        ),
                        details={
                            "prev_tx_id": prev_tx.tx_id,
                            "curr_tx_id": curr_tx.tx_id,
                            "prev_datetime": prev_tx.tx_datetime.strftime("%Y-%m-%d %H:%M"),
                            "delta_minutes": str(delta_min_q),
                        },
                    )
                )

    # FUEL003 (Part B): Total vehicle fuel exceeding Mintrans norm (per-waybill norm * 1.10, with optional tank balances)
    vehicle_norms: list[dict[str, Any]] = []
    if has_fleet:
        for profile in fleet_profiles:
            purchased_l = vehicle_totals_liters.get(profile.key, Decimal("0"))
            actual_rub = vehicle_totals_rub.get(profile.key, Decimal("0"))
            has_tank_bal = (
                profile.opening_tank_liters is not None or profile.closing_tank_liters is not None
            )
            if has_tank_bal:
                open_l = profile.opening_tank_liters or Decimal("0")
                close_l = profile.closing_tank_liters or Decimal("0")
                actual_l = max(purchased_l + open_l - close_l, Decimal("0"))
            else:
                open_l = None
                close_l = None
                actual_l = purchased_l

            base_norm_l = profile.norm_base_liters
            if base_norm_l <= Decimal("0") and profile.mileage_km > 0 and profile.norm_l_100km is not None and profile.norm_l_100km > 0:
                base_norm_l = (profile.mileage_km / Decimal("100")) * profile.norm_l_100km

            if profile.mileage_km > 0 and base_norm_l > Decimal("0"):
                allowed_exact = base_norm_l * MINTRANS_TOLERANCE
                allowed_q = q2(allowed_exact)
                eff_norm = (base_norm_l * Decimal("100")) / profile.mileage_km
                avg_price = (actual_rub / purchased_l) if purchased_l > 0 else Decimal("0")
                if actual_l > allowed_exact:
                    excess_l = q2(actual_l - allowed_exact)
                    excess_r = q2(excess_l * avg_price)
                    status = "over_norm"
                    vehicle_norm_excess_map[profile.key] = (excess_l, excess_r)
                    bal_note = (
                        f" (с учётом остатков бака: +{q2(open_l or Decimal('0'))} / -{q2(close_l or Decimal('0'))} л)"
                        if has_tank_bal
                        else ""
                    )
                    details_norm: dict[str, Any] = {
                        "subrule": "mintrans_norm_exceeded",
                        "mileage_km": str(q2(profile.mileage_km)),
                        "norm_l_100km": str(q2(eff_norm)),
                        "allowed_liters": str(allowed_q),
                        "actual_liters": str(q2(actual_l)),
                        "purchased_liters": str(q2(purchased_l)),
                        "avg_price_rub": str(q2(avg_price)),
                    }
                    if has_tank_bal:
                        details_norm["opening_tank_liters"] = str(q2(open_l or Decimal("0")))
                        details_norm["closing_tank_liters"] = str(q2(close_l or Decimal("0")))
                    findings.append(
                        Finding(
                            rule_id="FUEL003",
                            severity="critical",
                            card_number=profile.card_number,
                            vehicle_plate=profile.vehicle_plate,
                            driver=profile.driver,
                            tx_datetime="period_total",
                            liters=q2(actual_l),
                            amount_rub=q2(actual_rub),
                            excess_liters=excess_l,
                            excess_rub=excess_r,
                            message=(
                                f"Перерасход ГСМ по норме Минтранса для ТС {profile.vehicle_plate or profile.card_number}: "
                                f"факт {q2(actual_l)} л{bal_note} > норма с допуском (+10%) {allowed_q} л "
                                f"(пробег {q2(profile.mileage_km)} км, ср. норма {q2(eff_norm)} л/100 км). "
                                f"Перерасход: {excess_l} л ({excess_r} руб.)."
                            ),
                            details=details_norm,
                        )
                    )
                else:
                    excess_l = Decimal("0.00")
                    excess_r = Decimal("0.00")
                    status = "ok"

                norm_entry: dict[str, Any] = {
                    "vehicle_plate": profile.vehicle_plate,
                    "card_number": profile.card_number,
                    "driver": profile.driver,
                    "mileage_km": str(q2(profile.mileage_km)),
                    "norm_l_100km": str(q2(eff_norm)),
                    "allowed_liters": str(allowed_q),
                    "actual_liters": str(q2(actual_l)),
                    "excess_liters": str(excess_l),
                    "excess_rub": str(excess_r),
                    "status": status,
                }
                if has_tank_bal:
                    norm_entry["purchased_liters"] = str(q2(purchased_l))
                    norm_entry["opening_tank_liters"] = str(q2(open_l or Decimal("0")))
                    norm_entry["closing_tank_liters"] = str(q2(close_l or Decimal("0")))
                vehicle_norms.append(norm_entry)

            for gap in profile.odometer_gaps:
                findings.append(
                    Finding(
                        rule_id="FUEL003",
                        severity="high",
                        card_number=profile.card_number,
                        vehicle_plate=profile.vehicle_plate,
                        driver=profile.driver,
                        tx_datetime="waybill_sequence",
                        liters=Decimal("0.00"),
                        amount_rub=Decimal("0.00"),
                        excess_liters=Decimal("0.00"),
                        excess_rub=Decimal("0.00"),
                        message=(
                            f"Разрыв показаний одометра между путевыми листами {gap['prev_waybill']} "
                            f"(кон. {gap['prev_odometer_end']} км) и {gap['curr_waybill']} "
                            f"(нач. {gap['curr_odometer_start']} км): дельта {gap['gap_km']} км."
                        ),
                        details={
                            "subrule": "odometer_gap",
                            **gap,
                        },
                    )
                )

    severity_order = {"critical": 0, "high": 1, "medium": 2}
    findings.sort(key=lambda f: (severity_order.get(f.severity, 9), f.rule_id, f.tx_datetime, f.card_number))

    by_severity = {"critical": 0, "high": 0, "medium": 0}
    by_rule = {f"FUEL00{i}": 0 for i in range(1, 6)}

    for f in findings:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1

    # Deduplicated total excess: per-transaction max, then per-vehicle max(sum_tx_excess, norm_excess)
    veh_tx_l: dict[str, Decimal] = defaultdict(lambda: Decimal("0"))
    veh_tx_r: dict[str, Decimal] = defaultdict(lambda: Decimal("0"))
    orphan_l = Decimal("0")
    orphan_r = Decimal("0")
    for _, (v_key, exc_l, exc_r) in tx_excess_map.items():
        if v_key is not None:
            veh_tx_l[v_key] += exc_l
            veh_tx_r[v_key] += exc_r
        else:
            orphan_l += exc_l
            orphan_r += exc_r

    est_excess_liters = orphan_l
    est_excess_rub = orphan_r
    all_v_keys = set(veh_tx_l.keys()) | set(vehicle_norm_excess_map.keys())
    for vk in all_v_keys:
        tx_l = veh_tx_l.get(vk, Decimal("0"))
        tx_r = veh_tx_r.get(vk, Decimal("0"))
        norm_l, norm_r = vehicle_norm_excess_map.get(vk, (Decimal("0"), Decimal("0")))
        est_excess_liters += max(tx_l, norm_l)
        est_excess_rub += max(tx_r, norm_r)

    unique_cards = len({t.card_key for t in transactions})
    strict_failed = (by_severity["critical"] + by_severity["high"]) > 0

    return {
        "summary": {
            "transactions_count": len(transactions),
            "unique_cards": unique_cards,
            "fleet_provided": has_fleet,
            "matched_vehicles": len(matched_vehicle_keys),
            "total_liters": str(q2(total_liters)),
            "total_amount_rub": str(q2(total_amount_rub)),
            "findings_count": len(findings),
            "by_severity": by_severity,
            "by_rule": by_rule,
            "estimated_excess_liters": str(q2(est_excess_liters)),
            "estimated_excess_rub": str(q2(est_excess_rub)),
            "strict_failed": strict_failed,
        },
        "vehicle_norms": vehicle_norms,
        "findings": [f.to_dict() for f in findings],
    }


def write_reports(report: dict[str, Any], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. JSON
    json_path = out_dir / "fuel_waybill_audit.json"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    # 2. CSV (UTF-8-sig + Formula Injection protection)
    csv_path = out_dir / "fuel_waybill_audit.csv"
    fieldnames = [
        "rule_id",
        "severity",
        "card_number",
        "vehicle_plate",
        "driver",
        "tx_datetime",
        "liters",
        "amount_rub",
        "excess_liters",
        "excess_rub",
        "message",
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, delimiter=";")
        writer.writeheader()
        for item in report["findings"]:
            safe_row = {col: sanitize_csv_cell(item.get(col, "")) for col in fieldnames}
            writer.writerow(safe_row)

    # 3. Markdown
    md_path = out_dir / "fuel_waybill_audit.md"
    md_path.write_text(render_markdown(report), encoding="utf-8")


def _md_escape(value: Any) -> str:
    return str(value or "").replace("|", "\\|").replace("\n", " ")


def render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines: list[str] = [
        "# Отчёт аудита топливных карт и путевых листов",
        "",
        "## Сводка",
        "",
        "| Показатель | Значение |",
        "| --- | --- |",
        f"| Транзакций проверено | {s['transactions_count']} |",
        f"| Уникальных топливных карт | {s['unique_cards']} |",
        f"| Реестр автопарка и ПЛ (`--fleet`) | {'Да' if s['fleet_provided'] else 'Нет'} |",
        f"| Сопоставлено ТС | {s['matched_vehicles']} |",
        f"| Общий объём ГСМ, л | {s['total_liters']} |",
        f"| Общая сумма ГСМ, руб. | {s['total_amount_rub']} |",
        f"| Выявлено нарушений | {s['findings_count']} (critical: {s['by_severity']['critical']}, high: {s['by_severity']['high']}, medium: {s['by_severity']['medium']}) |",
        f"| Суммарная оценка потерь / перерасхода, л | {s['estimated_excess_liters']} |",
        f"| Суммарная оценка потерь / перерасхода, руб. | {s['estimated_excess_rub']} |",
        "",
        "Оценка потерь дедуплицирована: одна транзакция учитывается один раз (максимум по сработавшим правилам "
        "`FUEL001`-`FUEL005`), а по каждому ТС берется большее из суммы потерь по транзакциям и перерасхода по норме "
        "Минтранса. Поэтому итог не равен сумме колонки \"Потери, руб.\" в детализации.",
        "",
        "## Нарушения по правилам",
        "",
        "| Правило | Количество |",
        "| --- | --- |",
    ]
    for rule_id in ("FUEL001", "FUEL002", "FUEL003", "FUEL004", "FUEL005"):
        lines.append(f"| `{rule_id}` | {s['by_rule'].get(rule_id, 0)} |")

    if report["vehicle_norms"]:
        lines.extend(
            [
                "",
                "## Сверка норм Минтранса (с допуском +10%)",
                "",
                "| Госномер | Карта | Пробег, км | Норма, л/100 км | Лимит (+10%), л | Факт, л | Перерасход, л | Потери, руб. | Статус |",
                "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for v in report["vehicle_norms"]:
            status_label = "ПЕРЕРАСХОД" if v["status"] == "over_norm" else "OK"
            lines.append(
                f"| {_md_escape(v['vehicle_plate'])} | {_md_escape(v['card_number'])} | {v['mileage_km']} | "
                f"{v['norm_l_100km']} | {v['allowed_liters']} | {v['actual_liters']} | "
                f"{v['excess_liters']} | {v['excess_rub']} | {status_label} |"
            )

    lines.extend(["", "## Детализация нарушений", ""])
    if not report["findings"]:
        lines.append("Нарушений по правилам `FUEL001`-`FUEL005` не выявлено.")
    else:
        lines.extend(
            [
                "| Правило | Уровень | Карта | Госномер | Водитель | Дата/время | Объём, л | Излишек, л | Потери, руб. | Описание |",
                "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for f in report["findings"]:
            lines.append(
                f"| `{f['rule_id']}` | `{f['severity']}` | {_md_escape(f['card_number'])} | "
                f"{_md_escape(f['vehicle_plate'])} | {_md_escape(f['driver'])} | {_md_escape(f['tx_datetime'])} | "
                f"{f['liters']} | {f['excess_liters']} | {f['excess_rub']} | {_md_escape(f['message'])} |"
            )

    lines.extend(
        [
            "",
            "## Рекомендации",
            "",
            "1. По всем срабатываниям `FUEL001` и `FUEL002` запросить чеки АЗС и видео с колонок, временно снизить суточные лимиты по картам.",
            "2. По `FUEL003` сверить одометры, путевые листы и отметки диспетчера/механика; зафиксировать удержание перерасхода ГСМ.",
            "3. По `FUEL004` и `FUEL005` настроить в личном кабинете процессинга (ОПТИ-24 / Лукойл / Роснефть) ограничения по числу транзакций в час, времени суток и заблокировать бесхозные карты.",
            "",
        ]
    )
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Аудит выгрузок топливных карт (ОПТИ-24 / Лукойл / Роснефть) и путевых листов."
    )
    parser.add_argument(
        "--transactions",
        required=True,
        help="Путь к файлу транзакций топливных карт (.csv, .tsv или .xlsx).",
    )
    parser.add_argument(
        "--fleet",
        default=None,
        help="Опциональный путь к файлу автопарка и путевых листов (.csv, .tsv или .xlsx).",
    )
    parser.add_argument(
        "--out-dir",
        required=True,
        help="Директория для сохранения fuel_waybill_audit.{json,md,csv}.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Вернуть код выхода 2 при наличии нарушений уровня critical или high.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 1 if exc.code != 0 else 0

    try:
        tx_path = Path(args.transactions)
        transactions = load_transactions(tx_path)

        fleet_by_card = None
        fleet_by_plate = None
        fleet_profiles = None
        if args.fleet:
            fleet_by_card, fleet_by_plate, fleet_profiles = load_fleet(Path(args.fleet))

        report = run_audit(
            transactions=transactions,
            fleet_by_card=fleet_by_card,
            fleet_by_plate=fleet_by_plate,
            fleet_profiles=fleet_profiles,
        )
        write_reports(report, Path(args.out_dir))
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"Ошибка аудита: {exc}", file=sys.stderr)
        return 1

    if args.strict and report["summary"]["strict_failed"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
