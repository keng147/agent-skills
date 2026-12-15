#!/usr/bin/env python3
"""Deterministic streaming auditor for 1C:Enterprise EnterpriseData XML packets and KD2 exchange rules."""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"
TOOL_NAME = "onec-exchange-plan-xml-audit"

ZERO_UUID = "00000000-0000-0000-0000-000000000000"
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
KPP_RE = re.compile(r"^\d{4}[0-9A-Z]{2}\d{3}$")
EXECUTE_RE = re.compile(r"(?<![A-Za-zА-Яа-яЁё0-9_])(Выполнить|Execute)\s*\(", re.IGNORECASE)
CSV_INJECTION_RE = re.compile(r"^[\s]*[=+\-@]|^[\t\r\n]")

TOLERANCE = Decimal("0.02")
TWO_PLACES = Decimal("0.01")

GUID_TAG_NAMES = {
    "Ссылка",
    "УникальныйИдентификатор",
    "GUID",
    "UUID",
    "ИдентификаторОбъекта",
    "СсылкаНаОбъект",
}
GUID_ATTR_NAMES = {"GUID", "UUID", "Ссылка", "ref"}
NATURAL_KEY_TAGS = {
    "Наименование",
    "ИНН",
    "Код",
    "Номер",
    "Дата",
    "ДанныеКлассификатора",
    "Артикул",
}
INN_TAG_NAMES = {"ИНН", "ИННКонтрагента", "ИННОрганизации"}
KPP_TAG_NAMES = {"КПП", "КППКонтрагента", "КППОрганизации"}
TABULAR_CONTAINER_TAGS = {"Товары", "Услуги", "ТабличнаяЧасть", "Строки", "Состав", "ТоварыИУслуги"}
TABULAR_ROW_TAGS = {"Строка", "Товар", "Услуга", "Позиция"}
MARKING_FLAG_TAGS = {"ПодлежитМаркировке", "МаркированныйТовар"}
MARKING_CODE_TAGS = {
    "КодыМаркировки",
    "КИЗ",
    "КодМаркировки",
    "ШтрихкодыУпаковок",
    "Маркировка",
    "Упаковки",
}
KD2_HANDLER_TAGS = {
    "ПередВыгрузкой",
    "ПослеВыгрузки",
    "ПриВыгрузке",
    "ПередЗагрузкой",
    "ПослеЗагрузки",
    "ПриЗагрузке",
    "ПередКонвертациейОбъекта",
    "ПослеКонвертацииОбъекта",
    "ПередОтправкойИнформацииОбУдалении",
    "ПослеЗагрузкиПравилОбмена",
    "ПередВыгрузкойДанных",
    "ПослеВыгрузкиДанных",
    "ПередЗагрузкойДанных",
    "ПослеЗагрузкиДанных",
    "ПередОбработкой",
    "ПослеОбработки",
    "Алгоритм",
    "Текст",
    "Обработчик",
}


@dataclass
class Finding:
    rule_id: str
    severity: str
    file: str
    object_ref: str
    field: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)
    recommendation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.file,
            "object_ref": self.object_ref,
            "field": self.field,
            "message": self.message,
            "details": self.details,
            "recommendation": self.recommendation,
        }


@dataclass
class PacketSummary:
    file: str
    file_type: str
    header: dict[str, Any] = field(default_factory=dict)
    objects_count: int = 0
    lines_count: int = 0
    pko_count: int = 0
    pvd_count: int = 0
    defined_guids: dict[str, str] = field(default_factory=dict)


def local_name(tag: str) -> str:
    """Strip XML namespace prefix from tag or attribute name."""
    if "}" in tag:
        return tag.rsplit("}", 1)[-1]
    return tag


def sanitize_csv_cell(value: Any) -> str:
    """Protect CSV output from CSV Formula Injection in spreadsheet apps."""
    text = "" if value is None else str(value)
    if CSV_INJECTION_RE.match(text):
        return "'" + text
    return text


def parse_bool(raw: str | None) -> bool | None:
    if raw is None:
        return None
    val = raw.strip().lower()
    if val in {"true", "1", "да", "yes", "истина"}:
        return True
    if val in {"false", "0", "нет", "no", "ложь"}:
        return False
    return None


def parse_decimal(raw: str | None) -> Decimal | None:
    if raw is None:
        return None
    cleaned = raw.strip().replace("\u00a0", "").replace(" ", "").replace(",", ".")
    if not cleaned:
        return None
    try:
        return Decimal(cleaned)
    except InvalidOperation:
        return None


def quantize_money(value: Decimal) -> Decimal:
    return value.quantize(TWO_PLACES, rounding=ROUND_HALF_UP)


def validate_inn(inn: str) -> tuple[bool, str]:
    """Validate 10-digit or 12-digit Russian FNS INN checksum."""
    cleaned = inn.strip()
    if not cleaned.isdigit():
        return False, "ИНН должен содержать только цифры"
    if len(cleaned) not in (10, 12):
        return False, f"некорректная длина ИНН ({len(cleaned)}, ожидается 10 или 12 цифр)"
    if set(cleaned) == {"0"}:
        return False, "ИНН состоит из одних нулей"

    digits = [int(ch) for ch in cleaned]
    if len(digits) == 10:
        weights = (2, 4, 10, 3, 5, 9, 4, 6, 8)
        checksum = sum(d * w for d, w in zip(digits[:9], weights)) % 11 % 10
        if checksum != digits[9]:
            return False, f"неверная контрольная цифра ИНН (ожидалось {checksum}, получено {digits[9]})"
        return True, ""

    weights_11 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    weights_12 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    c11 = sum(d * w for d, w in zip(digits[:10], weights_11)) % 11 % 10
    c12 = sum(d * w for d, w in zip(digits[:11], weights_12)) % 11 % 10
    if c11 != digits[10] or c12 != digits[11]:
        return (
            False,
            f"неверные контрольные цифры ИНН 12 (ожидалось {c11}{c12}, получено {digits[10]}{digits[11]})",
        )
    return True, ""


def validate_kpp(kpp: str) -> tuple[bool, str]:
    cleaned = kpp.strip()
    if not KPP_RE.match(cleaned):
        return False, "КПП не соответствует шаблону ФНС (9 символов: 4 цифры + 2 цифры/латинские буквы A-Z + 3 цифры)"
    if cleaned == "000000000":
        return False, "КПП состоит из одних нулей"
    return True, ""


def parse_vat_rate(raw: str | None) -> tuple[str, Decimal, Decimal] | None:
    """Parse 2025-2026 RF VAT rates. Returns (mode, numerator, denominator) or None."""
    if raw is None:
        return None
    norm = raw.strip().upper().replace(" ", "").replace("\u00a0", "")
    if not norm:
        return None
    if norm in {
        "БЕЗНДС",
        "НЕОБЛАГАЕТСЯ",
        "НЕОБЛАГАЕТСЯНДС",
        "НЕ_ОБЛАГАЕТСЯ_НДС",
        "0%",
        "0",
        "НДС0",
        "НДС0%",
        "НДС_0",
        "БЕЗ_НДС",
    }:
        return ("zero", Decimal("0"), Decimal("100"))

    fractional_map: dict[str, tuple[Decimal, Decimal]] = {
        "5/105": (Decimal("5"), Decimal("105")),
        "НДС5/105": (Decimal("5"), Decimal("105")),
        "НДС5_105": (Decimal("5"), Decimal("105")),
        "5_105": (Decimal("5"), Decimal("105")),
        "7/107": (Decimal("7"), Decimal("107")),
        "НДС7/107": (Decimal("7"), Decimal("107")),
        "НДС7_107": (Decimal("7"), Decimal("107")),
        "7_107": (Decimal("7"), Decimal("107")),
        "10/110": (Decimal("10"), Decimal("110")),
        "НДС10/110": (Decimal("10"), Decimal("110")),
        "НДС10_110": (Decimal("10"), Decimal("110")),
        "10_110": (Decimal("10"), Decimal("110")),
        "20/120": (Decimal("20"), Decimal("120")),
        "НДС20/120": (Decimal("20"), Decimal("120")),
        "НДС20_120": (Decimal("20"), Decimal("120")),
        "20_120": (Decimal("20"), Decimal("120")),
        "22/122": (Decimal("22"), Decimal("122")),
        "НДС22/122": (Decimal("22"), Decimal("122")),
        "НДС22_122": (Decimal("22"), Decimal("122")),
        "22_122": (Decimal("22"), Decimal("122")),
    }
    if norm in fractional_map:
        num, den = fractional_map[norm]
        return ("included", num, den)

    pct_map: dict[str, Decimal] = {
        "5%": Decimal("5"),
        "5": Decimal("5"),
        "НДС5": Decimal("5"),
        "НДС5%": Decimal("5"),
        "7%": Decimal("7"),
        "7": Decimal("7"),
        "НДС7": Decimal("7"),
        "НДС7%": Decimal("7"),
        "10%": Decimal("10"),
        "10": Decimal("10"),
        "НДС10": Decimal("10"),
        "НДС10%": Decimal("10"),
        "20%": Decimal("20"),
        "20": Decimal("20"),
        "НДС20": Decimal("20"),
        "НДС20%": Decimal("20"),
        "22%": Decimal("22"),
        "22": Decimal("22"),
        "НДС22": Decimal("22"),
        "НДС22%": Decimal("22"),
    }
    if norm in pct_map:
        return ("pct", pct_map[norm], Decimal("100"))

    return None


def find_direct_child(elem: ET.Element, names: set[str]) -> ET.Element | None:
    for child in elem:
        if local_name(child.tag) in names:
            return child
    return None


def find_direct_child_text(elem: ET.Element, names: set[str]) -> str | None:
    child = find_direct_child(elem, names)
    if child is None:
        return None
    return (child.text or "").strip()


def strip_bsl_comments(code: str) -> str:
    """Strip // BSL comments while ignoring // inside double-quoted strings (e.g. https://...)."""
    cleaned_lines: list[str] = []
    for line in code.splitlines():
        in_str = False
        cut_idx: int | None = None
        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            if ch == '"':
                if in_str and i + 1 < n and line[i + 1] == '"':
                    i += 2
                    continue
                in_str = not in_str
                i += 1
                continue
            if not in_str and ch == "/" and i + 1 < n and line[i + 1] == "/":
                cut_idx = i
                break
            i += 1
        cleaned_lines.append(line if cut_idx is None else line[:cut_idx])
    return "\n".join(cleaned_lines)


def _has_valid_key_props(container: ET.Element, guid_node: ET.Element | None = None) -> bool:
    """Return True if container has valid non-empty КлючевыеСвойства or direct XDTO natural keys."""
    if local_name(container.tag) == "КлючевыеСвойства":
        key_props: ET.Element | None = container
    else:
        key_props = find_direct_child(container, {"КлючевыеСвойства"})
    if key_props is not None:
        for child in key_props:
            if child is guid_node:
                continue
            cname = local_name(child.tag)
            if cname in GUID_TAG_NAMES:
                continue
            if (child.text or "").strip():
                return True
            if any((sub.text or "").strip() for sub in child.iter()):
                return True

    # Also recognize direct XDTO natural key children on EnterpriseData object references alongside <Ссылка>
    for child in container:
        if child is guid_node:
            continue
        cname = local_name(child.tag)
        if cname in NATURAL_KEY_TAGS:
            if (child.text or "").strip():
                return True
            if any((sub.text or "").strip() for sub in child.iter()):
                return True
    return False


def _extract_primary_guid_element(obj_elem: ET.Element) -> ET.Element | None:
    for child in obj_elem:
        cname = local_name(child.tag)
        if cname in GUID_TAG_NAMES and len(child) == 0:
            return child
    key_props = find_direct_child(obj_elem, {"КлючевыеСвойства"})
    if key_props is not None:
        for child in key_props:
            cname = local_name(child.tag)
            if cname in GUID_TAG_NAMES and len(child) == 0:
                return child
    return None


def _is_document_object(obj_tag: str, obj_elem: ET.Element) -> bool:
    if obj_tag.startswith("Документ."):
        return True
    key_props = find_direct_child(obj_elem, {"КлючевыеСвойства"})
    if key_props is not None:
        child_names = {local_name(c.tag) for c in key_props}
        if "Номер" in child_names or "Дата" in child_names:
            return True
    return False


def _has_nonempty_marking_code(elem: ET.Element) -> bool:
    for child in elem.iter():
        cname = local_name(child.tag)
        if cname in MARKING_CODE_TAGS:
            if (child.text or "").strip():
                return True
            for sub in child.iter():
                if sub is not child and (sub.text or "").strip():
                    return True
    return False


def _audit_enterprise_object(
    obj_elem: ET.Element,
    file_label: str,
    defined_guids: dict[str, str],
    referenced_guids: list[tuple[str, str, str, bool]],
    findings: list[Finding],
) -> int:
    """Audit a single EnterpriseData object element. Returns tabular lines scanned."""
    obj_tag = local_name(obj_elem.tag)
    primary_guid_elem = _extract_primary_guid_element(obj_elem)
    primary_guid_raw = (primary_guid_elem.text or "").strip() if primary_guid_elem is not None else ""
    primary_guid_attr = ""
    if not primary_guid_raw:
        for ak, av in obj_elem.attrib.items():
            if local_name(ak) in GUID_ATTR_NAMES and av.strip():
                primary_guid_attr = av.strip()
                break
    primary_guid = primary_guid_raw or primary_guid_attr
    obj_ref = f"{obj_tag}[{primary_guid or 'no-guid'}]"

    if primary_guid and UUID_RE.match(primary_guid) and primary_guid.lower() != ZERO_UUID:
        defined_guids[primary_guid.lower()] = obj_tag

    # Walk all descendants for EDX001 (GUIDs), EDX002 (INN/KPP + intra-packet refs)
    def walk(node: ET.Element, path_parts: list[str], parent_node: ET.Element | None = None) -> None:
        node_name = local_name(node.tag)
        cur_path = "/".join(path_parts)

        # Check GUID attributes
        for ak, av in node.attrib.items():
            aname = local_name(ak)
            if aname in GUID_ATTR_NAMES:
                val = av.strip()
                if not val:
                    findings.append(
                        Finding(
                            rule_id="EDX001",
                            severity="critical",
                            file=file_label,
                            object_ref=obj_ref,
                            field=f"{cur_path}@{aname}",
                            message="Пустой GUID в атрибуте XML.",
                            details={"attribute": aname, "value": val},
                            recommendation="Заполните валидный UUID v4/v1 перед выгрузкой пакета.",
                        )
                    )
                elif val.lower() == ZERO_UUID:
                    findings.append(
                        Finding(
                            rule_id="EDX001",
                            severity="critical",
                            file=file_label,
                            object_ref=obj_ref,
                            field=f"{cur_path}@{aname}",
                            message=f"Нулевой GUID ({ZERO_UUID}) в атрибуте XML.",
                            details={"attribute": aname, "value": val},
                            recommendation="Исключите объекты с пустой ссылкой из регистрации плана обмена.",
                        )
                    )
                elif not UUID_RE.match(val):
                    findings.append(
                        Finding(
                            rule_id="EDX001",
                            severity="critical",
                            file=file_label,
                            object_ref=obj_ref,
                            field=f"{cur_path}@{aname}",
                            message=f"Некорректный формат GUID '{val}' в атрибуте XML.",
                            details={"attribute": aname, "value": val},
                            recommendation="Проверьте правила сериализации UUID в 1С.",
                        )
                    )
                elif node is not obj_elem:
                    has_kp = _has_valid_key_props(node) or (
                        parent_node is not None and _has_valid_key_props(parent_node)
                    )
                    referenced_guids.append((val.lower(), obj_ref, f"{cur_path}@{aname}", has_kp))

        # Leaf element checks
        if len(node) == 0:
            text_val = (node.text or "").strip()

            # EDX001: GUID tags
            is_guid_tag = node_name in GUID_TAG_NAMES or (
                node_name.endswith("Ссылка") and node_name != "Ссылка"
            )
            if is_guid_tag:
                if not text_val:
                    findings.append(
                        Finding(
                            rule_id="EDX001",
                            severity="critical",
                            file=file_label,
                            object_ref=obj_ref,
                            field=cur_path,
                            message=f"Пустой GUID в элементе <{node_name}>.",
                            details={"tag": node_name, "value": text_val},
                            recommendation="Убедитесь, что ссылка объекта заполнена до выгрузки в EnterpriseData.",
                        )
                    )
                elif text_val.lower() == ZERO_UUID:
                    findings.append(
                        Finding(
                            rule_id="EDX001",
                            severity="critical",
                            file=file_label,
                            object_ref=obj_ref,
                            field=cur_path,
                            message=f"Нулевой GUID ({ZERO_UUID}) в элементе <{node_name}>.",
                            details={"tag": node_name, "value": text_val},
                            recommendation="Удалите битые/пустые ссылки из плана обмена или исправьте источник данных.",
                        )
                    )
                elif not UUID_RE.match(text_val):
                    findings.append(
                        Finding(
                            rule_id="EDX001",
                            severity="critical",
                            file=file_label,
                            object_ref=obj_ref,
                            field=cur_path,
                            message=f"Некорректный формат GUID '{text_val}' в элементе <{node_name}>.",
                            details={"tag": node_name, "value": text_val},
                            recommendation="Приведите идентификатор к формату RFC 4122 (8-4-4-4-12 hex).",
                        )
                    )
                else:
                    if node is not primary_guid_elem:
                        has_kp = (
                            parent_node is not None
                            and parent_node is not obj_elem
                            and _has_valid_key_props(parent_node, guid_node=node)
                        )
                        referenced_guids.append((text_val.lower(), obj_ref, cur_path, has_kp))

            # EDX002: INN checksum
            if node_name in INN_TAG_NAMES and text_val:
                ok_inn, reason = validate_inn(text_val)
                if not ok_inn:
                    findings.append(
                        Finding(
                            rule_id="EDX002",
                            severity="critical",
                            file=file_label,
                            object_ref=obj_ref,
                            field=cur_path,
                            message=f"Невалидный ИНН '{text_val}': {reason}.",
                            details={"inn": text_val, "reason": reason},
                            recommendation="Исправьте ИНН контрагента/организации в базе-источнике 1С.",
                        )
                    )

            # EDX002: KPP format
            if node_name in KPP_TAG_NAMES and text_val:
                ok_kpp, reason = validate_kpp(text_val)
                if not ok_kpp:
                    findings.append(
                        Finding(
                            rule_id="EDX002",
                            severity="critical",
                            file=file_label,
                            object_ref=obj_ref,
                            field=cur_path,
                            message=f"Невалидный КПП '{text_val}': {reason}.",
                            details={"kpp": text_val, "reason": reason},
                            recommendation="Проверьте и исправьте КПП (9 символов по стандарту ФНС).",
                        )
                    )

        for child in node:
            walk(child, path_parts + [local_name(child.tag)], parent_node=node)

    walk(obj_elem, [obj_tag], parent_node=None)

    # EDX002: Mandatory key properties (Номер, Дата) on documents
    if _is_document_object(obj_tag, obj_elem):
        key_props = find_direct_child(obj_elem, {"КлючевыеСвойства"})
        num_val = (
            find_direct_child_text(key_props, {"Номер"}) if key_props is not None else None
        ) or find_direct_child_text(obj_elem, {"Номер"})
        date_val = (
            find_direct_child_text(key_props, {"Дата"}) if key_props is not None else None
        ) or find_direct_child_text(obj_elem, {"Дата"})

        if not num_val:
            findings.append(
                Finding(
                    rule_id="EDX002",
                    severity="critical",
                    file=file_label,
                    object_ref=obj_ref,
                    field=f"{obj_tag}/КлючевыеСвойства/Номер",
                    message="Отсутствует или пуст обязательный ключевой реквизит документа <Номер>.",
                    details={"field": "Номер"},
                    recommendation="Заполните номер документа перед выгрузкой в пакет обмена.",
                )
            )
        if not date_val or date_val.startswith("0001-01-01"):
            findings.append(
                Finding(
                    rule_id="EDX002",
                    severity="critical",
                    file=file_label,
                    object_ref=obj_ref,
                    field=f"{obj_tag}/КлючевыеСвойства/Дата",
                    message=f"Отсутствует, пуста или нулевая обязательная дата документа <Дата> ('{date_val or ''}').",
                    details={"field": "Дата", "value": date_val or ""},
                    recommendation="Установите корректную дату документа в информационной базе 1С.",
                )
            )

    # EDX003 & EDX006: Tabular math, VAT 2025-2026, header sum, Chestny ZNAK marking
    settlement = find_direct_child(obj_elem, {"ДанныеВзаиморасчетов"})
    doc_vat_included = parse_bool(
        find_direct_child_text(obj_elem, {"СуммаВключаетНДС", "ЦенаВключаетНДС"})
        or (
            find_direct_child_text(settlement, {"СуммаВключаетНДС", "ЦенаВключаетНДС"})
            if settlement is not None
            else None
        )
    )
    doc_total_raw = find_direct_child_text(obj_elem, {"СуммаДокумента"}) or (
        find_direct_child_text(settlement, {"СуммаДокумента", "Сумма"})
        if settlement is not None
        else None
    )
    doc_total = parse_decimal(doc_total_raw)

    # Check if document has top-level marking codes block (e.g. ШтрихкодыУпаковок)
    doc_level_marking_block = find_direct_child(obj_elem, {"ШтрихкодыУпаковок", "КодыМаркировки"})
    doc_has_top_marking = (
        doc_level_marking_block is not None and _has_nonempty_marking_code(doc_level_marking_block)
    )

    lines_scanned = 0
    total_line_sum = Decimal("0.00")
    total_line_vat = Decimal("0.00")
    total_line_vsego = Decimal("0.00")
    has_any_line_sum = False
    all_lines_have_vsego = True

    for container in obj_elem:
        cname = local_name(container.tag)
        if cname not in TABULAR_CONTAINER_TAGS:
            continue
        row_idx = 0
        for row in container:
            rname = local_name(row.tag)
            if rname not in TABULAR_ROW_TAGS:
                continue
            row_idx += 1
            lines_scanned += 1
            row_field_prefix = f"{obj_tag}/{cname}/{rname}[{row_idx}]"

            qty = parse_decimal(find_direct_child_text(row, {"Количество"}))
            price = parse_decimal(find_direct_child_text(row, {"Цена"}))
            line_sum = parse_decimal(find_direct_child_text(row, {"Сумма"}))
            discount = parse_decimal(find_direct_child_text(row, {"СуммаСкидки", "Скидка"})) or Decimal("0")
            line_vat = parse_decimal(find_direct_child_text(row, {"СуммаНДС"}))
            line_vsego = parse_decimal(find_direct_child_text(row, {"Всего"}))
            vat_rate_raw = find_direct_child_text(row, {"СтавкаНДС"})

            if line_sum is not None:
                has_any_line_sum = True
                total_line_sum += line_sum
            if line_vat is not None:
                total_line_vat += line_vat
            if line_vsego is not None:
                total_line_vsego += line_vsego
            else:
                all_lines_have_vsego = False

            # EDX003: Количество * Цена (- Скидка) == Сумма
            if qty is not None and price is not None and line_sum is not None:
                expected_sum = quantize_money(qty * price - discount)
                diff = abs(line_sum - expected_sum)
                if diff > TOLERANCE:
                    findings.append(
                        Finding(
                            rule_id="EDX003",
                            severity="critical",
                            file=file_label,
                            object_ref=obj_ref,
                            field=f"{row_field_prefix}/Сумма",
                            message=(
                                f"Расхождение табличной суммы в строке {row_idx}: "
                                f"Количество ({qty}) * Цена ({price}) - Скидка ({discount}) = {expected_sum}, "
                                f"но в XML указано Сумма={line_sum} (разница {diff})."
                            ),
                            details={
                                "row": row_idx,
                                "qty": str(qty),
                                "price": str(price),
                                "discount": str(discount),
                                "expected_sum": str(expected_sum),
                                "actual_sum": str(line_sum),
                                "diff": str(diff),
                            },
                            recommendation="Пересчитайте табличную часть документа в 1С перед повторной выгрузкой.",
                        )
                    )

            # EDX003: VAT check (2025-2026 rates)
            if vat_rate_raw is not None and line_sum is not None:
                parsed_rate = parse_vat_rate(vat_rate_raw)
                if parsed_rate is None:
                    findings.append(
                        Finding(
                            rule_id="EDX003",
                            severity="critical",
                            file=file_label,
                            object_ref=obj_ref,
                            field=f"{row_field_prefix}/СтавкаНДС",
                            message=f"Нераспознанная ставка НДС '{vat_rate_raw}' в строке {row_idx}.",
                            details={"row": row_idx, "vat_rate": vat_rate_raw},
                            recommendation="Используйте стандартные ставки НДС 2025-2026 (БезНДС, 0%, 5%, 7%, 10%, 20%, 22% или расчетные).",
                        )
                    )
                elif line_vat is not None:
                    mode, num, den = parsed_rate
                    if mode == "zero":
                        expected_vat = Decimal("0.00")
                        if abs(line_vat - expected_vat) > TOLERANCE:
                            findings.append(
                                Finding(
                                    rule_id="EDX003",
                                    severity="critical",
                                    file=file_label,
                                    object_ref=obj_ref,
                                    field=f"{row_field_prefix}/СуммаНДС",
                                    message=(
                                        f"Для ставки '{vat_rate_raw}' в строке {row_idx} ожидается СуммаНДС=0.00, "
                                        f"но указано {line_vat}."
                                    ),
                                    details={
                                        "row": row_idx,
                                        "vat_rate": vat_rate_raw,
                                        "expected_vat": "0.00",
                                        "actual_vat": str(line_vat),
                                    },
                                    recommendation="Обнулите СуммаНДС или исправьте СтавкаНДС в строке документа.",
                                )
                            )
                    elif mode == "included":
                        expected_vat = quantize_money(line_sum * num / den)
                        if abs(line_vat - expected_vat) > TOLERANCE:
                            findings.append(
                                Finding(
                                    rule_id="EDX003",
                                    severity="critical",
                                    file=file_label,
                                    object_ref=obj_ref,
                                    field=f"{row_field_prefix}/СуммаНДС",
                                    message=(
                                        f"Ошибка расчета НДС в строке {row_idx} (ставка {vat_rate_raw}): "
                                        f"ожидалось {expected_vat}, указано {line_vat}."
                                    ),
                                    details={
                                        "row": row_idx,
                                        "vat_rate": vat_rate_raw,
                                        "line_sum": str(line_sum),
                                        "expected_vat": str(expected_vat),
                                        "actual_vat": str(line_vat),
                                    },
                                    recommendation="Пересчитайте СуммаНДС по расчетной ставке с округлением ROUND_HALF_UP.",
                                )
                            )
                    else:  # mode == "pct"
                        vat_included_val = quantize_money(line_sum * num / (Decimal("100") + num))
                        vat_on_top_val = quantize_money(line_sum * num / Decimal("100"))
                        if doc_vat_included is True:
                            if abs(line_vat - vat_included_val) > TOLERANCE:
                                findings.append(
                                    Finding(
                                        rule_id="EDX003",
                                        severity="critical",
                                        file=file_label,
                                        object_ref=obj_ref,
                                        field=f"{row_field_prefix}/СуммаНДС",
                                        message=(
                                            f"Ошибка НДС (НДС в сумме) в строке {row_idx} (ставка {vat_rate_raw}): "
                                            f"ожидалось {vat_included_val}, указано {line_vat}."
                                        ),
                                        details={
                                            "row": row_idx,
                                            "vat_rate": vat_rate_raw,
                                            "vat_mode": "included",
                                            "expected_vat": str(vat_included_val),
                                            "actual_vat": str(line_vat),
                                        },
                                        recommendation="Проверьте признак СуммаВключаетНДС и пересчитайте НДС в строке.",
                                    )
                                )
                        elif doc_vat_included is False:
                            if abs(line_vat - vat_on_top_val) > TOLERANCE:
                                findings.append(
                                    Finding(
                                        rule_id="EDX003",
                                        severity="critical",
                                        file=file_label,
                                        object_ref=obj_ref,
                                        field=f"{row_field_prefix}/СуммаНДС",
                                        message=(
                                            f"Ошибка НДС (НДС сверху) в строке {row_idx} (ставка {vat_rate_raw}): "
                                            f"ожидалось {vat_on_top_val}, указано {line_vat}."
                                        ),
                                        details={
                                            "row": row_idx,
                                            "vat_rate": vat_rate_raw,
                                            "vat_mode": "on_top",
                                            "expected_vat": str(vat_on_top_val),
                                            "actual_vat": str(line_vat),
                                        },
                                        recommendation="Проверьте признак СуммаВключаетНДС и пересчитайте НДС сверху.",
                                    )
                                )
                        else:
                            if (
                                abs(line_vat - vat_included_val) > TOLERANCE
                                and abs(line_vat - vat_on_top_val) > TOLERANCE
                            ):
                                findings.append(
                                    Finding(
                                        rule_id="EDX003",
                                        severity="critical",
                                        file=file_label,
                                        object_ref=obj_ref,
                                        field=f"{row_field_prefix}/СуммаНДС",
                                        message=(
                                            f"СуммаНДС={line_vat} в строке {row_idx} не соответствует ставке {vat_rate_raw} "
                                            f"(ни в сумме {vat_included_val}, ни сверху {vat_on_top_val})."
                                        ),
                                        details={
                                            "row": row_idx,
                                            "vat_rate": vat_rate_raw,
                                            "expected_vat_included": str(vat_included_val),
                                            "expected_vat_on_top": str(vat_on_top_val),
                                            "actual_vat": str(line_vat),
                                        },
                                        recommendation="Исправьте СуммаНДС или СтавкаНДС в строке документа.",
                                    )
                                )

            # EDX006: Chestny ZNAK marking codes
            req_marking = parse_bool(find_direct_child_text(row, MARKING_FLAG_TAGS))
            if req_marking is None:
                for ak, av in row.attrib.items():
                    if local_name(ak) in MARKING_FLAG_TAGS:
                        req_marking = parse_bool(av)
                        break
            if req_marking is True:
                if not _has_nonempty_marking_code(row) and not doc_has_top_marking:
                    findings.append(
                        Finding(
                            rule_id="EDX006",
                            severity="medium",
                            file=file_label,
                            object_ref=obj_ref,
                            field=f"{row_field_prefix}/КодыМаркировки",
                            message=(
                                f"В строке {row_idx} установлен признак обязательной маркировки Честный ЗНАК, "
                                "но отсутствуют коды маркировки (КодыМаркировки / КИЗ)."
                            ),
                            details={"row": row_idx},
                            recommendation="Отсканируйте и заполните коды маркировки DataMatrix (КИЗ) перед обменом и отправкой УПД.",
                        )
                    )

    # EDX003: Header СуммаДокумента vs sum of lines
    if doc_total is not None and has_any_line_sum:
        total_line_sum_q = quantize_money(total_line_sum)
        total_with_vat_q = quantize_money(total_line_sum + total_line_vat)
        if all_lines_have_vsego and total_line_vsego > Decimal("0"):
            expected_doc_total = quantize_money(total_line_vsego)
            if abs(doc_total - expected_doc_total) > TOLERANCE:
                findings.append(
                    Finding(
                        rule_id="EDX003",
                        severity="critical",
                        file=file_label,
                        object_ref=obj_ref,
                        field=f"{obj_tag}/СуммаДокумента",
                        message=(
                            f"СуммаДокумента ({doc_total}) не совпадает с итогом строк Всего ({expected_doc_total})."
                        ),
                        details={
                            "doc_total": str(doc_total),
                            "expected_total": str(expected_doc_total),
                        },
                        recommendation="Перепроведите документ в 1С для синхронизации шапки и табличной части.",
                    )
                )
        elif doc_vat_included is True:
            if abs(doc_total - total_line_sum_q) > TOLERANCE:
                findings.append(
                    Finding(
                        rule_id="EDX003",
                        severity="critical",
                        file=file_label,
                        object_ref=obj_ref,
                        field=f"{obj_tag}/СуммаДокумента",
                        message=(
                            f"СуммаДокумента ({doc_total}) не совпадает с суммой строк ({total_line_sum_q}) "
                            "при СуммаВключаетНДС=true."
                        ),
                        details={
                            "doc_total": str(doc_total),
                            "expected_total": str(total_line_sum_q),
                        },
                        recommendation="Пересчитайте СуммаДокумента по сумме строк табличной части.",
                    )
                )
        elif doc_vat_included is False:
            if abs(doc_total - total_with_vat_q) > TOLERANCE:
                findings.append(
                    Finding(
                        rule_id="EDX003",
                        severity="critical",
                        file=file_label,
                        object_ref=obj_ref,
                        field=f"{obj_tag}/СуммаДокумента",
                        message=(
                            f"СуммаДокумента ({doc_total}) не совпадает с суммой строк с НДС сверху ({total_with_vat_q}) "
                            "при СуммаВключаетНДС=false."
                        ),
                        details={
                            "doc_total": str(doc_total),
                            "expected_total": str(total_with_vat_q),
                        },
                        recommendation="Пересчитайте СуммаДокумента (Сумма строк + СуммаНДС).",
                    )
                )
        else:
            if (
                abs(doc_total - total_line_sum_q) > TOLERANCE
                and abs(doc_total - total_with_vat_q) > TOLERANCE
            ):
                findings.append(
                    Finding(
                        rule_id="EDX003",
                        severity="critical",
                        file=file_label,
                        object_ref=obj_ref,
                        field=f"{obj_tag}/СуммаДокумента",
                        message=(
                            f"СуммаДокумента ({doc_total}) не совпадает ни с суммой строк ({total_line_sum_q}), "
                            f"ни с суммой строк + НДС ({total_with_vat_q})."
                        ),
                        details={
                            "doc_total": str(doc_total),
                            "lines_sum": str(total_line_sum_q),
                            "lines_sum_plus_vat": str(total_with_vat_q),
                        },
                        recommendation="Перепроведите документ в 1С для пересчета итоговой суммы.",
                    )
                )

    return lines_scanned


def _validate_exchange_header(
    header_data: dict[str, Any] | None,
    file_label: str,
    findings: list[Finding],
) -> None:
    if header_data is None:
        findings.append(
            Finding(
                rule_id="EDX004",
                severity="high",
                file=file_label,
                object_ref="Header",
                field="Header",
                message="Отсутствует заголовок пакета обмена (<Header> / <Заголовок>).",
                details={},
                recommendation="Проверьте целостность выгрузки EnterpriseData: заголовок с MessageNo и узлами обязателен.",
            )
        )
        return

    msg_no_raw = header_data.get("MessageNo")
    rec_no_raw = header_data.get("ReceivedNo")
    sender = header_data.get("From")
    receiver = header_data.get("To")

    msg_no: int | None = None
    rec_no: int | None = None

    if msg_no_raw is None or msg_no_raw == "":
        findings.append(
            Finding(
                rule_id="EDX004",
                severity="high",
                file=file_label,
                object_ref="Header",
                field="Header/MessageNo",
                message="В заголовке пакета отсутствует обязательный номер сообщения MessageNo.",
                details=header_data,
                recommendation="Проверьте настройки плана обмена и квитанции узла-отправителя.",
            )
        )
    else:
        try:
            msg_no = int(msg_no_raw)
            if msg_no < 0:
                raise ValueError("negative")
        except ValueError:
            findings.append(
                Finding(
                    rule_id="EDX004",
                    severity="high",
                    file=file_label,
                    object_ref="Header",
                    field="Header/MessageNo",
                    message=f"Некорректное значение MessageNo: '{msg_no_raw}'.",
                    details=header_data,
                    recommendation="MessageNo должен быть целым неотрицательным числом.",
                )
            )

    if rec_no_raw is None or rec_no_raw == "":
        findings.append(
            Finding(
                rule_id="EDX004",
                severity="high",
                file=file_label,
                object_ref="Header",
                field="Header/ReceivedNo",
                message="В заголовке пакета отсутствует номер принятого сообщения ReceivedNo.",
                details=header_data,
                recommendation="Убедитесь, что узел корректно фиксирует номер последнего принятого пакета.",
            )
        )
    else:
        try:
            rec_no = int(rec_no_raw)
            if rec_no < 0:
                raise ValueError("negative")
        except ValueError:
            findings.append(
                Finding(
                    rule_id="EDX004",
                    severity="high",
                    file=file_label,
                    object_ref="Header",
                    field="Header/ReceivedNo",
                    message=f"Некорректное значение ReceivedNo: '{rec_no_raw}'.",
                    details=header_data,
                    recommendation="ReceivedNo должен быть целым неотрицательным числом.",
                )
            )

    if not sender:
        findings.append(
            Finding(
                rule_id="EDX004",
                severity="high",
                file=file_label,
                object_ref="Header",
                field="Header/From",
                message="В заголовке пакета не указан узел-отправитель (From / Отправитель).",
                details=header_data,
                recommendation="Проверьте код узла-отправителя в плане обмена 1С.",
            )
        )
    if not receiver:
        findings.append(
            Finding(
                rule_id="EDX004",
                severity="high",
                file=file_label,
                object_ref="Header",
                field="Header/To",
                message="В заголовке пакета не указан узел-получатель (To / Получатель).",
                details=header_data,
                recommendation="Проверьте код узла-получателя в плане обмена 1С.",
            )
        )
    if sender and receiver and sender == receiver:
        findings.append(
            Finding(
                rule_id="EDX004",
                severity="high",
                file=file_label,
                object_ref="Header",
                field="Header/From",
                message=f"Отправитель и получатель совпадают ('{sender}'): риск самозагрузки и петли обмена.",
                details={"From": sender, "To": receiver},
                recommendation="Назначьте уникальные коды узлам плана обмена 1С.",
            )
        )


def _find_pko_cycles(graph: dict[str, set[str]]) -> list[list[str]]:
    """Find deterministic directed cycles in KD2 PKO dependency graph."""
    cycles: list[list[str]] = []
    seen_canonical: set[tuple[str, ...]] = set()
    state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
    path: list[str] = []

    def dfs(node: str) -> None:
        state[node] = 1
        path.append(node)
        for nxt in sorted(graph.get(node, ())):
            if nxt not in graph:
                continue
            nxt_state = state.get(nxt, 0)
            if nxt_state == 1:
                idx = path.index(nxt)
                cycle_nodes = path[idx:]
                min_pos = min(range(len(cycle_nodes)), key=lambda i: cycle_nodes[i])
                canonical = tuple(cycle_nodes[min_pos:] + cycle_nodes[:min_pos])
                if canonical not in seen_canonical:
                    seen_canonical.add(canonical)
                    cycles.append(list(canonical) + [canonical[0]])
            elif nxt_state == 0:
                dfs(nxt)
        path.pop()
        state[node] = 2

    for start in sorted(graph.keys()):
        if state.get(start, 0) == 0:
            dfs(start)

    return cycles


def _in_kd2_section(name_stack: list[str], section: str) -> bool:
    """Return True if the current element's parent chain is section -> (Группа)*."""
    if not name_stack:
        return False
    idx = len(name_stack) - 1
    while idx >= 0 and name_stack[idx] == "Группа":
        idx -= 1
    return idx >= 0 and name_stack[idx] == section


def _extract_header_fields(elem: ET.Element) -> dict[str, str | None]:
    """Extract standard exchange header fields from Header or Confirmation element."""
    conf = find_direct_child(elem, {"Confirmation", "Подтверждение"})

    def _get(names: set[str]) -> str | None:
        val = find_direct_child_text(elem, names)
        if val:
            return val
        if conf is not None:
            cval = find_direct_child_text(conf, names)
            if cval:
                return cval
        return val

    return {
        "MessageNo": _get({"MessageNo", "НомерСообщения"}),
        "ReceivedNo": _get({"ReceivedNo", "НомерПринятого"}),
        "From": _get({"From", "Отправитель"}),
        "To": _get({"To", "Получатель"}),
        "Format": _get({"Format", "Формат"}),
    }


def _merge_header_data(
    existing: dict[str, Any] | None,
    incoming: dict[str, str | None],
) -> dict[str, Any]:
    if existing is None:
        return dict(incoming)
    merged = dict(existing)
    for k, v in incoming.items():
        if v is not None and v != "":
            merged[k] = v
        elif k not in merged:
            merged[k] = v
    return merged


def audit_xml_file(
    path: Path,
    findings: list[Finding],
    *,
    full_dump: bool = False,
) -> PacketSummary:
    """Stream-parse an EnterpriseData XML packet or KD2 ПравилаОбмена.xml file."""
    file_label = path.name
    root_name: str | None = None
    file_type = "enterprise_data"

    elem_stack: list[ET.Element] = []
    name_stack: list[str] = []

    # EnterpriseData state
    header_data: dict[str, Any] | None = None
    defined_guids: dict[str, str] = {}
    referenced_guids: list[tuple[str, str, str, bool]] = []
    objects_count = 0
    lines_count = 0

    # KD2 state
    pko_graph: dict[str, set[str]] = {}
    pko_count = 0
    pvd_count = 0

    body_containers = {"Body", "Тело", "Данные", "Data"}
    header_containers = {"Header", "Заголовок", "Confirmation", "Подтверждение"}
    hierarchical_props = {"Родитель", "Владелец"}

    context = ET.iterparse(str(path), events=("start", "end"))
    for event, elem in context:
        lname = local_name(elem.tag)
        if event == "start":
            if root_name is None:
                root_name = lname
                if lname == "ПравилаОбмена":
                    file_type = "kd2_rules"
            elem_stack.append(elem)
            name_stack.append(lname)
            continue

        # event == "end"
        elem_stack.pop()
        name_stack.pop()
        parent = elem_stack[-1] if elem_stack else None
        parent_name = name_stack[-1] if name_stack else None

        if file_type == "kd2_rules":
            # 1. PKO rule inside ПравилаКонвертацииОбъектов (including nested <Группа> folders)
            if lname == "Правило" and _in_kd2_section(name_stack, "ПравилаКонвертацииОбъектов"):
                pko_count += 1
                code = (
                    find_direct_child_text(elem, {"Код", "Имя"})
                    or elem.attrib.get("Код", "").strip()
                    or elem.attrib.get("Имя", "").strip()
                    or f"ПКО_{pko_count}"
                )
                refs: set[str] = set()
                # Collect property-level PKO references, exempting hierarchical self-refs (Родитель/Владелец)
                handled_ref_elems: set[int] = set()
                for prop_el in elem.iter():
                    if local_name(prop_el.tag) != "Свойство":
                        continue
                    prop_names: set[str] = set()
                    for pchild in prop_el:
                        pcname = local_name(pchild.tag)
                        if pcname in {"Источник", "Приемник", "Имя"}:
                            if (pchild.text or "").strip():
                                prop_names.add((pchild.text or "").strip())
                            if pchild.attrib.get("Имя", "").strip():
                                prop_names.add(pchild.attrib["Имя"].strip())
                    if prop_el.attrib.get("Имя", "").strip():
                        prop_names.add(prop_el.attrib["Имя"].strip())
                    is_hierarchical = bool(prop_names & hierarchical_props)
                    for rchild in prop_el.iter():
                        if local_name(rchild.tag) in {"КодПравилаКонвертации", "ПравилоКонвертации"}:
                            handled_ref_elems.add(id(rchild))
                            ref_code = (rchild.text or "").strip()
                            if ref_code and not (ref_code == code and is_hierarchical):
                                refs.add(ref_code)

                for sub in elem.iter():
                    sname = local_name(sub.tag)
                    if sname in {"КодПравилаКонвертации", "ПравилоКонвертации"} and id(sub) not in handled_ref_elems:
                        ref_code = (sub.text or "").strip()
                        if ref_code:
                            refs.add(ref_code)
                    if sname in KD2_HANDLER_TAGS and (sub.text or "").strip():
                        stripped_code = strip_bsl_comments(sub.text or "")
                        if EXECUTE_RE.search(stripped_code):
                            findings.append(
                                Finding(
                                    rule_id="EDX005",
                                    severity="high",
                                    file=file_label,
                                    object_ref=f"ПКО[{code}]",
                                    field=f"ПравилаКонвертацииОбъектов/{code}/{sname}",
                                    message=(
                                        f"Обнаружен опасный динамический вызов Выполнить()/Execute() "
                                        f"в обработчике <{sname}> ПКО '{code}'."
                                    ),
                                    details={"pko": code, "handler": sname},
                                    recommendation="Замените динамический Выполнить()/Execute() на явный типобезопасный код BSL.",
                                )
                            )
                pko_graph.setdefault(code, set()).update(refs)
                elem.clear()
                if parent is not None:
                    parent.remove(elem)

            # 2. PVD rule inside ПравилаВыгрузкиДанных (including nested <Группа> folders)
            elif lname == "Правило" and _in_kd2_section(name_stack, "ПравилаВыгрузкиДанных"):
                pvd_count += 1
                code = (
                    find_direct_child_text(elem, {"Код", "Имя"})
                    or elem.attrib.get("Код", "").strip()
                    or elem.attrib.get("Имя", "").strip()
                )
                pvd_ref = f"ПВД[{code or f'#{pvd_count}'}]"
                disabled = parse_bool(
                    find_direct_child_text(elem, {"Отключить"})
                    or elem.attrib.get("Отключить")
                )
                selection_obj = find_direct_child_text(elem, {"ОбъектВыборки"})
                pko_ref = find_direct_child_text(elem, {"ПравилоКонвертации", "КодПравилаКонвертации"})

                if disabled is True:
                    findings.append(
                        Finding(
                            rule_id="EDX005",
                            severity="high",
                            file=file_label,
                            object_ref=pvd_ref,
                            field=f"ПравилаВыгрузкиДанных/{code or pvd_count}/Отключить",
                            message=f"Отключенное правило выгрузки данных (ПВД) '{code or pvd_count}' (Отключить=true).",
                            details={"pvd": code or str(pvd_count), "disabled": True},
                            recommendation="Удалите неиспользуемое отключенное ПВД или включите его осознанно.",
                        )
                    )
                if not code or (not selection_obj and not pko_ref):
                    findings.append(
                        Finding(
                            rule_id="EDX005",
                            severity="high",
                            file=file_label,
                            object_ref=pvd_ref,
                            field=f"ПравилаВыгрузкиДанных/{code or pvd_count}",
                            message=(
                                f"Пустое ПВД '{code or pvd_count}': не заданы Код, ОбъектВыборки и ПравилоКонвертации."
                            ),
                            details={
                                "pvd": code or "",
                                "selection_object": selection_obj or "",
                                "pko_ref": pko_ref or "",
                            },
                            recommendation="Заполните объект выборки и ссылку на ПКО либо удалите пустое ПВД.",
                        )
                    )

                for sub in elem.iter():
                    sname = local_name(sub.tag)
                    if sname in KD2_HANDLER_TAGS and (sub.text or "").strip():
                        stripped_code = strip_bsl_comments(sub.text or "")
                        if EXECUTE_RE.search(stripped_code):
                            findings.append(
                                Finding(
                                    rule_id="EDX005",
                                    severity="high",
                                    file=file_label,
                                    object_ref=pvd_ref,
                                    field=f"ПравилаВыгрузкиДанных/{code or pvd_count}/{sname}",
                                    message=(
                                        f"Обнаружен опасный динамический вызов Выполнить()/Execute() "
                                        f"в обработчике <{sname}> ПВД '{code or pvd_count}'."
                                    ),
                                    details={"pvd": code or str(pvd_count), "handler": sname},
                                    recommendation="Избегайте Выполнить()/Execute() в правилах обмена КД2 (риск инъекции и сбоя безопасности).",
                                )
                            )

                elem.clear()
                if parent is not None:
                    parent.remove(elem)

            # 3. Standalone algorithms and top-level event handlers
            elif lname in KD2_HANDLER_TAGS and parent_name in {
                "ПравилаОбмена",
                "Алгоритмы",
                "ОбработчикиСобытий",
            }:
                alg_name = (
                    find_direct_child_text(elem, {"Имя", "Код"})
                    or elem.attrib.get("Имя", "").strip()
                    or lname
                )
                code_parts: list[str] = []
                if (elem.text or "").strip():
                    code_parts.append(elem.text or "")
                for sub in elem.iter():
                    if sub is not elem and (sub.text or "").strip():
                        code_parts.append(sub.text or "")
                combined = strip_bsl_comments("\n".join(code_parts))
                if EXECUTE_RE.search(combined):
                    findings.append(
                        Finding(
                            rule_id="EDX005",
                            severity="high",
                            file=file_label,
                            object_ref=f"КД2[{alg_name}]",
                            field=f"{parent_name}/{alg_name}",
                            message=(
                                f"Обнаружен опасный динамический вызов Выполнить()/Execute() "
                                f"в обработчике/алгоритме '{alg_name}'."
                            ),
                            details={"handler": alg_name},
                            recommendation="Перепишите обработчик без использования Выполнить()/Execute().",
                        )
                    )
                elem.clear()
                if parent is not None:
                    parent.remove(elem)

            elif lname == "Группа" and (
                _in_kd2_section(name_stack, "ПравилаКонвертацииОбъектов")
                or _in_kd2_section(name_stack, "ПравилаВыгрузкиДанных")
            ):
                elem.clear()
                if parent is not None:
                    parent.remove(elem)

        else:
            # EnterpriseData packet streaming:
            # - Message/Header (+ nested Confirmation) or Message/Confirmation
            # - Message/Body/<Obj>
            # - Message/Body/EnterpriseData/<Obj>
            # - _1CV8DtUD/Data/<Obj>
            # - bare EnterpriseData/<Obj>
            if lname in header_containers and len(name_stack) == 1:
                header_data = _merge_header_data(header_data, _extract_header_fields(elem))
                elem.clear()
                if parent is not None:
                    parent.remove(elem)

            elif (
                # Case 1: direct child of <Message><Body><EnterpriseData>
                (
                    len(name_stack) == 3
                    and name_stack[1] in body_containers
                    and name_stack[2] == "EnterpriseData"
                )
                # Case 2: direct child of <Message><Body> or <_1CV8DtUD><Data>, excluding nested <EnterpriseData> container
                or (
                    len(name_stack) == 2
                    and name_stack[1] in body_containers
                    and lname != "EnterpriseData"
                )
                # Case 3: direct child of bare <EnterpriseData> root
                or (
                    len(name_stack) == 1
                    and parent_name == "EnterpriseData"
                    and lname not in header_containers
                    and lname not in body_containers
                    and lname != "EnterpriseData"
                )
            ):
                objects_count += 1
                lines_count += _audit_enterprise_object(
                    elem,
                    file_label=file_label,
                    defined_guids=defined_guids,
                    referenced_guids=referenced_guids,
                    findings=findings,
                )
                elem.clear()
                if parent is not None:
                    parent.remove(elem)

            elif (
                (len(name_stack) == 2 and name_stack[1] in body_containers and lname == "EnterpriseData")
                or (len(name_stack) == 1 and lname not in body_containers)
            ):
                elem.clear()
                if parent is not None:
                    parent.remove(elem)

    # Post-stream validations
    if file_type == "kd2_rules":
        for cycle in _find_pko_cycles(pko_graph):
            cycle_str = " -> ".join(cycle)
            findings.append(
                Finding(
                    rule_id="EDX005",
                    severity="high",
                    file=file_label,
                    object_ref=f"ПКО[{cycle[0]}]",
                    field="ПравилаКонвертацииОбъектов",
                    message=f"Обнаружен рекурсивный цикл ссылок между ПКО: {cycle_str}.",
                    details={"cycle": cycle},
                    recommendation="Разорвите циклическую зависимость ПКО (используйте поиск по ссылке без полной рекурсивной выгрузки).",
                )
            )
    else:
        if header_data is not None or root_name in {"Message", "Сообщение"}:
            _validate_exchange_header(header_data, file_label, findings)
        # EDX002: Dangling intra-packet references
        seen_dangling: set[tuple[str, str, str]] = set()
        for ref_guid, obj_ref, field_path, has_key_props in referenced_guids:
            if not full_dump and has_key_props:
                continue
            if ref_guid not in defined_guids:
                key = (ref_guid, obj_ref, field_path)
                if key in seen_dangling:
                    continue
                seen_dangling.add(key)
                findings.append(
                    Finding(
                        rule_id="EDX002",
                        severity="critical",
                        file=file_label,
                        object_ref=obj_ref,
                        field=field_path,
                        message=(
                            f"Битая внутрипакетная ссылка: GUID '{ref_guid}' не определен "
                            "среди объектов текущего пакета."
                        ),
                        details={"missing_guid": ref_guid},
                        recommendation="Выгрузите связанный объект справочника/документа в тот же пакет или проверьте порядок регистрации.",
                    )
                )

    return PacketSummary(
        file=file_label,
        file_type=file_type,
        header=header_data or {},
        objects_count=objects_count,
        lines_count=lines_count,
        pko_count=pko_count,
        pvd_count=pvd_count,
        defined_guids=defined_guids,
    )


def collect_xml_files(target: Path) -> list[Path]:
    if not target.exists():
        raise FileNotFoundError(f"Путь не найден: {target}")
    if target.is_file():
        return [target]
    files = sorted(p for p in target.rglob("*.xml") if p.is_file())
    if not files:
        raise FileNotFoundError(f"В директории не найдено XML-файлов: {target}")
    return files


def detect_echo_loops(
    sent_summaries: list[PacketSummary],
    received_summaries: list[PacketSummary],
    findings: list[Finding],
) -> int:
    """Detect echo-loop / duplicate GUID re-export between --input and --received packets."""
    sent_map: dict[str, tuple[str, str]] = {}
    for summary in sent_summaries:
        if summary.file_type != "enterprise_data":
            continue
        for guid, obj_tag in summary.defined_guids.items():
            sent_map[guid] = (summary.file, obj_tag)

    received_map: dict[str, tuple[str, str]] = {}
    for summary in received_summaries:
        if summary.file_type != "enterprise_data":
            continue
        for guid, obj_tag in summary.defined_guids.items():
            received_map[guid] = (summary.file, obj_tag)

    overlapping = sorted(set(sent_map.keys()) & set(received_map.keys()))
    for guid in overlapping:
        sent_file, obj_tag = sent_map[guid]
        rec_file, rec_tag = received_map[guid]
        findings.append(
            Finding(
                rule_id="EDX004",
                severity="high",
                file=f"{sent_file} <-> {rec_file}",
                object_ref=f"{obj_tag}[{guid}]",
                field="Body/GUID",
                message=(
                    f"Обнаружена петля обмена (echo-loop): объект {obj_tag} с GUID '{guid}' "
                    f"повторно выгружен в ответном пакете '{rec_file}'."
                ),
                details={
                    "guid": guid,
                    "sent_file": sent_file,
                    "received_file": rec_file,
                    "sent_type": obj_tag,
                    "received_type": rec_tag,
                },
                recommendation="Проверьте флаг ОбменДанными.Загрузка = Истина при записи объектов и фильтр регистрации узла.",
            )
        )

    # Cross-packet counter check: peer's ReceivedNo must not exceed sent packet's MessageNo
    for s_sum in sent_summaries:
        if s_sum.file_type != "enterprise_data":
            continue
        s_from = s_sum.header.get("From")
        s_to = s_sum.header.get("To")
        try:
            s_msg_no = int(s_sum.header.get("MessageNo", ""))
        except (TypeError, ValueError):
            continue
        for r_sum in received_summaries:
            if r_sum.file_type != "enterprise_data":
                continue
            r_from = r_sum.header.get("From")
            r_to = r_sum.header.get("To")
            if s_from and s_to and r_from and r_to and not (r_from == s_to and r_to == s_from):
                continue
            try:
                r_rec_no = int(r_sum.header.get("ReceivedNo", ""))
            except (TypeError, ValueError):
                continue
            if r_rec_no > s_msg_no:
                findings.append(
                    Finding(
                        rule_id="EDX004",
                        severity="high",
                        file=f"{s_sum.file} <-> {r_sum.file}",
                        object_ref="Header",
                        field="Header/ReceivedNo",
                        message=(
                            f"Аномалия нумерации между узлами: в ответном пакете '{r_sum.file}' "
                            f"ReceivedNo ({r_rec_no}) больше MessageNo ({s_msg_no}) отправленного пакета '{s_sum.file}'."
                        ),
                        details={
                            "sent_file": s_sum.file,
                            "received_file": r_sum.file,
                            "sent_MessageNo": s_msg_no,
                            "received_ReceivedNo": r_rec_no,
                        },
                        recommendation="Сверьте счетчики НомерОтправленного/НомерПринятого на обоих узлах плана обмена.",
                    )
                )

    return len(overlapping)


def build_report(
    input_path: Path,
    received_path: Path | None,
    sent_summaries: list[PacketSummary],
    received_summaries: list[PacketSummary],
    findings: list[Finding],
    echo_loop_count: int,
    strict: bool,
) -> dict[str, Any]:
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    rule_counts: dict[str, int] = {}
    for item in findings:
        severity_counts[item.severity] = severity_counts.get(item.severity, 0) + 1
        rule_counts[item.rule_id] = rule_counts.get(item.rule_id, 0) + 1

    all_summaries = sent_summaries + received_summaries
    strict_failed = strict and (severity_counts["critical"] > 0 or severity_counts["high"] > 0)

    return {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "input": str(input_path),
        "received": str(received_path) if received_path else None,
        "summary": {
            "files_scanned": len(all_summaries),
            "objects_scanned": sum(s.objects_count for s in all_summaries),
            "lines_scanned": sum(s.lines_count for s in all_summaries),
            "pko_scanned": sum(s.pko_count for s in all_summaries),
            "pvd_scanned": sum(s.pvd_count for s in all_summaries),
            "echo_loop_guids": echo_loop_count,
            "total_findings": len(findings),
            "by_severity": severity_counts,
            "by_rule": dict(sorted(rule_counts.items())),
            "strict_mode": strict,
            "strict_failed": strict_failed,
        },
        "files": [
            {
                "file": s.file,
                "file_type": s.file_type,
                "header": s.header,
                "objects_count": s.objects_count,
                "lines_count": s.lines_count,
                "pko_count": s.pko_count,
                "pvd_count": s.pvd_count,
                "defined_guids_count": len(s.defined_guids),
            }
            for s in all_summaries
        ],
        "findings": [f.to_dict() for f in findings],
    }


def write_markdown_report(report: dict[str, Any], out_path: Path) -> None:
    s = report["summary"]
    sev = s["by_severity"]
    lines: list[str] = [
        "# Отчет аудита XML-обмена 1С (EnterpriseData / КД2)",
        "",
        "## Сводка",
        "",
        "| Показатель | Значение |",
        "| --- | --- |",
        f"| Проверено файлов | {s['files_scanned']} |",
        f"| Объектов EnterpriseData | {s['objects_scanned']} |",
        f"| Строк табличных частей | {s['lines_scanned']} |",
        f"| Правил ПКО / ПВД (КД2) | {s['pko_scanned']} / {s['pvd_scanned']} |",
        f"| Дублей GUID (echo-loop) | {s['echo_loop_guids']} |",
        f"| Всего замечаний | {s['total_findings']} |",
        f"| Critical / High / Medium | {sev.get('critical', 0)} / {sev.get('high', 0)} / {sev.get('medium', 0)} |",
        "",
    ]

    if not report["findings"]:
        lines.append("## Результат")
        lines.append("")
        lines.append("Замечаний не обнаружено. Пакет обмена и/или правила КД2 соответствуют проверкам `EDX001`-`EDX006`.")
    else:
        lines.append("## Обнаруженные замечания")
        lines.append("")
        lines.append("| Правило | Уровень | Файл | Объект | Поле | Описание |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for item in report["findings"]:
            msg = str(item["message"]).replace("|", "\\|").replace("\n", " ")
            obj = str(item["object_ref"]).replace("|", "\\|")
            fld = str(item["field"]).replace("|", "\\|")
            fname = str(item["file"]).replace("|", "\\|")
            lines.append(
                f"| `{item['rule_id']}` | `{item['severity']}` | `{fname}` | `{obj}` | `{fld}` | {msg} |"
            )

    lines.append("")
    out_path.write_text("\n".join(lines), encoding="utf-8")


def write_csv_report(report: dict[str, Any], out_path: Path) -> None:
    fieldnames = [
        "rule_id",
        "severity",
        "file",
        "object_ref",
        "field",
        "message",
        "recommendation",
    ]
    with out_path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for item in report["findings"]:
            writer.writerow(
                {col: sanitize_csv_cell(item.get(col, "")) for col in fieldnames}
            )


def run_audit(
    input_path: Path,
    out_dir: Path,
    received_path: Path | None = None,
    strict: bool = False,
    full_dump: bool = False,
) -> tuple[int, dict[str, Any]]:
    received_files = collect_xml_files(received_path) if received_path else []
    received_resolved = {p.resolve() for p in received_files}
    raw_input_files = collect_xml_files(input_path)
    if input_path.is_dir() and received_resolved:
        input_files = [p for p in raw_input_files if p.resolve() not in received_resolved]
    else:
        input_files = raw_input_files

    findings: list[Finding] = []
    sent_summaries: list[PacketSummary] = []
    received_summaries: list[PacketSummary] = []

    for fpath in input_files:
        sent_summaries.append(audit_xml_file(fpath, findings, full_dump=full_dump))

    for rpath in received_files:
        received_summaries.append(audit_xml_file(rpath, findings, full_dump=full_dump))

    echo_loop_count = 0
    if received_summaries:
        echo_loop_count = detect_echo_loops(sent_summaries, received_summaries, findings)

    report = build_report(
        input_path=input_path,
        received_path=received_path,
        sent_summaries=sent_summaries,
        received_summaries=received_summaries,
        findings=findings,
        echo_loop_count=echo_loop_count,
        strict=strict,
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "onec_exchange_audit.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    write_markdown_report(report, out_dir / "onec_exchange_audit.md")
    write_csv_report(report, out_dir / "onec_exchange_audit.csv")

    exit_code = 2 if report["summary"]["strict_failed"] else 0
    return exit_code, report


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Потоковый аудитор XML-пакетов 1С EnterpriseData 1.x и правил КД2 (ПравилаОбмена.xml)."
        )
    )
    parser.add_argument(
        "--input",
        required=True,
        type=Path,
        help="Путь к XML-пакету EnterpriseData, файлу ПравилаОбмена.xml или папке с XML.",
    )
    parser.add_argument(
        "--received",
        type=Path,
        default=None,
        help="Опциональный путь к ответному XML-пакету для поиска петли обмена (echo-loop).",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("onec_exchange_audit_out"),
        help="Директория для сохранения JSON, Markdown и CSV отчетов.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Вернуть код выхода 2 при наличии замечаний уровня critical или high.",
    )
    parser.add_argument(
        "--full-dump",
        action="store_true",
        help="Строгий режим полной выгрузки: требовать определение всех внешних GUID в текущем пакете даже при наличии КлючевыеСвойства.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        return 0 if code == 0 else 1

    try:
        exit_code, report = run_audit(
            input_path=args.input,
            out_dir=args.out_dir,
            received_path=args.received,
            strict=args.strict,
            full_dump=args.full_dump,
        )
    except (FileNotFoundError, OSError, ET.ParseError, ValueError) as exc:
        print(f"Audit failed: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(report["summary"], ensure_ascii=False, indent=2))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
