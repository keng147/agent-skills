#!/usr/bin/env python3
"""Deterministic auditor for 1C:Enterprise role XML files (Rights.xml) and RLS conditions."""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from decimal import Decimal, ROUND_HALF_UP
from itertools import combinations
from pathlib import Path
from typing import Any

VERSION = "1.0.0"

ADMIN_ROLE_NAMES = frozenset(
    {
        "полныеправа",
        "администратор",
        "администраторсистемы",
        "fullaccess",
        "systemadministrator",
    }
)

DANGEROUS_ADMIN_RIGHTS = frozenset(
    {
        "Administration",
        "DataAdministration",
        "UpdateDataBaseConfiguration",
        "ExclusiveMode",
        "InteractiveOpenExtDataProcessors",
        "InteractiveOpenExtReports",
    }
)

INTERACTIVE_DELETE_RIGHTS = frozenset(
    {
        "InteractiveDelete",
        "InteractiveDeleteMarked",
        "InteractiveDeletePredefinedData",
        "InteractiveClearDeletionMarkPredefinedData",
    }
)

INTERACTIVE_DELETE_PREFIXES = (
    "Document.",
    "Catalog.",
    "ChartOfAccounts.",
    "AccumulationRegister.",
)

SENSITIVE_OBJECT_KEYWORDS = (
    "физическиелица",
    "сотрудники",
    "начислениезарплаты",
    "банковскиесчета",
    "расчетныесчета",
    "паспортныеданные",
    "пользователи",
)

SENSITIVE_ACCESS_RIGHTS = frozenset({"Read", "Update", "Insert", "Delete"})

BSP_ACCESS_GROUP_TABLES_RE = re.compile(
    r"(?iu)(?:ЗначенияГруппДоступа|КлючиДоступа\w*|ТаблицыГруппДоступа|СоставыГруппДоступа)"
)
BSP_TEMPLATE_EXEMPT_RE = re.compile(
    r"(?iu)(?:ЗначенияГруппДоступа|КлючиДоступа\w*|ТаблицыГруппДоступа|СоставыГруппДоступа|\bПЕРВЫЕ\s+1\b|\bTOP\s+1\b)"
)
VALUE_CALL_RE = re.compile(r"(?iu)\b(?:ЗНАЧЕНИЕ|VALUE)\s*\([^)]*\)")
CURRENT_TABLE_PREFIX_RE = re.compile(r"(?iu)\b(?:ТекущаяТаблица|CurrentTable)\.")

CLONE_SIMILARITY_THRESHOLD = Decimal("90.00")

GUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)

NESTED_SUBQUERY_AFTER_WHERE_RE = re.compile(
    r"(?is)\b(?:ГДЕ|WHERE)\b.*?\b(?:ВЫБРАТЬ|SELECT)\b.*?\b(?:ИЗ|FROM)\b"
)
NESTED_SUBQUERY_PAREN_RE = re.compile(
    r"(?is)\(\s*(?:ВЫБРАТЬ|SELECT)\b.*?\b(?:ИЗ|FROM)\b"
)
LIKE_PREDICATE_RE = re.compile(r"(?i)\b(?:ПОДОБНО|LIKE)\b")
OR_TOKEN_RE = re.compile(r"(?i)\b(?:ИЛИ|OR)\b")
JOINED_FIELD_RE = re.compile(r"(?u)\b[A-Za-zА-Яа-яЁё_]\w*\.[A-Za-zА-Яа-яЁё_]\w*\b")

NUMERIC_CELL_RE = re.compile(r"^-?\d+(?:\.\d+)?$")
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


@dataclass
class Finding:
    rule_id: str
    severity: str
    role: str
    object_name: str
    right_name: str
    file: str
    message: str
    recommendation: str
    evidence: str


@dataclass
class RoleProfile:
    role: str
    file: str
    is_admin: bool
    set_for_new_objects: bool
    granted_tuples: set[tuple[str, str, str]]
    objects_seen: set[str]
    dangerous_rights: list[str]
    interactive_delete_objects: set[str]
    unprotected_sensitive_objects: set[str]
    rls_conditions_count: int


def strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def decode_xml_bytes(raw: bytes) -> str:
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp1251")


def normalize_xml_prolog(text: str) -> str:
    # Strip explicit encoding="..." while preserving optional standalone="yes"/"no".
    return re.sub(
        r'^(<\?xml\s+version=["\'][^"\']+["\'])\s+encoding=["\'][^"\']+["\'](\s+standalone=["\'][^"\']+["\'])?(\s*\?>)',
        lambda m: f"{m.group(1)}{m.group(2) or ''}{m.group(3)}",
        text.lstrip(),
        count=1,
        flags=re.IGNORECASE,
    )


def infer_role_name(path: Path, root: ET.Element) -> str:
    attr_name = (root.attrib.get("name") or "").strip()
    if attr_name:
        return attr_name
    resolved = path.resolve()
    if resolved.stem.lower() == "rights":
        if resolved.parent.name.lower() == "ext" and resolved.parent.parent.name:
            return resolved.parent.parent.name
        if resolved.parent.name:
            return resolved.parent.name
    return resolved.stem


def is_admin_role(role_name: str) -> bool:
    return role_name.strip().lower() in ADMIN_ROLE_NAMES


def is_sensitive_object(object_name: str) -> bool:
    parts = [p for p in object_name.strip().split(".") if p]
    if len(parts) != 2:
        return False
    lowered = object_name.lower()
    return any(keyword in lowered for keyword in SENSITIVE_OBJECT_KEYWORDS)


def sanitize_csv_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    if not text:
        return ""
    if NUMERIC_CELL_RE.match(text):
        return text
    if text[0] in FORMULA_PREFIXES:
        return "'" + text
    return text


def decimal_pct(numerator: int, denominator: int) -> Decimal:
    if denominator <= 0:
        return Decimal("0.00")
    raw = (Decimal(numerator) * Decimal("100")) / Decimal(denominator)
    return raw.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def strip_rls_comments_and_strings(condition: str) -> tuple[str, bool, bool]:
    """
    Scan RLS query condition for balanced quotes and parentheses.
    Returns (code_without_strings_and_comments, quotes_balanced, parens_balanced).
    """
    in_string = False
    paren_depth = 0
    parens_ok = True
    out_chars: list[str] = []

    for line in condition.splitlines():
        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            if not in_string and ch == "/" and i + 1 < n and line[i + 1] == "/":
                # Line comment in 1C query language
                break
            if ch == '"':
                if in_string:
                    if i + 1 < n and line[i + 1] == '"':
                        # Escaped double quote inside string literal
                        i += 2
                        continue
                    in_string = False
                    out_chars.append(" ")
                else:
                    in_string = True
                    out_chars.append(" ")
                i += 1
                continue
            if not in_string:
                if ch == "(":
                    paren_depth += 1
                elif ch == ")":
                    paren_depth -= 1
                    if paren_depth < 0:
                        parens_ok = False
                out_chars.append(ch)
            i += 1
        out_chars.append("\n")

    quotes_ok = not in_string
    if paren_depth != 0:
        parens_ok = False
    return "".join(out_chars), quotes_ok, parens_ok


def has_or_over_joined_fields(code_only: str) -> bool:
    """Detect OR / ИЛИ chains across joined/dereferenced fields (ignoring ЗНАЧЕНИЕ(...) and ТекущаяТаблица.)."""
    if not OR_TOKEN_RE.search(code_only):
        return False
    cleaned = VALUE_CALL_RE.sub(" ", code_only)
    cleaned = CURRENT_TABLE_PREFIX_RE.sub("", cleaned)
    parts = OR_TOKEN_RE.split(cleaned)
    if len(parts) < 2:
        return False
    parts_with_joins = sum(1 for part in parts if JOINED_FIELD_RE.search(part))
    return parts_with_joins >= 2


def parse_bool_text(text: str | None) -> bool:
    if text is None:
        return False
    return text.strip().lower() == "true"


def child_text(elem: ET.Element, child_name: str) -> str | None:
    for child in elem:
        if strip_ns(child.tag) == child_name:
            return child.text
    return None


def iter_children(elem: ET.Element, child_name: str) -> list[ET.Element]:
    return [child for child in elem if strip_ns(child.tag) == child_name]


def discover_role_files(target: Path) -> tuple[list[tuple[Path, ET.Element]], list[str]]:
    """
    Find and parse 1C role XML / 1C:EDT .rights files under target (single file or directory).
    Returns (parsed_files, errors).
    """
    if not target.exists():
        return [], [f"Путь не найден: {target}"]

    candidates: list[Path] = []
    if target.is_file():
        candidates = [target]
    else:
        candidates = sorted(
            p
            for p in target.rglob("*")
            if p.is_file() and p.suffix.lower() in {".xml", ".rights"}
        )

    parsed: list[tuple[Path, ET.Element]] = []
    errors: list[str] = []

    for xml_path in candidates:
        try:
            raw_bytes = xml_path.read_bytes()
            text = decode_xml_bytes(raw_bytes)
        except (OSError, UnicodeDecodeError) as exc:
            if target.is_file() or xml_path.suffix.lower() == ".rights" or xml_path.name.lower() == "rights.xml":
                errors.append(f"Ошибка чтения файла {xml_path}: {exc}")
            continue

        is_explicit_rights_name = (
            xml_path.name.lower() in {"rights.xml", "rights.rights"}
            or xml_path.suffix.lower() == ".rights"
        )
        looks_like_rights = "<Rights" in text or ":Rights" in text
        if target.is_dir() and not is_explicit_rights_name and not looks_like_rights:
            continue

        try:
            root = ET.fromstring(normalize_xml_prolog(text))
        except ET.ParseError as exc:
            if target.is_file() or is_explicit_rights_name:
                errors.append(f"Некорректный XML в файле {xml_path}: {exc}")
            continue

        root_tag = strip_ns(root.tag)
        if root_tag == "Rights":
            parsed.append((xml_path, root))
        else:
            nested_rights = next(
                (elem for elem in root.iter() if strip_ns(elem.tag) == "Rights"),
                None,
            )
            if nested_rights is not None:
                parsed.append((xml_path, nested_rights))
            elif target.is_file():
                errors.append(
                    f"Файл {xml_path} не содержит корневой или вложенный узел <Rights>."
                )

    return parsed, errors


def check_rls_condition(
    *,
    condition_text: str,
    role_name: str,
    object_name: str,
    right_name: str,
    rel_file: str,
    findings: list[Finding],
    is_template: bool = False,
) -> None:
    stripped = condition_text.strip()
    if not stripped:
        findings.append(
            Finding(
                rule_id="RLS005",
                severity="high",
                role=role_name,
                object_name=object_name,
                right_name=right_name,
                file=rel_file,
                message="Объявлен блок <restrictionByCondition> с пустым условием <condition>.",
                recommendation=(
                    "Задайте корректное RLS-ограничение с параметрами сеанса "
                    "(&ТекущийПользователь, &ДоступныеОрганизации) или удалите пустой блок."
                ),
                evidence="<condition></condition>",
            )
        )
        return

    code_only, quotes_ok, parens_ok = strip_rls_comments_and_strings(stripped)

    if not quotes_ok or not parens_ok:
        issues: list[str] = []
        if not parens_ok:
            issues.append("несбалансированные скобки ()")
        if not quotes_ok:
            issues.append('несбалансированные кавычки ""')
        findings.append(
            Finding(
                rule_id="RLS005",
                severity="high",
                role=role_name,
                object_name=object_name,
                right_name=right_name,
                file=rel_file,
                message=f"Синтаксическая ошибка в RLS-условии: {', '.join(issues)}.",
                recommendation="Проверьте парность скобок и кавычек в тексте ограничения доступа.",
                evidence=stripped[:240],
            )
        )

    guid_matches = GUID_RE.findall(stripped)
    if guid_matches:
        findings.append(
            Finding(
                rule_id="RLS005",
                severity="high",
                role=role_name,
                object_name=object_name,
                right_name=right_name,
                file=rel_file,
                message=(
                    f"В RLS-условии обнаружен захардкоженный GUID ({guid_matches[0]}) "
                    "вместо параметров сеанса."
                ),
                recommendation=(
                    "Замените фиксированный GUID на параметр сеанса "
                    "(&ТекущийПользователь, &ДоступныеОрганизации и т.п.)."
                ),
                evidence=stripped[:240],
            )
        )

    perf_reasons: list[str] = []
    is_bsp_optimized_tpl = is_template and bool(BSP_TEMPLATE_EXEMPT_RE.search(code_only))
    is_bsp_subquery_exempt = is_bsp_optimized_tpl or bool(BSP_ACCESS_GROUP_TABLES_RE.search(code_only))
    if not is_bsp_subquery_exempt:
        if NESTED_SUBQUERY_AFTER_WHERE_RE.search(code_only) or NESTED_SUBQUERY_PAREN_RE.search(code_only):
            perf_reasons.append("вложенный подзапрос ВЫБРАТЬ ... ИЗ ... внутри ГДЕ")
    if not is_bsp_optimized_tpl:
        if has_or_over_joined_fields(code_only):
            perf_reasons.append("цепочка ИЛИ (OR) по разыменованным/соединенным полям")
    if LIKE_PREDICATE_RE.search(code_only):
        perf_reasons.append("предикат ПОДОБНО (LIKE)")

    if perf_reasons:
        findings.append(
            Finding(
                rule_id="RLS004",
                severity="high",
                role=role_name,
                object_name=object_name,
                right_name=right_name,
                file=rel_file,
                message=(
                    "Обнаружен тяжелый для СУБД паттерн в RLS-условии: "
                    + "; ".join(perf_reasons)
                    + "."
                ),
                recommendation=(
                    "Перепишите RLS через плоские условия по индексированным полям и "
                    "таблицы/параметры сеанса без вложенных подзапросов, ПОДОБНО и ИЛИ через точки."
                ),
                evidence=stripped[:240],
            )
        )


def audit_roles(target: Path) -> tuple[dict[str, Any], list[Finding], list[str]]:
    parsed_files, errors = discover_role_files(target)
    if errors:
        return {}, [], errors
    if not parsed_files:
        return {}, [], [f"Файлы ролей 1С (Rights.xml / <Rights>) не найдены в: {target}"]

    base_dir = target if target.is_dir() else target.parent
    findings: list[Finding] = []
    profiles: list[RoleProfile] = []
    total_rls_conditions = 0

    for xml_path, root in parsed_files:
        try:
            rel_file = str(xml_path.relative_to(base_dir)).replace("\\", "/")
        except ValueError:
            rel_file = xml_path.name

        role_name = infer_role_name(xml_path, root)
        admin_flag = is_admin_role(role_name)
        set_for_new = parse_bool_text(child_text(root, "setForNewObjects"))

        granted_tuples: set[tuple[str, str, str]] = set()
        objects_seen: set[str] = set()
        dangerous_found: list[str] = []
        interactive_del_objs: set[str] = set()
        unprotected_sensitive_objs: set[str] = set()
        role_rls_count = 0

        if set_for_new:
            granted_tuples.add(("Configuration", "setForNewObjects", ""))
            dangerous_found.append("setForNewObjects")
            if not admin_flag:
                findings.append(
                    Finding(
                        rule_id="RLS001",
                        severity="critical",
                        role=role_name,
                        object_name="Configuration",
                        right_name="setForNewObjects",
                        file=rel_file,
                        message=(
                            f"Для неадминистративной роли '{role_name}' включен флаг "
                            "setForNewObjects=true (автовыдача прав на новые объекты)."
                        ),
                        recommendation=(
                            "Установите <setForNewObjects>false</setForNewObjects> для всех "
                            "ролей, кроме ролей администратора."
                        ),
                        evidence="<setForNewObjects>true</setForNewObjects>",
                    )
                )

        for obj_elem in iter_children(root, "object"):
            obj_name = (child_text(obj_elem, "name") or "").strip()
            if not obj_name:
                continue
            objects_seen.add(obj_name)
            sensitive_obj = is_sensitive_object(obj_name)
            unprotected_rights_for_obj: list[str] = []

            for right_elem in iter_children(obj_elem, "right"):
                r_name = (child_text(right_elem, "name") or "").strip()
                r_val = parse_bool_text(child_text(right_elem, "value"))
                if not r_name or not r_val:
                    continue

                # Inspect <restrictionByCondition>
                restrictions = iter_children(right_elem, "restrictionByCondition")
                has_active_rls = False
                rls_parts: list[str] = []
                for restr_elem in restrictions:
                    role_rls_count += 1
                    total_rls_conditions += 1
                    cond_text = child_text(restr_elem, "condition") or ""
                    norm_cond = " ".join(cond_text.split())
                    if norm_cond:
                        has_active_rls = True
                        rls_parts.append(norm_cond)
                    check_rls_condition(
                        condition_text=cond_text,
                        role_name=role_name,
                        object_name=obj_name,
                        right_name=r_name,
                        rel_file=rel_file,
                        findings=findings,
                    )

                granted_tuples.add((obj_name, r_name, " && ".join(rls_parts)))

                # RLS001: dangerous admin privileges on non-admin roles
                if r_name in DANGEROUS_ADMIN_RIGHTS:
                    dangerous_found.append(f"{obj_name}:{r_name}")
                    if not admin_flag:
                        findings.append(
                            Finding(
                                rule_id="RLS001",
                                severity="critical",
                                role=role_name,
                                object_name=obj_name,
                                right_name=r_name,
                                file=rel_file,
                                message=(
                                    f"Неадминистративной роли '{role_name}' выдано опасное "
                                    f"привилегированное право '{r_name}' на '{obj_name}'."
                                ),
                                recommendation=(
                                    "Отзовите административное право или вынесите его в "
                                    "выделенную роль администратора (ПолныеПрава/Администратор)."
                                ),
                                evidence=f"{obj_name} -> {r_name}=true",
                            )
                        )

                # RLS002: direct interactive delete on operational roles
                if (
                    r_name in INTERACTIVE_DELETE_RIGHTS
                    and obj_name.startswith(INTERACTIVE_DELETE_PREFIXES)
                ):
                    interactive_del_objs.add(obj_name)
                    if not admin_flag:
                        findings.append(
                            Finding(
                                rule_id="RLS002",
                                severity="critical",
                                role=role_name,
                                object_name=obj_name,
                                right_name=r_name,
                                file=rel_file,
                                message=(
                                    f"Операционной роли '{role_name}' выдано право прямого "
                                    f"интерактивного удаления '{r_name}' на '{obj_name}'."
                                ),
                                recommendation=(
                                    "Отключите право интерактивного удаления; оставьте только "
                                    "пометку на удаление (SetDeletionMark)."
                                ),
                                evidence=f"{obj_name} -> {r_name}=true",
                            )
                        )

                # RLS003: sensitive object without active RLS
                if sensitive_obj and r_name in SENSITIVE_ACCESS_RIGHTS and not has_active_rls:
                    unprotected_rights_for_obj.append(r_name)

            if sensitive_obj and unprotected_rights_for_obj:
                unprotected_sensitive_objs.add(obj_name)
                if not admin_flag:
                    rights_joined = ", ".join(sorted(set(unprotected_rights_for_obj)))
                    findings.append(
                        Finding(
                            rule_id="RLS003",
                            severity="high",
                            role=role_name,
                            object_name=obj_name,
                            right_name=rights_joined,
                            file=rel_file,
                            message=(
                                f"Роль '{role_name}' имеет права ({rights_joined}) на "
                                f"чувствительный объект ПДн/финансов '{obj_name}' без активного RLS."
                            ),
                            recommendation=(
                                "Добавьте блок <restrictionByCondition> с фильтрацией по "
                                "организации, подразделению или группе доступа (152-ФЗ)."
                            ),
                            evidence=f"{obj_name} -> {rights_joined} (без RLS)",
                        )
                    )

        # Also inspect <restrictionTemplate> blocks if present
        for tpl_elem in iter_children(root, "restrictionTemplate"):
            tpl_name = (child_text(tpl_elem, "name") or "restrictionTemplate").strip()
            cond_text = child_text(tpl_elem, "condition") or ""
            role_rls_count += 1
            total_rls_conditions += 1
            check_rls_condition(
                condition_text=cond_text,
                role_name=role_name,
                object_name=f"RestrictionTemplate.{tpl_name}",
                right_name="restrictionTemplate",
                rel_file=rel_file,
                findings=findings,
                is_template=True,
            )

        profiles.append(
            RoleProfile(
                role=role_name,
                file=rel_file,
                is_admin=admin_flag,
                set_for_new_objects=set_for_new,
                granted_tuples=granted_tuples,
                objects_seen=objects_seen,
                dangerous_rights=sorted(set(dangerous_found)),
                interactive_delete_objects=interactive_del_objs,
                unprotected_sensitive_objects=unprotected_sensitive_objs,
                rls_conditions_count=role_rls_count,
            )
        )

    # RLS006: Redundant clone roles (>= 90.00% Jaccard similarity via Decimal)
    similarity_pairs: list[dict[str, Any]] = []
    clone_pairs_count = 0
    max_similarity = Decimal("0.00")

    for prof_a, prof_b in combinations(profiles, 2):
        union_set = prof_a.granted_tuples | prof_b.granted_tuples
        if not union_set:
            continue
        inter_set = prof_a.granted_tuples & prof_b.granted_tuples
        sim_pct = decimal_pct(len(inter_set), len(union_set))
        if sim_pct > max_similarity:
            max_similarity = sim_pct
        if sim_pct >= Decimal("50.00"):
            similarity_pairs.append(
                {
                    "role_a": prof_a.role,
                    "role_b": prof_b.role,
                    "shared_rights": len(inter_set),
                    "union_rights": len(union_set),
                    "jaccard_pct": str(sim_pct),
                }
            )
        if sim_pct >= CLONE_SIMILARITY_THRESHOLD:
            clone_pairs_count += 1
            findings.append(
                Finding(
                    rule_id="RLS006",
                    severity="medium",
                    role=f"{prof_a.role} <-> {prof_b.role}",
                    object_name="RolePair",
                    right_name="JaccardSimilarity",
                    file=f"{prof_a.file}; {prof_b.file}",
                    message=(
                        f"Обнаружены роли-клоны '{prof_a.role}' и '{prof_b.role}' "
                        f"(схожесть по Жаккару {sim_pct}%, совпало {len(inter_set)} из {len(union_set)} прав)."
                    ),
                    recommendation=(
                        "Объедините дублирующиеся роли в одну базовую роль и вынесите "
                        "различия в профиль групп доступа БСП."
                    ),
                    evidence=f"jaccard={sim_pct}% ({len(inter_set)}/{len(union_set)})",
                )
            )

    similarity_pairs.sort(key=lambda item: Decimal(item["jaccard_pct"]), reverse=True)

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(
        key=lambda f: (
            severity_order.get(f.severity, 9),
            f.rule_id,
            f.role,
            f.object_name,
            f.right_name,
        )
    )

    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    by_rule = {f"RLS00{i}": 0 for i in range(1, 7)}
    for f in findings:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1

    matrix_roles = [
        {
            "role": p.role,
            "file": p.file,
            "is_admin": p.is_admin,
            "set_for_new_objects": p.set_for_new_objects,
            "total_objects": len(p.objects_seen),
            "total_granted_rights": len(p.granted_tuples),
            "dangerous_rights": p.dangerous_rights,
            "interactive_delete_objects": sorted(p.interactive_delete_objects),
            "unprotected_sensitive_objects": sorted(p.unprotected_sensitive_objects),
            "rls_conditions_count": p.rls_conditions_count,
        }
        for p in profiles
    ]

    report: dict[str, Any] = {
        "tool": "onec-roles-rls-audit",
        "version": VERSION,
        "target": str(target),
        "summary": {
            "roles_scanned": len(profiles),
            "files_scanned": len(parsed_files),
            "total_findings": len(findings),
            "by_severity": by_severity,
            "by_rule": by_rule,
            "admin_roles": [p.role for p in profiles if p.is_admin],
            "rls_conditions_checked": total_rls_conditions,
            "clone_pairs_detected": clone_pairs_count,
            "max_role_similarity_pct": str(max_similarity),
        },
        "privilege_matrix": {
            "roles": matrix_roles,
            "role_similarity_pairs": similarity_pairs,
        },
        "findings": [asdict(f) for f in findings],
    }
    return report, findings, []


def write_reports(report: dict[str, Any], findings: list[Finding], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. JSON
    json_path = out_dir / "onec_roles_rls_audit.json"
    json_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    # 2. CSV (with CSV Formula Injection protection)
    csv_path = out_dir / "onec_roles_rls_audit.csv"
    fieldnames = [
        "rule_id",
        "severity",
        "role",
        "object_name",
        "right_name",
        "file",
        "message",
        "recommendation",
        "evidence",
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for f in findings:
            row = asdict(f)
            writer.writerow({k: sanitize_csv_cell(row.get(k, "")) for k in fieldnames})

    # 3. Markdown
    md_path = out_dir / "onec_roles_rls_audit.md"
    summary = report["summary"]
    by_sev = summary["by_severity"]
    lines: list[str] = [
        "# Отчет аудита ролей и RLS 1С:Предприятие",
        "",
        f"- Цель проверки: `{report['target']}`",
        f"- Проверено ролей: **{summary['roles_scanned']}** (файлов: {summary['files_scanned']})",
        f"- Проверено условий RLS: **{summary['rls_conditions_checked']}**",
        f"- Найдено замечаний: **{summary['total_findings']}** "
        f"(critical: {by_sev['critical']}, high: {by_sev['high']}, "
        f"medium: {by_sev['medium']}, low: {by_sev['low']})",
        f"- Обнаружено пар ролей-клонов (>= 90%): **{summary['clone_pairs_detected']}** "
        f"(макс. схожесть: {summary['max_role_similarity_pct']}%)",
        "",
        "## Сводка по правилам",
        "",
        "| Правило | Количество |",
        "| --- | ---: |",
    ]
    for rule_id, count in summary["by_rule"].items():
        lines.append(f"| `{rule_id}` | {count} |")

    lines.extend(
        [
            "",
            "## Матрица привилегий по ролям",
            "",
            "| Роль | Админ | Новые объекты | Объектов | Прав | Опасных прав | Интеракт. удаление | ПДн без RLS | Условий RLS |",
            "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for r in report["privilege_matrix"]["roles"]:
        lines.append(
            f"| `{r['role']}` | {'да' if r['is_admin'] else 'нет'} | "
            f"{'true' if r['set_for_new_objects'] else 'false'} | "
            f"{r['total_objects']} | {r['total_granted_rights']} | "
            f"{len(r['dangerous_rights'])} | {len(r['interactive_delete_objects'])} | "
            f"{len(r['unprotected_sensitive_objects'])} | {r['rls_conditions_count']} |"
        )

    sim_pairs = report["privilege_matrix"]["role_similarity_pairs"]
    if sim_pairs:
        lines.extend(
            [
                "",
                "## Схожесть ролей (индекс Жаккара >= 50%)",
                "",
                "| Роль A | Роль B | Общих прав | Всего прав | Схожесть (%) |",
                "| --- | --- | ---: | ---: | ---: |",
            ]
        )
        for pair in sim_pairs:
            lines.append(
                f"| `{pair['role_a']}` | `{pair['role_b']}` | "
                f"{pair['shared_rights']} | {pair['union_rights']} | {pair['jaccard_pct']}% |"
            )

    lines.extend(["", "## Замечания", ""])
    if not findings:
        lines.append("Нарушений не обнаружено.")
    else:
        lines.extend(
            [
                "| Правило | Уровень | Роль | Объект | Право | Описание | Рекомендация |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for f in findings:
            msg = f.message.replace("|", "\\|").replace("\n", " ")
            rec = f.recommendation.replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| `{f.rule_id}` | `{f.severity}` | `{f.role}` | `{f.object_name}` | "
                f"`{f.right_name}` | {msg} | {rec} |"
            )

    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic auditor for 1C:Enterprise role XML files (Rights.xml) and RLS."
    )
    parser.add_argument(
        "--target",
        required=True,
        type=Path,
        help="Path to 1C Roles directory or a single Rights.xml file.",
    )
    parser.add_argument(
        "--out-dir",
        required=True,
        type=Path,
        help="Directory where JSON, Markdown, and CSV audit reports will be written.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Return exit code 2 if any critical or high severity findings are detected.",
    )
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        return 0 if code == 0 else 1

    report, findings, errors = audit_roles(args.target)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    strict_failed = args.strict and any(
        f.severity in ("critical", "high") for f in findings
    )
    report["summary"]["strict_failed"] = strict_failed

    write_reports(report, findings, args.out_dir)

    by_sev = report["summary"]["by_severity"]
    print(
        f"Audited {report['summary']['roles_scanned']} role(s): "
        f"{report['summary']['total_findings']} finding(s) "
        f"(critical={by_sev['critical']}, high={by_sev['high']}, "
        f"medium={by_sev['medium']}, low={by_sev['low']})."
    )
    if strict_failed:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
