#!/usr/bin/env python3
"""Deterministic pre-migration auditor for 1C:Enterprise XML exports and 1C:EDT projects."""
from __future__ import annotations

import argparse
import csv
import fnmatch
import json
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

ENCODINGS = ("utf-8-sig", "utf-8", "cp1251", "cp866")
SKIP_DIRS = {".git", "__pycache__", "sample_output", ".pytest_cache"}
TEXT_CODE_EXTENSIONS = {".bsl", ".xml", ".mdo"}
BINARY_EXTENSIONS = {".bin", ".epf", ".erf", ".zip", ".pdf", ".xlsx", ".docx"}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

MIN_COMPAT_VERSION = (8, 3, 18)
ZERO_UUID = "00000000-0000-0000-0000-000000000000"

RE_ZERO_UUID_ATTR = re.compile(
    r"""\buuid\s*=\s*["']00000000-0000-0000-0000-000000000000["']""",
    re.IGNORECASE,
)
RE_XML_ENCODING = re.compile(
    r"""<\?xml[^>]*encoding\s*=\s*["']([^"']+)["']""",
    re.IGNORECASE,
)
RE_COMPAT_VERSION = re.compile(r"^Version(\d+)_(\d+)_(\d+)$", re.IGNORECASE)
RE_MODAL_CALL = re.compile(
    r"(?<![A-Za-zА-Яа-яЁё0-9_\.])("
    r"Вопрос|Предупреждение|ОткрытьФормуМодально|ВвестиСтроку|ВвестиЧисло|ВвестиДату|ВвестиЗначение|"
    r"DoQueryBox|DoMessageBox|OpenFormModal|InputString|InputNumber|InputDate|InputValue"
    r")\s*\(",
    re.IGNORECASE,
)

CHILD_OBJECT_FOLDERS: dict[str, str] = {
    "AccountingRegister": "AccountingRegisters",
    "AccumulationRegister": "AccumulationRegisters",
    "Bot": "Bots",
    "BusinessProcess": "BusinessProcesses",
    "CalculationRegister": "CalculationRegisters",
    "Catalog": "Catalogs",
    "ChartOfAccounts": "ChartsOfAccounts",
    "ChartOfCalculationTypes": "ChartsOfCalculationTypes",
    "ChartOfCharacteristicTypes": "ChartsOfCharacteristicTypes",
    "CommandGroup": "CommandGroups",
    "CommonAttribute": "CommonAttributes",
    "CommonCommand": "CommonCommands",
    "CommonForm": "CommonForms",
    "CommonModule": "CommonModules",
    "CommonPicture": "CommonPictures",
    "CommonTemplate": "CommonTemplates",
    "Constant": "Constants",
    "DataProcessor": "DataProcessors",
    "DefinedType": "DefinedTypes",
    "Document": "Documents",
    "DocumentJournal": "DocumentJournals",
    "DocumentNumerator": "DocumentNumerators",
    "Enum": "Enums",
    "EventSubscription": "EventSubscriptions",
    "ExchangePlan": "ExchangePlans",
    "ExternalDataSource": "ExternalDataSources",
    "FilterCriterion": "FilterCriteria",
    "FunctionalOption": "FunctionalOptions",
    "FunctionalOptionsParameter": "FunctionalOptionsParameters",
    "HTTPService": "HTTPServices",
    "InformationRegister": "InformationRegisters",
    "IntegrationService": "IntegrationServices",
    "Language": "Languages",
    "Report": "Reports",
    "Role": "Roles",
    "ScheduledJob": "ScheduledJobs",
    "Sequence": "Sequences",
    "SessionParameter": "SessionParameters",
    "Style": "Styles",
    "StyleItem": "StyleItems",
    "Subsystem": "Subsystems",
    "Task": "Tasks",
    "WebService": "WebServices",
    "WebSocketClient": "WebSocketClients",
    "XDTOPackage": "XDTOPackages",
}


@dataclass
class Finding:
    file: str
    line: int
    rule_id: str
    severity: str
    message: str
    snippet: str
    recommendation: str


def csv_safe(value: Any) -> str:
    """Protect CSV cells against spreadsheet formula injection."""
    text = "" if value is None else str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
        return "'" + text
    return text


def read_text_auto(path: Path) -> tuple[str, str]:
    """Read text file detecting UTF-16LE/BE BOM, UTF-8-BOM, UTF-8, null bytes, cp1251, cp866."""
    raw = path.read_bytes()
    if raw.startswith(b"\xff\xfe"):
        try:
            return raw[2:].decode("utf-16-le"), "utf-16-le"
        except UnicodeDecodeError as exc:
            raise ValueError(f"Ошибка декодирования UTF-16-LE: {path}") from exc
    if raw.startswith(b"\xfe\xff"):
        try:
            return raw[2:].decode("utf-16-be"), "utf-16-be"
        except UnicodeDecodeError as exc:
            raise ValueError(f"Ошибка декодирования UTF-16-BE: {path}") from exc
    if raw.startswith(b"\xef\xbb\xbf"):
        try:
            return raw.decode("utf-8-sig"), "utf-8-sig"
        except UnicodeDecodeError as exc:
            raise ValueError(f"Ошибка декодирования UTF-8-BOM: {path}") from exc

    try:
        text = raw.decode("utf-8")
        if "\x00" in text:
            raise ValueError(f"Обнаружены нулевые байты (бинарный файл или UTF-16 без BOM): {path}")
        return text, "utf-8"
    except UnicodeDecodeError:
        pass

    if b"\x00" in raw:
        raise ValueError(f"Обнаружены нулевые байты (бинарный файл или UTF-16 без BOM): {path}")

    for enc in ("cp1251", "cp866"):
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue
    raise ValueError(f"Не удалось определить кодировку файла: {path}")


def strip_bsl_line(line: str, in_str: bool = False) -> tuple[str, bool]:
    """Remove // comments and string contents, tracking multiline | string state across lines.

    BSL preprocessor directives (#Если, #ИначеЕсли, #Иначе, #КонецЕсли, #Область, etc.)
    appearing inside a multiline | string keep `in_str = True`.
    """
    stripped = line.lstrip()
    if in_str:
        if not stripped or stripped.startswith("//") or stripped.startswith("#"):
            return "", True
        if stripped.startswith("|"):
            pipe_idx = line.index("|")
            start_i = pipe_idx + 1
            out: list[str] = [" "] * start_i
        else:
            in_str = False
            start_i = 0
            out = []
    else:
        start_i = 0
        out = []

    i = start_i
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == '"':
            if in_str and i + 1 < n and line[i + 1] == '"':
                out.append("  ")
                i += 2
                continue
            in_str = not in_str
            out.append('"')
            i += 1
            continue
        if not in_str and ch == "/" and i + 1 < n and line[i + 1] == "/":
            break
        out.append(" " if in_str else ch)
        i += 1
    return "".join(out), in_str


def strip_bsl_comments_and_strings(line: str) -> str:
    """Remove // comments and replace double-quoted BSL string contents with spaces."""
    code, _ = strip_bsl_line(line, in_str=False)
    return code


def find_all_gitattributes(target_dir: Path) -> list[Path]:
    """Collect all .gitattributes files from .git root down to target_dir (ancestor-first)."""
    start = target_dir.resolve()
    git_root: Path | None = None
    for cur in (start, *start.parents):
        if (cur / ".git").exists():
            git_root = cur
            break

    if git_root is None:
        candidate = start / ".gitattributes"
        return [candidate] if candidate.is_file() else []

    found: list[Path] = []
    for cur in (start, *start.parents):
        candidate = cur / ".gitattributes"
        if candidate.is_file():
            found.append(candidate)
        if cur == git_root:
            break
    found.reverse()
    return found


def find_gitattributes(target_dir: Path) -> Path | None:
    """Search target_dir and parent directories up to .git root for nearest .gitattributes."""
    found = find_all_gitattributes(target_dir)
    return found[-1] if found else None


def md_cell(value: Any) -> str:
    """Sanitize text for safe single-line Markdown table cells."""
    return (
        str(value)
        .replace("\r\n", " ")
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("|", "\\|")
        .strip()
    )


def local_tag(tag: str) -> str:
    """Strip XML namespace prefix from an ElementTree tag."""
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def find_line_number(lines: list[str], needle: str, start_idx: int = 0) -> int:
    """Find 1-based line number containing needle, or 1 if not found."""
    for idx in range(start_idx, len(lines)):
        if needle in lines[idx]:
            return idx + 1
    return 1


def parse_gitattributes_lfs_patterns(gitattributes_path: Path) -> list[str]:
    """Extract glob patterns configured with filter=lfs in .gitattributes."""
    if not gitattributes_path.is_file():
        return []
    text, _ = read_text_auto(gitattributes_path)
    patterns: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        pattern = parts[0]
        attrs = parts[1:]
        if any(a == "filter=lfs" for a in attrs):
            patterns.append(pattern)
    return patterns


def matches_lfs_pattern(rel_posix: str, patterns: list[str]) -> bool:
    """Return True if a relative POSIX path matches any .gitattributes LFS glob."""
    basename = rel_posix.rsplit("/", 1)[-1]
    for pattern in patterns:
        norm = pattern.lstrip("/")
        if "/" not in norm:
            if fnmatch.fnmatch(basename, norm) or fnmatch.fnmatch(rel_posix, norm):
                return True
        else:
            if fnmatch.fnmatch(rel_posix, norm):
                return True
            if norm.startswith("**/") and fnmatch.fnmatch(rel_posix, norm[3:]):
                return True
            if "/**/" in norm and fnmatch.fnmatch(rel_posix, norm.replace("/**/", "/")):
                return True
    return False


def matches_any_gitattributes_lfs(file_path: Path, scoped_rules: list[tuple[Path, list[str]]]) -> bool:
    """Evaluate merged .gitattributes LFS patterns relative to each .gitattributes parent directory."""
    resolved = file_path.resolve()
    for base_dir, patterns in scoped_rules:
        if not patterns:
            continue
        try:
            rel_to_base = resolved.relative_to(base_dir).as_posix()
        except ValueError:
            continue
        if matches_lfs_pattern(rel_to_base, patterns):
            return True
    return False


def parse_compat_version(value: str) -> tuple[int, int, int] | None:
    """Parse 1C CompatibilityMode string like Version8_3_14 into (8, 3, 14)."""
    match = RE_COMPAT_VERSION.match(value.strip())
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def collect_files(root: Path) -> list[Path]:
    """Recursively collect files under root, skipping ignored directories."""
    files: list[Path] = []
    for item in sorted(root.rglob("*")):
        rel_parts = item.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        if item.is_file():
            files.append(item)
    return files


def detect_project_type(root: Path, files: list[Path]) -> str:
    """Detect whether target is Configurator XML export, 1C:EDT project, or mixed."""
    has_cfg_xml = any(f.name == "Configuration.xml" for f in files)
    has_mdo = any(f.suffix.lower() == ".mdo" for f in files)
    if has_cfg_xml and has_mdo:
        return "mixed"
    if has_cfg_xml:
        return "configurator_xml"
    if has_mdo or (root / "src").is_dir():
        return "edt"
    return "unknown"


def check_configuration_metadata(
    path: Path,
    rel_posix: str,
    root_el: ET.Element | None,
    lines: list[str],
    findings: list[Finding],
) -> None:
    """Check EDT003 (missing ChildObjects) and EDT005 (CompatibilityMode / ModalityUseMode)."""
    if root_el is None:
        return

    cfg_dir = path.parent
    is_config_xml = path.name == "Configuration.xml"
    is_config_mdo = path.name == "Configuration.mdo"

    if is_config_xml or is_config_mdo:
        for el in root_el.iter():
            tag = local_tag(el.tag)
            val = (el.text or "").strip()

            if tag in ("CompatibilityMode", "compatibilityMode") and val:
                parsed = parse_compat_version(val)
                if parsed is not None and parsed < MIN_COMPAT_VERSION:
                    line_no = find_line_number(lines, val)
                    findings.append(
                        Finding(
                            file=rel_posix,
                            line=line_no,
                            rule_id="EDT005",
                            severity="high",
                            message=(
                                f"Устаревший режим совместимости CompatibilityMode={val} "
                                f"(ниже Version8_3_18)."
                            ),
                            snippet=lines[line_no - 1].strip()[:160],
                            recommendation=(
                                "Поднимите режим совместимости конфигурации минимум до Version8_3_18 "
                                "(или DontUse) перед миграцией в 1C:EDT."
                            ),
                        )
                    )

            elif tag in ("ModalityUseMode", "modalityUseMode") and val.lower() == "use":
                line_no = find_line_number(lines, tag)
                findings.append(
                    Finding(
                        file=rel_posix,
                        line=line_no,
                        rule_id="EDT005",
                        severity="high",
                        message="В конфигурации включён режим использования модальности ModalityUseMode=Use.",
                        snippet=lines[line_no - 1].strip()[:160],
                        recommendation=(
                            "Переведите ModalityUseMode в DontUse и замените синхронные модальные "
                            "вызовы на асинхронные аналоги (ОповещениеОЗавершении / Обещание)."
                        ),
                    )
                )

    if is_config_xml:
        for child_objects in root_el.iter():
            if local_tag(child_objects.tag) != "ChildObjects":
                continue
            for obj_el in list(child_objects):
                obj_type = local_tag(obj_el.tag)
                obj_name = (obj_el.text or "").strip()
                if not obj_name:
                    continue
                folder_name = CHILD_OBJECT_FOLDERS.get(obj_type, f"{obj_type}s")
                expected_xml = cfg_dir / folder_name / f"{obj_name}.xml"
                expected_dir = cfg_dir / folder_name / obj_name
                if not expected_xml.is_file() and not expected_dir.is_dir():
                    needle = f">{obj_name}<"
                    line_no = find_line_number(lines, needle)
                    findings.append(
                        Finding(
                            file=rel_posix,
                            line=line_no,
                            rule_id="EDT003",
                            severity="critical",
                            message=(
                                f"Объект {obj_type}.{obj_name} указан в ChildObjects, "
                                f"но отсутствует на диске ({folder_name}/{obj_name}.xml)."
                            ),
                            snippet=lines[line_no - 1].strip()[:160],
                            recommendation=(
                                "Восстановите отсутствующий файл метаданных из эталонной выгрузки "
                                "или удалите битую ссылку из ChildObjects в Configuration.xml."
                            ),
                        )
                    )


def check_xml_or_mdo_file(
    path: Path,
    rel_posix: str,
    text: str,
    lines: list[str],
    findings: list[Finding],
) -> None:
    """Check EDT003 (zero UUID attribute), EDT005 (Configuration), and EDT007 (Ordinary forms)."""
    try:
        root_el = ET.fromstring(text)
    except ET.ParseError:
        root_el = None

    if root_el is not None:
        search_idx = 0
        for el in root_el.iter():
            for attr_name, attr_val in el.attrib.items():
                if local_tag(attr_name).lower() == "uuid" and attr_val.strip().lower() == ZERO_UUID:
                    line_no = 1
                    for idx in range(search_idx, len(lines)):
                        if RE_ZERO_UUID_ATTR.search(lines[idx]):
                            line_no = idx + 1
                            search_idx = idx + 1
                            break
                    findings.append(
                        Finding(
                            file=rel_posix,
                            line=line_no,
                            rule_id="EDT003",
                            severity="critical",
                            message=f"Обнаружен нулевой UUID ({ZERO_UUID}) в атрибуте uuid объекта метаданных.",
                            snippet=lines[line_no - 1].strip()[:160] if lines else "",
                            recommendation=(
                                "Замените нулевой UUID на валидный идентификатор или пересоздайте "
                                "повреждённый объект метаданных в Конфигураторе перед импортом в EDT."
                            ),
                        )
                    )

            tag = local_tag(el.tag)
            val = (el.text or "").strip()
            if tag in ("FormType", "formType") and val.lower() == "ordinary":
                line_no = find_line_number(lines, val)
                findings.append(
                    Finding(
                        file=rel_posix,
                        line=line_no,
                        rule_id="EDT007",
                        severity="medium",
                        message="Обнаружена обычная (неуправляемая) форма (FormType=Ordinary).",
                        snippet=lines[line_no - 1].strip()[:160],
                        recommendation=(
                            "Переведите обычную форму на управляемую (FormType=Managed) или "
                            "выделите этап конвертации форм в плане миграции на 1C:EDT."
                        ),
                    )
                )
    else:
        for idx, raw_line in enumerate(lines, start=1):
            if RE_ZERO_UUID_ATTR.search(raw_line):
                findings.append(
                    Finding(
                        file=rel_posix,
                        line=idx,
                        rule_id="EDT003",
                        severity="critical",
                        message=f"Обнаружен нулевой UUID ({ZERO_UUID}) в атрибуте uuid объекта метаданных.",
                        snippet=raw_line.strip()[:160],
                        recommendation=(
                            "Замените нулевой UUID на валидный идентификатор или пересоздайте "
                            "повреждённый объект метаданных в Конфигураторе перед импортом в EDT."
                        ),
                    )
                )

    check_configuration_metadata(path, rel_posix, root_el, lines, findings)


def check_bsl_file(
    rel_posix: str,
    lines: list[str],
    max_module_lines: int,
    findings: list[Finding],
) -> None:
    """Check EDT006 (synchronous modal calls) and EDT008 (monolithic BSL modules)."""
    in_str = False
    for idx, raw_line in enumerate(lines, start=1):
        code, in_str = strip_bsl_line(raw_line, in_str=in_str)
        for match in RE_MODAL_CALL.finditer(code):
            func_name = match.group(1)
            findings.append(
                Finding(
                    file=rel_posix,
                    line=idx,
                    rule_id="EDT006",
                    severity="high",
                    message=f"Синхронный модальный вызов {func_name}() блокирует работу в веб-клиенте и нарушает режим без модальности.",
                    snippet=raw_line.strip()[:160],
                    recommendation=(
                        f"Замените {func_name}() на асинхронный аналог "
                        "(ПоказатьВопрос / ПоказатьПредупреждение / ОткрытьФорму / ПоказатьВвод* или Асинх/Ждать)."
                    ),
                )
            )

    if len(lines) > max_module_lines:
        findings.append(
            Finding(
                file=rel_posix,
                line=1,
                rule_id="EDT008",
                severity="medium",
                message=(
                    f"Монолитный BSL-модуль содержит {len(lines)} строк "
                    f"(порог: {max_module_lines})."
                ),
                snippet=f"Всего строк в модуле: {len(lines)}",
                recommendation=(
                    "Декомпозируйте модуль на несколько тематических общих модулей "
                    "для ускорения индексации и валидации в 1C:EDT."
                ),
            )
        )


def audit_directory(
    target_dir: Path,
    *,
    max_path_limit: int = 240,
    lfs_threshold_kb: int = 512,
    max_module_lines: int = 3000,
) -> dict[str, Any]:
    """Run all EDT001..EDT008 checks on target_dir and return structured report."""
    files = collect_files(target_dir)
    if not files:
        raise ValueError(f"Каталог не содержит файлов для анализа: {target_dir}")

    project_type = detect_project_type(target_dir, files)
    findings: list[Finding] = []

    gitattributes_files = find_all_gitattributes(target_dir)
    has_gitattributes = bool(gitattributes_files)
    scoped_lfs_rules: list[tuple[Path, list[str]]] = [
        (ga.parent.resolve(), parse_gitattributes_lfs_patterns(ga)) for ga in gitattributes_files
    ]

    if not has_gitattributes:
        findings.append(
            Finding(
                file=".gitattributes",
                line=1,
                rule_id="EDT002",
                severity="high",
                message="В корне проекта отсутствует файл .gitattributes (риск рассинхронизации кодировок и переводов строк LF/CRLF в Git).",
                snippet=".gitattributes отсутствует",
                recommendation=(
                    "Добавьте .gitattributes в корень репозитория с правилами "
                    "'* text=auto eol=lf', '*.bsl text working-tree-encoding=UTF-8' (UTF-8 без BOM для 1C:EDT) и правилами Git LFS."
                ),
            )
        )

    lfs_threshold_bytes = lfs_threshold_kb * 1024
    stats: dict[str, int] = {
        "files_scanned": len(files),
        "bsl_files": 0,
        "xml_mdo_files": 0,
        "binary_files": 0,
        "cp1251_files": 0,
    }

    for path in files:
        rel_posix = path.relative_to(target_dir).as_posix()
        suffix = path.suffix.lower()

        # EDT001: path length limit
        if len(rel_posix) > max_path_limit:
            findings.append(
                Finding(
                    file=rel_posix,
                    line=1,
                    rule_id="EDT001",
                    severity="critical",
                    message=(
                        f"Длина относительного пути составляет {len(rel_posix)} символов "
                        f"(превышает лимит {max_path_limit}, риск ошибки MAX_PATH=260 в Windows/Git/EDT)."
                    ),
                    snippet=rel_posix[-120:],
                    recommendation=(
                        "Сократите вложенность каталогов или имена объектов/форм и включите "
                        "'git config core.longpaths true' перед миграцией."
                    ),
                )
            )

        # EDT004: heavy binary files without Git LFS rule
        if suffix in BINARY_EXTENSIONS:
            stats["binary_files"] += 1
            size_bytes = path.stat().st_size
            if size_bytes > lfs_threshold_bytes and not matches_any_gitattributes_lfs(path, scoped_lfs_rules):
                size_kb = round(size_bytes / 1024, 1)
                findings.append(
                    Finding(
                        file=rel_posix,
                        line=1,
                        rule_id="EDT004",
                        severity="high",
                        message=(
                            f"Тяжёлый бинарный файл ({size_kb} КБ > {lfs_threshold_kb} КБ) "
                            "не покрыт правилом filter=lfs в .gitattributes."
                        ),
                        snippet=f"{rel_posix} ({size_kb} KB)",
                        recommendation=(
                            f"Добавьте правило '*{suffix} filter=lfs diff=lfs merge=lfs -text' "
                            "в .gitattributes и настройте Git LFS."
                        ),
                    )
                )

        # Text metadata / code checks
        if suffix in TEXT_CODE_EXTENSIONS:
            try:
                text, enc = read_text_auto(path)
            except ValueError as exc:
                stats["cp1251_files"] += 1
                findings.append(
                    Finding(
                        file=rel_posix,
                        line=1,
                        rule_id="EDT002",
                        severity="high",
                        message=f"Некорректная или бинарная кодировка текстового файла: {exc}",
                        snippet="",
                        recommendation=(
                            "Перекодируйте файл в UTF-8 без BOM (рекомендуемый стандарт 1C:EDT для .bsl и XML) "
                            "и удалите нулевые байты перед импортом в Git и 1C:EDT."
                        ),
                    )
                )
                continue
            lines = text.splitlines()

            is_non_utf8 = enc in ("cp1251", "cp866", "utf-16-le", "utf-16-be")
            declared_cp1251 = False
            if suffix in (".xml", ".mdo") and lines:
                enc_match = RE_XML_ENCODING.search(lines[0])
                if enc_match and enc_match.group(1).lower() in ("windows-1251", "cp1251", "cp866"):
                    declared_cp1251 = True

            if is_non_utf8 or declared_cp1251:
                stats["cp1251_files"] += 1
                detected_label = enc.upper() if is_non_utf8 else "WINDOWS-1251 (XML header)"
                findings.append(
                    Finding(
                        file=rel_posix,
                        line=1,
                        rule_id="EDT002",
                        severity="high",
                        message=f"Файл использует кодировку {detected_label} вместо UTF-8.",
                        snippet=lines[0].strip()[:160] if lines else "",
                        recommendation=(
                            "Перекодируйте файл в UTF-8 без BOM (рекомендуемый стандарт 1C:EDT для .bsl и XML) "
                            "перед импортом в Git и 1C:EDT."
                        ),
                    )
                )

            if suffix == ".bsl":
                stats["bsl_files"] += 1
                check_bsl_file(rel_posix, lines, max_module_lines, findings)
            else:
                stats["xml_mdo_files"] += 1
                check_xml_or_mdo_file(path, rel_posix, text, lines, findings)

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.file, f.line, f.rule_id))

    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    by_rule: dict[str, int] = {}
    for item in findings:
        by_severity[item.severity] = by_severity.get(item.severity, 0) + 1
        by_rule[item.rule_id] = by_rule.get(item.rule_id, 0) + 1

    blocking_count = by_severity["critical"] + by_severity["high"]
    readiness = "READY" if blocking_count == 0 else ("BLOCKED" if by_severity["critical"] > 0 else "NEEDS_FIXES")

    return {
        "target": str(target_dir),
        "project_type": project_type,
        "config": {
            "max_path_limit": max_path_limit,
            "lfs_threshold_kb": lfs_threshold_kb,
            "max_module_lines": max_module_lines,
        },
        "summary": {
            "readiness": readiness,
            "total_findings": len(findings),
            "by_severity": by_severity,
            "by_rule": dict(sorted(by_rule.items())),
            **stats,
            "has_gitattributes": has_gitattributes,
        },
        "findings": [asdict(f) for f in findings],
    }


def write_reports(report: dict[str, Any], out_dir: Path) -> None:
    """Write JSON, Markdown, and CSV audit reports to out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / "edt_migration_audit.json"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    csv_path = out_dir / "edt_migration_audit.csv"
    fieldnames = ["severity", "rule_id", "file", "line", "message", "snippet", "recommendation"]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for finding in report["findings"]:
            writer.writerow({k: csv_safe(finding.get(k, "")) for k in fieldnames})

    summary = report["summary"]
    by_sev = summary["by_severity"]
    md_lines = [
        "# Отчёт аудита готовности конфигурации 1С к миграции на 1C:EDT и Git",
        "",
        f"- **Цель проверки:** `{report['target']}`",
        f"- **Тип проекта:** `{report['project_type']}`",
        f"- **Статус готовности:** `{summary['readiness']}`",
        f"- **Проверено файлов:** {summary['files_scanned']} (BSL: {summary['bsl_files']}, XML/MDO: {summary['xml_mdo_files']}, бинарных: {summary['binary_files']})",
        f"- **Всего замечаний:** {summary['total_findings']} (critical: {by_sev['critical']}, high: {by_sev['high']}, medium: {by_sev['medium']}, low: {by_sev['low']})",
        f"- **Пороги:** max_path_limit={report['config']['max_path_limit']}, lfs_threshold_kb={report['config']['lfs_threshold_kb']}, max_module_lines={report['config']['max_module_lines']}",
        "",
    ]

    if summary["by_rule"]:
        md_lines.extend([
            "## Сводка по правилам",
            "",
            "| Правило | Количество |",
            "| --- | ---: |",
        ])
        for rule_id, count in summary["by_rule"].items():
            md_lines.append(f"| `{rule_id}` | {count} |")
        md_lines.append("")

    md_lines.append("## Детализация замечаний")
    md_lines.append("")
    if not report["findings"]:
        md_lines.append("Блокирующих и предупреждающих замечаний не обнаружено.")
    else:
        md_lines.extend([
            "| Критичность | Правило | Файл | Строка | Описание | Рекомендация |",
            "| --- | --- | --- | ---: | --- | --- |",
        ])
        for item in report["findings"]:
            msg = md_cell(item["message"])
            rec = md_cell(item["recommendation"])
            fpath = md_cell(item["file"])
            md_lines.append(
                f"| `{item['severity']}` | `{item['rule_id']}` | `{fpath}` | {item['line']} | {msg} | {rec} |"
            )

    md_path = out_dir / "edt_migration_audit.md"
    md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Детерминированный аудит готовности конфигурации 1С (XML / 1C:EDT) к миграции в 1C:EDT и Git."
    )
    parser.add_argument("--target", required=True, help="Путь к каталогу XML-выгрузки Конфигуратора 1С или проекта 1C:EDT.")
    parser.add_argument("--out-dir", required=True, help="Каталог для сохранения отчётов JSON, Markdown и CSV.")
    parser.add_argument("--max-path-limit", type=int, default=240, help="Максимальная длина относительного пути (по умолчанию 240).")
    parser.add_argument("--lfs-threshold-kb", type=int, default=512, help="Порог размера бинарных файлов для Git LFS в КБ (по умолчанию 512).")
    parser.add_argument("--max-module-lines", type=int, default=3000, help="Порог числа строк для монолитного BSL-модуля (по умолчанию 3000).")
    parser.add_argument("--strict", action="store_true", help="Вернуть код выхода 2 при наличии замечаний critical или high.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        return 0 if code == 0 else 1

    if args.max_path_limit <= 0 or args.lfs_threshold_kb <= 0 or args.max_module_lines <= 0:
        print("Ошибка: числовые пороги (--max-path-limit, --lfs-threshold-kb, --max-module-lines) должны быть больше 0.", file=sys.stderr)
        return 1

    target_dir = Path(args.target)
    if not target_dir.exists() or not target_dir.is_dir():
        print(f"Ошибка: каталог не существует или не является директорией: {target_dir}", file=sys.stderr)
        return 1

    try:
        report = audit_directory(
            target_dir,
            max_path_limit=args.max_path_limit,
            lfs_threshold_kb=args.lfs_threshold_kb,
            max_module_lines=args.max_module_lines,
        )
    except ValueError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1

    write_reports(report, Path(args.out_dir))

    by_sev = report["summary"]["by_severity"]
    if args.strict and (by_sev["critical"] > 0 or by_sev["high"] > 0):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
