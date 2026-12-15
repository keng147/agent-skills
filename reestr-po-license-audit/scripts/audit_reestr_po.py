#!/usr/bin/env python3
"""Deterministic license, dependency, and CycloneDX 1.5 SBOM auditor for Russian Software Registry (PP RF No. 1236 & GOST R 56939-2024)."""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import re
import sys
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from typing import Any

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]

TOOL_NAME = "reestr-po-license-audit"
TOOL_VERSION = "1.0.0"

SKIP_DIRS = {
    "node_modules",
    ".git",
    "vendor",
    "__pycache__",
    "sample_output",
    ".venv",
    "venv",
    ".pytest_cache",
}

EXACT_MANIFESTS = {
    "package.json",
    "package-lock.json",
    "pyproject.toml",
    "poetry.lock",
    "go.mod",
    "pom.xml",
    "Cargo.toml",
    "Cargo.lock",
}

REQUIREMENTS_RE = re.compile(r"^requirements.*\.txt$", re.IGNORECASE)
LICENSE_FILE_RE = re.compile(r"^(?:license|licence|copying)(?:\.[a-z0-9]+)?$", re.IGNORECASE)

VCS_URL_RE = re.compile(
    r"(?:^|\s|@)(?:git\+https?://|git\+ssh://|git://|hg\+|svn\+|bzr\+|github:|gitlab:|bitbucket:)",
    re.IGNORECASE,
)

# Strong copyleft and non-commercial source-available licenses (RPO001)
STRONG_COPYLEFT_RE = re.compile(
    r"(?:(?<![A-Za-z])AGPL(?:[-_\s]?\d(?:\.\d)?)?|(?<![A-Za-zL])GPL(?:[-_\s]?v?\d(?:\.\d)?)?|(?<![A-Za-z])SSPL(?:[-_\s]?\d(?:\.\d)?)?|(?<![A-Za-z])BUSL(?:[-_\s]?\d(?:\.\d)?)?|Commons[\s_-]+Clause|(?<![A-Za-z])EUPL(?:[-_\s]?\d(?:\.\d)?)?|(?<![A-Za-z])CC-BY-NC(?:[-_\sA-Za-z0-9.]*)?|PolyForm[-_\s]+Noncommercial(?:[-_\sA-Za-z0-9.]*)?|(?<![A-Za-z])Elastic(?:\s+License)?[-_\s]?2(?:\.0)?\b)",
    re.IGNORECASE,
)

# Weak copyleft licenses (RPO003)
WEAK_COPYLEFT_RE = re.compile(
    r"(?:(?<![A-Za-z])LGPL(?:[-_\s]?v?\d(?:\.\d)?)?|(?<![A-Za-z])MPL(?:[-_\s]?\d(?:\.\d)?)?|(?<![A-Za-z])EPL(?:[-_\s]?\d(?:\.\d)?)?|(?<![A-Za-z])CDDL(?:[-_\s]?\d(?:\.\d)?)?)",
    re.IGNORECASE,
)

# Clearly permissive licenses (used for SPDX OR dual-license evaluation)
PERMISSIVE_RE = re.compile(
    r"^(?:MIT|MIT-0|Apache-2\.0|Apache-1\.1|BSD-2-Clause|BSD-3-Clause|BSD-4-Clause|BSD|ISC|0BSD|Unlicense|Zlib|PSF-2\.0|Python-2\.0|CC0-1\.0|BSL-1\.0|Boost|BlueOak-1\.0\.0|PostgreSQL|Artistic-2\.0)$",
    re.IGNORECASE,
)

# Curated built-in dictionary of well-known copyleft / source-available / weak-copyleft packages
# Keyed by (ecosystem, normalized_name) to avoid cross-ecosystem false positives (e.g. npm mongodb is Apache-2.0, npm chardet is MIT).
KNOWN_PACKAGE_LICENSES: dict[tuple[str, str], str] = {
    # PyPI - Strong copyleft (RPO001)
    ("pypi", "pyqt5"): "GPL-3.0-only",
    ("pypi", "pyqt6"): "GPL-3.0-only",
    ("pypi", "mysqlclient"): "GPL-2.0-or-later",
    ("pypi", "mysql-connector-python"): "GPL-2.0-only",
    ("pypi", "unidecode"): "GPL-2.0-or-later",
    ("pypi", "readline"): "GPL-3.0-or-later",
    ("pypi", "gnureadline"): "GPL-3.0-or-later",
    ("pypi", "ghostscript"): "AGPL-3.0-only",
    ("pypi", "pymupdf"): "AGPL-3.0-only",
    ("pypi", "fitz"): "AGPL-3.0-only",
    ("pypi", "berkeleydb"): "AGPL-3.0-only",
    # PyPI - Weak copyleft (RPO003)
    ("pypi", "chardet"): "LGPL-2.1-only",
    ("pypi", "psycopg2"): "LGPL-3.0-or-later",
    ("pypi", "psycopg2-binary"): "LGPL-3.0-or-later",
    ("pypi", "pygobject"): "LGPL-2.1-or-later",
    ("pypi", "pycairo"): "LGPL-2.1-only",
    ("pypi", "pyside6"): "LGPL-3.0-only",
    ("pypi", "pyside2"): "LGPL-3.0-only",
    # Maven - Strong copyleft (RPO001)
    ("maven", "itext7"): "AGPL-3.0-only",
    ("maven", "itext7-core"): "AGPL-3.0-only",
    ("maven", "itextpdf"): "AGPL-3.0-only",
    ("maven", "com.itextpdf:itext7-core"): "AGPL-3.0-only",
    # NuGet - Strong copyleft (RPO001)
    ("nuget", "itext7"): "AGPL-3.0-only",
    # Go - Strong copyleft (RPO001)
    ("golang", "minio"): "AGPL-3.0-only",
    ("golang", "github.com/minio/minio"): "AGPL-3.0-only",
    ("golang", "grafana"): "AGPL-3.0-only",
    ("golang", "github.com/grafana/grafana"): "AGPL-3.0-only",
}

# Critical foreign proprietary DBMS / SaaS / cloud SDK lock-in patterns (RPO002 critical)
PROPRIETARY_CRITICAL_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"(?:^|[:/._-])(?:oracledb|cx[_-]oracle|godror|ojdbc\d*|oracle\.manageddataaccess(?:\.core)?)(?:$|[.:/._-])|^com\.oracle\.database",
            re.IGNORECASE,
        ),
        "Oracle DBMS proprietary driver/SDK",
    ),
    (
        re.compile(
            r"(?:^|[:/])(?:microsoft\.data\.sqlclient|system\.data\.sqlclient|mssql-jdbc|com\.microsoft\.sqlserver:mssql-jdbc|pymssql|tedious|github\.com/microsoft/go-mssqldb)(?:$|[.:/._-])",
            re.IGNORECASE,
        ),
        "Microsoft SQL Server proprietary driver/SDK",
    ),
    (
        re.compile(
            r"(?:^|[:/])(?:@google-cloud/|google-cloud-|cloud\.google\.com/go(?:/|$)|com\.google\.cloud:|google\.cloud\.)",
            re.IGNORECASE,
        ),
        "Google Cloud Platform (GCP) proprietary cloud SDK",
    ),
    (
        re.compile(
            r"(?:^|[:/])(?:@azure/|azure-(?:identity|storage|keyvault|cosmos|servicebus|mgmt|core|sdk)|github\.com/azure/azure-sdk-for-go|com\.azure:|azure\.(?:identity|storage|security|messaging|data))",
            re.IGNORECASE,
        ),
        "Microsoft Azure proprietary cloud SDK",
    ),
    (
        re.compile(
            r"(?:^|[:/])(?:@firebase/|firebase(?:[-._/]|$)|firebase\.google\.com|com\.google\.firebase)",
            re.IGNORECASE,
        ),
        "Firebase proprietary SaaS SDK",
    ),
    (
        re.compile(
            r"(?:^|[:/])(?:@auth0/|auth0(?:[-._/]|$)|github\.com/auth0|com\.auth0)",
            re.IGNORECASE,
        ),
        "Auth0 proprietary SaaS SDK",
    ),
    (
        re.compile(
            r"(?:^|[:/])(?:@okta/|okta(?:[-._/]|$)|github\.com/okta|com\.okta)",
            re.IGNORECASE,
        ),
        "Okta proprietary SaaS SDK",
    ),
    (
        re.compile(
            r"(?:^|[:/])(?:@datadog/|datadog(?:[-._/]|$)|dd-trace|ddtrace|github\.com/datadog|gopkg\.in/datadog|com\.datadoghq)",
            re.IGNORECASE,
        ),
        "Datadog proprietary SaaS SDK",
    ),
    (
        re.compile(
            r"(?:^|[:/])(?:@newrelic/|newrelic(?:[-._/]|$)|github\.com/newrelic|com\.newrelic)",
            re.IGNORECASE,
        ),
        "New Relic proprietary SaaS SDK",
    ),
    (
        re.compile(
            r"(?:^|[:/])(?:@stripe/|stripe(?:\.net)?(?:[-._/]|$)|github\.com/stripe|com\.stripe)",
            re.IGNORECASE,
        ),
        "Stripe proprietary payment SaaS SDK",
    ),
    (
        re.compile(
            r"(?:^|[:/])(?:twilio(?:[-._/]|$)|github\.com/twilio|com\.twilio)",
            re.IGNORECASE,
        ),
        "Twilio proprietary communications SaaS SDK",
    ),
    (
        re.compile(
            r"(?:^|[:/])(?:@sendgrid/|sendgrid(?:[-._/]|$)|github\.com/sendgrid|com\.sendgrid)",
            re.IGNORECASE,
        ),
        "SendGrid proprietary email SaaS SDK",
    ),
]

# High-severity AWS SDK patterns (RPO002 high: S3-compatible endpoint check)
PROPRIETARY_AWS_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"(?:^|[:/])(?:@aws-sdk/|aws-sdk(?:$|[-._/])|boto3$|botocore$|github\.com/aws/aws-sdk-go|software\.amazon\.awssdk|com\.amazonaws|awssdk\.)",
            re.IGNORECASE,
        ),
        "AWS SDK (verify S3-compatible Russian cloud endpoint instead of AWS lock-in)",
    ),
]

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

RULE_META: dict[str, dict[str, str]] = {
    "RPO001": {
        "title": "Вирусная / сильная copyleft или некоммерческая лицензия",
        "standard": "ПП РФ № 1236",
        "recommendation": "Замените зависимость на аналог под пермиссивной лицензией (MIT, Apache-2.0, BSD) либо получите коммерческую лицензию правообладателя.",
    },
    "RPO002": {
        "title": "Зависимость от зарубежных проприетарных СУБД, SaaS или облачных SDK",
        "standard": "ПП РФ № 1236",
        "recommendation": "Замените на российскую или свободную альтернативу (PostgreSQL/Postgres Pro, Yandex Cloud, VK Cloud, Cloud.ru, ЮKassa/СБП); для AWS SDK подтвердите использование S3-совместимого endpoint в РФ.",
    },
    "RPO003": {
        "title": "Слабая copyleft-лицензия (LGPL/MPL/EPL/CDDL)",
        "standard": "ПП РФ № 1236",
        "recommendation": "Проверьте динамическую линковку и юридическую границу модификаций; при изменении кода компонента зафиксируйте соблюдение условий лицензии.",
    },
    "RPO004": {
        "title": "Отсутствуют/UNKNOWN метаданные лицензии или прямая VCS-зависимость",
        "standard": "ГОСТ Р 56939-2024 / ПП РФ № 1236",
        "recommendation": "Укажите явный SPDX-идентификатор лицензии в манифесте/lock-файле и замените прямые VCS-ссылки на зафиксированные релизные пакеты с проверенной лицензией.",
    },
    "RPO005": {
        "title": "Проблема корневой лицензии репозитория (copyleft или отсутствует LICENSE)",
        "standard": "ПП РФ № 1236",
        "recommendation": "Добавьте в корень репозитория файл LICENSE с явным указанием правообладателя и корректных условий (коммерческая или пермиссивная лицензия вместо GPL/AGPL).",
    },
    "RPO006": {
        "title": "Незафиксированная (плавающая) версия зависимости",
        "standard": "ГОСТ Р 56939-2024",
        "recommendation": "Зафиксируйте точную версию зависимости (например, `==1.2.3` в requirements.txt, отказ от `*` и `latest`) для воспроизводимой сборки РБПО.",
    },
}


@dataclass
class Component:
    name: str
    version: str
    version_spec: str
    license: str
    ecosystem: str
    manifest: str
    line: int = 1
    is_vcs_url: bool = False
    has_license_field: bool = False
    is_pinned: bool = True
    is_floating: bool = False

    @property
    def purl(self) -> str:
        clean_name = self.name.strip()
        clean_ver = self.version.strip()
        if self.ecosystem == "maven" and ":" in clean_name:
            group_id, artifact_id = clean_name.split(":", 1)
            base = f"pkg:maven/{group_id}/{artifact_id}"
        else:
            base = f"pkg:{self.ecosystem}/{clean_name}"
        if clean_ver and clean_ver not in ("*", "latest", "LATEST", "RELEASE"):
            return f"{base}@{clean_ver}"
        return base


@dataclass
class Finding:
    rule_id: str
    severity: str
    manifest: str
    line: int
    package: str
    version: str
    license: str
    message: str
    recommendation: str
    standard: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "manifest": self.manifest,
            "line": self.line,
            "package": self.package,
            "version": self.version,
            "license": self.license,
            "message": self.message,
            "recommendation": self.recommendation,
            "standard": self.standard,
        }


def dec_pct(numerator: int, denominator: int) -> Decimal:
    """Compute percentage using Decimal with ROUND_HALF_UP to 2 decimal places."""
    if denominator <= 0:
        return Decimal("0.00")
    val = (Decimal(numerator) * Decimal("100")) / Decimal(denominator)
    return val.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize CSV Formula Injection (CWE-1236) in spreadsheet cells."""
    text = "" if value is None else str(value)
    stripped = text.lstrip(" \t\r\n")
    if stripped and stripped[0] in ("=", "+", "-", "@"):
        return "'" + text
    if text and text[0] in ("\t", "\r"):
        return "'" + text
    return text


def _read_text(path: Path) -> str:
    for enc in ("utf-8-sig", "utf-8", "cp1251"):
        try:
            return path.read_text(encoding=enc)
        except UnicodeDecodeError:
            continue
    return path.read_text(encoding="utf-8", errors="replace")


_LICENSE_CLASS_RANK: dict[str, int] = {
    "permissive": 0,
    "weak_copyleft": 2,
    "proprietary": 3,
    "other": 3,
    "unknown": 4,
    "strong_copyleft": 5,
}
_RANK_TO_LICENSE_CLASS: dict[int, str] = {
    0: "permissive",
    2: "weak_copyleft",
    3: "other",
    4: "unknown",
    5: "strong_copyleft",
}


def _classify_atom(atom: str) -> str:
    cleaned = atom.strip("() \t")
    if not cleaned or cleaned.upper() in ("UNKNOWN", "NONE", "N/A", "NULL", "TBD"):
        return "unknown"
    if cleaned.upper() == "UNLICENSED":
        return "proprietary"
    if STRONG_COPYLEFT_RE.search(cleaned):
        return "strong_copyleft"
    if WEAK_COPYLEFT_RE.search(cleaned):
        return "weak_copyleft"
    if PERMISSIVE_RE.match(cleaned):
        return "permissive"
    if re.search(r"\b(?:MIT|Apache|BSD|ISC|Zlib|Unlicense|PSF|CC0|Boost)\b", cleaned, re.IGNORECASE):
        return "permissive"
    return "other"


def _tokenize_spdx(expr: str) -> list[str]:
    tokens: list[str] = []
    pos = 0
    # Match parentheses or whitespace/paren-delimited SPDX AND/OR operators (never "-or-" in "GPL-3.0-or-later")
    pattern = re.compile(r"\(|\)|(?<=[\s)])(?:AND|OR)(?=[\s(])", re.IGNORECASE)
    for m in pattern.finditer(expr):
        before = expr[pos : m.start()].strip()
        if before:
            tokens.append(before)
        tok = m.group(0)
        tokens.append(tok.upper() if tok.upper() in ("AND", "OR") else tok)
        pos = m.end()
    tail = expr[pos:].strip()
    if tail:
        tokens.append(tail)
    return tokens


def classify_license(raw_license: str) -> str:
    """Classify license string into: permissive, weak_copyleft, strong_copyleft, proprietary, unknown, other."""
    cleaned = (raw_license or "").strip()
    if not cleaned or cleaned.upper() in ("UNKNOWN", "NONE", "N/A", "NULL", "TBD"):
        return "unknown"
    if cleaned.upper() == "UNLICENSED":
        return "proprietary"

    if re.search(r"(?<=[\s)])(?:AND|OR)(?=[\s(])", cleaned, re.IGNORECASE):
        tokens = _tokenize_spdx(cleaned)
        if tokens:
            idx = 0

            def _parse_or() -> int:
                nonlocal idx
                best = _parse_and()
                while idx < len(tokens) and tokens[idx] == "OR":
                    idx += 1
                    rhs = _parse_and()
                    best = min(best, rhs)
                return best

            def _parse_and() -> int:
                nonlocal idx
                strictest = _parse_factor()
                while idx < len(tokens) and tokens[idx] == "AND":
                    idx += 1
                    rhs = _parse_factor()
                    strictest = max(strictest, rhs)
                return strictest

            def _parse_factor() -> int:
                nonlocal idx
                if idx >= len(tokens):
                    return _LICENSE_CLASS_RANK["unknown"]
                if tokens[idx] == "(":
                    idx += 1
                    val = _parse_or()
                    if idx < len(tokens) and tokens[idx] == ")":
                        idx += 1
                    return val
                atom = tokens[idx]
                idx += 1
                return _LICENSE_CLASS_RANK[_classify_atom(atom)]

            return _RANK_TO_LICENSE_CLASS[_parse_or()]

    return _classify_atom(cleaned)


def lookup_known_package_license(name: str, ecosystem: str = "") -> str:
    """Lookup curated built-in license for well-known copyleft/SSPL/LGPL packages by (ecosystem, name)."""
    raw = (name or "").strip().lower()
    eco = (ecosystem or "").strip().lower()
    if not raw or not eco:
        return ""
    if (eco, raw) in KNOWN_PACKAGE_LICENSES:
        return KNOWN_PACKAGE_LICENSES[(eco, raw)]
    normalized = re.sub(r"[_.]+", "-", raw)
    if (eco, normalized) in KNOWN_PACKAGE_LICENSES:
        return KNOWN_PACKAGE_LICENSES[(eco, normalized)]
    if eco == "maven" and ":" in raw:
        artifact = raw.split(":", 1)[1]
        if (eco, artifact) in KNOWN_PACKAGE_LICENSES:
            return KNOWN_PACKAGE_LICENSES[(eco, artifact)]
        art_norm = re.sub(r"[_.]+", "-", artifact)
        if (eco, art_norm) in KNOWN_PACKAGE_LICENSES:
            return KNOWN_PACKAGE_LICENSES[(eco, art_norm)]
    if eco == "golang" and "/" in raw:
        parts = [p for p in raw.split("/") if p]
        if parts and re.match(r"^v\d+$", parts[-1]) and len(parts) >= 2:
            parts = parts[:-1]
        if parts:
            tail = parts[-1]
            if (eco, tail) in KNOWN_PACKAGE_LICENSES:
                return KNOWN_PACKAGE_LICENSES[(eco, tail)]
    return ""


def check_proprietary_sdk(name: str) -> tuple[str, str] | None:
    """Return (severity, reason) if package matches proprietary foreign DBMS/SaaS/cloud SDK."""
    for pattern, reason in PROPRIETARY_CRITICAL_PATTERNS:
        if pattern.search(name):
            return ("critical", reason)
    for pattern, reason in PROPRIETARY_AWS_PATTERNS:
        if pattern.search(name):
            return ("high", reason)
    return None


def _is_floating_version(version_spec: str) -> bool:
    v = (version_spec or "").strip()
    if not v:
        return False
    if v in ("*", "latest", "LATEST", "RELEASE", "x", "X", ".*", "==*"):
        return True
    if re.match(r"^[~^>=<]*\s*\*$", v):
        return True
    if re.search(r"(?:^|[.\s])(?:x|X|\*)(?:$|[.\s,])", v):
        return True
    if re.match(r"^(?:\^|~=|~|>=|<=|>|<|!=)", v):
        return True
    if re.match(r"^\[.*,[\)\]]$", v) and "," in v and v.endswith(",)"):
        return True
    return False


def _safe_target_display(target: Path) -> str:
    """Return a relative target path (never an absolute host filesystem path)."""
    try:
        rel = target.resolve().relative_to(Path.cwd().resolve()).as_posix()
        return rel if rel and rel != "." else target.name
    except ValueError:
        return target.name


def _extract_version_from_spec(spec: str) -> str:
    s = (spec or "").strip()
    if not s:
        return ""
    m = re.search(r"(\d+(?:\.\d+)*(?:[-+][A-Za-z0-9._-]+)?)", s)
    if m:
        return m.group(1)
    return s


def _rel_path(path: Path, base_dir: Path) -> str:
    try:
        return path.relative_to(base_dir).as_posix()
    except ValueError:
        return path.name


def discover_manifests(target: Path) -> tuple[list[Path], list[Path]]:
    """Return (manifests, root_license_files) for a target file or directory."""
    if target.is_file():
        name = target.name
        if LICENSE_FILE_RE.match(name):
            return ([], [target])
        if (
            name in EXACT_MANIFESTS
            or REQUIREMENTS_RE.match(name)
            or target.suffix.lower() == ".csproj"
        ):
            return ([target], [])
        return ([], [])

    manifests: list[Path] = []
    root_licenses: list[Path] = []

    for child in sorted(target.iterdir()):
        if child.is_file() and LICENSE_FILE_RE.match(child.name):
            root_licenses.append(child)

    def _walk(directory: Path) -> None:
        for entry in sorted(directory.iterdir()):
            if entry.is_dir():
                if entry.name in SKIP_DIRS:
                    continue
                _walk(entry)
            elif entry.is_file():
                name = entry.name
                if (
                    name in EXACT_MANIFESTS
                    or REQUIREMENTS_RE.match(name)
                    or entry.suffix.lower() == ".csproj"
                ):
                    manifests.append(entry)

    _walk(target)
    return (manifests, root_licenses)


def _find_line_number(lines: list[str], needle: str, start: int = 0) -> int:
    for idx in range(start, len(lines)):
        if needle in lines[idx]:
            return idx + 1
    return 1


def _parse_package_lock(path: Path, rel: str) -> tuple[list[Component], list[Finding]]:
    components: list[Component] = []
    findings: list[Finding] = []
    raw = _read_text(path)
    lines = raw.splitlines()
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        findings.append(
            Finding(
                rule_id="RPO004",
                severity="high",
                manifest=rel,
                line=exc.lineno or 1,
                package=path.name,
                version="",
                license="UNKNOWN",
                message=f"Не удалось разобрать JSON манифеста {rel}: {exc.msg}",
                recommendation=RULE_META["RPO004"]["recommendation"],
                standard=RULE_META["RPO004"]["standard"],
            )
        )
        return components, findings

    packages = data.get("packages")
    if isinstance(packages, dict) and packages:
        for pkg_key, meta in packages.items():
            if not isinstance(meta, dict):
                continue
            if pkg_key == "":
                # Root package metadata
                root_lic = str(meta.get("license") or "").strip()
                if root_lic:
                    lic_cls = classify_license(root_lic)
                    if lic_cls == "strong_copyleft":
                        findings.append(
                            Finding(
                                rule_id="RPO005",
                                severity="high",
                                manifest=rel,
                                line=_find_line_number(lines, '"license"'),
                                package=str(meta.get("name") or "root"),
                                version=str(meta.get("version") or ""),
                                license=root_lic,
                                message=f"Корневой пакет в {rel} объявлен под сильной copyleft-лицензией ({root_lic}).",
                                recommendation=RULE_META["RPO005"]["recommendation"],
                                standard=RULE_META["RPO005"]["standard"],
                            )
                        )
                continue

            if "node_modules/" in pkg_key:
                name = pkg_key.rsplit("node_modules/", 1)[-1]
            else:
                name = str(meta.get("name") or pkg_key)

            version = str(meta.get("version") or "").strip()
            lic_raw = meta.get("license")
            if isinstance(lic_raw, dict):
                lic = str(lic_raw.get("type") or "").strip()
            elif isinstance(lic_raw, list):
                lic = " OR ".join(
                    str(item.get("type") if isinstance(item, dict) else item)
                    for item in lic_raw
                ).strip()
            else:
                lic = str(lic_raw or "").strip()

            resolved = str(meta.get("resolved") or "").strip()
            is_vcs = bool(VCS_URL_RE.search(resolved) or VCS_URL_RE.search(version))
            line_no = _find_line_number(lines, f'"{pkg_key}"')
            components.append(
                Component(
                    name=name,
                    version=version,
                    version_spec=version,
                    license=lic,
                    ecosystem="npm",
                    manifest=rel,
                    line=line_no,
                    is_vcs_url=is_vcs,
                    has_license_field=True,
                    is_pinned=not _is_floating_version(version),
                    is_floating=_is_floating_version(version),
                )
            )
        return components, findings

    # Fallback for lockfileVersion 1 ("dependencies")
    deps = data.get("dependencies")
    if isinstance(deps, dict):
        for name, meta in deps.items():
            if not isinstance(meta, dict):
                continue
            version = str(meta.get("version") or "").strip()
            lic = str(meta.get("license") or "").strip()
            resolved = str(meta.get("resolved") or "").strip()
            is_vcs = bool(VCS_URL_RE.search(resolved) or VCS_URL_RE.search(version))
            line_no = _find_line_number(lines, f'"{name}"')
            components.append(
                Component(
                    name=name,
                    version=version,
                    version_spec=version,
                    license=lic,
                    ecosystem="npm",
                    manifest=rel,
                    line=line_no,
                    is_vcs_url=is_vcs,
                    has_license_field=True,
                    is_pinned=not _is_floating_version(version),
                    is_floating=_is_floating_version(version),
                )
            )
    return components, findings


def _parse_package_json(path: Path, rel: str) -> tuple[list[Component], list[Finding]]:
    components: list[Component] = []
    findings: list[Finding] = []
    raw = _read_text(path)
    lines = raw.splitlines()
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        findings.append(
            Finding(
                rule_id="RPO004",
                severity="high",
                manifest=rel,
                line=exc.lineno or 1,
                package=path.name,
                version="",
                license="UNKNOWN",
                message=f"Не удалось разобрать JSON манифеста {rel}: {exc.msg}",
                recommendation=RULE_META["RPO004"]["recommendation"],
                standard=RULE_META["RPO004"]["standard"],
            )
        )
        return components, findings

    proj_name = str(data.get("name") or path.parent.name)
    proj_lic = str(data.get("license") or "").strip()
    if not proj_lic or proj_lic.upper() == "UNKNOWN":
        findings.append(
            Finding(
                rule_id="RPO004",
                severity="high",
                manifest=rel,
                line=_find_line_number(lines, '"license"'),
                package=proj_name,
                version=str(data.get("version") or ""),
                license="UNKNOWN",
                message=f"В {rel} отсутствует или указана как UNKNOWN лицензия проекта (`license`).",
                recommendation=RULE_META["RPO004"]["recommendation"],
                standard=RULE_META["RPO004"]["standard"],
            )
        )
    else:
        lic_cls = classify_license(proj_lic)
        if lic_cls == "strong_copyleft":
            findings.append(
                Finding(
                    rule_id="RPO001",
                    severity="critical",
                    manifest=rel,
                    line=_find_line_number(lines, '"license"'),
                    package=proj_name,
                    version=str(data.get("version") or ""),
                    license=proj_lic,
                    message=f"Проект в {rel} использует сильную copyleft/некоммерческую лицензию ({proj_lic}).",
                    recommendation=RULE_META["RPO001"]["recommendation"],
                    standard=RULE_META["RPO001"]["standard"],
                )
            )
        elif lic_cls == "weak_copyleft":
            findings.append(
                Finding(
                    rule_id="RPO003",
                    severity="high",
                    manifest=rel,
                    line=_find_line_number(lines, '"license"'),
                    package=proj_name,
                    version=str(data.get("version") or ""),
                    license=proj_lic,
                    message=f"Проект в {rel} использует слабую copyleft-лицензию ({proj_lic}).",
                    recommendation=RULE_META["RPO003"]["recommendation"],
                    standard=RULE_META["RPO003"]["standard"],
                )
            )

    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for name, spec_raw in deps.items():
            spec = str(spec_raw or "").strip()
            is_vcs = bool(VCS_URL_RE.search(spec))
            floating = _is_floating_version(spec)
            version = _extract_version_from_spec(spec) if not is_vcs else ""
            line_no = _find_line_number(lines, f'"{name}"')
            components.append(
                Component(
                    name=name,
                    version=version,
                    version_spec=spec,
                    license="",
                    ecosystem="npm",
                    manifest=rel,
                    line=line_no,
                    is_vcs_url=is_vcs,
                    has_license_field=False,
                    is_pinned=not floating,
                    is_floating=floating,
                )
            )
    return components, findings


def _parse_requirements(path: Path, rel: str) -> tuple[list[Component], list[Finding]]:
    components: list[Component] = []
    findings: list[Finding] = []
    raw = _read_text(path)
    raw_lines = raw.splitlines()

    # Join backslash-continued lines (e.g. pip-compile --hash=sha256:... continuations)
    logical_entries: list[tuple[int, str, str]] = []
    idx = 0
    while idx < len(raw_lines):
        start_line = idx + 1
        buf_parts: list[str] = []
        inline_lic = ""
        while idx < len(raw_lines):
            phys = raw_lines[idx]
            lic_match = re.search(r"#\s*license\s*:\s*([A-Za-z0-9_.+() -]+)", phys, re.IGNORECASE)
            if lic_match and not inline_lic:
                inline_lic = lic_match.group(1).strip()
            code_part = phys.split("#", 1)[0].rstrip()
            idx += 1
            if code_part.endswith("\\"):
                buf_parts.append(code_part[:-1].strip())
            else:
                buf_parts.append(code_part.strip())
                break
        combined = " ".join(p for p in buf_parts if p).strip()
        if combined:
            logical_entries.append((start_line, combined, inline_lic))

    for line_no, combined, inline_lic in logical_entries:
        # Strip pip per-line options such as --hash=sha256:...
        line = re.sub(
            r"\s+--(?:hash|global-option|install-option|config-settings)(?:=|\s+)\S+",
            "",
            combined,
        ).strip()
        if not line:
            continue
        if line.startswith(("-", "--")):
            if line.startswith(("-e ", "--editable ")) and VCS_URL_RE.search(line):
                target_url = line.split(None, 1)[1].strip()
                components.append(
                    Component(
                        name=target_url,
                        version="",
                        version_spec=target_url,
                        license=inline_lic,
                        ecosystem="pypi",
                        manifest=rel,
                        line=line_no,
                        is_vcs_url=True,
                        has_license_field=bool(inline_lic),
                        is_pinned=False,
                        is_floating=False,
                    )
                )
            continue

        # Direct VCS URL requirement
        if VCS_URL_RE.search(line):
            if "@" in line and not line.lower().startswith(("git+", "hg+", "svn+", "bzr+", "github:")):
                pkg_name = line.split("@", 1)[0].split("[", 1)[0].strip()
                spec = line.split("@", 1)[1].strip()
            else:
                egg_m = re.search(r"egg=([A-Za-z0-9._-]+)", line)
                pkg_name = egg_m.group(1) if egg_m else line
                spec = line
            components.append(
                Component(
                    name=pkg_name,
                    version="",
                    version_spec=spec,
                    license=inline_lic,
                    ecosystem="pypi",
                    manifest=rel,
                    line=line_no,
                    is_vcs_url=True,
                    has_license_field=bool(inline_lic),
                    is_pinned=False,
                    is_floating=False,
                )
            )
            continue

        # Strip environment markers ("; python_version >= '3.10'")
        req_body = line.split(";", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$", req_body)
        if not m:
            continue
        pkg_name = m.group(1).strip()
        spec = m.group(2).strip()

        # Check exact pinning == or === without wildcard
        exact_m = re.match(r"^={2,3}\s*([A-Za-z0-9._+-]+)$", spec)
        is_exact_pin = bool(exact_m) and "*" not in spec
        is_floating = _is_floating_version(spec) or not is_exact_pin
        version = exact_m.group(1) if exact_m else _extract_version_from_spec(spec)

        components.append(
            Component(
                name=pkg_name,
                version=version,
                version_spec=spec or "(unpinned)",
                license=inline_lic,
                ecosystem="pypi",
                manifest=rel,
                line=line_no,
                is_vcs_url=False,
                has_license_field=bool(inline_lic),
                is_pinned=is_exact_pin,
                is_floating=is_floating,
            )
        )
    return components, findings


def _is_within_root(candidate: Path, root: Path) -> bool:
    """Ensure resolved path stays contained within target_root (prevents path traversal)."""
    try:
        return candidate.resolve().is_relative_to(root.resolve())
    except (ValueError, OSError):
        return False


def _parse_pyproject_toml(
    path: Path,
    rel: str,
    target_root: Path | None = None,
) -> tuple[list[Component], list[Finding]]:
    components: list[Component] = []
    findings: list[Finding] = []
    raw = _read_text(path)
    lines = raw.splitlines()
    root_dir = target_root if target_root is not None else path.parent

    if tomllib is not None:
        try:
            data = tomllib.loads(raw)
        except Exception as exc:
            findings.append(
                Finding(
                    rule_id="RPO004",
                    severity="high",
                    manifest=rel,
                    line=1,
                    package=path.name,
                    version="",
                    license="UNKNOWN",
                    message=f"Не удалось разобрать TOML {rel}: {exc}",
                    recommendation=RULE_META["RPO004"]["recommendation"],
                    standard=RULE_META["RPO004"]["standard"],
                )
            )
            return components, findings

        project = data.get("project") if isinstance(data.get("project"), dict) else {}
        poetry = (
            data.get("tool", {}).get("poetry", {})
            if isinstance(data.get("tool"), dict) and isinstance(data.get("tool", {}).get("poetry"), dict)
            else {}
        )
        proj_name = str(project.get("name") or poetry.get("name") or path.parent.name)
        lic_val = project.get("license") or poetry.get("license")
        proj_lic = ""
        if isinstance(lic_val, str):
            proj_lic = lic_val.strip()
        elif isinstance(lic_val, dict):
            if lic_val.get("text"):
                proj_lic = str(lic_val.get("text") or "").strip()
            elif lic_val.get("file"):
                lic_file_rel = str(lic_val.get("file") or "").strip()
                lic_file_path = (path.parent / lic_file_rel).resolve()
                if _is_within_root(lic_file_path, root_dir) and lic_file_path.is_file():
                    detected_label, _ = _classify_license_text(_read_text(lic_file_path))
                    proj_lic = detected_label
                else:
                    proj_lic = ""

        if not proj_lic or proj_lic.upper() == "UNKNOWN":
            findings.append(
                Finding(
                    rule_id="RPO004",
                    severity="high",
                    manifest=rel,
                    line=_find_line_number(lines, "license"),
                    package=proj_name,
                    version=str(project.get("version") or poetry.get("version") or ""),
                    license="UNKNOWN",
                    message=f"В {rel} отсутствует или указана как UNKNOWN лицензия проекта.",
                    recommendation=RULE_META["RPO004"]["recommendation"],
                    standard=RULE_META["RPO004"]["standard"],
                )
            )
        else:
            lic_cls = classify_license(proj_lic)
            if lic_cls == "strong_copyleft":
                findings.append(
                    Finding(
                        rule_id="RPO001",
                        severity="critical",
                        manifest=rel,
                        line=_find_line_number(lines, "license"),
                        package=proj_name,
                        version=str(project.get("version") or ""),
                        license=proj_lic,
                        message=f"Проект в {rel} объявлен под сильной copyleft/некоммерческой лицензией ({proj_lic}).",
                        recommendation=RULE_META["RPO001"]["recommendation"],
                        standard=RULE_META["RPO001"]["standard"],
                    )
                )
            elif lic_cls == "weak_copyleft":
                findings.append(
                    Finding(
                        rule_id="RPO003",
                        severity="high",
                        manifest=rel,
                        line=_find_line_number(lines, "license"),
                        package=proj_name,
                        version=str(project.get("version") or ""),
                        license=proj_lic,
                        message=f"Проект в {rel} объявлен под слабой copyleft-лицензией ({proj_lic}).",
                        recommendation=RULE_META["RPO003"]["recommendation"],
                        standard=RULE_META["RPO003"]["standard"],
                    )
                )

        # PEP 621 dependencies
        dep_list: list[str] = []
        if isinstance(project.get("dependencies"), list):
            dep_list.extend(str(d) for d in project["dependencies"])
        opt_deps = project.get("optional-dependencies")
        if isinstance(opt_deps, dict):
            for grp in opt_deps.values():
                if isinstance(grp, list):
                    dep_list.extend(str(d) for d in grp)

        for dep_str in dep_list:
            req_body = dep_str.split(";", 1)[0].strip()
            is_vcs = bool(VCS_URL_RE.search(req_body))
            m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$", req_body)
            if not m:
                continue
            pkg_name = m.group(1)
            spec = m.group(2).strip()
            floating = _is_floating_version(spec)
            components.append(
                Component(
                    name=pkg_name,
                    version="" if is_vcs else _extract_version_from_spec(spec),
                    version_spec=spec,
                    license="",
                    ecosystem="pypi",
                    manifest=rel,
                    line=_find_line_number(lines, pkg_name),
                    is_vcs_url=is_vcs,
                    has_license_field=False,
                    is_pinned=not floating,
                    is_floating=floating,
                )
            )

        # Poetry dependencies
        poetry_deps = poetry.get("dependencies")
        if isinstance(poetry_deps, dict):
            for pkg_name, val in poetry_deps.items():
                if pkg_name.lower() == "python":
                    continue
                is_vcs = False
                spec = ""
                if isinstance(val, str):
                    spec = val.strip()
                elif isinstance(val, dict):
                    spec = str(val.get("version") or "").strip()
                    if "git" in val:
                        is_vcs = True
                        spec = str(val.get("git") or "")
                floating = _is_floating_version(spec)
                components.append(
                    Component(
                        name=pkg_name,
                        version="" if is_vcs else _extract_version_from_spec(spec),
                        version_spec=spec,
                        license="",
                        ecosystem="pypi",
                        manifest=rel,
                        line=_find_line_number(lines, pkg_name),
                        is_vcs_url=is_vcs,
                        has_license_field=False,
                        is_pinned=not floating,
                        is_floating=floating,
                    )
                )
        return components, findings

    # Python 3.10 fallback line parser for pyproject.toml
    name_m = re.search(r'(?m)^\s*name\s*=\s*(?:"([^"]+)"|\'([^\']+)\')', raw)
    proj_name = next((g for g in name_m.groups() if g), path.parent.name) if name_m else path.parent.name
    lic_file_m = re.search(r'(?m)^\s*license\s*=\s*\{\s*file\s*=\s*(?:"([^"]+)"|\'([^\']+)\')', raw)
    if lic_file_m:
        lic_file_rel = next((g for g in lic_file_m.groups() if g), "").strip()
        lic_file_path = (path.parent / lic_file_rel).resolve()
        if _is_within_root(lic_file_path, root_dir) and lic_file_path.is_file():
            proj_lic, _ = _classify_license_text(_read_text(lic_file_path))
        else:
            proj_lic = ""
    else:
        lic_m = re.search(r'(?m)^\s*license\s*=\s*(?:"([^"]+)"|\'([^\']+)\'|\{\s*text\s*=\s*"([^"]+)")', raw)
        proj_lic = next((g for g in lic_m.groups() if g), "") if lic_m else ""
    if not proj_lic or proj_lic.upper() == "UNKNOWN":
        findings.append(
            Finding(
                rule_id="RPO004",
                severity="high",
                manifest=rel,
                line=_find_line_number(lines, "license"),
                package=proj_name,
                version="",
                license="UNKNOWN",
                message=f"В {rel} отсутствует или указана как UNKNOWN лицензия проекта.",
                recommendation=RULE_META["RPO004"]["recommendation"],
                standard=RULE_META["RPO004"]["standard"],
            )
        )
    elif classify_license(proj_lic) == "strong_copyleft":
        findings.append(
            Finding(
                rule_id="RPO001",
                severity="critical",
                manifest=rel,
                line=_find_line_number(lines, "license"),
                package=proj_name,
                version="",
                license=proj_lic,
                message=f"Проект в {rel} объявлен под сильной copyleft/некоммерческой лицензией ({proj_lic}).",
                recommendation=RULE_META["RPO001"]["recommendation"],
                standard=RULE_META["RPO001"]["standard"],
            )
        )
    elif classify_license(proj_lic) == "weak_copyleft":
        findings.append(
            Finding(
                rule_id="RPO003",
                severity="high",
                manifest=rel,
                line=_find_line_number(lines, "license"),
                package=proj_name,
                version="",
                license=proj_lic,
                message=f"Проект в {rel} объявлен под слабой copyleft-лицензией ({proj_lic}).",
                recommendation=RULE_META["RPO003"]["recommendation"],
                standard=RULE_META["RPO003"]["standard"],
            )
        )

    in_deps_list = False
    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if re.match(r"^dependencies\s*=\s*\[", stripped):
            in_deps_list = True
            if "]" in stripped:
                in_deps_list = False
            for dep_str in re.findall(r'["\']([^"\']+)["\']', stripped):
                is_vcs = bool(VCS_URL_RE.search(dep_str))
                m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$", dep_str.split(";", 1)[0].strip())
                if m:
                    spec = m.group(2).strip()
                    floating = _is_floating_version(spec)
                    components.append(
                        Component(
                            name=m.group(1),
                            version="" if is_vcs else _extract_version_from_spec(spec),
                            version_spec=spec,
                            license="",
                            ecosystem="pypi",
                            manifest=rel,
                            line=line_no,
                            is_vcs_url=is_vcs,
                            has_license_field=False,
                            is_pinned=not floating,
                            is_floating=floating,
                        )
                    )
            continue
        if in_deps_list:
            if "]" in stripped:
                in_deps_list = False
            for dep_str in re.findall(r'["\']([^"\']+)["\']', stripped):
                is_vcs = bool(VCS_URL_RE.search(dep_str))
                m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$", dep_str.split(";", 1)[0].strip())
                if m:
                    spec = m.group(2).strip()
                    floating = _is_floating_version(spec)
                    components.append(
                        Component(
                            name=m.group(1),
                            version="" if is_vcs else _extract_version_from_spec(spec),
                            version_spec=spec,
                            license="",
                            ecosystem="pypi",
                            manifest=rel,
                            line=line_no,
                            is_vcs_url=is_vcs,
                            has_license_field=False,
                            is_pinned=not floating,
                            is_floating=floating,
                        )
                    )
    return components, findings


def _parse_poetry_lock(path: Path, rel: str) -> tuple[list[Component], list[Finding]]:
    components: list[Component] = []
    findings: list[Finding] = []
    raw = _read_text(path)
    lines = raw.splitlines()
    if tomllib is not None:
        try:
            data = tomllib.loads(raw)
            for pkg in data.get("package", []):
                if not isinstance(pkg, dict):
                    continue
                name = str(pkg.get("name") or "").strip()
                version = str(pkg.get("version") or "").strip()
                src = pkg.get("source") if isinstance(pkg.get("source"), dict) else {}
                is_vcs = str(src.get("type") or "").lower() == "git"
                components.append(
                    Component(
                        name=name,
                        version=version,
                        version_spec=version,
                        license="",
                        ecosystem="pypi",
                        manifest=rel,
                        line=_find_line_number(lines, f'name = "{name}"'),
                        is_vcs_url=is_vcs,
                        has_license_field=False,
                        is_pinned=not _is_floating_version(version),
                        is_floating=_is_floating_version(version),
                    )
                )
            return components, findings
        except Exception:
            pass

    cur_name = ""
    cur_ver = ""
    cur_line = 1
    cur_vcs = False
    for line_no, raw_line in enumerate(lines, start=1):
        s = raw_line.strip()
        if s == "[[package]]":
            if cur_name:
                components.append(
                    Component(
                        name=cur_name,
                        version=cur_ver,
                        version_spec=cur_ver,
                        license="",
                        ecosystem="pypi",
                        manifest=rel,
                        line=cur_line,
                        is_vcs_url=cur_vcs,
                        has_license_field=False,
                        is_pinned=not _is_floating_version(cur_ver),
                        is_floating=_is_floating_version(cur_ver),
                    )
                )
            cur_name, cur_ver, cur_line, cur_vcs = "", "", line_no, False
        elif s.startswith("name ="):
            m = re.search(r'"([^"]+)"', s)
            if m:
                cur_name = m.group(1)
        elif s.startswith("version ="):
            m = re.search(r'"([^"]+)"', s)
            if m:
                cur_ver = m.group(1)
        elif 'type = "git"' in s:
            cur_vcs = True
    if cur_name:
        components.append(
            Component(
                name=cur_name,
                version=cur_ver,
                version_spec=cur_ver,
                license="",
                ecosystem="pypi",
                manifest=rel,
                line=cur_line,
                is_vcs_url=cur_vcs,
                has_license_field=False,
                is_pinned=not _is_floating_version(cur_ver),
                is_floating=_is_floating_version(cur_ver),
            )
        )
    return components, findings


def _parse_go_mod(path: Path, rel: str) -> tuple[list[Component], list[Finding]]:
    components: list[Component] = []
    findings: list[Finding] = []
    raw = _read_text(path)
    in_require = False
    for line_no, raw_line in enumerate(raw.splitlines(), start=1):
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require:
            if line == ")":
                in_require = False
                continue
            parts = line.split()
            if len(parts) >= 2:
                mod_name, ver = parts[0], parts[1]
                floating = _is_floating_version(ver)
                components.append(
                    Component(
                        name=mod_name,
                        version=ver,
                        version_spec=ver,
                        license="",
                        ecosystem="golang",
                        manifest=rel,
                        line=line_no,
                        is_vcs_url=False,
                        has_license_field=False,
                        is_pinned=not floating,
                        is_floating=floating,
                    )
                )
            continue
        if line.startswith("require "):
            parts = line[len("require "):].strip().split()
            if len(parts) >= 2:
                mod_name, ver = parts[0], parts[1]
                floating = _is_floating_version(ver)
                components.append(
                    Component(
                        name=mod_name,
                        version=ver,
                        version_spec=ver,
                        license="",
                        ecosystem="golang",
                        manifest=rel,
                        line=line_no,
                        is_vcs_url=False,
                        has_license_field=False,
                        is_pinned=not floating,
                        is_floating=floating,
                    )
                )
    return components, findings


def _strip_xml_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _parse_pom_xml(path: Path, rel: str) -> tuple[list[Component], list[Finding]]:
    components: list[Component] = []
    findings: list[Finding] = []
    raw = _read_text(path)
    lines = raw.splitlines()
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        findings.append(
            Finding(
                rule_id="RPO004",
                severity="high",
                manifest=rel,
                line=1,
                package=path.name,
                version="",
                license="UNKNOWN",
                message=f"Не удалось разобрать XML {rel}: {exc}",
                recommendation=RULE_META["RPO004"]["recommendation"],
                standard=RULE_META["RPO004"]["standard"],
            )
        )
        return components, findings

    artifact_id = ""
    proj_licenses: list[str] = []
    for child in root:
        tag = _strip_xml_ns(child.tag)
        if tag == "artifactId" and child.text:
            artifact_id = child.text.strip()
        elif tag == "licenses":
            for lic_el in child:
                if _strip_xml_ns(lic_el.tag) == "license":
                    for sub in lic_el:
                        if _strip_xml_ns(sub.tag) == "name" and sub.text:
                            proj_licenses.append(sub.text.strip())

    if not proj_licenses:
        findings.append(
            Finding(
                rule_id="RPO004",
                severity="high",
                manifest=rel,
                line=1,
                package=artifact_id or path.name,
                version="",
                license="UNKNOWN",
                message=f"В {rel} отсутствует секция `<licenses>` с лицензией проекта.",
                recommendation=RULE_META["RPO004"]["recommendation"],
                standard=RULE_META["RPO004"]["standard"],
            )
        )
    else:
        joined = " OR ".join(proj_licenses)
        lic_cls = classify_license(joined)
        if lic_cls == "strong_copyleft":
            findings.append(
                Finding(
                    rule_id="RPO001",
                    severity="critical",
                    manifest=rel,
                    line=_find_line_number(lines, "<licenses>"),
                    package=artifact_id or path.name,
                    version="",
                    license=joined,
                    message=f"Проект в {rel} объявлен под сильной copyleft/некоммерческой лицензией ({joined}).",
                    recommendation=RULE_META["RPO001"]["recommendation"],
                    standard=RULE_META["RPO001"]["standard"],
                )
            )
        elif lic_cls == "weak_copyleft":
            findings.append(
                Finding(
                    rule_id="RPO003",
                    severity="high",
                    manifest=rel,
                    line=_find_line_number(lines, "<licenses>"),
                    package=artifact_id or path.name,
                    version="",
                    license=joined,
                    message=f"Проект в {rel} объявлен под слабой copyleft-лицензией ({joined}).",
                    recommendation=RULE_META["RPO003"]["recommendation"],
                    standard=RULE_META["RPO003"]["standard"],
                )
            )
        elif lic_cls == "unknown":
            findings.append(
                Finding(
                    rule_id="RPO004",
                    severity="high",
                    manifest=rel,
                    line=_find_line_number(lines, "<licenses>"),
                    package=artifact_id or path.name,
                    version="",
                    license="UNKNOWN",
                    message=f"В {rel} указана неопределённая лицензия ({joined}).",
                    recommendation=RULE_META["RPO004"]["recommendation"],
                    standard=RULE_META["RPO004"]["standard"],
                )
            )

    for elem in root.iter():
        if _strip_xml_ns(elem.tag) == "dependency":
            gid = ""
            aid = ""
            ver = ""
            for sub in elem:
                stag = _strip_xml_ns(sub.tag)
                if stag == "groupId" and sub.text:
                    gid = sub.text.strip()
                elif stag == "artifactId" and sub.text:
                    aid = sub.text.strip()
                elif stag == "version" and sub.text:
                    ver = sub.text.strip()
            if aid:
                full_name = f"{gid}:{aid}" if gid else aid
                floating = _is_floating_version(ver)
                components.append(
                    Component(
                        name=full_name,
                        version=ver,
                        version_spec=ver,
                        license="",
                        ecosystem="maven",
                        manifest=rel,
                        line=_find_line_number(lines, aid),
                        is_vcs_url=False,
                        has_license_field=False,
                        is_pinned=not floating,
                        is_floating=floating,
                    )
                )
    return components, findings


def _parse_cargo_toml(path: Path, rel: str) -> tuple[list[Component], list[Finding]]:
    components: list[Component] = []
    findings: list[Finding] = []
    raw = _read_text(path)
    lines = raw.splitlines()

    if tomllib is not None:
        try:
            data = tomllib.loads(raw)
        except Exception as exc:
            findings.append(
                Finding(
                    rule_id="RPO004",
                    severity="high",
                    manifest=rel,
                    line=1,
                    package=path.name,
                    version="",
                    license="UNKNOWN",
                    message=f"Не удалось разобрать TOML {rel}: {exc}",
                    recommendation=RULE_META["RPO004"]["recommendation"],
                    standard=RULE_META["RPO004"]["standard"],
                )
            )
            return components, findings

        pkg = data.get("package") if isinstance(data.get("package"), dict) else {}
        pkg_name = str(pkg.get("name") or path.parent.name)
        pkg_lic = str(pkg.get("license") or "").strip()
        if not pkg_lic or pkg_lic.upper() == "UNKNOWN":
            findings.append(
                Finding(
                    rule_id="RPO004",
                    severity="high",
                    manifest=rel,
                    line=_find_line_number(lines, "license"),
                    package=pkg_name,
                    version=str(pkg.get("version") or ""),
                    license="UNKNOWN",
                    message=f"В {rel} отсутствует или указана как UNKNOWN лицензия крейта (`package.license`).",
                    recommendation=RULE_META["RPO004"]["recommendation"],
                    standard=RULE_META["RPO004"]["standard"],
                )
            )
        else:
            lic_cls = classify_license(pkg_lic)
            if lic_cls == "strong_copyleft":
                findings.append(
                    Finding(
                        rule_id="RPO001",
                        severity="critical",
                        manifest=rel,
                        line=_find_line_number(lines, "license"),
                        package=pkg_name,
                        version=str(pkg.get("version") or ""),
                        license=pkg_lic,
                        message=f"Крейт в {rel} объявлен под сильной copyleft/некоммерческой лицензией ({pkg_lic}).",
                        recommendation=RULE_META["RPO001"]["recommendation"],
                        standard=RULE_META["RPO001"]["standard"],
                    )
                )
            elif lic_cls == "weak_copyleft":
                findings.append(
                    Finding(
                        rule_id="RPO003",
                        severity="high",
                        manifest=rel,
                        line=_find_line_number(lines, "license"),
                        package=pkg_name,
                        version=str(pkg.get("version") or ""),
                        license=pkg_lic,
                        message=f"Крейт в {rel} объявлен под слабой copyleft-лицензией ({pkg_lic}).",
                        recommendation=RULE_META["RPO003"]["recommendation"],
                        standard=RULE_META["RPO003"]["standard"],
                    )
                )

        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for dep_name, val in deps.items():
                is_vcs = False
                spec = ""
                if isinstance(val, str):
                    spec = val.strip()
                elif isinstance(val, dict):
                    spec = str(val.get("version") or "").strip()
                    if "git" in val:
                        is_vcs = True
                        spec = str(val.get("git") or "")
                floating = _is_floating_version(spec)
                components.append(
                    Component(
                        name=dep_name,
                        version="" if is_vcs else _extract_version_from_spec(spec),
                        version_spec=spec,
                        license="",
                        ecosystem="cargo",
                        manifest=rel,
                        line=_find_line_number(lines, dep_name),
                        is_vcs_url=is_vcs,
                        has_license_field=False,
                        is_pinned=not floating,
                        is_floating=floating,
                    )
                )
        return components, findings

    # Python 3.10 fallback for Cargo.toml
    cur_section = ""
    pkg_name = path.parent.name
    pkg_lic = ""
    for line_no, raw_line in enumerate(lines, start=1):
        s = raw_line.split("#", 1)[0].strip()
        if not s:
            continue
        sec_m = re.match(r"^\[([^\]]+)\]$", s)
        if sec_m:
            cur_section = sec_m.group(1).strip()
            continue
        if cur_section == "package":
            if s.startswith("name"):
                m = re.search(r'"([^"]+)"', s)
                if m:
                    pkg_name = m.group(1)
            elif s.startswith("license"):
                m = re.search(r'"([^"]+)"', s)
                if m:
                    pkg_lic = m.group(1)
        elif cur_section in ("dependencies", "dev-dependencies", "build-dependencies"):
            kv = re.match(r'^([A-Za-z0-9_-]+)\s*=\s*(.+)$', s)
            if kv:
                dep_name, rhs = kv.group(1), kv.group(2).strip()
                is_vcs = "git" in rhs and ("http" in rhs or "ssh" in rhs or "git@" in rhs)
                ver_m = re.search(r'version\s*=\s*"([^"]+)"', rhs) or re.match(r'^"([^"]+)"$', rhs)
                spec = ver_m.group(1) if ver_m else rhs
                floating = _is_floating_version(spec)
                components.append(
                    Component(
                        name=dep_name,
                        version="" if is_vcs else _extract_version_from_spec(spec),
                        version_spec=spec,
                        license="",
                        ecosystem="cargo",
                        manifest=rel,
                        line=line_no,
                        is_vcs_url=is_vcs,
                        has_license_field=False,
                        is_pinned=not floating,
                        is_floating=floating,
                    )
                )

    if not pkg_lic or pkg_lic.upper() == "UNKNOWN":
        findings.append(
            Finding(
                rule_id="RPO004",
                severity="high",
                manifest=rel,
                line=_find_line_number(lines, "license"),
                package=pkg_name,
                version="",
                license="UNKNOWN",
                message=f"В {rel} отсутствует или указана как UNKNOWN лицензия крейта (`package.license`).",
                recommendation=RULE_META["RPO004"]["recommendation"],
                standard=RULE_META["RPO004"]["standard"],
            )
        )
    elif classify_license(pkg_lic) == "strong_copyleft":
        findings.append(
            Finding(
                rule_id="RPO001",
                severity="critical",
                manifest=rel,
                line=_find_line_number(lines, "license"),
                package=pkg_name,
                version="",
                license=pkg_lic,
                message=f"Крейт в {rel} объявлен под сильной copyleft/некоммерческой лицензией ({pkg_lic}).",
                recommendation=RULE_META["RPO001"]["recommendation"],
                standard=RULE_META["RPO001"]["standard"],
            )
        )
    return components, findings


def _parse_cargo_lock(path: Path, rel: str) -> tuple[list[Component], list[Finding]]:
    components: list[Component] = []
    findings: list[Finding] = []
    raw = _read_text(path)
    lines = raw.splitlines()
    cur_name = ""
    cur_ver = ""
    cur_src = ""
    cur_line = 1
    for line_no, raw_line in enumerate(lines, start=1):
        s = raw_line.strip()
        if s == "[[package]]":
            if cur_name:
                is_vcs = cur_src.startswith("git+")
                components.append(
                    Component(
                        name=cur_name,
                        version=cur_ver,
                        version_spec=cur_ver,
                        license="",
                        ecosystem="cargo",
                        manifest=rel,
                        line=cur_line,
                        is_vcs_url=is_vcs,
                        has_license_field=False,
                        is_pinned=not _is_floating_version(cur_ver),
                        is_floating=_is_floating_version(cur_ver),
                    )
                )
            cur_name, cur_ver, cur_src, cur_line = "", "", "", line_no
        elif s.startswith("name ="):
            m = re.search(r'"([^"]+)"', s)
            if m:
                cur_name = m.group(1)
        elif s.startswith("version ="):
            m = re.search(r'"([^"]+)"', s)
            if m:
                cur_ver = m.group(1)
        elif s.startswith("source ="):
            m = re.search(r'"([^"]+)"', s)
            if m:
                cur_src = m.group(1)
    if cur_name:
        is_vcs = cur_src.startswith("git+")
        components.append(
            Component(
                name=cur_name,
                version=cur_ver,
                version_spec=cur_ver,
                license="",
                ecosystem="cargo",
                manifest=rel,
                line=cur_line,
                is_vcs_url=is_vcs,
                has_license_field=False,
                is_pinned=not _is_floating_version(cur_ver),
                is_floating=_is_floating_version(cur_ver),
            )
        )
    return components, findings


def _parse_csproj(path: Path, rel: str) -> tuple[list[Component], list[Finding]]:
    components: list[Component] = []
    findings: list[Finding] = []
    raw = _read_text(path)
    lines = raw.splitlines()
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        findings.append(
            Finding(
                rule_id="RPO004",
                severity="high",
                manifest=rel,
                line=1,
                package=path.name,
                version="",
                license="UNKNOWN",
                message=f"Не удалось разобрать XML {rel}: {exc}",
                recommendation=RULE_META["RPO004"]["recommendation"],
                standard=RULE_META["RPO004"]["standard"],
            )
        )
        return components, findings

    for elem in root.iter():
        tag = _strip_xml_ns(elem.tag)
        if tag == "PackageLicenseExpression" and elem.text:
            lic = elem.text.strip()
            lic_cls = classify_license(lic)
            if lic_cls == "strong_copyleft":
                findings.append(
                    Finding(
                        rule_id="RPO001",
                        severity="critical",
                        manifest=rel,
                        line=_find_line_number(lines, "PackageLicenseExpression"),
                        package=path.stem,
                        version="",
                        license=lic,
                        message=f"Проект в {rel} объявлен под сильной copyleft/некоммерческой лицензией ({lic}).",
                        recommendation=RULE_META["RPO001"]["recommendation"],
                        standard=RULE_META["RPO001"]["standard"],
                    )
                )
        elif tag == "PackageReference":
            pkg_name = (elem.attrib.get("Include") or elem.attrib.get("Update") or "").strip()
            ver = (elem.attrib.get("Version") or "").strip()
            if not ver:
                for sub in elem:
                    if _strip_xml_ns(sub.tag) == "Version" and sub.text:
                        ver = sub.text.strip()
            if pkg_name:
                floating = _is_floating_version(ver) or not ver
                components.append(
                    Component(
                        name=pkg_name,
                        version=ver,
                        version_spec=ver or "(unpinned)",
                        license="",
                        ecosystem="nuget",
                        manifest=rel,
                        line=_find_line_number(lines, pkg_name),
                        is_vcs_url=False,
                        has_license_field=False,
                        is_pinned=not floating,
                        is_floating=floating,
                    )
                )
    return components, findings


def _classify_license_text(text: str) -> tuple[str, str]:
    """Inspect full license text and return (label, category)."""
    is_lgpl = bool(re.search(r"GNU\s+LESSER\s+GENERAL\s+PUBLIC\s+LICENSE|\bLGPL(?:[-_\s]?v?\d(?:\.\d)?)?\b", text, re.IGNORECASE))
    is_agpl = bool(re.search(r"GNU\s+AFFERO\s+GENERAL\s+PUBLIC\s+LICENSE|\bAGPL(?:[-_\s]?\d(?:\.\d)?)?\b", text, re.IGNORECASE))
    is_sspl = bool(re.search(r"Server\s+Side\s+Public\s+License|\bSSPL(?:[-_\s]?\d(?:\.\d)?)?\b", text, re.IGNORECASE))
    is_busl = bool(re.search(r"Business\s+Source\s+License|\bBUSL(?:[-_\s]?\d(?:\.\d)?)?\b", text, re.IGNORECASE))
    is_eupl = bool(re.search(r"European\s+Union\s+Public\s+Licen[cs]e|\bEUPL(?:[-_\s]?\d(?:\.\d)?)?\b", text, re.IGNORECASE))
    is_cc = bool(re.search(r"Commons[\s_-]+Clause", text, re.IGNORECASE))
    is_cc_nc = bool(re.search(r"\bCC-BY-NC(?:[-_\sA-Za-z0-9.]*)?\b|Attribution-NonCommercial", text, re.IGNORECASE))
    is_polyform_nc = bool(re.search(r"PolyForm[-_\s]+Noncommercial", text, re.IGNORECASE))
    is_elastic2 = bool(re.search(r"\bElastic(?:\s+License)?[-_\s]?2(?:\.0)?\b", text, re.IGNORECASE))
    is_mpl = bool(re.search(r"Mozilla\s+Public\s+License|\bMPL(?:[-_\s]?\d(?:\.\d)?)?\b", text, re.IGNORECASE))
    is_epl = bool(re.search(r"Eclipse\s+Public\s+License|\bEPL(?:[-_\s]?\d(?:\.\d)?)?\b", text, re.IGNORECASE))
    is_cddl = bool(
        re.search(
            r"Common\s+Development\s+and\s+Distribution\s+License|\bCDDL(?:[-_\s]?\d(?:\.\d)?)?\b",
            text,
            re.IGNORECASE,
        )
    )
    is_gpl = bool(
        not is_lgpl
        and not is_agpl
        and re.search(r"GNU\s+GENERAL\s+PUBLIC\s+LICENSE|\bGPL(?:[-_\s]?v?[23])?\b", text, re.IGNORECASE)
    )

    if is_agpl:
        return ("AGPL", "strong_copyleft")
    if is_sspl:
        return ("SSPL-1.0", "strong_copyleft")
    if is_busl:
        return ("BUSL", "strong_copyleft")
    if is_eupl:
        return ("EUPL", "strong_copyleft")
    if is_cc:
        return ("Commons-Clause", "strong_copyleft")
    if is_cc_nc:
        return ("CC-BY-NC-4.0", "strong_copyleft")
    if is_polyform_nc:
        return ("PolyForm-Noncommercial-1.0.0", "strong_copyleft")
    if is_elastic2:
        return ("Elastic-2.0", "strong_copyleft")
    if is_gpl:
        return ("GPL", "strong_copyleft")
    if is_lgpl:
        return ("LGPL", "weak_copyleft")
    if is_mpl:
        return ("MPL-2.0", "weak_copyleft")
    if is_epl:
        return ("EPL-2.0", "weak_copyleft")
    if is_cddl:
        return ("CDDL-1.0", "weak_copyleft")
    if re.search(r"MIT\s+License|Permission\s+is\s+hereby\s+granted,\s+free\s+of\s+charge", text, re.IGNORECASE):
        return ("MIT", "permissive")
    if re.search(r"Apache\s+License", text, re.IGNORECASE):
        return ("Apache-2.0", "permissive")
    if re.search(r"BSD\s+3-Clause|BSD\s+2-Clause|Redistribution\s+and\s+use\s+in\s+source", text, re.IGNORECASE):
        return ("BSD", "permissive")
    if re.search(r"Proprietary|All\s+Rights\s+Reserved|Все\s+права\s+защищены", text, re.IGNORECASE):
        return ("Proprietary", "proprietary")
    return ("Declared", "declared")


def _check_root_licenses(target: Path, root_licenses: list[Path], base_dir: Path) -> tuple[str, list[Finding]]:
    """Inspect full text of root LICENSE* files for RPO005."""
    findings: list[Finding] = []
    if target.is_dir() and not root_licenses:
        findings.append(
            Finding(
                rule_id="RPO005",
                severity="high",
                manifest="LICENSE",
                line=1,
                package=target.name,
                version="",
                license="MISSING",
                message="В корне репозитория отсутствует файл LICENSE с декларацией лицензии правообладателя.",
                recommendation=RULE_META["RPO005"]["recommendation"],
                standard=RULE_META["RPO005"]["standard"],
            )
        )
        return ("MISSING", findings)

    detected_root_lic = ""
    for lic_path in root_licenses:
        rel = _rel_path(lic_path, base_dir)
        text = _read_text(lic_path)
        label, category = _classify_license_text(text)
        detected_root_lic = label

        if category == "strong_copyleft":
            findings.append(
                Finding(
                    rule_id="RPO005",
                    severity="high",
                    manifest=rel,
                    line=1,
                    package=target.name,
                    version="",
                    license=label,
                    message=f"Корневой файл {rel} содержит сильную copyleft/некоммерческую лицензию ({label}).",
                    recommendation=RULE_META["RPO005"]["recommendation"],
                    standard=RULE_META["RPO005"]["standard"],
                )
            )

    return (detected_root_lic or "Declared", findings)


def evaluate_component(comp: Component) -> list[Finding]:
    """Run rules RPO001, RPO002, RPO003, RPO004, RPO006 on a parsed component."""
    out: list[Finding] = []
    lic_cls = classify_license(comp.license)

    # RPO001: Strong copyleft / source-available
    if lic_cls == "strong_copyleft":
        out.append(
            Finding(
                rule_id="RPO001",
                severity="critical",
                manifest=comp.manifest,
                line=comp.line,
                package=comp.name,
                version=comp.version or comp.version_spec,
                license=comp.license,
                message=f"Зависимость `{comp.name}` использует вирусную/некоммерческую лицензию `{comp.license}`.",
                recommendation=RULE_META["RPO001"]["recommendation"],
                standard=RULE_META["RPO001"]["standard"],
            )
        )

    # RPO002: Foreign proprietary DBMS/SaaS/cloud SDK lock-in
    prop_match = check_proprietary_sdk(comp.name)
    if prop_match is not None:
        sev, reason = prop_match
        out.append(
            Finding(
                rule_id="RPO002",
                severity=sev,
                manifest=comp.manifest,
                line=comp.line,
                package=comp.name,
                version=comp.version or comp.version_spec,
                license=comp.license or "UNKNOWN",
                message=f"Обнаружена зависимость `{comp.name}` ({reason}).",
                recommendation=RULE_META["RPO002"]["recommendation"],
                standard=RULE_META["RPO002"]["standard"],
            )
        )

    # RPO003: Weak copyleft
    if lic_cls == "weak_copyleft":
        out.append(
            Finding(
                rule_id="RPO003",
                severity="high",
                manifest=comp.manifest,
                line=comp.line,
                package=comp.name,
                version=comp.version or comp.version_spec,
                license=comp.license,
                message=f"Зависимость `{comp.name}` использует слабый copyleft `{comp.license}` (требуется проверка динамической линковки и юридической границы).",
                recommendation=RULE_META["RPO003"]["recommendation"],
                standard=RULE_META["RPO003"]["standard"],
            )
        )

    # RPO004: Missing/UNKNOWN license metadata, UNLICENSED proprietary dep, or direct VCS URL dependency
    if comp.is_vcs_url:
        out.append(
            Finding(
                rule_id="RPO004",
                severity="high",
                manifest=comp.manifest,
                line=comp.line,
                package=comp.name,
                version=comp.version or comp.version_spec,
                license=comp.license or "UNKNOWN",
                message=f"Прямая VCS-зависимость `{comp.name}` (`{comp.version_spec}`) без зафиксированной релизной версии и проверенной лицензии.",
                recommendation=RULE_META["RPO004"]["recommendation"],
                standard=RULE_META["RPO004"]["standard"],
            )
        )
    elif lic_cls == "proprietary":
        out.append(
            Finding(
                rule_id="RPO004",
                severity="high",
                manifest=comp.manifest,
                line=comp.line,
                package=comp.name,
                version=comp.version or comp.version_spec,
                license=comp.license,
                message=f"Зависимость `{comp.name}` объявлена как `{comp.license}` (проприетарная/непермиссивная): требуется проверка прав коммерческого использования.",
                recommendation=RULE_META["RPO004"]["recommendation"],
                standard=RULE_META["RPO004"]["standard"],
            )
        )
    elif lic_cls == "other":
        out.append(
            Finding(
                rule_id="RPO004",
                severity="high",
                manifest=comp.manifest,
                line=comp.line,
                package=comp.name,
                version=comp.version or comp.version_spec,
                license=comp.license,
                message=f"Зависимость `{comp.name}` использует нестандартную/неподтверждённую лицензию `{comp.license}`: требуется юридическая проверка прав коммерческого использования.",
                recommendation=RULE_META["RPO004"]["recommendation"],
                standard=RULE_META["RPO004"]["standard"],
            )
        )
    elif lic_cls == "unknown":
        out.append(
            Finding(
                rule_id="RPO004",
                severity="high",
                manifest=comp.manifest,
                line=comp.line,
                package=comp.name,
                version=comp.version or comp.version_spec,
                license=comp.license or "UNKNOWN",
                message=f"У зависимости `{comp.name}` отсутствуют или не подтверждены метаданные лицензии (`UNKNOWN`).",
                recommendation=RULE_META["RPO004"]["recommendation"],
                standard=RULE_META["RPO004"]["standard"],
            )
        )

    # RPO006: Floating / unpinned version
    if comp.is_floating and not comp.is_vcs_url:
        out.append(
            Finding(
                rule_id="RPO006",
                severity="medium",
                manifest=comp.manifest,
                line=comp.line,
                package=comp.name,
                version=comp.version_spec,
                license=comp.license or "UNKNOWN",
                message=f"Незафиксированная версия зависимости `{comp.name}` (`{comp.version_spec}`): нарушает воспроизводимость сборки ГОСТ Р 56939-2024.",
                recommendation=RULE_META["RPO006"]["recommendation"],
                standard=RULE_META["RPO006"]["standard"],
            )
        )

    return out


def audit_target(target: Path) -> dict[str, Any]:
    """Run full deterministic audit on a directory or single manifest file."""
    target = target.resolve()
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    base_dir = target if target.is_dir() else target.parent
    manifests, root_licenses = discover_manifests(target)
    if not manifests and not root_licenses:
        raise ValueError(f"No supported manifests or LICENSE files found in: {target}")

    all_components: list[Component] = []
    all_findings: list[Finding] = []

    root_license_status, root_lic_findings = _check_root_licenses(target, root_licenses, base_dir)
    all_findings.extend(root_lic_findings)

    # Map parent dir -> set of manifest filenames for lockfile priority deduplication
    lockfile_names = {"package-lock.json", "poetry.lock", "Cargo.lock"}

    def _norm_dep_name(dep_name: str, eco: str) -> str:
        lowered = (dep_name or "").strip().lower()
        if eco == "pypi":
            return re.sub(r"[_.-]+", "-", lowered)
        return lowered

    def _source_priority(manifest_name: str, comp: Component) -> tuple[int, int, int]:
        if manifest_name in lockfile_names:
            src_tier = 3
        elif REQUIREMENTS_RE.match(manifest_name):
            src_tier = 2
        else:
            src_tier = 1
        pinned_tier = 1 if (comp.is_pinned and not comp.is_floating) else 0
        lic_tier = 1 if classify_license(comp.license) != "unknown" else 0
        return (src_tier, pinned_tier, lic_tier)

    # Deduplicate identical (parent_dir, ecosystem, normalized_name) across manifest + lockfile + requirements
    dedup_map: dict[tuple[Path, str, str], tuple[tuple[int, int, int], Component]] = {}
    dedup_order: list[tuple[Path, str, str]] = []

    for mpath in manifests:
        rel = _rel_path(mpath, base_dir)
        name = mpath.name
        if name == "package-lock.json":
            comps, fnds = _parse_package_lock(mpath, rel)
        elif name == "package.json":
            comps, fnds = _parse_package_json(mpath, rel)
        elif REQUIREMENTS_RE.match(name):
            comps, fnds = _parse_requirements(mpath, rel)
        elif name == "pyproject.toml":
            comps, fnds = _parse_pyproject_toml(mpath, rel, target_root=base_dir)
        elif name == "poetry.lock":
            comps, fnds = _parse_poetry_lock(mpath, rel)
        elif name == "go.mod":
            comps, fnds = _parse_go_mod(mpath, rel)
        elif name == "pom.xml":
            comps, fnds = _parse_pom_xml(mpath, rel)
        elif name == "Cargo.toml":
            comps, fnds = _parse_cargo_toml(mpath, rel)
        elif name == "Cargo.lock":
            comps, fnds = _parse_cargo_lock(mpath, rel)
        elif mpath.suffix.lower() == ".csproj":
            comps, fnds = _parse_csproj(mpath, rel)
        else:
            continue

        all_findings.extend(fnds)

        for comp in comps:
            # Enrich components lacking explicit license metadata using curated known-package dictionary
            if classify_license(comp.license) == "unknown":
                known = lookup_known_package_license(comp.name, comp.ecosystem)
                if known:
                    comp.license = known

            dkey = (mpath.parent, comp.ecosystem, _norm_dep_name(comp.name, comp.ecosystem))
            prio = _source_priority(name, comp)
            if dkey not in dedup_map:
                dedup_map[dkey] = (prio, comp)
                dedup_order.append(dkey)
            else:
                prev_prio, prev_comp = dedup_map[dkey]
                if prio > prev_prio:
                    winner, loser = comp, prev_comp
                    win_prio = prio
                else:
                    winner, loser = prev_comp, comp
                    win_prio = prev_prio
                # Preserve VCS/git source flags and known license metadata from either record
                if loser.is_vcs_url and not winner.is_vcs_url:
                    winner.is_vcs_url = True
                    if not winner.version_spec and loser.version_spec:
                        winner.version_spec = loser.version_spec
                if classify_license(winner.license) == "unknown" and classify_license(loser.license) != "unknown":
                    winner.license = loser.license
                    winner.has_license_field = winner.has_license_field or loser.has_license_field
                dedup_map[dkey] = (win_prio, winner)

    for dkey in dedup_order:
        comp = dedup_map[dkey][1]
        all_components.append(comp)
        all_findings.extend(evaluate_component(comp))

    # Deduplicate findings deterministically
    seen_keys: set[tuple[str, str, int, str, str]] = set()
    unique_findings: list[Finding] = []
    for f in all_findings:
        key = (f.rule_id, f.manifest, f.line, f.package, f.message)
        if key not in seen_keys:
            seen_keys.add(key)
            unique_findings.append(f)

    unique_findings.sort(key=lambda x: (SEVERITY_ORDER.get(x.severity, 99), x.rule_id, x.manifest, x.line, x.package))

    # Compute deterministic Decimal metrics
    total_components = len(all_components)
    strong_copyleft_count = sum(1 for c in all_components if classify_license(c.license) == "strong_copyleft")
    weak_copyleft_count = sum(1 for c in all_components if classify_license(c.license) == "weak_copyleft")
    permissive_count = sum(1 for c in all_components if classify_license(c.license) == "permissive")
    unknown_license_count = sum(1 for c in all_components if classify_license(c.license) == "unknown")
    proprietary_sdk_count = sum(1 for c in all_components if check_proprietary_sdk(c.name) is not None)
    unpinned_count = sum(1 for c in all_components if c.is_floating and not c.is_vcs_url)

    risky_pkgs = {
        (f.manifest, f.package)
        for f in unique_findings
        if f.rule_id in ("RPO001", "RPO002", "RPO003", "RPO004", "RPO006")
    }
    crit_high_pkgs = {
        (f.manifest, f.package)
        for f in unique_findings
        if f.severity in ("critical", "high") and f.rule_id != "RPO005"
    }

    sev_counts = {"critical": 0, "high": 0, "medium": 0}
    rule_counts: dict[str, int] = {}
    for f in unique_findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        rule_counts[f.rule_id] = rule_counts.get(f.rule_id, 0) + 1

    denom = max(total_components, len(risky_pkgs))
    risk_share_pct = dec_pct(len(risky_pkgs), denom) if denom > 0 else Decimal("0.00")
    crit_high_share_pct = dec_pct(len(crit_high_pkgs), denom) if denom > 0 else Decimal("0.00")
    strong_share_pct = dec_pct(strong_copyleft_count, total_components)
    weak_share_pct = dec_pct(weak_copyleft_count, total_components)
    unknown_share_pct = dec_pct(unknown_license_count, total_components)

    readiness_score = (Decimal("100.00") - crit_high_share_pct).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    if any(f.rule_id == "RPO005" for f in unique_findings):
        readiness_score = max(Decimal("0.00"), readiness_score - Decimal("15.00")).quantize(
            Decimal("0.01"), rounding=ROUND_HALF_UP
        )
    if readiness_score < Decimal("0.00"):
        readiness_score = Decimal("0.00")

    has_non_rpo004_high = any(
        f.severity == "high" and f.rule_id != "RPO004" for f in unique_findings
    )
    if sev_counts["critical"] > 0:
        verdict = "BLOCKED"
    elif has_non_rpo004_high:
        verdict = "REVIEW_REQUIRED"
    elif rule_counts.get("RPO004", 0) > 0:
        verdict = "NEEDS_VERIFICATION"
    elif sev_counts["medium"] > 0:
        verdict = "READY_WITH_WARNINGS"
    else:
        verdict = "READY"

    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "target": _safe_target_display(target),
        "target_name": target.name,
        "root_license": root_license_status,
        "manifests_scanned": [_rel_path(p, base_dir) for p in manifests],
        "summary": {
            "verdict": verdict,
            "reestr_readiness_score_pct": str(readiness_score),
            "total_manifests": len(manifests),
            "total_components": total_components,
            "total_findings": len(unique_findings),
            "severity_counts": sev_counts,
            "rule_counts": dict(sorted(rule_counts.items())),
            "license_breakdown": {
                "permissive": permissive_count,
                "weak_copyleft": weak_copyleft_count,
                "strong_copyleft": strong_copyleft_count,
                "unknown": unknown_license_count,
            },
            "risk_metrics_pct": {
                "license_risk_share_pct": str(risk_share_pct),
                "critical_high_share_pct": str(crit_high_share_pct),
                "strong_copyleft_share_pct": str(strong_share_pct),
                "weak_copyleft_share_pct": str(weak_share_pct),
                "unknown_license_share_pct": str(unknown_share_pct),
            },
            "proprietary_sdk_count": proprietary_sdk_count,
            "unpinned_count": unpinned_count,
        },
        "components": [
            {
                "name": c.name,
                "version": c.version,
                "version_spec": c.version_spec,
                "license": c.license or "UNKNOWN",
                "ecosystem": c.ecosystem,
                "manifest": c.manifest,
                "line": c.line,
                "purl": c.purl,
            }
            for c in all_components
        ],
        "findings": [f.to_dict() for f in unique_findings],
    }


SPDX_EXPRESSION_RE = re.compile(
    r"[()]|(?<=[\s)])(?:AND|OR|WITH)(?=[\s(])",
    re.IGNORECASE,
)


def _cdx_license_entry(lic_str: str) -> dict[str, Any]:
    if SPDX_EXPRESSION_RE.search(lic_str):
        return {"expression": lic_str}
    return {"license": {"id": lic_str}}


def build_cyclonedx_sbom(report: dict[str, Any]) -> dict[str, Any]:
    """Build a valid CycloneDX 1.5 JSON SBOM from the audit report."""
    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    seen: set[tuple[str, str, str]] = set()
    cdx_components: list[dict[str, Any]] = []

    for comp in report.get("components", []):
        eco = str(comp.get("ecosystem") or "")
        name = str(comp.get("name") or "")
        ver = str(comp.get("version") or "")
        key = (eco, name, ver)
        if key in seen or not name:
            continue
        seen.add(key)

        lic_str = str(comp.get("license") or "").strip()
        licenses_field: list[dict[str, Any]] = []
        if lic_str and lic_str.upper() != "UNKNOWN":
            licenses_field.append(_cdx_license_entry(lic_str))

        entry: dict[str, Any] = {
            "type": "library",
            "bom-ref": comp.get("purl") or f"pkg:{eco}/{name}",
            "name": name,
            "version": ver or "unknown",
            "purl": comp.get("purl") or f"pkg:{eco}/{name}",
            "properties": [
                {"name": "reestr-po:ecosystem", "value": eco},
                {"name": "reestr-po:manifest", "value": str(comp.get("manifest") or "")},
            ],
        }
        if licenses_field:
            entry["licenses"] = licenses_field
        cdx_components.append(entry)

    root_lic = str(report.get("root_license") or "")
    meta_comp: dict[str, Any] = {
        "type": "application",
        "name": str(report.get("target_name") or "application"),
    }
    if root_lic and root_lic not in ("MISSING", "Declared"):
        meta_comp["licenses"] = [_cdx_license_entry(root_lic)]

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": now_iso,
            "tools": [
                {
                    "vendor": TOOL_NAME,
                    "name": TOOL_NAME,
                    "version": TOOL_VERSION,
                }
            ],
            "component": meta_comp,
        },
        "components": cdx_components,
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Render concise Russian Markdown audit report."""
    s = report["summary"]
    sev = s["severity_counts"]
    rm = s["risk_metrics_pct"]
    lb = s["license_breakdown"]

    lines: list[str] = [
        "# Отчёт аудита лицензий, зависимостей и SBOM (Реестр российского ПО / ГОСТ Р 56939-2024)",
        "",
        f"- **Цель проверки:** `{report['target_name']}`",
        f"- **Вердикт готовности:** `{s['verdict']}`",
        f"- **Индекс готовности к Реестру ПО:** `{s['reestr_readiness_score_pct']}%`",
        f"- **Корневая лицензия:** `{report['root_license']}`",
        f"- **Просканировано манифестов:** `{s['total_manifests']}`",
        f"- **Всего компонентов:** `{s['total_components']}`",
        f"- **Всего замечаний:** `{s['total_findings']}` (critical: `{sev.get('critical', 0)}`, high: `{sev.get('high', 0)}`, medium: `{sev.get('medium', 0)}`)",
        "",
        "## Метрики лицензионных рисков (Decimal, ROUND_HALF_UP)",
        "",
        "| Показатель | Значение |",
        "| --- | ---: |",
        f"| Доля рисковых компонентов | {rm['license_risk_share_pct']}% |",
        f"| Доля critical/high компонентов | {rm['critical_high_share_pct']}% |",
        f"| Доля сильного copyleft (RPO001) | {rm['strong_copyleft_share_pct']}% ({lb['strong_copyleft']}) |",
        f"| Доля слабого copyleft (RPO003) | {rm['weak_copyleft_share_pct']}% ({lb['weak_copyleft']}) |",
        f"| Доля неизвестных лицензий | {rm['unknown_license_share_pct']}% ({lb['unknown']}) |",
        f"| Зарубежные проприетарные SDK (RPO002) | {s['proprietary_sdk_count']} |",
        f"| Незафиксированные версии (RPO006) | {s['unpinned_count']} |",
        "",
        "## Просканированные манифесты",
        "",
    ]
    for m in report["manifests_scanned"]:
        lines.append(f"- `{m}`")
    if not report["manifests_scanned"]:
        lines.append("- (манифесты зависимостей не обнаружены)")

    lines.extend(["", "## Найденные замечания", ""])
    if not report["findings"]:
        lines.append("Нарушений правил `RPO001`-`RPO006` не обнаружено.")
    else:
        lines.append("| Правило | Критичность | Манифест:строка | Пакет | Версия | Лицензия | Описание |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for f in report["findings"]:
            msg = str(f["message"]).replace("|", "\\|")
            pkg = str(f["package"]).replace("|", "\\|")
            ver = str(f["version"]).replace("|", "\\|")
            lic = str(f["license"]).replace("|", "\\|")
            lines.append(
                f"| `{f['rule_id']}` | **{f['severity']}** | `{f['manifest']}:{f['line']}` | `{pkg}` | `{ver}` | `{lic}` | {msg} |"
            )

        lines.extend(["", "## Рекомендации по устранению", ""])
        seen_rules: set[str] = set()
        for f in report["findings"]:
            rid = f["rule_id"]
            if rid not in seen_rules:
                seen_rules.add(rid)
                meta = RULE_META.get(rid, {})
                lines.append(f"- **`{rid}`** ({meta.get('standard', '')}): {meta.get('recommendation', f['recommendation'])}")

    lines.append("")
    return "\n".join(lines)


def write_csv(findings: list[dict[str, Any]], csv_path: Path) -> None:
    """Write findings CSV with CSV Formula Injection protection."""
    fieldnames = [
        "rule_id",
        "severity",
        "standard",
        "manifest",
        "line",
        "package",
        "version",
        "license",
        "message",
        "recommendation",
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for row in findings:
            safe_row = {k: sanitize_csv_cell(row.get(k, "")) for k in fieldnames}
            writer.writerow(safe_row)


class _CliArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: error: {message}\n")


def main(argv: list[str] | None = None) -> int:
    parser = _CliArgumentParser(
        description="Deterministic license, dependency, and CycloneDX 1.5 SBOM auditor for PP RF No. 1236 & GOST R 56939-2024."
    )
    parser.add_argument("--target", required=True, type=Path, help="Path to repository directory or manifest file")
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("reestr_po_audit_output"),
        help="Directory to write audit reports (JSON, MD, CSV, optional SBOM)",
    )
    parser.add_argument(
        "--sbom",
        action="store_true",
        help="Generate CycloneDX 1.5 SBOM (sbom_cyclonedx.json) in --out-dir",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Return exit code 2 if any critical or high severity findings are detected",
    )
    args = parser.parse_args(argv)

    try:
        report = audit_target(args.target)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / "reestr_po_audit.json"
    md_path = out_dir / "reestr_po_audit.md"
    csv_path = out_dir / "reestr_po_audit.csv"

    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    write_csv(report["findings"], csv_path)

    if args.sbom:
        sbom = build_cyclonedx_sbom(report)
        sbom_path = out_dir / "sbom_cyclonedx.json"
        sbom_path.write_text(json.dumps(sbom, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    sev = report["summary"]["severity_counts"]
    if args.strict and (sev.get("critical", 0) > 0 or sev.get("high", 0) > 0):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
