#!/usr/bin/env python3
"""Deterministic static privacy & 152-FZ auditor for mobile repositories (Android, iOS, Flutter, React Native)."""
from __future__ import annotations

import argparse
import csv
import json
import plistlib
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from typing import Any

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

SUPPORTED_FILENAMES = frozenset({
    "androidmanifest.xml",
    "build.gradle",
    "build.gradle.kts",
    "libs.versions.toml",
    "podfile",
    "podfile.lock",
    "package.resolved",
    "info.plist",
    "pubspec.yaml",
    "pubspec.lock",
    "package.json",
})

DEPENDENCY_FILENAMES = frozenset({
    "build.gradle",
    "build.gradle.kts",
    "libs.versions.toml",
    "podfile",
    "podfile.lock",
    "package.resolved",
    "pubspec.yaml",
    "pubspec.lock",
    "package.json",
})

SKIP_DIRS = frozenset({
    ".git",
    "node_modules",
    "build",
    ".gradle",
    "pods",
    "sample_output",
    "__pycache__",
    ".pytest_cache",
})

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")

HIGH_RISK_ANDROID_PERMISSIONS = frozenset({
    "READ_CONTACTS",
    "READ_CALL_LOG",
    "READ_SMS",
    "RECEIVE_SMS",
    "ACCESS_BACKGROUND_LOCATION",
    "READ_PHONE_STATE",
    "QUERY_ALL_PACKAGES",
    "RECORD_AUDIO",
    "CAMERA",
})

FOREIGN_SDK_SIGNATURES: list[tuple[str, str, re.Pattern[str], str]] = [
    (
        "firebase-analytics",
        "Firebase Analytics",
        re.compile(r"(?i)(firebase[-_/]analytics|firebaseanalytics)"),
        "Замените Firebase Analytics на AppMetrica (Яндекс) или MyTracker (VK) с локализацией данных в РФ.",
    ),
    (
        "firebase-crashlytics",
        "Firebase Crashlytics",
        re.compile(r"(?i)(firebase[-_/]crashlytics|firebasecrashlytics)"),
        "Замените Firebase Crashlytics на AppMetrica Crashes, Tracer (VK) или self-hosted Sentry в РФ.",
    ),
    (
        "appsflyer",
        "AppsFlyer SDK",
        re.compile(r"(?i)(appsflyer)"),
        "Замените AppsFlyer на MyTracker (VK) или AppMetrica для атрибуции установок без трансграничной передачи ПДн.",
    ),
    (
        "adjust",
        "Adjust SDK",
        re.compile(
            r"(?i)(com\.adjust\.sdk|\badjust[_-]sdk\b|react-native-adjust|adjust_flutter|"
            r"github\.com/adjust/|^\s*pod\s+['\"]Adjust['\"]|^\s*-\s*Adjust\s*\()"
        ),
        "Замените Adjust на MyTracker (VK) или AppMetrica с хранением данных в РФ.",
    ),
    (
        "amplitude",
        "Amplitude SDK",
        re.compile(
            r"(?i)(com\.amplitude|@amplitude/|amplitude[-_](?:android|ios|swift|flutter|react-native|analytics|sdk)|"
            r"^\s*pod\s+['\"]Amplitude(?:Swift|-iOS)?['\"]|^\s*-\s*Amplitude(?:Swift|-iOS)?\s*\()"
        ),
        "Замените Amplitude на AppMetrica или self-hosted аналитику (PostHog/ClickHouse на серверах в РФ).",
    ),
    (
        "mixpanel",
        "Mixpanel SDK",
        re.compile(r"(?i)(mixpanel)"),
        "Замените Mixpanel на AppMetrica или self-hosted аналитику в РФ.",
    ),
    (
        "branch",
        "Branch.io SDK",
        re.compile(
            r"(?i)(io\.branch\.sdk|branch[-_]sdk|react-native-branch|flutter_branch_sdk|\bbranchmetrics\b|"
            r"^\s*pod\s+['\"]Branch(?:SDK)?['\"]|^\s*-\s*Branch(?:SDK)?\s*\()"
        ),
        "Замените Branch на MyTracker Deep Linking или собственные universal/app links на российском домене.",
    ),
    (
        "facebook-sdk",
        "Facebook / Meta SDK",
        re.compile(r"(?i)(facebook[-_]core|facebook[-_]android[-_]sdk|fbsdkcorekit|react-native-fbsdk|flutter_facebook_auth)"),
        "Удалите Facebook/Meta SDK (риск по 152-ФЗ и ограничениям РФ); используйте VK ID / AppMetrica / MyTracker.",
    ),
    (
        "onesignal",
        "OneSignal SDK",
        re.compile(r"(?i)(onesignal)"),
        "Замените OneSignal на RuStore Push SDK (ru.rustore.sdk:pushclient) и/или собственный push-шлюз в РФ.",
    ),
    (
        "google-mobile-ads",
        "Google Mobile Ads / AdMob SDK",
        re.compile(r"(?i)(google[-_]mobile[-_]ads|play[-_]services[-_]ads|google-mobile-ads-sdk)"),
        "Удалите Google Mobile Ads (AdMob) и используйте российские рекламные сети (Яндекс Рекламная сеть / VK Ads) с учётом 152-ФЗ.",
    ),
]

GMS_PUSH_PATTERN = re.compile(r"(?i)(firebase[-_/]messaging|play[-_]services[-_]gcm)")
RUSTORE_PUSH_PATTERN = re.compile(r"(?i)(ru\.rustore\.sdk:pushclient|rustore[-_]?pushclient|rustore[-_]?push)")

GMS_BILLING_PATTERN = re.compile(r"(?i)(com\.android\.billingclient:billing|\bbillingclient\b|in_app_purchase_android)")
RUSTORE_BILLING_PATTERN = re.compile(r"(?i)(ru\.rustore\.sdk:billingclient|rustore[-_]?billingclient|rustore[-_]?billing)")

NS_USAGE_DESC_PATTERN = re.compile(r"^NS.*UsageDescription$")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    platform: str
    file: str
    line: int
    title: str
    message: str
    snippet: str
    recommendation: str


RE_SAFE_INTL_PHONE = re.compile(r"^\+\d{10,15}$")
RE_SAFE_NUMBER = re.compile(r"^-?\d+(?:[.,]\d+)?$")


def sanitize_csv_cell(value: object) -> str:
    """Protect CSV cells from Excel/Calc formula injection.

    Valid international phones and plain negative numbers are kept unprefixed.
    """
    text = "" if value is None else str(value)
    if not text:
        return ""
    if RE_SAFE_INTL_PHONE.match(text) or RE_SAFE_NUMBER.match(text):
        return text
    if text[0] in ("\t", "\r", "\n") or text.lstrip()[:1] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def read_text_with_fallback(path: Path) -> str:
    raw = path.read_bytes()
    for encoding in ("utf-8-sig", "utf-8", "cp1251", "cp866"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def discover_mobile_files(target: Path) -> list[Path]:
    """Find supported mobile manifest and dependency files."""
    if target.is_file():
        if target.name.lower() in SUPPORTED_FILENAMES:
            return [target]
        return []

    found: list[Path] = []
    for path in sorted(target.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(target).parts[:-1]
        if any(part.lower() in SKIP_DIRS for part in rel_parts):
            continue
        if path.name.lower() in SUPPORTED_FILENAMES:
            found.append(path)
    return found


def detect_platform(path: Path) -> str:
    name = path.name.lower()
    if name in ("androidmanifest.xml", "build.gradle", "build.gradle.kts", "libs.versions.toml"):
        return "android"
    if name in ("info.plist", "podfile", "podfile.lock", "package.resolved"):
        return "ios"
    if name in ("pubspec.yaml", "pubspec.lock"):
        return "flutter"
    if name == "package.json":
        return "react-native"
    return "mobile"


def relative_display(path: Path, root: Path) -> str:
    if root.is_file():
        return path.name
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def find_line_number(lines: list[str], needle: str, case_insensitive: bool = True) -> int:
    target = needle.lower() if case_insensitive else needle
    for idx, line in enumerate(lines, start=1):
        hay = line.lower() if case_insensitive else line
        if target in hay:
            return idx
    return 1


def extract_dependency_entries(path: Path, text: str) -> list[tuple[int, str]]:
    """Extract (line_number, candidate_string) pairs from dependency manifests."""
    name = path.name.lower()
    lines = text.splitlines()

    if name == "package.json":
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                entries: list[tuple[int, str]] = []
                for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                    deps = data.get(section)
                    if isinstance(deps, dict):
                        for pkg_name, ver in deps.items():
                            line_no = find_line_number(lines, f'"{pkg_name}"', case_insensitive=False)
                            entries.append((line_no, f"{pkg_name}: {ver}"))
                return entries
        except json.JSONDecodeError:
            pass

    if name == "package.resolved":
        try:
            data = json.loads(text)
            pins: list[Any] = []
            if isinstance(data, dict):
                if isinstance(data.get("pins"), list):
                    pins = data["pins"]
                elif isinstance(data.get("object"), dict) and isinstance(data["object"].get("pins"), list):
                    pins = data["object"]["pins"]
            entries = []
            for pin in pins:
                if not isinstance(pin, dict):
                    continue
                ident = str(pin.get("identity") or pin.get("package") or "")
                loc = str(pin.get("location") or pin.get("repositoryURL") or "")
                token = f"{ident} {loc}".strip()
                if token:
                    line_no = find_line_number(lines, ident or loc, case_insensitive=True)
                    entries.append((line_no, token))
            if entries:
                return entries
        except json.JSONDecodeError:
            pass

    entries = []
    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        if stripped.startswith(("//", "#", "/*", "*")):
            continue
        entries.append((idx, stripped))
    return entries


def is_test_or_framework_plist(path: Path, root: Path) -> bool:
    """Return True for AppFrameworkInfo.plist or plists inside *Tests*/*UITests* directories."""
    if path.name.lower() == "appframeworkinfo.plist":
        return True
    if not root.is_file():
        try:
            rel_parts = path.relative_to(root).parts[:-1]
        except ValueError:
            rel_parts = ()
        for part in rel_parts:
            p_low = part.lower()
            if "tests" in p_low:
                return True
    return False


def is_non_prod_android_manifest(path: Path, root: Path) -> bool:
    """Return True for Android manifests under debug/profile/test/androidTest source sets."""
    rel_lower = relative_display(path, root).lower()
    non_prod_prefixes = ("src/debug/", "src/profile/", "src/test/", "src/androidtest/")
    return rel_lower.startswith(non_prod_prefixes) or any(
        f"/{prefix}" in rel_lower for prefix in non_prod_prefixes
    )


def scan_dependency_file(
    path: Path,
    root: Path,
    findings: list[Finding],
    gms_state: dict[str, Any],
) -> None:
    text = read_text_with_fallback(path)
    entries = extract_dependency_entries(path, text)
    rel_file = relative_display(path, root)
    platform = detect_platform(path)

    seen_foreign_sdks: set[str] = gms_state.setdefault("seen_foreign_sdks", set())
    seen_gms_push = False
    seen_gms_billing = False

    for line_no, candidate in entries:
        for sdk_id, sdk_label, pattern, recommendation in FOREIGN_SDK_SIGNATURES:
            if sdk_id not in seen_foreign_sdks and pattern.search(candidate):
                seen_foreign_sdks.add(sdk_id)
                gms_state["has_foreign_tracking_sdk"] = True
                findings.append(
                    Finding(
                        rule_id="MOB152_001",
                        severity="critical",
                        platform=platform,
                        file=rel_file,
                        line=line_no,
                        title=f"Зарубежный SDK: {sdk_label}",
                        message=(
                            f"Обнаружен зарубежный SDK {sdk_label}, передающий идентификаторы устройств "
                            f"и ПДн пользователей РФ за рубеж (риск ст. 12 152-ФЗ и ст. 13.11 КоАП)."
                        ),
                        snippet=candidate[:160],
                        recommendation=recommendation,
                    )
                )

        if RUSTORE_PUSH_PATTERN.search(candidate):
            gms_state["has_rustore_push"] = True
        if RUSTORE_BILLING_PATTERN.search(candidate):
            gms_state["has_rustore_billing"] = True

        if not seen_gms_push and GMS_PUSH_PATTERN.search(candidate):
            seen_gms_push = True
            gms_state["gms_push_hits"].append((rel_file, platform, line_no, candidate[:160]))
        if not seen_gms_billing and GMS_BILLING_PATTERN.search(candidate):
            seen_gms_billing = True
            gms_state["gms_billing_hits"].append((rel_file, platform, line_no, candidate[:160]))


def _get_android_attr(elem: ET.Element, attr_name: str) -> str | None:
    val = elem.attrib.get(f"{ANDROID_NS}{attr_name}")
    if val is not None:
        return val
    return elem.attrib.get(attr_name)


def scan_android_manifest(path: Path, root: Path, findings: list[Finding]) -> None:
    if is_non_prod_android_manifest(path, root):
        return
    text = read_text_with_fallback(path)
    lines = text.splitlines()
    rel_file = relative_display(path, root)

    try:
        xml_root = ET.fromstring(text)
    except ET.ParseError as exc:
        findings.append(
            Finding(
                rule_id="MOB152_006",
                severity="medium",
                platform="android",
                file=rel_file,
                line=1,
                title="Ошибка разбора AndroidManifest.xml",
                message=f"Не удалось разобрать XML AndroidManifest.xml: {exc}",
                snippet="AndroidManifest.xml",
                recommendation="Исправьте синтаксис XML в AndroidManifest.xml и повторите аудит.",
            )
        )
        return

    seen_permissions: set[str] = set()
    for tag_name in ("uses-permission", "uses-permission-sdk-23"):
        for elem in xml_root.iter():
            local_tag = elem.tag.split("}")[-1]
            if local_tag != tag_name:
                continue
            perm_raw = _get_android_attr(elem, "name") or ""
            short_perm = perm_raw.split(".")[-1].strip().upper()
            if short_perm in HIGH_RISK_ANDROID_PERMISSIONS and short_perm not in seen_permissions:
                seen_permissions.add(short_perm)
                line_no = find_line_number(lines, perm_raw or short_perm, case_insensitive=True)
                snippet = lines[line_no - 1].strip()[:160] if 1 <= line_no <= len(lines) else perm_raw
                findings.append(
                    Finding(
                        rule_id="MOB152_003",
                        severity="critical",
                        platform="android",
                        file=rel_file,
                        line=line_no,
                        title=f"Опасное разрешение Android: {short_perm}",
                        message=(
                            f"Запрошено чувствительное разрешение {perm_raw}, затрагивающее ПДн и приватность "
                            f"пользователя; требуется обоснование по принципу минимизации (ч. 5 ст. 5 152-ФЗ)."
                        ),
                        snippet=snippet,
                        recommendation=(
                            f"Удалите {short_perm}, если оно не критично для базового сценария, или задокументируйте "
                            f"цель обработки ПДн и запрашивайте разрешение только в момент использования функции."
                        ),
                    )
                )

    for elem in xml_root.iter():
        if elem.tag.split("}")[-1] != "application":
            continue

        cleartext = (_get_android_attr(elem, "usesCleartextTraffic") or "").strip().lower()
        if cleartext == "true":
            line_no = find_line_number(lines, "usesCleartextTraffic", case_insensitive=True)
            snippet = lines[line_no - 1].strip()[:160] if 1 <= line_no <= len(lines) else 'android:usesCleartextTraffic="true"'
            findings.append(
                Finding(
                    rule_id="MOB152_005",
                    severity="critical",
                    platform="android",
                    file=rel_file,
                    line=line_no,
                    title="Разрешён незашифрованный HTTP-трафик (Android)",
                    message='В AndroidManifest.xml включён android:usesCleartextTraffic="true", что допускает передачу ПДн по открытому HTTP.',
                    snippet=snippet,
                    recommendation='Установите android:usesCleartextTraffic="false" и настройте network_security_config.xml с обязательным TLS.',
                )
            )

        debuggable = (_get_android_attr(elem, "debuggable") or "").strip().lower()
        if debuggable == "true":
            line_no = find_line_number(lines, "debuggable", case_insensitive=True)
            snippet = lines[line_no - 1].strip()[:160] if 1 <= line_no <= len(lines) else 'android:debuggable="true"'
            findings.append(
                Finding(
                    rule_id="MOB152_006",
                    severity="medium",
                    platform="android",
                    file=rel_file,
                    line=line_no,
                    title="Включён флаг android:debuggable",
                    message='В AndroidManifest.xml задан android:debuggable="true", что упрощает извлечение ПДн и токенов из памяти приложения.',
                    snippet=snippet,
                    recommendation='Удалите android:debuggable="true" из основного манифеста (флаг должен включаться только для debug-сборки).',
                )
            )

        allow_backup_raw = _get_android_attr(elem, "allowBackup")
        allow_backup = allow_backup_raw.strip().lower() if allow_backup_raw is not None else ""
        data_extraction = (_get_android_attr(elem, "dataExtractionRules") or "").strip()
        full_backup = (_get_android_attr(elem, "fullBackupContent") or "").strip()
        if allow_backup != "false" and not data_extraction and not full_backup:
            if allow_backup_raw is None:
                line_no = find_line_number(lines, "<application", case_insensitive=True)
                snippet = lines[line_no - 1].strip()[:160] if 1 <= line_no <= len(lines) else "<application>"
                title = "Не задан android:allowBackup (по умолчанию true) без правил исключения ПДн"
                msg = (
                    "В AndroidManifest.xml не указан android:allowBackup (в Android по умолчанию true) "
                    "и отсутствуют android:dataExtractionRules / android:fullBackupContent: "
                    "локальные базы с ПДн могут выгружаться в облачный бэкап Google."
                )
            else:
                line_no = find_line_number(lines, "allowBackup", case_insensitive=True)
                snippet = lines[line_no - 1].strip()[:160] if 1 <= line_no <= len(lines) else 'android:allowBackup="true"'
                title = "Включён allowBackup без правил исключения ПДн"
                msg = (
                    'В AndroidManifest.xml задан android:allowBackup="true" без android:dataExtractionRules '
                    'и android:fullBackupContent: локальные базы с ПДн могут выгружаться в облачный бэкап Google.'
                )
            findings.append(
                Finding(
                    rule_id="MOB152_006",
                    severity="medium",
                    platform="android",
                    file=rel_file,
                    line=line_no,
                    title=title,
                    message=msg,
                    snippet=snippet,
                    recommendation='Установите android:allowBackup="false" или задайте dataExtractionRules / fullBackupContent с исключением БД и SharedPreferences.',
                )
            )


def scan_info_plist(
    path: Path,
    root: Path,
    findings: list[Finding],
    plist_records: list[dict[str, Any]],
) -> None:
    if is_test_or_framework_plist(path, root):
        return
    raw = path.read_bytes()
    rel_file = relative_display(path, root)
    if raw.startswith(b"bplist00"):
        text = ""
    else:
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = ""
    lines = text.splitlines() if text else []

    try:
        plist_data = plistlib.loads(raw)
    except Exception as exc:
        findings.append(
            Finding(
                rule_id="MOB152_004",
                severity="high",
                platform="ios",
                file=rel_file,
                line=1,
                title="Ошибка разбора Info.plist",
                message=f"Не удалось разобрать Info.plist через plistlib: {exc}",
                snippet="Info.plist",
                recommendation="Проверьте корректность структуры XML/binary Info.plist.",
            )
        )
        return

    if not isinstance(plist_data, dict):
        return

    ats = plist_data.get("NSAppTransportSecurity")
    if isinstance(ats, dict):
        if ats.get("NSAllowsArbitraryLoads") is True or ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
            key_hit = "NSAllowsArbitraryLoads" if ats.get("NSAllowsArbitraryLoads") is True else "NSAllowsArbitraryLoadsInWebContent"
            line_no = find_line_number(lines, key_hit, case_insensitive=False) if lines else 1
            snippet = lines[line_no - 1].strip()[:160] if 1 <= line_no <= len(lines) else f"{key_hit} = true"
            findings.append(
                Finding(
                    rule_id="MOB152_005",
                    severity="critical",
                    platform="ios",
                    file=rel_file,
                    line=line_no,
                    title="Разрешён незашифрованный HTTP-трафик (iOS ATS)",
                    message=f"В Info.plist включён {key_hit} = true, что отключает защиту App Transport Security и допускает HTTP.",
                    snippet=snippet,
                    recommendation="Установите NSAllowsArbitraryLoads = false и используйте исключительно HTTPS (TLS 1.2+).",
                )
            )

    usage_keys = [k for k in plist_data.keys() if isinstance(k, str) and NS_USAGE_DESC_PATTERN.match(k)]
    flagged_empty_keys: set[str] = set()

    for key in sorted(usage_keys):
        val = plist_data.get(key)
        if not isinstance(val, str) or not val.strip():
            flagged_empty_keys.add(key)
            line_no = find_line_number(lines, key, case_insensitive=False) if lines else 1
            snippet = lines[line_no - 1].strip()[:160] if 1 <= line_no <= len(lines) else key
            findings.append(
                Finding(
                    rule_id="MOB152_004",
                    severity="high",
                    platform="ios",
                    file=rel_file,
                    line=line_no,
                    title=f"Пустое описание разрешения {key}",
                    message=f"Ключ {key} в Info.plist пустой или не содержит текста обоснования цели доступа к ПДн/устройству.",
                    snippet=snippet,
                    recommendation=f"Заполните {key} понятным описанием цели обработки данных на русском языке.",
                )
            )

    plist_records.append({
        "rel_file": rel_file,
        "plist_data": plist_data,
        "lines": lines,
        "flagged_empty_keys": flagged_empty_keys,
    })


def compute_summary(files_scanned: int, findings: list[Finding]) -> dict[str, Any]:
    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    by_rule: dict[str, int] = {}
    for item in findings:
        by_severity[item.severity] = by_severity.get(item.severity, 0) + 1
        by_rule[item.rule_id] = by_rule.get(item.rule_id, 0) + 1

    total_findings = len(findings)
    weighted_points = Decimal(
        by_severity["critical"] * 10
        + by_severity["high"] * 5
        + by_severity["medium"] * 2
        + by_severity["low"] * 1
    )

    if files_scanned > 0:
        risk_per_file = (weighted_points / Decimal(files_scanned)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    else:
        risk_per_file = Decimal("0.00")

    if total_findings > 0:
        crit_high_share = (
            Decimal((by_severity["critical"] + by_severity["high"]) * 100) / Decimal(total_findings)
        ).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    else:
        crit_high_share = Decimal("0.00")

    readiness = max(Decimal("0.00"), Decimal("100.00") - weighted_points).quantize(
        Decimal("0.01"), rounding=ROUND_HALF_UP
    )

    return {
        "files_scanned": files_scanned,
        "total_findings": total_findings,
        "by_severity": by_severity,
        "by_rule": dict(sorted(by_rule.items())),
        "weighted_risk_points": str(weighted_points.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)),
        "risk_score_per_file": str(risk_per_file),
        "critical_high_share_pct": str(crit_high_share),
        "compliance_readiness_pct": str(readiness),
    }


def run_audit(target: Path) -> tuple[dict[str, Any], list[Finding], list[str]]:
    files = discover_mobile_files(target)
    if not files:
        return {}, [], []

    findings: list[Finding] = []
    gms_state: dict[str, Any] = {
        "has_foreign_tracking_sdk": False,
        "has_rustore_push": False,
        "has_rustore_billing": False,
        "gms_push_hits": [],
        "gms_billing_hits": [],
    }
    plist_records: list[dict[str, Any]] = []

    audited_files: list[Path] = []
    for file_path in files:
        lname = file_path.name.lower()
        if lname == "androidmanifest.xml":
            if is_non_prod_android_manifest(file_path, target):
                continue
            audited_files.append(file_path)
            scan_android_manifest(file_path, target, findings)
        elif lname == "info.plist":
            if is_test_or_framework_plist(file_path, target):
                continue
            audited_files.append(file_path)
            scan_info_plist(file_path, target, findings, plist_records)
        elif lname in DEPENDENCY_FILENAMES:
            audited_files.append(file_path)
            scan_dependency_file(file_path, target, findings, gms_state)

    if gms_state["gms_push_hits"] and not gms_state["has_rustore_push"]:
        for rel_file, platform, line_no, snippet in gms_state["gms_push_hits"]:
            findings.append(
                Finding(
                    rule_id="MOB152_002",
                    severity="high",
                    platform=platform,
                    file=rel_file,
                    line=line_no,
                    title="Жёсткая привязка к GMS Push без RuStore Push SDK",
                    message="Используется Firebase Messaging / GMS Push без резервного ru.rustore.sdk:pushclient.",
                    snippet=snippet,
                    recommendation="Добавьте ru.rustore.sdk:pushclient и реализуйте единый слой маршрутизации пушей для устройств без GMS и пользователей RuStore.",
                )
            )

    if gms_state["gms_billing_hits"] and not gms_state["has_rustore_billing"]:
        for rel_file, platform, line_no, snippet in gms_state["gms_billing_hits"]:
            findings.append(
                Finding(
                    rule_id="MOB152_002",
                    severity="high",
                    platform=platform,
                    file=rel_file,
                    line=line_no,
                    title="Жёсткая привязка к Google Play Billing без RuStore Billing SDK",
                    message="Используется com.android.billingclient:billing без фолбэка на ru.rustore.sdk:billingclient.",
                    snippet=snippet,
                    recommendation="Добавьте ru.rustore.sdk:billingclient (или СБП/ЮKassa) для приёма оплат в РФ и публикации в RuStore.",
                )
            )

    if gms_state["has_foreign_tracking_sdk"]:
        for rec in plist_records:
            pdata = rec["plist_data"]
            att_val = pdata.get("NSUserTrackingUsageDescription")
            if "NSUserTrackingUsageDescription" in rec["flagged_empty_keys"]:
                continue
            if not isinstance(att_val, str) or not att_val.strip():
                findings.append(
                    Finding(
                        rule_id="MOB152_004",
                        severity="high",
                        platform="ios",
                        file=rec["rel_file"],
                        line=1,
                        title="Отсутствует NSUserTrackingUsageDescription при наличии трекинг-SDK",
                        message=(
                            "В проекте обнаружены зарубежные аналитические/трекинг-SDK, но в Info.plist "
                            "не заполнен NSUserTrackingUsageDescription (App Tracking Transparency)."
                        ),
                        snippet="NSUserTrackingUsageDescription",
                        recommendation="Удалите зарубежные трекинг-SDK или добавьте корректный NSUserTrackingUsageDescription с запросом согласия пользователя.",
                    )
                )

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.rule_id, f.file, f.line, f.title))
    scanned_rel = [relative_display(p, target) for p in audited_files]
    summary = compute_summary(len(audited_files), findings)
    target_display = target.as_posix() if not target.is_absolute() else target.name
    report = {
        "tool": "152fz-mobile-sdk-privacy-audit",
        "version": "1.0.0",
        "target": target_display,
        "scanned_files": scanned_rel,
        "summary": summary,
        "findings": [asdict(f) for f in findings],
    }
    return report, findings, scanned_rel


def render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    by_sev = s["by_severity"]
    lines = [
        "# Отчёт статического аудита мобильного приложения (152-ФЗ / RuStore)",
        "",
        f"- **Цель проверки:** `{report['target']}`",
        f"- **Проверено файлов:** `{s['files_scanned']}`",
        f"- **Всего замечаний:** `{s['total_findings']}` "
        f"(critical: `{by_sev['critical']}`, high: `{by_sev['high']}`, medium: `{by_sev['medium']}`)",
        f"- **Взвешенный индекс риска:** `{s['weighted_risk_points']}` "
        f"(на файл: `{s['risk_score_per_file']}`)",
        f"- **Доля critical/high:** `{s['critical_high_share_pct']}%`",
        f"- **Индекс готовности к 152-ФЗ/RuStore:** `{s['compliance_readiness_pct']}%`",
        "",
        "## Проверенные файлы",
    ]
    for fpath in report["scanned_files"]:
        lines.append(f"- `{fpath}`")

    lines.append("")
    lines.append("## Выявленные замечания")
    if not report["findings"]:
        lines.append("")
        lines.append("Нарушений по правилам `MOB152_001`..`MOB152_006` не обнаружено.")
    else:
        lines.append("")
        lines.append("| Rule | Severity | Platform | Location | Title | Recommendation |")
        lines.append("|---|---|---|---|---|---|")
        for item in report["findings"]:
            loc = f"`{item['file']}:{item['line']}`"
            title = item["title"].replace("|", "\\|")
            rec = item["recommendation"].replace("|", "\\|")
            lines.append(
                f"| `{item['rule_id']}` | `{item['severity']}` | `{item['platform']}` | {loc} | {title} | {rec} |"
            )

    lines.append("")
    return "\n".join(lines)


def write_reports(out_dir: Path, report: dict[str, Any]) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / "mobile_152fz_audit.json"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    md_path = out_dir / "mobile_152fz_audit.md"
    md_path.write_text(render_markdown(report), encoding="utf-8")

    csv_path = out_dir / "mobile_152fz_audit.csv"
    fieldnames = [
        "rule_id",
        "severity",
        "platform",
        "file",
        "line",
        "title",
        "message",
        "snippet",
        "recommendation",
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for item in report["findings"]:
            row = {k: sanitize_csv_cell(item.get(k, "")) for k in fieldnames}
            writer.writerow(row)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic static 152-FZ & RuStore privacy auditor for mobile repositories."
    )
    parser.add_argument("--target", required=True, type=Path, help="Path to mobile repository directory or manifest file")
    parser.add_argument("--out-dir", required=True, type=Path, help="Directory for JSON/MD/CSV audit reports")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 2 when any critical or high finding is detected",
    )
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        return 0 if code == 0 else 1

    target: Path = args.target
    if not target.exists():
        print(f"Error: target path does not exist: {target}", file=sys.stderr)
        return 1

    report, findings, scanned = run_audit(target)
    if not scanned:
        print(f"Error: no supported mobile manifests found in: {target}", file=sys.stderr)
        return 1

    write_reports(args.out_dir, report)

    s = report["summary"]
    print(
        f"Audited {s['files_scanned']} mobile file(s): {s['total_findings']} finding(s) "
        f"(critical={s['by_severity']['critical']}, high={s['by_severity']['high']}, "
        f"medium={s['by_severity']['medium']}). Readiness={s['compliance_readiness_pct']}%."
    )

    if args.strict and (s["by_severity"]["critical"] > 0 or s["by_severity"]["high"] > 0):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
