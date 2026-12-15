#!/usr/bin/env python3
"""Deterministic static and fiscal auditor for Russian payment integrations and 54-FZ FFD 1.2 receipts.

Supports YooKassa, T-Kassa (Tinkoff), Robokassa, SBP NSPK, and 54-FZ FFD 1.2 JSON fixtures.
All monetary calculations strictly use decimal.Decimal. Python 3.10+ stdlib only.
"""
from __future__ import annotations

import argparse
import ast
import csv
import json
import re
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any

TOOL_NAME = "ru-sbp-yukassa-tbank-webhook-audit"
TOOL_VERSION = "1.0.0"

SOURCE_EXTENSIONS = {".py", ".js", ".ts", ".php", ".go"}
JSON_EXTENSIONS = {".json"}
SUPPORTED_EXTENSIONS = SOURCE_EXTENSIONS | JSON_EXTENSIONS
SKIP_DIRS = {"__pycache__", ".git", "node_modules", ".pytest_cache", "sample_output", ".venv", "venv"}

YOOKASSA_OFFICIAL_IPS = (
    "185.71.76.0/27",
    "185.71.77.0/27",
    "77.75.153.0/25",
    "77.75.154.128/25",
    "77.75.156.11",
    "77.75.156.35",
    "2a02:5180::/32",
)

VALID_YOOKASSA_VAT_CODES = set(range(1, 13))
VALID_TKASSA_TAXES = {
    "none",
    "vat0",
    "vat5",
    "vat7",
    "vat10",
    "vat20",
    "vat22",
    "vat105",
    "vat107",
    "vat110",
    "vat120",
    "vat122",
    "0%",
    "5%",
    "7%",
    "10%",
    "20%",
    "22%",
    "5/105",
    "7/107",
    "10/110",
    "20/120",
    "22/122",
    "без ндс",
}
OUTDATED_VAT_VALUES = {"vat18", "vat118", "18%", "18/118", "18"}

VALID_TAX_SYSTEM_CODES_ACTIVE = {1, 2, 3, 5, 6}
VALID_TAXATION_STRINGS = {"osn", "usn_income", "usn_income_outcome", "esn", "patent"}

MARKED_SUBJECT_VALUES = {"marked", "commodity_marked", "excise_marked", "payment_marked", "31", "33"}
PREPAYMENT_MODES = {"full_prepayment", "prepayment", "advance", "1", "2", "3"}
SERVICE_DESC_RE = re.compile(r"(?i)^\s*(ремонт|химчистк\w*|доставк\w*|услуг\w*)\b")
MARKED_GOODS_RE = re.compile(
    r"(?i)(кроссовк|обув|ботинк|туфл|духи|парфюм|туалетн\w*\s+вод|шин[аы]|покрышк|"
    r"молок|сыр\b|творог|йогурт|вод[аы]\s+питьев|минеральн\w*\s+вод|табак|сигарет|"
    r"лекарств|шуб[аы]|куртк|футболк|рубашк|джинс|одежд|пиво|бад\b|маркирован|честн\w*\s+знак)"
)

CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    provider: str
    file: str
    line: int
    message: str
    snippet: str
    recommendation: str


def sanitize_csv_cell(value: Any) -> str:
    """Prevent CSV formula injection in spreadsheet applications."""
    text = str(value) if value is not None else ""
    if text and text[0] in CSV_FORMULA_PREFIXES:
        return "'" + text
    return text


def read_text_with_fallback(path: Path) -> str:
    """Read file supporting utf-8-sig, utf-8, and cp1251 encodings."""
    raw = path.read_bytes()
    for enc in ("utf-8-sig", "utf-8", "cp1251"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def collect_target_files(target: Path) -> list[Path]:
    """Collect supported source and JSON files from a single file or directory."""
    if target.is_file():
        if target.suffix.lower() in SUPPORTED_EXTENSIONS:
            return [target]
        return []
    files: list[Path] = []
    for path in sorted(target.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(target).parts):
            continue
        if path.suffix.lower() in SUPPORTED_EXTENSIONS:
            files.append(path)
    return files


def _first_matching_line(
    lines: list[str], pattern: str, default: int = 1, ext: str | None = None
) -> tuple[int, str]:
    regex = re.compile(pattern, re.IGNORECASE)
    for idx, line in enumerate(lines, start=1):
        if ext is not None and (_is_comment_line(line, ext) or line.strip().startswith(('"""', "'''"))):
            continue
        if regex.search(line):
            return idx, line.strip()[:160]
    for idx, line in enumerate(lines, start=1):
        if regex.search(line):
            return idx, line.strip()[:160]
    snippet = lines[default - 1].strip()[:160] if 1 <= default <= len(lines) else ""
    return default, snippet


def _strip_line_comment(line: str, ext: str) -> str:
    if ext == ".py":
        return line.split("#", 1)[0]
    return re.sub(r"//.*$", "", line)


def _is_comment_line(line: str, ext: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return True
    if ext == ".py":
        return stripped.startswith("#")
    return stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")


def _to_decimal(val: Any) -> Decimal | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, Decimal):
        return val
    try:
        return Decimal(str(val).strip().replace(",", "."))
    except (InvalidOperation, ValueError):
        return None


@dataclass(frozen=True)
class ProjectContext:
    has_yookassa_ip_check: bool = False
    has_yookassa_api_recheck: bool = False
    has_tkassa_token_verifier: bool = False
    has_idempotence_key: bool = False
    has_replay_protection: bool = False
    has_receipt_builder: bool = False


def _strip_comments(text: str) -> str:
    """Strip /* ... */, # and // comments while preserving URLs like https://."""
    no_block = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    cleaned_lines: list[str] = []
    for line in no_block.splitlines():
        line = re.sub(r"#.*$", "", line)
        line = re.sub(r"(?<!:)//.*$", "", line)
        cleaned_lines.append(line)
    return "\n".join(cleaned_lines)


def _has_yookassa_ip_allowlist(text: str) -> bool:
    code_text = _strip_comments(text)
    all_ips_present = all(ip in code_text for ip in YOOKASSA_OFFICIAL_IPS)
    has_sdk_helper = bool(
        re.search(r"(?i)SecurityHelper\s*(?:\(\s*\))?\s*(?:\.|::)\s*is_?ip_?trusted", code_text)
    )
    return all_ips_present or has_sdk_helper


def _has_yookassa_api_recheck(text: str) -> bool:
    code_text = _strip_comments(text)
    return bool(
        re.search(
            r"(?i)(Payment\.find_one|getPaymentInfo|FindPayment|/v3/payments/\{|/v3/payments/\"|/v3/payments/'|/v3/payments/`)",
            code_text,
        )
        or (
            "/v3/payments/" in code_text
            and re.search(r"(?i)(\.get\(|http\.Get|curl|GET\s+/v3/payments/|method\s*[:=]\s*['\"]GET['\"])", code_text)
        )
    )


def _python_token_has_bool_coercion_bug(text: str) -> bool:
    """Detect Python T-Bank Token builders coercing values via str(v)/f'{v}' without lowercasing bools."""
    # Check for explicit boolean-safe serialization first
    if re.search(
        r"(?i)(isinstance\s*\([^)]*\bbool\b|type\s*\([^)]*\)\s*(?:is|==)\s*bool|json\.dumps\s*\()",
        text,
    ):
        return False
    if re.search(r"['\"]true['\"]", text) and re.search(r"['\"]false['\"]", text):
        return False

    uses_str_coercion = False
    try:
        tree = ast.parse(text)
    except SyntaxError:
        tree = None

    if tree is not None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id == "str" and node.args:
                    uses_str_coercion = True
                elif isinstance(node.func, ast.Attribute) and node.func.attr == "lower":
                    # If .lower() is applied to stringified values in the token builder, don't flag
                    if isinstance(node.func.value, ast.Call) and isinstance(node.func.value.func, ast.Name) and node.func.value.func.id == "str":
                        return False
            elif isinstance(node, ast.JoinedStr):
                for val in node.values:
                    if isinstance(val, ast.FormattedValue):
                        uses_str_coercion = True
    else:
        if re.search(r"\bstr\s*\([^)]+\)\.lower\s*\(\s*\)", text):
            return False
        uses_str_coercion = bool(re.search(r"\bstr\s*\(|f['\"][^'\"]*\{[^}]+\}", text))

    return uses_str_coercion


def _tkassa_token_checks(text: str, ext: str = "") -> tuple[bool, bool, bool, bool, bool]:
    has_sha256 = bool(re.search(r"(?i)sha[-_]?256", text))
    has_token_var = bool(re.search(r"\bToken\b|['\"]Token['\"]", text))
    has_password = bool(re.search(r"(?i)password", text))
    has_basic = has_sha256 and has_token_var and has_password
    has_key_sorting = bool(
        re.search(r"(?i)(sorted\s*\(|ksort\s*\(|\.sort\s*\(|sort\.Strings\s*\(|sort_keys\s*=\s*True)", text)
    )
    excludes_nested = bool(
        re.search(r"(?i)(isinstance\s*\([^)]*(dict|list)|typeof\s+\w+\s*!==?\s*['\"]object['\"]|is_array|is_object)", text)
        or (
            re.search(r"['\"]Receipt['\"]", text)
            and re.search(r"['\"]DATA['\"]", text)
            and re.search(r"(?i)(not\s+in|!=|!==|exclude|skip|ignore|delete|unset|pop\(|continue)", text)
        )
    )
    explicitly_includes_nested = bool(
        re.search(r"(?i)(Receipt|DATA).*(token|sha256)", text)
        and not excludes_nested
    )
    is_python = ext == ".py" or (not ext and bool(re.search(r"\bdef\s+\w+\s*\(|import\s+hashlib", text)))
    bool_coercion_bug = bool(has_basic and is_python and _python_token_has_bool_coercion_bug(text))
    return has_basic, has_key_sorting, excludes_nested, explicitly_includes_nested, bool_coercion_bug


def _has_idempotence_key(text: str) -> bool:
    code_text = _strip_comments(text)
    return bool(re.search(r"(?i)(Idempotence-Key|Idempotency-Key|idempotence_key|idempotency_key)", code_text))


def _has_replay_protection(text: str) -> bool:
    """Detect incoming webhook deduplication (DB/Redis/unique index/status lock).

    Never treats outbound Idempotence-Key HTTP headers as incoming webhook replay protection.
    """
    code_text = _strip_comments(text)
    # Remove outbound Idempotence-Key / idempotency_key tokens so they never count as webhook replay protection
    sanitized = re.sub(
        r"(?i)(Idempotence[-_]?Key|Idempotency[-_]?Key)",
        "",
        code_text,
    )
    return bool(
        re.search(
            r"(?i)(already_paid|already_processed|is_processed|processed_events|"
            r"processed_payments|processed_webhooks|webhook_events|seen_events|"
            r"ON\s+CONFLICT|INSERT\s+IGNORE|select_for_update|for_update|"
            r"status\s*==\s*['\"]paid['\"]|order\.paid|payment_exists|event_exists|"
            r"is_duplicate|dedup|setnx|nx\s*=\s*True|unique\s*(?:index|constraint))",
            sanitized,
        )
    )


def _has_receipt_payload(text: str) -> bool:
    """Detect actual 54-FZ receipt/Receipt payload construction or receipt builder calls.

    Never treats 'Receipt' inside T-Bank Token key-exclusion lists as receipt generation.
    """
    code_text = _strip_comments(text)
    return bool(
        re.search(r"['\"](receipt|Receipt)['\"]\s*(?::|=>|\]\s*=)", code_text)
        or re.search(r"\b(receipt|Receipt)\s*=\s*\{", code_text)
        or re.search(r"(?i)\b(build_receipt|make_receipt|create_receipt|get_receipt)\s*\(", code_text)
    )


def _extract_local_import_names(text: str, ext: str) -> set[str]:
    names: set[str] = set()
    if ext == ".py":
        for m in re.finditer(r"(?m)^\s*from\s+\.*([A-Za-z0-9_.]+)\s+import\b", text):
            mod_path = m.group(1)
            names.add(mod_path.replace(".", "/"))
            names.add(mod_path.split(".")[-1])
        for m in re.finditer(r"(?m)^\s*import\s+([A-Za-z0-9_.,\s]+)", text):
            for part in m.group(1).split(","):
                mod_name = part.strip().split(" as ")[0].strip()
                if mod_name:
                    names.add(mod_name.replace(".", "/"))
                    names.add(mod_name.split(".")[-1])
    elif ext in (".js", ".ts"):
        for m in re.finditer(r"(?:from|require\s*\()\s*['\"](\.[^'\"]+)['\"]", text):
            raw = m.group(1).lstrip("./")
            stem = Path(raw).stem
            if stem:
                names.add(stem)
    elif ext == ".php":
        for m in re.finditer(r"(?i)(?:require|include)(?:_once)?\s*\(?\s*['\"]([^'\"]+)['\"]", text):
            stem = Path(m.group(1)).stem
            if stem:
                names.add(stem)
    return names


def _resolve_helper_texts(
    fpath: Path,
    text: str,
    source_map: dict[Path, str],
) -> list[str]:
    """Resolve local helper files imported by fpath (up to 2 hops) to avoid repo-wide silencing."""
    visited: set[Path] = {fpath}
    frontier: list[tuple[Path, str]] = [(fpath, text)]
    helper_texts: list[str] = []

    for _depth in range(2):
        next_frontier: list[tuple[Path, str]] = []
        for cur_path, cur_text in frontier:
            cur_ext = cur_path.suffix.lower()
            if cur_ext == ".go":
                for cand_path, cand_text in source_map.items():
                    if cand_path not in visited and cand_path.parent == cur_path.parent and cand_path.suffix.lower() == ".go":
                        visited.add(cand_path)
                        helper_texts.append(cand_text)
                        next_frontier.append((cand_path, cand_text))
                continue

            imp_names = _extract_local_import_names(cur_text, cur_ext)
            if not imp_names:
                continue
            for cand_path, cand_text in source_map.items():
                if cand_path in visited:
                    continue
                cand_stem = cand_path.stem
                cand_rel_no_ext = cand_path.with_suffix("").as_posix()
                if cand_stem in imp_names or any(cand_rel_no_ext.endswith(n) for n in imp_names):
                    visited.add(cand_path)
                    helper_texts.append(cand_text)
                    next_frontier.append((cand_path, cand_text))
        frontier = next_frontier
        if not frontier:
            break
    return helper_texts


def _collect_nginx_conf_texts(target: Path) -> list[str]:
    conf_texts: list[str] = []
    if target.is_dir():
        for conf_path in sorted(target.rglob("*.conf")):
            if not conf_path.is_file():
                continue
            if any(part in SKIP_DIRS for part in conf_path.relative_to(target).parts):
                continue
            conf_texts.append(read_text_with_fallback(conf_path))
    return conf_texts


def _build_file_context(
    fpath: Path,
    text: str,
    source_map: dict[Path, str],
    nginx_conf_texts: list[str],
) -> ProjectContext:
    """Build per-handler context scoped strictly to fpath + its imported local helpers + gateway .conf."""
    helper_texts = _resolve_helper_texts(fpath, text, source_map)
    scoped_helpers = "\n".join(helper_texts)
    ip_text = scoped_helpers + ("\n" + "\n".join(nginx_conf_texts) if nginx_conf_texts else "")

    has_tk_verifier = False
    for htext in helper_texts:
        basic, sorted_ok, excl_nested, expl_nested, bool_bug = _tkassa_token_checks(htext)
        if basic and sorted_ok and excl_nested and not expl_nested and not bool_bug:
            has_tk_verifier = True
            break

    return ProjectContext(
        has_yookassa_ip_check=_has_yookassa_ip_allowlist(ip_text),
        has_yookassa_api_recheck=_has_yookassa_api_recheck(scoped_helpers),
        has_tkassa_token_verifier=has_tk_verifier,
        has_idempotence_key=_has_idempotence_key(scoped_helpers),
        has_replay_protection=_has_replay_protection(scoped_helpers),
        has_receipt_builder=_has_receipt_payload(scoped_helpers),
    )


def _analyze_source_file(
    path: Path, rel_path: str, text: str, project_ctx: ProjectContext | None = None
) -> list[Finding]:
    ctx = project_ctx or ProjectContext()
    findings: list[Finding] = []
    lines = text.splitlines()
    ext = path.suffix.lower()
    lower_text = text.lower()

    # ------------------------------------------------------------------
    # RUPAY001: YooKassa webhook security (IP allowlist + GET /v3/payments/{id} + no fake signature)
    # ------------------------------------------------------------------
    fake_sig_re = re.compile(r"(?i)(x[-_]yookassa[-_]signature|yookassa[-_]signature|yookassa[-_]hmac)")
    for idx, line in enumerate(lines, start=1):
        if _is_comment_line(line, ext):
            continue
        if fake_sig_re.search(line):
            findings.append(
                Finding(
                    rule_id="RUPAY001",
                    severity="critical",
                    provider="yookassa",
                    file=rel_path,
                    line=idx,
                    message="Обнаружена выдуманная проверка заголовка X-Yookassa-Signature: ЮKassa не подписывает вебхуки HMAC-заголовками.",
                    snippet=line.strip()[:160],
                    recommendation="Удалите проверку X-Yookassa-Signature, проверяйте IP отправителя по официальным подсетям ЮKassa и перепроверяйте статус платежа через GET /v3/payments/{id}.",
                )
            )

    is_yookassa_webhook = bool(
        re.search(r"(?i)(payment\.succeeded|payment\.waiting_for_capture|refund\.succeeded)", text)
        or (
            "yookassa" in lower_text
            and re.search(r"(?i)(webhook|notification|callback)", text)
            and re.search(r"(?i)(event|object)", text)
        )
    )
    if is_yookassa_webhook:
        has_ip_check = _has_yookassa_ip_allowlist(text) or ctx.has_yookassa_ip_check
        has_api_recheck = _has_yookassa_api_recheck(text) or ctx.has_yookassa_api_recheck
        if not has_ip_check or not has_api_recheck:
            line_no, snippet = _first_matching_line(
                lines, r"(payment\.succeeded|yookassa|webhook|notification)", ext=ext
            )
            missing_parts: list[str] = []
            if not has_ip_check:
                missing_parts.append(
                    "проверки полного IP allowlist из 7 официальных подсетей ЮKassa ("
                    + ", ".join(YOOKASSA_OFFICIAL_IPS)
                    + ")"
                )
            if not has_api_recheck:
                missing_parts.append("перепроверки статуса платежа через GET /v3/payments/{id}")
            findings.append(
                Finding(
                    rule_id="RUPAY001",
                    severity="critical",
                    provider="yookassa",
                    file=rel_path,
                    line=line_no,
                    message="Обработчик вебхука ЮKassa работает без " + " и без ".join(missing_parts) + ".",
                    snippet=snippet,
                    recommendation="Проверяйте IP-адрес клиента по всем 7 официальным подсетям ЮKassa (включая 2a02:5180::/32, либо через SecurityHelper.is_ip_trusted) и подтверждайте статус платежа серверным запросом GET /v3/payments/{id}.",
                )
            )

    # ------------------------------------------------------------------
    # RUPAY002: T-Kassa (Tinkoff) webhook SHA-256 Token & nested object exclusion
    # ------------------------------------------------------------------
    is_tkassa_webhook = bool(
        re.search(r"\b(CONFIRMED|AUTHORIZED|REJECTED|REFUNDED|PARTIAL_REFUNDED)\b", text)
        and re.search(r"(?i)(TerminalKey|tinkoff|tbank|tkassa|t[-_]kassa)", text)
    )
    if is_tkassa_webhook:
        has_basic, has_key_sorting, excludes_nested, explicitly_includes_nested, bool_coercion_bug = _tkassa_token_checks(
            text, ext=ext
        )
        if not has_basic:
            if not ctx.has_tkassa_token_verifier:
                line_no, snippet = _first_matching_line(
                    lines, r"(CONFIRMED|AUTHORIZED|TerminalKey|tinkoff|tbank|tkassa)", ext=ext
                )
                findings.append(
                    Finding(
                        rule_id="RUPAY002",
                        severity="critical",
                        provider="tkassa",
                        file=rel_path,
                        line=line_no,
                        message="Вебхук Т-Кассы не выполняет проверку SHA-256 подписи Token с секретным Password терминала.",
                        snippet=snippet,
                        recommendation="Соберите корневые скалярные поля уведомления, добавьте Password, исключите Token и вложенные объекты (Receipt, DATA), отсортируйте ключи по алфавиту, сериализуйте bool как 'true'/'false' и сравните SHA-256 с Token через compare_digest.",
                    )
                )
        else:
            if not has_key_sorting:
                line_no, snippet = _first_matching_line(lines, r"(sha[-_]?256|Token)", ext=ext)
                findings.append(
                    Finding(
                        rule_id="RUPAY002",
                        severity="critical",
                        provider="tkassa",
                        file=rel_path,
                        line=line_no,
                        message="Расчёт SHA-256 Token для Т-Кассы не выполняет алфавитную сортировку ключей перед конкатенацией значений.",
                        snippet=snippet,
                        recommendation="Отсортируйте корневые ключи (включая Password, без Token и вложенных объектов Receipt/DATA) по алфавиту, сериализуйте bool в нижнем регистре ('true'/'false') и сравните SHA-256 с Token через compare_digest.",
                    )
                )
            elif explicitly_includes_nested or not excludes_nested:
                line_no, snippet = _first_matching_line(
                    lines, r"(sha256|Receipt|DATA|sorted\(|Object\.keys\(|ksort\()", ext=ext
                )
                findings.append(
                    Finding(
                        rule_id="RUPAY002",
                        severity="critical",
                        provider="tkassa",
                        file=rel_path,
                        line=line_no,
                        message="Расчёт SHA-256 Token для Т-Кассы включает или не исключает вложенные объекты (Receipt, DATA), что ломает проверку подписи и создаёт риск обхода.",
                        snippet=snippet,
                        recommendation="Исключите из расчёта Token поле Token и все вложенные объекты/массивы (Receipt, DATA, Shops), оставив только корневые скалярные значения (bool в нижнем регистре 'true'/'false') и Password.",
                    )
                )
            elif bool_coercion_bug:
                line_no, snippet = _first_matching_line(lines, r"(str\s*\(|f['\"]|sha[-_]?256|Token)", ext=ext)
                findings.append(
                    Finding(
                        rule_id="RUPAY002",
                        severity="critical",
                        provider="tkassa",
                        file=rel_path,
                        line=line_no,
                        message="Расчёт SHA-256 Token для Т-Кассы преобразует значения через str()/f-строку без приведения bool к нижнему регистру ('true'/'false'): str(True) в Python даёт 'True' и ломает проверку подписи.",
                        snippet=snippet,
                        recommendation="Обрабатывайте булевы значения явно: 'true' if v else 'false' при isinstance(v, bool) (или используйте json.dumps) до конкатенации в SHA-256 Token.",
                    )
                )

    # ------------------------------------------------------------------
    # RUPAY003: Robokassa / SBP SuccessURL fulfillment instead of ResultURL + SignatureValue
    # ------------------------------------------------------------------
    is_robokassa_or_sbp = bool(
        re.search(r"(?i)(robokassa|OutSum|InvId|SignatureValue|MerchantLogin|sbp|nspk|qrcId)", text)
    )
    if is_robokassa_or_sbp:
        success_handler_re = re.compile(
            r"(?i)(success_url|success-url|/success\b|robokassa_success|sbp_success|SuccessURL|handle_success)"
        )
        fulfillment_re = re.compile(
            r"(?i)(activate_subscription|mark_paid|mark_order_paid|fulfill_order|grant_access|"
            r"deliver_order|issue_license|credit_user|add_balance|status\s*=\s*['\"]paid['\"]|"
            r"is_paid\s*=\s*True|paid\s*=\s*true|UPDATE\s+orders\s+SET)"
        )
        for idx, line in enumerate(lines, start=1):
            if _is_comment_line(line, ext):
                continue
            if success_handler_re.search(line):
                # Inspect the next 25 lines of the handler body for fulfillment actions
                window = "\n".join(lines[idx - 1 : min(len(lines), idx + 25)])
                if fulfillment_re.search(window):
                    findings.append(
                        Finding(
                            rule_id="RUPAY003",
                            severity="critical",
                            provider="robokassa_sbp",
                            file=rel_path,
                            line=idx,
                            message="Выдача заказа или активация подписки выполняется в клиентском обработчике SuccessURL, который может подделать пользователь.",
                            snippet=line.strip()[:160],
                            recommendation="Перенесите выдачу товара/подписки строго в серверный ResultURL (или серверный колбэк СБП) с проверкой SignatureValue / статуса операции через API банка.",
                        )
                    )
                    break

        # Also check Robokassa ResultURL without SignatureValue verification
        has_result_url = bool(
            re.search(r"(?i)(result_url|result-url|/result\b|robokassa_result|ResultURL)", text)
        )
        is_robokassa = bool(re.search(r"(?i)(robokassa|OutSum|InvId|MerchantLogin)", text))
        if is_robokassa and has_result_url:
            has_sig_check = bool(
                re.search(r"(?i)SignatureValue", text)
                and re.search(r"(?i)(md5|sha256|sha512|hmac|compare_digest|==|===)", text)
            )
            if not has_sig_check:
                line_no, snippet = _first_matching_line(lines, r"(result_url|result-url|/result|ResultURL)")
                findings.append(
                    Finding(
                        rule_id="RUPAY003",
                        severity="critical",
                        provider="robokassa_sbp",
                        file=rel_path,
                        line=line_no,
                        message="Обработчик ResultURL Робокассы не проверяет подпись SignatureValue.",
                        snippet=snippet,
                        recommendation="Вычислите контрольную сумму OutSum:InvId:Password#2 (MD5/SHA256 по настройкам магазина) и сравните с SignatureValue в безопасном режиме без учёта регистра.",
                    )
                )

    # ------------------------------------------------------------------
    # RUPAY004: float for money in payment code
    # ------------------------------------------------------------------
    money_var_re = re.compile(
        r"(?i)(amount|price|total|subtotal|cost|vat|tax|rub|kopek|out_sum|outsum|payment_sum|balance|\bsum\b)"
    )
    float_cast_re = re.compile(r"(?i)\b(float|parseFloat|float64|float32)\s*\(|\(\s*float\s*\)")
    float_arith_re = re.compile(
        r"(?i)\b\w*(amount|price|total|subtotal|cost|vat|out_sum)\w*\b\s*[*+\-/=]\s*\d+\.\d+"
    )
    for idx, line in enumerate(lines, start=1):
        if _is_comment_line(line, ext):
            continue
        code_part = _strip_line_comment(line, ext)
        if (float_cast_re.search(code_part) and money_var_re.search(code_part)) or float_arith_re.search(code_part):
            findings.append(
                Finding(
                    rule_id="RUPAY004",
                    severity="high",
                    provider="general",
                    file=rel_path,
                    line=idx,
                    message="Использование типа float (чисел с плавающей точкой) для денежных сумм в платёжном коде.",
                    snippet=line.strip()[:160],
                    recommendation="Используйте decimal.Decimal (в Python) или целочисленные копейки (int/int64) для всех расчётов сумм, НДС и позиций чека.",
                )
            )

    # ------------------------------------------------------------------
    # RUPAY005: Missing Idempotence-Key on payment creation OR replay protection on webhook
    # ------------------------------------------------------------------
    creates_payment = bool(
        re.search(r"(?i)(Payment\.create|/v3/payments\b.*(post|create)|api\.yookassa\.ru/v3/payments|v2/Init|create_payment)", text)
        and not re.search(r"(?i)GET\s+/v3/payments/", text)
    )
    if creates_payment:
        has_idempotence_key = _has_idempotence_key(text) or ctx.has_idempotence_key
        if not has_idempotence_key:
            line_no, snippet = _first_matching_line(
                lines, r"(Payment\.create|/v3/payments|v2/Init|create_payment)"
            )
            findings.append(
                Finding(
                    rule_id="RUPAY005",
                    severity="high",
                    provider="yookassa" if "yookassa" in lower_text or "Payment.create" in text else "acquiring",
                    file=rel_path,
                    line=line_no,
                    message="Создание платежа выполняется без заголовка/ключа идемпотентности Idempotence-Key.",
                    snippet=snippet,
                    recommendation="Передавайте уникальный заголовок Idempotence-Key (UUIDv4, привязанный к заказу/попытке оплаты) при создании каждого платежа.",
                )
            )

    is_any_webhook = bool(
        is_yookassa_webhook
        or is_tkassa_webhook
        or (is_robokassa_or_sbp and re.search(r"(?i)(result_url|result-url|/result\b|ResultURL|webhook|callback)", text))
    )
    if is_any_webhook:
        has_replay_protection = _has_replay_protection(text) or ctx.has_replay_protection
        if not has_replay_protection:
            line_no, snippet = _first_matching_line(
                lines, r"(payment\.succeeded|CONFIRMED|AUTHORIZED|result_url|ResultURL|webhook|callback)", ext=ext
            )
            provider = "yookassa" if is_yookassa_webhook else ("tkassa" if is_tkassa_webhook else "robokassa_sbp")
            findings.append(
                Finding(
                    rule_id="RUPAY005",
                    severity="high",
                    provider=provider,
                    file=rel_path,
                    line=line_no,
                    message="Обработчик вебхука не содержит защиты от повторной доставки уведомления (идемпотентности по ID платежа/заказа).",
                    snippet=snippet,
                    recommendation="Фиксируйте обработанные payment_id/event_id в БД с UNIQUE-ограничением или проверяйте текущий статус заказа под блокировкой (SELECT ... FOR UPDATE) перед выдачей товара.",
                )
            )

    # ------------------------------------------------------------------
    # RUPAY006: Missing receipt block in payment creation code
    # ------------------------------------------------------------------
    if creates_payment:
        has_receipt_block = _has_receipt_payload(text) or ctx.has_receipt_builder
        if not has_receipt_block:
            line_no, snippet = _first_matching_line(
                lines, r"(Payment\.create|/v3/payments|v2/Init|create_payment)"
            )
            findings.append(
                Finding(
                    rule_id="RUPAY006",
                    severity="critical",
                    provider="54fz",
                    file=rel_path,
                    line=line_no,
                    message="Payload создания платежа не содержит блок фискального чека receipt/Receipt (нарушение 54-ФЗ).",
                    snippet=snippet,
                    recommendation="Добавьте объект receipt/Receipt с контактом покупателя (email или phone), позициями, payment_mode/PaymentMethod, payment_subject/PaymentObject и ставкой НДС.",
                )
            )

    # ------------------------------------------------------------------
    # RUPAY007: Outdated VAT codes in source code
    # ------------------------------------------------------------------
    outdated_vat_code_re = re.compile(
        r"(?i)(['\"]vat18['\"]|['\"]vat118['\"]|['\"]18%['\"]|['\"]18/118['\"]|vat_code['\"]?\s*[:=]\s*18\b|['\"]envd['\"])"
    )
    for idx, line in enumerate(lines, start=1):
        if _is_comment_line(line, ext):
            continue
        if outdated_vat_code_re.search(line):
            findings.append(
                Finding(
                    rule_id="RUPAY007",
                    severity="high",
                    provider="54fz",
                    file=rel_path,
                    line=idx,
                    message="Обнаружен устаревший код НДС (18%/vat18) или отменённая СНО (envd) в платёжном коде.",
                    snippet=line.strip()[:160],
                    recommendation="Используйте актуальные коды НДС (без НДС, 0%, 5%/7% для УСН, 10%, 20%/22% для ОСНО) и действующую систему налогообложения.",
                )
            )

    return findings


def _find_json_line(lines: list[str], key_or_val: str, default: int = 1) -> tuple[int, str]:
    escaped = re.escape(key_or_val)
    return _first_matching_line(lines, escaped, default=default)


def _analyze_json_file(path: Path, rel_path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = text.splitlines()

    try:
        data = json.loads(text, parse_float=Decimal, parse_int=Decimal)
    except json.JSONDecodeError as exc:
        findings.append(
            Finding(
                rule_id="RUPAY006",
                severity="critical",
                provider="54fz",
                file=rel_path,
                line=exc.lineno or 1,
                message=f"Невалидный JSON в платёжной фикстуре: {exc.msg}.",
                snippet=lines[exc.lineno - 1].strip()[:160] if exc.lineno and exc.lineno <= len(lines) else "",
                recommendation="Исправьте синтаксис JSON-фикстуры платежа или чека 54-ФЗ.",
            )
        )
        return findings

    if not isinstance(data, dict):
        return findings

    # Identify if this JSON is a payment payload or receipt fixture
    is_yookassa_payload = "amount" in data and isinstance(data.get("amount"), dict) and "value" in data["amount"]
    is_tkassa_payload = "TerminalKey" in data or ("Amount" in data and ("OrderId" in data or "Receipt" in data))
    has_receipt_key = "receipt" in data or "Receipt" in data
    is_standalone_receipt = ("items" in data or "Items" in data) and not has_receipt_key

    if not (is_yookassa_payload or is_tkassa_payload or has_receipt_key or is_standalone_receipt):
        return findings

    provider = "tkassa" if is_tkassa_payload or "Receipt" in data or "Items" in data else (
        "yookassa" if is_yookassa_payload or "receipt" in data else "54fz"
    )

    # ------------------------------------------------------------------
    # RUPAY006: Missing receipt block in payment payload
    # ------------------------------------------------------------------
    if (is_yookassa_payload or is_tkassa_payload) and not has_receipt_key:
        line_no, snippet = _find_json_line(lines, '"amount"' if is_yookassa_payload else '"Amount"')
        findings.append(
            Finding(
                rule_id="RUPAY006",
                severity="critical",
                provider=provider,
                file=rel_path,
                line=line_no,
                message="В JSON-запросе создания платежа отсутствует обязательный блок чека receipt/Receipt (54-ФЗ ФФД 1.2).",
                snippet=snippet,
                recommendation="Добавьте объект receipt (ЮKassa) или Receipt (Т-Касса) с контактом покупателя и массивом позиций.",
            )
        )
        return findings

    receipt: dict[str, Any]
    if "receipt" in data and isinstance(data["receipt"], dict):
        receipt = data["receipt"]
    elif "Receipt" in data and isinstance(data["Receipt"], dict):
        receipt = data["Receipt"]
    elif is_standalone_receipt:
        receipt = data
    else:
        receipt = {}

    # ------------------------------------------------------------------
    # RUPAY006: Customer contact (email / phone)
    # ------------------------------------------------------------------
    customer = receipt.get("customer") if isinstance(receipt.get("customer"), dict) else {}
    client = receipt.get("client") if isinstance(receipt.get("client"), dict) else {}
    has_contact = any(
        isinstance(v, str) and v.strip()
        for v in (
            customer.get("email"),
            customer.get("phone"),
            client.get("email"),
            client.get("phone"),
            receipt.get("email"),
            receipt.get("phone"),
            receipt.get("Email"),
            receipt.get("Phone"),
        )
    )
    if not has_contact:
        line_no, snippet = _find_json_line(lines, '"receipt"' if "receipt" in data else '"Receipt"')
        findings.append(
            Finding(
                rule_id="RUPAY006",
                severity="critical",
                provider=provider,
                file=rel_path,
                line=line_no,
                message="В чеке 54-ФЗ отсутствует контакт покупателя (email или phone) для отправки электронного чека.",
                snippet=snippet,
                recommendation="Укажите customer.email или customer.phone (ЮKassa) либо Email/Phone (Т-Касса) в объекте чека.",
            )
        )

    # ------------------------------------------------------------------
    # RUPAY007: tax_system_code / Taxation
    # ------------------------------------------------------------------
    tax_sys = receipt.get("tax_system_code")
    taxation = receipt.get("Taxation") if "Taxation" in receipt else receipt.get("sno")
    if tax_sys is None and taxation is None:
        line_no, snippet = _find_json_line(lines, '"receipt"' if "receipt" in data else '"Receipt"')
        findings.append(
            Finding(
                rule_id="RUPAY007",
                severity="high",
                provider=provider,
                file=rel_path,
                line=line_no,
                message="В чеке отсутствует система налогообложения (tax_system_code / Taxation).",
                snippet=snippet,
                recommendation="Укажите актуальный код СНО: tax_system_code (1, 2, 3, 5, 6 для ЮKassa) или Taxation (osn, usn_income, usn_income_outcome, esn, patent для Т-Кассы).",
            )
        )
    elif tax_sys is not None:
        tax_sys_dec = _to_decimal(tax_sys)
        if tax_sys_dec is None or tax_sys_dec != int(tax_sys_dec) or int(tax_sys_dec) not in VALID_TAX_SYSTEM_CODES_ACTIVE:
            line_no, snippet = _find_json_line(lines, '"tax_system_code"')
            extra = " (код 4 - отменённый ЕНВД)" if tax_sys_dec == Decimal("4") else ""
            findings.append(
                Finding(
                    rule_id="RUPAY007",
                    severity="high",
                    provider=provider,
                    file=rel_path,
                    line=line_no,
                    message=f"Невалидный или устаревший код системы налогообложения tax_system_code={tax_sys}{extra}.",
                    snippet=snippet,
                    recommendation="Используйте действующие коды СНО: 1 (ОСН), 2 (УСН доход), 3 (УСН доход-расход), 5 (ЕСХН), 6 (Патент).",
                )
            )
    elif taxation is not None:
        tax_str = str(taxation).strip().lower()
        if tax_str not in VALID_TAXATION_STRINGS:
            line_no, snippet = _find_json_line(lines, '"Taxation"' if "Taxation" in receipt else '"sno"')
            findings.append(
                Finding(
                    rule_id="RUPAY007",
                    severity="high",
                    provider=provider,
                    file=rel_path,
                    line=line_no,
                    message=f"Невалидная или устаревшая система налогообложения Taxation='{taxation}'.",
                    snippet=snippet,
                    recommendation="Укажите действующее значение Taxation: osn, usn_income, usn_income_outcome, esn или patent.",
                )
            )

    # ------------------------------------------------------------------
    # Inspect items: RUPAY004 (Decimal math), RUPAY006 (mode/subject), RUPAY007 (VAT), RUPAY008 (Chestny Znak)
    # ------------------------------------------------------------------
    items = receipt.get("items") if isinstance(receipt.get("items"), list) else receipt.get("Items")
    if not isinstance(items, list) or not items:
        line_no, snippet = _find_json_line(lines, '"items"' if "items" in receipt else '"Items"')
        findings.append(
            Finding(
                rule_id="RUPAY006",
                severity="critical",
                provider=provider,
                file=rel_path,
                line=line_no,
                message="В чеке 54-ФЗ отсутствует или пуст массив товарных позиций items/Items.",
                snippet=snippet,
                recommendation="Добавьте хотя бы одну позицию в items/Items с ценой, количеством, ставкой НДС, признаком способа и предмета расчёта.",
            )
        )
        return findings

    calc_total = Decimal("0")
    all_items_priced = True

    for idx_item, item in enumerate(items, start=1):
        if not isinstance(item, dict):
            all_items_priced = False
            continue
        item_name = str(item.get("description") or item.get("Name") or item.get("name") or f"item #{idx_item}")
        item_line, item_snippet = _find_json_line(lines, item_name, default=1)

        # RUPAY006: payment_mode / PaymentMethod and payment_subject / PaymentObject
        pay_mode = item.get("payment_mode") or item.get("PaymentMethod")
        pay_subject = item.get("payment_subject") or item.get("PaymentObject")
        if not pay_mode:
            findings.append(
                Finding(
                    rule_id="RUPAY006",
                    severity="critical",
                    provider=provider,
                    file=rel_path,
                    line=item_line,
                    message=f"У позиции '{item_name}' отсутствует обязательный тег ФФД 1.2 payment_mode / PaymentMethod.",
                    snippet=item_snippet,
                    recommendation="Добавьте payment_mode (например, full_payment) или PaymentMethod (full_payment, full_prepayment и др.).",
                )
            )
        if not pay_subject:
            findings.append(
                Finding(
                    rule_id="RUPAY006",
                    severity="critical",
                    provider=provider,
                    file=rel_path,
                    line=item_line,
                    message=f"У позиции '{item_name}' отсутствует обязательный тег ФФД 1.2 payment_subject / PaymentObject.",
                    snippet=item_snippet,
                    recommendation="Добавьте payment_subject (например, commodity, service, marked) или PaymentObject.",
                )
            )

        # RUPAY007: VAT code validation
        if "vat_code" in item:
            vc_dec = _to_decimal(item.get("vat_code"))
            if vc_dec is None or vc_dec != int(vc_dec) or int(vc_dec) not in VALID_YOOKASSA_VAT_CODES:
                vat_line, vat_snip = _find_json_line(lines, '"vat_code"', default=item_line)
                findings.append(
                    Finding(
                        rule_id="RUPAY007",
                        severity="high",
                        provider=provider,
                        file=rel_path,
                        line=vat_line,
                        message=f"Невалидный или устаревший код НДС vat_code={item.get('vat_code')} у позиции '{item_name}'.",
                        snippet=vat_snip,
                        recommendation="Используйте актуальные коды vat_code (1-без НДС, 2-0%, 3-10%, 4-20%, 5-10/110, 6-20/120, 7-5% УСН, 8-7% УСН, 9-5/105, 10-7/107, 11-22% ОСНО, 12-22/122).",
                    )
                )
        elif "Tax" in item or "tax" in item or "nds" in item:
            raw_tax = item.get("Tax") if "Tax" in item else (item.get("tax") if "tax" in item else item.get("nds"))
            tax_val = str(raw_tax).strip().lower() if raw_tax is not None else ""
            if tax_val in OUTDATED_VAT_VALUES or tax_val not in VALID_TKASSA_TAXES:
                vat_line, vat_snip = _find_json_line(lines, str(raw_tax), default=item_line)
                findings.append(
                    Finding(
                        rule_id="RUPAY007",
                        severity="high",
                        provider=provider,
                        file=rel_path,
                        line=vat_line,
                        message=f"Невалидная или устаревшая ставка НДС Tax='{raw_tax}' у позиции '{item_name}'.",
                        snippet=vat_snip,
                        recommendation="Укажите актуальную ставку НДС: none, vat0, vat5, vat7, vat10, vat20, vat22, vat105, vat107, vat110, vat120 или vat122.",
                    )
                )
        else:
            findings.append(
                Finding(
                    rule_id="RUPAY007",
                    severity="high",
                    provider=provider,
                    file=rel_path,
                    line=item_line,
                    message=f"У позиции '{item_name}' не указана ставка НДС (vat_code / Tax).",
                    snippet=item_snippet,
                    recommendation="Добавьте vat_code (ЮKassa) или Tax (Т-Касса) для каждой позиции чека.",
                )
            )

        # RUPAY008: Chestny Znak (marked goods) without mark_code_info / MarkCode
        mode_str = str(pay_mode).strip().lower() if pay_mode is not None else ""
        subj_str = str(pay_subject).strip().lower() if pay_subject is not None else ""
        is_prepayment = mode_str in PREPAYMENT_MODES
        is_service_desc = bool(SERVICE_DESC_RE.search(item_name)) or subj_str == "service"
        has_marked_indicator = (not is_prepayment) and bool(
            subj_str in MARKED_SUBJECT_VALUES
            or item.get("is_marked") is True
            or item.get("marked") is True
            or item.get("chestny_znak") is True
            or "mark_quantity" in item
            or "MarkQuantity" in item
            or (not is_service_desc and MARKED_GOODS_RE.search(item_name))
        )
        mark_tag = item.get("mark_code_info") or item.get("MarkCode")
        has_valid_mark_tag = bool(mark_tag) and (
            (isinstance(mark_tag, dict) and any(bool(v) for v in mark_tag.values()))
            or (isinstance(mark_tag, str) and bool(mark_tag.strip()))
        )
        if has_marked_indicator and not has_valid_mark_tag:
            findings.append(
                Finding(
                    rule_id="RUPAY008",
                    severity="high",
                    provider="54fz_chestny_znak",
                    file=rel_path,
                    line=item_line,
                    message=f"Позиция '{item_name}' имеет признаки маркированного товара (Честный ЗНАК), но не содержит обязательный тег ФФД 1.2 mark_code_info / MarkCode.",
                    snippet=item_snippet,
                    recommendation="Добавьте объект mark_code_info (ЮKassa, например gs_1m) или MarkCode (Т-Касса) и mark_mode/MarkProcessingMode согласно ФФД 1.2.",
                )
            )

        # RUPAY004: Decimal arithmetic per line and sum (quantized for weighted goods)
        qty = _to_decimal(item.get("quantity") if "quantity" in item else item.get("Quantity"))
        if qty is None:
            qty = Decimal("1")

        unit_price: Decimal | None = None
        if isinstance(item.get("amount"), dict) and "value" in item["amount"]:
            unit_price = _to_decimal(item["amount"]["value"])
        elif "Price" in item:
            unit_price = _to_decimal(item.get("Price"))
        elif "price" in item:
            unit_price = _to_decimal(item.get("price"))

        if unit_price is None:
            all_items_priced = False
            continue

        is_kopecks = (
            provider == "tkassa"
            or "Price" in item
            or "Amount" in item
            or ("Amount" in data and not is_yookassa_payload)
        )
        line_quant = Decimal("1") if is_kopecks else Decimal("0.01")
        expected_line = (qty * unit_price).quantize(line_quant, rounding=ROUND_HALF_UP)
        calc_total += expected_line

        explicit_line_total: Decimal | None = None
        if "Amount" in item:
            explicit_line_total = _to_decimal(item.get("Amount"))
        elif "sum" in item:
            explicit_line_total = _to_decimal(item.get("sum"))
        elif "total" in item:
            explicit_line_total = _to_decimal(item.get("total"))

        if explicit_line_total is not None and expected_line != explicit_line_total:
            findings.append(
                Finding(
                    rule_id="RUPAY004",
                    severity="high",
                    provider=provider,
                    file=rel_path,
                    line=item_line,
                    message=(
                        f"Арифметическое расхождение в позиции '{item_name}': "
                        f"quantity ({qty}) * price ({unit_price}) = {expected_line}, указано {explicit_line_total}."
                    ),
                    snippet=item_snippet,
                    recommendation="Пересчитайте сумму позиции через decimal.Decimal (или целые копейки) без округления float.",
                )
            )

    # Compare sum(quantity * price) against declared total
    declared_total: Decimal | None = None
    total_key = '"amount"'
    if is_yookassa_payload:
        declared_total = _to_decimal(data["amount"].get("value"))
        total_key = '"value"'
    elif "Amount" in data:
        declared_total = _to_decimal(data.get("Amount"))
        total_key = '"Amount"'
    elif "total" in receipt:
        declared_total = _to_decimal(receipt.get("total"))
        total_key = '"total"'
    elif "total_sum" in receipt:
        declared_total = _to_decimal(receipt.get("total_sum"))
        total_key = '"total_sum"'
    elif "total" in data:
        declared_total = _to_decimal(data.get("total"))
        total_key = '"total"'

    total_quant = Decimal("1") if (provider == "tkassa" or ("Amount" in data and not is_yookassa_payload)) else Decimal("0.01")
    calc_total_q = calc_total.quantize(total_quant, rounding=ROUND_HALF_UP)

    if all_items_priced and declared_total is not None and calc_total_q != declared_total:
        diff = calc_total_q - declared_total
        tot_line, tot_snip = _find_json_line(lines, total_key)
        findings.append(
            Finding(
                rule_id="RUPAY004",
                severity="high",
                provider=provider,
                file=rel_path,
                line=tot_line,
                message=(
                    f"Расхождение итоговой суммы чека (Decimal): sum(quantity * price) = {calc_total_q}, "
                    f"указанный итог = {declared_total}, разница = {diff}."
                ),
                snippet=tot_snip,
                recommendation="Приведите сумму позиций чека в строгое соответствие с итоговой суммой платежа через decimal.Decimal.",
            )
        )

    return findings


def _format_target_display(target: Path) -> str:
    if not target.is_absolute():
        return target.as_posix()
    try:
        return target.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return target.name


def audit_target(target: Path) -> tuple[list[Path], list[Finding]]:
    """Audit a file or directory and return (scanned_files, findings)."""
    files = collect_target_files(target)
    base_dir = target.parent if target.is_file() else target
    loaded: list[tuple[Path, str, str]] = []
    source_map: dict[Path, str] = {}
    for fpath in files:
        rel_path = fpath.relative_to(base_dir).as_posix()
        text = read_text_with_fallback(fpath)
        loaded.append((fpath, rel_path, text))
        if fpath.suffix.lower() in SOURCE_EXTENSIONS:
            source_map[fpath] = text

    nginx_conf_texts = _collect_nginx_conf_texts(target)

    all_findings: list[Finding] = []
    for fpath, rel_path, text in loaded:
        if fpath.suffix.lower() in JSON_EXTENSIONS:
            all_findings.extend(_analyze_json_file(fpath, rel_path, text))
        else:
            file_ctx = _build_file_context(fpath, text, source_map, nginx_conf_texts)
            all_findings.extend(_analyze_source_file(fpath, rel_path, text, project_ctx=file_ctx))

    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    all_findings.sort(key=lambda f: (severity_rank.get(f.severity, 9), f.file, f.line, f.rule_id))
    return files, all_findings


def build_report_payload(target: Path, files: list[Path], findings: list[Finding]) -> dict[str, Any]:
    sev_counts = Counter(f.severity for f in findings)
    rule_counts = Counter(f.rule_id for f in findings)
    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "target": _format_target_display(target),
        "files_scanned": len(files),
        "summary": {
            "total": len(findings),
            "critical": sev_counts.get("critical", 0),
            "high": sev_counts.get("high", 0),
            "medium": sev_counts.get("medium", 0),
            "by_rule": dict(sorted(rule_counts.items())),
        },
        "findings": [asdict(f) for f in findings],
    }


def render_markdown_report(payload: dict[str, Any]) -> str:
    summary = payload["summary"]
    lines: list[str] = [
        "# Аудит платёжных вебхуков и чеков 54-ФЗ (ЮKassa, Т-Касса, Робокасса, СБП)",
        "",
        f"- **Цель:** `{payload['target']}`",
        f"- **Проверено файлов:** {payload['files_scanned']}",
        f"- **Всего замечаний:** {summary['total']} (critical: {summary['critical']}, high: {summary['high']}, medium: {summary['medium']})",
        "",
    ]
    if summary["by_rule"]:
        lines.extend([
            "## Сводка по правилам",
            "",
            "| Правило | Количество |",
            "|---|---|",
        ])
        for rule_id, count in summary["by_rule"].items():
            lines.append(f"| `{rule_id}` | {count} |")
        lines.append("")

    if not payload["findings"]:
        lines.append("Нарушений по правилам `RUPAY001`..`RUPAY008` не обнаружено.")
        lines.append("")
        return "\n".join(lines)

    for sev in ("critical", "high", "medium"):
        group = [f for f in payload["findings"] if f["severity"] == sev]
        if not group:
            continue
        lines.extend([f"## Уровень: `{sev}` ({len(group)})", ""])
        for item in group:
            lines.append(f"- **`{item['rule_id']}`** (`{item['provider']}`) - `{item['file']}:{item['line']}`")
            lines.append(f"  - Проблема: {item['message']}")
            if item["snippet"]:
                safe_snippet = item["snippet"].replace("`", "'")
                lines.append(f"  - Фрагмент: `{safe_snippet}`")
            lines.append(f"  - Рекомендация: {item['recommendation']}")
        lines.append("")
    return "\n".join(lines)


def write_reports(out_dir: Path, payload: dict[str, Any]) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "ru_payments_audit.json"
    md_path = out_dir / "ru_payments_audit.md"
    csv_path = out_dir / "ru_payments_audit.csv"

    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown_report(payload), encoding="utf-8")

    fieldnames = ["rule_id", "severity", "provider", "file", "line", "message", "snippet", "recommendation"]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for item in payload["findings"]:
            writer.writerow({k: sanitize_csv_cell(item.get(k, "")) for k in fieldnames})

    return {"json": json_path, "md": md_path, "csv": csv_path}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic auditor for Russian payment webhooks (YooKassa, T-Kassa, Robokassa, SBP) and 54-FZ FFD 1.2 receipts."
    )
    parser.add_argument("--target", type=Path, required=True, help="Path to source/JSON file or directory")
    parser.add_argument("--out-dir", type=Path, required=True, help="Output directory for audit reports")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 2 if critical or high findings are detected",
    )
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 1

    if not args.target.exists():
        print(f"Target path does not exist: {args.target}", file=sys.stderr)
        return 1

    files, findings = audit_target(args.target)
    if not files:
        print(f"No supported files ({', '.join(sorted(SUPPORTED_EXTENSIONS))}) found in: {args.target}", file=sys.stderr)
        return 1

    payload = build_report_payload(args.target, files, findings)
    write_reports(args.out_dir, payload)

    if args.strict and (payload["summary"]["critical"] > 0 or payload["summary"]["high"] > 0):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
