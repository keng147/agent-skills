#!/usr/bin/env python3
"""Deterministic static code analyzer for Bitrix24 REST/Webhook/BX24 integrations.

Checks PHP, Python, JS/TS/MJS, Vue, and .env* files for 8 critical Bitrix24
integration defects (B24CODE001..B24CODE008), masks secrets in reports,
protects CSV output against formula injection, and supports --strict CI mode.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

TOOL_NAME = "b24-rest-app-code-audit"
TOOL_VERSION = "1.0.0"

SUPPORTED_EXTENSIONS = {".php", ".py", ".js", ".ts", ".mjs", ".vue"}
IGNORED_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".pytest_cache",
    ".mypy_cache",
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2}

# Regexes for secret detection and masking
WEBHOOK_URL_RE = re.compile(
    r"(/rest/(\d+)/)([A-Za-z0-9_-]{8,})(?=/|['\"\s?#),;]|$)"
)
CLIENT_SECRET_DEFINE_RE = re.compile(
    r"(?i)(define\s*\(\s*['\"]C_REST_CLIENT_SECRET['\"]\s*,\s*['\"])([^'\"]{6,})(['\"]\s*\))"
)
CLIENT_SECRET_ASSIGN_RE = re.compile(
    r"(?i)(\b(?:B24_|BITRIX_|C_REST_)?client_secret\b\s*(?:=>|=|:)\s*['\"])([^'\"]{6,})(['\"])"
)
CLIENT_SECRET_ENV_RE = re.compile(
    r"(?i)^(\s*(?:export\s+)?(?:B24_|BITRIX_|C_REST_)?CLIENT_SECRET\s*=\s*['\"]?)([^\s'\"#]{6,})(['\"]?)"
)

PLACEHOLDER_TOKENS = {
    "your_token",
    "webhook_token",
    "your_webhook_token",
    "your_secret",
    "client_secret",
    "your_client_secret",
    "change_me",
    "changeme",
    "replace_me",
    "placeholder",
    "example_token",
    "example_secret",
    "dummy_secret",
    "dummy_token",
    "secret_here",
    "token_here",
    "xxxxxxxx",
    "00000000",
    "test_token",
}

# Patterns for rules B24CODE002..B24CODE008
PY_LOOP_RE = re.compile(r"^(\s*)(?:async\s+)?(?:for|while)\b.*:\s*(?:#.*)?$")
BRACE_LOOP_RE = re.compile(
    r"\b(?:for|foreach|while)\s*\([^)]*\)|\bdo\s*(?:\{|$)|\.(?:forEach|map)\s*\("
)
PHP_ALT_LOOP_END_RE = re.compile(r"\b(?:endforeach|endfor|endwhile)\b", re.IGNORECASE)

B24_BATCH_RE = re.compile(
    r"(?i)\b(?:callBatch|call_batch|get_all|get_by_ID)\b|/batch(?:\.json)?\b|\bbatch\.json\b|['\"]batch['\"]"
)
ACTUAL_REST_CALL_RE = re.compile(
    r"(?i)(?:"
    r"CRest::call\s*\("
    r"|BX24\.callMethod\s*\("
    r"|\b(?:b24|bitrix|client|api|crest)\s*(?:\.|->)\s*(?:call|call_method|callMethod)\s*\("
    r"|(?:requests\.(?:get|post|put|request)|httpx\.(?:get|post|put|request)|urllib\.request\.urlopen|curl_exec|file_get_contents|fetch|axios\.(?:get|post|put|request))\s*\("
    r")"
)
B24_REST_CALL_RE = re.compile(
    r"(?i)(?:"
    r"CRest::call\s*\("
    r"|BX24\.callMethod\s*\("
    r"|\b(?:b24|bitrix|client|api|crest)\s*(?:\.|->)\s*(?:call|call_method|callMethod)\s*\("
    r"|(?:requests\.(?:get|post|put|request)|httpx\.(?:get|post|put|request)|urllib\.request\.urlopen|curl_exec|file_get_contents|fetch|axios\.(?:get|post|put|request))\s*\("
    r"|['\"](?:crm|tasks|lists|user|im|disk|bizproc|catalog)\.[a-z0-9_.]+['\"]"
    r")"
)
DIRECT_HTTP_CALL_RE = re.compile(
    r"(?i)\b(?:requests\.(?:get|post|put|request)|httpx\.(?:get|post|put|request)|"
    r"urllib\.request\.urlopen|aiohttp\.ClientSession|curl_exec|"
    r"file_get_contents|GuzzleHttp|fetch|axios\.(?:get|post|put|request))\s*\("
)
B24_CONTEXT_RE = re.compile(
    r"(?i)(?:/rest/|bitrix24|\bb24\b|b24_|bitrix_|C_REST_|CRest|BX24|fast_bitrix24|b24phpsdk|"
    r"oauth\.bitrix\.info|QUERY_LIMIT_EXCEEDED|OPERATING_LIMIT_EXCEEDED|"
    r"crm\.[a-z0-9_.]+|b24_url|bitrix_url|webhook_url|C_REST_WEB_HOOK_URL|"
    r"ON(?:CRM|TASK|APP|IM|DISK)[A-Z0-9_]{3,})"
)

APP_TOKEN_CHECK_RE = re.compile(
    r"\b(?:application_token|applicationToken|isApplicationTokenValid)\b"
)

ONCRM_EVENT_RE = re.compile(r"\bON(?:CRM|TASK|APP|IM|DISK)[A-Z0-9_]{3,}\b")
EVENT_HANDLER_HINT_RE = re.compile(
    r"(?i)(?:\$_(?:REQUEST|POST)\s*\[\s*['\"]event['\"]\s*\]"
    r"|request\.(?:form|values|json|POST|data).*['\"]event['\"]"
    r"|req\.body(?:\.event|\[\s*['\"]event['\"]\s*\])"
    r"|(?:==|===|in)\s*['\"]ON(?:CRM|TASK|APP)[A-Z0-9_]+['\"]"
    r"|case\s+['\"]ON(?:CRM|TASK|APP)[A-Z0-9_]+['\"]"
    r"|data\s*\[\s*['\"]FIELDS['\"]\s*\])"
)
EVENT_BIND_ONLY_RE = re.compile(r"(?i)['\"]event\.(?:bind|unbind)['\"]")

START_MINUS_ONE_RE = re.compile(
    r"(?i)(?:['\"]?start['\"]?\s*(?:=>|:|=)\s*['\"]?-1['\"]?|[?&]start=-1\b)"
)
KEYSET_ID_RE = re.compile(r"(?i)['\"]>ID['\"]")
LIST_METHOD_RE = re.compile(
    r"(?i)['\"](?:crm\.(?:deal|lead|contact|company|item|activity|quote|invoice|product)\.list"
    r"|tasks\.task\.list|catalog\.product\.list)['\"]"
)
PAGINATION_HINT_RE = re.compile(
    r"(?i)(?:[\"']next[\"']|\.next\b|\bresult_next\b|"
    r"['\"]?start['\"]?\s*(?:=>|[=:])\s*(?!['\"]?-1\b)|"
    r"['\"]>ID['\"]|\bget_all\b|\bcallBatch\b|\bcall_batch\b)"
)

THROTTLE_HINT_RE = re.compile(
    r"(?i)(?:\bsleep\s*\(|\busleep\s*\(|\btime_nanosleep\s*\(|\bsetTimeout\s*\("
    r"|asyncio\.sleep\s*\(|RateLimiter|Limiter|throttle|fast_bitrix24)"
)
LIMIT_ERROR_HINT_RE = re.compile(
    r"(?i)(?:QUERY_LIMIT_EXCEEDED|OPERATING_LIMIT_EXCEEDED|\b503\b|\b429\b)"
)

OAUTH_TOKEN_RE = re.compile(r"\b(?:AUTH_ID|access_token)\b")
OAUTH_SAVE_HINT_RE = re.compile(
    r"(?i)(?:file_put_contents|localStorage\.setItem|sessionStorage\.setItem|"
    r"json\.dump|json_encode|INSERT\s+INTO|UPDATE\s+\w+\s+SET|setcookie|"
    r"\$_SESSION\s*\[|\.save\s*\(|save_token|store_token|set_token|redis\.set|"
    r"write_text|open\s*\([^)]*['\"][wa])"
)
OAUTH_REFRESH_HINT_RE = re.compile(
    r"(?i)(?:\bREFRESH_ID\b|\brefresh_token\b|oauth\.bitrix\.info)"
)

BX24_CALL_RE = re.compile(
    r"\bBX24\.(?:callMethod|callBatch|getAuth|placement|fitWindow|resizeWindow|"
    r"scrollParentWindow|setTitle|openApplication|closeApplication|selectUser|selectCRM)\b"
)
BX24_INIT_RE = re.compile(r"\bBX24\.init\s*\(")

LEAD_CONTACT_ADD_RE = re.compile(r"(?i)['\"]crm\.(?:lead|contact)\.add['\"]")
DUPLICATE_CHECK_RE = re.compile(r"(?i)crm\.duplicate\.findbycomm")

SSL_DISABLE_RE = re.compile(
    r"(?i)(?:"
    r"\bverify\s*=\s*False\b"
    r"|CURLOPT_SSL_VERIFYPEER\s*(?:=>|,)\s*(?:false|0)\b"
    r"|CURLOPT_SSL_VERIFYHOST\s*(?:=>|,)\s*(?:false|0)\b"
    r"|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0['\"]?"
    r"|rejectUnauthorized\s*:\s*false\b"
    r"|ssl\._create_unverified_context\b"
    r"|verify_ssl\s*(?:=>|=|:)\s*(?:false|0)\b"
    r")"
)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    file: str
    line: int
    message: str
    snippet: str
    recommendation: str


def _is_placeholder(value: str) -> bool:
    low = value.strip().lower()
    if low in PLACEHOLDER_TOKENS:
        return True
    if any(marker in low for marker in ("your_", "example", "placeholder", "replace", "dummy")):
        return True
    if low.startswith(("<", "${", "{{", "$", "%")):
        return True
    if len(set(low)) <= 2 and len(low) >= 6:
        return True
    return False


def _mask_token(token: str) -> str:
    if len(token) <= 6:
        return "***MASKED***"
    return f"{token[:2]}***{token[-2:]}"


def mask_secrets(text: str) -> str:
    """Mask Bitrix24 webhook tokens and client_secret literals in output strings."""
    masked = WEBHOOK_URL_RE.sub(
        lambda m: f"{m.group(1)}{_mask_token(m.group(3))}",
        text,
    )
    masked = CLIENT_SECRET_DEFINE_RE.sub(r"\1***MASKED***\3", masked)
    masked = CLIENT_SECRET_ASSIGN_RE.sub(r"\1***MASKED***\3", masked)
    masked = CLIENT_SECRET_ENV_RE.sub(r"\1***MASKED***\3", masked)
    return masked


def sanitize_csv_cell(value: Any) -> str:
    """Protect CSV cells against spreadsheet formula injection (=, +, -, @, tab, CR)."""
    text = str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def is_supported_file(path: Path) -> bool:
    if not path.is_file():
        return False
    name_lower = path.name.lower()
    if name_lower == ".env" or name_lower.startswith(".env."):
        return True
    return path.suffix.lower() in SUPPORTED_EXTENSIONS


def discover_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if is_supported_file(target) else []
    files: list[Path] = []
    for path in sorted(target.rglob("*")):
        if any(part in IGNORED_DIRS for part in path.relative_to(target).parts):
            continue
        if is_supported_file(path):
            files.append(path)
    return files


def read_text_auto(path: Path) -> tuple[str, str]:
    """Read file detecting UTF-8 BOM explicitly, then UTF-8, then CP1251."""
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        try:
            return raw.decode("utf-8-sig"), "utf-8-sig"
        except UnicodeDecodeError:
            pass
    for enc in ("utf-8", "cp1251"):
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace"), "utf-8-replace"


def _is_comment_line(line: str, ext: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return True
    if ext == ".py" or ext == ".env":
        return stripped.startswith("#")
    return (
        stripped.startswith("//")
        or stripped.startswith("/*")
        or stripped.startswith("*")
        or stripped.startswith("*/")
        or stripped.startswith("#")
        or stripped.startswith("<!--")
    )


def _compute_loop_blocks_python(lines: list[str]) -> list[tuple[int, int]]:
    """Return list of (start_line, end_line) 1-based inclusive spans for Python loops."""
    blocks: list[tuple[int, int]] = []
    # Stack of (header_line_no, indent)
    active: list[tuple[int, int]] = []
    last_code_line = 0

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" \t"))
        while active and indent <= active[-1][1]:
            start_ln, _ = active.pop()
            blocks.append((start_ln, max(start_ln, last_code_line)))
        if PY_LOOP_RE.match(line):
            active.append((idx, indent))
        last_code_line = idx

    end_eof = len(lines)
    while active:
        start_ln, _ = active.pop()
        blocks.append((start_ln, max(start_ln, end_eof)))

    return blocks


def _compute_loop_blocks_brace(lines: list[str]) -> list[tuple[int, int]]:
    """Return list of (start_line, end_line) 1-based inclusive spans for PHP/JS/TS/Vue loops."""
    blocks: list[tuple[int, int]] = []
    brace_depth = 0
    # Stack of (header_line_no, target_brace_depth)
    loop_brace_stack: list[tuple[int, int]] = []
    alt_loop_stack: list[int] = []
    pending_single_stmt_start: int | None = None

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "/*", "*", "#")):
            continue

        if PHP_ALT_LOOP_END_RE.search(stripped) and alt_loop_stack:
            start_ln = alt_loop_stack.pop()
            blocks.append((start_ln, idx))

        opens = stripped.count("{")
        closes = stripped.count("}")

        if pending_single_stmt_start is not None:
            start_ln = pending_single_stmt_start
            pending_single_stmt_start = None
            if opens > 0:
                loop_brace_stack.append((start_ln, brace_depth + opens))
            else:
                blocks.append((start_ln, idx))

        is_do_while_tail = bool(re.match(r"^\}\s*while\b", stripped))
        if not is_do_while_tail and BRACE_LOOP_RE.search(stripped):
            if opens > closes:
                loop_brace_stack.append((idx, brace_depth + 1))
            elif stripped.endswith(":"):
                alt_loop_stack.append(idx)
            elif opens == 0 and not stripped.endswith(";"):
                pending_single_stmt_start = idx
            elif opens > 0 and opens == closes:
                # Single-line loop body, e.g. items.forEach(x => BX24.callMethod(...))
                blocks.append((idx, idx))

        brace_depth = max(0, brace_depth + opens - closes)
        while loop_brace_stack and brace_depth < loop_brace_stack[-1][1]:
            start_ln, _ = loop_brace_stack.pop()
            blocks.append((start_ln, idx))

    end_eof = len(lines)
    while loop_brace_stack:
        start_ln, _ = loop_brace_stack.pop()
        blocks.append((start_ln, end_eof))
    while alt_loop_stack:
        start_ln = alt_loop_stack.pop()
        blocks.append((start_ln, end_eof))

    return blocks


def _innermost_loop_for_line(
    line_no: int, loop_blocks: list[tuple[int, int]]
) -> tuple[int, int] | None:
    """Return the innermost (start_line, end_line) loop body containing line_no."""
    candidates = [
        (start_ln, end_ln)
        for start_ln, end_ln in loop_blocks
        if (start_ln == end_ln == line_no) or (start_ln < line_no <= end_ln)
    ]
    if not candidates:
        return None
    return min(candidates, key=lambda span: (span[1] - span[0], -span[0]))


def _make_snippet(line: str, max_len: int = 160) -> str:
    clean = mask_secrets(line.strip())
    if len(clean) > max_len:
        return clean[: max_len - 3] + "..."
    return clean


def audit_file(path: Path, rel_path: str) -> tuple[list[Finding], str]:
    text, encoding = read_text_auto(path)
    lines = text.splitlines()
    name_lower = path.name.lower()
    ext = ".env" if (name_lower == ".env" or name_lower.startswith(".env.")) else path.suffix.lower()

    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()

    def add_finding(
        rule_id: str,
        severity: str,
        line_no: int,
        message: str,
        raw_line: str,
        recommendation: str,
    ) -> None:
        key = (rule_id, line_no)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            Finding(
                rule_id=rule_id,
                severity=severity,
                file=rel_path,
                line=line_no,
                message=mask_secrets(message),
                snippet=_make_snippet(raw_line),
                recommendation=recommendation,
            )
        )

    # Precompute file-wide signals (excluding comment lines)
    code_lines = [ln for ln in lines if not _is_comment_line(ln, ext)]
    code_text = "\n".join(code_lines)

    has_app_token_check = bool(APP_TOKEN_CHECK_RE.search(code_text))
    has_keyset_id = bool(KEYSET_ID_RE.search(code_text))
    has_pagination = bool(PAGINATION_HINT_RE.search(code_text))
    has_throttle = bool(THROTTLE_HINT_RE.search(code_text))
    has_limit_error_handling = bool(LIMIT_ERROR_HINT_RE.search(code_text))
    has_b24_context = bool(B24_CONTEXT_RE.search(code_text))
    has_oauth_refresh = bool(OAUTH_REFRESH_HINT_RE.search(code_text))
    has_bx24_init = bool(BX24_INIT_RE.search(code_text))
    has_duplicate_check = bool(DUPLICATE_CHECK_RE.search(code_text))

    if ext == ".py":
        loop_blocks = _compute_loop_blocks_python(lines)
    elif ext == ".env":
        loop_blocks = []
    else:
        loop_blocks = _compute_loop_blocks_brace(lines)

    event_flagged = False
    bx24_init_flagged = False
    oauth_save_flagged = False
    last_b24code004_line = -10
    last_b24code002_line = -10

    for line_no, raw_line in enumerate(lines, start=1):
        if _is_comment_line(raw_line, ext):
            continue

        # B24CODE001: Hardcoded webhook URL or client_secret
        wh_match = WEBHOOK_URL_RE.search(raw_line)
        if wh_match and not _is_placeholder(wh_match.group(3)):
            add_finding(
                rule_id="B24CODE001",
                severity="critical",
                line_no=line_no,
                message=(
                    f"Захардкоженный URL входящего вебхука Битрикс24 "
                    f"({wh_match.group(1)}{_mask_token(wh_match.group(3))}/)."
                ),
                raw_line=raw_line,
                recommendation=(
                    "Вынесите URL вебхука в переменные окружения или защищённое хранилище секретов "
                    "и перевыпустите скомпрометированный токен в Битрикс24."
                ),
            )
        else:
            secret_val: str | None = None
            m_def = CLIENT_SECRET_DEFINE_RE.search(raw_line)
            m_asg = CLIENT_SECRET_ASSIGN_RE.search(raw_line)
            m_env = CLIENT_SECRET_ENV_RE.search(raw_line) if ext == ".env" else None
            if m_def:
                secret_val = m_def.group(2)
            elif m_asg:
                secret_val = m_asg.group(2)
            elif m_env:
                secret_val = m_env.group(2)
            if secret_val and not _is_placeholder(secret_val):
                add_finding(
                    rule_id="B24CODE001",
                    severity="critical",
                    line_no=line_no,
                    message="Захардкоженный client_secret приложения Битрикс24 в исходном коде или .env.",
                    raw_line=raw_line,
                    recommendation=(
                        "Храните client_secret в секретах CI/CD или системных переменных окружения, "
                        "не коммитьте реальные ключи в репозиторий."
                    ),
                )

        # B24CODE008: SSL verification disabled (gated on Bitrix24 file markers)
        if has_b24_context and SSL_DISABLE_RE.search(raw_line):
            add_finding(
                rule_id="B24CODE008",
                severity="high",
                line_no=line_no,
                message="Отключена проверка TLS/SSL сертификата при обращении к API Битрикс24.",
                raw_line=raw_line,
                recommendation=(
                    "Включите проверку SSL (verify=True, CURLOPT_SSL_VERIFYPEER => true, "
                    "удалите NODE_TLS_REJECT_UNAUTHORIZED=0) и обновите корневые сертификаты CA."
                ),
            )

        # Skip code-only rules for .env files
        if ext == ".env":
            continue

        # B24CODE002: REST call inside loop without batch
        innermost_loop = _innermost_loop_for_line(line_no, loop_blocks)
        if innermost_loop is not None and B24_REST_CALL_RE.search(raw_line):
            stmt_window = "\n".join(
                lines[max(0, line_no - 3) : min(len(lines), line_no + 4)]
            )
            if not B24_BATCH_RE.search(stmt_window):
                call_window = "\n".join(
                    lines[max(0, line_no - 2) : min(len(lines), line_no + 6)]
                )
                loop_start, loop_end = innermost_loop
                loop_code_text = "\n".join(
                    ln
                    for ln in lines[loop_start - 1 : loop_end]
                    if not _is_comment_line(ln, ext)
                )
                is_paginated_list = bool(
                    LIST_METHOD_RE.search(call_window)
                    and PAGINATION_HINT_RE.search(loop_code_text)
                )
                batch_window = "\n".join(
                    lines[max(0, line_no - 5) : min(len(lines), line_no + 20)]
                )
                is_batch_builder = bool(
                    not ACTUAL_REST_CALL_RE.search(raw_line)
                    and B24_BATCH_RE.search(batch_window)
                )
                is_multiline_dup = bool(
                    not ACTUAL_REST_CALL_RE.search(raw_line)
                    and (line_no - last_b24code002_line) <= 2
                )
                if not is_paginated_list and not is_batch_builder and not is_multiline_dup:
                    add_finding(
                        rule_id="B24CODE002",
                        severity="critical",
                        line_no=line_no,
                        message=(
                            "Одиночный вызов REST Битрикс24 внутри цикла без batch: "
                            "высокий риск ошибки QUERY_LIMIT_EXCEEDED."
                        ),
                        raw_line=raw_line,
                        recommendation=(
                            "Объедините запросы в пакеты до 50 команд через CRest::callBatch / "
                            "BX24.callBatch / метод batch или используйте fast_bitrix24.get_all."
                        ),
                    )
                    last_b24code002_line = line_no

        # B24CODE003: Event handler ONCRM* without application_token check
        if not event_flagged and not has_app_token_check:
            has_on_event = bool(ONCRM_EVENT_RE.search(raw_line))
            bind_window = "\n".join(
                lines[max(0, line_no - 6) : min(len(lines), line_no + 6)]
            )
            is_bind_call = bool(EVENT_BIND_ONLY_RE.search(bind_window))
            if has_on_event and not is_bind_call:
                add_finding(
                    rule_id="B24CODE003",
                    severity="critical",
                    line_no=line_no,
                    message=(
                        "Обработчик событий Битрикс24 (ONCRM*/ON*) не проверяет "
                        "auth.application_token."
                    ),
                    raw_line=raw_line,
                    recommendation=(
                        "Сверяйте auth['application_token'] с сохранённым токеном приложения "
                        "через безопасное сравнение (hash_equals / hmac.compare_digest) до обработки события."
                    ),
                )
                event_flagged = True
            elif EVENT_HANDLER_HINT_RE.search(raw_line) and has_b24_context and not is_bind_call:
                add_finding(
                    rule_id="B24CODE003",
                    severity="critical",
                    line_no=line_no,
                    message=(
                        "Обработчик входящего события Битрикс24 не проверяет "
                        "auth.application_token."
                    ),
                    raw_line=raw_line,
                    recommendation=(
                        "Проверяйте auth['application_token'] на каждый входящий webhook/event "
                        "и отклоняйте запросы с неверным токеном (HTTP 403)."
                    ),
                )
                event_flagged = True

        # B24CODE004: start: -1 without >ID OR *.list without pagination
        if START_MINUS_ONE_RE.search(raw_line) and not has_keyset_id:
            if (line_no - last_b24code004_line) > 2:
                add_finding(
                    rule_id="B24CODE004",
                    severity="high",
                    line_no=line_no,
                    message=(
                        "Ловушка пагинации Битрикс24: start: -1 без keyset-фильтра '>ID' "
                        "приводит к потере поля next и обрезке выборки на 50 записях."
                    ),
                    raw_line=raw_line,
                    recommendation=(
                        "При start: -1 обязательно сортируйте по ID ASC и передавайте фильтр '>ID': last_id "
                        "в цикле до пустого ответа, либо используйте стандартную пагинацию по полю next."
                    ),
                )
                last_b24code004_line = line_no
        elif (
            LIST_METHOD_RE.search(raw_line)
            and not B24_BATCH_RE.search(raw_line)
            and not has_pagination
        ):
            if (line_no - last_b24code004_line) > 2:
                add_finding(
                    rule_id="B24CODE004",
                    severity="high",
                    line_no=line_no,
                    message=(
                        "Вызов списочного метода *.list без пагинации (next / start / '>ID'): "
                        "Битрикс24 вернёт не более 50 записей."
                    ),
                    raw_line=raw_line,
                    recommendation=(
                        "Реализуйте цикл по полю next (или keyset '>ID' с start: -1) "
                        "либо используйте fast_bitrix24.get_all."
                    ),
                )
                last_b24code004_line = line_no

        # B24CODE005: Direct HTTP calls to Bitrix24 REST without 2 req/sec throttling or limit handling
        if (
            DIRECT_HTTP_CALL_RE.search(raw_line)
            and has_b24_context
            and (not has_throttle or not has_limit_error_handling)
        ):
            missing_parts: list[str] = []
            if not has_throttle:
                missing_parts.append("троттлинга 2 req/sec")
            if not has_limit_error_handling:
                missing_parts.append("обработки QUERY_LIMIT_EXCEEDED / OPERATING_LIMIT_EXCEEDED")
            add_finding(
                rule_id="B24CODE005",
                severity="high",
                line_no=line_no,
                message=(
                    "Прямой HTTP-запрос к REST Битрикс24 без "
                    + " и ".join(missing_parts)
                    + "."
                ),
                raw_line=raw_line,
                recommendation=(
                    "Добавьте rate-limiter (не более 2 запросов в секунду) и экспоненциальный retry "
                    "при ошибках QUERY_LIMIT_EXCEEDED / OPERATING_LIMIT_EXCEEDED (HTTP 503/429), "
                    "либо перейдите на fast_bitrix24 / b24phpsdk."
                ),
            )

        # B24CODE006: OAuth AUTH_ID/access_token saved without refresh OR BX24.* without BX24.init
        if (
            not oauth_save_flagged
            and not has_oauth_refresh
            and OAUTH_TOKEN_RE.search(raw_line)
            and OAUTH_SAVE_HINT_RE.search(raw_line)
        ):
            add_finding(
                rule_id="B24CODE006",
                severity="high",
                line_no=line_no,
                message=(
                    "Сохранение AUTH_ID / access_token без реализации обновления токена "
                    "по REFRESH_ID / refresh_token."
                ),
                raw_line=raw_line,
                recommendation=(
                    "Сохраняйте REFRESH_ID / refresh_token вместе с access_token и обновляйте токен "
                    "через oauth.bitrix.info/oauth/token при ответе expired_token."
                ),
            )
            oauth_save_flagged = True

        if not bx24_init_flagged and not has_bx24_init and BX24_CALL_RE.search(raw_line):
            add_finding(
                rule_id="B24CODE006",
                severity="high",
                line_no=line_no,
                message="Вызов методов BX24.* без предварительной инициализации BX24.init(...).",
                raw_line=raw_line,
                recommendation=(
                    "Оберните вызовы BX24.* в колбэк BX24.init(function() { ... }), "
                    "иначе контекст авторизации фрейма может быть не готов."
                ),
            )
            bx24_init_flagged = True

        # B24CODE007: crm.lead.add / crm.contact.add without crm.duplicate.findbycomm
        if LEAD_CONTACT_ADD_RE.search(raw_line) and not has_duplicate_check:
            add_finding(
                rule_id="B24CODE007",
                severity="medium",
                line_no=line_no,
                message=(
                    "Создание лида/контакта (crm.lead.add / crm.contact.add) без предварительной "
                    "проверки дублей через crm.duplicate.findbycomm."
                ),
                raw_line=raw_line,
                recommendation=(
                    "Перед созданием лида или контакта проверяйте телефон и email через "
                    "crm.duplicate.findbycomm и обновляйте существующую карточку при совпадении."
                ),
            )

    return findings, encoding


def _format_target_display(target: Path) -> str:
    if not target.is_absolute():
        return target.as_posix()
    try:
        return target.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return target.name


def audit_target(target: Path) -> dict[str, Any]:
    files = discover_files(target)
    if not files:
        raise ValueError(f"Не найдены поддерживаемые файлы исходников Битрикс24 в: {target}")

    base_dir = target if target.is_dir() else target.parent
    all_findings: list[Finding] = []
    scanned_files: list[dict[str, str]] = []

    for fpath in files:
        rel = fpath.relative_to(base_dir).as_posix()
        file_findings, enc = audit_file(fpath, rel)
        scanned_files.append({"file": rel, "encoding": enc})
        all_findings.extend(file_findings)

    all_findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.file, f.line, f.rule_id))

    by_severity = {"critical": 0, "high": 0, "medium": 0}
    by_rule: dict[str, int] = {}
    for item in all_findings:
        by_severity[item.severity] = by_severity.get(item.severity, 0) + 1
        by_rule[item.rule_id] = by_rule.get(item.rule_id, 0) + 1

    strict_failed = (by_severity["critical"] + by_severity["high"]) > 0

    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "target": _format_target_display(target),
        "summary": {
            "files_scanned": len(scanned_files),
            "total_findings": len(all_findings),
            "by_severity": by_severity,
            "by_rule": dict(sorted(by_rule.items())),
            "strict_failed": strict_failed,
        },
        "files": scanned_files,
        "findings": [asdict(f) for f in all_findings],
    }


def render_markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    sev = summary["by_severity"]
    lines: list[str] = [
        "# Отчёт статического аудита кода интеграций Битрикс24",
        "",
        f"- **Инструмент:** `{report['tool']}` v{report['version']}",
        f"- **Проверено файлов:** {summary['files_scanned']}",
        f"- **Всего замечаний:** {summary['total_findings']}",
        f"- **Критичность:** critical: {sev['critical']}, high: {sev['high']}, medium: {sev['medium']}",
        "",
    ]

    if summary["by_rule"]:
        lines.extend([
            "## Сводка по правилам",
            "",
            "| Правило | Количество |",
            "| --- | ---: |",
        ])
        for rule_id, count in summary["by_rule"].items():
            lines.append(f"| `{rule_id}` | {count} |")
        lines.append("")

    findings: list[dict[str, Any]] = report["findings"]
    if not findings:
        lines.append("Замечаний не обнаружено.")
        lines.append("")
    else:
        lines.append("## Детализация замечаний")
        lines.append("")
        for level in ("critical", "high", "medium"):
            level_items = [f for f in findings if f["severity"] == level]
            if not level_items:
                continue
            lines.append(f"### Уровень `{level}` ({len(level_items)})")
            lines.append("")
            for item in level_items:
                lines.append(f"- **`{item['rule_id']}`** `{item['file']}:{item['line']}`: {item['message']}")
                lines.append(f"  - Фрагмент: `{item['snippet']}`")
                lines.append(f"  - Рекомендация: {item['recommendation']}")
            lines.append("")

    return "\n".join(lines).rstrip("\n") + "\n"


def write_reports(report: dict[str, Any], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / "b24_code_audit.json"
    json_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    md_path = out_dir / "b24_code_audit.md"
    md_path.write_text(render_markdown(report), encoding="utf-8")

    csv_path = out_dir / "b24_code_audit.csv"
    fieldnames = ["rule_id", "severity", "file", "line", "message", "snippet", "recommendation"]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for item in report["findings"]:
            safe_row = {k: sanitize_csv_cell(item.get(k, "")) for k in fieldnames}
            writer.writerow(safe_row)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Статический аудит кода интеграций Битрикс24 (PHP, Python, JS/TS, Vue, .env*)."
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Путь к файлу или каталогу с исходниками интеграции Битрикс24.",
    )
    parser.add_argument(
        "--out-dir",
        required=True,
        help="Каталог для сохранения b24_code_audit.json, b24_code_audit.md и b24_code_audit.csv.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Вернуть код выхода 2, если найдены замечания уровня critical или high.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
    except SystemExit as exc:
        return 1 if exc.code != 0 else 0

    target = Path(args.target)
    if not target.exists():
        print(f"Ошибка: путь не существует: {target}", file=sys.stderr)
        return 1

    try:
        report = audit_target(target)
    except ValueError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1

    out_dir = Path(args.out_dir)
    write_reports(report, out_dir)

    summary = report["summary"]
    print(
        f"Аудит завершён: файлов={summary['files_scanned']}, "
        f"замечаний={summary['total_findings']} "
        f"(critical={summary['by_severity']['critical']}, "
        f"high={summary['by_severity']['high']}, "
        f"medium={summary['by_severity']['medium']})."
    )

    if args.strict and summary["strict_failed"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
