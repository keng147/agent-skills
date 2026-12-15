#!/usr/bin/env python3
"""Deterministic Russian PII (152-FZ), secrets, log, and LLM/MCP leak auditor.

Python 3.10+, stdlib only, streaming line-by-line scanning with strict masking
of all detected PII and secrets in JSON, Markdown, and CSV reports.
"""
from __future__ import annotations

import argparse
import codecs
import csv
import json
import os
import re
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Supported file categories
CODE_EXTS = {".py", ".js", ".ts", ".php", ".go", ".java", ".bsl"}
CONFIG_EXTS = {".yaml", ".yml", ".json", ".toml"}
LOG_EXTS = {".log", ".txt", ".jsonl"}
SKIP_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".venv",
    "venv",
    ".mypy_cache",
    ".tox",
    "dist",
    "build",
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

RULE_META: dict[str, dict[str, str]] = {
    "RUPII001": {
        "severity": "critical",
        "title": "СНИЛС РФ с валидной контрольной суммой ПФР",
        "recommendation": "Удалите открытый СНИЛС из кода, конфигов и логов; маскируйте до последних цифр (***-***-XXX YY) или храните обезличенный хэш.",
    },
    "RUPII002": {
        "severity": "high",
        "title": "ИНН РФ с валидной контрольной суммой ФНС в контексте ПДн/логов",
        "recommendation": "Исключите запись открытых ИНН физических и юридических лиц в логи и исходный код; применяйте маскирование или псевдонимизацию.",
    },
    "RUPII003": {
        "severity": "critical",
        "title": "Паспорт РФ или номер банковской карты (МИР/Visa/Mastercard, Luhn)",
        "recommendation": "Немедленно очистите логи/репозиторий от паспортных данных и номеров карт (PAN); применяйте токенизацию и маскирование (2200 **** **** 1234).",
    },
    "RUPII004": {
        "severity": "medium",
        "title": "Немаскированный телефон РФ или email в логах",
        "recommendation": "Подключите фильтр редактирования ПДн в логгере, чтобы телефоны (+79.../89...) и email маскировались до записи в .log/.jsonl.",
    },
    "RUPII005": {
        "severity": "critical",
        "title": "Утечка ключа, токена, приватного ключа или вебхука РФ-сервиса",
        "recommendation": "Немедленно перевыпустите скомпрометированный токен/вебхук (Битрикс24, Telegram, Yandex Cloud, GigaChat, ЮKassa, WB/Ozon/DaData) и перенесите в секрет-хранилище.",
    },
    "RUPII006": {
        "severity": "high",
        "title": "Полное логирование тела запроса или данных формы в коде",
        "recommendation": "Запретите логирование целиком req.body / request.json / formData; логируйте только белый список безопасных технических полей (request_id, status).",
    },
    "RUPII007": {
        "severity": "critical",
        "title": "Передача данных в зарубежный LLM API при наличии ПДн-полей без шлюза обезличивания (152-ФЗ)",
        "recommendation": "Внедрите локальный шлюз обезличивания ПДн до вызова зарубежного LLM API либо переведите обработку на локализованные модели в РФ (152-ФЗ).",
    },
    "RUPII008": {
        "severity": "high",
        "title": "Секреты или строка подключения БД с паролем в конфиге MCP / ИИ-агента",
        "recommendation": "Уберите пароли БД и API-ключи из .mcp.json и конфигов ИИ-агентов; передавайте секреты через переменные окружения ОС или vault.",
    },
}

# --- Compiled regex patterns ---

# RUPII001: SNILS
RE_SNILS_FMT = re.compile(r"(?<!\d)(\d{3}-\d{3}-\d{3}[ -]\d{2})(?!\d)")
RE_SNILS_RAW = re.compile(r"(?<!\d)(\d{11})(?!\d)")
RE_SNILS_CTX = re.compile(
    r"(?:снилс|snils|пфр|pfr|страхов\w*\s+номер)",
    re.IGNORECASE,
)

# RUPII002: INN (10 or 12 digits)
RE_INN_CAND = re.compile(r"(?<!\d)(\d{12}|\d{10})(?!\d)")
RE_INN_STRICT_CTX = re.compile(
    r"(?:\bинн\b|\binn\b|tax_id|taxpayer|налогоплательщик|плательщик)",
    re.IGNORECASE,
)
RE_INN_LOG_PII_CTX = re.compile(
    r"(?:\bфио\b|\bfio\b|\bclient\b|\bcustomer\b|\bemployee\b|\buser_id\b|клиент|сотрудник|контрагент|физлиц|паспорт|снилс|passport|snils|phone|телефон)",
    re.IGNORECASE,
)

# RUPII003: Passport RF & Bank Cards
RE_PASSPORT_CTX = re.compile(
    r"(?:паспорт|passport|серия|выдан|код\s+подразделения|kem_vydan|doc_series|doc_number)",
    re.IGNORECASE,
)
RE_PASSPORT_PAIR = re.compile(
    r"(?<!\d)(\d{2}[\s-]?\d{2})(?:\s*(?:№|n|no\.?|номер|number|/|,|-|:)?\s*)(\d{6})(?!\d)",
    re.IGNORECASE,
)
RE_CARD_16 = re.compile(r"(?<!\d)((?:\d{4}[ -]?){3}\d{4})(?!\d)")

# RUPII004: RU mobile phones & emails in logs
RE_RU_PHONE = re.compile(
    r"(?<!\d)((?:\+7|8)[\s\-()]*9\d{2}[\s\-()]*\d{3}[\s\-]*\d{2}[\s\-]*\d{2})(?!\d)"
)
RE_EMAIL = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{2,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,24})(?![A-Za-z0-9.-])"
)

# RUPII005: RU service keys, webhooks & private keys
RE_BITRIX_WEBHOOK = re.compile(
    r"(https?://[A-Za-z0-9.-]+/rest/\d+/([A-Za-z0-9]{12,64})/?)"
)
RE_TELEGRAM_TOKEN = re.compile(
    r"(?<![A-Za-z0-9_])(\d{8,12}:[A-Za-z0-9_-]{30,50})(?![A-Za-z0-9_-])"
)
RE_YANDEX_KEY = re.compile(
    r"(?<![A-Za-z0-9_-])(AQVN[A-Za-z0-9_-]{20,80}|t1\.9euelZ[A-Za-z0-9._-]{20,}|YCAJE[A-Za-z0-9_-]{15,50})(?![A-Za-z0-9_-])"
)
RE_YOOKASSA_KEY = re.compile(
    r"""(?:[:=]\s*["']?|["'])((?:live|test)_[A-Za-z0-9_-]{16,64})(?![A-Za-z0-9_(-])"""
)
RE_GIGACHAT_AUTH = re.compile(
    r"(Authorization\s*[:=]\s*[\"']?(?:Basic|Bearer)\s+([A-Za-z0-9+/=._-]{16,})[\"']?)",
    re.IGNORECASE,
)
RE_GIGACHAT_CTX = re.compile(
    r"(?:gigachat|sber|сбер|ngw\.devices\.sberbank|salute|oauth/v2)",
    re.IGNORECASE,
)
RE_GIGACHAT_ASSIGN = re.compile(
    r"(?:gigachat|sber)[a-z0-9_.-]{0,30}(?:auth|cred|token|secret|key)\s*[:=]\s*[\"']?([A-Za-z0-9+/=._-]{16,})[\"']?",
    re.IGNORECASE,
)
RE_RU_MARKET_KEY = re.compile(
    r"(?:wb|wildberries|ozon|dadata)[a-z0-9_.-]{0,30}(?:api[_-]?key|token|secret|key)\s*[:=]\s*[\"']?([A-Za-z0-9._-]{16,})[\"']?",
    re.IGNORECASE,
)
RE_PRIVATE_KEY = re.compile(
    r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----)"
)

# RUPII006: Full request logging in code
RE_FULL_LOG_PATTERNS = [
    re.compile(
        r"\bconsole\.(?:log|debug|info|warn|error)\s*\([^)]*(?:req\.body|request\.body|req\.headers|req\.query|formData|JSON\.stringify\s*\(\s*(?:req|request|body|formData|user|client))",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:logger|log|winston|pino)\.(?:info|debug|warn|error|trace)\s*\([^)]*(?:req\.body|request\.body|req\.headers|formData|JSON\.stringify\s*\(\s*(?:req|request|body|formData))",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:logger|logging|log|print)\.(?:info|debug|warning|error)\s*\([^)]*(?:request\.json|request\.get_json|request\.data|request\.form|request\.body|request\.POST|request\.headers|form_data)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bprint\s*\([^)]*(?:request\.json|request\.get_json|request\.data|request\.form|request\.body|form_data)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:error_log|Log::info|Log::debug|var_dump|print_r)\s*\([^)]*(?:\$_POST|\$_REQUEST|\$request->all\(\)|php://input)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:log|slog|zap|logrus)\.\w+\s*\([^)]*(?:r\.Body|req\.Body|c\.Request\.Body|formData)",
        re.IGNORECASE,
    ),
    re.compile(
        r"ЗаписьЖурналаРегистрации\s*\([^)]*(?:ТелоЗапроса|ПараметрыЗапроса|ДанныеКлиента|ПерсональныеДанные)",
        re.IGNORECASE,
    ),
]

# RUPII007: Foreign LLM API + PII fields without anonymization gateway
RE_FOREIGN_LLM = re.compile(
    r"(?:api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|openrouter\.ai|"
    r"\b(?:Async)?OpenAI\s*\(|\b(?:Async)?Anthropic\s*\(|"
    r"\bfrom\s+(?:openai|anthropic)\s+import\b|\bimport\s+(?:openai|anthropic)\b|"
    r"\bnew\s+(?:OpenAI|Anthropic)\s*\()",
    re.IGNORECASE,
)
RE_PII_FIELD_MARKER = re.compile(
    r"(?:\bpassport\b|\bsnils\b|\binn\b|\bfio\b|\bphone\b|"
    r"паспорт|снилс|\bинн\b|\bфио\b|телефон|клиент|персональн\w*\s+данн)",
    re.IGNORECASE,
)
RE_ANONYMIZER_GATEWAY = re.compile(
    r"(?<!without\s)(?<!no\s)(?<!без\s)(?:anonymiz(?:e|er|ing)|obezlich|обезличива\w*|redact_pii|mask_pii|depersonaliz|presidio|dlp_gateway|pii_gateway|pii_mask)",
    re.IGNORECASE,
)

# RUPII008: MCP / AI agent config secrets & DB URLs
RE_MCP_INDICATOR = re.compile(r"[\"']?(?:mcpServers|mcp_servers)[\"']?\s*:", re.IGNORECASE)
RE_DB_URL_PASSWORD = re.compile(
    r"((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver)://([^:\s/\"']+):([^@\s/\"']+)@([^\s\"',}]+))",
    re.IGNORECASE,
)
RE_MCP_SECRET_KV = re.compile(
    r"[\"']([A-Za-z0-9_.-]*(?:API_KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH_KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIALS)[A-Za-z0-9_.-]*)[\"']\s*:\s*[\"']([^\"']{8,})[\"']",
    re.IGNORECASE,
)
RE_MCP_YAML_SECRET_KV = re.compile(
    r"^[\s-]*([A-Za-z0-9_.-]*(?:API_KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH_KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIALS)[A-Za-z0-9_.-]*)\s*[:=]\s*[\"']?([^\s\"'#]{8,})[\"']?",
    re.IGNORECASE,
)

PLACEHOLDER_MARKERS = (
    "${",
    "{{",
    "<",
    "YOUR_",
    "REPLACE_",
    "CHANGEME",
    "EXAMPLE",
    "***",
    "REDACTED",
    "PLACEHOLDER",
)


@dataclass
class RawSpan:
    start: int
    end: int
    masked: str


@dataclass
class Finding:
    rule_id: str
    severity: str
    file: str
    line: int
    category: str
    matched_masked: str
    message: str
    snippet: str
    recommendation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "category": self.category,
            "matched_masked": self.matched_masked,
            "message": self.message,
            "snippet": self.snippet,
            "recommendation": self.recommendation,
        }


# --- Mathematical validators ---

def is_valid_snils(raw: str) -> bool:
    """Validate Russian SNILS using PFR checksum (weights 9..1, rule 100/101)."""
    digits = re.sub(r"\D", "", raw)
    if len(digits) != 11:
        return False
    if len(set(digits)) == 1:
        return False
    num = int(digits[:9])
    if num <= 1001998:
        return False
    checksum = int(digits[9:11])
    weighted = sum(int(digits[i]) * (9 - i) for i in range(9))
    if weighted < 100:
        expected = weighted
    elif weighted in (100, 101):
        expected = 0
    else:
        rem = weighted % 101
        expected = 0 if rem in (100, 101) else rem
    return expected == checksum


def is_valid_inn(raw: str) -> bool:
    """Validate Russian INN (10 digits for legal entity, 12 digits for individual)."""
    digits = re.sub(r"\D", "", raw)
    if len(digits) not in (10, 12):
        return False
    if digits.startswith("00") or len(set(digits)) == 1:
        return False
    if len(digits) == 10:
        weights = (2, 4, 10, 3, 5, 9, 4, 6, 8)
        ctrl = (sum(int(digits[i]) * weights[i] for i in range(9)) % 11) % 10
        return ctrl == int(digits[9])
    w11 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    w12 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    c11 = (sum(int(digits[i]) * w11[i] for i in range(10)) % 11) % 10
    c12 = (sum(int(digits[i]) * w12[i] for i in range(11)) % 11) % 10
    return c11 == int(digits[10]) and c12 == int(digits[11])


def is_valid_luhn(digits: str) -> bool:
    """Validate payment card number using Luhn algorithm."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def detect_card_brand(digits: str) -> str | None:
    """Identify MIR (2200-2204), Visa (4...), or Mastercard (51-55, 2221-2720)."""
    if len(digits) != 16 or not digits.isdigit():
        return None
    p4 = int(digits[:4])
    p2 = int(digits[:2])
    if 2200 <= p4 <= 2204:
        return "МИР"
    if digits[0] == "4":
        return "Visa"
    if 51 <= p2 <= 55 or 2221 <= p4 <= 2720:
        return "Mastercard"
    return None


# --- Masking helpers (strictly prevent raw PII/secrets in any output) ---

def mask_snils(raw: str) -> str:
    d = re.sub(r"\D", "", raw)
    if len(d) != 11:
        return "***-***-*** **"
    return f"***-***-{d[6:9]} {d[9:11]}"


def mask_inn(raw: str) -> str:
    d = re.sub(r"\D", "", raw)
    if len(d) == 10:
        return f"{d[:2]}******{d[-2:]}"
    if len(d) == 12:
        return f"{d[:2]}********{d[-2:]}"
    return "**********"


def mask_passport(series: str, number: str) -> str:
    s = re.sub(r"\D", "", series)
    n = re.sub(r"\D", "", number)
    return f"{s[:2]}** ***{n[-3:]}"


def mask_card(raw: str) -> str:
    d = re.sub(r"\D", "", raw)
    if len(d) != 16:
        return "**** **** **** ****"
    return f"{d[:4]} **** **** {d[-4:]}"


def mask_phone(raw: str) -> str:
    d = re.sub(r"\D", "", raw)
    if len(d) < 4:
        return "+7 (***) ***-**-**"
    return f"+7 (***) ***-{d[-4:-2]}-{d[-2:]}"


def mask_email(raw: str) -> str:
    if "@" not in raw:
        return "***@***"
    local, domain = raw.split("@", 1)
    head = local[0] if local else "*"
    return f"{head}***@{domain}"


def mask_secret_token(val: str, prefix: str = "") -> str:
    clean = val.strip()
    tail = clean[-4:] if len(clean) >= 8 else "****"
    if prefix:
        return f"{prefix}***{tail}"
    if len(clean) > 10 and "_" in clean[:6]:
        p = clean.split("_", 1)[0] + "_"
        return f"{p}***{tail}"
    return f"tok_***{tail}"


def mask_bitrix_webhook(url: str, token: str) -> str:
    masked_tok = f"***{token[-4:]}" if len(token) >= 6 else "***"
    return url.replace(token, masked_tok)


def mask_telegram_token(token: str) -> str:
    if ":" not in token:
        return mask_secret_token(token, "tg_")
    bot_id, secret = token.split(":", 1)
    id_part = f"{bot_id[:3]}***" if len(bot_id) > 3 else "***"
    sec_part = f"***{secret[-4:]}" if len(secret) >= 6 else "***"
    return f"{id_part}:{sec_part}"


RE_CYRILLIC_FIO_3 = re.compile(
    r"\b([А-ЯЁ][а-яё]{1,30}(?:-[А-ЯЁ][а-яё]{1,30})?)\s+([А-ЯЁ][а-яё]{1,30})\s+([А-ЯЁ][а-яё]{1,30}(?:вич|вна|ич|на))\b"
)
RE_INLINE_SECRET_ASSIGN = re.compile(
    r"""(\b[A-Za-z0-9_.-]*(?:api[_-]?key|token|secret|password|passwd|auth[_-]?key|access[_-]?key|private[_-]?key|credentials)\b["']?\s*[:=]\s*["']?)([^\s"',;)}\]]{6,})""",
    re.IGNORECASE,
)
_CODE_COMMENT_TOKEN_RE = re.compile(
    r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|#[^\n]*|(?<!:)//[^\n]*)"""
)


def _strip_code_line_comment(line: str) -> str:
    def _repl(m: re.Match[str]) -> str:
        tok = m.group(0)
        if tok.startswith("#") or tok.startswith("//"):
            return ""
        return tok

    return _CODE_COMMENT_TOKEN_RE.sub(_repl, line)


def is_likely_yookassa_key(tok: str) -> bool:
    """Require real token characteristics (mixed letters+digits, not pure snake_case words)."""
    if is_placeholder_value(tok):
        return False
    body = tok.split("_", 1)[1] if "_" in tok else tok
    has_alpha = any(ch.isalpha() for ch in body)
    has_digit = any(ch.isdigit() for ch in body)
    if not (has_alpha and has_digit):
        return False
    if body.islower() and body.count("_") >= 2:
        return False
    return True


def mask_fio(surname: str, name: str, patronymic: str) -> str:
    """Fully mask FIO: only initials survive, the surname is never written in clear."""
    masked_surname = "-".join(f"{part[0]}***" for part in surname.split("-") if part)
    return f"{masked_surname} {name[0]}*** {patronymic[0]}***"


def mask_db_url(full_url: str, password: str) -> str:
    masked_pw = f"***{password[-2:]}" if len(password) >= 6 else "***"
    return full_url.replace(f":{password}@", f":{masked_pw}@", 1)


def is_placeholder_value(val: str) -> bool:
    upper = val.upper()
    if any(marker in upper for marker in PLACEHOLDER_MARKERS):
        return True
    if val.startswith("$"):
        return True
    return False


def build_safe_snippet(line: str, spans: list[RawSpan], max_len: int = 180) -> str:
    """Apply all masked spans to the line so no raw PII or secret leaks into snippets."""
    if spans:
        # Sort by start ascending, longer spans first on ties; drop overlaps.
        ordered = sorted(spans, key=lambda s: (s.start, -(s.end - s.start)))
        non_overlapping: list[RawSpan] = []
        last_end = -1
        for sp in ordered:
            if sp.start >= last_end:
                non_overlapping.append(sp)
                last_end = sp.end
        parts: list[str] = []
        cursor = 0
        for sp in non_overlapping:
            parts.append(line[cursor : sp.start])
            parts.append(sp.masked)
            cursor = sp.end
        parts.append(line[cursor:])
        scrubbed = "".join(parts)
    else:
        scrubbed = line

    # Extra defense-in-depth scrub on snippet for any remaining raw secrets/PII
    scrubbed = RE_BITRIX_WEBHOOK.sub(
        lambda m: mask_bitrix_webhook(m.group(1), m.group(2)), scrubbed
    )
    scrubbed = RE_TELEGRAM_TOKEN.sub(
        lambda m: mask_telegram_token(m.group(1)), scrubbed
    )
    scrubbed = RE_YANDEX_KEY.sub(
        lambda m: mask_secret_token(m.group(1), m.group(1)[:4] + "_"), scrubbed
    )
    scrubbed = RE_YOOKASSA_KEY.sub(
        lambda m: m.group(0).replace(m.group(1), mask_secret_token(m.group(1)))
        if is_likely_yookassa_key(m.group(1))
        else m.group(0),
        scrubbed,
    )
    scrubbed = RE_DB_URL_PASSWORD.sub(
        lambda m: mask_db_url(m.group(1), m.group(3)), scrubbed
    )
    scrubbed = RE_GIGACHAT_AUTH.sub(
        lambda m: f"Authorization: ***{m.group(2)[-4:]}", scrubbed
    )
    scrubbed = RE_GIGACHAT_ASSIGN.sub(
        lambda m: m.group(0).replace(m.group(1), mask_secret_token(m.group(1), "gigachat_")),
        scrubbed,
    )
    scrubbed = RE_RU_MARKET_KEY.sub(
        lambda m: m.group(0).replace(m.group(1), mask_secret_token(m.group(1), "key_")),
        scrubbed,
    )
    scrubbed = RE_MCP_SECRET_KV.sub(
        lambda m: m.group(0)
        if is_placeholder_value(m.group(2))
        else m.group(0).replace(m.group(2), mask_secret_token(m.group(2))),
        scrubbed,
    )
    scrubbed = RE_INLINE_SECRET_ASSIGN.sub(
        lambda m: m.group(0)
        if is_placeholder_value(m.group(2)) or "(" in m.group(2)
        else f"{m.group(1)}{mask_secret_token(m.group(2))}",
        scrubbed,
    )
    scrubbed = RE_RU_PHONE.sub(
        lambda m: mask_phone(m.group(1)), scrubbed
    )
    scrubbed = RE_EMAIL.sub(
        lambda m: m.group(0) if "*" in m.group(1) else mask_email(m.group(1)),
        scrubbed,
    )
    scrubbed = RE_CYRILLIC_FIO_3.sub(
        lambda m: mask_fio(m.group(1), m.group(2), m.group(3)), scrubbed
    )
    scrubbed = scrubbed.strip().replace("\r", "").replace("\n", " ")
    if len(scrubbed) > max_len:
        scrubbed = scrubbed[: max_len - 3] + "..."
    return scrubbed


# --- File discovery & streaming encoding detection ---

def classify_file(path: Path) -> str | None:
    """Return 'code', 'config', 'log', or None if unsupported."""
    name_lower = path.name.lower()
    suffix = path.suffix.lower()
    if name_lower == ".env" or name_lower.startswith(".env."):
        return "config"
    if name_lower.endswith(".mcp.json") or name_lower in {
        "mcp.json",
        "claude_desktop_config.json",
        "mcp_config.json",
        "cline_mcp_settings.json",
    }:
        return "config"
    if suffix in CODE_EXTS:
        return "code"
    if suffix in CONFIG_EXTS:
        return "config"
    if suffix in LOG_EXTS:
        return "log"
    return None


def is_mcp_or_agent_config(path: Path, seen_mcp_marker: bool) -> bool:
    name_lower = path.name.lower()
    parts_lower = [p.lower() for p in path.parts]
    if "mcp" in name_lower or "claude_desktop" in name_lower or "agent" in name_lower:
        return True
    if any(p in {".cursor", ".claude", ".windsurf", ".vscode"} for p in parts_lower):
        return True
    return seen_mcp_marker


def detect_encoding(path: Path) -> str | None:
    """Probe up to 64KB to detect encoding without loading the entire file."""
    try:
        with path.open("rb") as fh:
            sample = fh.read(65536)
    except OSError:
        return None
    if b"\x00" in sample:
        return None  # Binary file
    if sample.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    is_truncated = len(sample) == 65536
    try:
        codecs.getincrementaldecoder("utf-8")().decode(sample, final=not is_truncated)
        return "utf-8"
    except UnicodeDecodeError:
        pass
    for enc in ("cp1251", "cp866"):
        try:
            sample.decode(enc)
            return enc
        except UnicodeDecodeError:
            continue
    return "utf-8"


def collect_target_files(target: Path) -> list[tuple[Path, str]]:
    """Collect supported files from a single file or directory."""
    result: list[tuple[Path, str]] = []
    if target.is_file():
        cat = classify_file(target)
        if cat is not None:
            result.append((target, cat))
        return result

    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for fname in sorted(files):
            fpath = Path(root) / fname
            cat = classify_file(fpath)
            if cat is not None:
                result.append((fpath, cat))
    return result


# --- Core streaming scanner ---

def scan_file(
    path: Path,
    category: str,
    rel_display: str,
    llm_audit: bool = False,
) -> list[Finding]:
    """Stream a single file line-by-line and return masked findings."""
    enc = detect_encoding(path)
    if enc is None:
        return []

    findings: list[Finding] = []

    # File-level trackers for RUPII007 & RUPII008
    first_foreign_llm_line: int | None = None
    first_foreign_llm_match: str = ""
    first_foreign_llm_snippet: str = ""
    pii_fields_seen: set[str] = set()
    has_anonymizer = False
    last_gigachat_ctx_line: int | None = None
    seen_mcp_marker = False
    mcp_candidate_lines: list[tuple[int, str, str, str, str]] = []

    try:
        fh = path.open("r", encoding=enc, errors="replace")
    except OSError:
        return []

    with fh:
        for lineno, raw_line in enumerate(fh, start=1):
            line = raw_line.rstrip("\r\n")
            if not line.strip():
                continue

            line_spans: list[RawSpan] = []
            pending: list[tuple[str, str, str]] = []  # (rule_id, matched_masked, message)
            claimed_digit_ranges: list[tuple[int, int]] = []

            def overlaps_claimed(start: int, end: int) -> bool:
                return any(not (end <= cs or start >= ce) for cs, ce in claimed_digit_ranges)

            # --- RUPII003 Part B: Bank cards (check before INN/SNILS to avoid partial 10/11-digit overlaps) ---
            for m in RE_CARD_16.finditer(line):
                raw_card = m.group(1)
                digits = re.sub(r"\D", "", raw_card)
                brand = detect_card_brand(digits)
                if brand and is_valid_luhn(digits):
                    masked = mask_card(digits)
                    line_spans.append(RawSpan(m.start(1), m.end(1), masked))
                    claimed_digit_ranges.append((m.start(1), m.end(1)))
                    pending.append(
                        (
                            "RUPII003",
                            masked,
                            f"Обнаружен номер банковской карты {brand} (прошёл проверку Луна): {masked}",
                        )
                    )

            # --- RUPII001: SNILS ---
            for m in RE_SNILS_FMT.finditer(line):
                if overlaps_claimed(m.start(1), m.end(1)):
                    continue
                if is_valid_snils(m.group(1)):
                    masked = mask_snils(m.group(1))
                    line_spans.append(RawSpan(m.start(1), m.end(1), masked))
                    claimed_digit_ranges.append((m.start(1), m.end(1)))
                    pending.append(
                        (
                            "RUPII001",
                            masked,
                            f"Обнаружен СНИЛС РФ с валидной контрольной суммой ПФР: {masked}",
                        )
                    )

            if RE_SNILS_CTX.search(line):
                for m in RE_SNILS_RAW.finditer(line):
                    if overlaps_claimed(m.start(1), m.end(1)):
                        continue
                    if is_valid_snils(m.group(1)):
                        masked = mask_snils(m.group(1))
                        line_spans.append(RawSpan(m.start(1), m.end(1), masked))
                        claimed_digit_ranges.append((m.start(1), m.end(1)))
                        pending.append(
                            (
                                "RUPII001",
                                masked,
                                f"Обнаружен СНИЛС РФ (11 цифр в контексте СНИЛС, валидная КС ПФР): {masked}",
                            )
                        )

            # --- RUPII003 Part A: Passport RF ---
            if RE_PASSPORT_CTX.search(line):
                for m in RE_PASSPORT_PAIR.finditer(line):
                    if overlaps_claimed(m.start(), m.end()):
                        continue
                    series, number = m.group(1), m.group(2)
                    masked = mask_passport(series, number)
                    line_spans.append(RawSpan(m.start(), m.end(), masked))
                    claimed_digit_ranges.append((m.start(), m.end()))
                    pending.append(
                        (
                            "RUPII003",
                            masked,
                            f"Обнаружены серия и номер паспорта РФ: {masked}",
                        )
                    )

            # --- RUPII002: INN (10/12 digits) in PII/log context ---
            has_inn_ctx = bool(RE_INN_STRICT_CTX.search(line)) or (
                category == "log" and bool(RE_INN_LOG_PII_CTX.search(line))
            )
            if has_inn_ctx:
                for m in RE_INN_CAND.finditer(line):
                    if overlaps_claimed(m.start(1), m.end(1)):
                        continue
                    cand = m.group(1)
                    if is_valid_inn(cand):
                        kind = "физлица (12 знаков)" if len(cand) == 12 else "юрлица (10 знаков)"
                        masked = mask_inn(cand)
                        line_spans.append(RawSpan(m.start(1), m.end(1), masked))
                        claimed_digit_ranges.append((m.start(1), m.end(1)))
                        pending.append(
                            (
                                "RUPII002",
                                masked,
                                f"Обнаружен валидный ИНН {kind} (ФНС mod 11): {masked}",
                            )
                        )

            # --- RUPII004: RU mobile phones & emails in logs ---
            if category == "log":
                for m in RE_RU_PHONE.finditer(line):
                    if overlaps_claimed(m.start(1), m.end(1)):
                        continue
                    masked = mask_phone(m.group(1))
                    line_spans.append(RawSpan(m.start(1), m.end(1), masked))
                    claimed_digit_ranges.append((m.start(1), m.end(1)))
                    pending.append(
                        (
                            "RUPII004",
                            masked,
                            f"Обнаружен немаскированный мобильный телефон РФ в логе: {masked}",
                        )
                    )
                for m in RE_EMAIL.finditer(line):
                    raw_email = m.group(1)
                    if "*" in raw_email:
                        continue
                    masked = mask_email(raw_email)
                    line_spans.append(RawSpan(m.start(1), m.end(1), masked))
                    pending.append(
                        (
                            "RUPII004",
                            masked,
                            f"Обнаружен немаскированный email в логе: {masked}",
                        )
                    )

            # --- RUPII005: RU service keys, webhooks & private keys ---
            for m in RE_BITRIX_WEBHOOK.finditer(line):
                masked = mask_bitrix_webhook(m.group(1), m.group(2))
                line_spans.append(RawSpan(m.start(1), m.end(1), masked))
                pending.append(
                    (
                        "RUPII005",
                        masked,
                        f"Обнаружен входящий вебхук Битрикс24: {masked}",
                    )
                )

            for m in RE_TELEGRAM_TOKEN.finditer(line):
                masked = mask_telegram_token(m.group(1))
                line_spans.append(RawSpan(m.start(1), m.end(1), masked))
                pending.append(
                    (
                        "RUPII005",
                        masked,
                        f"Обнаружен Telegram Bot token: {masked}",
                    )
                )

            for m in RE_YANDEX_KEY.finditer(line):
                tok = m.group(1)
                masked = mask_secret_token(tok, tok[:4] + "_")
                line_spans.append(RawSpan(m.start(1), m.end(1), masked))
                pending.append(
                    (
                        "RUPII005",
                        masked,
                        f"Обнаружен ключ/токен Yandex Cloud: {masked}",
                    )
                )

            for m in RE_YOOKASSA_KEY.finditer(line):
                tok = m.group(1)
                if is_likely_yookassa_key(tok):
                    masked = mask_secret_token(tok)
                    line_spans.append(RawSpan(m.start(1), m.end(1), masked))
                    pending.append(
                        (
                            "RUPII005",
                            masked,
                            f"Обнаружен секретный ключ ЮKassa: {masked}",
                        )
                    )

            gigachat_hit = False
            for m in RE_GIGACHAT_ASSIGN.finditer(line):
                tok = m.group(1)
                if not is_placeholder_value(tok):
                    masked = mask_secret_token(tok, "gigachat_")
                    line_spans.append(RawSpan(m.start(1), m.end(1), masked))
                    pending.append(
                        (
                            "RUPII005",
                            masked,
                            f"Обнаружен ключ авторизации GigaChat/Сбер: {masked}",
                        )
                    )
                    gigachat_hit = True

            if RE_GIGACHAT_CTX.search(line):
                last_gigachat_ctx_line = lineno

            if (
                not gigachat_hit
                and last_gigachat_ctx_line is not None
                and (lineno - last_gigachat_ctx_line) <= 5
            ):
                for m in RE_GIGACHAT_AUTH.finditer(line):
                    tok = m.group(2)
                    if not is_placeholder_value(tok):
                        masked = f"Authorization: ***{tok[-4:]}"
                        line_spans.append(RawSpan(m.start(1), m.end(1), masked))
                        pending.append(
                            (
                                "RUPII005",
                                masked,
                                f"Обнаружен заголовок Authorization GigaChat/Сбер: {masked}",
                            )
                        )

            for m in RE_RU_MARKET_KEY.finditer(line):
                tok = m.group(1)
                if not is_placeholder_value(tok):
                    masked = mask_secret_token(tok, "key_")
                    line_spans.append(RawSpan(m.start(1), m.end(1), masked))
                    pending.append(
                        (
                            "RUPII005",
                            masked,
                            f"Обнаружен API-ключ WB/Ozon/DaData: {masked}",
                        )
                    )

            for m in RE_PRIVATE_KEY.finditer(line):
                masked = "-----BEGIN ***PRIVATE KEY***-----"
                line_spans.append(RawSpan(m.start(1), m.end(1), masked))
                pending.append(
                    (
                        "RUPII005",
                        masked,
                        "Обнаружен блок приватного ключа (PRIVATE KEY)",
                    )
                )

            # --- RUPII008: MCP / AI agent configs (--llm-audit) ---
            # Collect all spans BEFORE building snippets so multi-secret lines never leak.
            line_mcp_candidates: list[tuple[int, str, str, str]] = []
            if llm_audit and category == "config":
                if RE_MCP_INDICATOR.search(line):
                    seen_mcp_marker = True
                for m in RE_DB_URL_PASSWORD.finditer(line):
                    pw = m.group(3)
                    if not is_placeholder_value(pw):
                        masked = mask_db_url(m.group(1), pw)
                        line_spans.append(RawSpan(m.start(1), m.end(1), masked))
                        line_mcp_candidates.append(
                            (
                                lineno,
                                masked,
                                f"Строка подключения БД с паролем в конфиге MCP/ИИ-агента: {masked}",
                                "db_url",
                            )
                        )
                kv_pattern = RE_MCP_SECRET_KV if path.suffix.lower() == ".json" else RE_MCP_YAML_SECRET_KV
                for m in kv_pattern.finditer(line):
                    kname, kval = m.group(1), m.group(2)
                    if not is_placeholder_value(kval):
                        masked_val = mask_secret_token(kval)
                        line_spans.append(RawSpan(m.start(2), m.end(2), masked_val))
                        line_mcp_candidates.append(
                            (
                                lineno,
                                f"{kname}={masked_val}",
                                f"Секрет {kname} захардкожен в конфиге MCP/ИИ-агента: {masked_val}",
                                "secret_kv",
                            )
                        )

            # --- RUPII006: Full request logging in code (mask tokens before snippet) ---
            if category == "code":
                for pat in RE_FULL_LOG_PATTERNS:
                    m = pat.search(line)
                    if m:
                        raw_expr = m.group(0).strip()
                        expr = build_safe_snippet(raw_expr, [], max_len=72)
                        pending.append(
                            (
                                "RUPII006",
                                expr,
                                f"Полное логирование запроса/формы в коде: {expr}",
                            )
                        )
                        break

            # --- RUPII007 trackers ---
            if RE_ANONYMIZER_GATEWAY.search(line):
                has_anonymizer = True
            pii_scan_line = _strip_code_line_comment(line) if category == "code" else line
            for pm in RE_PII_FIELD_MARKER.finditer(pii_scan_line):
                pii_fields_seen.add(pm.group(0).lower())
            if first_foreign_llm_line is None:
                llm_m = RE_FOREIGN_LLM.search(line)
                if llm_m:
                    first_foreign_llm_line = lineno
                    first_foreign_llm_match = llm_m.group(0).strip()
                    first_foreign_llm_snippet = build_safe_snippet(line, line_spans)

            # Materialize safe snippet once after all spans on the line are collected
            if pending or line_mcp_candidates:
                safe_snippet = build_safe_snippet(line, line_spans)
                for lno, matched_masked, msg, kind in line_mcp_candidates:
                    mcp_candidate_lines.append((lno, matched_masked, msg, safe_snippet, kind))
                for rule_id, matched_masked, message in pending:
                    meta = RULE_META[rule_id]
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            severity=meta["severity"],
                            file=rel_display,
                            line=lineno,
                            category=category,
                            matched_masked=matched_masked,
                            message=message,
                            snippet=safe_snippet,
                            recommendation=meta["recommendation"],
                        )
                    )

    # --- File-level RUPII007 evaluation ---
    should_check_llm = (category == "code") or llm_audit
    if (
        should_check_llm
        and first_foreign_llm_line is not None
        and pii_fields_seen
        and not has_anonymizer
    ):
        fields_preview = ", ".join(sorted(pii_fields_seen)[:6])
        meta = RULE_META["RUPII007"]
        findings.append(
            Finding(
                rule_id="RUPII007",
                severity=meta["severity"],
                file=rel_display,
                line=first_foreign_llm_line,
                category=category,
                matched_masked=first_foreign_llm_match,
                message=(
                    f"Вызов зарубежного LLM API ({first_foreign_llm_match}) при наличии "
                    f"ПДн-полей ({fields_preview}) без шлюза обезличивания (152-ФЗ)"
                ),
                snippet=first_foreign_llm_snippet,
                recommendation=meta["recommendation"],
            )
        )

    # --- File-level RUPII008 materialization ---
    if llm_audit and category == "config" and mcp_candidate_lines and is_mcp_or_agent_config(path, seen_mcp_marker):
        meta = RULE_META["RUPII008"]
        for lineno, matched_masked, msg, safe_snip, _kind in mcp_candidate_lines:
            findings.append(
                Finding(
                    rule_id="RUPII008",
                    severity=meta["severity"],
                    file=rel_display,
                    line=lineno,
                    category=category,
                    matched_masked=matched_masked,
                    message=msg,
                    snippet=safe_snip,
                    recommendation=meta["recommendation"],
                )
            )

    return findings


# --- Report writers ---

RE_SAFE_INTL_PHONE = re.compile(r"^\+\d{10,15}$")
RE_SAFE_NUMBER = re.compile(r"^-?\d+(?:[.,]\d+)?$")


def csv_safe_cell(value: Any) -> str:
    """Protect against CSV Formula Injection (Excel/Calc).

    Valid international phones and plain negative numbers are kept unprefixed;
    masked values like '+7 (***) ...' and real formulas are still escaped.
    """
    text = str(value) if value is not None else ""
    if not text:
        return ""
    if RE_SAFE_INTL_PHONE.match(text) or RE_SAFE_NUMBER.match(text):
        return text
    if text[0] in ("\t", "\r", "\n") or text.lstrip()[:1] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def write_reports(
    out_dir: Path,
    target_display: str,
    files_scanned: int,
    findings: list[Finding],
    llm_audit: bool,
) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)

    sorted_findings = sorted(
        findings,
        key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.file, f.line, f.rule_id),
    )

    by_severity = Counter(f.severity for f in sorted_findings)
    by_rule = Counter(f.rule_id for f in sorted_findings)

    summary = {
        "tool": "ru-pii-secrets-log-audit",
        "version": "1.0.0",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target": target_display,
        "llm_audit": llm_audit,
        "files_scanned": files_scanned,
        "total_findings": len(sorted_findings),
        "severity_counts": {
            "critical": by_severity.get("critical", 0),
            "high": by_severity.get("high", 0),
            "medium": by_severity.get("medium", 0),
            "low": by_severity.get("low", 0),
        },
        "rule_counts": dict(sorted(by_rule.items())),
        "masking_guarantee": "Все найденные ПДн и секреты замаскированы; открытые значения не записываются в отчёты.",
    }

    payload = {
        "summary": summary,
        "findings": [f.to_dict() for f in sorted_findings],
    }

    # 1. JSON report
    json_path = out_dir / "ru_pii_audit.json"
    json_path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    # 2. CSV report (with Formula Injection protection)
    csv_path = out_dir / "ru_pii_audit.csv"
    fieldnames = [
        "rule_id",
        "severity",
        "file",
        "line",
        "category",
        "matched_masked",
        "message",
        "snippet",
        "recommendation",
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for f in sorted_findings:
            row = f.to_dict()
            writer.writerow({k: csv_safe_cell(row[k]) for k in fieldnames})

    # 3. Markdown report
    md_path = out_dir / "ru_pii_audit.md"
    lines: list[str] = [
        "# Аудит утечек ПДн (152-ФЗ), секретов РФ-сервисов и логов",
        "",
        f"- **Цель проверки:** `{target_display}`",
        f"- **Режим `--llm-audit`:** `{'включён' if llm_audit else 'выключен'}`",
        f"- **Просканировано файлов:** `{files_scanned}`",
        f"- **Всего находок:** `{len(sorted_findings)}` "
        f"(critical: `{summary['severity_counts']['critical']}`, "
        f"high: `{summary['severity_counts']['high']}`, "
        f"medium: `{summary['severity_counts']['medium']}`)",
        "- **Безопасность отчёта:** все найденные ПДн и секреты автоматически замаскированы.",
        "",
    ]

    if by_rule:
        lines.extend(
            [
                "## Сводка по правилам",
                "",
                "| Правило | Критичность | Находок | Описание |",
                "| :--- | :--- | ---: | :--- |",
            ]
        )
        for rid, cnt in sorted(by_rule.items()):
            meta = RULE_META[rid]
            lines.append(f"| `{rid}` | `{meta['severity']}` | {cnt} | {meta['title']} |")
        lines.append("")

    if not sorted_findings:
        lines.append("## Результат")
        lines.append("")
        lines.append("Нарушений правил `RUPII001`-`RUPII008` не обнаружено.")
        lines.append("")
    else:
        lines.extend(
            [
                "## Детальные находки (значения замаскированы)",
                "",
                "| # | Правило | Критичность | Файл:строка | Замаскированное значение | Описание |",
                "| ---: | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for idx, f in enumerate(sorted_findings, start=1):
            safe_val = f.matched_masked.replace("|", "\\|")
            safe_msg = f.message.replace("|", "\\|")
            lines.append(
                f"| {idx} | `{f.rule_id}` | `{f.severity}` | `{f.file}:{f.line}` | `{safe_val}` | {safe_msg} |"
            )
        lines.append("")

        lines.append("## Рекомендации по устранению")
        lines.append("")
        for rid in sorted(by_rule.keys()):
            meta = RULE_META[rid]
            lines.append(f"- **`{rid}` ({meta['severity']}):** {meta['recommendation']}")
        lines.append("")

    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    return {"json": json_path, "csv": csv_path, "md": md_path}


# --- CLI entrypoint ---

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Детерминированный аудит утечек ПДн (152-ФЗ), секретов РФ-сервисов, логов и LLM/MCP конфигов."
    )
    parser.add_argument(
        "--target",
        required=True,
        type=Path,
        help="Путь к файлу или каталогу для сканирования.",
    )
    parser.add_argument(
        "--out-dir",
        required=True,
        type=Path,
        help="Каталог для сохранения отчётов ru_pii_audit.{json,md,csv}.",
    )
    parser.add_argument(
        "--llm-audit",
        action="store_true",
        help="Включить углублённый аудит утечек ПДн в зарубежные LLM API (RUPII007) и секретов в .mcp.json / конфигах ИИ-агентов (RUPII008).",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Вернуть код выхода 2, если найдены проблемы уровня critical или high (для CI/CD).",
    )
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        return 0 if code == 0 else 1

    target: Path = args.target.resolve()
    if not args.target.is_absolute():
        target_display = args.target.as_posix()
    else:
        try:
            target_display = target.relative_to(Path.cwd().resolve()).as_posix()
        except ValueError:
            target_display = target.name
    if not target.exists():
        print(f"Ошибка: путь не существует: {target_display}", file=sys.stderr)
        return 1

    files = collect_target_files(target)
    if not files:
        print(f"Ошибка: в {target_display} не найдено поддерживаемых файлов для сканирования.", file=sys.stderr)
        return 1

    all_findings: list[Finding] = []
    base_dir = target if target.is_dir() else target.parent
    for fpath, category in files:
        try:
            rel_display = fpath.relative_to(base_dir).as_posix()
        except ValueError:
            rel_display = fpath.name
        all_findings.extend(
            scan_file(fpath, category, rel_display, llm_audit=args.llm_audit)
        )

    outputs = write_reports(
        out_dir=args.out_dir,
        target_display=target_display,
        files_scanned=len(files),
        findings=all_findings,
        llm_audit=args.llm_audit,
    )

    crit_high = sum(1 for f in all_findings if f.severity in ("critical", "high"))
    print(
        f"Аудит завершён: файлов={len(files)}, находок={len(all_findings)} "
        f"(critical/high={crit_high}). Отчёты: {outputs['md']}"
    )

    if args.strict and crit_high > 0:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
