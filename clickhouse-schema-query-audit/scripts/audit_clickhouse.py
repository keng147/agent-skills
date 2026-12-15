#!/usr/bin/env python3
"""Deterministic ClickHouse DDL, system.query_log, and system.parts auditor."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from dataclasses import asdict, dataclass
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any

BYTES_PER_MIB = Decimal(1024 * 1024)
BYTES_PER_GIB = Decimal(1024 * 1024 * 1024)

READ_AMPLIFICATION_THRESHOLD = Decimal("10000")
READ_BYTES_THRESHOLD = 100 * 1024 * 1024  # 100 MiB
GROUP_BY_READ_BYTES_THRESHOLD = 1 * 1024 * 1024 * 1024  # 1 GiB
SELECT_STAR_READ_BYTES_THRESHOLD = 10 * 1024 * 1024  # 10 MiB
MEMORY_USAGE_THRESHOLD = 2 * 1024 * 1024 * 1024  # 2 GiB
TABLE_ACTIVE_PARTS_THRESHOLD = 300
PARTITION_ACTIVE_PARTS_THRESHOLD = 50

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

HIGH_CARDINALITY_COLS = {
    "uuid",
    "id",
    "event_time",
    "timestamp",
    "created_at",
    "updated_at",
    "event_id",
    "request_id",
    "trace_id",
    "session_id",
}

LOW_CARDINALITY_FILTER_COLS = {
    "tenant_id",
    "status",
    "event_type",
    "country",
    "currency",
    "channel",
    "platform",
    "source",
    "env",
    "environment",
    "region",
    "service",
    "level",
}

DICT_STRING_COLS = {
    "status",
    "event_type",
    "country",
    "currency",
    "channel",
    "platform",
    "source",
}

DICT_STRING_SUFFIXES = (
    "_status",
    "_type",
    "_country",
    "_currency",
    "_channel",
    "_platform",
    "_source",
)

MONEY_COL_PATTERN = re.compile(
    r"(?:^|_)(?:amount|price|sum|cost|revenue|rub|salary|fee|tax|balance)(?:$|_)",
    re.IGNORECASE,
)

RAW_EVENT_TABLE_PATTERN = re.compile(
    r"(?:^|_)(?:event|events|log|logs|raw|audit|telemetry|clickstream|traces|metrics)(?:$|_)",
    re.IGNORECASE,
)

OVERGRANULAR_PARTITION_FUNC_RE = re.compile(
    r"\b(?:toDate|toStartOfHour|toYYYYMMDD|toYYYYMMDDhhmmss)\s*\(",
    re.IGNORECASE,
)

OVERGRANULAR_PARTITION_COL_RE = re.compile(
    r"\b(?:id|uuid|user_id|event_id|request_id|session_id|order_id|trace_id)\b",
    re.IGNORECASE,
)

FLOAT_TYPE_RE = re.compile(r"\bFloat(?:32|64)\b", re.IGNORECASE)
PLAIN_STRING_RE = re.compile(r"^\s*(?:Nullable\s*\(\s*)?String\s*\)?\s*$", re.IGNORECASE)
MERGETREE_ENGINE_RE = re.compile(r"MergeTree\b", re.IGNORECASE)

CLAUSE_BOUNDARY_RE = re.compile(
    r"\b(?:PARTITION\s+BY|PRIMARY\s+KEY|ORDER\s+BY|SAMPLE\s+BY|TTL|SETTINGS|COMMENT|EMPTY|AS\s*\(?\s*(?:SELECT|WITH))\b",
    re.IGNORECASE,
)

_IDENT_PART = r"(?:`[^`]+`|\"[^\"]+\"|[A-Za-z_][A-Za-z0-9_]*)"
TABLE_IDENT_RE = rf"{_IDENT_PART}(?:\s*\.\s*{_IDENT_PART})?"
EMPTY_TUPLE_RE = re.compile(r"^(?:tuple\s*)?\(\s*\)$", re.IGNORECASE)

INPUT_ENCODINGS = ("utf-8-sig", "utf-8", "cp1251")


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    source: str
    object_name: str
    metric: str
    message: str
    recommendation: str


def quantize_dec(value: Decimal, pattern: str) -> Decimal:
    return value.quantize(Decimal(pattern), rounding=ROUND_HALF_UP)


def to_decimal(value: Any, default: Decimal = Decimal("0")) -> Decimal:
    if value is None or value == "":
        return default
    if isinstance(value, Decimal):
        return value
    try:
        return Decimal(str(value).strip())
    except (InvalidOperation, ValueError):
        return default


def to_int(value: Any, default: int = 0) -> int:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    try:
        return int(Decimal(str(value).strip()))
    except (InvalidOperation, ValueError):
        return default


def sanitize_csv_cell(value: Any) -> str:
    """Prevent CSV Formula Injection (DDE / Excel / LibreOffice formulas)."""
    text = "" if value is None else str(value)
    if not text:
        return ""
    stripped = text.lstrip(" \t\r\n")
    if text[0] in ("=", "+", "-", "@", "\t", "\r") or (
        stripped and stripped[0] in ("=", "+", "-", "@")
    ):
        return "'" + text
    return text


def read_text_auto(path: Path) -> str:
    """Read text file auto-detecting utf-8-sig, utf-8, and cp1251."""
    raw = path.read_bytes()
    for enc in INPUT_ENCODINGS:
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def strip_sql_comments(sql: str) -> str:
    """Remove --, #, and /* ... */ comments while preserving quoted strings (including doubled quotes)."""
    out: list[str] = []
    i = 0
    n = len(sql)
    in_quote: str | None = None
    while i < n:
        ch = sql[i]
        if in_quote:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(sql[i + 1])
                i += 2
                continue
            if ch == in_quote:
                if i + 1 < n and sql[i + 1] == in_quote:
                    out.append(sql[i + 1])
                    i += 2
                    continue
                in_quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "#" or (ch == "-" and i + 1 < n and sql[i + 1] == "-"):
            i += 1 if ch == "#" else 2
            while i < n and sql[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            i += 2
            while i + 1 < n and not (sql[i] == "*" and sql[i + 1] == "/"):
                i += 1
            i += 2
            out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def split_sql_statements(sql: str) -> list[str]:
    """Split SQL text into individual statements by semicolon outside quotes."""
    cleaned = strip_sql_comments(sql)
    stmts: list[str] = []
    buf: list[str] = []
    in_quote: str | None = None
    i = 0
    n = len(cleaned)
    while i < n:
        ch = cleaned[i]
        if in_quote:
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(cleaned[i + 1])
                i += 2
                continue
            if ch == in_quote:
                if i + 1 < n and cleaned[i + 1] == in_quote:
                    buf.append(cleaned[i + 1])
                    i += 2
                    continue
                in_quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == ";":
            stmt = "".join(buf).strip()
            if stmt:
                stmts.append(stmt)
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        stmts.append(tail)
    return stmts


def find_matching_paren(text: str, open_idx: int) -> int:
    depth = 0
    in_quote: str | None = None
    i = open_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if in_quote:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                if i + 1 < n and text[i + 1] == in_quote:
                    i += 2
                    continue
                in_quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
            i += 1
            continue
        if ch == "#" or (ch == "-" and i + 1 < n and text[i + 1] == "-"):
            i += 1 if ch == "#" else 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def split_top_level_commas(text: str) -> list[str]:
    items: list[str] = []
    buf: list[str] = []
    depth = 0
    in_quote: str | None = None
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_quote:
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == in_quote:
                if i + 1 < n and text[i + 1] == in_quote:
                    buf.append(text[i + 1])
                    i += 2
                    continue
                in_quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "#" or (ch == "-" and i + 1 < n and text[i + 1] == "-"):
            i += 1 if ch == "#" else 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            item = "".join(buf).strip()
            if item:
                items.append(item)
            buf = []
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _find_top_level_pattern(text: str, pattern: re.Pattern[str], start: int = 0) -> re.Match[str] | None:
    """Find first match of pattern at top level (outside quotes, parens, and #/-- comments)."""
    depth = 0
    in_quote: str | None = None
    i = start
    n = len(text)
    while i < n:
        ch = text[i]
        if in_quote:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                if i + 1 < n and text[i + 1] == in_quote:
                    i += 2
                    continue
                in_quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
            i += 1
            continue
        if ch == "#" or (ch == "-" and i + 1 < n and text[i + 1] == "-"):
            i += 1 if ch == "#" else 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "(":
            depth += 1
            i += 1
            continue
        if ch == ")":
            depth = max(0, depth - 1)
            i += 1
            continue
        if depth == 0:
            if i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_"):
                m = pattern.match(text, i)
                if m:
                    return m
        i += 1
    return None


def extract_clause(tail: str, keyword_pattern: str) -> str | None:
    """Extract expression following a ClickHouse table clause up to the next clause (quote/paren aware)."""
    kw_re = re.compile(keyword_pattern, re.IGNORECASE)
    m = _find_top_level_pattern(tail, kw_re)
    if not m:
        return None
    rest = tail[m.end() :].strip()
    # Find earliest top-level clause boundary outside parentheses/quotes
    depth = 0
    in_quote: str | None = None
    i = 0
    n = len(rest)
    while i < n:
        ch = rest[i]
        if in_quote:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                if i + 1 < n and rest[i + 1] == in_quote:
                    i += 2
                    continue
                in_quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
            i += 1
            continue
        if ch == "#" or (ch == "-" and i + 1 < n and rest[i + 1] == "-"):
            i += 1 if ch == "#" else 2
            while i < n and rest[i] != "\n":
                i += 1
            continue
        if ch == "(":
            depth += 1
            i += 1
            continue
        if ch == ")":
            depth = max(0, depth - 1)
            i += 1
            continue
        if depth == 0:
            if i == 0 or not (rest[i - 1].isalnum() or rest[i - 1] == "_"):
                bm = CLAUSE_BOUNDARY_RE.match(rest, i)
                if bm:
                    return rest[:i].strip()
        i += 1
    return rest.strip()


def clean_ident(name: str) -> str:
    raw = name.strip()
    if "." in raw:
        parts = re.findall(r"`([^`]+)`|\"([^\"]+)\"|([^.\s]+)", raw)
        cleaned_parts = [next(g for g in p if g).strip() for p in parts if any(p)]
        if cleaned_parts:
            return ".".join(cleaned_parts)
    return raw.strip("`\"'")


def parse_columns(columns_body: str) -> dict[str, tuple[str, str]]:
    """Return mapping lower_col_name -> (original_name, type_expr)."""
    result: dict[str, tuple[str, str]] = {}
    for raw_item in split_top_level_commas(columns_body):
        item = raw_item.strip()
        if not item:
            continue
        upper_head = item.upper()
        if any(
            upper_head.startswith(prefix)
            for prefix in ("INDEX ", "PROJECTION ", "CONSTRAINT ", "PRIMARY KEY", "ORDER BY")
        ):
            continue
        # Extract first identifier (backticked or plain)
        m = re.match(r"^(`[^`]+`|\"[^\"]+\"|[A-Za-z_][A-Za-z0-9_]*)\s+(.+)$", item, re.DOTALL)
        if not m:
            continue
        col_name = clean_ident(m.group(1))
        rest = m.group(2).strip()
        # Extract type up to DEFAULT/MATERIALIZED/ALIAS/EPHEMERAL/CODEC/TTL/COMMENT outside parens
        depth = 0
        in_quote: str | None = None
        end_idx = len(rest)
        col_mod_re = re.compile(
            r"\b(?:DEFAULT|MATERIALIZED|ALIAS|EPHEMERAL|CODEC|TTL|COMMENT)\b",
            re.IGNORECASE,
        )
        i = 0
        while i < len(rest):
            ch = rest[i]
            if in_quote:
                if ch == "\\" and i + 1 < len(rest):
                    i += 2
                    continue
                if ch == in_quote:
                    if i + 1 < len(rest) and rest[i + 1] == in_quote:
                        i += 2
                        continue
                    in_quote = None
                i += 1
                continue
            if ch in ("'", '"', "`"):
                in_quote = ch
                i += 1
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth = max(0, depth - 1)
            elif depth == 0:
                mm = col_mod_re.match(rest[i:])
                if mm and (i == 0 or not rest[i - 1].isalnum()):
                    end_idx = i
                    break
            i += 1
        col_type = rest[:end_idx].strip()
        if re.search(r"\s+NOT\s+NULL\s*$", col_type, re.IGNORECASE):
            col_type = re.sub(r"\s+NOT\s+NULL\s*$", "", col_type, flags=re.IGNORECASE).strip()
        elif re.search(r"\s+NULL\s*$", col_type, re.IGNORECASE):
            base_type = re.sub(r"\s+NULL\s*$", "", col_type, flags=re.IGNORECASE).strip()
            if not base_type.lower().startswith("nullable("):
                col_type = f"Nullable({base_type})"
            else:
                col_type = base_type
        result[col_name.lower()] = (col_name, col_type)
    return result


def parse_order_by_items(order_expr: str) -> list[str]:
    expr = order_expr.strip()
    if EMPTY_TUPLE_RE.match(expr):
        return []
    if expr.startswith("(") and find_matching_paren(expr, 0) == len(expr) - 1:
        expr = expr[1:-1].strip()
    return [item.strip() for item in split_top_level_commas(expr) if item.strip()]


def audit_ddl_text(sql: str, source_name: str) -> tuple[list[Finding], dict[str, int]]:
    findings: list[Finding] = []
    stats = {"statements": 0, "tables_checked": 0, "mutations_found": 0}

    for stmt in split_sql_statements(sql):
        stats["statements"] += 1

        # CH001: Heavy OLTP mutations (ALTER TABLE [IF EXISTS] [db.]tbl [ON CLUSTER '...'] ... UPDATE / DELETE, including parenthesized multi-mutation)
        alter_match = re.match(
            rf"^\s*ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?({TABLE_IDENT_RE})(?:\s+ON\s+CLUSTER\s+(?:'[^']*'|\"[^\"]*\"|`[^`]*`|[^\s,(]+))?\s+(.*)$",
            stmt,
            re.IGNORECASE | re.DOTALL,
        )
        if alter_match:
            table_name = clean_ident(alter_match.group(1))
            actions_raw = alter_match.group(2).strip()
            if actions_raw.startswith("("):
                close_p = find_matching_paren(actions_raw, 0)
                if close_p != -1:
                    actions_raw = actions_raw[1:close_p].strip()
            actions = split_top_level_commas(actions_raw)
            mut_ops: list[str] = []
            for action in actions:
                op_m = re.match(r"^\s*(UPDATE|DELETE)\b", action, re.IGNORECASE)
                if op_m:
                    mut_ops.append(op_m.group(1).upper())
            if mut_ops:
                for op in mut_ops:
                    stats["mutations_found"] += 1
                    findings.append(
                        Finding(
                            rule_id="CH001",
                            severity="critical",
                            category="ddl",
                            source=source_name,
                            object_name=table_name,
                            metric=f"ALTER TABLE {op}",
                            message=f"Обнаружена тяжёлая OLTP-мутация ALTER TABLE {table_name} {op}, перезаписывающая целые парты на диске.",
                            recommendation="Замените частые UPDATE/DELETE на append-only схему с ReplacingMergeTree/CollapsingMergeTree, Lightweight DELETE только для редких кейсов или удаление данных через ALTER TABLE ... DROP PARTITION.",
                        )
                    )
                continue

        # CREATE TABLE analysis (supports both column-list DDL and CTAS `CREATE TABLE ... ENGINE = ... AS SELECT`)
        create_match = re.match(
            rf"^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:TEMPORARY\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?({TABLE_IDENT_RE})",
            stmt,
            re.IGNORECASE,
        )
        if not create_match:
            continue

        table_name = clean_ident(create_match.group(1))
        after_name = stmt[create_match.end() :]
        # Strip optional ON CLUSTER <cluster>
        cluster_m = re.match(
            r"^\s+ON\s+CLUSTER\s+(?:'[^']*'|\"[^\"]*\"|`[^`]*`|[^\s(]+)",
            after_name,
            re.IGNORECASE,
        )
        header_offset = create_match.end() + (cluster_m.end() if cluster_m else 0)

        engine_top_m = _find_top_level_pattern(
            stmt,
            re.compile(r"ENGINE\s*=\s*([A-Za-z_][A-Za-z0-9_]*)", re.IGNORECASE),
            start=header_offset,
        )
        if not engine_top_m:
            continue

        # Check if there is a column list `(...)` before `ENGINE =`
        open_idx = stmt.find("(", header_offset, engine_top_m.start())
        if open_idx != -1:
            close_idx = find_matching_paren(stmt, open_idx)
            if close_idx == -1 or close_idx > engine_top_m.start():
                continue
            columns_body = stmt[open_idx + 1 : close_idx]
            tail = stmt[close_idx + 1 :].strip()
        else:
            # CTAS without explicit column list: CREATE TABLE t ENGINE = MergeTree() ORDER BY ... AS SELECT ...
            columns_body = ""
            tail = stmt[engine_top_m.start() :].strip()

        engine_name = engine_top_m.group(1)
        if not MERGETREE_ENGINE_RE.search(engine_name):
            continue

        # Trim CTAS query tail (`[EMPTY] AS [(] SELECT/WITH`) so clauses inside SELECT don't leak into table DDL
        ctas_m = _find_top_level_pattern(
            tail,
            re.compile(r"(?:EMPTY\s+)?AS\s*\(?\s*(?:SELECT|WITH)\b", re.IGNORECASE),
        )
        ddl_tail = tail[: ctas_m.start()].strip() if ctas_m else tail

        stats["tables_checked"] += 1
        columns = parse_columns(columns_body) if columns_body else {}

        order_by_expr = extract_clause(ddl_tail, r"ORDER\s+BY\b")
        primary_key_expr = extract_clause(ddl_tail, r"PRIMARY\s+KEY\b")
        partition_by_expr = extract_clause(ddl_tail, r"PARTITION\s+BY\b")
        ttl_expr = extract_clause(ddl_tail, r"TTL\b")

        # CH001: MergeTree missing ORDER BY / PRIMARY KEY or using empty tuple `ORDER BY tuple()` / `ORDER BY ()` / `PRIMARY KEY ()`
        is_empty_tuple_order = bool(
            order_by_expr is not None and EMPTY_TUPLE_RE.match(order_by_expr.strip())
        )
        is_empty_tuple_pk = bool(
            primary_key_expr is not None and EMPTY_TUPLE_RE.match(primary_key_expr.strip())
        )
        has_valid_pk = primary_key_expr is not None and not is_empty_tuple_pk
        if (order_by_expr is None or is_empty_tuple_order) and not has_valid_pk:
            if is_empty_tuple_order:
                ch001_msg = f"Таблица {table_name} ({engine_name}) использует пустой ключ сортировки ORDER BY {order_by_expr.strip()} без валидного PRIMARY KEY."
                ch001_metric = f"ENGINE={engine_name}; ORDER BY {order_by_expr.strip()}"
            elif is_empty_tuple_pk:
                ch001_msg = f"Таблица {table_name} ({engine_name}) использует пустой PRIMARY KEY {primary_key_expr.strip()} без ORDER BY."
                ch001_metric = f"ENGINE={engine_name}; PRIMARY KEY {primary_key_expr.strip()}"
            else:
                ch001_msg = f"Таблица {table_name} ({engine_name}) не содержит обязательной секции ORDER BY или PRIMARY KEY."
                ch001_metric = f"ENGINE={engine_name}"
            findings.append(
                Finding(
                    rule_id="CH001",
                    severity="critical",
                    category="ddl",
                    source=source_name,
                    object_name=table_name,
                    metric=ch001_metric,
                    message=ch001_msg,
                    recommendation="Явно укажите ORDER BY (низкокардинальные ключи фильтрации первыми, затем временная метка) для корректного индекса и сортировки партов.",
                )
            )

        # CH002: Over-granular PARTITION BY
        if partition_by_expr:
            bad_func = OVERGRANULAR_PARTITION_FUNC_RE.search(partition_by_expr)
            bad_col = OVERGRANULAR_PARTITION_COL_RE.search(partition_by_expr)
            if bad_func or bad_col:
                findings.append(
                    Finding(
                        rule_id="CH002",
                        severity="high",
                        category="ddl",
                        source=source_name,
                        object_name=table_name,
                        metric=f"PARTITION BY {partition_by_expr}",
                        message=f"Избыточно гранулярное партиционирование PARTITION BY {partition_by_expr} в таблице {table_name} ведёт к ошибке TOO_MANY_PARTS.",
                        recommendation="Используйте помесячное партиционирование toYYYYMM(event_time) или toStartOfMonth(event_time) вместо подневного/почасового или по высококардинальному ID.",
                    )
                )

        # CH003: ORDER BY & column type anti-patterns
        if order_by_expr is not None:
            order_items = parse_order_by_items(order_by_expr)
            nullable_in_order: list[str] = []
            high_card_positions: list[tuple[int, str]] = []
            low_card_positions: list[tuple[int, str]] = []

            for idx, raw_item in enumerate(order_items):
                # Strip ASC/DESC
                item_clean = re.sub(r"\s+(?:ASC|DESC)\s*$", "", raw_item, flags=re.IGNORECASE).strip()
                # Check referenced identifiers for Nullable
                referenced_idents = re.findall(r"`([^`]+)`|([A-Za-z_][A-Za-z0-9_]*)", item_clean)
                for g1, g2 in referenced_idents:
                    ident = (g1 or g2).lower()
                    if ident in columns:
                        orig_name, col_type = columns[ident]
                        if "nullable(" in col_type.lower() and orig_name not in nullable_in_order:
                            nullable_in_order.append(orig_name)

                # Bare column check for high-card before low-card
                if re.fullmatch(r"`[^`]+`|\"[^\"]+\"|[A-Za-z_][A-Za-z0-9_]*", item_clean):
                    col_key = clean_ident(item_clean).lower()
                    col_info = columns.get(col_key)
                    col_type_low = col_info[1].lower() if col_info else ""
                    orig_col = col_info[0] if col_info else clean_ident(item_clean)

                    is_high = (
                        col_key in HIGH_CARDINALITY_COLS
                        or col_key.endswith("_uuid")
                        or col_type_low == "uuid"
                    )
                    is_low = (
                        col_key in LOW_CARDINALITY_FILTER_COLS
                        or col_type_low.startswith("lowcardinality(")
                    )
                    if is_high and not is_low:
                        high_card_positions.append((idx, orig_col))
                    elif is_low:
                        low_card_positions.append((idx, orig_col))

            if nullable_in_order:
                findings.append(
                    Finding(
                        rule_id="CH003",
                        severity="high",
                        category="ddl",
                        source=source_name,
                        object_name=table_name,
                        metric=f"Nullable in ORDER BY: {', '.join(nullable_in_order)}",
                        message=f"Колонка с типом Nullable ({', '.join(nullable_in_order)}) используется в ORDER BY таблицы {table_name}.",
                        recommendation="Уберите Nullable из ключевых колонок ORDER BY (используйте DEFAULT '' / 0) либо избегайте allow_nullable_key из-за деградации индекса.",
                    )
                )

            misplaced_pairs: list[str] = []
            for h_idx, h_col in high_card_positions:
                for l_idx, l_col in low_card_positions:
                    if h_idx < l_idx:
                        misplaced_pairs.append(f"{h_col} перед {l_col}")
            if misplaced_pairs:
                findings.append(
                    Finding(
                        rule_id="CH003",
                        severity="high",
                        category="ddl",
                        source=source_name,
                        object_name=table_name,
                        metric=f"ORDER BY ({', '.join(order_items)})",
                        message=f"Неоптимальный порядок колонок в ORDER BY таблицы {table_name}: высококардинальная колонка стоит раньше низкокардинальной ({'; '.join(misplaced_pairs)}).",
                        recommendation="Переместите низкокардинальные колонки фильтрации (tenant_id, status, event_type, country) в начало ORDER BY перед event_time/timestamp/uuid/id.",
                    )
                )

        # CH003: Float32/Float64 for money columns
        for col_key, (orig_name, col_type) in columns.items():
            if MONEY_COL_PATTERN.search(col_key) and FLOAT_TYPE_RE.search(col_type):
                findings.append(
                    Finding(
                        rule_id="CH003",
                        severity="high",
                        category="ddl",
                        source=source_name,
                        object_name=f"{table_name}.{orig_name}",
                        metric=col_type,
                        message=f"Денежная колонка {table_name}.{orig_name} использует тип с плавающей точкой {col_type}.",
                        recommendation="Замените Float32/Float64 на фиксированный тип Decimal(18, 2) или Decimal64(2) для точных финансовых расчётов.",
                    )
                )

        # CH004: Missing LowCardinality(String) on dictionary/enum columns
        for col_key, (orig_name, col_type) in columns.items():
            is_dict_col = col_key in DICT_STRING_COLS or any(
                col_key.endswith(sfx) for sfx in DICT_STRING_SUFFIXES
            )
            if is_dict_col and PLAIN_STRING_RE.match(col_type):
                findings.append(
                    Finding(
                        rule_id="CH004",
                        severity="medium",
                        category="ddl",
                        source=source_name,
                        object_name=f"{table_name}.{orig_name}",
                        metric=col_type,
                        message=f"Словарная строковая колонка {table_name}.{orig_name} имеет тип {col_type} без LowCardinality.",
                        recommendation="Измените тип на LowCardinality(String) для ускорения фильтрации, GROUP BY и снижения расхода диска/RAM.",
                    )
                )

        # CH004: Missing TTL on raw event/log tables
        short_table_name = table_name.split(".")[-1].lower()
        if RAW_EVENT_TABLE_PATTERN.search(short_table_name) and ttl_expr is None:
            findings.append(
                Finding(
                    rule_id="CH004",
                    severity="medium",
                    category="ddl",
                    source=source_name,
                    object_name=table_name,
                    metric="TTL missing",
                    message=f"Таблица сырых событий/логов {table_name} не имеет политики TTL.",
                    recommendation="Добавьте TTL (например, TTL event_time + INTERVAL 90 DAY DELETE) для автоматической ротации данных и контроля размера диска.",
                )
            )

    return findings, stats


def audit_ddl_path(path: Path) -> tuple[list[Finding], dict[str, int]]:
    if not path.exists():
        raise FileNotFoundError(f"DDL path not found: {path}")
    sql_files: list[Path]
    if path.is_dir():
        sql_files = sorted(p for p in path.rglob("*.sql") if p.is_file())
        if not sql_files:
            raise ValueError(f"No .sql files found in directory: {path}")
    else:
        sql_files = [path]

    all_findings: list[Finding] = []
    totals = {"files": len(sql_files), "statements": 0, "tables_checked": 0, "mutations_found": 0}
    for sql_file in sql_files:
        text = read_text_auto(sql_file)
        f_list, st = audit_ddl_text(text, sql_file.name)
        all_findings.extend(f_list)
        totals["statements"] += st["statements"]
        totals["tables_checked"] += st["tables_checked"]
        totals["mutations_found"] += st["mutations_found"]
    return all_findings, totals


def detect_delimiter(raw_text: str, suffix: str) -> str:
    """Auto-detect delimiter among tab, semicolon, and comma."""
    first_line = next((ln for ln in raw_text.splitlines() if ln.strip()), "")
    counts = {
        "\t": first_line.count("\t"),
        ";": first_line.count(";"),
        ",": first_line.count(","),
    }
    best_delim, best_count = max(counts.items(), key=lambda kv: kv[1])
    if best_count > 0:
        return best_delim
    return "\t" if suffix == ".tsv" else ","


def load_tabular_records(path: Path) -> list[dict[str, Any]]:
    """Load records from .jsonl (JSONEachRow), .tsv, or .csv (auto-detecting encoding and delimiter)."""
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Input file not found: {path}")
    suffix = path.suffix.lower()
    raw_text = read_text_auto(path)
    if not raw_text.strip():
        return []

    is_jsonl = suffix in (".jsonl", ".ndjson", ".json")
    if not is_jsonl and suffix not in (".csv", ".tsv"):
        first_line = next((ln.strip() for ln in raw_text.splitlines() if ln.strip()), "")
        is_jsonl = first_line.startswith("{")

    if is_jsonl:
        records: list[dict[str, Any]] = []
        for idx, line in enumerate(raw_text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on line {idx} of {path.name}: {exc}") from exc
            if not isinstance(obj, dict):
                raise ValueError(f"Expected JSON object on line {idx} of {path.name}")
            records.append(obj)
        return records

    delimiter = detect_delimiter(raw_text, suffix)
    reader = csv.DictReader(raw_text.splitlines(), delimiter=delimiter)
    if not reader.fieldnames:
        return []
    return [dict(row) for row in reader if any(v is not None and str(v).strip() for v in row.values())]


def _strip_single_quoted_literals(sql: str) -> str:
    """Replace single-quoted SQL string literals with empty quotes so '*' or keywords inside strings are ignored."""
    out: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'":
            out.append("''")
            i += 1
            while i < n:
                if sql[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def has_unbounded_select_star(query: str) -> bool:
    cleaned = _strip_single_quoted_literals(strip_sql_comments(query))
    if not re.search(
        r"\bSELECT\s+(?:DISTINCT\s+)?(?:(?:[`\"\w]+\.)*\*)(?!\s*\))",
        cleaned,
        re.IGNORECASE,
    ):
        return False
    has_guard = bool(re.search(r"\b(?:WHERE|PREWHERE|LIMIT)\b", cleaned, re.IGNORECASE))
    return not has_guard


def has_group_by(query: str) -> bool:
    cleaned = strip_sql_comments(query)
    return bool(re.search(r"\bGROUP\s+BY\b", cleaned, re.IGNORECASE))


def audit_query_log(path: Path) -> tuple[list[Finding], list[dict[str, Any]], dict[str, Any]]:
    records = load_tabular_records(path)
    groups: dict[str, dict[str, Any]] = {}
    processed_rows = 0

    for row in records:
        row_type = str(row.get("type", "")).strip()
        if row_type and row_type not in ("QueryFinish", "2"):
            continue
        processed_rows += 1

        query_text = str(row.get("query", "")).strip()
        q_hash = str(row.get("normalized_query_hash", "")).strip()
        if not q_hash:
            norm = re.sub(r"\s+", " ", query_text).strip().lower()
            q_hash = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]

        read_rows = to_int(row.get("read_rows"), 0)
        result_rows = to_int(row.get("result_rows"), 0)
        read_bytes = to_int(row.get("read_bytes"), 0)
        memory_usage = to_int(row.get("memory_usage"), 0)
        duration_ms = to_decimal(row.get("query_duration_ms"), Decimal("0"))

        grp = groups.get(q_hash)
        if grp is None:
            grp = {
                "normalized_query_hash": q_hash,
                "sample_query": query_text,
                "executions": 0,
                "total_read_rows": 0,
                "total_result_rows": 0,
                "total_read_bytes": 0,
                "max_read_bytes": 0,
                "max_memory_usage": 0,
                "total_duration_ms": Decimal("0"),
                "has_unbounded_select_star": False,
                "is_group_by": False,
            }
            groups[q_hash] = grp

        grp["executions"] += 1
        grp["total_read_rows"] += read_rows
        grp["total_result_rows"] += result_rows
        grp["total_read_bytes"] += read_bytes
        if read_bytes > grp["max_read_bytes"]:
            grp["max_read_bytes"] = read_bytes
        if memory_usage > grp["max_memory_usage"]:
            grp["max_memory_usage"] = memory_usage
        grp["total_duration_ms"] += duration_ms
        if not grp["sample_query"] and query_text:
            grp["sample_query"] = query_text
        if has_unbounded_select_star(query_text):
            grp["has_unbounded_select_star"] = True
        if has_group_by(query_text):
            grp["is_group_by"] = True

    findings: list[Finding] = []
    group_summaries: list[dict[str, Any]] = []

    for q_hash, grp in sorted(groups.items(), key=lambda kv: (-kv[1]["total_read_bytes"], kv[0])):
        denom = max(grp["total_result_rows"], 1)
        read_amp = quantize_dec(Decimal(grp["total_read_rows"]) / Decimal(denom), "0.01")
        max_read_gb = quantize_dec(Decimal(grp["max_read_bytes"]) / BYTES_PER_GIB, "0.001")
        total_read_gb = quantize_dec(Decimal(grp["total_read_bytes"]) / BYTES_PER_GIB, "0.001")
        max_mem_gb = quantize_dec(Decimal(grp["max_memory_usage"]) / BYTES_PER_GIB, "0.001")
        avg_dur_s = quantize_dec(
            grp["total_duration_ms"] / Decimal(max(grp["executions"], 1)) / Decimal("1000"),
            "0.001",
        )

        summary_item = {
            "normalized_query_hash": q_hash,
            "executions": grp["executions"],
            "total_read_rows": grp["total_read_rows"],
            "total_result_rows": grp["total_result_rows"],
            "read_amplification": str(read_amp),
            "max_read_bytes": grp["max_read_bytes"],
            "max_read_gb": str(max_read_gb),
            "total_read_gb": str(total_read_gb),
            "max_memory_usage": grp["max_memory_usage"],
            "max_memory_gb": str(max_mem_gb),
            "avg_duration_s": str(avg_dur_s),
            "sample_query": grp["sample_query"][:240],
        }
        group_summaries.append(summary_item)

        reasons: list[str] = []
        amp_bytes_threshold = (
            GROUP_BY_READ_BYTES_THRESHOLD if grp["is_group_by"] else READ_BYTES_THRESHOLD
        )
        if read_amp > READ_AMPLIFICATION_THRESHOLD and grp["max_read_bytes"] >= amp_bytes_threshold:
            reasons.append(
                f"read_amplification={read_amp}x (>10000x) при max_read_bytes={max_read_gb} GiB"
            )
        if grp["has_unbounded_select_star"] and grp["max_read_bytes"] >= SELECT_STAR_READ_BYTES_THRESHOLD:
            reasons.append("SELECT * без WHERE/PREWHERE/LIMIT")
        if grp["max_memory_usage"] >= MEMORY_USAGE_THRESHOLD:
            reasons.append(f"memory_usage={max_mem_gb} GiB (>= 2.000 GiB)")

        if reasons:
            findings.append(
                Finding(
                    rule_id="CH005",
                    severity="critical",
                    category="query_log",
                    source=path.name,
                    object_name=f"hash:{q_hash}",
                    metric=f"amp={read_amp}x; read={max_read_gb}GiB; mem={max_mem_gb}GiB; dur={avg_dur_s}s",
                    message=(
                        f"Тяжёлый запрос (hash={q_hash}, запусков={grp['executions']}): "
                        + "; ".join(reasons)
                        + "."
                    ),
                    recommendation="Ограничьте список колонок (уберите SELECT *), добавьте фильтр по префиксу ORDER BY / PREWHERE, рассмотрите материализованное представление или projection.",
                )
            )

    stats = {
        "rows_processed": processed_rows,
        "unique_query_hashes": len(groups),
    }
    return findings, group_summaries, stats


def is_truthy_active(value: Any) -> bool:
    if value is None or value == "":
        return True
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "y")


def audit_parts(path: Path) -> tuple[list[Finding], list[dict[str, Any]], dict[str, Any]]:
    records = load_tabular_records(path)
    table_counts: dict[tuple[str, str], dict[str, int]] = {}
    partition_counts: dict[tuple[str, str, str], dict[str, int]] = {}
    active_rows = 0

    for row in records:
        if not is_truthy_active(row.get("active")):
            continue
        db = str(row.get("database", "default") or "default").strip()
        table = str(row.get("table", "")).strip()
        if not table:
            continue
        partition = str(row.get("partition") or row.get("partition_id") or "all").strip()
        part_inc = 1
        if "active_parts" in row and str(row.get("active_parts", "")).strip() != "":
            part_inc = to_int(row.get("active_parts"), 1)
        elif "parts_count" in row and str(row.get("parts_count", "")).strip() != "":
            part_inc = to_int(row.get("parts_count"), 1)

        rows_val = to_int(row.get("rows"), 0)
        bytes_val = to_int(row.get("bytes_on_disk"), 0)
        active_rows += part_inc

        tkey = (db, table)
        tstat = table_counts.setdefault(tkey, {"active_parts": 0, "rows": 0, "bytes_on_disk": 0})
        tstat["active_parts"] += part_inc
        tstat["rows"] += rows_val
        tstat["bytes_on_disk"] += bytes_val

        pkey = (db, table, partition)
        pstat = partition_counts.setdefault(pkey, {"active_parts": 0, "rows": 0, "bytes_on_disk": 0})
        pstat["active_parts"] += part_inc
        pstat["rows"] += rows_val
        pstat["bytes_on_disk"] += bytes_val

    findings: list[Finding] = []
    table_summaries: list[dict[str, Any]] = []

    for (db, table), tstat in sorted(table_counts.items()):
        size_gb = quantize_dec(Decimal(tstat["bytes_on_disk"]) / BYTES_PER_GIB, "0.001")
        max_part_in_partition = max(
            (
                pstat["active_parts"]
                for (pdb, ptbl, _), pstat in partition_counts.items()
                if pdb == db and ptbl == table
            ),
            default=0,
        )
        table_summaries.append(
            {
                "database": db,
                "table": table,
                "active_parts": tstat["active_parts"],
                "max_partition_active_parts": max_part_in_partition,
                "rows": tstat["rows"],
                "size_gb": str(size_gb),
            }
        )
        if tstat["active_parts"] > TABLE_ACTIVE_PARTS_THRESHOLD:
            findings.append(
                Finding(
                    rule_id="CH006",
                    severity="high",
                    category="parts",
                    source=path.name,
                    object_name=f"{db}.{table}",
                    metric=f"active_parts={tstat['active_parts']} (>300); size={size_gb}GiB",
                    message=f"Таблица {db}.{table} накопила {tstat['active_parts']} активных партов (порог > 300), высок риск TOO_MANY_PARTS.",
                    recommendation="Укрупните батчи вставки (рекомендуется >= 10k-100k строк за INSERT или async_insert), укрупните PARTITION BY до помесячного и проверьте нагрузку background_pool_size.",
                )
            )

    for (db, table, partition), pstat in sorted(partition_counts.items()):
        if pstat["active_parts"] > PARTITION_ACTIVE_PARTS_THRESHOLD:
            size_gb = quantize_dec(Decimal(pstat["bytes_on_disk"]) / BYTES_PER_GIB, "0.001")
            findings.append(
                Finding(
                    rule_id="CH006",
                    severity="high",
                    category="parts",
                    source=path.name,
                    object_name=f"{db}.{table}[{partition}]",
                    metric=f"partition_active_parts={pstat['active_parts']} (>50); size={size_gb}GiB",
                    message=f"Партиция {partition} таблицы {db}.{table} содержит {pstat['active_parts']} активных партов (порог > 50).",
                    recommendation="Проверьте частоту мелких INSERT в эту партицию, включите батчинг на клиенте или async_insert и убедитесь, что фоновые слияния успевают отрабатывать.",
                )
            )

    stats = {
        "total_active_parts": active_rows,
        "tables_analyzed": len(table_counts),
        "partitions_analyzed": len(partition_counts),
    }
    return findings, table_summaries, stats


def build_markdown_report(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines: list[str] = [
        "# Отчёт аудита ClickHouse (DDL, query_log, system.parts)",
        "",
        "## Сводка",
        "",
        "| Показатель | Значение |",
        "| :--- | :--- |",
        f"| Всего замечаний | {summary['total_findings']} |",
        f"| Critical | {summary['by_severity']['critical']} |",
        f"| High | {summary['by_severity']['high']} |",
        f"| Medium | {summary['by_severity']['medium']} |",
        f"| Low | {summary['by_severity']['low']} |",
        "",
    ]

    findings = report["findings"]
    if not findings:
        lines.extend(
            [
                "## Замечания",
                "",
                "Нарушений по правилам CH001-CH006 не обнаружено.",
                "",
            ]
        )
    else:
        lines.extend(
            [
                "## Найденные проблемы",
                "",
                "| Правило | Уровень | Источник | Объект | Метрика | Описание | Рекомендация |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for item in findings:
            row = [
                item["rule_id"],
                item["severity"],
                item["source"],
                item["object_name"],
                item["metric"],
                item["message"],
                item["recommendation"],
            ]
            escaped = [str(c).replace("|", "\\|").replace("\n", " ") for c in row]
            lines.append("| " + " | ".join(escaped) + " |")
        lines.append("")

    if report.get("query_groups"):
        lines.extend(
            [
                "## Агрегация system.query_log по normalized_query_hash",
                "",
                "| Hash | Запусков | Read Amp | Max Read (GiB) | Max Mem (GiB) | Avg Dur (s) |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for grp in report["query_groups"]:
            lines.append(
                f"| {grp['normalized_query_hash']} | {grp['executions']} | {grp['read_amplification']}x | "
                f"{grp['max_read_gb']} | {grp['max_memory_gb']} | {grp['avg_duration_s']} |"
            )
        lines.append("")

    if report.get("part_stats"):
        lines.extend(
            [
                "## Сводка по system.parts",
                "",
                "| Таблица | Активных партов | Макс. партов в партиции | Строк | Размер (GiB) |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for pst in report["part_stats"]:
            lines.append(
                f"| {pst['database']}.{pst['table']} | {pst['active_parts']} | "
                f"{pst['max_partition_active_parts']} | {pst['rows']} | {pst['size_gb']} |"
            )
        lines.append("")

    return "\n".join(lines)


def write_outputs(out_dir: Path, report: dict[str, Any]) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / "clickhouse_audit.json"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    md_path = out_dir / "clickhouse_audit.md"
    md_path.write_text(build_markdown_report(report), encoding="utf-8")

    csv_path = out_dir / "clickhouse_audit.csv"
    fieldnames = [
        "rule_id",
        "severity",
        "category",
        "source",
        "object_name",
        "metric",
        "message",
        "recommendation",
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for item in report["findings"]:
            writer.writerow({k: sanitize_csv_cell(item.get(k, "")) for k in fieldnames})


def run_audit(
    *,
    ddl: Path | None = None,
    query_log: Path | None = None,
    parts: Path | None = None,
    out_dir: Path,
) -> dict[str, Any]:
    if ddl is None and query_log is None and parts is None:
        raise ValueError("At least one of --ddl, --query-log, or --parts must be provided.")

    all_findings: list[Finding] = []
    ddl_stats: dict[str, int] = {}
    query_groups: list[dict[str, Any]] = []
    query_stats: dict[str, Any] = {}
    part_stats: list[dict[str, Any]] = []
    parts_summary: dict[str, Any] = {}

    if ddl is not None:
        f_ddl, ddl_stats = audit_ddl_path(ddl)
        all_findings.extend(f_ddl)

    if query_log is not None:
        f_ql, query_groups, query_stats = audit_query_log(query_log)
        all_findings.extend(f_ql)

    if parts is not None:
        f_parts, part_stats, parts_summary = audit_parts(parts)
        all_findings.extend(f_parts)

    all_findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.rule_id, f.object_name))

    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    by_rule: dict[str, int] = {}
    for f in all_findings:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1

    report: dict[str, Any] = {
        "summary": {
            "total_findings": len(all_findings),
            "by_severity": by_severity,
            "by_rule": by_rule,
            "ddl_stats": ddl_stats,
            "query_log_stats": query_stats,
            "parts_stats": parts_summary,
        },
        "findings": [asdict(f) for f in all_findings],
        "query_groups": query_groups,
        "part_stats": part_stats,
    }
    write_outputs(out_dir, report)
    return report


class _CliArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: error: {message}\n")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = _CliArgumentParser(
        description="Deterministic ClickHouse DDL, system.query_log, and system.parts auditor."
    )
    parser.add_argument("--ddl", type=Path, default=None, help="Path to .sql file or directory with .sql migrations")
    parser.add_argument("--query-log", type=Path, default=None, help="Path to system.query_log export (.jsonl/.tsv/.csv)")
    parser.add_argument("--parts", type=Path, default=None, help="Path to system.parts export (.csv/.tsv/.jsonl)")
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("clickhouse_audit_output"),
        help="Output directory for JSON, Markdown, and CSV reports",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 2 if any critical or high severity findings are detected",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
        report = run_audit(
            ddl=args.ddl,
            query_log=args.query_log,
            parts=args.parts,
            out_dir=args.out_dir,
        )
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    sev = report["summary"]["by_severity"]
    if args.strict and (sev["critical"] > 0 or sev["high"] > 0):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
