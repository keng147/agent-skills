#!/usr/bin/env python3
"""Deterministic static auditor for Terraform (.tf, .tfvars, .terraformrc) and
`terraform show -json` plans targeting Yandex Cloud and Cloud.ru (SberCloud).

Python 3.10+, stdlib only.
Exit codes:
  0: analysis completed (no strict failure)
  1: invalid arguments, missing target, or no supported Terraform files found
  2: --strict enabled and critical/high findings detected
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

TOOL_NAME = "ru-cloud-terraform-audit"
TOOL_VERSION = "1.0.0"

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

DANGEROUS_PORTS = {22, 3389, 5432, 6432, 8123, 9000, 6379, 27017}

RU_MIRROR_HOSTS = {
    "terraform-mirror.yandexcloud.net",
    "mirror.yandexcloud.net",
    "terraform.cloud.ru",
    "terraform-mirror.cloud.ru",
    "mirror.cloud.ru",
    "evo-tf-provider-generic.ar.cloud.ru",
}

DB_DELETION_PROTECTION_TYPES = {
    "yandex_mdb_postgresql_cluster",
    "yandex_mdb_clickhouse_cluster",
    "yandex_mdb_mysql_cluster",
}

BILLABLE_YANDEX_TYPES = {
    "yandex_compute_instance",
    "yandex_compute_instance_group",
    "yandex_mdb_postgresql_cluster",
    "yandex_mdb_clickhouse_cluster",
    "yandex_mdb_mysql_cluster",
    "yandex_mdb_redis_cluster",
    "yandex_mdb_mongodb_cluster",
    "yandex_mdb_kafka_cluster",
    "yandex_kubernetes_cluster",
    "yandex_storage_bucket",
}

BILLABLE_CLOUDRU_TYPES = {
    "sbercloud_compute_instance",
    "sbercloud_rds_instance",
    "sbercloud_obs_bucket",
    "sbercloud_cce_cluster",
    "cloudru_compute_instance",
    "cloudru_obs_bucket",
    "cloudru_rds_instance",
}

PUBLIC_BUCKET_TYPES = {
    "yandex_storage_bucket",
    "sbercloud_obs_bucket",
    "cloudru_obs_bucket",
}

PUBLIC_ACLS = {"public-read", "public-read-write", "authenticated-read"}

SECRET_KEYS = {
    "token",
    "yc_token",
    "oauth_token",
    "iam_token",
    "cloud_token",
    "access_key",
    "secret_key",
    "private_key",
    "service_account_key",
    "sa_key",
    "ak",
    "sk",
}

IGNORED_DIRS = {".git", ".terraform", "__pycache__", ".pytest_cache", "node_modules", ".venv", "venv"}

TERRAFORMRC_NAMES = {".terraformrc", "terraform.rc"}

PEM_RE = re.compile(r"-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----", re.IGNORECASE)
YC_SECRET_TOKEN_RE = re.compile(r"\b(?:y0_[A-Za-z0-9_-]{10,}|t1\.[A-Za-z0-9._-]{15,}|YCAJ[A-Za-z0-9_-]{12,}|YC[MP][A-Za-z0-9_-]{16,})\b")


@dataclass
class Finding:
    rule_id: str
    severity: str
    provider: str
    file: str
    line: int
    resource: str
    message: str
    snippet: str
    recommendation: str


@dataclass
class HclBlock:
    kind: str
    labels: list[str]
    start_line: int
    end_line: int
    body: str
    body_start_line: int


def read_text_auto(path: Path) -> tuple[str, str]:
    """Read text file auto-detecting utf-8-sig, utf-8, or cp1251."""
    raw = path.read_bytes()
    for enc in ("utf-8-sig", "utf-8", "cp1251"):
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace"), "utf-8-replace"


def mask_secret_value(value: str) -> str:
    """Mask a secret value so no raw secret leaks into reports."""
    cleaned = value.strip().strip('"').strip("'")
    if not cleaned:
        return "***REDACTED***"
    if "BEGIN" in cleaned and "PRIVATE KEY" in cleaned:
        return "***REDACTED_PRIVATE_KEY***"
    if len(cleaned) < 12:
        return "***REDACTED***"
    return f"{cleaned[:3]}***REDACTED***{cleaned[-2:]}"


def mask_snippet(line: str, secret_values: list[str] | None = None) -> str:
    """Mask known secret values, PEM markers, and credential assignments in a snippet."""
    out = line.strip()
    if secret_values:
        for secret in sorted(set(secret_values), key=len, reverse=True):
            if secret and len(secret) >= 4:
                out = out.replace(secret, mask_secret_value(secret))
    if PEM_RE.search(out):
        out = PEM_RE.sub("***REDACTED_PRIVATE_KEY***", out)
    out = YC_SECRET_TOKEN_RE.sub(lambda m: mask_secret_value(m.group(0)), out)

    # Escape-aware masking for key = "...", "key" = "...", key: "...", "key": "..."
    def _repl_assign(match: re.Match[str]) -> str:
        prefix = match.group(1)
        val = match.group(2)
        if not val or val.startswith("${") or "***REDACTED***" in val:
            return match.group(0)
        return f'{prefix}"{mask_secret_value(val)}"'

    key_alt = "|".join(sorted(SECRET_KEYS))
    out = re.sub(
        rf'(?i)((?:\b(?:{key_alt})\b|"(?:{key_alt})")\s*[:=]\s*)"((?:\\.|[^"\\])+)"',
        _repl_assign,
        out,
    )
    if len(out) > 220:
        out = out[:217] + "..."
    return out


def sanitize_csv_cell(value: Any) -> str:
    """Protect CSV output against Excel/Calc formula injection."""
    text = str(value).replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    if not text:
        return ""
    if text[0] in ("=", "+", "-", "@", "\t", "\r") or text.lstrip()[:1] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def detect_provider_from_type(resource_type: str) -> str:
    if resource_type.startswith("yandex_"):
        return "yandex"
    if resource_type.startswith(("sbercloud_", "cloudru_")):
        return "cloudru"
    return "common"


def strip_hcl_comments(text: str) -> str:
    """Strip HCL comments (#, //, /* */) while preserving newlines, strings, and nested ${...} quotes."""
    out: list[str] = []
    i = 0
    n = len(text)
    # Stack entries: ["str"] or ["interp", brace_depth]
    stack: list[list[Any]] = []

    while i < n:
        ch = text[i]
        in_str = bool(stack and stack[-1][0] == "str")

        if in_str:
            if ch == "\\" and i + 1 < n:
                out.append(ch)
                out.append(text[i + 1])
                i += 2
                continue
            # Escaped interpolation $${
            if ch == "$" and i + 2 < n and text[i + 1] == "$" and text[i + 2] == "{":
                out.append("$${")
                i += 3
                continue
            # Start interpolation ${
            if ch == "$" and i + 1 < n and text[i + 1] == "{":
                out.append("${")
                stack.append(["interp", 1])
                i += 2
                continue
            out.append(ch)
            if ch == '"':
                stack.pop()
            i += 1
            continue

        if ch == '"':
            stack.append(["str"])
            out.append(ch)
            i += 1
            continue

        if stack and stack[-1][0] == "interp":
            if ch == "{":
                stack[-1][1] += 1
                out.append(ch)
                i += 1
                continue
            if ch == "}":
                stack[-1][1] -= 1
                if stack[-1][1] == 0:
                    stack.pop()
                out.append(ch)
                i += 1
                continue

        # Heredoc <<EOF or <<-EOF
        if ch == "<" and i + 1 < n and text[i + 1] == "<":
            m = re.match(r"<<-?([A-Za-z_][A-Za-z0-9_]*)\r?\n", text[i:])
            if m:
                marker = m.group(1)
                header_len = m.end()
                out.append(text[i : i + header_len])
                i += header_len
                while i < n:
                    nl = text.find("\n", i)
                    if nl == -1:
                        line = text[i:]
                        out.append(line)
                        i = n
                        break
                    line = text[i : nl + 1]
                    out.append(line)
                    i = nl + 1
                    if line.strip() == marker:
                        break
                continue

        # Line comment # or //
        if ch == "#" or (ch == "/" and i + 1 < n and text[i + 1] == "/"):
            while i < n and text[i] != "\n":
                i += 1
            continue

        # Block comment /* ... */
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    i += 2
                    break
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            continue

        out.append(ch)
        i += 1
    return "".join(out)


def parse_hcl_blocks(text: str, base_line: int = 1) -> list[HclBlock]:
    """Extract top-level HCL blocks from text (already comment-stripped)."""
    blocks: list[HclBlock] = []
    n = len(text)
    i = 0
    line = base_line

    def _skip_ws(pos: int, ln: int) -> tuple[int, int]:
        while pos < n and text[pos] in " \t\r\n":
            if text[pos] == "\n":
                ln += 1
            pos += 1
        return pos, ln

    while i < n:
        i, line = _skip_ws(i, line)
        if i >= n:
            break

        # Must start with an identifier to be a block or attribute
        m_id = re.match(r"[A-Za-z_][A-Za-z0-9_-]*", text[i:])
        if not m_id:
            if text[i] == "\n":
                line += 1
            i += 1
            continue

        start_line = line
        kind = m_id.group(0)
        j = i + len(kind)
        j_line = line

        # Skip horizontal whitespace
        while j < n and text[j] in " \t":
            j += 1

        # If next char is '=', this is an attribute assignment, skip to end of statement/block value
        if j < n and text[j] == "=":
            i, line = _skip_attribute_value(text, j + 1, j_line)
            continue

        # Otherwise collect optional block labels (quoted or bare identifiers) until '{' or newline
        labels: list[str] = []
        found_brace = False
        while j < n:
            while j < n and text[j] in " \t":
                j += 1
            if j >= n:
                break
            if text[j] == "{":
                found_brace = True
                break
            if text[j] == "\n":
                break
            if text[j] == '"':
                end_q = j + 1
                while end_q < n:
                    if text[end_q] == "\\" and end_q + 1 < n:
                        end_q += 2
                        continue
                    if text[end_q] == '"':
                        break
                    end_q += 1
                labels.append(text[j + 1 : end_q])
                j = end_q + 1
            else:
                m_lbl = re.match(r"[A-Za-z0-9_.-]+", text[j:])
                if m_lbl:
                    labels.append(m_lbl.group(0))
                    j += len(m_lbl.group(0))
                else:
                    break

        if not found_brace:
            # Advance to next line
            nl = text.find("\n", j)
            if nl == -1:
                break
            i = nl + 1
            line = j_line + 1
            continue

        # Found '{' at index j; match braces with nested "${...}" interpolation awareness
        body_start_idx = j + 1
        body_start_line = j_line
        k = j + 1
        k_line = j_line
        depth = 1
        # Stack entries: ["str"] or ["interp", brace_depth]
        str_stack: list[list[Any]] = []
        while k < n and depth > 0:
            ch = text[k]
            in_str = bool(str_stack and str_stack[-1][0] == "str")
            if in_str:
                if ch == "\\" and k + 1 < n:
                    if text[k + 1] == "\n":
                        k_line += 1
                    k += 2
                    continue
                if ch == "$" and k + 2 < n and text[k + 1] == "$" and text[k + 2] == "{":
                    k += 3
                    continue
                if ch == "$" and k + 1 < n and text[k + 1] == "{":
                    str_stack.append(["interp", 1])
                    k += 2
                    continue
                if ch == '"':
                    str_stack.pop()
                elif ch == "\n":
                    k_line += 1
                k += 1
                continue
            if ch == '"':
                str_stack.append(["str"])
                k += 1
                continue
            if str_stack and str_stack[-1][0] == "interp":
                if ch == "{":
                    str_stack[-1][1] += 1
                elif ch == "}":
                    str_stack[-1][1] -= 1
                    if str_stack[-1][1] == 0:
                        str_stack.pop()
                elif ch == "\n":
                    k_line += 1
                k += 1
                continue
            if ch == "<" and k + 1 < n and text[k + 1] == "<":
                hm = re.match(r"<<-?([A-Za-z_][A-Za-z0-9_]*)\r?\n", text[k:])
                if hm:
                    marker = hm.group(1)
                    k += hm.end()
                    k_line += 1
                    while k < n:
                        nl = text.find("\n", k)
                        if nl == -1:
                            k = n
                            break
                        seg = text[k : nl + 1]
                        k = nl + 1
                        k_line += 1
                        if seg.strip() == marker:
                            break
                    continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    break
            elif ch == "\n":
                k_line += 1
            k += 1

        body = text[body_start_idx:k]
        blocks.append(
            HclBlock(
                kind=kind,
                labels=labels,
                start_line=start_line,
                end_line=k_line,
                body=body,
                body_start_line=body_start_line,
            )
        )
        i = k + 1
        line = k_line

    return blocks


def _skip_attribute_value(text: str, pos: int, line: int) -> tuple[int, int]:
    """Skip an HCL attribute value (single line, braced map, bracketed list, heredoc, or nested ${...})."""
    n = len(text)
    brace = 0
    bracket = 0
    paren = 0
    str_stack: list[list[Any]] = []
    while pos < n:
        ch = text[pos]
        in_str = bool(str_stack and str_stack[-1][0] == "str")
        if in_str:
            if ch == "\\" and pos + 1 < n:
                if text[pos + 1] == "\n":
                    line += 1
                pos += 2
                continue
            if ch == "$" and pos + 2 < n and text[pos + 1] == "$" and text[pos + 2] == "{":
                pos += 3
                continue
            if ch == "$" and pos + 1 < n and text[pos + 1] == "{":
                str_stack.append(["interp", 1])
                pos += 2
                continue
            if ch == '"':
                str_stack.pop()
            elif ch == "\n":
                line += 1
            pos += 1
            continue
        if ch == '"':
            str_stack.append(["str"])
            pos += 1
            continue
        if str_stack and str_stack[-1][0] == "interp":
            if ch == "{":
                str_stack[-1][1] += 1
            elif ch == "}":
                str_stack[-1][1] -= 1
                if str_stack[-1][1] == 0:
                    str_stack.pop()
            elif ch == "\n":
                line += 1
            pos += 1
            continue
        if ch == "<" and pos + 1 < n and text[pos + 1] == "<":
            hm = re.match(r"<<-?([A-Za-z_][A-Za-z0-9_]*)\r?\n", text[pos:])
            if hm:
                marker = hm.group(1)
                pos += hm.end()
                line += 1
                while pos < n:
                    nl = text.find("\n", pos)
                    if nl == -1:
                        return n, line
                    seg = text[pos : nl + 1]
                    pos = nl + 1
                    line += 1
                    if seg.strip() == marker:
                        break
                continue
        if ch == "{":
            brace += 1
        elif ch == "}":
            if brace > 0:
                brace -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            if bracket > 0:
                bracket -= 1
        elif ch == "(":
            paren += 1
        elif ch == ")":
            if paren > 0:
                paren -= 1
        elif ch == "\n":
            line += 1
            if brace == 0 and bracket == 0 and paren == 0:
                return pos + 1, line
        pos += 1
    return pos, line


def _extract_attr_value(body: str, val_start: int) -> str:
    """Extract an HCL attribute value starting at val_start, supporting multi-line [...], {...}, (...), and ${...}."""
    n = len(body)
    pos = val_start
    brace = 0
    bracket = 0
    paren = 0
    str_stack: list[list[Any]] = []
    while pos < n:
        ch = body[pos]
        in_str = bool(str_stack and str_stack[-1][0] == "str")
        if in_str:
            if ch == "\\" and pos + 1 < n:
                pos += 2
                continue
            if ch == "$" and pos + 2 < n and body[pos + 1] == "$" and body[pos + 2] == "{":
                pos += 3
                continue
            if ch == "$" and pos + 1 < n and body[pos + 1] == "{":
                str_stack.append(["interp", 1])
                pos += 2
                continue
            if ch == '"':
                str_stack.pop()
            pos += 1
            continue
        if ch == '"':
            str_stack.append(["str"])
            pos += 1
            continue
        if str_stack and str_stack[-1][0] == "interp":
            if ch == "{":
                str_stack[-1][1] += 1
            elif ch == "}":
                str_stack[-1][1] -= 1
                if str_stack[-1][1] == 0:
                    str_stack.pop()
            pos += 1
            continue
        if ch == "{":
            brace += 1
        elif ch == "}":
            if brace > 0:
                brace -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            if bracket > 0:
                bracket -= 1
        elif ch == "(":
            paren += 1
        elif ch == ")":
            if paren > 0:
                paren -= 1
        elif ch == "\n":
            if brace == 0 and bracket == 0 and paren == 0:
                break
        pos += 1
    return body[val_start:pos].strip()


def find_attr_in_body(body: str, attr_name: str, base_line: int) -> tuple[str, int] | None:
    """Find first top-level-like `attr_name = value` inside an HCL block body (multi-line aware)."""
    pattern = re.compile(rf"(?m)^[ \t]*{re.escape(attr_name)}[ \t]*=[ \t]*")
    m = pattern.search(body)
    if not m:
        return None
    line_no = base_line + body[: m.start()].count("\n")
    val = _extract_attr_value(body, m.end())
    return val, line_no


def find_all_attrs_in_body(body: str, attr_name: str, base_line: int) -> list[tuple[str, int]]:
    """Find all occurrences of `attr_name = value` inside an HCL block body (multi-line aware)."""
    pattern = re.compile(rf"(?m)^[ \t]*{re.escape(attr_name)}[ \t]*=[ \t]*")
    results: list[tuple[str, int]] = []
    for m in pattern.finditer(body):
        line_no = base_line + body[: m.start()].count("\n")
        val = _extract_attr_value(body, m.end())
        results.append((val, line_no))
    return results


def has_attr_or_block(body: str, name: str) -> bool:
    """Check if an attribute `name =` or nested block `name {` exists in body."""
    return bool(re.search(rf"(?m)^[ \t]*{re.escape(name)}[ \t]*(?:=|\{{)", body))


def parse_int_or_none(raw: str | None) -> int | None:
    if raw is None:
        return None
    cleaned = raw.strip().strip('"').strip("'")
    try:
        return int(cleaned)
    except ValueError:
        return None


def is_open_cidr(text: str) -> bool:
    return "0.0.0.0/0" in text or "::/0" in text


def ports_are_dangerous(
    port: int | None = None,
    from_port: int | None = None,
    to_port: int | None = None,
    ports_str: str | None = None,
    protocol: str | None = None,
) -> tuple[bool, str]:
    """Evaluate whether port specification exposes dangerous ports or all ports."""
    if port is not None:
        if port == -1:
            return True, "все порты (port = -1)"
        if port in DANGEROUS_PORTS:
            return True, f"порт {port}"
        return False, ""

    if from_port is not None or to_port is not None:
        fp = 0 if from_port is None else from_port
        tp = 65535 if to_port is None else to_port
        if fp <= 0 and tp >= 65535:
            return True, f"все порты ({fp}..{tp})"
        if fp == -1 or tp == -1:
            return True, f"все порты ({fp}..{tp})"
        hit = sorted(p for p in DANGEROUS_PORTS if fp <= p <= tp)
        if hit:
            return True, f"диапазон {fp}..{tp} (включает {', '.join(map(str, hit))})"
        return False, ""

    if ports_str:
        cleaned = ports_str.strip().strip('"').strip("'")
        if cleaned in ("*", "all", "-1", "0-65535", "1-65535"):
            return True, f"все порты ({cleaned})"
        for part in cleaned.split(","):
            part = part.strip()
            if "-" in part:
                bounds = part.split("-", 1)
                fp = parse_int_or_none(bounds[0])
                tp = parse_int_or_none(bounds[1])
                if fp is not None and tp is not None:
                    hit = sorted(p for p in DANGEROUS_PORTS if fp <= p <= tp)
                    if hit:
                        return True, f"диапазон {fp}-{tp} (включает {', '.join(map(str, hit))})"
            else:
                p = parse_int_or_none(part)
                if p in DANGEROUS_PORTS:
                    return True, f"порт {p}"
        return False, ""

    # No port specified at all on ingress rule -> all ports
    proto = (protocol or "").strip().strip('"').upper()
    if proto in ("", "ANY", "ALL", "TCP", "UDP", "-1"):
        return True, "все порты (порт не ограничен)"
    return False, ""


def is_version_pinned(version_expr: str) -> bool:
    """Return True if Terraform provider version constraint is reasonably pinned."""
    cleaned = version_expr.strip().strip('"').strip("'")
    if not cleaned or cleaned == "*":
        return False
    # Exact version e.g. "0.129.0" or "= 0.129.0"
    if re.fullmatch(r"(?:=\s*)?\d+\.\d+(?:\.\d+)?(?:-[A-Za-z0-9.-]+)?", cleaned):
        return True
    # Pessimistic constraint "~> 0.129.0" or "~> 0.129"
    if "~>" in cleaned:
        return True
    # Bounded range e.g. ">= 0.120.0, < 0.130.0" or ">= 0.120, <= 0.129"
    if (">=" in cleaned or ">" in cleaned) and ("<" in cleaned or "<=" in cleaned):
        return True
    return False


def is_hardcoded_secret_value(raw_val: str) -> tuple[bool, str]:
    """Check if an HCL attribute value is a hardcoded secret string literal."""
    val = raw_val.strip()
    if not val:
        return False, ""
    # Skip references and functions
    if re.match(r"^(?:var|local|data|module|path|terraform)\.", val):
        return False, ""
    if re.match(r"^(?:null|true|false)$", val, re.IGNORECASE):
        return False, ""
    if re.match(r"^(?:file|templatefile|env|coalesce|try|yamldecode|jsondecode)\s*\(", val):
        return False, ""
    if val.startswith('"') and val.endswith('"'):
        inner = val[1:-1]
        if not inner.strip():
            return False, ""
        # Pure interpolation like "${var.yc_token}"
        if re.fullmatch(r"\$\{\s*(?:var|local|data|module)\.[^}]+\s*\}", inner.strip()):
            return False, ""
        # Skip obvious placeholder templates like "<YOUR_TOKEN>"
        if re.fullmatch(r"<[A-Z0-9_ -]+>", inner.strip()):
            return False, ""
        return True, inner
    return False, ""


def is_prod_context(resource_name: str, body: str, file_path: str) -> bool:
    """Detect whether a resource belongs to a production environment."""
    prod_re = re.compile(r"(?:^|[^a-z0-9])prod(?:uction)?(?:[^a-z0-9]|$)", re.IGNORECASE)
    if prod_re.search(resource_name) or prod_re.search(file_path):
        return True
    name_attr = find_attr_in_body(body, "name", 1)
    if name_attr and prod_re.search(name_attr[0]):
        return True
    if re.search(r'(?i)(?:env|environment)\s*=\s*"prod(?:uction)?"', body):
        return True
    return False


def get_raw_line(lines: list[str], line_no: int) -> str:
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1].strip()
    return ""


def discover_files(target: Path) -> list[Path]:
    """Discover supported Terraform files under target."""
    if not target.exists():
        return []
    if target.is_file():
        return [target] if is_supported_file(target) else []

    found: list[Path] = []
    for path in sorted(target.rglob("*")):
        if not path.is_file():
            continue
        if any(part in IGNORED_DIRS for part in path.parts):
            continue
        if is_supported_file(path):
            found.append(path)
    return found


def is_supported_file(path: Path) -> bool:
    name_lower = path.name.lower()
    if name_lower in TERRAFORMRC_NAMES:
        return True
    if name_lower.endswith(".tf.json"):
        return True
    if path.suffix.lower() in (".tf", ".tfvars"):
        return True
    if path.suffix.lower() == ".json":
        return is_terraform_plan_json(path)
    return False


def is_terraform_plan_json(path: Path) -> bool:
    """Selectively detect `terraform show -json` plan files without parsing unrelated JSON."""
    try:
        size = path.stat().st_size
        if size == 0 or size > 50 * 1024 * 1024:
            return False
        with path.open("rb") as fh:
            head = fh.read(16384)
        if not any(
            marker in head
            for marker in (b'"planned_values"', b'"resource_changes"', b'"terraform_version"', b'"format_version"')
        ):
            return False
        text, _ = read_text_auto(path)
        data = json.loads(text)
    except (OSError, ValueError):
        return False
    if not isinstance(data, dict):
        return False
    has_plan_body = "planned_values" in data or "resource_changes" in data
    has_plan_header = "format_version" in data or "terraform_version" in data
    return has_plan_body and has_plan_header


def is_allowed_ru_mirror_host(host: str) -> bool:
    h = host.lower().strip(".")
    if not h:
        return False
    if h in RU_MIRROR_HOSTS:
        return True
    if h.endswith(".ar.cloud.ru"):
        return True
    # Allow corporate *.ru Terraform mirror subdomains (e.g. terraform-mirror.corp.ru, nexus.bank.ru),
    # while rejecting bare cloud.ru / evil-cloud.ru (only 2 DNS labels).
    if h.endswith(".ru") and h.count(".") >= 2 and not h.endswith("-cloud.ru"):
        return True
    return False


def has_ru_network_mirror(rc_texts: list[str]) -> bool:
    """Check whether any .terraformrc / terraform.rc configures an allowed Russian network_mirror host."""
    url_re = re.compile(r'(?i)\burl\s*=\s*"([^"]+)"')
    for text in rc_texts:
        stripped = strip_hcl_comments(text)
        if "network_mirror" not in stripped:
            continue
        blocks = parse_hcl_blocks(stripped)
        mirror_bodies: list[str] = []
        for blk in blocks:
            if blk.kind == "network_mirror":
                mirror_bodies.append(blk.body)
            elif blk.kind == "provider_installation":
                for sub in parse_hcl_blocks(blk.body, base_line=blk.body_start_line):
                    if sub.kind == "network_mirror":
                        mirror_bodies.append(sub.body)
        for body in mirror_bodies:
            for m in url_re.finditer(body):
                host = (urlparse(m.group(1).strip()).hostname or "").lower()
                if is_allowed_ru_mirror_host(host):
                    return True
    return False


def collect_external_terraformrc_texts(base_dir: Path, already_read: set[Path]) -> list[str]:
    """Read Terraform CLI config from $TF_CLI_CONFIG_FILE, ~/.terraformrc, %APPDATA%/terraform.rc, and project dir."""
    candidates: list[Path] = []
    env_cfg = os.environ.get("TF_CLI_CONFIG_FILE")
    if env_cfg:
        candidates.append(Path(env_cfg))
    try:
        candidates.append(Path.home() / ".terraformrc")
    except RuntimeError:
        pass
    appdata = os.environ.get("APPDATA")
    if appdata:
        candidates.append(Path(appdata) / "terraform.rc")
    candidates.append(base_dir / ".terraformrc")
    candidates.append(base_dir / "terraform.rc")

    texts: list[str] = []
    seen: set[Path] = {p.resolve() for p in already_read if p.exists()}
    for cand in candidates:
        try:
            resolved = cand.resolve()
        except OSError:
            continue
        if resolved in seen or not cand.is_file():
            continue
        seen.add(resolved)
        try:
            text, _ = read_text_auto(cand)
            texts.append(text)
        except OSError:
            continue
    return texts


def scan_hcl_secrets(
    raw_text: str,
    stripped_text: str,
    rel_file: str,
    findings: list[Finding],
) -> None:
    """RUTF002: Scan .tf / .tfvars for hardcoded tokens, keys, and inline SA private keys."""
    raw_lines = raw_text.splitlines()
    stripped_lines = stripped_text.splitlines()
    reported_lines: set[int] = set()

    # 1. Inline PEM private keys (in raw or stripped)
    for idx, line in enumerate(stripped_lines, start=1):
        if PEM_RE.search(line):
            reported_lines.add(idx)
            findings.append(
                Finding(
                    rule_id="RUTF002",
                    severity="critical",
                    provider="common",
                    file=rel_file,
                    line=idx,
                    resource="inline_private_key",
                    message="Обнаружен inline приватный ключ сервисного аккаунта (PEM) в конфигурации Terraform.",
                    snippet=mask_snippet(get_raw_line(raw_lines, idx)),
                    recommendation="Удалите приватный ключ из репозитория, перевыпустите ключ SA и передавайте его через переменную окружения YC_SERVICE_ACCOUNT_KEY_FILE или Yandex Lockbox.",
                )
            )

    # 2. Hardcoded secret key assignments in HCL / tfvars (including inline maps, quoted keys, colon maps)
    key_alt = "|".join(sorted(SECRET_KEYS))
    assign_re = re.compile(rf'(?i)^\s*"?({key_alt})"?\s*[:=]\s*(.+?)\s*$')
    inline_map_re = re.compile(
        rf'(?i)(?:^|[\s{{,])"?({key_alt})"?\s*[:=]\s*("(?:\\.|[^"\\])*"|[^\s,}}]+)'
    )
    json_key_re = re.compile(rf'(?i)"({key_alt})"\s*:\s*"((?:\\.|[^"\\])+)"')

    for idx, line in enumerate(stripped_lines, start=1):
        if idx in reported_lines:
            continue
        m = assign_re.match(line)
        if m:
            key_name = m.group(1)
            raw_val = m.group(2)
            is_sec, secret_val = is_hardcoded_secret_value(raw_val)
            if is_sec:
                reported_lines.add(idx)
                prov = "yandex" if key_name.lower() in ("yc_token", "iam_token", "oauth_token") else "common"
                findings.append(
                    Finding(
                        rule_id="RUTF002",
                        severity="critical",
                        provider=prov,
                        file=rel_file,
                        line=idx,
                        resource=key_name,
                        message=f"Обнаружен захардкоженный секрет `{key_name}` в файле конфигурации.",
                        snippet=mask_snippet(get_raw_line(raw_lines, idx), [secret_val]),
                        recommendation="Перенесите секрет в переменные окружения (YC_TOKEN, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY) или менеджер секретов (Yandex Lockbox / Vault) и отзовите скомпрометированный ключ.",
                    )
                )
                continue

        inline_hits: list[tuple[str, str]] = []
        for im in inline_map_re.finditer(line):
            k_name = im.group(1)
            r_val = im.group(2)
            is_sec, s_val = is_hardcoded_secret_value(r_val)
            if is_sec:
                inline_hits.append((k_name, s_val))
        if inline_hits:
            reported_lines.add(idx)
            all_vals = [sv for _, sv in inline_hits]
            first_key = inline_hits[0][0]
            prov = "yandex" if first_key.lower() in ("yc_token", "iam_token", "oauth_token") else "common"
            findings.append(
                Finding(
                    rule_id="RUTF002",
                    severity="critical",
                    provider=prov,
                    file=rel_file,
                    line=idx,
                    resource=first_key,
                    message=f"Обнаружен захардкоженный секрет `{first_key}` в inline-структуре конфигурации.",
                    snippet=mask_snippet(get_raw_line(raw_lines, idx), all_vals),
                    recommendation="Перенесите секрет в переменные окружения (YC_TOKEN, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY) или менеджер секретов (Yandex Lockbox / Vault) и отзовите скомпрометированный ключ.",
                )
            )
            continue

        jm = json_key_re.search(line)
        if jm:
            key_name = jm.group(1)
            secret_val = jm.group(2)
            if secret_val.strip() and not re.fullmatch(r"<[A-Z0-9_ -]+>", secret_val.strip()):
                reported_lines.add(idx)
                findings.append(
                    Finding(
                        rule_id="RUTF002",
                        severity="critical",
                        provider="common",
                        file=rel_file,
                        line=idx,
                        resource=key_name,
                        message=f"Обнаружен inline секрет `{key_name}` внутри JSON-структуры.",
                        snippet=mask_snippet(get_raw_line(raw_lines, idx), [secret_val]),
                        recommendation="Не храните JSON-ключи сервисных аккаунтов внутри .tf/.tfvars; используйте внешний защищённый путь или Lockbox.",
                    )
                )
                continue

        # 3. Known Yandex Cloud token patterns anywhere in non-comment text
        tm = YC_SECRET_TOKEN_RE.search(line)
        if tm:
            reported_lines.add(idx)
            secret_val = tm.group(0)
            findings.append(
                Finding(
                    rule_id="RUTF002",
                    severity="critical",
                    provider="yandex",
                    file=rel_file,
                    line=idx,
                    resource="yandex_credential",
                    message="Обнаружен захардкоженный токен или статический ключ Yandex Cloud.",
                    snippet=mask_snippet(get_raw_line(raw_lines, idx), [secret_val]),
                    recommendation="Немедленно отзовите ключ/токен в консоли Yandex Cloud и передавайте учётные данные через переменные окружения или Lockbox.",
                )
            )


def is_child_module_path(rel_file: str) -> bool:
    return "modules" in [p.lower() for p in Path(rel_file).parts[:-1]]


def extract_literal_int_list(expr: str) -> list[int] | None:
    """Extract literal integer list from `toset([80, 443])`, `tolist([80, 443])`, or `[80, 443]`."""
    s = expr.strip()
    m = re.fullmatch(r"(?:(?:toset|tolist)\s*\(\s*)?\[(.*?)\](?:\s*\))?", s, re.DOTALL)
    if not m:
        return None
    inner = m.group(1).strip()
    if not inner:
        return None
    ports: list[int] = []
    for item in inner.split(","):
        tok = item.strip()
        if not tok:
            continue
        val = parse_int_or_none(tok)
        if val is None:
            return None
        ports.append(val)
    return ports if ports else None


def _evaluate_hcl_sg_ports(
    *,
    port_attr: tuple[str, int] | None = None,
    from_attr: tuple[str, int] | None = None,
    to_attr: tuple[str, int] | None = None,
    ports_attr: tuple[str, int] | None = None,
    proto_attr: tuple[str, int] | None = None,
    dyn_for_each_ports: list[int] | None = None,
    dyn_iterator: str = "ingress",
) -> tuple[str | None, str]:
    """Evaluate security group ports, returning (severity, description).

    Distinguishes literal ports, resolved dynamic for_each port sets, and unresolved
    variable port expressions (which produce 'medium' manual-review instead of false 'critical').
    """
    proto = proto_attr[0] if proto_attr else None

    if port_attr is not None:
        raw_p = port_attr[0].strip()
        p_int = parse_int_or_none(raw_p)
        if p_int is not None:
            is_bad, desc = ports_are_dangerous(port=p_int, protocol=proto)
            return ("critical", desc) if is_bad else (None, "")
        if dyn_for_each_ports is not None and raw_p in (f"{dyn_iterator}.value", f"{dyn_iterator}.key"):
            bad_ports: list[int] = []
            for p in dyn_for_each_ports:
                is_bad, _ = ports_are_dangerous(port=p, protocol=proto)
                if is_bad:
                    bad_ports.append(p)
            if bad_ports:
                return "critical", f"порты {', '.join(map(str, sorted(set(bad_ports))))} (из dynamic for_each)"
            return None, ""
        return "medium", f"динамическое выражение порта `{raw_p}` (требуется ручная проверка)"

    if from_attr is not None or to_attr is not None:
        fp = parse_int_or_none(from_attr[0]) if from_attr else None
        tp = parse_int_or_none(to_attr[0]) if to_attr else None
        if (from_attr is not None and fp is None) or (to_attr is not None and tp is None):
            parts: list[str] = []
            if from_attr is not None and fp is None:
                parts.append(f"from_port={from_attr[0].strip()}")
            if to_attr is not None and tp is None:
                parts.append(f"to_port={to_attr[0].strip()}")
            return "medium", f"динамическое выражение диапазона портов `{', '.join(parts)}` (требуется ручная проверка)"
        is_bad, desc = ports_are_dangerous(from_port=fp, to_port=tp, protocol=proto)
        return ("critical", desc) if is_bad else (None, "")

    if ports_attr is not None:
        raw_ps = ports_attr[0].strip()
        if not (raw_ps.startswith(('"', "'")) or raw_ps[:1].isdigit() or raw_ps in ("*", "all")):
            return "medium", f"динамическое выражение портов `{raw_ps}` (требуется ручная проверка)"
        is_bad, desc = ports_are_dangerous(ports_str=raw_ps, protocol=proto)
        return ("critical", desc) if is_bad else (None, "")

    is_bad, desc = ports_are_dangerous(protocol=proto)
    return ("critical", desc) if is_bad else (None, "")


def audit_tf_file(
    path: Path,
    rel_file: str,
    findings: list[Finding],
    state: dict[str, Any],
) -> None:
    """Audit a single .tf file."""
    raw_text, _ = read_text_auto(path)
    stripped = strip_hcl_comments(raw_text)
    raw_lines = raw_text.splitlines()
    in_child_module = is_child_module_path(rel_file)
    if not in_child_module:
        state["has_root_tf_files"] = True

    # RUTF002: secrets
    scan_hcl_secrets(raw_text, stripped, rel_file, findings)

    blocks = parse_hcl_blocks(stripped, base_line=1)
    for block in blocks:
        if block.kind == "terraform":
            state["has_terraform_block"] = True
            if not in_child_module and not state.get("first_root_tf_file"):
                state["first_root_tf_file"] = rel_file
                state["first_root_tf_line"] = block.start_line
            if not state.get("first_tf_file"):
                state["first_tf_file"] = rel_file
                state["first_tf_line"] = block.start_line
            sub_blocks = parse_hcl_blocks(block.body, base_line=block.body_start_line)
            for sub in sub_blocks:
                if sub.kind == "backend" and sub.labels:
                    if not in_child_module:
                        state["root_has_backend_block"] = True
                    if sub.labels[0] in ("s3", "http"):
                        state["has_remote_backend"] = True
                        if not in_child_module:
                            state["root_has_remote_backend"] = True
                elif sub.kind == "required_providers":
                    loc = (rel_file, sub.start_line, get_raw_line(raw_lines, sub.start_line))
                    state["required_providers_locations"].append(loc)
                    if not in_child_module:
                        state["root_required_providers_locations"].append(loc)
                    _audit_required_providers(sub, rel_file, raw_lines, findings)

        elif block.kind == "provider":
            state["has_provider_block"] = True
            if not in_child_module:
                state["root_has_provider_block"] = True
                if not state.get("first_root_tf_file"):
                    state["first_root_tf_file"] = rel_file
                    state["first_root_tf_line"] = block.start_line
            if not state.get("first_tf_file"):
                state["first_tf_file"] = rel_file
                state["first_tf_line"] = block.start_line

        elif block.kind == "variable" and block.labels:
            var_name = block.labels[0]
            if var_name.lower() in SECRET_KEYS:
                def_attr = find_attr_in_body(block.body, "default", block.body_start_line)
                if def_attr:
                    is_sec, secret_val = is_hardcoded_secret_value(def_attr[0])
                    if is_sec:
                        raw_line = get_raw_line(raw_lines, def_attr[1])
                        masked = re.sub(
                            r'(?i)(\bdefault\s*=\s*)"((?:\\.|[^"\\])+)"',
                            lambda m: f'{m.group(1)}"{mask_secret_value(m.group(2))}"',
                            raw_line,
                        )
                        prov = "yandex" if var_name.lower() in ("yc_token", "iam_token", "oauth_token") else "common"
                        findings.append(
                            Finding(
                                rule_id="RUTF002",
                                severity="critical",
                                provider=prov,
                                file=rel_file,
                                line=def_attr[1],
                                resource=f"variable.{var_name}",
                                message=f"Обнаружен захардкоженный секрет в `default` переменной `variable \"{var_name}\"`.",
                                snippet=mask_snippet(masked, [secret_val]),
                                recommendation="Удалите `default` у секретной переменной, пометьте `sensitive = true` и передавайте значение через переменные окружения или Lockbox.",
                            )
                        )

        elif block.kind == "resource" and len(block.labels) >= 2:
            state["has_resources"] = True
            if not in_child_module and not state.get("first_root_tf_file"):
                state["first_root_tf_file"] = rel_file
                state["first_root_tf_line"] = block.start_line
            if not state.get("first_tf_file"):
                state["first_tf_file"] = rel_file
                state["first_tf_line"] = block.start_line
            res_type, res_name = block.labels[0], block.labels[1]
            res_id = f"{res_type}.{res_name}"
            _audit_hcl_resource(res_type, res_name, res_id, block, rel_file, raw_lines, findings)


def _audit_required_providers(
    req_block: HclBlock,
    rel_file: str,
    raw_lines: list[str],
    findings: list[Finding],
) -> None:
    """RUTF008: Check provider version pinning inside required_providers."""
    # Providers in required_providers are written as `yandex = { source = "...", version = "..." }`
    prov_re = re.compile(r"(?m)^[ \t]*([A-Za-z0-9_-]+)[ \t]*=[ \t]*\{")
    for m in prov_re.finditer(req_block.body):
        prov_name = m.group(1)
        start_idx = m.end()
        depth = 1
        k = start_idx
        while k < len(req_block.body) and depth > 0:
            if req_block.body[k] == "{":
                depth += 1
            elif req_block.body[k] == "}":
                depth -= 1
            k += 1
        inner = req_block.body[start_idx : k - 1]
        prov_line = req_block.body_start_line + req_block.body[: m.start()].count("\n")
        ver_attr = find_attr_in_body(inner, "version", prov_line)
        prov_tag = "yandex" if "yandex" in prov_name.lower() or "yandex" in inner.lower() else (
            "cloudru" if any(x in (prov_name + inner).lower() for x in ("sbercloud", "cloudru")) else "common"
        )
        if ver_attr is None:
            findings.append(
                Finding(
                    rule_id="RUTF008",
                    severity="medium",
                    provider=prov_tag,
                    file=rel_file,
                    line=prov_line,
                    resource=f"required_providers.{prov_name}",
                    message=f"Для провайдера `{prov_name}` не указана версия `version` в `required_providers`.",
                    snippet=mask_snippet(get_raw_line(raw_lines, prov_line)),
                    recommendation=f'Зафиксируйте версию провайдера, например `version = "~> 0.129.0"` (или точную `= X.Y.Z`).',
                )
            )
        else:
            ver_val, ver_line = ver_attr
            if not is_version_pinned(ver_val):
                findings.append(
                    Finding(
                        rule_id="RUTF008",
                        severity="medium",
                        provider=prov_tag,
                        file=rel_file,
                        line=ver_line,
                        resource=f"required_providers.{prov_name}",
                        message=f"Версия провайдера `{prov_name}` не зафиксирована строго (`version = {ver_val}`).",
                        snippet=mask_snippet(get_raw_line(raw_lines, ver_line)),
                        recommendation='Используйте пессимистическое ограничение `~> X.Y.Z`, точное `= X.Y.Z` или диапазон с верхней границей (`>= X.Y, < X.(Y+1)`).',
                    )
                )


def _audit_hcl_resource(
    res_type: str,
    res_name: str,
    res_id: str,
    block: HclBlock,
    rel_file: str,
    raw_lines: list[str],
    findings: list[Finding],
) -> None:
    provider = detect_provider_from_type(res_type)
    sub_blocks = parse_hcl_blocks(block.body, base_line=block.body_start_line)

    # RUTF003: Open ingress 0.0.0.0/0 or ::/0 on dangerous or all ports (including dynamic "ingress" blocks)
    if res_type == "yandex_vpc_security_group":
        # Each entry: (block, dyn_for_each_ports, dyn_iterator)
        ingress_entries: list[tuple[HclBlock, list[int] | None, str]] = []
        for sub in sub_blocks:
            if sub.kind == "ingress":
                ingress_entries.append((sub, None, "ingress"))
            elif sub.kind == "dynamic" and sub.labels and sub.labels[0] == "ingress":
                fe_attr = find_attr_in_body(sub.body, "for_each", sub.body_start_line)
                lit_ports = extract_literal_int_list(fe_attr[0]) if fe_attr else None
                iter_attr = find_attr_in_body(sub.body, "iterator", sub.body_start_line)
                iter_name = iter_attr[0].strip().strip('"').strip("'") if iter_attr else "ingress"
                dyn_subs = parse_hcl_blocks(sub.body, base_line=sub.body_start_line)
                content_blocks = [ds for ds in dyn_subs if ds.kind == "content"]
                if content_blocks:
                    for cb in content_blocks:
                        ingress_entries.append((cb, lit_ports, iter_name))
                else:
                    ingress_entries.append((sub, lit_ports, iter_name))
        for sub, lit_ports, iter_name in ingress_entries:
            cidr_attr = find_attr_in_body(sub.body, "v4_cidr_blocks", sub.body_start_line)
            cidr6_attr = find_attr_in_body(sub.body, "v6_cidr_blocks", sub.body_start_line)
            cidr_text = (cidr_attr[0] if cidr_attr else "") + " " + (cidr6_attr[0] if cidr6_attr else "")
            if not is_open_cidr(cidr_text):
                continue
            open_label = "`::/0`" if "::/0" in cidr_text and "0.0.0.0/0" not in cidr_text else "`0.0.0.0/0`"
            port_attr = find_attr_in_body(sub.body, "port", sub.body_start_line)
            from_attr = find_attr_in_body(sub.body, "from_port", sub.body_start_line)
            to_attr = find_attr_in_body(sub.body, "to_port", sub.body_start_line)
            proto_attr = find_attr_in_body(sub.body, "protocol", sub.body_start_line)
            sev, desc = _evaluate_hcl_sg_ports(
                port_attr=port_attr,
                from_attr=from_attr,
                to_attr=to_attr,
                proto_attr=proto_attr,
                dyn_for_each_ports=lit_ports,
                dyn_iterator=iter_name,
            )
            if sev:
                line_no = cidr_attr[1] if (cidr_attr and is_open_cidr(cidr_attr[0])) else (
                    cidr6_attr[1] if cidr6_attr else sub.start_line
                )
                findings.append(
                    Finding(
                        rule_id="RUTF003",
                        severity=sev,
                        provider="yandex",
                        file=rel_file,
                        line=line_no,
                        resource=res_id,
                        message=f"Открытый ingress {open_label} в `{res_id}` на {desc}.",
                        snippet=mask_snippet(get_raw_line(raw_lines, line_no)),
                        recommendation="Ограничьте `v4_cidr_blocks`/`v6_cidr_blocks` конкретными корпоративными подсетями/VPN или ссылайтесь на `security_group_id` вместо `0.0.0.0/0`/`::/0`.",
                    )
                )

    elif res_type == "yandex_vpc_security_group_rule":
        dir_attr = find_attr_in_body(block.body, "direction", block.body_start_line)
        if dir_attr and "ingress" in dir_attr[0].lower():
            cidr_attr = find_attr_in_body(block.body, "v4_cidr_blocks", block.body_start_line)
            cidr6_attr = find_attr_in_body(block.body, "v6_cidr_blocks", block.body_start_line)
            cidr_text = (cidr_attr[0] if cidr_attr else "") + " " + (cidr6_attr[0] if cidr6_attr else "")
            if is_open_cidr(cidr_text):
                open_label = "`::/0`" if "::/0" in cidr_text and "0.0.0.0/0" not in cidr_text else "`0.0.0.0/0`"
                port_attr = find_attr_in_body(block.body, "port", block.body_start_line)
                from_attr = find_attr_in_body(block.body, "from_port", block.body_start_line)
                to_attr = find_attr_in_body(block.body, "to_port", block.body_start_line)
                proto_attr = find_attr_in_body(block.body, "protocol", block.body_start_line)
                sev, desc = _evaluate_hcl_sg_ports(
                    port_attr=port_attr,
                    from_attr=from_attr,
                    to_attr=to_attr,
                    proto_attr=proto_attr,
                )
                if sev:
                    line_no = cidr_attr[1] if (cidr_attr and is_open_cidr(cidr_attr[0])) else (
                        cidr6_attr[1] if cidr6_attr else block.start_line
                    )
                    findings.append(
                        Finding(
                            rule_id="RUTF003",
                            severity=sev,
                            provider="yandex",
                            file=rel_file,
                            line=line_no,
                            resource=res_id,
                            message=f"Открытый ingress {open_label} в `{res_id}` на {desc}.",
                            snippet=mask_snippet(get_raw_line(raw_lines, line_no)),
                            recommendation="Сузьте `v4_cidr_blocks`/`v6_cidr_blocks` до доверенных адресов и не открывайте административные/БД порты в интернет.",
                        )
                    )

    elif res_type in ("sbercloud_networking_secgroup_rule", "cloudru_networking_secgroup_rule"):
        dir_attr = find_attr_in_body(block.body, "direction", block.body_start_line)
        if dir_attr and "ingress" in dir_attr[0].lower():
            cidr_attr = find_attr_in_body(block.body, "remote_ip_prefix", block.body_start_line)
            cidr_text = cidr_attr[0] if cidr_attr else ""
            if is_open_cidr(cidr_text):
                open_label = "`::/0`" if "::/0" in cidr_text and "0.0.0.0/0" not in cidr_text else "`0.0.0.0/0`"
                pmin_attr = find_attr_in_body(block.body, "port_range_min", block.body_start_line)
                pmax_attr = find_attr_in_body(block.body, "port_range_max", block.body_start_line)
                ports_attr = find_attr_in_body(block.body, "ports", block.body_start_line)
                proto_attr = find_attr_in_body(block.body, "protocol", block.body_start_line)
                sev, desc = _evaluate_hcl_sg_ports(
                    from_attr=pmin_attr,
                    to_attr=pmax_attr,
                    ports_attr=ports_attr,
                    proto_attr=proto_attr,
                )
                if sev:
                    line_no = cidr_attr[1] if cidr_attr else block.start_line
                    findings.append(
                        Finding(
                            rule_id="RUTF003",
                            severity=sev,
                            provider="cloudru",
                            file=rel_file,
                            line=line_no,
                            resource=res_id,
                            message=f"Открытый ingress {open_label} в `{res_id}` на {desc}.",
                            snippet=mask_snippet(get_raw_line(raw_lines, line_no)),
                            recommendation="Ограничьте `remote_ip_prefix` доверенной подсетью или используйте `remote_group_id`.",
                        )
                    )

    # RUTF004: Public S3/OBS bucket
    if res_type in PUBLIC_BUCKET_TYPES:
        acl_attr = find_attr_in_body(block.body, "acl", block.body_start_line)
        if acl_attr:
            acl_val = acl_attr[0].strip().strip('"').strip("'").lower()
            if acl_val in PUBLIC_ACLS:
                findings.append(
                    Finding(
                        rule_id="RUTF004",
                        severity="critical",
                        provider=provider,
                        file=rel_file,
                        line=acl_attr[1],
                        resource=res_id,
                        message=f"Публичный бакет `{res_id}` с `acl = \"{acl_val}\"`.",
                        snippet=mask_snippet(get_raw_line(raw_lines, acl_attr[1])),
                        recommendation='Установите `acl = "private"` и раздавайте статику через CDN / подписанные URL.',
                    )
                )
        for sub in sub_blocks:
            if sub.kind == "anonymous_access_flags":
                for flag_name in ("read", "list", "config_read"):
                    fl = find_attr_in_body(sub.body, flag_name, sub.body_start_line)
                    if fl and fl[0].strip().lower() == "true":
                        findings.append(
                            Finding(
                                rule_id="RUTF004",
                                severity="critical",
                                provider=provider,
                                file=rel_file,
                                line=fl[1],
                                resource=res_id,
                                message=f"Бакет `{res_id}` разрешает анонимный доступ (`anonymous_access_flags.{flag_name} = true`).",
                                snippet=mask_snippet(get_raw_line(raw_lines, fl[1])),
                                recommendation="Отключите анонимные флаги (`read = false`, `list = false`, `config_read = false`).",
                            )
                        )
                        break

    # RUTF005: Public DB access (assign_public_ip = true) or public k8s master without CIDR/SG restriction
    if res_type.startswith("yandex_mdb_"):
        for val, line_no in find_all_attrs_in_body(block.body, "assign_public_ip", block.body_start_line):
            if val.strip().lower() == "true":
                findings.append(
                    Finding(
                        rule_id="RUTF005",
                        severity="high",
                        provider="yandex",
                        file=rel_file,
                        line=line_no,
                        resource=res_id,
                        message=f"Включён публичный IP (`assign_public_ip = true`) для Managed DB `{res_id}`.",
                        snippet=mask_snippet(get_raw_line(raw_lines, line_no)),
                        recommendation="Установите `assign_public_ip = false` и подключайтесь к БД внутри VPC через bastion/VPN.",
                    )
                )

    if res_type == "yandex_kubernetes_cluster":
        for sub in sub_blocks:
            if sub.kind == "master":
                pub_attr = find_attr_in_body(sub.body, "public_ip", sub.body_start_line)
                if pub_attr and pub_attr[0].strip().lower() == "true":
                    has_sg = has_attr_or_block(sub.body, "security_group_ids") or has_attr_or_block(
                        block.body, "security_group_ids"
                    )
                    has_whitelist = has_attr_or_block(sub.body, "master_whitelist") or has_attr_or_block(
                        sub.body, "authorized_networks"
                    )
                    if not has_sg and not has_whitelist:
                        findings.append(
                            Finding(
                                rule_id="RUTF005",
                                severity="high",
                                provider="yandex",
                                file=rel_file,
                                line=pub_attr[1],
                                resource=res_id,
                                message=f"Публичный мастер Kubernetes `{res_id}` (`public_ip = true`) без ограничения CIDR/security_group_ids.",
                                snippet=mask_snippet(get_raw_line(raw_lines, pub_attr[1])),
                                recommendation="Отключите `public_ip = false` или задайте `security_group_ids` с разрешением доступа к API-серверу только с корпоративных CIDR.",
                            )
                        )

    # RUTF006: Missing deletion_protection = true on DB clusters
    if res_type in DB_DELETION_PROTECTION_TYPES:
        dp_attr = find_attr_in_body(block.body, "deletion_protection", block.body_start_line)
        if dp_attr is None or dp_attr[0].strip().lower() != "true":
            line_no = dp_attr[1] if dp_attr else block.start_line
            findings.append(
                Finding(
                    rule_id="RUTF006",
                    severity="high",
                    provider="yandex",
                    file=rel_file,
                    line=line_no,
                    resource=res_id,
                    message=f"На кластере БД `{res_id}` не включена защита от удаления (`deletion_protection = true`).",
                    snippet=mask_snippet(get_raw_line(raw_lines, line_no)),
                    recommendation="Добавьте `deletion_protection = true`, чтобы защитить кластер БД от случайного `terraform destroy`.",
                )
            )

    # RUTF007: FinOps & reliability
    # 7a: preemptible = true on prod resources
    for val, line_no in find_all_attrs_in_body(block.body, "preemptible", block.body_start_line):
        if val.strip().lower() == "true" and is_prod_context(res_name, block.body, rel_file):
            findings.append(
                Finding(
                    rule_id="RUTF007",
                    severity="medium",
                    provider=provider,
                    file=rel_file,
                    line=line_no,
                    resource=res_id,
                    message=f"Прерываемый инстанс (`preemptible = true`) используется в prod-ресурсе `{res_id}`.",
                    snippet=mask_snippet(get_raw_line(raw_lines, line_no)),
                    recommendation="Отключите `preemptible = false` для production-нагрузок, чтобы избежать принудительной остановки ВМ каждые 24 часа.",
                )
            )

    # 7b: direct nat = true on network_interface
    for sub in sub_blocks:
        if sub.kind == "network_interface":
            nat_attr = find_attr_in_body(sub.body, "nat", sub.body_start_line)
            if nat_attr and nat_attr[0].strip().lower() == "true":
                findings.append(
                    Finding(
                        rule_id="RUTF007",
                        severity="medium",
                        provider=provider,
                        file=rel_file,
                        line=nat_attr[1],
                        resource=res_id,
                        message=f"Прямой публичный NAT (`nat = true`) на `network_interface` ресурса `{res_id}`.",
                        snippet=mask_snippet(get_raw_line(raw_lines, nat_attr[1])),
                        recommendation="Уберите `nat = true` на отдельных ВМ и используйте общий NAT Gateway / балансировщик для снижения затрат на публичные IP и площади атаки.",
                    )
                )

    # 7c: missing labels (Yandex) / tags (Cloud.ru)
    if res_type in BILLABLE_YANDEX_TYPES and not has_attr_or_block(block.body, "labels"):
        findings.append(
            Finding(
                rule_id="RUTF007",
                severity="medium",
                provider="yandex",
                file=rel_file,
                line=block.start_line,
                resource=res_id,
                message=f"Отсутствуют FinOps-метки `labels` на тарифицируемом ресурсе `{res_id}`.",
                snippet=mask_snippet(get_raw_line(raw_lines, block.start_line)),
                recommendation="Добавьте блок `labels` (например, `env`, `owner`, `cost_center`, `service`) для распределения расходов в Yandex Cloud Billing.",
            )
        )
    elif res_type in BILLABLE_CLOUDRU_TYPES and not has_attr_or_block(block.body, "tags"):
        findings.append(
            Finding(
                rule_id="RUTF007",
                severity="medium",
                provider="cloudru",
                file=rel_file,
                line=block.start_line,
                resource=res_id,
                message=f"Отсутствуют FinOps-теги `tags` на тарифицируемом ресурсе `{res_id}`.",
                snippet=mask_snippet(get_raw_line(raw_lines, block.start_line)),
                recommendation="Добавьте атрибут `tags` (`env`, `owner`, `cost_center`) для учёта затрат в Cloud.ru.",
            )
        )


def _collect_json_resources(module_obj: dict[str, Any]) -> list[dict[str, Any]]:
    """Recursively collect resources from planned_values root_module and child_modules."""
    out: list[dict[str, Any]] = []
    if not isinstance(module_obj, dict):
        return out
    for res in module_obj.get("resources", []) or []:
        if isinstance(res, dict):
            out.append(res)
    for child in module_obj.get("child_modules", []) or []:
        if isinstance(child, dict):
            out.extend(_collect_json_resources(child))
    return out


def audit_json_plan(
    path: Path,
    rel_file: str,
    findings: list[Finding],
    state: dict[str, Any],
) -> None:
    """Audit a `terraform show -json` plan file."""
    raw_text, _ = read_text_auto(path)
    try:
        plan = json.loads(raw_text)
    except ValueError:
        return
    if not isinstance(plan, dict):
        return

    # Check RUTF001 / RUTF008 in configuration.provider_config
    state["is_json_plan"] = True
    config = plan.get("configuration") or {}
    provider_config = config.get("provider_config") or {}
    if isinstance(provider_config, dict) and provider_config:
        loc = (rel_file, 1, "configuration.provider_config")
        state["required_providers_locations"].append(loc)
        state["root_required_providers_locations"].append(loc)
        for pname, pcfg in provider_config.items():
            if not isinstance(pcfg, dict):
                continue
            ver = pcfg.get("version_constraint")
            prov_tag = "yandex" if "yandex" in pname.lower() else (
                "cloudru" if any(x in pname.lower() for x in ("sbercloud", "cloudru")) else "common"
            )
            if not ver or not is_version_pinned(str(ver)):
                findings.append(
                    Finding(
                        rule_id="RUTF008",
                        severity="medium",
                        provider=prov_tag,
                        file=rel_file,
                        line=1,
                        resource=f"provider.{pname}",
                        message=f"В JSON-плане для провайдера `{pname}` не зафиксирована строгая версия (`version_constraint = {ver!r}`).",
                        snippet=f"provider_config.{pname}.version_constraint = {ver!r}",
                        recommendation='Зафиксируйте версию провайдера в `required_providers` с помощью `~> X.Y.Z` или `= X.Y.Z`.',
                    )
                )
            # Check RUTF002 inside provider expressions
            exprs = pcfg.get("expressions") or {}
            if isinstance(exprs, dict):
                for ek, ev in exprs.items():
                    if ek.lower() in SECRET_KEYS and isinstance(ev, dict) and "constant_value" in ev:
                        cval = str(ev["constant_value"] or "")
                        if cval.strip():
                            findings.append(
                                Finding(
                                    rule_id="RUTF002",
                                    severity="critical",
                                    provider=prov_tag,
                                    file=rel_file,
                                    line=1,
                                    resource=f"provider.{pname}.{ek}",
                                    message=f"В JSON-плане обнаружен захардкоженный секрет `{ek}` в конфигурации провайдера `{pname}`.",
                                    snippet=f'{ek} = "{mask_secret_value(cval)}"',
                                    recommendation="Удалите секрет из конфигурации провайдера и передавайте через переменные окружения или Lockbox.",
                                )
                            )

    # Check RUTF002 in plan variables
    variables = plan.get("variables") or {}
    if isinstance(variables, dict):
        for vname, vobj in variables.items():
            val = vobj.get("value") if isinstance(vobj, dict) else vobj
            if isinstance(val, str) and val.strip():
                if vname.lower() in SECRET_KEYS or PEM_RE.search(val) or YC_SECRET_TOKEN_RE.search(val):
                    findings.append(
                        Finding(
                            rule_id="RUTF002",
                            severity="critical",
                            provider="common",
                            file=rel_file,
                            line=1,
                            resource=f"var.{vname}",
                            message=f"В JSON-плане обнаружено открытое значение секретной переменной `{vname}`.",
                            snippet=f'var.{vname} = "{mask_secret_value(val)}"',
                            recommendation="Пометьте переменную `sensitive = true`, не храните её значение в `.tfvars` и не сохраняйте незашифрованный JSON-план в артефактах CI.",
                        )
                    )

    # Gather planned resources (prefer planned_values, fallback to resource_changes)
    resources: list[tuple[str, str, str, dict[str, Any]]] = []
    seen_addrs: set[str] = set()
    planned_root = (plan.get("planned_values") or {}).get("root_module")
    if isinstance(planned_root, dict):
        for res in _collect_json_resources(planned_root):
            rtype = str(res.get("type") or "")
            rname = str(res.get("name") or "")
            addr = str(res.get("address") or f"{rtype}.{rname}")
            vals = res.get("values") if isinstance(res.get("values"), dict) else {}
            if rtype and addr not in seen_addrs:
                seen_addrs.add(addr)
                resources.append((rtype, rname, addr, vals))

    for rc in plan.get("resource_changes", []) or []:
        if not isinstance(rc, dict):
            continue
        change = rc.get("change") or {}
        actions = change.get("actions") or []
        if "delete" in actions and "create" not in actions:
            continue
        after = change.get("after")
        if not isinstance(after, dict):
            continue
        rtype = str(rc.get("type") or "")
        rname = str(rc.get("name") or "")
        addr = str(rc.get("address") or f"{rtype}.{rname}")
        if rtype and addr not in seen_addrs:
            seen_addrs.add(addr)
            resources.append((rtype, rname, addr, after))

    for rtype, rname, addr, vals in resources:
        _audit_json_resource(rtype, rname, addr, vals, rel_file, findings)


def _audit_json_resource(
    res_type: str,
    res_name: str,
    res_id: str,
    vals: dict[str, Any],
    rel_file: str,
    findings: list[Finding],
) -> None:
    provider = detect_provider_from_type(res_type)

    # RUTF002: hardcoded secrets in resource values
    for k, v in vals.items():
        if isinstance(v, str) and v.strip():
            if k.lower() in SECRET_KEYS or PEM_RE.search(v) or YC_SECRET_TOKEN_RE.search(v):
                findings.append(
                    Finding(
                        rule_id="RUTF002",
                        severity="critical",
                        provider=provider,
                        file=rel_file,
                        line=1,
                        resource=res_id,
                        message=f"В JSON-плане у ресурса `{res_id}` задан открытый секрет в поле `{k}`.",
                        snippet=f'{k} = "{mask_secret_value(v)}"',
                        recommendation="Удалите захардкоженный секрет и используйте Lockbox / переменные окружения.",
                    )
                )

    # RUTF003: open ingress
    if res_type == "yandex_vpc_security_group":
        ingress_list = vals.get("ingress") or []
        if isinstance(ingress_list, dict):
            ingress_list = [ingress_list]
        for rule in ingress_list:
            if not isinstance(rule, dict):
                continue
            cidrs = list(rule.get("v4_cidr_blocks") or []) + list(rule.get("v6_cidr_blocks") or [])
            if not any(is_open_cidr(str(c)) for c in cidrs):
                continue
            open_label = "`::/0`" if any("::/0" in str(c) for c in cidrs) and not any("0.0.0.0/0" in str(c) for c in cidrs) else "`0.0.0.0/0`"
            is_bad, desc = ports_are_dangerous(
                port=parse_int_or_none(str(rule["port"])) if rule.get("port") is not None else None,
                from_port=parse_int_or_none(str(rule["from_port"])) if rule.get("from_port") is not None else None,
                to_port=parse_int_or_none(str(rule["to_port"])) if rule.get("to_port") is not None else None,
                protocol=str(rule.get("protocol") or ""),
            )
            if is_bad:
                findings.append(
                    Finding(
                        rule_id="RUTF003",
                        severity="critical",
                        provider="yandex",
                        file=rel_file,
                        line=1,
                        resource=res_id,
                        message=f"Открытый ingress {open_label} в `{res_id}` (JSON) на {desc}.",
                        snippet=f"ingress cidr_blocks={cidrs}",
                        recommendation="Ограничьте `v4_cidr_blocks`/`v6_cidr_blocks` доверенными подсетями вместо `0.0.0.0/0`/`::/0`.",
                    )
                )

    elif res_type == "yandex_vpc_security_group_rule":
        if str(vals.get("direction", "")).lower() == "ingress":
            cidrs = list(vals.get("v4_cidr_blocks") or []) + list(vals.get("v6_cidr_blocks") or [])
            if any(is_open_cidr(str(c)) for c in cidrs):
                open_label = "`::/0`" if any("::/0" in str(c) for c in cidrs) and not any("0.0.0.0/0" in str(c) for c in cidrs) else "`0.0.0.0/0`"
                is_bad, desc = ports_are_dangerous(
                    port=parse_int_or_none(str(vals["port"])) if vals.get("port") is not None else None,
                    from_port=parse_int_or_none(str(vals["from_port"])) if vals.get("from_port") is not None else None,
                    to_port=parse_int_or_none(str(vals["to_port"])) if vals.get("to_port") is not None else None,
                    protocol=str(vals.get("protocol") or ""),
                )
                if is_bad:
                    findings.append(
                        Finding(
                            rule_id="RUTF003",
                            severity="critical",
                            provider="yandex",
                            file=rel_file,
                            line=1,
                            resource=res_id,
                            message=f"Открытый ingress {open_label} в `{res_id}` (JSON) на {desc}.",
                            snippet=f"cidr_blocks={cidrs}",
                            recommendation="Сузьте `v4_cidr_blocks`/`v6_cidr_blocks` до доверенных адресов.",
                        )
                    )

    elif res_type in ("sbercloud_networking_secgroup_rule", "cloudru_networking_secgroup_rule"):
        if str(vals.get("direction", "")).lower() == "ingress" and is_open_cidr(str(vals.get("remote_ip_prefix", ""))):
            is_bad, desc = ports_are_dangerous(
                from_port=parse_int_or_none(str(vals["port_range_min"])) if vals.get("port_range_min") is not None else None,
                to_port=parse_int_or_none(str(vals["port_range_max"])) if vals.get("port_range_max") is not None else None,
                ports_str=str(vals["ports"]) if vals.get("ports") is not None else None,
                protocol=str(vals.get("protocol") or ""),
            )
            if is_bad:
                findings.append(
                    Finding(
                        rule_id="RUTF003",
                        severity="critical",
                        provider="cloudru",
                        file=rel_file,
                        line=1,
                        resource=res_id,
                        message=f"Открытый ingress `0.0.0.0/0` в `{res_id}` (JSON) на {desc}.",
                        snippet=f'remote_ip_prefix="{vals.get("remote_ip_prefix")}"',
                        recommendation="Ограничьте `remote_ip_prefix` конкретным CIDR или используйте `remote_group_id`.",
                    )
                )

    # RUTF004: public S3/OBS bucket (acl and anonymous_access_flags)
    if res_type in PUBLIC_BUCKET_TYPES:
        acl_val = str(vals.get("acl") or "").lower()
        if acl_val in PUBLIC_ACLS:
            findings.append(
                Finding(
                    rule_id="RUTF004",
                    severity="critical",
                    provider=provider,
                    file=rel_file,
                    line=1,
                    resource=res_id,
                    message=f"Публичный бакет `{res_id}` (JSON) с `acl = \"{acl_val}\"`.",
                    snippet=f'acl = "{acl_val}"',
                    recommendation='Установите `acl = "private"`.',
                )
            )
        anon_blocks = vals.get("anonymous_access_flags") or []
        if isinstance(anon_blocks, dict):
            anon_blocks = [anon_blocks]
        for ab in anon_blocks:
            if not isinstance(ab, dict):
                continue
            for flag_name in ("read", "list", "config_read"):
                if ab.get(flag_name) is True:
                    findings.append(
                        Finding(
                            rule_id="RUTF004",
                            severity="critical",
                            provider=provider,
                            file=rel_file,
                            line=1,
                            resource=res_id,
                            message=f"Бакет `{res_id}` (JSON) разрешает анонимный доступ (`anonymous_access_flags.{flag_name} = true`).",
                            snippet=f"anonymous_access_flags.{flag_name} = true",
                            recommendation="Отключите анонимные флаги (`read = false`, `list = false`, `config_read = false`).",
                        )
                    )
                    break

    # RUTF005: public DB or k8s master
    if res_type.startswith("yandex_mdb_"):
        hosts = vals.get("host") or []
        if isinstance(hosts, list):
            for h in hosts:
                if isinstance(h, dict) and h.get("assign_public_ip") is True:
                    findings.append(
                        Finding(
                            rule_id="RUTF005",
                            severity="high",
                            provider="yandex",
                            file=rel_file,
                            line=1,
                            resource=res_id,
                            message=f"Включён публичный IP (`assign_public_ip = true`) для Managed DB `{res_id}` (JSON-план).",
                            snippet="host.assign_public_ip = true",
                            recommendation="Установите `assign_public_ip = false`.",
                        )
                    )
                    break

    if res_type == "yandex_kubernetes_cluster":
        masters = vals.get("master") or []
        if isinstance(masters, dict):
            masters = [masters]
        for m in masters:
            if isinstance(m, dict) and m.get("public_ip") is True:
                has_sg = bool(m.get("security_group_ids") or vals.get("security_group_ids"))
                has_wl = bool(m.get("master_whitelist") or m.get("authorized_networks"))
                if not has_sg and not has_wl:
                    findings.append(
                        Finding(
                            rule_id="RUTF005",
                            severity="high",
                            provider="yandex",
                            file=rel_file,
                            line=1,
                            resource=res_id,
                            message=f"Публичный мастер Kubernetes `{res_id}` (JSON-план) без ограничения CIDR/security_group_ids.",
                            snippet="master.public_ip = true",
                            recommendation="Отключите `public_ip` или задайте `security_group_ids`.",
                        )
                    )

    # RUTF006: deletion_protection
    if res_type in DB_DELETION_PROTECTION_TYPES:
        if vals.get("deletion_protection") is not True:
            findings.append(
                Finding(
                    rule_id="RUTF006",
                    severity="high",
                    provider="yandex",
                    file=rel_file,
                    line=1,
                    resource=res_id,
                    message=f"На кластере БД `{res_id}` (JSON-план) не включена защита `deletion_protection = true`.",
                    snippet=f"deletion_protection = {vals.get('deletion_protection')!r}",
                    recommendation="Установите `deletion_protection = true`.",
                )
            )

    # RUTF007: FinOps & reliability
    sched = vals.get("scheduling_policy") or []
    if isinstance(sched, dict):
        sched = [sched]
    is_preempt = vals.get("preemptible") is True or any(
        isinstance(s, dict) and s.get("preemptible") is True for s in sched
    )
    prod_hint = f"{res_name} {vals.get('name', '')} {vals.get('labels', '')} {vals.get('tags', '')} {rel_file}"
    if is_preempt and re.search(r"(?:^|[^a-z0-9])prod(?:uction)?(?:[^a-z0-9]|$)", prod_hint, re.IGNORECASE):
        findings.append(
            Finding(
                rule_id="RUTF007",
                severity="medium",
                provider=provider,
                file=rel_file,
                line=1,
                resource=res_id,
                message=f"Прерываемый инстанс (`preemptible = true`) в prod-ресурсе `{res_id}` (JSON-план).",
                snippet="scheduling_policy.preemptible = true",
                recommendation="Отключите `preemptible` на production-ресурсах.",
            )
        )

    nis = vals.get("network_interface") or []
    if isinstance(nis, dict):
        nis = [nis]
    for ni in nis:
        if isinstance(ni, dict) and ni.get("nat") is True:
            findings.append(
                Finding(
                    rule_id="RUTF007",
                    severity="medium",
                    provider=provider,
                    file=rel_file,
                    line=1,
                    resource=res_id,
                    message=f"Прямой публичный NAT (`nat = true`) на `network_interface` ресурса `{res_id}` (JSON-план).",
                    snippet="network_interface.nat = true",
                    recommendation="Используйте общий NAT Gateway вместо `nat = true` на каждой ВМ.",
                )
            )
            break

    if res_type in BILLABLE_YANDEX_TYPES and not vals.get("labels"):
        findings.append(
            Finding(
                rule_id="RUTF007",
                severity="medium",
                provider="yandex",
                file=rel_file,
                line=1,
                resource=res_id,
                message=f"Отсутствуют FinOps-метки `labels` на ресурсе `{res_id}` (JSON-план).",
                snippet="labels = null",
                recommendation="Добавьте `labels` (`env`, `owner`, `cost_center`).",
            )
        )
    elif res_type in BILLABLE_CLOUDRU_TYPES and not vals.get("tags"):
        findings.append(
            Finding(
                rule_id="RUTF007",
                severity="medium",
                provider="cloudru",
                file=rel_file,
                line=1,
                resource=res_id,
                message=f"Отсутствуют FinOps-теги `tags` на ресурсе `{res_id}` (JSON-план).",
                snippet="tags = null",
                recommendation="Добавьте `tags` (`env`, `owner`, `cost_center`).",
            )
        )


def audit_tf_json_file(
    path: Path,
    rel_file: str,
    findings: list[Finding],
    state: dict[str, Any],
) -> None:
    """Audit a Terraform JSON configuration file (*.tf.json)."""
    raw_text, _ = read_text_auto(path)
    try:
        data = json.loads(raw_text)
    except ValueError:
        return
    if not isinstance(data, dict):
        return

    in_child_module = is_child_module_path(rel_file)
    state["has_tf_files"] = True
    if not in_child_module:
        state["has_root_tf_files"] = True
        if not state.get("first_root_tf_file"):
            state["first_root_tf_file"] = rel_file
            state["first_root_tf_line"] = 1
    if not state.get("first_tf_file"):
        state["first_tf_file"] = rel_file
        state["first_tf_line"] = 1

    # terraform block(s)
    tf_blocks = data.get("terraform") or []
    if isinstance(tf_blocks, dict):
        tf_blocks = [tf_blocks]
    for tb in tf_blocks:
        if not isinstance(tb, dict):
            continue
        state["has_terraform_block"] = True
        backends = tb.get("backend") or []
        if isinstance(backends, dict):
            backends = [backends]
        for bk in backends:
            if isinstance(bk, dict):
                if not in_child_module and bk:
                    state["root_has_backend_block"] = True
                if any(k in ("s3", "http") for k in bk):
                    state["has_remote_backend"] = True
                    if not in_child_module:
                        state["root_has_remote_backend"] = True
        req_provs = tb.get("required_providers") or []
        if isinstance(req_provs, dict):
            req_provs = [req_provs]
        for rp in req_provs:
            if isinstance(rp, dict) and rp:
                loc = (rel_file, 1, "terraform.required_providers")
                state["required_providers_locations"].append(loc)
                if not in_child_module:
                    state["root_required_providers_locations"].append(loc)
                for pname, pcfg in rp.items():
                    ver = pcfg.get("version") if isinstance(pcfg, dict) else (pcfg if isinstance(pcfg, str) else None)
                    prov_tag = "yandex" if "yandex" in pname.lower() else (
                        "cloudru" if any(x in pname.lower() for x in ("sbercloud", "cloudru")) else "common"
                    )
                    if not ver or not is_version_pinned(str(ver)):
                        findings.append(
                            Finding(
                                rule_id="RUTF008",
                                severity="medium",
                                provider=prov_tag,
                                file=rel_file,
                                line=1,
                                resource=f"required_providers.{pname}",
                                message=f"Для провайдера `{pname}` не зафиксирована строгая версия в `required_providers`.",
                                snippet=f"{pname}.version = {ver!r}",
                                recommendation='Зафиксируйте версию провайдера, например `~> 0.129.0` или `= X.Y.Z`.',
                            )
                        )

    # provider block(s)
    providers = data.get("provider") or []
    if isinstance(providers, dict):
        providers = [providers]
    for pblock in providers:
        if isinstance(pblock, dict) and pblock:
            state["has_provider_block"] = True
            if not in_child_module:
                state["root_has_provider_block"] = True
            for pname, pvals_raw in pblock.items():
                pvals_list = pvals_raw if isinstance(pvals_raw, list) else [pvals_raw]
                for pvals in pvals_list:
                    if not isinstance(pvals, dict):
                        continue
                    for k, v in pvals.items():
                        if isinstance(v, str) and v.strip():
                            if k.lower() in SECRET_KEYS or PEM_RE.search(v) or YC_SECRET_TOKEN_RE.search(v):
                                findings.append(
                                    Finding(
                                        rule_id="RUTF002",
                                        severity="critical",
                                        provider=detect_provider_from_type(pname + "_"),
                                        file=rel_file,
                                        line=1,
                                        resource=f"provider.{pname}.{k}",
                                        message=f"Обнаружен захардкоженный секрет `{k}` в `.tf.json` провайдере `{pname}`.",
                                        snippet=f'{k} = "{mask_secret_value(v)}"',
                                        recommendation="Удалите секрет из конфигурации провайдера и используйте переменные окружения или Lockbox.",
                                    )
                                )

    # variable block(s)
    variables = data.get("variable") or []
    if isinstance(variables, dict):
        variables = [variables]
    for vblock in variables:
        if not isinstance(vblock, dict):
            continue
        for vname, vcfg in vblock.items():
            if isinstance(vcfg, dict) and vname.lower() in SECRET_KEYS:
                dval = vcfg.get("default")
                if isinstance(dval, str) and dval.strip():
                    findings.append(
                        Finding(
                            rule_id="RUTF002",
                            severity="critical",
                            provider="common",
                            file=rel_file,
                            line=1,
                            resource=f"variable.{vname}",
                            message=f"Обнаружен захардкоженный секрет в `default` переменной `{vname}` (.tf.json).",
                            snippet=f'default = "{mask_secret_value(dval)}"',
                            recommendation="Удалите `default` у секретной переменной и пометьте `sensitive = true`.",
                        )
                    )

    # resource block(s)
    resources = data.get("resource") or []
    if isinstance(resources, dict):
        resources = [resources]
    for rblock in resources:
        if not isinstance(rblock, dict):
            continue
        for rtype, instances in rblock.items():
            if not isinstance(instances, dict):
                continue
            for rname, rvals_raw in instances.items():
                rvals_list = rvals_raw if isinstance(rvals_raw, list) else [rvals_raw]
                for rvals in rvals_list:
                    if isinstance(rvals, dict):
                        state["has_resources"] = True
                        _audit_json_resource(rtype, rname, f"{rtype}.{rname}", rvals, rel_file, findings)


def analyze_target(target: Path) -> tuple[dict[str, Any], list[Finding]]:
    """Run full audit on target file or directory."""
    files = discover_files(target)
    base_dir = target if target.is_dir() else target.parent

    findings: list[Finding] = []
    rc_texts: list[str] = []
    rc_files_read: set[Path] = set()
    state: dict[str, Any] = {
        "has_terraform_block": False,
        "has_provider_block": False,
        "root_has_provider_block": False,
        "root_has_backend_block": False,
        "has_resources": False,
        "has_remote_backend": False,
        "root_has_remote_backend": False,
        "has_tf_files": False,
        "has_root_tf_files": False,
        "is_json_plan": False,
        "first_tf_file": "",
        "first_tf_line": 1,
        "first_root_tf_file": "",
        "first_root_tf_line": 1,
        "required_providers_locations": [],
        "root_required_providers_locations": [],
    }

    rel_files: list[str] = []
    for fpath in files:
        try:
            rel = str(fpath.relative_to(base_dir)).replace("\\", "/")
        except ValueError:
            rel = fpath.name
        rel_files.append(rel)

        name_lower = fpath.name.lower()
        if name_lower in TERRAFORMRC_NAMES:
            text, _ = read_text_auto(fpath)
            rc_texts.append(text)
            rc_files_read.add(fpath)
        elif name_lower.endswith(".tf.json"):
            audit_tf_json_file(fpath, rel, findings, state)
        elif fpath.suffix.lower() == ".tfvars":
            raw_text, _ = read_text_auto(fpath)
            stripped = strip_hcl_comments(raw_text)
            scan_hcl_secrets(raw_text, stripped, rel, findings)
        elif fpath.suffix.lower() == ".tf":
            state["has_tf_files"] = True
            audit_tf_file(fpath, rel, findings, state)
        elif fpath.suffix.lower() == ".json":
            audit_json_plan(fpath, rel, findings, state)

    rc_texts.extend(collect_external_terraformrc_texts(base_dir, rc_files_read))

    # Determine whether target is a root stack vs a reusable child module.
    # A reusable child module lives under modules/ or has only variables.tf/main.tf/versions.tf
    # without a root provider block or backend block.
    target_under_modules = "modules" in [p.lower() for p in target.parts[-3:-1]]
    is_root_stack = (
        state["is_json_plan"]
        or (
            not target_under_modules
            and (state["root_has_provider_block"] or state["root_has_backend_block"])
        )
    )

    # Project-level RUTF001: required_providers without Russian network_mirror (root stack only)
    if is_root_stack and state["root_required_providers_locations"] and not has_ru_network_mirror(rc_texts):
        rp_file, rp_line, rp_snippet = state["root_required_providers_locations"][0]
        findings.append(
            Finding(
                rule_id="RUTF001",
                severity="high",
                provider="common",
                file=rp_file,
                line=rp_line,
                resource="terraform.required_providers",
                message="Объявлен `required_providers`, но не найден `.terraformrc`/`terraform.rc` с российским `network_mirror` (Yandex Cloud / Cloud.ru).",
                snippet=mask_snippet(rp_snippet),
                recommendation='Добавьте `.terraformrc` с `provider_installation { network_mirror { url = "https://terraform-mirror.yandexcloud.net/" } }` (или `https://terraform.cloud.ru/`), чтобы `terraform init` не блокировался из РФ.',
            )
        )

    # Project-level RUTF008: missing remote backend ("s3" or "http") on root stacks (skip reusable child modules)
    if state["has_root_tf_files"] and is_root_stack and not state["root_has_remote_backend"]:
        findings.append(
            Finding(
                rule_id="RUTF008",
                severity="medium",
                provider="common",
                file=state["first_root_tf_file"] or state["first_tf_file"] or (rel_files[0] if rel_files else ""),
                line=state["first_root_tf_line"] or state["first_tf_line"],
                resource="terraform.backend",
                message='Не настроен удалённый `backend "s3"` или `backend "http"` для хранения state-файла (используется локальный state).',
                snippet='terraform { backend "s3" { ... } }',
                recommendation='Настройте удалённый `backend "s3"` (Yandex Object Storage / Cloud.ru OBS) или `backend "http"` (GitVerse / GitLab Terraform State) с блокировками состояния.',
            )
        )

    # Project-level RUTF008: missing root required_providers (child modules/*/versions.tf must NOT mask missing root required_providers)
    if (
        state["has_root_tf_files"]
        and is_root_stack
        and not state["is_json_plan"]
        and not state["root_required_providers_locations"]
    ):
        findings.append(
            Finding(
                rule_id="RUTF008",
                severity="medium",
                provider="common",
                file=state["first_root_tf_file"] or state["first_tf_file"] or (rel_files[0] if rel_files else ""),
                line=state["first_root_tf_line"] or state["first_tf_line"],
                resource="terraform.required_providers",
                message="В корневом стеке Terraform отсутствует блок `terraform { required_providers { ... } }` с фиксацией версий провайдеров.",
                snippet="terraform { required_providers { ... } }",
                recommendation='Добавьте в корневой модуль блок `terraform { required_providers { ... } }` с зафиксированными версиями (`~> X.Y.Z`).',
            )
        )

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.rule_id, f.file, f.line, f.resource))

    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    by_rule: dict[str, int] = {}
    by_provider: dict[str, int] = {"yandex": 0, "cloudru": 0, "common": 0}

    for f in findings:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1
        by_provider[f.provider] = by_provider.get(f.provider, 0) + 1

    report = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "target": target.as_posix(),
        "files_scanned": rel_files,
        "summary": {
            "total_findings": len(findings),
            "by_severity": by_severity,
            "by_rule": dict(sorted(by_rule.items())),
            "by_provider": by_provider,
            "strict_failed": (by_severity["critical"] + by_severity["high"]) > 0,
        },
        "findings": [asdict(f) for f in findings],
    }
    return report, findings


def render_markdown(report: dict[str, Any], findings: list[Finding]) -> str:
    """Render structured Russian Markdown report (no em-dash)."""
    summary = report["summary"]
    sev = summary["by_severity"]
    lines: list[str] = [
        "# Отчёт аудита Terraform (Yandex Cloud / Cloud.ru)",
        "",
        f"- **Инструмент:** `{report['tool']}` v{report['version']}",
        f"- **Цель проверки:** `{report['target']}`",
        f"- **Проверено файлов:** {len(report['files_scanned'])}",
        f"- **Всего замечаний:** {summary['total_findings']}",
        "",
        "## Сводка по критичности",
        "",
        "| Критичность | Количество |",
        "| --- | ---: |",
        f"| critical | {sev['critical']} |",
        f"| high | {sev['high']} |",
        f"| medium | {sev['medium']} |",
        f"| low | {sev['low']} |",
        "",
    ]

    if summary["by_rule"]:
        lines.extend(
            [
                "## Сводка по правилам",
                "",
                "| Правило | Количество |",
                "| --- | ---: |",
            ]
        )
        for rid, cnt in summary["by_rule"].items():
            lines.append(f"| `{rid}` | {cnt} |")
        lines.append("")

    if not findings:
        lines.append("Нарушений по правилам `RUTF001`..`RUTF008` не обнаружено.")
        return "\n".join(lines) + "\n"

    lines.append("## Детализация замечаний")
    lines.append("")
    for level in ("critical", "high", "medium", "low"):
        group = [f for f in findings if f.severity == level]
        if not group:
            continue
        lines.append(f"### Уровень: `{level}` ({len(group)})")
        lines.append("")
        for item in group:
            lines.append(
                f"- **[{item.rule_id}]** `{item.file}:{item.line}` (`{item.resource}`, провайдер: `{item.provider}`): {item.message}"
            )
            if item.snippet:
                lines.append(f"  - Фрагмент: `{item.snippet}`")
            lines.append(f"  - Рекомендация: {item.recommendation}")
        lines.append("")

    return "\n".join(lines)


def write_reports(out_dir: Path, report: dict[str, Any], findings: list[Finding]) -> None:
    """Write JSON, Markdown, and CSV reports to out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / "ru_terraform_audit.json"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    md_path = out_dir / "ru_terraform_audit.md"
    md_path.write_text(render_markdown(report, findings), encoding="utf-8")

    csv_path = out_dir / "ru_terraform_audit.csv"
    fieldnames = [
        "rule_id",
        "severity",
        "provider",
        "file",
        "line",
        "resource",
        "message",
        "snippet",
        "recommendation",
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for item in findings:
            row = asdict(item)
            safe_row = {k: sanitize_csv_cell(v) for k, v in row.items()}
            writer.writerow(safe_row)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Static Terraform & JSON plan auditor for Yandex Cloud and Cloud.ru (SberCloud)."
    )
    parser.add_argument("--target", required=True, type=Path, help="Path to Terraform file, JSON plan, or directory")
    parser.add_argument("--out-dir", required=True, type=Path, help="Directory to write audit reports")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Return exit code 2 if any critical or high findings are detected",
    )
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 1

    target: Path = args.target
    if not target.exists():
        print(f"Error: target path does not exist: {target}", file=sys.stderr)
        return 1

    files = discover_files(target)
    if not files:
        print(f"Error: no supported Terraform files (.tf, .tfvars, .terraformrc, plan JSON) found in: {target}", file=sys.stderr)
        return 1

    report, findings = analyze_target(target)
    write_reports(args.out_dir, report, findings)

    summary = report["summary"]
    sev = summary["by_severity"]
    print(
        f"Scanned {len(report['files_scanned'])} file(s): "
        f"{summary['total_findings']} finding(s) "
        f"(critical={sev['critical']}, high={sev['high']}, medium={sev['medium']}, low={sev['low']}). "
        f"Reports written to {args.out_dir}"
    )

    if args.strict and summary["strict_failed"]:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
