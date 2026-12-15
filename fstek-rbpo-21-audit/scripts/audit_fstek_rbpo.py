#!/usr/bin/env python3
"""Deterministic static auditor for GOST R 56939-2024 (RBPO) and FSTEC Order No. 21 (UZ-1..UZ-4)."""
from __future__ import annotations

import argparse
import ast
import csv
import datetime as dt
import json
import re
import sys
from dataclasses import asdict, dataclass
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from typing import Any

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]

TOOL_NAME = "fstek-rbpo-21-audit"
TOOL_VERSION = "1.0.0"

SOURCE_EXTENSIONS = {
    ".py",
    ".js",
    ".ts",
    ".tsx",
    ".jsx",
    ".go",
    ".java",
    ".kt",
    ".cs",
    ".php",
    ".rb",
    ".rs",
    ".c",
    ".cpp",
}
BACKEND_EXTENSIONS = {".py", ".go", ".java", ".kt", ".cs", ".php", ".rb", ".rs", ".c", ".cpp"}
FRONTEND_ONLY_EXTENSIONS = {".tsx", ".jsx"}

SKIP_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    "__pycache__",
    "sample_output",
    "tests",
    ".venv",
    "venv",
    ".pytest_cache",
    "dist",
    "build",
}

TEST_SCAN_SKIP_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    "__pycache__",
    "sample_output",
    ".venv",
    "venv",
    ".pytest_cache",
    "dist",
    "build",
}

MANIFEST_LOCKFILES: dict[str, tuple[str, ...]] = {
    "package.json": ("package-lock.json", "yarn.lock", "pnpm-lock.yaml"),
    "pyproject.toml": ("poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock"),
    "Cargo.toml": ("Cargo.lock",),
    "go.mod": ("go.sum",),
}

# Real SAST/SCA security tools (excluding pure style formatters like flake8 / ruff format)
CI_SECURITY_TOOLS_RE = re.compile(
    r"(?:\b(?:bandit|semgrep|gosec|trivy|pip-audit|npm\s+audit|gitleaks|svace|sonarqube|sonar-scanner|codeql|cargo-audit|govulncheck|snyk|checkov|grype|osv-scanner|brakeman)\b|\bruff\s+check[^\r\n]*(?:--select|--extend-select)(?:=|\s+)[^\r\n#]*(?<![A-Za-z0-9])(?:S\d*|ALL)(?![A-Za-z0-9]))",
    re.IGNORECASE,
)
RUFF_CHECK_RE = re.compile(r"\bruff\s+check\b", re.IGNORECASE)
RUFF_CONFIG_SECURITY_RE = re.compile(
    r"""(?ms)^\s*(?:extend-)?select\s*=\s*\[[^\]]*["'](?:S\d*|ALL)["']"""
)

# RBPO003 patterns
WEAK_HASH_RE = re.compile(
    r"\b(?:hashlib\.(?:md5|sha1)|createHash\s*\(\s*['\"](?:md5|sha1)['\"]|md5\s*\(|sha1\s*\(|MessageDigest\.getInstance\s*\(\s*['\"](?:MD5|SHA-?1)['\"]|crypto/(?:md5|sha1))\b",
    re.IGNORECASE,
)
PASSWORD_CONTEXT_RE = re.compile(
    r"\b(?:password|passwd|pwd|pass_hash|hash_pass|user_pass|secret_pass|auth_pass|credentials)\b",
    re.IGNORECASE,
)
DISABLED_TLS_RE = re.compile(
    r"(?:verify\s*=\s*False\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0['\"]?|InsecureSkipVerify\s*[:=]\s*true\b|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)\b|rejectUnauthorized\s*:\s*false\b)",
    re.IGNORECASE,
)
# Snake/camel-aware boundaries (kept case-sensitive; keyword group uses inline (?i:...))
_SECRET_L = r"(?:(?<![A-Za-z0-9])|(?<=_)|(?<=[a-z])(?=[A-Z]))"
_SECRET_R = r"(?:(?![A-Za-z0-9])|(?=_)|(?<=[a-z])(?=[A-Z]))"
SECRET_FIELD_KW = (
    r"(?i:password|passwd|pwd|secret|token|jwt_?secret|jwt_?key|auth_?secret|"
    r"secret_?key|token_?secret|signing_?key|api_?key|access_?key|private_?key|authorization)"
)
PLACEHOLDER_SECRET_RE = re.compile(
    r"^(?:<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\}|%[a-z]|(?:changeme|change[_-]?me|replace[_-]?me|placeholder|your[_-][a-z0-9_-]*|example(?:[_-][a-z0-9_-]*)?|dummy(?:[_-][a-z0-9_-]*)?|fake(?:[_-][a-z0-9_-]*)?|test(?:[_-][a-z0-9_-]*)?|sample|redacted|masked|none|null|todo|not[_-]?set|x{4,}|\*{4,}))$",
    re.IGNORECASE,
)
HARDCODED_SECRET_ASSIGN_RE = re.compile(
    rf"{_SECRET_L}{SECRET_FIELD_KW}{_SECRET_R}['\"]?\s*[:=]\s*['\"]([^'\"\r\n]{{4,}})['\"]"
)
HARDCODED_JWT_CALL_RE = re.compile(
    r"\bjwt\.(?:encode|sign)\s*\([^,\r\n]+,\s*['\"]([^'\"\r\n]{4,})['\"]",
    re.IGNORECASE,
)
DEBUG_ENABLED_RE = re.compile(
    r"(?:\bDEBUG\s*=\s*True\b|\bAPP_DEBUG\s*=\s*(?:true|1|['\"]true['\"])|\.run\s*\([^)\r\n]*\bdebug\s*=\s*True\b)",
    re.IGNORECASE,
)

# RBPO004 patterns
DECL_EVAL_EXEC_RE = re.compile(
    r"(?:"
    r"\b(?:async\s+)?def\s+(?:eval|exec)\s*\([^)]*\)"
    r"|\b(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+(?:eval|exec)\s*\([^)]*\)"
    r"|\bfunc\s+(?:\([^)]*\)\s*)?(?:eval|exec)\s*\([^)]*\)"
    r"|\b(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+(?:eval|exec)\s*(?:<[^>]*>)?\s*\([^)]*\)"
    r"|\b(?:(?:public|private|protected|internal|static|final|abstract|override|async|virtual|synchronized)\s+)+(?:[A-Za-z0-9_<>\[\],.?]+\s+)?(?:eval|exec)\s*\([^)]*\)"
    r"|^\s*(?:async\s+)?(?:eval|exec)\s*\([^)]*\)\s*(?::\s*[A-Za-z0-9_<>\[\]|&?.\s]+)?\s*\{"
    r")"
)
DANGEROUS_EVAL_EXEC_RE = re.compile(
    r"(?:(?<![.\w])(?:eval|exec|shell_exec)\s*\(|\b(?:builtins\.(?:eval|exec)|os\.(?:system|popen)|child_process\.(?:exec|execSync))\s*\()"
)
PICKLE_LOAD_RE = re.compile(r"\bpickle\.loads?\s*\(")
YAML_LOAD_RE = re.compile(r"\byaml\.load\s*\(")
YAML_SAFE_LOADER_RE = re.compile(r"\b(?:SafeLoader|CSafeLoader|BaseLoader)\b")
SUBPROCESS_SHELL_RE = re.compile(
    r"\bsubprocess\.(?:run|Popen|call|check_call|check_output)\s*\([^)\r\n]*\bshell\s*=\s*True\b"
)
RAW_SQL_FSTRING_RE = re.compile(
    r"""(?:f"[^"\r\n]*\b(?:SELECT|UPDATE|DELETE|INSERT)\b[^"\r\n]*\{[^}]+\}|f'[^'\r\n]*\b(?:SELECT|UPDATE|DELETE|INSERT)\b[^'\r\n]*\{[^}]+\}|`[^`\r\n]*\b(?:SELECT|UPDATE|DELETE|INSERT)\b[^`\r\n]*\$\{[^}]+\})""",
    re.IGNORECASE,
)

# RBPO005 patterns
LOG_CALL_RE = re.compile(
    r"\b(?:(?:logger|logging|log|structlog|console)\.(?:debug|info|warn|warning|error|critical|exception|fatal|log)|print)\s*\((.*)\)",
    re.IGNORECASE,
)
SENSITIVE_FMT_PLACEHOLDER_RE = re.compile(
    rf"{_SECRET_L}{SECRET_FIELD_KW}{_SECRET_R}\s*[:=]\s*(?:%[sdfirx]|\{{[^}}]*\}}|\$\{{[^}}]+\}})"
)
SENSITIVE_INTERP_RE = re.compile(
    rf"\{{[^}}\r\n]*{_SECRET_L}{SECRET_FIELD_KW}{_SECRET_R}[^}}\r\n]*\}}"
)
SENSITIVE_IDENT_RE = re.compile(rf"{_SECRET_L}{SECRET_FIELD_KW}{_SECRET_R}")
QUOTED_LITERAL_RE = re.compile(r"""(?:f|r|b|u|fr|rf)?(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)""", re.IGNORECASE)
LOGGING_PRESENCE_RE = re.compile(
    r"\b(?:import\s+logging|from\s+logging\b|getLogger\s*\(|logger\.|logging\.|log\.|structlog|audit_log|slog\.|logrus|zap\.|winston|pino|log4j|ILogger|LoggerFactory|syslog|Monolog|Rails\.logger)\b"
)

TEST_FILE_PATTERNS = (
    re.compile(r"^test_.*\.py$", re.IGNORECASE),
    re.compile(r".*_test\.py$", re.IGNORECASE),
    re.compile(r".*_test\.go$", re.IGNORECASE),
    re.compile(r".*\.(?:spec|test)\.(?:ts|tsx|js|jsx)$", re.IGNORECASE),
    re.compile(r".*Test\.java$"),
    re.compile(r".*Tests?\.cs$"),
    re.compile(r".*Test\.php$"),
    re.compile(r".*_(?:test|spec)\.rb$", re.IGNORECASE),
)

CONTROL_CATALOG: dict[str, dict[str, str]] = {
    "RBPO001": {
        "standard": "ГОСТ Р 56939-2024 п. 5.10/5.13",
        "title": "CI/CD и автоматический статический/композиционный анализ (SAST/SCA)",
    },
    "RBPO002": {
        "standard": "ГОСТ Р 56939-2024 п. 5.13 / АНЗ",
        "title": "Воспроизводимость сборки и фиксация зависимостей (lock-файлы)",
    },
    "RBPO003": {
        "standard": "ФСТЭК № 21 ИАФ/ЗИС",
        "title": "Криптографическая стойкость, TLS, секреты и отладочные режимы",
    },
    "RBPO004": {
        "standard": "ГОСТ Р 56939-2024 п. 5.6/5.11",
        "title": "Защита от опасного выполнения, десериализации и SQL-инъекций",
    },
    "RBPO005": {
        "standard": "ФСТЭК № 21 РСБ",
        "title": "Регистрация событий безопасности без утечки учетных данных",
    },
    "RBPO006": {
        "standard": "ГОСТ Р 56939-2024 п. 5.24",
        "title": "Политика раскрытия уязвимостей (SECURITY.md) и автотесты",
    },
}

UZ_DESCRIPTIONS: dict[int, str] = {
    1: "УЗ-1 (максимальный уровень защищенности ИСПДн)",
    2: "УЗ-2 (высокий уровень защищенности ИСПДн)",
    3: "УЗ-3 (базовый/средний уровень защищенности ИСПДн)",
    4: "УЗ-4 (минимальный уровень защищенности ИСПДн)",
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


@dataclass
class Finding:
    rule_id: str
    severity: str
    standard_ref: str
    file: str
    line: int
    message: str
    evidence: str
    remediation: str


def sanitize_csv_cell(value: Any) -> str:
    """Protect CSV cells from CSV Formula Injection (DDE / spreadsheet formulas)."""
    text = str(value if value is not None else "")
    cleaned = text.replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    stripped = cleaned.lstrip(" ")
    if cleaned.startswith(CSV_FORMULA_PREFIXES) or stripped.startswith(CSV_FORMULA_PREFIXES):
        return "'" + cleaned
    return cleaned


def _read_text_safe(path: Path) -> str:
    raw = path.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return raw.decode("utf-16").replace("\x00", "")
        except UnicodeDecodeError:
            pass
    for enc in ("utf-8-sig", "utf-8", "cp1251"):
        try:
            return raw.decode(enc).replace("\x00", "")
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1", errors="replace").replace("\x00", "")


def _rel_posix(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def _safe_target_display(target: Path) -> str:
    """Return a relative target path (never an absolute host filesystem path)."""
    try:
        rel = target.resolve().relative_to(Path.cwd().resolve()).as_posix()
        return rel if rel and rel != "." else target.name
    except ValueError:
        return target.name


_TRIPLE_QUOTE_DOCSTRING_RE = re.compile(
    r"""(?ms)^[ \t]*(?:r|u|b|f|fr|rf)?(?:\"\"\".*?\"\"\"|'''.*?''')"""
)


def _python_docstring_lines(content: str) -> set[int]:
    """Return 1-based line numbers belonging to Python module/class/function docstrings."""
    doc_lines: set[int] = set()
    clean_content = content.replace("\x00", "")
    try:
        tree = ast.parse(clean_content)
    except (SyntaxError, ValueError):
        for m in _TRIPLE_QUOTE_DOCSTRING_RE.finditer(clean_content):
            start_ln = clean_content.count("\n", 0, m.start()) + 1
            end_ln = clean_content.count("\n", 0, m.end()) + 1
            for ln in range(start_ln, end_ln + 1):
                doc_lines.add(ln)
        return doc_lines
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if (
                node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and isinstance(node.body[0].value.value, str)
            ):
                expr = node.body[0]
                end_ln = getattr(expr, "end_lineno", expr.lineno) or expr.lineno
                for ln in range(expr.lineno, end_ln + 1):
                    doc_lines.add(ln)
    return doc_lines


def _strip_inline_comment(line: str, ext: str) -> str:
    """Strip trailing # or // comments outside quoted string literals."""
    use_hash = ext in (".py", ".rb", ".php")
    use_slashes = ext in (".js", ".ts", ".tsx", ".jsx", ".go", ".java", ".kt", ".cs", ".php", ".rs", ".c", ".cpp")
    in_quote: str | None = None
    escaped = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if in_quote is not None:
            if ch == "\\" and in_quote != "`":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
            i += 1
            continue
        if use_hash and ch == "#":
            return line[:i].rstrip()
        if use_slashes and ch == "/" and i + 1 < n and line[i + 1] == "/":
            return line[:i].rstrip()
        i += 1
    return line


def _is_test_file(path: Path) -> bool:
    return any(pat.match(path.name) for pat in TEST_FILE_PATTERNS)


def _has_sensitive_log_leak(line: str) -> bool:
    """Detect logging/print of secret values while allowing static audit messages."""
    m = LOG_CALL_RE.search(line)
    if not m:
        return False
    args_str = m.group(1)
    if SENSITIVE_FMT_PLACEHOLDER_RE.search(args_str):
        return True
    if SENSITIVE_INTERP_RE.search(args_str):
        return True
    non_string_args = QUOTED_LITERAL_RE.sub("", args_str)
    if SENSITIVE_IDENT_RE.search(non_string_args):
        return True
    return False


def _pyproject_has_dependencies(path: Path) -> bool:
    """Return True if pyproject.toml declares non-empty dependency sections (not tool-only or dependencies = [])."""
    text = _read_text_safe(path)
    if tomllib is not None:
        try:
            data = tomllib.loads(text)
            project = data.get("project") if isinstance(data.get("project"), dict) else {}
            if isinstance(project.get("dependencies"), list) and len(project["dependencies"]) > 0:
                return True
            opt_deps = project.get("optional-dependencies")
            if isinstance(opt_deps, dict) and any(isinstance(v, list) and len(v) > 0 for v in opt_deps.values()):
                return True
            tool = data.get("tool") if isinstance(data.get("tool"), dict) else {}
            poetry = tool.get("poetry") if isinstance(tool.get("poetry"), dict) else {}
            poetry_deps = poetry.get("dependencies")
            if isinstance(poetry_deps, dict) and any(k.lower() != "python" for k in poetry_deps.keys()):
                return True
            poetry_groups = poetry.get("group")
            if isinstance(poetry_groups, dict):
                for grp in poetry_groups.values():
                    if isinstance(grp, dict) and isinstance(grp.get("dependencies"), dict) and grp["dependencies"]:
                        return True
            pdm = tool.get("pdm") if isinstance(tool.get("pdm"), dict) else {}
            pdm_deps = pdm.get("dependencies")
            if isinstance(pdm_deps, (list, dict)) and len(pdm_deps) > 0:
                return True
            dep_groups = data.get("dependency-groups")
            if isinstance(dep_groups, dict) and any(isinstance(v, list) and len(v) > 0 for v in dep_groups.values()):
                return True
            return False
        except Exception:
            pass
    if re.search(r"""(?ms)^\s*dependencies\s*=\s*\[\s*["']""", text):
        return True
    if re.search(r"(?m)^\[(?:project\.optional-dependencies|tool\.poetry\.dependencies|tool\.poetry\.group\.[^]]+\.dependencies|tool\.pdm\.dependencies|dependency-groups)\]", text):
        return True
    return False


def _parse_requirements_entries(path: Path) -> list[str]:
    """Extract logical requirement strings from a requirements*.txt file (joining backslash continuations)."""
    raw_lines = _read_text_safe(path).splitlines()
    entries: list[str] = []
    idx = 0
    while idx < len(raw_lines):
        buf: list[str] = []
        while idx < len(raw_lines):
            code = raw_lines[idx].split("#", 1)[0].rstrip()
            idx += 1
            if code.endswith("\\"):
                buf.append(code[:-1].strip())
            else:
                buf.append(code.strip())
                break
        combined = " ".join(p for p in buf if p).strip()
        if not combined:
            continue
        cleaned = re.sub(
            r"\s+--(?:hash|global-option|install-option|config-settings)(?:=|\s+)\S+",
            "",
            combined,
        ).strip()
        if not cleaned or cleaned.startswith(("-", "--")):
            continue
        entries.append(cleaned)
    return entries


def _is_requirement_pinned(req: str) -> bool:
    """Require exact == pinning on the requirement specifier part before ';' environment markers."""
    spec_part = req.split(";", 1)[0].strip()
    return "==" in spec_part and "*" not in spec_part


def _is_requirements_file_pinned(path: Path) -> tuple[bool, int]:
    """Return (all_pinned, entry_count) for a requirements*.txt file."""
    entries = _parse_requirements_entries(path)
    if not entries:
        return (True, 0)
    return (all(_is_requirement_pinned(e) for e in entries), len(entries))


def _has_pinned_requirements(directory: Path) -> bool:
    """Return True if directory contains a requirements*.txt with pinned == versions."""
    if not directory.is_dir():
        return False
    for candidate in sorted(directory.iterdir()):
        if not candidate.is_file():
            continue
        if not re.match(r"^requirements.*\.txt$", candidate.name, re.IGNORECASE):
            continue
        all_pinned, count = _is_requirements_file_pinned(candidate)
        if count > 0 and all_pinned:
            return True
    return False


def _is_pure_frontend_repo(root: Path, source_files: list[Path]) -> bool:
    """Return True if repo contains only frontend UI files (no backend code)."""
    if not source_files:
        return False
    exts = {p.suffix.lower() for p in source_files}
    if exts & BACKEND_EXTENSIONS:
        return False
    if exts.issubset(FRONTEND_ONLY_EXTENSIONS):
        return True
    # Only .js/.ts/.jsx/.tsx: check package.json for frontend-only vs Node backend
    pkg_json = root / "package.json"
    if pkg_json.is_file():
        try:
            data = json.loads(_read_text_safe(pkg_json))
            all_deps = set()
            for sec in ("dependencies", "devDependencies"):
                if isinstance(data.get(sec), dict):
                    all_deps.update(k.lower() for k in data[sec].keys())
            frontend_markers = {"react", "react-dom", "vue", "svelte", "@angular/core", "vite", "next", "nuxt"}
            backend_markers = {"express", "fastify", "koa", "@nestjs/core", "@hapi/hapi"}
            if (all_deps & frontend_markers) and not (all_deps & backend_markers):
                return True
        except Exception:
            pass
    return False


def _is_comment_line(line: str) -> bool:
    stripped = line.strip()
    return (
        not stripped
        or stripped.startswith("#")
        or stripped.startswith("//")
        or stripped.startswith("/*")
        or stripped.startswith("*")
    )


def _find_ci_workflows(root: Path) -> list[Path]:
    workflows: list[Path] = []
    for rel_dir in (".gitverse/workflows", ".github/workflows"):
        wf_dir = root / rel_dir
        if wf_dir.is_dir():
            for p in sorted(wf_dir.iterdir()):
                if p.is_file() and p.suffix.lower() in (".yml", ".yaml"):
                    workflows.append(p)
    for rel_file in (".gitlab-ci.yml", ".gitlab-ci.yaml"):
        candidate = root / rel_file
        if candidate.is_file():
            workflows.append(candidate)
    return workflows


def _iter_repo_files(root: Path, skip_dirs: set[str]) -> list[Path]:
    files: list[Path] = []
    for path in sorted(root.rglob("*")):
        rel_parts = path.relative_to(root).parts
        if any(part in skip_dirs for part in rel_parts[:-1]):
            continue
        if path.is_file():
            files.append(path)
    return files


def _strip_yaml_comments(content: str) -> str:
    """Strip YAML # comments (full-line and inline after whitespace) before CI scanning."""
    return re.sub(r"(?m)(?:^|[ \t]+)#.*$", "", content)


def _has_ruff_security_config(root: Path) -> bool:
    """Return True if pyproject.toml / ruff.toml / .ruff.toml enables Ruff S/S101/ALL rules."""
    for cfg_name in ("pyproject.toml", "ruff.toml", ".ruff.toml"):
        cfg_path = root / cfg_name
        if not cfg_path.is_file():
            continue
        text = _read_text_safe(cfg_path)
        if RUFF_CONFIG_SECURITY_RE.search(text):
            return True
    return False


def _check_rbpo001_ci_sast(root: Path) -> tuple[list[Finding], dict[str, Any]]:
    workflows = _find_ci_workflows(root)
    findings: list[Finding] = []
    matched_tools: list[str] = []

    if not workflows:
        findings.append(
            Finding(
                rule_id="RBPO001",
                severity="critical",
                standard_ref=CONTROL_CATALOG["RBPO001"]["standard"],
                file=".",
                line=0,
                message="Отсутствует CI/CD-конвейер (.gitverse/workflows, .gitlab-ci.yml или .github/workflows).",
                evidence="CI workflow files not found",
                remediation="Добавьте CI/CD-конвейер (например, .gitverse/workflows/ci.yml) с шагами SAST/SCA (bandit, semgrep, ruff check --select S, gosec, trivy, pip-audit, npm audit, gitleaks, svace).",
            )
        )
        return findings, {"ci_workflows_found": 0, "ci_security_tools": []}

    ruff_cfg_enabled = _has_ruff_security_config(root)
    for wf in workflows:
        content = _strip_yaml_comments(_read_text_safe(wf))
        for m in CI_SECURITY_TOOLS_RE.finditer(content):
            tool = re.sub(r"\s+", " ", m.group(0).lower())
            if tool not in matched_tools:
                matched_tools.append(tool)
        if ruff_cfg_enabled and RUFF_CHECK_RE.search(content):
            if "ruff check (select=s)" not in matched_tools:
                matched_tools.append("ruff check (select=s)")

    if not matched_tools:
        first_wf = _rel_posix(workflows[0], root)
        wf_list = ", ".join(_rel_posix(w, root) for w in workflows)
        findings.append(
            Finding(
                rule_id="RBPO001",
                severity="critical",
                standard_ref=CONTROL_CATALOG["RBPO001"]["standard"],
                file=first_wf,
                line=1,
                message="В CI/CD-конвейере отсутствуют шаги SAST/SCA/линтера безопасности.",
                evidence=f"Checked workflows without security tools: {wf_list}",
                remediation="Добавьте в CI минимум один инструмент SAST/SCA: bandit, semgrep, ruff check --select S (или select = [\"S\"] в pyproject.toml), gosec, trivy, pip-audit, npm audit, gitleaks или svace.",
            )
        )

    return findings, {"ci_workflows_found": len(workflows), "ci_security_tools": sorted(matched_tools)}


def _check_rbpo002_lockfiles(root: Path, files: list[Path]) -> tuple[list[Finding], int]:
    findings: list[Finding] = []
    manifests_checked = 0

    for path in files:
        if path.name.lower() == "requirements.txt":
            all_pinned, count = _is_requirements_file_pinned(path)
            if count > 0:
                manifests_checked += 1
                if not all_pinned:
                    rel = _rel_posix(path, root)
                    findings.append(
                        Finding(
                            rule_id="RBPO002",
                            severity="critical",
                            standard_ref=CONTROL_CATALOG["RBPO002"]["standard"],
                            file=rel,
                            line=1,
                            message="Файл requirements.txt содержит незафиксированные версии зависимостей (требуется точная фиксация == до маркеров ';').",
                            evidence=f"Unpinned dependencies in {rel}",
                            remediation="Зафиксируйте точные версии всех пакетов в requirements.txt (pkg==1.2.3) или используйте lock-файл (poetry.lock / uv.lock / pip-compile).",
                        )
                    )
            continue

        expected_locks = MANIFEST_LOCKFILES.get(path.name)
        if not expected_locks:
            continue
        if path.name == "pyproject.toml" and not _pyproject_has_dependencies(path):
            continue
        manifests_checked += 1
        has_lock = any((path.parent / lock).is_file() or (root / lock).is_file() for lock in expected_locks)
        if not has_lock and path.name == "pyproject.toml":
            has_lock = _has_pinned_requirements(path.parent) or _has_pinned_requirements(root)
        if not has_lock:
            rel = _rel_posix(path, root)
            locks_str = " / ".join(expected_locks)
            if path.name == "pyproject.toml":
                locks_str += " / pinned requirements*.txt"
            findings.append(
                Finding(
                    rule_id="RBPO002",
                    severity="critical",
                    standard_ref=CONTROL_CATALOG["RBPO002"]["standard"],
                    file=rel,
                    line=1,
                    message=f"Манифест зависимостей {path.name} используется без детерминированного lock-файла ({locks_str}).",
                    evidence=f"Missing lockfile for {rel}; expected one of: {locks_str}",
                    remediation=f"Сгенерируйте и зафиксируйте в репозитории lock-файл ({locks_str}) для воспроизводимой сборки и анализа уязвимостей (АНЗ).",
                )
            )
    return findings, manifests_checked


def _check_source_rules(root: Path, source_files: list[Path]) -> tuple[list[Finding], bool]:
    findings: list[Finding] = []
    any_logging_found = False

    for path in source_files:
        rel = _rel_posix(path, root)
        content = _read_text_safe(path)
        if LOGGING_PRESENCE_RE.search(content):
            any_logging_found = True

        ext = path.suffix.lower()
        is_test = _is_test_file(path)
        doc_lines = _python_docstring_lines(content) if ext == ".py" else set()
        lines = content.splitlines()
        for idx, line in enumerate(lines, start=1):
            if idx in doc_lines or _is_comment_line(line):
                continue
            code_line = _strip_inline_comment(line, ext)
            if not code_line.strip():
                continue

            # RBPO003: Weak password hashing
            if WEAK_HASH_RE.search(code_line):
                window_start = max(0, idx - 6)
                window_text = "\n".join(lines[window_start:idx])
                if PASSWORD_CONTEXT_RE.search(window_text):
                    findings.append(
                        Finding(
                            rule_id="RBPO003",
                            severity="critical",
                            standard_ref=CONTROL_CATALOG["RBPO003"]["standard"],
                            file=rel,
                            line=idx,
                            message="Использование криптографически слабого хеширования (MD5/SHA-1) для паролей.",
                            evidence=line.strip()[:160],
                            remediation="Замените MD5/SHA-1 на стойкие алгоритмы хеширования паролей (Argon2id, bcrypt, scrypt или PBKDF2-HMAC-SHA256/Стрибог).",
                        )
                    )

            # RBPO003: Disabled TLS verification
            if DISABLED_TLS_RE.search(code_line):
                findings.append(
                    Finding(
                        rule_id="RBPO003",
                        severity="critical",
                        standard_ref=CONTROL_CATALOG["RBPO003"]["standard"],
                        file=rel,
                        line=idx,
                        message="Отключена проверка TLS-сертификатов при сетевых соединениях.",
                        evidence=line.strip()[:160],
                        remediation="Включите проверку сертификатов (verify=True, удалите NODE_TLS_REJECT_UNAUTHORIZED=0 и InsecureSkipVerify: true).",
                    )
                )

            # RBPO003: Hardcoded JWT/auth/password/token secret
            if not is_test and not LOG_CALL_RE.search(code_line):
                secret_m = HARDCODED_SECRET_ASSIGN_RE.search(code_line) or HARDCODED_JWT_CALL_RE.search(code_line)
                if secret_m:
                    secret_val = secret_m.group(1).strip()
                    if (
                        not PLACEHOLDER_SECRET_RE.match(secret_val)
                        and not re.search(r"\b(?:os\.getenv|os\.environ|process\.env|ENV\[|System\.getenv)\b", code_line)
                    ):
                        findings.append(
                            Finding(
                                rule_id="RBPO003",
                                severity="critical",
                                standard_ref=CONTROL_CATALOG["RBPO003"]["standard"],
                                file=rel,
                                line=idx,
                                message="Обнаружен захардкоженный секрет аутентификации / JWT в исходном коде.",
                                evidence=line.strip()[:160],
                                remediation="Перенесите секреты в переменные окружения или защищенное хранилище секретов (Vault / KMS) и выполните ротацию ключа.",
                            )
                        )

            # RBPO003: Debug mode enabled
            if DEBUG_ENABLED_RE.search(code_line):
                findings.append(
                    Finding(
                        rule_id="RBPO003",
                        severity="critical",
                        standard_ref=CONTROL_CATALOG["RBPO003"]["standard"],
                        file=rel,
                        line=idx,
                        message="В коде включен небезопасный отладочный режим (DEBUG=True / APP_DEBUG=true).",
                        evidence=line.strip()[:160],
                        remediation="Отключите режим отладки по умолчанию (DEBUG = False) и управляйте им строго через защищенную конфигурацию среды.",
                    )
                )

            # RBPO004: Dangerous execution / deserialization / SQLi sinks
            # Strip only the function/method declaration signature (preserving single-line bodies after ':' or '{')
            eval_scan_line = DECL_EVAL_EXEC_RE.sub("", code_line)
            if DANGEROUS_EVAL_EXEC_RE.search(eval_scan_line):
                findings.append(
                    Finding(
                        rule_id="RBPO004",
                        severity="high",
                        standard_ref=CONTROL_CATALOG["RBPO004"]["standard"],
                        file=rel,
                        line=idx,
                        message="Обнаружен потенциально опасный вызов динамического выполнения кода (eval/exec/os.system).",
                        evidence=line.strip()[:160],
                        remediation="Исключите eval/exec/os.system; используйте безопасные парсеры (например, ast.literal_eval, json.loads) или subprocess с shell=False.",
                    )
                )

            if PICKLE_LOAD_RE.search(code_line):
                findings.append(
                    Finding(
                        rule_id="RBPO004",
                        severity="high",
                        standard_ref=CONTROL_CATALOG["RBPO004"]["standard"],
                        file=rel,
                        line=idx,
                        message="Обнаружена небезопасная десериализация через pickle.load/pickle.loads.",
                        evidence=line.strip()[:160],
                        remediation="Замените pickle на безопасный формат сериализации данных (JSON, MessagePack, Protobuf).",
                    )
                )

            if YAML_LOAD_RE.search(code_line) and not YAML_SAFE_LOADER_RE.search(code_line):
                findings.append(
                    Finding(
                        rule_id="RBPO004",
                        severity="high",
                        standard_ref=CONTROL_CATALOG["RBPO004"]["standard"],
                        file=rel,
                        line=idx,
                        message="Небезопасный вызов yaml.load() без SafeLoader.",
                        evidence=line.strip()[:160],
                        remediation="Используйте yaml.safe_load() или явно передайте Loader=yaml.SafeLoader.",
                    )
                )

            if SUBPROCESS_SHELL_RE.search(code_line):
                findings.append(
                    Finding(
                        rule_id="RBPO004",
                        severity="high",
                        standard_ref=CONTROL_CATALOG["RBPO004"]["standard"],
                        file=rel,
                        line=idx,
                        message="Вызов subprocess с параметром shell=True создает риск инъекции команд ОС.",
                        evidence=line.strip()[:160],
                        remediation="Передавайте аргументы списком и используйте shell=False.",
                    )
                )

            if RAW_SQL_FSTRING_RE.search(code_line):
                findings.append(
                    Finding(
                        rule_id="RBPO004",
                        severity="high",
                        standard_ref=CONTROL_CATALOG["RBPO004"]["standard"],
                        file=rel,
                        line=idx,
                        message="Формирование SQL-запроса через интерполяцию строк (риск SQL-инъекции).",
                        evidence=line.strip()[:160],
                        remediation="Используйте параметризованные SQL-запросы (плейсхолдеры %s / ? / :param) или ORM.",
                    )
                )

            # RBPO005: Sensitive credentials/tokens in logs (allow static security audit messages)
            if _has_sensitive_log_leak(code_line):
                findings.append(
                    Finding(
                        rule_id="RBPO005",
                        severity="high",
                        standard_ref=CONTROL_CATALOG["RBPO005"]["standard"],
                        file=rel,
                        line=idx,
                        message="Обнаружен вывод чувствительных учетных данных/токенов в журнал или stdout.",
                        evidence=line.strip()[:160],
                        remediation="Маскируйте или исключайте пароли, токены и секреты перед записью в журналы регистрации событий (РСБ).",
                    )
                )

    if source_files and not any_logging_found and not _is_pure_frontend_repo(root, source_files):
        findings.append(
            Finding(
                rule_id="RBPO005",
                severity="high",
                standard_ref=CONTROL_CATALOG["RBPO005"]["standard"],
                file=".",
                line=0,
                message="В исходных файлах бэкенда не обнаружена подсистема журналирования/аудита событий безопасности.",
                evidence=f"Scanned {len(source_files)} source file(s) with no logging primitives detected",
                remediation="Внедрите структурированное журналирование событий безопасности (входы, ошибки доступа, изменения прав) по требованиям ФСТЭК № 21 (РСБ).",
            )
        )

    return findings, any_logging_found


def _has_security_policy(root: Path) -> bool:
    candidates = [
        root / "SECURITY.md",
        root / "security.md",
        root / ".github" / "SECURITY.md",
        root / ".gitverse" / "SECURITY.md",
        root / "docs" / "SECURITY.md",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return True
    for child in root.iterdir():
        if child.is_file() and child.name.lower() == "security.md":
            return True
    return False


def _has_automated_tests(root: Path) -> bool:
    for path in sorted(root.rglob("*")):
        rel_parts = path.relative_to(root).parts
        if any(part in TEST_SCAN_SKIP_DIRS for part in rel_parts[:-1]):
            continue
        if not path.is_file():
            continue
        if any(part.lower() in ("tests", "test", "__tests__", "spec") for part in rel_parts[:-1]):
            return True
        if any(pat.match(path.name) for pat in TEST_FILE_PATTERNS):
            return True
    return False


def _check_rbpo006_governance(root: Path, uz_level: int) -> tuple[list[Finding], bool, bool]:
    severity = "high" if uz_level in (1, 2) else "medium"
    findings: list[Finding] = []
    has_security_md = _has_security_policy(root)
    has_tests = _has_automated_tests(root)

    if not has_security_md:
        findings.append(
            Finding(
                rule_id="RBPO006",
                severity=severity,
                standard_ref=CONTROL_CATALOG["RBPO006"]["standard"],
                file=".",
                line=0,
                message="Отсутствует файл политики раскрытия уязвимостей SECURITY.md.",
                evidence=f"SECURITY.md not found (UZ-{uz_level}, severity={severity})",
                remediation="Добавьте в корень репозитория SECURITY.md с порядком приема, триажа и сроками устранения уязвимостей по ГОСТ Р 56939-2024 п. 5.24.",
            )
        )

    if not has_tests:
        findings.append(
            Finding(
                rule_id="RBPO006",
                severity=severity,
                standard_ref=CONTROL_CATALOG["RBPO006"]["standard"],
                file=".",
                line=0,
                message="В репозитории не обнаружен набор автоматизированных тестов (tests/, *_test.go, *.spec.ts и др.).",
                evidence=f"Automated test suite not found (UZ-{uz_level}, severity={severity})",
                remediation="Добавьте автоматизированные модульные и интеграционные тесты безопасности и включите их запуск в CI/CD.",
            )
        )

    return findings, has_security_md, has_tests


def _quantize_pct(numerator: int, denominator: int) -> str:
    if denominator <= 0:
        return "0.00"
    value = (Decimal(numerator) * Decimal("100") / Decimal(denominator)).quantize(
        Decimal("0.01"), rounding=ROUND_HALF_UP
    )
    return f"{value:.2f}"


def _parse_as_of_timestamp(as_of: str | None) -> str:
    """Parse optional --as-of (YYYY-MM-DD or ISO-8601 UTC) into deterministic timestamp."""
    if not as_of:
        return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    raw = as_of.strip()
    if re.match(r"^\d{4}-\d{2}-\d{2}$", raw):
        d = dt.date.fromisoformat(raw)
        return f"{d.isoformat()}T00:00:00Z"
    if raw.endswith("Z"):
        parsed = dt.datetime.fromisoformat(raw[:-1]).replace(tzinfo=dt.timezone.utc)
        return parsed.strftime("%Y-%m-%dT%H:%M:%SZ")
    parsed = dt.datetime.fromisoformat(raw)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    else:
        parsed = parsed.astimezone(dt.timezone.utc)
    return parsed.strftime("%Y-%m-%dT%H:%M:%SZ")


def audit_target(target_dir: Path, uz_level: int = 3, as_of: str | None = None) -> dict[str, Any]:
    """Run deterministic GOST R 56939-2024 (RBPO) & FSTEC Order No. 21 audit on a repository."""
    if uz_level not in (1, 2, 3, 4):
        raise ValueError(f"Invalid uz_level: {uz_level}. Expected 1, 2, 3, or 4.")
    generated_at = _parse_as_of_timestamp(as_of)
    root = target_dir.resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Target repository directory does not exist: {target_dir}")

    all_files = _iter_repo_files(root, SKIP_DIRS)
    source_files = [p for p in all_files if p.suffix.lower() in SOURCE_EXTENSIONS]

    findings: list[Finding] = []

    rbpo001_findings, ci_meta = _check_rbpo001_ci_sast(root)
    findings.extend(rbpo001_findings)

    rbpo002_findings, manifests_checked = _check_rbpo002_lockfiles(root, all_files)
    findings.extend(rbpo002_findings)

    source_findings, any_logging_found = _check_source_rules(root, source_files)
    findings.extend(source_findings)

    rbpo006_findings, has_security_md, has_tests = _check_rbpo006_governance(root, uz_level)
    findings.extend(rbpo006_findings)

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.rule_id, f.file, f.line))

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    total_controls = len(CONTROL_CATALOG)
    failed_rules = {f.rule_id for f in findings}
    passed_controls = total_controls - len(failed_rules)
    rbpo_readiness_pct = _quantize_pct(passed_controls, total_controls)

    total_findings = len(findings)
    critical_share_pct = _quantize_pct(counts["critical"], total_findings) if total_findings else "0.00"
    high_or_critical_share_pct = (
        _quantize_pct(counts["critical"] + counts["high"], total_findings) if total_findings else "0.00"
    )

    if counts["critical"] > 0:
        verdict = "NON_COMPLIANT"
    elif counts["high"] > 0:
        verdict = "REQUIRES_REMEDIATION"
    elif counts["medium"] > 0:
        verdict = "PARTIALLY_COMPLIANT"
    else:
        verdict = "COMPLIANT"

    controls_status = []
    for rule_id, meta in CONTROL_CATALOG.items():
        rule_findings = [f for f in findings if f.rule_id == rule_id]
        controls_status.append(
            {
                "rule_id": rule_id,
                "standard": meta["standard"],
                "title": meta["title"],
                "status": "FAIL" if rule_findings else "PASS",
                "findings_count": len(rule_findings),
            }
        )

    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "generated_at": generated_at,
        "target": _safe_target_display(target_dir),
        "uz_level": uz_level,
        "uz_description": UZ_DESCRIPTIONS[uz_level],
        "summary": {
            "verdict": verdict,
            "rbpo_readiness_pct": rbpo_readiness_pct,
            "controls_passed": passed_controls,
            "controls_total": total_controls,
            "total_findings": total_findings,
            "severity_counts": counts,
            "critical_share_pct": critical_share_pct,
            "high_or_critical_share_pct": high_or_critical_share_pct,
            "files_scanned": len(source_files),
            "manifests_checked": manifests_checked,
            "ci_workflows_found": ci_meta["ci_workflows_found"],
            "ci_security_tools": ci_meta["ci_security_tools"],
            "logging_detected": any_logging_found,
            "has_security_md": has_security_md,
            "has_automated_tests": has_tests,
        },
        "controls": controls_status,
        "findings": [asdict(f) for f in findings],
    }


def write_reports(report: dict[str, Any], out_dir: Path) -> dict[str, Path]:
    """Write JSON, Markdown, and formula-safe CSV audit reports."""
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "fstek_rbpo_audit.json"
    md_path = out_dir / "fstek_rbpo_audit.md"
    csv_path = out_dir / "fstek_rbpo_audit.csv"

    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    summary = report["summary"]
    sev = summary["severity_counts"]
    lines = [
        "# Отчет аудита ГОСТ Р 56939-2024 (РБПО) и Приказа ФСТЭК № 21",
        "",
        f"- **Цель проверки:** `{report['target']}`",
        f"- **Уровень защищенности:** {report['uz_description']}",
        f"- **Итоговый статус:** `{summary['verdict']}`",
        f"- **Готовность РБПО (`rbpo_readiness_pct`):** `{summary['rbpo_readiness_pct']}%` ({summary['controls_passed']}/{summary['controls_total']} контролей)",
        f"- **Найдено нарушений:** `{summary['total_findings']}` (critical: {sev['critical']}, high: {sev['high']}, medium: {sev['medium']}, low: {sev['low']})",
        f"- **Просканировано файлов кода:** `{summary['files_scanned']}` | **Манифестов:** `{summary['manifests_checked']}` | **CI-файлов:** `{summary['ci_workflows_found']}`",
        "",
        "## Статус контролей РБПО / ФСТЭК № 21",
        "",
        "| Правило | Стандарт / мера | Контроль | Статус | Находки |",
        "| --- | --- | --- | --- | --- |",
    ]
    for ctrl in report["controls"]:
        lines.append(
            f"| `{ctrl['rule_id']}` | {ctrl['standard']} | {ctrl['title']} | `{ctrl['status']}` | {ctrl['findings_count']} |"
        )

    lines.extend(["", "## Детализация замечаний", ""])
    if not report["findings"]:
        lines.append("Нарушений по правилам `RBPO001`..`RBPO006` не обнаружено.")
    else:
        lines.append("| Правило | Критичность | Стандарт | Файл:строка | Описание | Рекомендация |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for item in report["findings"]:
            loc = f"{item['file']}:{item['line']}" if item["line"] > 0 else item["file"]
            msg = str(item["message"]).replace("|", "\\|")
            rem = str(item["remediation"]).replace("|", "\\|")
            lines.append(
                f"| `{item['rule_id']}` | `{item['severity']}` | {item['standard_ref']} | `{loc}` | {msg} | {rem} |"
            )

    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    fieldnames = ["rule_id", "severity", "standard_ref", "file", "line", "message", "evidence", "remediation"]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for item in report["findings"]:
            writer.writerow({k: sanitize_csv_cell(item.get(k, "")) for k in fieldnames})

    return {"json": json_path, "md": md_path, "csv": csv_path}


class _CliArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: error: {message}\n")


def main(argv: list[str] | None = None) -> int:
    parser = _CliArgumentParser(
        description="Детерминированный статический аудитор репозитория по ГОСТ Р 56939-2024 (РБПО) и Приказу ФСТЭК № 21."
    )
    parser.add_argument("--target", required=True, help="Путь к каталогу репозитория для проверки")
    parser.add_argument(
        "--uz-level",
        default="3",
        help="Уровень защищенности ИСПДн по ФСТЭК № 21: 1, 2, 3 или 4 (по умолчанию 3)",
    )
    parser.add_argument(
        "--out-dir",
        default="fstek_rbpo_audit_output",
        help="Каталог для сохранения отчетов (JSON, Markdown, CSV)",
    )
    parser.add_argument(
        "--as-of",
        default=None,
        help="Детерминированная дата/время отчета в формате YYYY-MM-DD или ISO-8601 UTC",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Вернуть код выхода 2 при наличии замечаний уровня critical или high",
    )
    args = parser.parse_args(argv)

    try:
        uz_level = int(args.uz_level)
    except ValueError:
        print(f"Error: invalid --uz-level {args.uz_level!r}. Expected 1, 2, 3, or 4.", file=sys.stderr)
        return 1

    if uz_level not in (1, 2, 3, 4):
        print(f"Error: invalid --uz-level {uz_level}. Expected 1, 2, 3, or 4.", file=sys.stderr)
        return 1

    target = Path(args.target)
    if not target.exists() or not target.is_dir():
        print(f"Error: target repository path not found or not a directory: {target}", file=sys.stderr)
        return 1

    try:
        report = audit_target(target, uz_level=uz_level, as_of=args.as_of)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    out_paths = write_reports(report, Path(args.out_dir))

    summary = report["summary"]
    print(
        json.dumps(
            {
                "tool": TOOL_NAME,
                "verdict": summary["verdict"],
                "uz_level": uz_level,
                "rbpo_readiness_pct": summary["rbpo_readiness_pct"],
                "total_findings": summary["total_findings"],
                "severity_counts": summary["severity_counts"],
                "outputs": {k: str(v) for k, v in out_paths.items()},
            },
            ensure_ascii=False,
            indent=2,
        )
    )

    if args.strict and (summary["severity_counts"]["critical"] > 0 or summary["severity_counts"]["high"] > 0):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
