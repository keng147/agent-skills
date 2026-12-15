#!/usr/bin/env python3
"""Deterministic static site auditor for Russian 152-FZ / Roskomnadzor compliance."""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

VERSION = "1.0.0"

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".html",
        ".htm",
        ".jsx",
        ".tsx",
        ".vue",
        ".astro",
        ".php",
        ".twig",
        ".css",
        ".scss",
        ".js",
        ".ts",
    }
)

SKIP_DIRS: frozenset[str] = frozenset(
    {
        "node_modules",
        ".git",
        "vendor",
        "__pycache__",
        "sample_output",
        "dist",
        "build",
        ".next",
        ".nuxt",
        ".output",
        ".astro",
        "coverage",
    }
)

SUPPORTED_ENCODINGS: tuple[str, ...] = ("utf-8-sig", "utf-8", "cp1251", "cp866")

SEVERITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
}

# Line-based rules (RKN001 - RKN004)
LINE_RULES: tuple[dict[str, Any], ...] = (
    {
        "rule_id": "RKN001",
        "severity": "critical",
        "title": "Зарубежная веб-аналитика или трекинговый пиксель",
        "pattern": re.compile(
            r"(?i)(?:google-analytics\.com|googletagmanager\.com|\bgtag\s*\(|"
            r"connect\.facebook\.net|fbevents\.js|"
            r"analytics\.tiktok\.com|\bttq\.|"
            r"static\.hotjar\.com|\bhj\s*\(|window\.hotjar|"
            r"cdn\.amplitude\.com|\bamplitude\.getInstance\b|"
            r"cdn\.mxpnl\.com|\bmixpanel\.track\b|"
            r"widget\.intercom\.io|\bIntercom\s*\(|window\.intercomSettings|"
            r"clarity\.ms|maps\.googleapis\.com|google\.com/maps/embed)"
        ),
        "recommendation": (
            "Удалите зарубежный счётчик/пиксель или переведите аналитику на локальные "
            "либо российские решения (например, Яндекс Метрику, Matomo на сервере в РФ) "
            "с получением согласия на cookies."
        ),
    },
    {
        "rule_id": "RKN002",
        "severity": "high",
        "title": "Зарубежные шрифты или медиа-виджеты",
        "pattern": re.compile(
            r"(?i)(?:fonts\.googleapis\.com|fonts\.gstatic\.com|use\.typekit\.net|"
            r"youtube\.com/embed|player\.vimeo\.com)"
        ),
        "recommendation": (
            "Разместите веб-шрифты локально (woff2 в каталоге проекта), а зарубежные "
            "видеоплееры замените на локальный хостинг, VK Видео / Rutube или загрузку "
            "по клику с предварительным уведомлением."
        ),
    },
    {
        "rule_id": "RKN003",
        "severity": "high",
        "title": "Зарубежный сервис капчи",
        "pattern": re.compile(
            r"(?i)(?:google\.com/recaptcha|gstatic\.com/recaptcha|"
            r"hcaptcha\.com|challenges\.cloudflare\.com/turnstile)"
        ),
        "recommendation": (
            "Замените зарубежную капчу на российское или локальное решение "
            "(например, Yandex SmartCaptcha или серверную антиспам-проверку)."
        ),
    },
    {
        "rule_id": "RKN004",
        "severity": "medium",
        "title": "Подключение ресурсов с зарубежного публичного CDN",
        "pattern": re.compile(
            r"(?i)(?:cdnjs\.cloudflare\.com|cdn\.jsdelivr\.net|unpkg\.com|"
            r"ajax\.googleapis\.com|code\.jquery\.com)"
        ),
        "recommendation": (
            "Скачайте используемые JS/CSS-библиотеки в локальную сборку проекта "
            "или разместите их на собственном сервере/CDN в РФ."
        ),
    },
)

# Form and checkbox regexes (RKN005, RKN006)
FORM_RE = re.compile(r"<form\b[^>]*>.*?</form>", re.IGNORECASE | re.DOTALL)
INPUT_TAG_RE = re.compile(
    r"""<input\b(?:=>|"[^"]*"|'[^']*'|\{(?:[^{}]|\{[^{}]*\})*\}|[^>])*>""",
    re.IGNORECASE | re.DOTALL,
)
CHECKBOX_TYPE_RE = re.compile(r"""type\s*=\s*["']checkbox["']""", re.IGNORECASE)
COMPONENT_CHECKBOX_RE = re.compile(
    r"""(?i)(?:<[a-z0-9_.:-]*checkbox\b|<[a-z0-9_.:-]*consent[a-z0-9_.:-]*\b|role\s*=\s*["']checkbox["'])"""
)

# PDn field indicators inside a <form>:
# Avoid matching the generic HTML attribute `name="q"` by requiring `name` to appear as a
# field value/identifier or Russian label, while other keywords match directly.
PDN_DIRECT_RE = re.compile(
    r"(?i)(?:\bemail\b|\btel\b|\bphone\b|\bfio\b|"
    r"фио|телефон|почт[ауеы]|e-?mail|паспорт|\bинн\b)"
)
PDN_NAME_FIELD_RE = re.compile(
    r"""(?i)(?:(?:name|id|autocomplete)\s*=\s*["'][^"']*(?<=["'_\-\s\[])(?:name|full_?name|first_?name|last_?name|user_?name|client_?name)(?=["'_\-\s\]])[^"']*["']|"""
    r"""placeholder\s*=\s*["'][^"']*(?:имя|фамилия|ф\.?и\.?о\.?|your\s+name|full\s+name)[^"']*["']|"""
    r"""<label\b[^>]*>[^<]*(?:ваше\s+имя|имя|фамилия|ф\.?и\.?о\.?)[^<]*</label>)"""
)

CONSENT_CONTEXT_RE = re.compile(
    r"(?i)(?:соглас|персональн|политик|конфиденциальн|152-?фз|"
    r"\bconsent\b|\bprivacy\b|\bpolicy\b|\bpdn\b|\bagree\b|обработк[аиуе])"
)

POLICY_REF_RE = re.compile(
    r"(?i)(?:(?<![a-z0-9_-])privacy(?![a-z0-9_-])|privacy[-_]?policy|"
    r"(?<!security-)(?<!permissions-)(?<!feature-)(?<!referrer-)"
    r"(?<!opener-)(?<!resource-)(?<!embedder-)\bpolicy\b|"
    r"политик|персональных\s+данных|152-?фз)"
)

# Pre-checked attributes on <input type="checkbox">
PRECHECKED_FALSE_RE = re.compile(
    r"""(?i)\b(?:defaultChecked|checked)\s*=\s*(?:\{\s*false\s*\}|["']false["'])"""
)
PRECHECKED_TRUE_RE = re.compile(
    r"""(?i)(?:\bdefaultChecked\b(?:\s*=\s*(?:\{\s*true\s*\}|["'](?:true|checked)?["']))?|"""
    r"""(?<![a-z0-9_-])checked(?:\s*=\s*(?:\{\s*true\s*\}|["'](?:true|checked)?["'])|(?=[\s/>])))"""
)

# Project-wide metrics and cookie banner regexes (RKN007, RKN008)
RU_METRICS_RE = re.compile(
    r"(?i)(?:mc\.yandex\.ru|\bym\s*\(|top-fwz1\.mail\.ru)"
)

COOKIE_BANNER_RE = re.compile(
    r"(?i)(?:cookie[-_ ]?banner|cookie[-_ ]?consent|cookie[-_ ]?notice|"
    r"cookie[-_ ]?modal|cookie[-_ ]?popup|cookies?[-_ ]?bar|"
    r"accept[-_ ]?cookies|acceptCookies|cookieBanner|cookieConsent|cookieNotice|"
    r"используем\s+(?:файлы\s+)?cookie|использует\s+(?:файлы\s+)?cookie|"
    r"файлы\s+cookie|файлов\s+cookie|файлами\s+cookie|cookie-файл|"
    r"уведомление\s+о\s+cookie|политика\s+cookie)"
)


@dataclass
class Finding:
    rule_id: str
    severity: str
    file: str
    line: int
    file_line: str
    title: str
    snippet: str
    recommendation: str


RE_SAFE_INTL_PHONE = re.compile(r"^\+\d{10,15}$")
RE_SAFE_NUMBER = re.compile(r"^-?\d+(?:[.,]\d+)?$")


def sanitize_csv_cell(value: Any) -> str:
    """Protect against CSV Formula Injection (DDE / spreadsheet formulas).

    Valid international phones (+79001234567) and plain negative numbers (-42, -1.5)
    are kept as-is so they stay joinable with JSON output.
    """
    text = str(value) if value is not None else ""
    if not text:
        return ""
    if RE_SAFE_INTL_PHONE.match(text) or RE_SAFE_NUMBER.match(text):
        return text
    if text[0] in ("\t", "\r", "\n") or text.lstrip()[:1] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def read_text_with_fallback(path: Path) -> tuple[str, str]:
    """Read file bytes trying UTF-8-sig, UTF-8, CP1251, CP866."""
    raw = path.read_bytes()
    for enc in SUPPORTED_ENCODINGS:
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace"), "utf-8-replace"


def collect_target_files(target: Path) -> list[tuple[Path, str]]:
    """Collect supported files from a single file or directory recursively."""
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    if target.is_file():
        if target.suffix.lower() not in SUPPORTED_EXTENSIONS:
            raise ValueError(
                f"Unsupported file extension '{target.suffix}' for {target}. "
                f"Supported: {', '.join(sorted(SUPPORTED_EXTENSIONS))}"
            )
        return [(target, target.name)]

    files: list[tuple[Path, str]] = []
    for path in sorted(target.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(target)
        if any(part in SKIP_DIRS for part in rel.parts[:-1]):
            continue
        if path.suffix.lower() in SUPPORTED_EXTENSIONS:
            files.append((path, rel.as_posix()))

    if not files:
        raise ValueError(f"No supported source files found under: {target}")
    return files


def _trim_snippet(text: str, max_len: int = 180) -> str:
    cleaned = " ".join(text.strip().split())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
_JS_TOKEN_RE = re.compile(
    r"""(?:"(?:\\.|[^"\\\n])*"|(?<![A-Za-z0-9_])'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`|/\*[\s\S]*?\*/|(?<!:)//[^\n]*)"""
)
_CSS_TOKEN_RE = re.compile(
    r"""(?:"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|/\*[\s\S]*?\*/)"""
)
_SCSS_TOKEN_RE = re.compile(
    r"""(?:"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|/\*[\s\S]*?\*/|(?<!:)(?<!\()//[^\n]*)"""
)
_SCRIPT_BLOCK_RE = re.compile(r"(<script\b[^>]*>)([\s\S]*?)(</script>)", re.IGNORECASE)
_STYLE_BLOCK_RE = re.compile(r"(<style\b[^>]*>)([\s\S]*?)(</style>)", re.IGNORECASE)


def _blank_preserving_newlines(text: str) -> str:
    return re.sub(r"[^\n]", " ", text)


def _strip_token_comments(text: str, token_re: re.Pattern[str]) -> str:
    def _repl(match: re.Match[str]) -> str:
        tok = match.group(0)
        if tok.startswith("/*") or tok.startswith("//"):
            return _blank_preserving_newlines(tok)
        return tok

    return token_re.sub(_repl, text)


def strip_comments(text: str, suffix: str) -> str:
    """Strip HTML, JS, and CSS comments while preserving line numbers and strings."""
    ext = suffix.lower()
    if ext == ".css":
        return _strip_token_comments(text, _CSS_TOKEN_RE)
    if ext == ".scss":
        return _strip_token_comments(text, _SCSS_TOKEN_RE)
    if ext in {".js", ".ts", ".jsx", ".tsx"}:
        cleaned = _HTML_COMMENT_RE.sub(lambda m: _blank_preserving_newlines(m.group(0)), text)
        return _strip_token_comments(cleaned, _JS_TOKEN_RE)
    cleaned = _HTML_COMMENT_RE.sub(lambda m: _blank_preserving_newlines(m.group(0)), text)
    cleaned = _SCRIPT_BLOCK_RE.sub(
        lambda m: m.group(1) + _strip_token_comments(m.group(2), _JS_TOKEN_RE) + m.group(3),
        cleaned,
    )
    cleaned = _STYLE_BLOCK_RE.sub(
        lambda m: m.group(1) + _strip_token_comments(m.group(2), _CSS_TOKEN_RE) + m.group(3),
        cleaned,
    )
    return cleaned


def _form_has_pdn_fields(form_html: str) -> bool:
    return bool(PDN_DIRECT_RE.search(form_html) or PDN_NAME_FIELD_RE.search(form_html))


def _form_has_consent_checkbox(form_html: str) -> bool:
    has_checkbox = bool(
        CHECKBOX_TYPE_RE.search(form_html) or COMPONENT_CHECKBOX_RE.search(form_html)
    )
    has_consent_text = bool(CONSENT_CONTEXT_RE.search(form_html))
    return has_checkbox and has_consent_text


def _is_prechecked_checkbox(input_tag: str) -> bool:
    if not CHECKBOX_TYPE_RE.search(input_tag):
        return False
    cleaned = PRECHECKED_FALSE_RE.sub("", input_tag)
    return bool(PRECHECKED_TRUE_RE.search(cleaned))


def audit_target(target: Path) -> dict[str, Any]:
    """Run all RKN001..RKN008 checks on target file or directory."""
    target_files = collect_target_files(target)
    findings: list[Finding] = []
    scanned_files: list[str] = []

    has_cookie_banner = False
    has_privacy_policy = False
    metric_hits: list[tuple[str, int, str]] = []

    for abs_path, rel_path in target_files:
        scanned_files.append(rel_path)
        raw_text, _enc = read_text_with_fallback(abs_path)
        text = strip_comments(raw_text, abs_path.suffix)
        lines = text.splitlines()

        if COOKIE_BANNER_RE.search(text):
            has_cookie_banner = True
        if POLICY_REF_RE.search(text):
            has_privacy_policy = True

        # Line-level checks: RKN001..RKN004 + collect RU metrics for RKN007
        for idx, line in enumerate(lines, start=1):
            for rule in LINE_RULES:
                if rule["pattern"].search(line):
                    findings.append(
                        Finding(
                            rule_id=rule["rule_id"],
                            severity=rule["severity"],
                            file=rel_path,
                            line=idx,
                            file_line=f"{rel_path}:{idx}",
                            title=rule["title"],
                            snippet=_trim_snippet(line),
                            recommendation=rule["recommendation"],
                        )
                    )
            if RU_METRICS_RE.search(line):
                metric_hits.append((rel_path, idx, _trim_snippet(line)))

        # Form check: RKN005
        for match in FORM_RE.finditer(text):
            form_html = match.group(0)
            if not _form_has_pdn_fields(form_html):
                continue
            has_consent_cb = _form_has_consent_checkbox(form_html)
            has_policy_ref = bool(POLICY_REF_RE.search(form_html))
            if not (has_consent_cb and has_policy_ref):
                start_line = text.count("\n", 0, match.start()) + 1
                missing_parts: list[str] = []
                if not has_consent_cb:
                    missing_parts.append("чекбокс согласия на обработку ПДн")
                if not has_policy_ref:
                    missing_parts.append("ссылка на политику обработки ПДн")
                first_line = form_html.splitlines()[0] if form_html else "<form>"
                findings.append(
                    Finding(
                        rule_id="RKN005",
                        severity="critical",
                        file=rel_path,
                        line=start_line,
                        file_line=f"{rel_path}:{start_line}",
                        title="Форма сбора ПДн без обязательного согласия и политики",
                        snippet=_trim_snippet(first_line),
                        recommendation=(
                            f"В форме отсутствует: {' и '.join(missing_parts)}. "
                            "Добавьте обязательный неотмеченный чекбокс согласия на обработку "
                            "персональных данных и активную ссылку на Политику обработки ПДн."
                        ),
                    )
                )

        # Pre-checked consent checkbox check: RKN006
        for match in INPUT_TAG_RE.finditer(text):
            tag = match.group(0)
            if not _is_prechecked_checkbox(tag):
                continue
            start_line = text.count("\n", 0, match.start()) + 1
            end_line = text.count("\n", 0, match.end()) + 1
            ctx_start = max(0, start_line - 4)
            ctx_end = min(len(lines), end_line + 3)
            context_block = "\n".join(lines[ctx_start:ctx_end])
            if CONSENT_CONTEXT_RE.search(context_block):
                findings.append(
                    Finding(
                        rule_id="RKN006",
                        severity="critical",
                        file=rel_path,
                        line=start_line,
                        file_line=f"{rel_path}:{start_line}",
                        title="Предустановленная галочка согласия на обработку ПДн",
                        snippet=_trim_snippet(tag),
                        recommendation=(
                            "Уберите атрибут checked / defaultChecked у чекбокса согласия: "
                            "по 152-ФЗ субъект ПДн должен выразить согласие активным действием."
                        ),
                    )
                )

    # Project-wide check: RKN007 (RU metrics without cookie banner)
    if metric_hits and not has_cookie_banner:
        for rel_path, line_no, snippet in metric_hits:
            findings.append(
                Finding(
                    rule_id="RKN007",
                    severity="high",
                    file=rel_path,
                    line=line_no,
                    file_line=f"{rel_path}:{line_no}",
                    title="Счётчик веб-аналитики без cookie-баннера/уведомления",
                    snippet=snippet,
                    recommendation=(
                        "Добавьте на сайт видимый cookie-баннер с уведомлением об использовании "
                        "файлов cookie и ссылкой на Политику обработки ПДн."
                    ),
                )
            )

    # Project-wide check: RKN008 (No privacy policy link/mention in entire project)
    if not has_privacy_policy:
        anchor_file = scanned_files[0] if len(scanned_files) == 1 else "<project>"
        findings.append(
            Finding(
                rule_id="RKN008",
                severity="high",
                file=anchor_file,
                line=1,
                file_line=f"{anchor_file}:1",
                title="В проекте отсутствует ссылка на Политику обработки ПДн",
                snippet="Не найдены упоминания privacy / policy / политика / персональных данных / 152-ФЗ",
                recommendation=(
                    "Разместите в футере всех страниц и рядом с формами ссылку на Политику "
                    "обработки персональных данных в соответствии со ст. 18.1 152-ФЗ."
                ),
            )
        )

    findings.sort(key=lambda f: (SEVERITY_RANK.get(f.severity, 99), f.rule_id, f.file, f.line))

    by_severity = {"critical": 0, "high": 0, "medium": 0}
    by_rule: dict[str, int] = {}
    for f in findings:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1

    target_display = target.as_posix() if not target.is_absolute() else target.name
    return {
        "tool": "rkn-152fz-site-audit",
        "version": VERSION,
        "target": target_display,
        "files_scanned": len(scanned_files),
        "scanned_files": scanned_files,
        "summary": {
            "total": len(findings),
            "critical": by_severity["critical"],
            "high": by_severity["high"],
            "medium": by_severity["medium"],
            "by_rule": dict(sorted(by_rule.items())),
        },
        "project_checks": {
            "has_cookie_banner": has_cookie_banner,
            "has_privacy_policy": has_privacy_policy,
            "has_ru_metrics": bool(metric_hits),
        },
        "findings": [asdict(f) for f in findings],
    }


def _escape_md_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def render_markdown(report: dict[str, Any]) -> str:
    """Render deterministic Markdown report without em-dashes."""
    summary = report["summary"]
    checks = report["project_checks"]
    findings = report["findings"]

    lines: list[str] = [
        "# Отчёт статического аудита сайта по 152-ФЗ (РКН)",
        "",
        f"- **Цель проверки:** `{report['target']}`",
        f"- **Проверено файлов:** {report['files_scanned']}",
        f"- **Всего замечаний:** {summary['total']} "
        f"(critical: {summary['critical']}, high: {summary['high']}, medium: {summary['medium']})",
        f"- **Признаки cookie-баннера:** {'да' if checks['has_cookie_banner'] else 'нет'}",
        f"- **Упоминание Политики ПДн:** {'да' if checks['has_privacy_policy'] else 'нет'}",
        "",
        "## Сводка по уровням критичности",
        "",
        "| Уровень | Количество |",
        "| --- | ---: |",
        f"| critical | {summary['critical']} |",
        f"| high | {summary['high']} |",
        f"| medium | {summary['medium']} |",
        f"| **Итого** | **{summary['total']}** |",
        "",
    ]

    if not findings:
        lines.extend(
            [
                "## Результат",
                "",
                "Нарушений по правилам `RKN001`-`RKN008` не обнаружено.",
                "",
            ]
        )
    else:
        lines.extend(
            [
                "## Найденные замечания",
                "",
                "| Правило | Уровень | Файл:строка | Проблема | Фрагмент | Рекомендация |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for item in findings:
            lines.append(
                "| {rule_id} | {severity} | `{file_line}` | {title} | `{snippet}` | {rec} |".format(
                    rule_id=item["rule_id"],
                    severity=item["severity"],
                    file_line=_escape_md_cell(item["file_line"]),
                    title=_escape_md_cell(item["title"]),
                    snippet=_escape_md_cell(item["snippet"]),
                    rec=_escape_md_cell(item["recommendation"]),
                )
            )
        lines.append("")

    return "\n".join(lines) + "\n"


def write_reports(report: dict[str, Any], out_dir: Path) -> None:
    """Write JSON, Markdown and CSV reports to out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / "rkn_152fz_audit.json"
    json_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    md_path = out_dir / "rkn_152fz_audit.md"
    md_path.write_text(render_markdown(report), encoding="utf-8")

    csv_path = out_dir / "rkn_152fz_audit.csv"
    fieldnames = [
        "rule_id",
        "severity",
        "file",
        "line",
        "file_line",
        "title",
        "snippet",
        "recommendation",
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for item in report["findings"]:
            row = {k: sanitize_csv_cell(item.get(k, "")) for k in fieldnames}
            writer.writerow(row)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="audit_site_152fz.py",
        description="Static site audit for Russian 152-FZ / Roskomnadzor compliance.",
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Path to a single source file or website directory.",
    )
    parser.add_argument(
        "--out-dir",
        required=True,
        help="Directory to write rkn_152fz_audit.{json,md,csv}.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 2 if critical or high findings are detected.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        return 0 if code == 0 else 1

    target = Path(args.target)
    out_dir = Path(args.out_dir)

    try:
        report = audit_target(target)
    except (FileNotFoundError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    write_reports(report, out_dir)

    summary = report["summary"]
    print(
        f"Scanned {report['files_scanned']} file(s). "
        f"Findings: {summary['total']} "
        f"(critical={summary['critical']}, high={summary['high']}, medium={summary['medium']}). "
        f"Reports saved to: {out_dir}"
    )

    if args.strict and (summary["critical"] > 0 or summary["high"] > 0):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
