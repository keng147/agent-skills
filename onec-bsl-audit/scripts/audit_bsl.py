#!/usr/bin/env python3
"""Deterministic static analyzer for 1C:Enterprise (BSL / OneScript) modules."""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

ENCODINGS = ("utf-8-sig", "utf-8", "cp1251", "cp866")
BSL_EXTENSIONS = {".bsl", ".os"}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

RE_DIRECTIVE = re.compile(
    r"^\s*&\s*(НаКлиентеНаСервереБезКонтекста|НаКлиентеНаСервере|НаСервереБезКонтекста|НаСервере|НаКлиенте|"
    r"AtClientAtServerNoContext|AtClientAtServer|AtServerNoContext|AtServer|AtClient)\b",
    re.IGNORECASE,
)
RE_PROC_START = re.compile(
    r"^\s*(?:Асинх\s+|Async\s+)?(Процедура|Функция|Procedure|Function)\s+([A-Za-zА-Яа-яЁё_][A-Za-zА-Яа-яЁё0-9_]*)\s*\(",
    re.IGNORECASE,
)
RE_PROC_END = re.compile(
    r"^\s*(КонецПроцедуры|КонецФункции|EndProcedure|EndFunction)\b",
    re.IGNORECASE,
)
RE_LOOP_START = re.compile(r"^\s*(Для|Пока|For|While)\b.*\b(Цикл|Do)\b", re.IGNORECASE)
RE_LOOP_END = re.compile(r"^\s*(КонецЦикла|EndDo)\b", re.IGNORECASE)

RE_QUERY_NEW = re.compile(r"\b(?:Новый\s+Запрос|New\s+Query)\b", re.IGNORECASE)
RE_QUERY_EXEC = re.compile(r"\.\s*(?:Выполнить|ВыполнитьПакет|Execute|ExecuteBatch)\s*\(", re.IGNORECASE)

RE_SELECT_STAR = re.compile(r"\b(?:ВЫБРАТЬ|SELECT)\s+(?:ПЕРВЫЕ\s+\d+\s+|РАЗЛИЧНЫЕ\s+|TOP\s+\d+\s+|DISTINCT\s+)*\*", re.IGNORECASE)
RE_TEMP_TABLE = re.compile(r"\b(?:ПОМЕСТИТЬ|INTO)\s+([A-Za-zА-Яа-яЁё_][A-Za-zА-Яа-яЁё0-9_]*)", re.IGNORECASE)
RE_INDEX_BY = re.compile(r"\b(?:ИНДЕКСИРОВАТЬ\s+ПО|INDEX\s+BY)\b", re.IGNORECASE)

RE_EXCEPT = re.compile(r"^\s*(Исключение|Except)\b", re.IGNORECASE)
RE_END_TRY = re.compile(r"^\s*(КонецПопытки|EndTry)\b", re.IGNORECASE)

RE_BEGIN_TX = re.compile(r"\b(?:НачатьТранзакцию|BeginTransaction)\s*\(", re.IGNORECASE)
RE_ROLLBACK_TX = re.compile(r"\b(?:ОтменитьТранзакцию|RollbackTransaction)\s*\(", re.IGNORECASE)

RE_HARDCODED_SECRET = re.compile(
    r"""(?:\b(?:Пароль|ПарольПользователя|Password|Passwd|Pwd|Токен|ТокенДоступа|Token|AccessToken|ApiKey|API_KEY|Секрет|СекретныйКлюч|Secret|SecretKey|ClientSecret)\b\s*=\s*"([^"]+)"|Bearer\s+[A-Za-z0-9_\-\.=]{12,})""",
    re.IGNORECASE,
)

PLACEHOLDER_SECRETS = {"", "пароль", "password", "token", "secret", "xxx", "***", "<password>", "<token>"}


@dataclass
class Finding:
    file: str
    line: int
    rule_id: str
    severity: str
    procedure: str
    message: str
    snippet: str
    recommendation: str


def csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
        return "'" + text
    return text


def read_text_auto(path: Path) -> tuple[str, str]:
    raw = path.read_bytes()
    for enc in ENCODINGS:
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue
    raise ValueError(f"Не удалось определить кодировку файла: {path}")


def strip_line_comment(line: str) -> str:
    """Remove // comment outside double-quoted BSL strings."""
    in_str = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == '"':
            if in_str and i + 1 < n and line[i + 1] == '"':
                i += 2
                continue
            in_str = not in_str
        elif not in_str and ch == "/" and i + 1 < n and line[i + 1] == "/":
            return line[:i]
        i += 1
    return line


def collect_bsl_files(target: Path) -> list[Path]:
    if not target.exists():
        raise FileNotFoundError(f"Путь не найден: {target}")
    if target.is_file():
        if target.suffix.lower() not in BSL_EXTENSIONS:
            raise ValueError(f"Ожидался файл .bsl или .os, получено: {target.name}")
        return [target]
    files = sorted(
        p for p in target.rglob("*") if p.is_file() and p.suffix.lower() in BSL_EXTENSIONS
    )
    if not files:
        raise ValueError(f"В каталоге {target} не найдено файлов .bsl или .os")
    return files


def extract_procedures(lines: list[str]) -> list[dict[str, Any]]:
    procs: list[dict[str, Any]] = []
    pending_directive: str | None = None
    current: dict[str, Any] | None = None

    for idx, raw_line in enumerate(lines, start=1):
        code = strip_line_comment(raw_line).strip()
        if not code:
            continue

        m_dir = RE_DIRECTIVE.match(code)
        if m_dir:
            pending_directive = m_dir.group(1).casefold()
            continue

        m_start = RE_PROC_START.match(code)
        if m_start:
            current = {
                "name": m_start.group(2),
                "directive": pending_directive or "",
                "start_line": idx,
                "end_line": len(lines),
            }
            pending_directive = None
            continue

        if RE_PROC_END.match(code) and current is not None:
            current["end_line"] = idx
            procs.append(current)
            current = None
            pending_directive = None
            continue

        if current is None:
            pending_directive = None

    if current is not None:
        procs.append(current)
    return procs


def analyze_bsl_text(text: str, rel_file: str) -> list[Finding]:
    lines = text.splitlines()
    findings: list[Finding] = []
    procs = extract_procedures(lines)

    server_proc_names: set[str] = set()
    for p in procs:
        d = p["directive"]
        if d in ("насервере", "насерверебезконтекста", "atserver", "atservernocontext"):
            server_proc_names.add(p["name"].casefold())

    proc_by_line: dict[int, dict[str, Any]] = {}
    for p in procs:
        for ln in range(p["start_line"], p["end_line"] + 1):
            proc_by_line[ln] = p

    # Build regex for server calls inside client loops
    server_call_re = None
    if server_proc_names:
        escaped = "|".join(re.escape(name) for name in sorted(server_proc_names))
        server_call_re = re.compile(rf"(?<![A-Za-zА-Яа-яЁё0-9_.])({escaped})\s*\(", re.IGNORECASE)

    # Track loops, exception blocks, temp tables, transactions
    loop_depth = 0
    in_except_line: int | None = None
    except_has_code = False

    # Temp table tracking: list of (line_num, table_name, snippet, procedure)
    active_temp_tables: list[tuple[int, str, str, str]] = []

    for idx, raw_line in enumerate(lines, start=1):
        code = strip_line_comment(raw_line)
        stripped = code.strip()
        proc_info = proc_by_line.get(idx)
        proc_name = proc_info["name"] if proc_info else "<модуль>"
        proc_dir = proc_info["directive"] if proc_info else ""

        # Reset temp-table window at procedure boundary or statement end after query text
        if RE_PROC_END.match(stripped):
            for tt_line, tt_name, tt_snip, tt_proc in active_temp_tables:
                findings.append(
                    Finding(
                        file=rel_file,
                        line=tt_line,
                        rule_id="BSL003",
                        severity="high",
                        procedure=tt_proc,
                        message=f"Временная таблица '{tt_name}' создана без ИНДЕКСИРОВАТЬ ПО",
                        snippet=tt_snip,
                        recommendation="Добавьте 'ИНДЕКСИРОВАТЬ ПО <ключевые_поля>' сразу после описания временной таблицы.",
                    )
                )
            active_temp_tables.clear()
            loop_depth = 0

        # Empty exception block check (BSL004)
        if in_except_line is not None:
            if RE_END_TRY.match(stripped):
                if not except_has_code:
                    findings.append(
                        Finding(
                            file=rel_file,
                            line=in_except_line,
                            rule_id="BSL004",
                            severity="high",
                            procedure=proc_name,
                            message="Пустой блок Исключение ... КонецПопытки (ошибки скрываются)",
                            snippet=lines[in_except_line - 1].strip(),
                            recommendation="Записывайте ошибку в журнал регистрации (ЗаписьЖурналаРегистрации) или пробрасывайте исключение выше.",
                        )
                    )
                in_except_line = None
                except_has_code = False
            elif stripped:
                except_has_code = True
        elif RE_EXCEPT.match(stripped):
            in_except_line = idx
            except_has_code = False

        if not stripped:
            continue

        # Loop tracking
        if RE_LOOP_START.match(stripped):
            loop_depth += 1
        elif RE_LOOP_END.match(stripped):
            loop_depth = max(0, loop_depth - 1)

        # BSL001: Query in loop
        if loop_depth > 0 and (RE_QUERY_NEW.search(code) or RE_QUERY_EXEC.search(code)):
            findings.append(
                Finding(
                    file=rel_file,
                    line=idx,
                    rule_id="BSL001",
                    severity="critical",
                    procedure=proc_name,
                    message="Создание или выполнение запроса внутри цикла (N+1 обращений к СУБД)",
                    snippet=stripped,
                    recommendation="Вынесите запрос за пределы цикла и передайте массив/таблицу значений параметром (через ВТ или условие В (&Список)).",
                )
            )

        # BSL002: SELECT *
        if RE_SELECT_STAR.search(raw_line):
            findings.append(
                Finding(
                    file=rel_file,
                    line=idx,
                    rule_id="BSL002",
                    severity="high",
                    procedure=proc_name,
                    message="Использование 'ВЫБРАТЬ *' в запросе",
                    snippet=stripped,
                    recommendation="Явно перечислите только необходимые поля таблицы - это снижает нагрузку на СУБД и исключает поломку при изменении структуры.",
                )
            )

        # BSL003: Temp table without INDEX BY
        m_tt = RE_TEMP_TABLE.search(raw_line)
        if m_tt:
            active_temp_tables.append((idx, m_tt.group(1), stripped, proc_name))
        if active_temp_tables and RE_INDEX_BY.search(raw_line):
            active_temp_tables.pop()
        elif active_temp_tables and (";" in code) and not m_tt:
            # Query batch separator or end of Запрос.Текст assignment
            if not raw_line.lstrip().startswith("|") or raw_line.strip().endswith(";"):
                for tt_line, tt_name, tt_snip, tt_proc in active_temp_tables:
                    findings.append(
                        Finding(
                            file=rel_file,
                            line=tt_line,
                            rule_id="BSL003",
                            severity="high",
                            procedure=tt_proc,
                            message=f"Временная таблица '{tt_name}' создана без ИНДЕКСИРОВАТЬ ПО",
                            snippet=tt_snip,
                            recommendation="Добавьте 'ИНДЕКСИРОВАТЬ ПО <ключевые_поля>' для ускорения последующих соединений.",
                        )
                    )
                active_temp_tables.clear()

        # BSL006: Server call inside &НаКлиенте loop
        if loop_depth > 0 and proc_dir in ("наклиенте", "atclient"):
            if server_call_re is not None:
                m_srv = server_call_re.search(code)
                if m_srv:
                    called = m_srv.group(1)
                    findings.append(
                        Finding(
                            file=rel_file,
                            line=idx,
                            rule_id="BSL006",
                            severity="high",
                            procedure=proc_name,
                            message=f"Серверный вызов '{called}()' внутри цикла в клиентской процедуре &НаКлиенте",
                            snippet=stripped,
                            recommendation="Передайте коллекцию на сервер за один вызов и выполните цикл на стороне сервера.",
                        )
                    )

        # BSL007: Hardcoded passwords/tokens
        m_sec = RE_HARDCODED_SECRET.search(code)
        if m_sec:
            val = (m_sec.group(1) or m_sec.group(0)).strip().casefold()
            if val not in PLACEHOLDER_SECRETS:
                findings.append(
                    Finding(
                        file=rel_file,
                        line=idx,
                        rule_id="BSL007",
                        severity="critical",
                        procedure=proc_name,
                        message="Обнаружен захардкоженный пароль, токен или секретный ключ",
                        snippet=re.sub(r'"[^"]+"', '"***REDACTED***"', stripped),
                        recommendation="Удалите секрет из кода, перевыпустите ключ и храните его в защищённом хранилище/константе с правами администратора.",
                    )
                )

    # Flush remaining unindexed temp tables at EOF
    for tt_line, tt_name, tt_snip, tt_proc in active_temp_tables:
        findings.append(
            Finding(
                file=rel_file,
                line=tt_line,
                rule_id="BSL003",
                severity="high",
                procedure=tt_proc,
                message=f"Временная таблица '{tt_name}' создана без ИНДЕКСИРОВАТЬ ПО",
                snippet=tt_snip,
                recommendation="Добавьте 'ИНДЕКСИРОВАТЬ ПО <ключевые_поля>' для ускорения последующих соединений.",
            )
        )

    # BSL005: НачатьТранзакцию() without ОтменитьТранзакцию() per procedure (or module-level)
    scopes: list[tuple[str, int, int]] = [
        (p["name"], p["start_line"], p["end_line"]) for p in procs
    ]
    if not scopes:
        scopes = [("<модуль>", 1, len(lines))]

    for scope_name, start_ln, end_ln in scopes:
        begin_lines: list[int] = []
        has_rollback = False
        for ln in range(start_ln, end_ln + 1):
            code = strip_line_comment(lines[ln - 1])
            if RE_BEGIN_TX.search(code):
                begin_lines.append(ln)
            if RE_ROLLBACK_TX.search(code):
                has_rollback = True
        if begin_lines and not has_rollback:
            first_ln = begin_lines[0]
            findings.append(
                Finding(
                    file=rel_file,
                    line=first_ln,
                    rule_id="BSL005",
                    severity="critical",
                    procedure=scope_name,
                    message="Вызов НачатьТранзакцию() без ОтменитьТранзакцию() в обработчике исключений",
                    snippet=lines[first_ln - 1].strip(),
                    recommendation="Оберните тело транзакции в Попытка ... Исключение ОтменитьТранзакцию(); ВызватьИсключение; КонецПопытки.",
                )
            )

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.file, f.line, f.rule_id))
    return findings


def audit_target(target: Path) -> dict[str, Any]:
    files = collect_bsl_files(target)
    base_dir = target if target.is_dir() else target.parent

    all_findings: list[Finding] = []
    scanned_files: list[dict[str, Any]] = []

    for fpath in files:
        text, enc = read_text_auto(fpath)
        rel = fpath.relative_to(base_dir).as_posix()
        file_findings = analyze_bsl_text(text, rel)
        all_findings.extend(file_findings)
        scanned_files.append(
            {
                "file": rel,
                "encoding": enc,
                "lines": len(text.splitlines()),
                "findings_count": len(file_findings),
            }
        )

    all_findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.file, f.line, f.rule_id))

    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    by_rule: dict[str, int] = {}
    for item in all_findings:
        by_severity[item.severity] = by_severity.get(item.severity, 0) + 1
        by_rule[item.rule_id] = by_rule.get(item.rule_id, 0) + 1

    return {
        "target": str(target),
        "summary": {
            "files_scanned": len(scanned_files),
            "total_findings": len(all_findings),
            "by_severity": by_severity,
            "by_rule": dict(sorted(by_rule.items())),
        },
        "files": scanned_files,
        "findings": [asdict(f) for f in all_findings],
    }


def render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    sev = s["by_severity"]
    lines = [
        "# Отчёт статического аудита 1С (BSL)",
        "",
        f"- **Цель проверки:** `{report['target']}`",
        f"- **Проверено файлов:** {s['files_scanned']}",
        f"- **Всего замечаний:** {s['total_findings']} "
        f"(critical: {sev['critical']}, high: {sev['high']}, medium: {sev['medium']}, low: {sev['low']})",
        "",
    ]

    if not report["findings"]:
        lines.append("Критических и типовых нарушений по активным правилам не обнаружено.")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "## Найденные замечания",
            "",
            "| Критичность | Правило | Файл:строка | Процедура | Описание |",
            "|---|---|---|---|---|",
        ]
    )
    for f in report["findings"]:
        loc = f"`{f['file']}:{f['line']}`"
        msg = f["message"].replace("|", "\\|")
        lines.append(f"| **{f['severity']}** | `{f['rule_id']}` | {loc} | `{f['procedure']}` | {msg} |")

    lines.extend(["", "## Рекомендации по исправлению", ""])
    for f in report["findings"]:
        lines.append(
            f"- **`{f['rule_id']}`** (`{f['file']}:{f['line']}`): {f['recommendation']}"
        )
    return "\n".join(lines) + "\n"


def write_outputs(report: dict[str, Any], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "bsl_audit.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (out_dir / "bsl_audit.md").write_text(render_markdown(report), encoding="utf-8")

    csv_fields = [
        "severity", "rule_id", "file", "line", "procedure", "message", "snippet", "recommendation"
    ]
    with (out_dir / "bsl_audit.csv").open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=csv_fields, delimiter=";")
        writer.writeheader()
        for row in report["findings"]:
            writer.writerow({k: csv_safe(row.get(k, "")) for k in csv_fields})


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Статический анализатор кода 1С (BSL / OneScript)"
    )
    parser.add_argument("--target", required=True, help="Путь к .bsl/.os файлу или каталогу")
    parser.add_argument("--out-dir", default=".", help="Каталог для сохранения отчётов")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Вернуть код выхода 2 при наличии замечаний critical или high",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code in (0, None) else 1
    try:
        report = audit_target(Path(args.target))
        write_outputs(report, Path(args.out_dir))
    except Exception as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1

    sev = report["summary"]["by_severity"]
    if args.strict and (sev["critical"] > 0 or sev["high"] > 0):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
