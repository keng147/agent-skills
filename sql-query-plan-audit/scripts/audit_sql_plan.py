#!/usr/bin/env python3
"""Deterministic PostgreSQL EXPLAIN plan & SQL anti-pattern auditor."""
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
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

RE_SELECT_STAR = re.compile(r"\bSELECT\s+(?:DISTINCT\s+)?\*", re.IGNORECASE)
RE_NOT_IN_SUBQUERY = re.compile(r"\bNOT\s+IN\s*\(\s*SELECT\b", re.IGNORECASE)
RE_LEADING_WILDCARD = re.compile(r"\bI?LIKE\s+['\"]%", re.IGNORECASE)
RE_FUNC_ON_COLUMN = re.compile(
    r"\b(?:WHERE|AND|OR|ON)\b[^;\n]*?\b"
    r"(?:LOWER|UPPER|TRIM|BTRIM|LTRIM|RTRIM|DATE_TRUNC|DATE|TO_CHAR|COALESCE|SUBSTRING|SUBSTR|LEFT|RIGHT|CAST|EXTRACT)\s*\("
    r"[^)\n]*?\b[a-zA-Z_][a-zA-Z0-9_.]*\b[^)\n]*?\)\s*(?:=|!=|<>|>=|<=|>|<|\bIN\b|\bI?LIKE\b)",
    re.IGNORECASE,
)

# Text EXPLAIN regexes
RE_TXT_NODE = re.compile(
    r"^(?P<indent>\s*)(?:->\s*)?(?P<node>[A-Za-z][A-Za-z ]+?)(?:\s+on\s+(?P<rel>[^\s(]+))?\s+"
    r"\(cost=[\d.]+\.\.[\d.]+\s+rows=(?P<plan_rows>\d+)\s+width=\d+\)"
    r"(?:\s+\(actual time=[\d.]+\.\.(?P<actual_time>[\d.]+)\s+rows=(?P<actual_rows>\d+)\s+loops=(?P<loops>\d+)\))?"
)
RE_TXT_ROWS_REMOVED = re.compile(r"Rows Removed by Filter:\s*(\d+)", re.IGNORECASE)
RE_TXT_DISK_SPILL = re.compile(
    r"(external\s+(?:merge\s+)?Disk|Sort Space Type:\s*Disk|Temp Written Blocks:\s*([1-9]\d*)|written=(\d+))",
    re.IGNORECASE,
)
RE_TXT_TEMP_WRITTEN = re.compile(r"temp\s+read=\d+\s+written=([1-9]\d*)", re.IGNORECASE)


@dataclass
class Finding:
    source: str
    location: str
    rule_id: str
    severity: str
    message: str
    details: str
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


def _check_cardinality(
    plan_rows: float | None,
    actual_rows: float | None,
    location: str,
    node_desc: str,
    findings: list[Finding],
) -> None:
    if plan_rows is None or actual_rows is None:
        return
    if max(plan_rows, actual_rows) < 100:
        return
    if plan_rows <= 0:
        ratio = float(actual_rows)
    elif actual_rows <= 0:
        ratio = 0.0
    else:
        ratio = actual_rows / plan_rows

    if ratio >= 10.0 or ratio <= 0.1:
        findings.append(
            Finding(
                source="plan",
                location=location,
                rule_id="PLAN002",
                severity="high",
                message=f"Сильная ошибка оценки кардинальности в узле {node_desc}",
                details=f"Plan Rows={int(plan_rows)}, Actual Rows={int(actual_rows)}, ratio={ratio:.2f}x",
                recommendation="Выполните ANALYZE таблицы, проверьте расширенную статистику (CREATE STATISTICS) или коррелированные фильтры.",
            )
        )


def analyze_json_plan(data: Any, seq_scan_rows: int = 1000) -> tuple[list[Finding], dict[str, Any]]:
    if isinstance(data, list) and data and isinstance(data[0], dict) and "Plan" in data[0]:
        root_wrapper = data[0]
        root_plan = root_wrapper["Plan"]
    elif isinstance(data, dict) and "Plan" in data:
        root_wrapper = data
        root_plan = data["Plan"]
    elif isinstance(data, dict) and "Node Type" in data:
        root_wrapper = {}
        root_plan = data
    else:
        raise ValueError("Некорректная структура JSON-плана PostgreSQL (ожидается ключ 'Plan').")

    findings: list[Finding] = []
    meta = {
        "format": "json",
        "planning_time_ms": root_wrapper.get("Planning Time"),
        "execution_time_ms": root_wrapper.get("Execution Time"),
        "nodes_inspected": 0,
    }

    def walk(node: dict[str, Any], path_str: str) -> None:
        meta["nodes_inspected"] += 1
        node_type = str(node.get("Node Type", "Unknown"))
        rel = node.get("Relation Name") or node.get("Alias") or ""
        node_desc = f"{node_type} ({rel})" if rel else node_type

        plan_rows = node.get("Plan Rows")
        actual_rows = node.get("Actual Rows")
        actual_loops = node.get("Actual Loops") or 1
        rows_removed = node.get("Rows Removed by Filter") or 0

        # PLAN001: Seq Scan on large rows
        if node_type == "Seq Scan":
            effective_rows = (
                (actual_rows if actual_rows is not None else (plan_rows or 0)) + rows_removed
            )
            if effective_rows >= seq_scan_rows:
                findings.append(
                    Finding(
                        source="plan",
                        location=path_str,
                        rule_id="PLAN001",
                        severity="high",
                        message=f"Seq Scan по таблице '{rel or 'unknown'}' обработал {int(effective_rows)} строк",
                        details=(
                            f"Actual Rows={actual_rows}, Rows Removed by Filter={rows_removed}, "
                            f"Plan Rows={plan_rows}, Filter={node.get('Filter', 'нет')}"
                        ),
                        recommendation="Создайте подходящий индекс по колонкам фильтрации/соединения или сузьте выборку.",
                    )
                )

        # PLAN002: Cardinality misestimate
        _check_cardinality(plan_rows, actual_rows, path_str, node_desc, findings)

        # PLAN003: Disk spills
        sort_space_type = str(node.get("Sort Space Type", ""))
        sort_method = str(node.get("Sort Method", ""))
        temp_written = int(node.get("Temp Written Blocks") or 0)
        hash_batches = int(node.get("Hash Batches") or 1)
        if (
            sort_space_type.casefold() == "disk"
            or "external" in sort_method.casefold()
            or temp_written > 0
            or hash_batches > 1
        ):
            findings.append(
                Finding(
                    source="plan",
                    location=path_str,
                    rule_id="PLAN003",
                    severity="critical",
                    message=f"Сброс временных данных на диск в узле {node_desc}",
                    details=(
                        f"Sort Method='{sort_method}', Sort Space Type='{sort_space_type}', "
                        f"Temp Written Blocks={temp_written}, Hash Batches={hash_batches}"
                    ),
                    recommendation="Увеличьте work_mem для сессии/запроса или добавьте индекс, поддерживающий сортировку/группировку.",
                )
            )

        # PLAN004: Nested Loop blowup
        if node_type == "Nested Loop":
            children = node.get("Plans") or []
            max_child_loops = max((int(c.get("Actual Loops") or 1) for c in children), default=1)
            total_out = int((actual_rows or 0) * actual_loops)
            if max_child_loops >= 1000 or total_out >= 10000:
                findings.append(
                    Finding(
                        source="plan",
                        location=path_str,
                        rule_id="PLAN004",
                        severity="critical",
                        message=f"Раздувание Nested Loop: {max_child_loops} внутренних итераций, {total_out} строк на выходе",
                        details=(
                            f"Actual Rows={actual_rows}, Actual Loops={actual_loops}, "
                            f"Max Child Loops={max_child_loops}, Actual Total Time={node.get('Actual Total Time')} ms"
                        ),
                        recommendation="Обновите статистику (ANALYZE), проверьте селективность внешнего узла или переведите соединение на Hash/Merge Join.",
                    )
                )

        for idx, child in enumerate(node.get("Plans") or []):
            walk(child, f"{path_str}/{idx}:{child.get('Node Type', 'Node')}")

    walk(root_plan, f"0:{root_plan.get('Node Type', 'Plan')}")
    return findings, meta


def analyze_text_plan(text: str, seq_scan_rows: int = 1000) -> tuple[list[Finding], dict[str, Any]]:
    lines = text.splitlines()
    findings: list[Finding] = []
    meta: dict[str, Any] = {
        "format": "text",
        "planning_time_ms": None,
        "execution_time_ms": None,
        "nodes_inspected": 0,
    }

    last_node: dict[str, Any] | None = None
    nested_loop_stack: list[tuple[int, int]] = []  # (indent, line_no)

    for ln, raw in enumerate(lines, start=1):
        m_pt = re.search(r"Planning Time:\s*([\d.]+)\s*ms", raw, re.IGNORECASE)
        if m_pt:
            meta["planning_time_ms"] = float(m_pt.group(1))
            continue
        m_et = re.search(r"Execution Time:\s*([\d.]+)\s*ms", raw, re.IGNORECASE)
        if m_et:
            meta["execution_time_ms"] = float(m_et.group(1))
            continue

        m_node = RE_TXT_NODE.match(raw)
        if m_node:
            meta["nodes_inspected"] += 1
            indent = len(m_node.group("indent"))
            node_type = m_node.group("node").strip()
            rel = (m_node.group("rel") or "").strip()
            plan_rows = int(m_node.group("plan_rows"))
            actual_rows = int(m_node.group("actual_rows")) if m_node.group("actual_rows") is not None else None
            loops = int(m_node.group("loops")) if m_node.group("loops") is not None else 1
            node_desc = f"{node_type} ({rel})" if rel else node_type
            loc = f"line:{ln}"

            # Pop closed nested loops
            while nested_loop_stack and indent <= nested_loop_stack[-1][0]:
                nested_loop_stack.pop()

            last_node = {
                "line": ln,
                "node_type": node_type,
                "rel": rel,
                "plan_rows": plan_rows,
                "actual_rows": actual_rows,
                "loops": loops,
                "seq_reported": False,
            }

            if node_type == "Seq Scan":
                eff = actual_rows if actual_rows is not None else plan_rows
                if eff >= seq_scan_rows:
                    last_node["seq_reported"] = True
                    findings.append(
                        Finding(
                            source="plan",
                            location=loc,
                            rule_id="PLAN001",
                            severity="high",
                            message=f"Seq Scan по таблице '{rel or 'unknown'}' обработал {eff} строк",
                            details=f"Plan Rows={plan_rows}, Actual Rows={actual_rows}",
                            recommendation="Создайте индекс по колонкам фильтрации/соединения или сузьте выборку.",
                        )
                    )

            _check_cardinality(plan_rows, actual_rows, loc, node_desc, findings)

            if node_type == "Nested Loop":
                nested_loop_stack.append((indent, ln))
                if actual_rows is not None and actual_rows * loops >= 10000:
                    findings.append(
                        Finding(
                            source="plan",
                            location=loc,
                            rule_id="PLAN004",
                            severity="critical",
                            message=f"Раздувание Nested Loop: {actual_rows * loops} строк на выходе",
                            details=f"Actual Rows={actual_rows}, Actual Loops={loops}",
                            recommendation="Обновите статистику (ANALYZE) и проверьте возможность Hash/Merge Join.",
                        )
                    )
            elif nested_loop_stack and loops >= 1000:
                nl_line = nested_loop_stack[-1][1]
                findings.append(
                    Finding(
                        source="plan",
                        location=f"line:{nl_line}",
                        rule_id="PLAN004",
                        severity="critical",
                        message=f"Раздувание Nested Loop: дочерний узел '{node_desc}' выполнен {loops} раз",
                        details=f"Child line={ln}, Actual Loops={loops}, Actual Rows={actual_rows}",
                        recommendation="Обновите статистику (ANALYZE) и рассмотрите Hash/Merge Join вместо Nested Loop.",
                    )
                )
            continue

        # Check Rows Removed by Filter for preceding Seq Scan
        m_rem = RE_TXT_ROWS_REMOVED.search(raw)
        if m_rem and last_node and last_node["node_type"] == "Seq Scan" and not last_node["seq_reported"]:
            removed = int(m_rem.group(1))
            base = last_node["actual_rows"] if last_node["actual_rows"] is not None else last_node["plan_rows"]
            if base + removed >= seq_scan_rows:
                last_node["seq_reported"] = True
                findings.append(
                    Finding(
                        source="plan",
                        location=f"line:{last_node['line']}",
                        rule_id="PLAN001",
                        severity="high",
                        message=f"Seq Scan по таблице '{last_node['rel'] or 'unknown'}' просканировал {base + removed} строк",
                        details=f"Actual Rows={base}, Rows Removed by Filter={removed}",
                        recommendation="Создайте индекс по колонкам фильтрации/соединения.",
                    )
                )

        # Check disk spill lines
        if RE_TXT_DISK_SPILL.search(raw) or RE_TXT_TEMP_WRITTEN.search(raw):
            findings.append(
                Finding(
                    source="plan",
                    location=f"line:{ln}",
                    rule_id="PLAN003",
                    severity="critical",
                    message="Сброс временных данных на диск (disk spill)",
                    details=raw.strip(),
                    recommendation="Увеличьте work_mem или добавьте индекс для устранения дисковой сортировки/хэширования.",
                )
            )

    if meta["nodes_inspected"] == 0:
        raise ValueError("Не удалось распознать узлы текстового плана EXPLAIN PostgreSQL.")
    return findings, meta


def analyze_plan_file(path: Path, seq_scan_rows: int = 1000) -> tuple[list[Finding], dict[str, Any]]:
    if not path.exists():
        raise FileNotFoundError(f"Файл плана не найден: {path}")
    text, enc = read_text_auto(path)
    stripped = text.lstrip()
    if stripped.startswith(("[", "{")):
        data = json.loads(stripped)
        findings, meta = analyze_json_plan(data, seq_scan_rows=seq_scan_rows)
    else:
        findings, meta = analyze_text_plan(text, seq_scan_rows=seq_scan_rows)
    meta["file"] = str(path)
    meta["encoding"] = enc
    return findings, meta


def strip_sql_comments(sql: str) -> str:
    # Preserve newlines so line numbers remain accurate
    def _blank_block(match: re.Match[str]) -> str:
        return "\n" * match.group(0).count("\n")

    no_block = re.sub(r"/\*.*?\*/", _blank_block, sql, flags=re.DOTALL)
    return re.sub(r"--[^\n]*", "", no_block)


def analyze_sql_text(sql_text: str, filename: str) -> list[Finding]:
    cleaned = strip_sql_comments(sql_text)
    lines = cleaned.splitlines()
    findings: list[Finding] = []

    for ln, line in enumerate(lines, start=1):
        if RE_SELECT_STAR.search(line):
            findings.append(
                Finding(
                    source="sql",
                    location=f"{filename}:{ln}",
                    rule_id="SQL001",
                    severity="medium",
                    message="Использование SELECT * в SQL-запросе",
                    details=line.strip(),
                    recommendation="Явно перечислите нужные столбцы - это уменьшает I/O, трафик и допускает Index-Only Scan.",
                )
            )

        if RE_LEADING_WILDCARD.search(line):
            findings.append(
                Finding(
                    source="sql",
                    location=f"{filename}:{ln}",
                    rule_id="SQL003",
                    severity="high",
                    message="Ведущий символ '%' в LIKE/ILIKE препятствует использованию B-tree индекса",
                    details=line.strip(),
                    recommendation="Используйте GIN/GiST индекс с pg_trgm, полнотекстовый поиск (tsvector) или префиксный поиск.",
                )
            )

        if RE_FUNC_ON_COLUMN.search(line):
            findings.append(
                Finding(
                    source="sql",
                    location=f"{filename}:{ln}",
                    rule_id="SQL004",
                    severity="high",
                    message="Функция оборачивает колонку в условии фильтрации (не-SARGable предикат)",
                    details=line.strip(),
                    recommendation="Создайте функциональный индекс (например, ON tbl (LOWER(col))) или перепишите условие на диапазон по колонке.",
                )
            )

    # Multi-line check for NOT IN (SELECT ...)
    for match in RE_NOT_IN_SUBQUERY.finditer(cleaned):
        ln = cleaned[: match.start()].count("\n") + 1
        snippet = lines[ln - 1].strip() if ln - 1 < len(lines) else match.group(0)
        findings.append(
            Finding(
                source="sql",
                location=f"{filename}:{ln}",
                rule_id="SQL002",
                severity="high",
                message="Использование NOT IN (SELECT ...) - риск пустого результата из-за NULL и медленного плана",
                details=snippet,
                recommendation="Замените на NOT EXISTS (...) или LEFT JOIN ... WHERE right.id IS NULL.",
            )
        )

    return findings


def analyze_sql_file(path: Path) -> tuple[list[Finding], dict[str, Any]]:
    if not path.exists():
        raise FileNotFoundError(f"SQL-файл не найден: {path}")
    text, enc = read_text_auto(path)
    findings = analyze_sql_text(text, path.name)
    meta = {
        "file": str(path),
        "encoding": enc,
        "lines": len(text.splitlines()),
        "findings_count": len(findings),
    }
    return findings, meta


def run_audit(
    plan_path: Path | None,
    sql_path: Path | None,
    seq_scan_rows: int = 1000,
) -> dict[str, Any]:
    if plan_path is None and sql_path is None:
        raise ValueError("Необходимо указать хотя бы один из аргументов: --plan или --sql")

    all_findings: list[Finding] = []
    plan_meta: dict[str, Any] | None = None
    sql_meta: dict[str, Any] | None = None

    if plan_path is not None:
        p_findings, plan_meta = analyze_plan_file(plan_path, seq_scan_rows=seq_scan_rows)
        all_findings.extend(p_findings)

    if sql_path is not None:
        s_findings, sql_meta = analyze_sql_file(sql_path)
        all_findings.extend(s_findings)

    all_findings.sort(
        key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.source, f.rule_id, f.location)
    )

    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    by_rule: dict[str, int] = {}
    for item in all_findings:
        by_severity[item.severity] = by_severity.get(item.severity, 0) + 1
        by_rule[item.rule_id] = by_rule.get(item.rule_id, 0) + 1

    return {
        "summary": {
            "total_findings": len(all_findings),
            "by_severity": by_severity,
            "by_rule": dict(sorted(by_rule.items())),
        },
        "plan_meta": plan_meta,
        "sql_meta": sql_meta,
        "findings": [asdict(f) for f in all_findings],
    }


def render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    sev = s["by_severity"]
    lines = [
        "# Отчёт аудита PostgreSQL EXPLAIN и SQL",
        "",
        f"- **Всего замечаний:** {s['total_findings']} "
        f"(critical: {sev['critical']}, high: {sev['high']}, medium: {sev['medium']}, low: {sev['low']})",
    ]
    if report["plan_meta"]:
        pm = report["plan_meta"]
        lines.append(
            f"- **План:** `{pm['file']}` (формат `{pm['format']}`, узлов: {pm['nodes_inspected']}, "
            f"execution: {pm['execution_time_ms']} ms)"
        )
    if report["sql_meta"]:
        sm = report["sql_meta"]
        lines.append(f"- **SQL:** `{sm['file']}` (строк: {sm['lines']})")
    lines.append("")

    if not report["findings"]:
        lines.append("Проблем по активным правилам не обнаружено.")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "## Найденные проблемы",
            "",
            "| Критичность | Правило | Источник | Локация | Описание | Детали |",
            "|---|---|---|---|---|---|",
        ]
    )
    for f in report["findings"]:
        msg = f["message"].replace("|", "\\|")
        det = f["details"].replace("|", "\\|")
        lines.append(
            f"| **{f['severity']}** | `{f['rule_id']}` | `{f['source']}` | `{f['location']}` | {msg} | {det} |"
        )

    lines.extend(["", "## Рекомендации", ""])
    for f in report["findings"]:
        lines.append(f"- **`{f['rule_id']}`** (`{f['location']}`): {f['recommendation']}")
    return "\n".join(lines) + "\n"


def write_outputs(report: dict[str, Any], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "sql_audit.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (out_dir / "sql_audit.md").write_text(render_markdown(report), encoding="utf-8")

    csv_fields = ["severity", "rule_id", "source", "location", "message", "details", "recommendation"]
    with (out_dir / "sql_audit.csv").open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=csv_fields, delimiter=";")
        writer.writeheader()
        for row in report["findings"]:
            writer.writerow({k: csv_safe(row.get(k, "")) for k in csv_fields})


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Аудит планов выполнения PostgreSQL (EXPLAIN JSON/text) и SQL-запросов"
    )
    parser.add_argument("--plan", help="Путь к файлу плана EXPLAIN (JSON или текст)")
    parser.add_argument("--sql", help="Путь к SQL-файлу для статического анализа")
    parser.add_argument("--out-dir", default=".", help="Каталог для сохранения отчётов")
    parser.add_argument(
        "--seq-scan-rows",
        type=int,
        default=1000,
        help="Порог строк для предупреждения о Seq Scan (по умолчанию 1000)",
    )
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
        report = run_audit(
            plan_path=Path(args.plan) if args.plan else None,
            sql_path=Path(args.sql) if args.sql else None,
            seq_scan_rows=args.seq_scan_rows,
        )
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
