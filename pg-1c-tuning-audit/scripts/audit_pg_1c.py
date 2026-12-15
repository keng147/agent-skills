#!/usr/bin/env python3
"""Deterministic PostgreSQL tuning, pg_stat_statements, and lock-log auditor for 1C:Enterprise."""
from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any

ENCODINGS = ("utf-8-sig", "utf-8", "cp1251", "cp866")
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

D_ZERO = Decimal("0")
D_100 = Decimal("100")
D_1024 = Decimal("1024")
D_QUANT_2 = Decimal("0.01")

_NUMERIC_RE = re.compile(r"^-?\d+(?:\.\d+)?$")
_PG_NUM_STR = r"\d+(?:_\d+)*(?:\.\d+(?:_\d+)*)?"
_MEM_RE = re.compile(rf"^\s*({_PG_NUM_STR})\s*(b|kb|mb|gb|tb)?\s*$", re.IGNORECASE)
_TIME_RE = re.compile(rf"^\s*({_PG_NUM_STR})\s*(us|ms|s|min|h|d)?\s*$", re.IGNORECASE)
_ONEC_TABLE_RE = re.compile(
    r"\b(_AccumRg\w*|_AccRg\w*|_CalcRg\w*|_ChngR\w*|_InfoRg\w*|_Document\w*|_Reference\w*|pg_temp\w*|tt\d+)\b",
    re.IGNORECASE,
)

_DEADLOCK_RE = re.compile(r"deadlock detected|обнаружена взаимоблокировка", re.IGNORECASE)
_LOCK_WAIT_RE = re.compile(
    r"process\s+(?P<pid>\d+)\s+still waiting for\s+(?P<mode>[A-Za-z]+Lock)\s+on\s+(?P<target>.+?)\s+after\s+(?P<ms>\d+(?:\.\d+)?)\s*ms",
    re.IGNORECASE,
)
_LOCK_WAIT_RU_RE = re.compile(
    r"процесс\s+(?P<pid>\d+)\s+(?:вс[её]\s+ещ[её]\s+(?:жд[её]т|ожидает)|продолжает\s+ожидать)(?:\s+блокировку(?:\s+в\s+режиме)?)?\s+(?P<mode>[A-Za-z]+Lock)\s+(?:на|для)\s+(?P<target>.+?)\s+(?:после|уже|в\s+течение|спустя)\s+(?P<ms>\d+(?:[.,]\d+)?)\s*(?:мс|ms)",
    re.IGNORECASE,
)
_LOCK_WAIT_SIMPLE_RE = re.compile(
    r"(?:still waiting for|(?:вс[её]\s+ещ[её]\s+(?:жд[её]т|ожидает)|продолжает\s+ожидать)(?:\s+блокировку(?:\s+в\s+режиме)?)?)\s+(?P<mode>[A-Za-z]+Lock)(?:\s+(?:on|на|для)\s+(?P<target>.+))?",
    re.IGNORECASE,
)
_PID_PREFIX_RE = re.compile(r"(?:\[|\bpid[=:\s]+|Process\s+|Процесс\s+)(?P<pid>\d+)(?:\]|\b)", re.IGNORECASE)
_RELATION_RE = re.compile(
    r"(?:relation|index|отношени[еяию]|таблиц[аеыу]|индекс[аеу]?)\s+(?:\"(?P<quoted>[^\"]+)\"|(?P<unquoted>[A-Za-z0-9_.$]+))",
    re.IGNORECASE,
)
_CONTEXT_LINE_RE = re.compile(r"\b(?:CONTEXT|КОНТЕКСТ)\s*:", re.IGNORECASE)
_NEW_LOG_EVENT_RE = re.compile(r"\b(?:LOG|ERROR|FATAL|PANIC|СООБЩЕНИЕ|ОШИБКА|ВАЖНО|ПАНИКА)\s*:", re.IGNORECASE)

# PostgreSQL defaults (PG 14+) for parameters audited for 1C:Enterprise
PG_DEFAULTS: dict[str, str] = {
    "standard_conforming_strings": "on",
    "escape_string_warning": "on",
    "backslash_quote": "safe_encoding",
    "max_locks_per_transaction": "64",
    "shared_preload_libraries": "",
    "plantuner.fix_empty_table": "off",
    "shared_buffers": "128MB",
    "work_mem": "4MB",
    "temp_buffers": "8MB",
    "max_connections": "100",
    "jit": "on",
    "autovacuum": "on",
    "autovacuum_max_workers": "3",
    "autovacuum_naptime": "1min",
    "max_wal_size": "1GB",
    "checkpoint_completion_target": "0.9",
    "random_page_cost": "4.0",
}

DEFAULT_MEM_UNIT_MB: dict[str, Decimal] = {
    "shared_buffers": Decimal("8") / D_1024,   # 8kB blocks
    "temp_buffers": Decimal("8") / D_1024,     # 8kB blocks
    "work_mem": Decimal("1") / D_1024,         # kB
    "max_wal_size": Decimal("1"),              # MB
}


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    title: str
    details: str
    recommendation: str
    parameter: str = ""
    current_value: str = ""
    recommended_value: str = ""
    source: str = ""
    metrics: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "category": self.category,
            "title": self.title,
            "parameter": self.parameter,
            "current_value": self.current_value,
            "recommended_value": self.recommended_value,
            "details": self.details,
            "recommendation": self.recommendation,
            "source": self.source,
            "metrics": self.metrics,
        }


def q2(value: Decimal) -> Decimal:
    return value.quantize(D_QUANT_2, rounding=ROUND_HALF_UP)


def sanitize_csv_cell(value: Any) -> str:
    """Protect CSV text cells from Formula Injection while keeping valid negative numbers clean."""
    text = "" if value is None else str(value)
    if not text:
        return text
    if _NUMERIC_RE.match(text):
        return text
    if text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def read_text_auto(path: Path) -> tuple[str, str]:
    """Read text file using encoding auto-detection."""
    raw = path.read_bytes()
    for enc in ENCODINGS:
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace"), "utf-8-replace"


def _strip_pg_comment(line: str) -> str:
    """Remove trailing # comments outside single quotes."""
    in_quote = False
    i = 0
    length = len(line)
    while i < length:
        ch = line[i]
        if ch == "'":
            if in_quote and i + 1 < length and line[i + 1] == "'":
                i += 2
                continue
            in_quote = not in_quote
        elif ch == "#" and not in_quote:
            return line[:i]
        i += 1
    return line


def _unquote_pg_value(raw_val: str) -> str:
    val = raw_val.strip()
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1].replace("''", "'")
    return val


def _parse_pg_conf_line(raw_line: str) -> tuple[str, str] | None:
    cleaned = _strip_pg_comment(raw_line).strip()
    if not cleaned:
        return None
    if "=" in cleaned:
        key_part, val_part = cleaned.split("=", 1)
    else:
        parts = cleaned.split(None, 1)
        if len(parts) < 2:
            return None
        key_part, val_part = parts[0], parts[1]
    key = key_part.strip().lower()
    if not key or not re.match(r"^[a-z_][a-z0-9_.]*$", key):
        return None
    val = _unquote_pg_value(val_part)
    return key, val


def parse_pg_conf_text(text: str, source_name: str) -> dict[str, tuple[str, str]]:
    """Parse postgresql.conf or postgresql.auto.conf into {key: (value, source_name)}."""
    params: dict[str, tuple[str, str]] = {}
    for raw_line in text.splitlines():
        parsed = _parse_pg_conf_line(raw_line)
        if parsed is None:
            continue
        key, val = parsed
        if key in ("include", "include_if_exists", "include_dir"):
            continue
        params[key] = (val, source_name)
    return params


def parse_pg_conf_file(
    path: Path,
    _visited: set[Path] | None = None,
    _depth: int = 0,
    missing_includes: list[tuple[str, str]] | None = None,
) -> tuple[dict[str, tuple[str, str]], str]:
    """Parse postgresql.conf resolving include, include_if_exists, and include_dir relative to path."""
    if _visited is None:
        _visited = set()
    resolved = path.resolve()
    if resolved in _visited or _depth > 16:
        return {}, "skipped"
    _visited.add(resolved)

    try:
        text, encoding = read_text_auto(path)
        params: dict[str, tuple[str, str]] = {}
        base_dir = path.parent

        for raw_line in text.splitlines():
            parsed = _parse_pg_conf_line(raw_line)
            if parsed is None:
                continue
            key, val = parsed
            if key in ("include", "include_if_exists"):
                inc_path = Path(val)
                if not inc_path.is_absolute():
                    inc_path = base_dir / inc_path
                if inc_path.is_file():
                    sub_params, _ = parse_pg_conf_file(
                        inc_path, _visited, _depth + 1, missing_includes=missing_includes
                    )
                    params.update(sub_params)
                elif key == "include" and missing_includes is not None:
                    missing_includes.append((val, path.name))
                continue
            if key == "include_dir":
                inc_dir = Path(val)
                if not inc_dir.is_absolute():
                    inc_dir = base_dir / inc_dir
                if inc_dir.is_dir():
                    for child in sorted(inc_dir.iterdir(), key=lambda p: p.name):
                        if child.is_file() and child.suffix == ".conf" and not child.name.startswith("."):
                            sub_params, _ = parse_pg_conf_file(
                                child, _visited, _depth + 1, missing_includes=missing_includes
                            )
                            params.update(sub_params)
                continue
            params[key] = (val, path.name)

        return params, encoding
    finally:
        _visited.discard(resolved)


def normalize_library_name(raw_item: str) -> str:
    """Normalize shared_preload_libraries item by stripping quotes, $libdir/, .so, and .dll."""
    name = raw_item.strip().strip("'").strip('"').strip()
    if name.lower().startswith("$libdir/"):
        name = name[8:]
    elif name.lower().startswith("$libdir\\"):
        name = name[8:]
    low = name.lower()
    if low.endswith(".so"):
        name = name[:-3]
    elif low.endswith(".dll"):
        name = name[:-4]
    return name.strip()


def parse_pg_bool(val: str) -> bool | None:
    low = val.strip().lower()
    if low in ("on", "true", "yes", "1"):
        return True
    if low in ("off", "false", "no", "0"):
        return False
    return None


def parse_pg_memory_mb(val: str, param_name: str = "") -> Decimal | None:
    """Parse PostgreSQL memory string (B, kB, MB, GB, TB, PG16 underscores) into Decimal megabytes."""
    m = _MEM_RE.match(val)
    if not m:
        return None
    try:
        num = Decimal(m.group(1).replace("_", ""))
    except InvalidOperation:
        return None
    unit = (m.group(2) or "").lower()
    if not unit:
        factor = DEFAULT_MEM_UNIT_MB.get(param_name.lower(), Decimal("1"))
        return num * factor
    if unit == "b":
        return num / (D_1024 * D_1024)
    if unit == "kb":
        return num / D_1024
    if unit == "mb":
        return num
    if unit == "gb":
        return num * D_1024
    if unit == "tb":
        return num * D_1024 * D_1024
    return None


def parse_pg_time_seconds(val: str) -> Decimal | None:
    """Parse PostgreSQL time string (us, ms, s, min, h, d, PG16 underscores) into Decimal seconds."""
    m = _TIME_RE.match(val)
    if not m:
        return None
    try:
        num = Decimal(m.group(1).replace("_", ""))
    except InvalidOperation:
        return None
    unit = (m.group(2) or "s").lower()
    if unit == "us":
        return num / Decimal("1000000")
    if unit == "ms":
        return num / Decimal("1000")
    if unit == "s":
        return num
    if unit == "min":
        return num * Decimal("60")
    if unit == "h":
        return num * Decimal("3600")
    if unit == "d":
        return num * Decimal("86400")
    return None


def parse_decimal_safe(val: Any) -> Decimal | None:
    if val is None:
        return None
    text = str(val).strip().replace(",", ".")
    if not text:
        return None
    if re.match(r"^-?\d+(?:_\d+)*(?:\.\d+(?:_\d+)*)?$", text):
        text = text.replace("_", "")
    try:
        return Decimal(text)
    except InvalidOperation:
        return None


def effective_param(
    merged: dict[str, tuple[str, str]],
    key: str,
) -> tuple[str, str]:
    if key in merged:
        return merged[key]
    return PG_DEFAULTS.get(key, ""), "default"


def audit_config(
    merged: dict[str, tuple[str, str]],
    ram_gb: Decimal | None,
    cpu_cores: int | None,
) -> list[Finding]:
    findings: list[Finding] = []

    # PG1C001: 1C baseline string escaping
    scs_val, scs_src = effective_param(merged, "standard_conforming_strings")
    esw_val, esw_src = effective_param(merged, "escape_string_warning")
    bsq_val, bsq_src = effective_param(merged, "backslash_quote")

    scs_bool = parse_pg_bool(scs_val)
    esw_bool = parse_pg_bool(esw_val)
    bsq_bool = parse_pg_bool(bsq_val)

    escaping_issues: list[str] = []
    if scs_bool is not False:
        escaping_issues.append(f"standard_conforming_strings={scs_val} ({scs_src}), требуется off")
    if esw_bool is not False:
        escaping_issues.append(f"escape_string_warning={esw_val} ({esw_src}), требуется off")
    if bsq_bool is False:
        escaping_issues.append(f"backslash_quote={bsq_val} ({bsq_src}), нельзя off (требуется safe_encoding или on)")

    if escaping_issues:
        findings.append(
            Finding(
                rule_id="PG1C001",
                severity="critical",
                category="1c_compatibility",
                title="Нарушены базовые параметры экранирования строк для 1С:Предприятие",
                parameter="standard_conforming_strings / escape_string_warning / backslash_quote",
                current_value="; ".join(escaping_issues),
                recommended_value="standard_conforming_strings = off; escape_string_warning = off; backslash_quote = safe_encoding",
                details=(
                    "Платформа 1С:Предприятие использует нестандартное экранирование строковых литералов. "
                    "Обнаружены несовместимые значения: " + "; ".join(escaping_issues) + "."
                ),
                recommendation=(
                    "Установите в postgresql.conf: standard_conforming_strings = off, "
                    "escape_string_warning = off, backslash_quote = safe_encoding."
                ),
                source=scs_src if scs_src != "default" else (esw_src if esw_src != "default" else bsq_src),
            )
        )

    # PG1C002: max_locks_per_transaction >= 256
    mlpt_val, mlpt_src = effective_param(merged, "max_locks_per_transaction")
    mlpt_dec = parse_decimal_safe(mlpt_val)
    if mlpt_dec is None or mlpt_dec < Decimal("256"):
        findings.append(
            Finding(
                rule_id="PG1C002",
                severity="critical",
                category="locks",
                title="Недостаточное значение max_locks_per_transaction для 1С",
                parameter="max_locks_per_transaction",
                current_value=f"{mlpt_val} ({mlpt_src})",
                recommended_value="256 (или 512 для крупных баз)",
                details=(
                    f"Текущее значение max_locks_per_transaction = {mlpt_val} ({mlpt_src}), что ниже минимума 256. "
                    "При проведении документов и закрытии месяца в 1С это приводит к ошибке 'out of shared memory'."
                ),
                recommendation="Увеличьте max_locks_per_transaction до 256 (для высоконагруженных баз 1С: 512) и перезапустите PostgreSQL.",
                source=mlpt_src,
                metrics={"max_locks_per_transaction": str(mlpt_dec) if mlpt_dec is not None else mlpt_val},
            )
        )

    # PG1C003: shared_preload_libraries (online_analyze, plantuner) & plantuner.fix_empty_table
    spl_val, spl_src = effective_param(merged, "shared_preload_libraries")
    libs = [normalize_library_name(item).lower() for item in spl_val.split(",") if item.strip()]
    missing_libs = [lib for lib in ("online_analyze", "plantuner") if lib not in libs]
    pt_val, pt_src = effective_param(merged, "plantuner.fix_empty_table")
    pt_bool = parse_pg_bool(pt_val)

    ext_issues: list[str] = []
    if missing_libs:
        ext_issues.append(f"в shared_preload_libraries отсутствуют: {', '.join(missing_libs)}")
    if pt_bool is not True:
        ext_issues.append(f"plantuner.fix_empty_table={pt_val} ({pt_src}), требуется on")

    if ext_issues:
        findings.append(
            Finding(
                rule_id="PG1C003",
                severity="high",
                category="planner",
                title="Не настроены расширения планировщика PostgreSQL для 1С (online_analyze / plantuner)",
                parameter="shared_preload_libraries / plantuner.fix_empty_table",
                current_value=f"shared_preload_libraries='{spl_val}' ({spl_src}); plantuner.fix_empty_table={pt_val} ({pt_src})",
                recommended_value="shared_preload_libraries = 'online_analyze, plantuner'; plantuner.fix_empty_table = on",
                details=(
                    "1С активно использует временные таблицы; без online_analyze и plantuner планировщик "
                    "строит неверные планы (Nested Loop по пустой статистике). Проблемы: " + "; ".join(ext_issues) + "."
                ),
                recommendation=(
                    "Подключите online_analyze и plantuner в shared_preload_libraries, включите "
                    "plantuner.fix_empty_table = on и перезапустите сервер."
                ),
                source=spl_src if spl_src != "default" else pt_src,
                metrics={"missing_libraries": missing_libs, "plantuner_fix_empty_table": pt_val},
            )
        )

    # PG1C004: Memory OOM / sizing risk when --ram-gb is provided
    if ram_gb is not None:
        ram_mb = ram_gb * D_1024
        sb_val, sb_src = effective_param(merged, "shared_buffers")
        wm_val, wm_src = effective_param(merged, "work_mem")
        tb_val, tb_src = effective_param(merged, "temp_buffers")
        mc_val, mc_src = effective_param(merged, "max_connections")

        sb_mb = parse_pg_memory_mb(sb_val, "shared_buffers")
        wm_mb = parse_pg_memory_mb(wm_val, "work_mem")
        tb_mb = parse_pg_memory_mb(tb_val, "temp_buffers")
        mc_dec = parse_decimal_safe(mc_val) or Decimal("100")

        mem_issues: list[str] = []
        mem_metrics: dict[str, Any] = {"ram_gb": str(q2(ram_gb))}

        if sb_mb is not None and ram_mb > D_ZERO:
            sb_pct = q2((sb_mb / ram_mb) * D_100)
            mem_metrics["shared_buffers_mb"] = str(q2(sb_mb))
            mem_metrics["shared_buffers_ram_pct"] = str(sb_pct)
            if ram_gb >= Decimal("4") and sb_mb < D_1024:
                mem_issues.append(f"shared_buffers={sb_val} ({q2(sb_mb)} MB < 1024 MB)")
            elif sb_pct < Decimal("20") or sb_pct > Decimal("30"):
                mem_issues.append(
                    f"shared_buffers={sb_val} ({sb_pct}% RAM вне рекомендуемого диапазона 20%-30%)"
                )

        if wm_mb is not None and ram_mb > D_ZERO:
            worst_wm_mb = wm_mb * mc_dec
            wm_pct = q2((worst_wm_mb / ram_mb) * D_100)
            mem_metrics["work_mem_mb"] = str(q2(wm_mb))
            mem_metrics["max_connections"] = str(int(mc_dec))
            mem_metrics["work_mem_x_max_conn_mb"] = str(q2(worst_wm_mb))
            mem_metrics["work_mem_x_max_conn_ram_pct"] = str(wm_pct)
            if wm_pct > Decimal("50"):
                mem_issues.append(
                    f"work_mem ({wm_val}) * max_connections ({int(mc_dec)}) = {q2(worst_wm_mb / D_1024)} GB "
                    f"({wm_pct}% RAM > 50%, риск Linux OOM Killer при джойнах временных таблиц 1С)"
                )

        if tb_mb is not None:
            mem_metrics["temp_buffers_mb"] = str(q2(tb_mb))
            if tb_mb < Decimal("32"):
                mem_issues.append(f"temp_buffers={tb_val} ({q2(tb_mb)} MB < 32 MB)")

        if mem_issues:
            rec_sb_mb = int(max(Decimal("256"), (ram_gb * D_1024 * Decimal("0.25")).quantize(Decimal("1"), rounding=ROUND_HALF_UP)))
            findings.append(
                Finding(
                    rule_id="PG1C004",
                    severity="high",
                    category="memory",
                    title="Риски OOM или неоптимального распределения памяти под 1С",
                    parameter="shared_buffers / work_mem / temp_buffers / max_connections",
                    current_value="; ".join(mem_issues),
                    recommended_value=f"shared_buffers = {rec_sb_mb}MB (25% RAM); temp_buffers >= 32MB; work_mem * max_connections <= 50% RAM",
                    details=(
                        f"При объёме ОЗУ {q2(ram_gb)} GB выявлены проблемы конфигурации памяти: "
                        + "; ".join(mem_issues)
                        + "."
                    ),
                    recommendation=(
                        f"Установите shared_buffers в пределах 20%-30% RAM ({rec_sb_mb}MB), "
                        "temp_buffers не ниже 32MB-64MB и ограничьте произведение work_mem * max_connections <= 50% RAM "
                        "(либо используйте пулер соединений PgBouncer)."
                    ),
                    source=sb_src if sb_src != "default" else wm_src,
                    metrics=mem_metrics,
                )
            )

    # PG1C005: jit = off
    jit_val, jit_src = effective_param(merged, "jit")
    jit_bool = parse_pg_bool(jit_val)
    if jit_bool is not False:
        findings.append(
            Finding(
                rule_id="PG1C005",
                severity="high",
                category="planner",
                title="Включён JIT (jit = on), деградирующий многотабличные запросы 1С",
                parameter="jit",
                current_value=f"{jit_val} ({jit_src})",
                recommended_value="off",
                details=(
                    f"Параметр jit={jit_val} ({jit_src}). В PostgreSQL 12+ JIT-компиляция запросов 1С "
                    "с десятками JOIN и временных таблиц добавляет сотни миллисекунд накладных расходов LLVM."
                ),
                recommendation="Отключите JIT в postgresql.conf: jit = off.",
                source=jit_src,
            )
        )

    # PG1C006: Autovacuum / WAL / I/O bottlenecks
    av_val, av_src = effective_param(merged, "autovacuum")
    avw_val, avw_src = effective_param(merged, "autovacuum_max_workers")
    avn_val, avn_src = effective_param(merged, "autovacuum_naptime")
    wal_val, wal_src = effective_param(merged, "max_wal_size")
    cct_val, cct_src = effective_param(merged, "checkpoint_completion_target")
    rpc_val, rpc_src = effective_param(merged, "random_page_cost")

    io_issues: list[str] = []
    io_metrics: dict[str, Any] = {}

    if parse_pg_bool(av_val) is False:
        io_issues.append(f"autovacuum={av_val} ({av_src}), должен быть on")

    avw_dec = parse_decimal_safe(avw_val)
    if cpu_cores is not None and cpu_cores >= 8 and (avw_dec is None or avw_dec < Decimal("4")):
        io_issues.append(f"autovacuum_max_workers={avw_val} ({avw_src}) < 4 при {cpu_cores} ядрах CPU")
        io_metrics["autovacuum_max_workers"] = str(avw_dec) if avw_dec is not None else avw_val
        io_metrics["cpu_cores"] = cpu_cores

    avn_sec = parse_pg_time_seconds(avn_val)
    if avn_sec is not None and avn_sec > Decimal("20"):
        io_issues.append(f"autovacuum_naptime={avn_val} ({q2(avn_sec)}s > 20s)")
        io_metrics["autovacuum_naptime_s"] = str(q2(avn_sec))

    wal_mb = parse_pg_memory_mb(wal_val, "max_wal_size")
    if wal_mb is not None and wal_mb < Decimal("4096"):
        io_issues.append(f"max_wal_size={wal_val} ({q2(wal_mb / D_1024)}GB < 4GB)")
        io_metrics["max_wal_size_mb"] = str(q2(wal_mb))

    cct_dec = parse_decimal_safe(cct_val)
    if cct_dec is not None and cct_dec < Decimal("0.8"):
        io_issues.append(f"checkpoint_completion_target={cct_val} (< 0.8)")
        io_metrics["checkpoint_completion_target"] = str(cct_dec)

    rpc_dec = parse_decimal_safe(rpc_val)
    if rpc_dec is not None and rpc_dec > Decimal("1.5"):
        io_issues.append(f"random_page_cost={rpc_val} (> 1.5, неоптимально для SSD/NVMe)")
        io_metrics["random_page_cost"] = str(rpc_dec)

    if io_issues:
        findings.append(
            Finding(
                rule_id="PG1C006",
                severity="medium",
                category="autovacuum_wal_io",
                title="Узкие места Autovacuum, WAL или стоимости I/O для нагрузки 1С",
                parameter="autovacuum / max_wal_size / checkpoint_completion_target / random_page_cost",
                current_value="; ".join(io_issues),
                recommended_value=(
                    "autovacuum = on; autovacuum_max_workers >= 4; autovacuum_naptime = 15s; "
                    "max_wal_size >= 4GB; checkpoint_completion_target = 0.9; random_page_cost = 1.1"
                ),
                details="Выявлены параметры, замедляющие очистку таблиц и запись WAL в 1С: " + "; ".join(io_issues) + ".",
                recommendation=(
                    "Настройте агрессивный autovacuum (naptime <= 20s, workers >= 4 при >= 8 CPU), "
                    "увеличьте max_wal_size минимум до 4GB-8GB, задайте checkpoint_completion_target = 0.9 "
                    "и random_page_cost = 1.1 для SSD/NVMe."
                ),
                source=av_src if av_src != "default" else (wal_src if wal_src != "default" else rpc_src),
                metrics=io_metrics,
            )
        )

    return findings


def _detect_csv_delimiter(sample_line: str) -> str:
    candidates = (",", ";", "\t", "|")
    best = ","
    best_count = 0
    for delim in candidates:
        cnt = sample_line.count(delim)
        if cnt > best_count:
            best = delim
            best_count = cnt
    return best


def audit_stats_csv(path: Path) -> tuple[list[Finding], dict[str, Any]]:
    """Audit pg_stat_statements CSV export for PG1C007."""
    text, encoding = read_text_auto(path)
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return [], {"encoding": encoding, "rows_analyzed": 0, "flagged_queries": 0}

    delim = _detect_csv_delimiter(lines[0])
    reader = csv.DictReader(io.StringIO(text), delimiter=delim)
    if not reader.fieldnames:
        return [], {"encoding": encoding, "rows_analyzed": 0, "flagged_queries": 0}

    findings: list[Finding] = []
    rows_analyzed = 0
    flagged = 0

    for idx, raw_row in enumerate(reader, start=1):
        row = {(k or "").strip().lower(): (v or "").strip() for k, v in raw_row.items()}
        query = row.get("query", "")
        if not query and not any(row.values()):
            continue
        rows_analyzed += 1

        temp_written = parse_decimal_safe(row.get("temp_blks_written")) or D_ZERO
        blks_hit = parse_decimal_safe(row.get("shared_blks_hit")) or D_ZERO
        blks_read = parse_decimal_safe(row.get("shared_blks_read")) or D_ZERO
        calls = parse_decimal_safe(row.get("calls")) or D_ZERO
        total_ms = parse_decimal_safe(row.get("total_exec_time") or row.get("total_time")) or D_ZERO
        mean_ms = parse_decimal_safe(row.get("mean_exec_time") or row.get("mean_time"))
        if mean_ms is None and calls > D_ZERO:
            mean_ms = total_ms / calls
        mean_ms = mean_ms or D_ZERO

        total_blks = blks_hit + blks_read
        hit_ratio: Decimal | None = None
        if total_blks > D_ZERO:
            hit_ratio = q2((blks_hit / total_blks) * D_100)

        reasons: list[str] = []
        if temp_written > D_ZERO:
            temp_mb = q2((temp_written * Decimal("8")) / D_1024)
            reasons.append(f"сброс временных блоков на диск (temp_blks_written={int(temp_written)}, ~{temp_mb} MB)")
        if (
            hit_ratio is not None
            and hit_ratio < Decimal("95")
            and (calls >= Decimal("10") or blks_read >= Decimal("100"))
        ):
            reasons.append(f"низкий cache hit ratio = {hit_ratio}% (< 95%)")

        if not reasons:
            continue

        flagged += 1
        onec_tables = sorted({m.group(1) for m in _ONEC_TABLE_RE.finditer(query)})
        query_preview = " ".join(query.split())
        if len(query_preview) > 160:
            query_preview = query_preview[:157] + "..."

        table_note = f"Затронуты таблицы 1С: {', '.join(onec_tables)}." if onec_tables else "Таблицы 1С в тексте запроса явно не распознаны."
        qid = row.get("queryid") or f"row-{idx}"

        findings.append(
            Finding(
                rule_id="PG1C007",
                severity="high",
                category="pg_stat_statements",
                title=f"Тяжёлый запрос в pg_stat_statements ({qid})",
                parameter=f"queryid={qid}",
                current_value="; ".join(reasons),
                recommended_value="temp_blks_written = 0; cache hit ratio >= 95%",
                details=(
                    f"{'; '.join(reasons)}. {table_note} "
                    f"Вызовов: {int(calls)}, total_exec_time: {q2(total_ms)} ms, mean_exec_time: {q2(mean_ms)} ms. "
                    f"Фрагмент SQL: {query_preview}"
                ),
                recommendation=(
                    "Проверьте план выполнения (EXPLAIN ANALYZE BUFFERS), добавьте/уточните индексы под отборы 1С, "
                    "увеличьте work_mem/temp_buffers и проверьте актуальность статистики таблиц."
                ),
                source=path.name,
                metrics={
                    "queryid": qid,
                    "calls": int(calls),
                    "total_exec_time_ms": str(q2(total_ms)),
                    "mean_exec_time_ms": str(q2(mean_ms)),
                    "temp_blks_written": int(temp_written),
                    "cache_hit_ratio_pct": str(hit_ratio) if hit_ratio is not None else None,
                    "onec_tables": onec_tables,
                },
            )
        )

    summary = {
        "encoding": encoding,
        "rows_analyzed": rows_analyzed,
        "flagged_queries": flagged,
    }
    return findings, summary


def _extract_best_relation(lines: list[str], idx: int, inline_target: str = "") -> str:
    """Resolve relation/index name, preferring quoted names from CONTEXT:/КОНТЕКСТ: over numeric OIDs."""
    # 1. If inline target already has a quoted non-numeric name, use it immediately
    if inline_target:
        m_inline = _RELATION_RE.search(inline_target)
        if m_inline and m_inline.group("quoted") and not m_inline.group("quoted").isdigit():
            return m_inline.group("quoted")

    # 2. Collect follow-up lines for this event (stop at next top-level log event)
    window_lines: list[str] = []
    for nxt in lines[idx + 1 : min(idx + 25, len(lines))]:
        if _NEW_LOG_EVENT_RE.search(nxt):
            break
        window_lines.append(nxt)

    # 3. Prefer quoted (or non-numeric) relation/index names from CONTEXT: / КОНТЕКСТ: lines
    for wline in window_lines:
        if _CONTEXT_LINE_RE.search(wline):
            for m in _RELATION_RE.finditer(wline):
                name = m.group("quoted") or m.group("unquoted")
                if name and not name.isdigit():
                    return name

    # 4. Next prefer any quoted non-numeric relation/index name in the follow-up window
    for wline in window_lines:
        for m in _RELATION_RE.finditer(wline):
            if m.group("quoted") and not m.group("quoted").isdigit():
                return m.group("quoted")

    # 5. Fallback to inline target match (including numeric OID) or window match
    if inline_target:
        m_inline = _RELATION_RE.search(inline_target)
        if m_inline:
            return m_inline.group("quoted") or m_inline.group("unquoted")
        return inline_target[:64]

    for wline in window_lines:
        m = _RELATION_RE.search(wline)
        if m:
            return m.group("quoted") or m.group("unquoted")
    return "unknown"


def audit_lock_log(path: Path) -> tuple[list[Finding], dict[str, Any]]:
    """Audit PostgreSQL log for deadlocks and long lock waits (PG1C008)."""
    text, encoding = read_text_auto(path)
    lines = text.splitlines()

    deadlock_events: list[dict[str, Any]] = []
    lock_wait_groups: dict[tuple[str, str], dict[str, Any]] = {}

    for idx, line in enumerate(lines):
        if _DEADLOCK_RE.search(line):
            pid_m = _PID_PREFIX_RE.search(line)
            pid = pid_m.group("pid") if pid_m else "unknown"
            relation = _extract_best_relation(lines, idx)
            deadlock_events.append({"pid": pid, "relation": relation, "line": idx + 1})
            continue

        m = _LOCK_WAIT_RE.search(line) or _LOCK_WAIT_RU_RE.search(line)
        if m:
            pid = m.group("pid")
            mode = m.group("mode")
            target = m.group("target").strip()
            wait_ms = parse_decimal_safe(m.group("ms")) or D_ZERO
            relation = _extract_best_relation(lines, idx, inline_target=target)
            key = (relation, mode)
            grp = lock_wait_groups.setdefault(
                key,
                {
                    "relation": relation,
                    "mode": mode,
                    "count": 0,
                    "pids": set(),
                    "max_wait_ms": D_ZERO,
                    "total_wait_ms": D_ZERO,
                },
            )
            grp["count"] += 1
            grp["pids"].add(pid)
            if wait_ms > grp["max_wait_ms"]:
                grp["max_wait_ms"] = wait_ms
            grp["total_wait_ms"] += wait_ms
            continue

        ms = _LOCK_WAIT_SIMPLE_RE.search(line)
        if ms:
            pid_m = _PID_PREFIX_RE.search(line)
            pid = pid_m.group("pid") if pid_m else "unknown"
            mode = ms.group("mode")
            target = (ms.group("target") or "unknown").strip()
            relation = _extract_best_relation(lines, idx, inline_target=target)
            key = (relation, mode)
            grp = lock_wait_groups.setdefault(
                key,
                {
                    "relation": relation,
                    "mode": mode,
                    "count": 0,
                    "pids": set(),
                    "max_wait_ms": D_ZERO,
                    "total_wait_ms": D_ZERO,
                },
            )
            grp["count"] += 1
            grp["pids"].add(pid)

    findings: list[Finding] = []

    if deadlock_events:
        by_rel: dict[str, dict[str, Any]] = {}
        for ev in deadlock_events:
            rel = ev["relation"]
            slot = by_rel.setdefault(rel, {"count": 0, "pids": set()})
            slot["count"] += 1
            slot["pids"].add(ev["pid"])

        parts = [
            f"relation={rel}: {info['count']} (PID: {', '.join(sorted(info['pids']))})"
            for rel, info in sorted(by_rel.items())
        ]
        findings.append(
            Finding(
                rule_id="PG1C008",
                severity="critical",
                category="locks",
                title=f"Обнаружены взаимоблокировки (deadlock detected): {len(deadlock_events)}",
                parameter="deadlock_detected",
                current_value="; ".join(parts),
                recommended_value="0 deadlocks",
                details=(
                    f"В журнале PostgreSQL найдено {len(deadlock_events)} событий 'deadlock detected'. "
                    "Агрегация по объектам и PID: " + "; ".join(parts) + "."
                ),
                recommendation=(
                    "Проверьте порядок захвата управляемых блокировок в 1С (БлокировкаДанных), "
                    "уменьшите длительность транзакций и проверьте регламентные задания."
                ),
                source=path.name,
                metrics={
                    "deadlock_count": len(deadlock_events),
                    "by_relation": {
                        rel: {"count": info["count"], "pids": sorted(info["pids"])}
                        for rel, info in sorted(by_rel.items())
                    },
                },
            )
        )

    for (relation, mode), grp in sorted(lock_wait_groups.items()):
        pids_sorted = sorted(grp["pids"])
        max_ms = q2(grp["max_wait_ms"])
        total_ms = q2(grp["total_wait_ms"])
        wait_severity = "medium" if mode.lower() == "accesssharelock" else "critical"
        findings.append(
            Finding(
                rule_id="PG1C008",
                severity=wait_severity,
                category="locks",
                title=f"Длительные ожидания блокировки {mode} на {relation}",
                parameter=f"lock_wait:{mode}:{relation}",
                current_value=f"событий={grp['count']}, max_wait={max_ms} ms, PIDs={','.join(pids_sorted)}",
                recommended_value="Отсутствие длительных ожиданий ShareLock/ExclusiveLock",
                details=(
                    f"Зафиксировано {grp['count']} ожиданий блокировки {mode} на объекте '{relation}' "
                    f"(PID: {', '.join(pids_sorted)}). Максимальное ожидание: {max_ms} ms, суммарное: {total_ms} ms."
                ),
                recommendation=(
                    "Сопоставьте PID с технологическим журналом 1С (ТЖ), сократите время удержания транзакций "
                    "и проверьте наличие индексов на фильтруемых полях таблиц 1С."
                ),
                source=path.name,
                metrics={
                    "relation": relation,
                    "lock_mode": mode,
                    "wait_count": grp["count"],
                    "pids": pids_sorted,
                    "max_wait_ms": str(max_ms),
                    "total_wait_ms": str(total_ms),
                },
            )
        )

    summary = {
        "encoding": encoding,
        "lines_analyzed": len(lines),
        "deadlock_count": len(deadlock_events),
        "lock_wait_groups": len(lock_wait_groups),
        "lock_wait_events": sum(g["count"] for g in lock_wait_groups.values()),
    }
    return findings, summary


def build_recommended_conf(
    merged: dict[str, tuple[str, str]],
    ram_gb: Decimal | None,
    cpu_cores: int | None,
) -> str:
    """Generate a ready-to-use postgresql_1c_recommended.conf snippet."""
    eff_ram = ram_gb if ram_gb is not None else Decimal("16")
    eff_cpu = cpu_cores if cpu_cores is not None else 8

    sb_mb = int(max(Decimal("64"), (eff_ram * D_1024 * Decimal("0.25")).quantize(Decimal("1"), rounding=ROUND_HALF_UP)))
    ec_mb = int(max(Decimal("128"), (eff_ram * D_1024 * Decimal("0.75")).quantize(Decimal("1"), rounding=ROUND_HALF_UP)))
    mc_raw, _ = effective_param(merged, "max_connections")
    mc_dec = parse_decimal_safe(mc_raw) or Decimal("200")
    mc_orig = max(50, int(mc_dec))
    mc_capped = mc_orig > 500
    mc_int = 500 if mc_capped else mc_orig

    # Keep work_mem * max_connections safely within 30% RAM (also safe against mc_orig)
    max_wm_mb = (eff_ram * D_1024 * Decimal("0.30")) / Decimal(mc_orig)
    if max_wm_mb >= Decimal("1"):
        wm_str = f"{min(256, int(max_wm_mb))}MB"
    else:
        wm_kb = max(256, int((eff_ram * D_1024 * Decimal("0.30") * D_1024) / Decimal(mc_int)))
        wm_str = f"{wm_kb}kB"
    av_workers = max(4, min(8, eff_cpu // 2))

    # Preserve existing max_locks_per_transaction if already >= 256
    mlpt_raw, _ = effective_param(merged, "max_locks_per_transaction")
    mlpt_dec = parse_decimal_safe(mlpt_raw)
    rec_mlpt = max(256, int(mlpt_dec)) if mlpt_dec is not None else 256

    # Merge existing shared_preload_libraries (e.g. pg_stat_statements, auto_explain) with 1C extensions
    spl_raw, _ = effective_param(merged, "shared_preload_libraries")
    merged_libs: list[str] = []
    seen_libs: set[str] = set()
    for item in spl_raw.split(","):
        cleaned = normalize_library_name(item)
        if cleaned and cleaned.lower() not in seen_libs:
            merged_libs.append(cleaned)
            seen_libs.add(cleaned.lower())
    for req_lib in ("online_analyze", "plantuner"):
        if req_lib not in seen_libs:
            merged_libs.append(req_lib)
            seen_libs.add(req_lib)
    spl_merged_str = ", ".join(merged_libs)

    lines = [
        "# postgresql_1c_recommended.conf (generated by pg-1c-tuning-audit)",
        f"# Hardware profile: RAM={q2(eff_ram)}GB, CPU={eff_cpu} cores, max_connections={mc_int}",
        "",
        "# 1C:Enterprise string escaping baseline (PG1C001)",
        "standard_conforming_strings = off",
        "escape_string_warning = off",
        "backslash_quote = safe_encoding",
        "",
        "# Locks and planner extensions (PG1C002, PG1C003, PG1C005)",
        f"max_locks_per_transaction = {rec_mlpt}",
        f"shared_preload_libraries = '{spl_merged_str}'",
        "plantuner.fix_empty_table = on",
        "jit = off",
        "",
        "# Memory sizing (PG1C004)",
        f"shared_buffers = {sb_mb}MB",
        f"effective_cache_size = {ec_mb}MB",
        f"work_mem = {wm_str}",
        "temp_buffers = 64MB",
        (
            f"max_connections = {mc_int}  # ограничено с {mc_orig}; используйте PgBouncer для пулинга соединений"
            if mc_capped
            else f"max_connections = {mc_int}"
        ),
        "",
        "# Autovacuum, WAL, and SSD/NVMe I/O (PG1C006)",
        "autovacuum = on",
        f"autovacuum_max_workers = {av_workers}",
        "autovacuum_naptime = 15s",
        "max_wal_size = 8GB",
        "checkpoint_completion_target = 0.9",
        "random_page_cost = 1.1",
    ]
    return "\n".join(lines)


def write_outputs(
    out_dir: Path,
    findings: list[Finding],
    summary: dict[str, Any],
    recommended_conf: str,
) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)

    sorted_findings = sorted(
        findings,
        key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.rule_id, f.parameter),
    )

    json_path = out_dir / "pg_1c_audit.json"
    md_path = out_dir / "pg_1c_audit.md"
    csv_path = out_dir / "pg_1c_audit.csv"

    payload = {
        "summary": summary,
        "findings": [f.to_dict() for f in sorted_findings],
        "recommended_conf": recommended_conf,
    }
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # CSV output with Formula Injection protection
    csv_fields = [
        "rule_id",
        "severity",
        "category",
        "parameter",
        "current_value",
        "recommended_value",
        "title",
        "details",
        "recommendation",
        "source",
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=csv_fields)
        writer.writeheader()
        for item in sorted_findings:
            row_dict = item.to_dict()
            writer.writerow({k: sanitize_csv_cell(row_dict.get(k, "")) for k in csv_fields})

    # Markdown report
    counts = summary["severity_counts"]
    md_lines = [
        "# Отчёт аудита PostgreSQL для 1С:Предприятие",
        "",
        "## Сводка",
        f"- Всего замечаний: **{summary['total_findings']}**",
        f"- Critical: **{counts['critical']}** | High: **{counts['high']}** | Medium: **{counts['medium']}** | Low: **{counts['low']}**",
        f"- Статус проверки: **{summary['status']}**",
    ]
    if summary.get("ram_gb") is not None:
        md_lines.append(f"- Заданный объём RAM: **{summary['ram_gb']} GB**")
    if summary.get("cpu_cores") is not None:
        md_lines.append(f"- Задано ядер CPU: **{summary['cpu_cores']}**")
    if summary.get("stats_csv"):
        st = summary["stats_csv"]
        md_lines.append(
            f"- `pg_stat_statements`: проанализировано строк **{st['rows_analyzed']}**, проблемных запросов **{st['flagged_queries']}**"
        )
    if summary.get("lock_log"):
        ll = summary["lock_log"]
        md_lines.append(
            f"- Лог блокировок: строк **{ll['lines_analyzed']}**, deadlock **{ll['deadlock_count']}**, событий ожидания блокировок **{ll['lock_wait_events']}**"
        )

    md_lines.extend(["", "## Выявленные проблемы", ""])
    if not sorted_findings:
        md_lines.append("Нарушений правил `PG1C001`-`PG1C008` не обнаружено.")
    else:
        md_lines.append("| Правило | Критичность | Параметр / объект | Текущее состояние | Рекомендация |")
        md_lines.append("|---|---|---|---|---|")
        for f in sorted_findings:
            p = f.parameter.replace("|", "\\|")
            c = f.current_value.replace("|", "\\|")
            r = f.recommended_value.replace("|", "\\|")
            md_lines.append(f"| `{f.rule_id}` | `{f.severity}` | {p} | {c} | {r} |")

        md_lines.extend(["", "## Подробности по замечаниям", ""])
        for f in sorted_findings:
            md_lines.append(f"### [{f.rule_id}] ({f.severity.upper()}) {f.title}")
            md_lines.append(f"- **Источник:** `{f.source}`")
            md_lines.append(f"- **Детали:** {f.details}")
            md_lines.append(f"- **Что сделать:** {f.recommendation}")
            md_lines.append("")

    md_lines.extend(
        [
            "## Рекомендуемый фрагмент `postgresql_1c_recommended.conf`",
            "",
            "```ini",
            recommended_conf,
            "```",
            "",
        ]
    )
    md_path.write_text("\n".join(md_lines), encoding="utf-8")

    return {"json": json_path, "md": md_path, "csv": csv_path}


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Детерминированный аудит конфигурации PostgreSQL, pg_stat_statements и логов блокировок для 1С:Предприятие."
    )
    parser.add_argument("--conf", type=Path, help="Путь к postgresql.conf")
    parser.add_argument("--auto-conf", type=Path, help="Путь к postgresql.auto.conf (переопределяет ключи postgresql.conf)")
    parser.add_argument("--ram-gb", type=str, help="Объём ОЗУ сервера БД в ГБ (например, 32 или 64.5)")
    parser.add_argument("--cpu-cores", type=int, help="Количество ядер CPU сервера БД (например, 8)")
    parser.add_argument("--stats-csv", type=Path, help="Путь к CSV-выгрузке pg_stat_statements")
    parser.add_argument("--lock-log", type=Path, help="Путь к логу PostgreSQL с deadlock / lock waits")
    parser.add_argument("--out-dir", type=Path, default=Path("pg_1c_audit_output"), help="Папка для сохранения отчётов")
    parser.add_argument("--strict", action="store_true", help="Вернуть код выхода 2 при наличии замечаний critical или high")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        return 0 if code == 0 else 1

    if not args.conf and not args.auto_conf and not args.stats_csv and not args.lock_log:
        print("Ошибка: укажите хотя бы один источник анализа: --conf, --auto-conf, --stats-csv или --lock-log.", file=sys.stderr)
        return 1

    ram_gb: Decimal | None = None
    if args.ram_gb is not None:
        ram_gb = parse_decimal_safe(args.ram_gb)
        if ram_gb is None or ram_gb <= D_ZERO:
            print(f"Ошибка: некорректное значение --ram-gb: {args.ram_gb!r}", file=sys.stderr)
            return 1

    if args.cpu_cores is not None and args.cpu_cores <= 0:
        print(f"Ошибка: некорректное значение --cpu-cores: {args.cpu_cores!r}", file=sys.stderr)
        return 1

    for label, path in (
        ("--conf", args.conf),
        ("--auto-conf", args.auto_conf),
        ("--stats-csv", args.stats_csv),
        ("--lock-log", args.lock_log),
    ):
        if path is not None and not path.is_file():
            print(f"Ошибка: файл не найден ({label}): {path}", file=sys.stderr)
            return 1

    findings: list[Finding] = []
    merged_conf: dict[str, tuple[str, str]] = {}
    inputs_meta: dict[str, Any] = {}
    missing_includes: list[tuple[str, str]] = []

    if args.conf is not None:
        conf_params, conf_enc = parse_pg_conf_file(args.conf, missing_includes=missing_includes)
        merged_conf.update(conf_params)
        inputs_meta["conf"] = {"file": str(args.conf), "encoding": conf_enc}

    if args.auto_conf is not None:
        auto_params, auto_enc = parse_pg_conf_file(args.auto_conf, missing_includes=missing_includes)
        merged_conf.update(auto_params)
        inputs_meta["auto_conf"] = {"file": str(args.auto_conf), "encoding": auto_enc}

    for inc_target, inc_source in missing_includes:
        findings.append(
            Finding(
                rule_id="PG1C000",
                severity="medium",
                category="config_include",
                title=f"Отсутствует обязательный подключаемый файл конфигурации: {inc_target}",
                parameter="include",
                current_value=f"include = '{inc_target}' ({inc_source})",
                recommended_value="Убедитесь, что файл существует, или замените директиву на include_if_exists",
                details=(
                    f"В файле {inc_source} указана обязательная директива include = '{inc_target}', "
                    "но целевой файл не найден. PostgreSQL не сможет запуститься при отсутствии этого файла."
                ),
                recommendation=(
                    "Создайте отсутствующий файл конфигурации, исправьте путь или используйте include_if_exists."
                ),
                source=inc_source,
            )
        )

    if args.conf is not None or args.auto_conf is not None:
        findings.extend(audit_config(merged_conf, ram_gb, args.cpu_cores))

    stats_summary: dict[str, Any] | None = None
    if args.stats_csv is not None:
        st_findings, stats_summary = audit_stats_csv(args.stats_csv)
        findings.extend(st_findings)
        inputs_meta["stats_csv"] = {"file": str(args.stats_csv), **stats_summary}

    lock_summary: dict[str, Any] | None = None
    if args.lock_log is not None:
        lk_findings, lock_summary = audit_lock_log(args.lock_log)
        findings.extend(lk_findings)
        inputs_meta["lock_log"] = {"file": str(args.lock_log), **lock_summary}

    severity_counts = {
        "critical": sum(1 for f in findings if f.severity == "critical"),
        "high": sum(1 for f in findings if f.severity == "high"),
        "medium": sum(1 for f in findings if f.severity == "medium"),
        "low": sum(1 for f in findings if f.severity == "low"),
    }
    has_blocking = severity_counts["critical"] > 0 or severity_counts["high"] > 0
    status = "FAIL" if has_blocking else ("WARN" if severity_counts["medium"] > 0 else "PASS")

    summary: dict[str, Any] = {
        "status": status,
        "total_findings": len(findings),
        "severity_counts": severity_counts,
        "ram_gb": str(q2(ram_gb)) if ram_gb is not None else None,
        "cpu_cores": args.cpu_cores,
        "inputs": inputs_meta,
        "stats_csv": stats_summary,
        "lock_log": lock_summary,
    }

    recommended_conf = build_recommended_conf(merged_conf, ram_gb, args.cpu_cores)
    out_paths = write_outputs(args.out_dir, findings, summary, recommended_conf)

    print(
        json.dumps(
            {
                "status": status,
                "total_findings": len(findings),
                "severity_counts": severity_counts,
                "outputs": {k: str(v) for k, v in out_paths.items()},
            },
            ensure_ascii=False,
            indent=2,
        )
    )

    if args.strict and has_blocking:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
