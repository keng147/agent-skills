#!/usr/bin/env python3
"""Streaming deterministic Nginx access log incident auditor."""
from __future__ import annotations

import argparse
import csv
import json
import math
import re
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

ENCODINGS = ("utf-8-sig", "utf-8", "cp1251")

RE_COMBINED = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+(?P<status>\d{3})\s+(?P<bytes>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?(?P<tail>.*)$'
)
RE_RT_KV = re.compile(r'(?:^|\s)(?:rt|request_time)=["\']?(\d+(?:\.\d+)?)["\']?')
RE_TRAILING_FLOAT = re.compile(r'(?:^|\s)(\d+\.\d+)\s*$')

RE_UUID = re.compile(r"/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?=/|$)")
RE_INT_SEG = re.compile(r"/\d+(?=/|$)")

SUSPICIOUS_PATH_PATTERNS = (
    (".env", re.compile(r"(?:^|/)\.env(?:\.|$|/)", re.IGNORECASE)),
    ("/wp-admin", re.compile(r"/wp-(?:admin|login|content|includes)", re.IGNORECASE)),
    ("/phpmyadmin", re.compile(r"/(?:phpmyadmin|pma|myadmin)", re.IGNORECASE)),
    ("/.git", re.compile(r"/\.git(?:/|$)", re.IGNORECASE)),
    ("/xmlrpc.php", re.compile(r"/xmlrpc\.php", re.IGNORECASE)),
    ("path_traversal", re.compile(r"\.\.[/\\]|/(?:etc)" + r"/(?:passwd|shadow)", re.IGNORECASE)),
)


def csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
        return "'" + text
    return text


def detect_encoding(path: Path) -> str:
    sample = path.read_bytes()[:65536]
    for enc in ENCODINGS:
        try:
            sample.decode(enc)
            return enc
        except UnicodeDecodeError:
            continue
    return "utf-8"


def parse_minute_bucket(raw_time: str) -> str:
    text = raw_time.strip()
    # Nginx time_local: 04/Dec/2026:10:00:01 +0300
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S"):
        try:
            dt = datetime.strptime(text, fmt)
            return dt.strftime("%Y-%m-%d %H:%M")
        except ValueError:
            pass
    # ISO-8601: 2026-12-04T10:00:01+03:00 or 2026-12-04T10:00:01Z
    iso = text.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(iso)
        return dt.strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return text[:16] if text else "unknown"


def normalize_route(method: str, raw_target: str) -> str:
    path_only = raw_target.split("?", 1)[0].strip() or "/"
    norm = RE_UUID.sub("/{uuid}", path_only)
    norm = RE_INT_SEG.sub("/{id}", norm)
    return f"{method.upper()} {norm}" if method else norm


def percentile(sorted_vals: list[float], p: float) -> float | None:
    if not sorted_vals:
        return None
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_vals[int(k)]
    return sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f)


def parse_log_line(line: str) -> dict[str, Any] | None:
    stripped = line.strip()
    if not stripped:
        return None

    # JSON access log line
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            return None
        status = obj.get("status")
        if status is None:
            return None
        try:
            status_int = int(status)
        except (TypeError, ValueError):
            return None

        ip = str(obj.get("remote_addr") or obj.get("client_ip") or obj.get("ip") or "-")
        raw_time = str(obj.get("time_iso8601") or obj.get("time_local") or obj.get("timestamp") or "")
        req_str = str(obj.get("request") or "")
        if req_str:
            parts = req_str.split()
            method = parts[0] if len(parts) >= 1 else "GET"
            target = parts[1] if len(parts) >= 2 else "/"
        else:
            method = str(obj.get("request_method") or obj.get("method") or "GET")
            target = str(obj.get("request_uri") or obj.get("uri") or "/")

        rt_raw = obj.get("request_time")
        if rt_raw is None:
            rt_raw = obj.get("rt")
        latency: float | None = None
        if rt_raw is not None and str(rt_raw) not in ("", "-"):
            try:
                latency = float(rt_raw)
            except (TypeError, ValueError):
                latency = None

        return {
            "ip": ip,
            "minute": parse_minute_bucket(raw_time),
            "method": method,
            "target": target,
            "status": status_int,
            "latency_s": latency,
        }

    # Combined / extended log line
    m = RE_COMBINED.match(stripped)
    if not m:
        return None
    req_parts = m.group("request").split()
    method = req_parts[0] if len(req_parts) >= 1 else "-"
    target = req_parts[1] if len(req_parts) >= 2 else "/"
    tail = m.group("tail") or ""

    latency = None
    m_kv = RE_RT_KV.search(tail)
    if m_kv:
        latency = float(m_kv.group(1))
    else:
        m_tr = RE_TRAILING_FLOAT.search(tail)
        if m_tr:
            latency = float(m_tr.group(1))

    return {
        "ip": m.group("ip"),
        "minute": parse_minute_bucket(m.group("time")),
        "method": method,
        "target": target,
        "status": int(m.group("status")),
        "latency_s": latency,
    }


def analyze_log_file(
    log_path: Path,
    spike_5xx_threshold: int = 5,
    scanner_4xx_threshold: int = 10,
    scanner_429_threshold: int = 5,
    top_routes_limit: int = 10,
) -> dict[str, Any]:
    if not log_path.exists():
        raise FileNotFoundError(f"Файл лога не найден: {log_path}")

    enc = detect_encoding(log_path)
    total_lines = 0
    parsed_lines = 0
    unparsed_lines = 0

    status_dist = {"2xx": 0, "3xx": 0, "4xx": 0, "499": 0, "429": 0, "5xx": 0, "other": 0}
    latencies: list[float] = []

    minute_stats: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "4xx": 0, "429": 0, "499": 0, "5xx": 0}
    )
    route_latencies: dict[str, list[float]] = defaultdict(list)
    route_counts: dict[str, dict[str, int]] = defaultdict(lambda: {"count": 0, "5xx": 0, "499": 0})
    ip_stats: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"total": 0, "4xx": 0, "429": 0, "5xx": 0, "probe_hits": 0, "probe_tags": set()}
    )

    with log_path.open("r", encoding=enc, errors="replace") as fh:
        for line in fh:
            if not line.strip():
                continue
            total_lines += 1
            rec = parse_log_line(line)
            if rec is None:
                unparsed_lines += 1
                continue
            parsed_lines += 1

            st = rec["status"]
            minute = rec["minute"]
            ip = rec["ip"]
            target = rec["target"]
            route = normalize_route(rec["method"], target)
            lat = rec["latency_s"]

            minute_stats[minute]["total"] += 1
            ip_stats[ip]["total"] += 1
            route_counts[route]["count"] += 1

            if 200 <= st < 300:
                status_dist["2xx"] += 1
            elif 300 <= st < 400:
                status_dist["3xx"] += 1
            elif 400 <= st < 500:
                status_dist["4xx"] += 1
                minute_stats[minute]["4xx"] += 1
                ip_stats[ip]["4xx"] += 1
                if st == 429:
                    status_dist["429"] += 1
                    minute_stats[minute]["429"] += 1
                    ip_stats[ip]["429"] += 1
                elif st == 499:
                    status_dist["499"] += 1
                    minute_stats[minute]["499"] += 1
                    route_counts[route]["499"] += 1
            elif 500 <= st < 600:
                status_dist["5xx"] += 1
                minute_stats[minute]["5xx"] += 1
                ip_stats[ip]["5xx"] += 1
                route_counts[route]["5xx"] += 1
            else:
                status_dist["other"] += 1

            if lat is not None:
                latencies.append(lat)
                route_latencies[route].append(lat)

            for tag, pattern in SUSPICIOUS_PATH_PATTERNS:
                if pattern.search(target):
                    ip_stats[ip]["probe_hits"] += 1
                    ip_stats[ip]["probe_tags"].add(tag)

    if parsed_lines == 0:
        raise ValueError(f"Не удалось разобрать ни одной строки Nginx access-лога в {log_path}")

    latencies.sort()
    p50 = percentile(latencies, 50)
    p95 = percentile(latencies, 95)
    p99 = percentile(latencies, 99)
    max_lat = latencies[-1] if latencies else None

    # Minute error spikes
    error_spikes: list[dict[str, Any]] = []
    for minute in sorted(minute_stats.keys()):
        ms = minute_stats[minute]
        rate_5xx = (ms["5xx"] / ms["total"] * 100.0) if ms["total"] else 0.0
        if ms["5xx"] >= spike_5xx_threshold or (ms["5xx"] >= 3 and rate_5xx >= 10.0):
            error_spikes.append(
                {
                    "minute": minute,
                    "total": ms["total"],
                    "errors_5xx": ms["5xx"],
                    "errors_499": ms["499"],
                    "errors_429": ms["429"],
                    "rate_5xx_pct": round(rate_5xx, 2),
                    "severity": "critical",
                }
            )

    # Top slowest routes
    slowest_routes: list[dict[str, Any]] = []
    for route, rc in route_counts.items():
        rlats = sorted(route_latencies.get(route, []))
        if rlats:
            r_p50 = round(percentile(rlats, 50) * 1000.0, 2)  # type: ignore[operator]
            r_p95 = round(percentile(rlats, 95) * 1000.0, 2)  # type: ignore[operator]
            r_avg = round((sum(rlats) / len(rlats)) * 1000.0, 2)
            r_max = round(rlats[-1] * 1000.0, 2)
        else:
            r_p50 = r_p95 = r_avg = r_max = None
        slowest_routes.append(
            {
                "route": route,
                "count": rc["count"],
                "errors_5xx": rc["5xx"],
                "errors_499": rc["499"],
                "avg_ms": r_avg,
                "p50_ms": r_p50,
                "p95_ms": r_p95,
                "max_ms": r_max,
            }
        )
    slowest_routes.sort(
        key=lambda r: (
            r["p95_ms"] if r["p95_ms"] is not None else -1.0,
            r["errors_5xx"],
            r["count"],
        ),
        reverse=True,
    )
    slowest_routes = slowest_routes[:top_routes_limit]

    # Suspicious scanner / brute-force IPs
    suspicious_ips: list[dict[str, Any]] = []
    for ip, st in ip_stats.items():
        reasons: list[str] = []
        if st["probe_hits"] > 0:
            tags = ", ".join(sorted(st["probe_tags"]))
            reasons.append(f"sensitive_probes({st['probe_hits']}: {tags})")
        if st["429"] >= scanner_429_threshold:
            reasons.append(f"high_429_burst({st['429']})")
        if st["4xx"] >= scanner_4xx_threshold:
            reasons.append(f"high_4xx_burst({st['4xx']})")
        if reasons:
            suspicious_ips.append(
                {
                    "ip": ip,
                    "total_requests": st["total"],
                    "errors_4xx": st["4xx"],
                    "errors_429": st["429"],
                    "errors_5xx": st["5xx"],
                    "probe_hits": st["probe_hits"],
                    "reasons": reasons,
                    "severity": "high",
                }
            )
    suspicious_ips.sort(key=lambda x: (x["probe_hits"], x["errors_429"], x["errors_4xx"]), reverse=True)

    return {
        "log_file": str(log_path),
        "encoding": enc,
        "summary": {
            "total_lines": total_lines,
            "parsed_requests": parsed_lines,
            "unparsed_lines": unparsed_lines,
            "status_distribution": status_dist,
            "latency_samples": len(latencies),
            "latency_ms": {
                "p50": round(p50 * 1000.0, 2) if p50 is not None else None,
                "p95": round(p95 * 1000.0, 2) if p95 is not None else None,
                "p99": round(p99 * 1000.0, 2) if p99 is not None else None,
                "max": round(max_lat * 1000.0, 2) if max_lat is not None else None,
            },
            "latency_s": {
                "p50": round(p50, 4) if p50 is not None else None,
                "p95": round(p95, 4) if p95 is not None else None,
                "p99": round(p99, 4) if p99 is not None else None,
                "max": round(max_lat, 4) if max_lat is not None else None,
            },
            "error_spikes_count": len(error_spikes),
            "suspicious_ips_count": len(suspicious_ips),
        },
        "error_spikes": error_spikes,
        "slowest_routes": slowest_routes,
        "suspicious_ips": suspicious_ips,
    }


def render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    sd = s["status_distribution"]
    lm = s["latency_ms"]
    lines = [
        "# Отчёт разбора инцидента по access-логу Nginx",
        "",
        f"- **Файл лога:** `{report['log_file']}` (кодировка `{report['encoding']}`)",
        f"- **Разобрано запросов:** {s['parsed_requests']} (нераспознанных строк: {s['unparsed_lines']})",
        f"- **Статусы:** `2xx`: {sd['2xx']} | `3xx`: {sd['3xx']} | `4xx`: {sd['4xx']} "
        f"(в т.ч. `499`: {sd['499']}, `429`: {sd['429']}) | `5xx`: {sd['5xx']}",
        f"- **Задержка (ms):** p50={lm['p50']} | p95={lm['p95']} | p99={lm['p99']} | max={lm['max']}",
        f"- **Всплески 5xx (минуты):** {s['error_spikes_count']} | **Подозрительные IP:** {s['suspicious_ips_count']}",
        "",
    ]

    lines.append("## Поминутные всплески 5xx")
    lines.append("")
    if report["error_spikes"]:
        lines.extend(
            [
                "| Минута | Всего запросов | 5xx | 499 | 429 | Доля 5xx (%) |",
                "|---|---:|---:|---:|---:|---:|",
            ]
        )
        for sp in report["error_spikes"]:
            lines.append(
                f"| `{sp['minute']}` | {sp['total']} | {sp['errors_5xx']} | "
                f"{sp['errors_499']} | {sp['errors_429']} | {sp['rate_5xx_pct']}% |"
            )
    else:
        lines.append("Поминутных всплесков 5xx выше порога не зафиксировано.")
    lines.append("")

    lines.append("## Топ самых медленных маршрутов")
    lines.append("")
    lines.extend(
        [
            "| Маршрут | Запросов | 5xx | 499 | avg (ms) | p50 (ms) | p95 (ms) | max (ms) |",
            "|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for r in report["slowest_routes"]:
        route_esc = r["route"].replace("|", "\\|")
        lines.append(
            f"| `{route_esc}` | {r['count']} | {r['errors_5xx']} | {r['errors_499']} | "
            f"{r['avg_ms']} | {r['p50_ms']} | {r['p95_ms']} | {r['max_ms']} |"
        )
    lines.append("")

    lines.append("## Подозрительные IP (сканеры / брутфорс)")
    lines.append("")
    if report["suspicious_ips"]:
        lines.extend(
            [
                "| IP | Всего | 4xx | 429 | Пробы | Причины |",
                "|---|---:|---:|---:|---:|---|",
            ]
        )
        for item in report["suspicious_ips"]:
            reasons = "; ".join(item["reasons"]).replace("|", "\\|")
            lines.append(
                f"| `{item['ip']}` | {item['total_requests']} | {item['errors_4xx']} | "
                f"{item['errors_429']} | {item['probe_hits']} | {reasons} |"
            )
    else:
        lines.append("Подозрительных IP сканеров или брутфорса не выявлено.")

    return "\n".join(lines) + "\n"


def write_outputs(report: dict[str, Any], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "nginx_audit.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (out_dir / "nginx_audit.md").write_text(render_markdown(report), encoding="utf-8")

    csv_fields = ["record_type", "severity", "key", "count", "errors_5xx", "errors_4xx", "metric", "details"]
    with (out_dir / "nginx_audit.csv").open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=csv_fields, delimiter=";")
        writer.writeheader()
        for sp in report["error_spikes"]:
            writer.writerow(
                {
                    "record_type": csv_safe("error_spike"),
                    "severity": csv_safe(sp["severity"]),
                    "key": csv_safe(sp["minute"]),
                    "count": csv_safe(sp["total"]),
                    "errors_5xx": csv_safe(sp["errors_5xx"]),
                    "errors_4xx": csv_safe(sp["errors_429"] + sp["errors_499"]),
                    "metric": csv_safe(f"{sp['rate_5xx_pct']}%"),
                    "details": csv_safe(f"5xx={sp['errors_5xx']}, 499={sp['errors_499']}, 429={sp['errors_429']}"),
                }
            )
        for item in report["suspicious_ips"]:
            writer.writerow(
                {
                    "record_type": csv_safe("suspicious_ip"),
                    "severity": csv_safe(item["severity"]),
                    "key": csv_safe(item["ip"]),
                    "count": csv_safe(item["total_requests"]),
                    "errors_5xx": csv_safe(item["errors_5xx"]),
                    "errors_4xx": csv_safe(item["errors_4xx"]),
                    "metric": csv_safe(f"probes={item['probe_hits']}, 429={item['errors_429']}"),
                    "details": csv_safe("; ".join(item["reasons"])),
                }
            )
        for r in report["slowest_routes"]:
            writer.writerow(
                {
                    "record_type": csv_safe("slow_route"),
                    "severity": csv_safe("info"),
                    "key": csv_safe(r["route"]),
                    "count": csv_safe(r["count"]),
                    "errors_5xx": csv_safe(r["errors_5xx"]),
                    "errors_4xx": csv_safe(r["errors_499"]),
                    "metric": csv_safe(f"p95={r['p95_ms']}ms"),
                    "details": csv_safe(f"avg={r['avg_ms']}ms, p50={r['p50_ms']}ms, max={r['max_ms']}ms"),
                }
            )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Потоковый анализатор access-логов Nginx для разбора инцидентов"
    )
    parser.add_argument("--log", required=True, help="Путь к файлу access.log Nginx")
    parser.add_argument("--out-dir", default=".", help="Каталог для сохранения отчётов")
    parser.add_argument("--spike-5xx", type=int, default=5, help="Порог 5xx в минуту для всплеска (по умолчанию 5)")
    parser.add_argument("--scanner-4xx", type=int, default=10, help="Порог 4xx с одного IP (по умолчанию 10)")
    parser.add_argument("--scanner-429", type=int, default=5, help="Порог 429 с одного IP (по умолчанию 5)")
    parser.add_argument("--top-routes", type=int, default=10, help="Количество самых медленных маршрутов (по умолчанию 10)")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Вернуть код выхода 2 при всплесках 5xx или подозрительных IP",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code in (0, None) else 1
    try:
        report = analyze_log_file(
            Path(args.log),
            spike_5xx_threshold=args.spike_5xx,
            scanner_4xx_threshold=args.scanner_4xx,
            scanner_429_threshold=args.scanner_429,
            top_routes_limit=args.top_routes,
        )
        write_outputs(report, Path(args.out_dir))
    except Exception as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1

    s = report["summary"]
    if args.strict and (s["error_spikes_count"] > 0 or s["suspicious_ips_count"] > 0):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
