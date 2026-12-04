import csv
import json
import sys
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL_DIR / "scripts"))

import audit_nginx_logs as anl  # noqa: E402


def test_examples_end_to_end_spikes_latency_and_scanners(tmp_path: Path):
    out_dir = tmp_path / "out"
    code = anl.main([
        "--log", str(SKILL_DIR / "examples" / "nginx_access_sample.log"),
        "--out-dir", str(out_dir),
        "--strict",
    ])
    assert code == 2

    report = json.loads((out_dir / "nginx_audit.json").read_text(encoding="utf-8"))
    s = report["summary"]
    sd = s["status_distribution"]
    assert s["parsed_requests"] == 22
    assert sd["2xx"] == 6
    assert sd["3xx"] == 1
    assert sd["4xx"] == 10
    assert sd["499"] == 1
    assert sd["429"] == 5
    assert sd["5xx"] == 5

    # Latency percentiles present and ordered
    lm = s["latency_ms"]
    assert lm["p50"] is not None
    assert lm["p50"] <= lm["p95"] <= lm["p99"] <= lm["max"]
    assert lm["max"] == 5002.0

    # Minute spike detected at 2026-12-04 10:01
    assert len(report["error_spikes"]) == 1
    assert report["error_spikes"][0]["minute"] == "2026-12-04 10:01"
    assert report["error_spikes"][0]["errors_5xx"] == 5

    # Suspicious IPs detected (scanner + brute-force 429)
    susp_ips = {item["ip"] for item in report["suspicious_ips"]}
    assert {"203.0.113.77", "192.0.2.99"} <= susp_ips

    # Slowest route is POST /api/v1/reports/export
    assert report["slowest_routes"][0]["route"] == "POST /api/v1/reports/export"
    assert (out_dir / "nginx_audit.md").exists()
    assert (out_dir / "nginx_audit.csv").exists()


def test_json_access_log_format_and_clean_strict_exit_0(tmp_path: Path):
    log_file = tmp_path / "access.jsonl"
    entries = [
        {"remote_addr": "198.51.100.1", "time_iso8601": "2026-12-04T11:00:01Z", "request": "GET /api/items/123 HTTP/2", "status": 200, "request_time": 0.050},
        {"remote_addr": "198.51.100.2", "time_iso8601": "2026-12-04T11:00:02Z", "request": "GET /api/items/456 HTTP/2", "status": 200, "request_time": 0.100},
        {"remote_addr": "198.51.100.3", "time_iso8601": "2026-12-04T11:00:03Z", "request": "GET /api/items/789 HTTP/2", "status": 200, "request_time": 0.200},
    ]
    log_file.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8-sig")

    out_dir = tmp_path / "out_json"
    code = anl.main(["--log", str(log_file), "--out-dir", str(out_dir), "--strict"])
    assert code == 0

    report = json.loads((out_dir / "nginx_audit.json").read_text(encoding="utf-8"))
    assert report["summary"]["parsed_requests"] == 3
    assert report["summary"]["latency_ms"]["p50"] == 100.0
    assert report["slowest_routes"][0]["route"] == "GET /api/items/{id}"
    assert report["slowest_routes"][0]["count"] == 3


def test_trailing_latency_and_cp1251_support(tmp_path: Path):
    log_file = tmp_path / "trailing.log"
    log_file.write_text(
        '198.51.100.5 - - [04/Dec/2026:12:00:01 +0300] "GET /товары/42?sort=asc HTTP/1.1" 200 512 "-" "Curl/8.0" 0.250\n',
        encoding="cp1251",
    )
    out_dir = tmp_path / "out_cp1251"
    code = anl.main(["--log", str(log_file), "--out-dir", str(out_dir)])
    assert code == 0
    report = json.loads((out_dir / "nginx_audit.json").read_text(encoding="utf-8"))
    assert report["encoding"] == "cp1251"
    assert report["summary"]["latency_ms"]["p50"] == 250.0


def test_csv_formula_injection_safety(tmp_path: Path):
    log_file = tmp_path / "inj.log"
    log_file.write_text(
        '198.51.100.8 - - [04/Dec/2026:12:05:01 +0300] "=CMD /evil HTTP/1.1" 200 10 "-" "UA" rt=0.100\n',
        encoding="utf-8",
    )
    assert anl.csv_safe("=HYPERLINK(\"http://x\")").startswith("'")
    assert anl.csv_safe("+123").startswith("'")

    out_dir = tmp_path / "out_csv"
    assert anl.main(["--log", str(log_file), "--out-dir", str(out_dir)]) == 0
    with (out_dir / "nginx_audit.csv").open("r", encoding="utf-8-sig") as fh:
        rows = list(csv.DictReader(fh, delimiter=";"))
    assert len(rows) == 1
    assert rows[0]["key"].startswith("'=CMD")


def test_missing_or_unparseable_log_returns_exit_code_1(tmp_path: Path):
    assert anl.main(["--log", str(tmp_path / "missing.log"), "--out-dir", str(tmp_path / "out")]) == 1

    garbage = tmp_path / "bad.log"
    garbage.write_text("not an nginx log line at all\n", encoding="utf-8")
    assert anl.main(["--log", str(garbage), "--out-dir", str(tmp_path / "out2")]) == 1
