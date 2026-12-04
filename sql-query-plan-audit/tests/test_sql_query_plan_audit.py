import csv
import json
import sys
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL_DIR / "scripts"))

import audit_sql_plan as asp  # noqa: E402


def test_examples_json_plan_and_sql_end_to_end(tmp_path: Path):
    out_dir = tmp_path / "out"
    code = asp.main([
        "--plan", str(SKILL_DIR / "examples" / "pg_explain_sample.json"),
        "--sql", str(SKILL_DIR / "examples" / "slow_queries.sql"),
        "--out-dir", str(out_dir),
        "--strict",
    ])
    assert code == 2

    report = json.loads((out_dir / "sql_audit.json").read_text(encoding="utf-8"))
    rules = {f["rule_id"] for f in report["findings"]}
    assert {
        "PLAN001", "PLAN002", "PLAN003", "PLAN004",
        "SQL001", "SQL002", "SQL003", "SQL004",
    } <= rules
    assert report["plan_meta"]["execution_time_ms"] == 952.1
    assert (out_dir / "sql_audit.md").exists()
    assert (out_dir / "sql_audit.csv").exists()


def test_text_explain_plan_detects_seq_scan_cardinality_spill_and_nested_loop(tmp_path: Path):
    txt_plan = tmp_path / "plan.txt"
    txt_plan.write_text(
        "Sort  (cost=1500.00..1600.00 rows=50 width=64) (actual time=120.00..150.00 rows=5000 loops=1)\n"
        "  Sort Key: created_at DESC\n"
        "  Sort Method: external merge  Disk: 4096kB\n"
        "  Buffers: shared hit=120, temp read=512 written=514\n"
        "  ->  Nested Loop  (cost=0.00..1200.00 rows=50 width=64) (actual time=0.20..90.00 rows=5000 loops=1)\n"
        "        ->  Seq Scan on events  (cost=0.00..500.00 rows=50 width=32) (actual time=0.05..20.00 rows=2500 loops=1)\n"
        "              Rows Removed by Filter: 7500\n"
        "        ->  Index Scan on users  (cost=0.29..0.45 rows=1 width=32) (actual time=0.01..0.02 rows=2 loops=2500)\n"
        "Planning Time: 0.90 ms\n"
        "Execution Time: 155.40 ms\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_txt"
    code = asp.main(["--plan", str(txt_plan), "--out-dir", str(out_dir), "--strict"])
    assert code == 2

    report = json.loads((out_dir / "sql_audit.json").read_text(encoding="utf-8"))
    rules = {f["rule_id"] for f in report["findings"]}
    assert {"PLAN001", "PLAN002", "PLAN003", "PLAN004"} <= rules
    assert report["plan_meta"]["format"] == "text"
    assert report["plan_meta"]["execution_time_ms"] == 155.4


def test_clean_plan_and_clean_sql_pass_strict(tmp_path: Path):
    plan = tmp_path / "good_plan.json"
    plan.write_text(
        json.dumps([
            {
                "Plan": {
                    "Node Type": "Index Scan",
                    "Relation Name": "orders",
                    "Index Name": "idx_orders_customer",
                    "Plan Rows": 100,
                    "Actual Rows": 115,
                    "Actual Loops": 1,
                    "Temp Written Blocks": 0,
                },
                "Planning Time": 0.4,
                "Execution Time": 1.2,
            }
        ]),
        encoding="utf-8-sig",
    )
    sql = tmp_path / "good.sql"
    sql.write_text(
        "-- Комментарий: SELECT * и LIKE '%test%' здесь игнорируются\n"
        "SELECT id, created_at FROM orders WHERE customer_id = 42 AND status = 'paid';\n",
        encoding="cp1251",
    )
    out_dir = tmp_path / "out_good"
    code = asp.main(["--plan", str(plan), "--sql", str(sql), "--out-dir", str(out_dir), "--strict"])
    assert code == 0
    report = json.loads((out_dir / "sql_audit.json").read_text(encoding="utf-8"))
    assert report["summary"]["total_findings"] == 0


def test_csv_formula_injection_safety(tmp_path: Path):
    sql = tmp_path / "inj.sql"
    sql.write_text("SELECT * FROM tbl WHERE name LIKE '%+evil%';\n", encoding="utf-8")
    assert asp.csv_safe("=SUM(A1:A5)").startswith("'")
    assert asp.csv_safe("-1+2").startswith("'")

    out_dir = tmp_path / "out_csv"
    assert asp.main(["--sql", str(sql), "--out-dir", str(out_dir)]) == 0
    with (out_dir / "sql_audit.csv").open("r", encoding="utf-8-sig") as fh:
        rows = list(csv.DictReader(fh, delimiter=";"))
    assert {r["rule_id"] for r in rows} == {"SQL001", "SQL003"}


def test_missing_inputs_returns_exit_code_1(tmp_path: Path):
    assert asp.main(["--out-dir", str(tmp_path / "out")]) == 1
    assert asp.main(["--plan", str(tmp_path / "no_such_plan.json"), "--out-dir", str(tmp_path / "out")]) == 1
