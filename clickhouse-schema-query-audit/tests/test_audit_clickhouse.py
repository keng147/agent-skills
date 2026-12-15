from __future__ import annotations

import csv
import json
import sys
from decimal import Decimal
from pathlib import Path

import pytest

PRODUCT_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = PRODUCT_DIR.parents[1]
SCRIPTS_DIR = PRODUCT_DIR / "scripts"
PUBLISHING_DIR = REPO_ROOT / "publishing"

sys.path.insert(0, str(SCRIPTS_DIR))
import audit_clickhouse as ch  # noqa: E402


def test_ch001_oltp_mutations_update_and_delete(tmp_path: Path) -> None:
    sql = """
    ALTER TABLE shop.orders UPDATE status = 'closed' WHERE id = 1;
    ALTER TABLE shop.orders DELETE WHERE created_at < '2025-01-01';
    """
    ddl = tmp_path / "mut.sql"
    ddl.write_text(sql, encoding="utf-8")
    out_dir = tmp_path / "out"
    rc = ch.main(["--ddl", str(ddl), "--out-dir", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "clickhouse_audit.json").read_text(encoding="utf-8"))
    ch001 = [f for f in data["findings"] if f["rule_id"] == "CH001"]
    assert len(ch001) == 2
    assert all(f["severity"] == "critical" for f in ch001)


def test_ch001_mergetree_missing_order_by_and_primary_key(tmp_path: Path) -> None:
    sql = """
    CREATE TABLE logs.no_order
    (
        id UInt64,
        msg String
    )
    ENGINE = ReplicatedMergeTree('/clickhouse/tables/no_order', '{replica}');
    """
    ddl = tmp_path / "no_order.sql"
    ddl.write_text(sql, encoding="utf-8")
    report = ch.run_audit(ddl=ddl, out_dir=tmp_path / "out")
    ch001 = [f for f in report["findings"] if f["rule_id"] == "CH001"]
    assert len(ch001) == 1
    assert ch001[0]["severity"] == "critical"
    assert ch001[0]["object_name"] == "logs.no_order"


def test_ch002_overgranular_partition_by(tmp_path: Path) -> None:
    sql = """
    CREATE TABLE app.t1 (event_time DateTime, tenant_id UInt32)
    ENGINE = MergeTree()
    PARTITION BY toDate(event_time)
    ORDER BY (tenant_id, event_time);

    CREATE TABLE app.t2 (event_time DateTime, tenant_id UInt32)
    ENGINE = MergeTree()
    PARTITION BY toStartOfHour(event_time)
    ORDER BY (tenant_id, event_time);

    CREATE TABLE app.t3 (event_time DateTime, user_id UInt64)
    ENGINE = MergeTree()
    PARTITION BY user_id
    ORDER BY (user_id, event_time);
    """
    ddl = tmp_path / "part.sql"
    ddl.write_text(sql, encoding="utf-8")
    report = ch.run_audit(ddl=ddl, out_dir=tmp_path / "out")
    ch002 = [f for f in report["findings"] if f["rule_id"] == "CH002"]
    assert len(ch002) == 3
    assert all(f["severity"] == "high" for f in ch002)


def test_ch003_nullable_in_order_by_and_bad_column_order(tmp_path: Path) -> None:
    sql = """
    CREATE TABLE app.orders
    (
        uuid UUID,
        tenant_id UInt32,
        status Nullable(String),
        event_time DateTime
    )
    ENGINE = MergeTree()
    PARTITION BY toYYYYMM(event_time)
    ORDER BY (uuid, tenant_id, status);
    """
    ddl = tmp_path / "order.sql"
    ddl.write_text(sql, encoding="utf-8")
    report = ch.run_audit(ddl=ddl, out_dir=tmp_path / "out")
    ch003 = [f for f in report["findings"] if f["rule_id"] == "CH003"]
    assert len(ch003) == 2
    messages = " ".join(f["message"] for f in ch003)
    assert "Nullable" in messages
    assert "uuid" in messages


def test_ch003_float_money_columns(tmp_path: Path) -> None:
    sql = """
    CREATE TABLE billing.invoices
    (
        tenant_id UInt32,
        event_time DateTime,
        amount Float64,
        price Float32,
        revenue Nullable(Float64),
        total_rub Decimal(18, 2)
    )
    ENGINE = MergeTree()
    PARTITION BY toYYYYMM(event_time)
    ORDER BY (tenant_id, event_time);
    """
    ddl = tmp_path / "money.sql"
    ddl.write_text(sql, encoding="utf-8")
    report = ch.run_audit(ddl=ddl, out_dir=tmp_path / "out")
    ch003 = [f for f in report["findings"] if f["rule_id"] == "CH003"]
    flagged_cols = {f["object_name"] for f in ch003}
    assert flagged_cols == {
        "billing.invoices.amount",
        "billing.invoices.price",
        "billing.invoices.revenue",
    }


def test_ch004_lowcardinality_and_missing_ttl(tmp_path: Path) -> None:
    sql = """
    CREATE TABLE telemetry.raw_events
    (
        tenant_id UInt32,
        event_time DateTime,
        status String,
        event_type String,
        country LowCardinality(String)
    )
    ENGINE = MergeTree()
    PARTITION BY toYYYYMM(event_time)
    ORDER BY (tenant_id, country, event_time);
    """
    ddl = tmp_path / "ch004.sql"
    ddl.write_text(sql, encoding="utf-8")
    report = ch.run_audit(ddl=ddl, out_dir=tmp_path / "out")
    ch004 = [f for f in report["findings"] if f["rule_id"] == "CH004"]
    objs = {f["object_name"] for f in ch004}
    assert "telemetry.raw_events.status" in objs
    assert "telemetry.raw_events.event_type" in objs
    assert "telemetry.raw_events" in objs
    assert "telemetry.raw_events.country" not in objs
    assert all(f["severity"] == "medium" for f in ch004)


def test_ch005_jsonl_query_log_decimal_amplification_and_memory(tmp_path: Path) -> None:
    ql = tmp_path / "query_log.jsonl"
    rows = [
        {
            "type": "QueryStart",
            "normalized_query_hash": "aaa",
            "query": "SELECT id FROM raw_events WHERE x = 1",
            "read_rows": 0,
            "result_rows": 0,
            "read_bytes": 0,
            "memory_usage": 0,
            "query_duration_ms": 0,
        },
        {
            "type": "QueryFinish",
            "normalized_query_hash": "aaa",
            "query": "SELECT id FROM raw_events WHERE x = 1",
            "read_rows": 100005,
            "result_rows": 3,
            "read_bytes": 157286400,  # 150 MiB
            "memory_usage": 104857600,
            "query_duration_ms": 1235,
        },
        {
            "type": "QueryFinish",
            "normalized_query_hash": "bbb",
            "query": "SELECT * FROM raw_events",
            "read_rows": 100000,
            "result_rows": 100000,
            "read_bytes": 15728640,  # 15 MiB (>= 10 MiB guard)
            "memory_usage": 1048576,
            "query_duration_ms": 50,
        },
        {
            "type": "QueryFinish",
            "normalized_query_hash": "ccc",
            "query": "SELECT tenant_id, uniqExact(id) FROM raw_events WHERE d = today() GROUP BY tenant_id",
            "read_rows": 50000,
            "result_rows": 500,
            "read_bytes": 10485760,
            "memory_usage": 2147483648,  # exact 2 GiB
            "query_duration_ms": 2500,
        },
    ]
    ql.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    report = ch.run_audit(query_log=ql, out_dir=tmp_path / "out")

    # QueryStart must be skipped
    assert report["summary"]["query_log_stats"]["rows_processed"] == 3
    ch005 = [f for f in report["findings"] if f["rule_id"] == "CH005"]
    assert len(ch005) == 3

    # Verify Decimal ROUND_HALF_UP math: 100005 / 3 = 33335.00
    grp_a = next(g for g in report["query_groups"] if g["normalized_query_hash"] == "aaa")
    assert Decimal(grp_a["read_amplification"]) == Decimal("33335.00")
    assert grp_a["avg_duration_s"] == "1.235"


def test_ch005_tsv_and_csv_query_logs(tmp_path: Path) -> None:
    tsv = tmp_path / "query_log.tsv"
    tsv.write_text(
        "normalized_query_hash\tquery\tread_rows\tresult_rows\tread_bytes\tmemory_usage\tquery_duration_ms\n"
        "h1\tSELECT count() FROM big WHERE a = 1\t20000000\t2\t209715200\t104857600\t1500\n"
        "h1\tSELECT count() FROM big WHERE a = 2\t30000000\t1\t209715200\t104857600\t2500\n",
        encoding="utf-8",
    )
    report_tsv = ch.run_audit(query_log=tsv, out_dir=tmp_path / "out_tsv")
    grp = report_tsv["query_groups"][0]
    assert grp["executions"] == 2
    # (20000000 + 30000000) / (2 + 1) = 16666666.666... -> 16666666.67 (ROUND_HALF_UP)
    assert grp["read_amplification"] == "16666666.67"
    assert grp["avg_duration_s"] == "2.000"
    assert len(report_tsv["findings"]) == 1

    csv_file = tmp_path / "query_log.csv"
    csv_file.write_text(
        "normalized_query_hash,query,read_rows,result_rows,read_bytes,memory_usage,query_duration_ms\n"
        "h2,SELECT * FROM logs,100000,100000,15728640,1024,10\n",
        encoding="utf-8",
    )
    report_csv = ch.run_audit(query_log=csv_file, out_dir=tmp_path / "out_csv")
    assert len(report_csv["findings"]) == 1
    assert report_csv["findings"][0]["rule_id"] == "CH005"


def test_ch006_parts_bloat_table_and_partition(tmp_path: Path) -> None:
    parts_file = tmp_path / "parts.csv"
    lines = ["database,table,partition,active,rows,bytes_on_disk"]
    # 55 active parts in partition 202601 -> triggers partition > 50
    for _ in range(55):
        lines.append("prod,events,202601,1,1000,1048576")
    # 250 active parts across 10 partitions (25 each) -> total table = 305 > 300
    for p in range(2, 12):
        for _ in range(25):
            lines.append(f"prod,events,2026{p:02d},1,1000,1048576")
    # Inactive parts should be ignored
    for _ in range(100):
        lines.append("prod,events,202601,0,1000,1048576")
    parts_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    report = ch.run_audit(parts=parts_file, out_dir=tmp_path / "out")
    ch006 = [f for f in report["findings"] if f["rule_id"] == "CH006"]
    objs = {f["object_name"] for f in ch006}
    assert "prod.events" in objs
    assert "prod.events[202601]" in objs
    assert len(ch006) == 2


def test_clean_mergetree_ddl_passes_strict_exit_0(tmp_path: Path) -> None:
    sql = """
    CREATE TABLE analytics.payments
    (
        tenant_id UInt32,
        status LowCardinality(String),
        currency LowCardinality(String),
        event_time DateTime,
        order_id UInt64,
        amount Decimal(18, 2)
    )
    ENGINE = MergeTree()
    PARTITION BY toYYYYMM(event_time)
    ORDER BY (tenant_id, status, event_time, order_id)
    TTL event_time + INTERVAL 365 DAY DELETE;
    """
    ddl = tmp_path / "clean.sql"
    ddl.write_text(sql, encoding="utf-8")
    out_dir = tmp_path / "out"
    rc = ch.main(["--ddl", str(ddl), "--out-dir", str(out_dir), "--strict"])
    assert rc == 0
    data = json.loads((out_dir / "clickhouse_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["total_findings"] == 0


def test_strict_exit_2_on_critical_or_high(tmp_path: Path) -> None:
    ddl = PRODUCT_DIR / "examples" / "migrations.sql"
    out_dir = tmp_path / "out"
    rc = ch.main(["--ddl", str(ddl), "--out-dir", str(out_dir), "--strict"])
    assert rc == 2


def test_strict_exit_0_when_only_medium_findings(tmp_path: Path) -> None:
    sql = """
    CREATE TABLE app.raw_logs
    (
        tenant_id UInt32,
        event_time DateTime,
        status String
    )
    ENGINE = MergeTree()
    PARTITION BY toYYYYMM(event_time)
    ORDER BY (tenant_id, event_time);
    """
    ddl = tmp_path / "med.sql"
    ddl.write_text(sql, encoding="utf-8")
    rc = ch.main(["--ddl", str(ddl), "--out-dir", str(tmp_path / "out"), "--strict"])
    assert rc == 0


def test_invalid_inputs_return_exit_1(tmp_path: Path) -> None:
    # No input flags
    assert ch.main(["--out-dir", str(tmp_path / "out")]) == 1
    # Missing file
    assert ch.main(["--ddl", str(tmp_path / "missing.sql"), "--out-dir", str(tmp_path / "out")]) == 1


def test_csv_formula_injection_protection(tmp_path: Path) -> None:
    assert ch.sanitize_csv_cell("=CMD|' /C calc'!A0") == "'=CMD|' /C calc'!A0"
    assert ch.sanitize_csv_cell("+SUM(A1:A2)") == "'+SUM(A1:A2)"
    assert ch.sanitize_csv_cell("-1+1") == "'-1+1"
    assert ch.sanitize_csv_cell("@SUM(1,2)") == "'@SUM(1,2)"
    assert ch.sanitize_csv_cell("normal_table") == "normal_table"

    ql = tmp_path / "evil.jsonl"
    ql.write_text(
        json.dumps(
            {
                "normalized_query_hash": "=HYPERLINK(\"http://evil\")",
                "query": "SELECT * FROM users",
                "read_rows": 100000,
                "result_rows": 100000,
                "read_bytes": 15728640,
                "memory_usage": 1024,
                "query_duration_ms": 10,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    ch.run_audit(query_log=ql, out_dir=out_dir)
    # Also verify direct formula in object_name is neutralized in CSV
    report = json.loads((out_dir / "clickhouse_audit.json").read_text(encoding="utf-8"))
    report["findings"][0]["object_name"] = "=1+1"
    ch.write_outputs(out_dir, report)
    raw_csv = (out_dir / "clickhouse_audit.csv").read_bytes()
    assert raw_csv.startswith(b"\xef\xbb\xbf")  # utf-8-sig BOM
    with (out_dir / "clickhouse_audit.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert rows[0]["object_name"] == "'=1+1"


def test_publish_gitverse_render_manifests() -> None:
    sys.path.insert(0, str(PUBLISHING_DIR))
    try:
        import publish_gitverse  # noqa: E402
    except ImportError:
        pytest.skip("publishing/ not present in standalone public export")

    templates_dir = PUBLISHING_DIR / "clickhouse-schema-query-audit"
    rendered = publish_gitverse.render_manifests(
        templates_dir,
        "Nvd147",
        skill_slug="clickhouse-schema-query-audit",
    )
    assert set(rendered.keys()) == {"ru", "en"}
    for loc in ("ru", "en"):
        assert rendered[loc]["name"] == "clickhouse-schema-query-audit"
        assert rendered[loc]["category"] == "Backend"
        assert rendered[loc]["author"] == "Nvd147"
        assert "Nvd147/agent-skills/clickhouse-schema-query-audit" in rendered[loc]["skill_link"]


def test_ch001_on_cluster_multi_action_alter_and_order_by_tuple(tmp_path: Path) -> None:
    sql = """
    ALTER TABLE shop.orders ON CLUSTER '{cluster}' UPDATE status = 'closed' WHERE id = 1;
    ALTER TABLE shop.orders ON CLUSTER '{cluster}' ADD COLUMN flag UInt8, DELETE WHERE id = 2;
    CREATE TABLE app.unsorted_logs
    (
        event_time DateTime,
        msg String
    )
    ENGINE = MergeTree()
    ORDER BY tuple();
    """
    ddl = tmp_path / "ch001_extra.sql"
    ddl.write_text(sql, encoding="utf-8")
    report = ch.run_audit(ddl=ddl, out_dir=tmp_path / "out")
    ch001 = [f for f in report["findings"] if f["rule_id"] == "CH001"]
    assert len(ch001) == 3
    metrics = [f["metric"] for f in ch001]
    assert "ALTER TABLE UPDATE" in metrics
    assert "ALTER TABLE DELETE" in metrics
    assert any("ORDER BY tuple()" in m for m in metrics)


def test_quote_aware_zk_path_comment_doubled_quotes_hash_comment_and_ctas(tmp_path: Path) -> None:
    sql = """
    # Hash comment with ORDER BY and TTL keywords
    CREATE TABLE telemetry.raw_events ON CLUSTER '{cluster}'
    (
        tenant_id UInt32 COMMENT 'it''s a (quoted) tenant',
        event_time DateTime
    )
    ENGINE = ReplicatedMergeTree('/clickhouse/ttl/tables/raw_events', '{replica}')
    PARTITION BY toYYYYMM(event_time)
    COMMENT 'do not treat order by inside comment as clause';

    CREATE TABLE analytics.ctas_summary
    ENGINE = MergeTree()
    PARTITION BY toDate(event_time)
    ORDER BY tuple()
    AS SELECT tenant_id, event_time FROM telemetry.raw_events ORDER BY tenant_id;
    """
    ddl = tmp_path / "quote_ctas.sql"
    ddl.write_text(sql, encoding="utf-8")
    report = ch.run_audit(ddl=ddl, out_dir=tmp_path / "out")

    # raw_events has '/clickhouse/ttl/...' in ZK path -> must STILL flag missing TTL (CH004)
    # raw_events has 'order by' only inside COMMENT -> must STILL flag missing ORDER BY (CH001)
    raw_rules = {f["rule_id"] for f in report["findings"] if f["object_name"] == "telemetry.raw_events"}
    assert "CH001" in raw_rules
    assert "CH004" in raw_rules

    # ctas_summary has PARTITION BY toDate(...) -> CH002, and ORDER BY tuple() -> CH001
    ctas_rules = {f["rule_id"] for f in report["findings"] if f["object_name"] == "analytics.ctas_summary"}
    assert "CH001" in ctas_rules
    assert "CH002" in ctas_rules


def test_ch005_query_finish_filter_group_by_1gib_and_select_star_10mib_guard(tmp_path: Path) -> None:
    ql = tmp_path / "ql_guards.jsonl"
    rows = [
        # Non-QueryFinish must be ignored
        {
            "type": "ExceptionWhileProcessing",
            "normalized_query_hash": "err1",
            "query": "SELECT * FROM huge_table",
            "read_rows": 50000000,
            "result_rows": 0,
            "read_bytes": 500000000,
            "memory_usage": 3000000000,
            "query_duration_ms": 5000,
        },
        # Normal GROUP BY OLAP query with 500 MiB (< 1 GiB) must NOT fire false critical
        {
            "type": "QueryFinish",
            "normalized_query_hash": "olap_ok",
            "query": "SELECT tenant_id, count() FROM events WHERE d >= today() - 7 GROUP BY tenant_id",
            "read_rows": 50000000,
            "result_rows": 10,
            "read_bytes": 524288000,  # 500 MiB
            "memory_usage": 104857600,
            "query_duration_ms": 1200,
        },
        # Heavy GROUP BY OLAP query with >= 1 GiB MUST fire CH005
        {
            "type": "QueryFinish",
            "normalized_query_hash": "olap_heavy",
            "query": "SELECT tenant_id, count() FROM events GROUP BY tenant_id",
            "read_rows": 100000000,
            "result_rows": 10,
            "read_bytes": 1073741824,  # 1 GiB
            "memory_usage": 104857600,
            "query_duration_ms": 5200,
        },
        # Small SELECT * (< 10 MiB) must NOT fire CH005
        {
            "type": "QueryFinish",
            "normalized_query_hash": "star_small",
            "query": "SELECT * FROM small_dict",
            "read_rows": 500,
            "result_rows": 500,
            "read_bytes": 1048576,  # 1 MiB
            "memory_usage": 1048576,
            "query_duration_ms": 5,
        },
        # Large SELECT t.* (>= 10 MiB) MUST fire CH005
        {
            "type": "QueryFinish",
            "normalized_query_hash": "star_alias_big",
            "query": "SELECT t.* FROM big_events AS t",
            "read_rows": 500000,
            "result_rows": 500000,
            "read_bytes": 10485760,  # 10 MiB
            "memory_usage": 10485760,
            "query_duration_ms": 400,
        },
    ]
    ql.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    report = ch.run_audit(query_log=ql, out_dir=tmp_path / "out")
    assert report["summary"]["query_log_stats"]["rows_processed"] == 4
    flagged = {f["object_name"] for f in report["findings"] if f["rule_id"] == "CH005"}
    assert flagged == {"hash:olap_heavy", "hash:star_alias_big"}


def test_autodetect_semicolon_csv_and_cp1251_inputs(tmp_path: Path) -> None:
    # Semicolon-delimited CSV in cp1251 encoding
    parts_csv = tmp_path / "parts_ru.csv"
    lines = ["database;table;partition;active;rows;bytes_on_disk"]
    for _ in range(55):
        lines.append("prod;события;202601;1;1000;1048576")
    parts_csv.write_bytes(("\n".join(lines) + "\n").encode("cp1251"))

    # cp1251 DDL file
    ddl_sql = tmp_path / "schema_cp1251.sql"
    ddl_sql.write_bytes(
        "-- Комментарий в CP1251\nCREATE TABLE prod.t1 (id UInt64) ENGINE = MergeTree() ORDER BY tuple();\n".encode(
            "cp1251"
        )
    )

    out_dir = tmp_path / "out"
    report = ch.run_audit(ddl=ddl_sql, parts=parts_csv, out_dir=out_dir)
    rules = {f["rule_id"] for f in report["findings"]}
    assert "CH001" in rules
    assert "CH006" in rules
    assert (out_dir / "clickhouse_audit.csv").read_bytes().startswith(b"\xef\xbb\xbf")


def test_r2_parenthesized_alter_hyphenated_idents_and_empty_parens_key(tmp_path: Path) -> None:
    sql = """
    ALTER TABLE IF EXISTS `my-db`.`my-table` (
        DELETE WHERE id = 1,
        UPDATE status = 'archived' WHERE id = 2
    );

    CREATE TABLE `my-db`.`empty-order` (id UInt64)
    ENGINE = MergeTree()
    ORDER BY ();

    CREATE TABLE `my-db`.`empty-pk` (id UInt64)
    ENGINE = MergeTree()
    PRIMARY KEY ();
    """
    ddl = tmp_path / "r2_ch001.sql"
    ddl.write_text(sql, encoding="utf-8")
    report = ch.run_audit(ddl=ddl, out_dir=tmp_path / "out")
    ch001 = [f for f in report["findings"] if f["rule_id"] == "CH001"]
    assert len(ch001) == 4
    objs = {f["object_name"] for f in ch001}
    assert objs == {"my-db.my-table", "my-db.empty-order", "my-db.empty-pk"}


def test_r2_ctas_empty_and_parenthesized_select_no_false_ch001(tmp_path: Path) -> None:
    sql = """
    CREATE TABLE app.ctas_empty
    ENGINE = MergeTree
    ORDER BY id
    EMPTY AS SELECT id FROM src;

    CREATE TABLE app.ctas_paren
    ENGINE = MergeTree
    ORDER BY id
    AS (SELECT * FROM src);

    CREATE TABLE app.only_empty (id UInt64)
    ENGINE = MergeTree
    ORDER BY id
    EMPTY;
    """
    ddl = tmp_path / "r2_ctas.sql"
    ddl.write_text(sql, encoding="utf-8")
    report = ch.run_audit(ddl=ddl, out_dir=tmp_path / "out")
    assert "CH001" not in {f["rule_id"] for f in report["findings"]}


def test_r2_null_and_not_null_column_modifiers_for_ch003_and_ch004(tmp_path: Path) -> None:
    sql = """
    CREATE TABLE app.orders
    (
        req_id UUID NOT NULL,
        tenant_id UInt32 NULL,
        status String NOT NULL,
        event_time DateTime
    )
    ENGINE = MergeTree()
    PARTITION BY toYYYYMM(event_time)
    ORDER BY (req_id, tenant_id);
    """
    ddl = tmp_path / "r2_nulls.sql"
    ddl.write_text(sql, encoding="utf-8")
    report = ch.run_audit(ddl=ddl, out_dir=tmp_path / "out")
    ch003 = [f for f in report["findings"] if f["rule_id"] == "CH003"]
    ch004 = [f for f in report["findings"] if f["rule_id"] == "CH004"]
    # CH003: tenant_id is Nullable(UInt32) in ORDER BY AND req_id (UUID) before tenant_id
    assert len(ch003) == 2
    # CH004: status String NOT NULL -> String without LowCardinality
    assert any(f["object_name"] == "app.orders.status" for f in ch004)


def test_r2_numeric_query_finish_type_2_and_quoted_star_literal(tmp_path: Path) -> None:
    assert ch.has_unbounded_select_star("SELECT '*' FROM big_table") is False
    assert ch.has_unbounded_select_star("SELECT 'a * b' FROM big_table") is False
    assert ch.has_unbounded_select_star("SELECT * FROM big_table") is True

    ql = tmp_path / "num_type.jsonl"
    rows = [
        {
            "type": 1,  # QueryStart -> skip
            "normalized_query_hash": "skip_start",
            "query": "SELECT * FROM events",
            "read_rows": 1000000,
            "result_rows": 1,
            "read_bytes": 500000000,
            "memory_usage": 3000000000,
            "query_duration_ms": 100,
        },
        {
            "type": 2,  # Numeric QueryFinish -> process
            "normalized_query_hash": "num_finish",
            "query": "SELECT * FROM events",
            "read_rows": 100000,
            "result_rows": 100000,
            "read_bytes": 15728640,
            "memory_usage": 1048576,
            "query_duration_ms": 50,
        },
        {
            "type": "2",  # String numeric QueryFinish -> process, quoted '*' must NOT trigger SELECT *
            "normalized_query_hash": "quoted_star",
            "query": "SELECT '*' FROM events",
            "read_rows": 1000,
            "result_rows": 1000,
            "read_bytes": 15728640,
            "memory_usage": 1048576,
            "query_duration_ms": 10,
        },
    ]
    ql.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    report = ch.run_audit(query_log=ql, out_dir=tmp_path / "out")
    assert report["summary"]["query_log_stats"]["rows_processed"] == 2
    flagged = {f["object_name"] for f in report["findings"] if f["rule_id"] == "CH005"}
    assert flagged == {"hash:num_finish"}


def test_r2_cli_help_and_invalid_flag() -> None:
    with pytest.raises(SystemExit) as exc_help:
        ch.main(["--help"])
    assert exc_help.value.code == 0

    with pytest.raises(SystemExit) as exc_bad:
        ch.main(["--nonexistent-bad-flag"])
    assert exc_bad.value.code == 1


