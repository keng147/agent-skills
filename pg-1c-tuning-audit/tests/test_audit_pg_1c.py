from __future__ import annotations

import csv
import json
import sys
from decimal import Decimal
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parents[3]
SKILL_DIR = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = SKILL_DIR / "scripts"
PUBLISHING_DIR = ROOT_DIR / "publishing"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
if str(PUBLISHING_DIR) not in sys.path:
    sys.path.insert(0, str(PUBLISHING_DIR))

import audit_pg_1c as mod  # noqa: E402
try:
    import publish_gitverse  # noqa: E402
except ImportError:
    publish_gitverse = None  # type: ignore[assignment]


CLEAN_1C_CONF = """
standard_conforming_strings = off
escape_string_warning = off
backslash_quote = safe_encoding
max_locks_per_transaction = 256
shared_preload_libraries = 'online_analyze, plantuner'
plantuner.fix_empty_table = on
shared_buffers = 8GB
work_mem = 64MB
temp_buffers = 64MB
max_connections = 200
jit = off
autovacuum = on
autovacuum_max_workers = 4
autovacuum_naptime = 15s
max_wal_size = 8GB
checkpoint_completion_target = 0.9
random_page_cost = 1.1
"""


def _run_conf(tmp_path: Path, conf_text: str, extra_args: list[str] | None = None) -> tuple[int, dict]:
    conf_path = tmp_path / "postgresql.conf"
    conf_path.write_text(conf_text, encoding="utf-8")
    out_dir = tmp_path / "out"
    argv = ["--conf", str(conf_path), "--out-dir", str(out_dir)]
    if extra_args:
        argv.extend(extra_args)
    rc = mod.main(argv)
    data = json.loads((out_dir / "pg_1c_audit.json").read_text(encoding="utf-8"))
    return rc, data


def test_clean_pass_strict_exit_0(tmp_path: Path) -> None:
    rc, data = _run_conf(tmp_path, CLEAN_1C_CONF, ["--ram-gb", "32", "--cpu-cores", "8", "--strict"])
    assert rc == 0
    assert data["summary"]["status"] == "PASS"
    assert data["summary"]["total_findings"] == 0
    md_text = (tmp_path / "out" / "pg_1c_audit.md").read_text(encoding="utf-8")
    assert "postgresql_1c_recommended.conf" in md_text


def test_pg1c001_escaping_baseline_violated(tmp_path: Path) -> None:
    bad_conf = CLEAN_1C_CONF.replace("standard_conforming_strings = off", "standard_conforming_strings = on").replace(
        "backslash_quote = safe_encoding", "backslash_quote = off"
    )
    rc, data = _run_conf(tmp_path, bad_conf, ["--strict"])
    assert rc == 2
    ids = [f["rule_id"] for f in data["findings"]]
    assert "PG1C001" in ids
    f = next(x for x in data["findings"] if x["rule_id"] == "PG1C001")
    assert f["severity"] == "critical"
    assert "standard_conforming_strings" in f["current_value"]
    assert "backslash_quote" in f["current_value"]


def test_pg1c002_max_locks_per_transaction(tmp_path: Path) -> None:
    bad_conf = CLEAN_1C_CONF.replace("max_locks_per_transaction = 256", "max_locks_per_transaction = 128")
    rc, data = _run_conf(tmp_path, bad_conf, ["--strict"])
    assert rc == 2
    f = next(x for x in data["findings"] if x["rule_id"] == "PG1C002")
    assert f["severity"] == "critical"
    assert f["metrics"]["max_locks_per_transaction"] == "128"


def test_pg1c003_planner_extensions_and_plantuner(tmp_path: Path) -> None:
    bad_conf = CLEAN_1C_CONF.replace(
        "shared_preload_libraries = 'online_analyze, plantuner'",
        "shared_preload_libraries = 'pg_stat_statements'",
    ).replace("plantuner.fix_empty_table = on", "plantuner.fix_empty_table = off")
    rc, data = _run_conf(tmp_path, bad_conf, ["--strict"])
    assert rc == 2
    f = next(x for x in data["findings"] if x["rule_id"] == "PG1C003")
    assert f["severity"] == "high"
    assert sorted(f["metrics"]["missing_libraries"]) == ["online_analyze", "plantuner"]


def test_pg1c004_memory_oom_and_sizing(tmp_path: Path) -> None:
    bad_conf = (
        CLEAN_1C_CONF.replace("shared_buffers = 8GB", "shared_buffers = 512MB")
        .replace("work_mem = 64MB", "work_mem = 128MB")
        .replace("temp_buffers = 64MB", "temp_buffers = 16MB")
    )
    rc, data = _run_conf(tmp_path, bad_conf, ["--ram-gb", "32", "--strict"])
    assert rc == 2
    f = next(x for x in data["findings"] if x["rule_id"] == "PG1C004")
    assert f["severity"] == "high"
    assert Decimal(f["metrics"]["work_mem_x_max_conn_ram_pct"]) > Decimal("50")
    assert Decimal(f["metrics"]["temp_buffers_mb"]) < Decimal("32")


def test_pg1c005_jit_enabled(tmp_path: Path) -> None:
    bad_conf = CLEAN_1C_CONF.replace("jit = off", "jit = on")
    rc, data = _run_conf(tmp_path, bad_conf, ["--strict"])
    assert rc == 2
    f = next(x for x in data["findings"] if x["rule_id"] == "PG1C005")
    assert f["severity"] == "high"


def test_pg1c006_autovacuum_wal_io(tmp_path: Path) -> None:
    bad_conf = (
        CLEAN_1C_CONF.replace("autovacuum = on", "autovacuum = off")
        .replace("autovacuum_max_workers = 4", "autovacuum_max_workers = 2")
        .replace("autovacuum_naptime = 15s", "autovacuum_naptime = 1min")
        .replace("max_wal_size = 8GB", "max_wal_size = 2GB")
        .replace("checkpoint_completion_target = 0.9", "checkpoint_completion_target = 0.6")
        .replace("random_page_cost = 1.1", "random_page_cost = 4.0")
    )
    # Only medium severity -> --strict returns 0
    rc, data = _run_conf(tmp_path, bad_conf, ["--cpu-cores", "8", "--strict"])
    assert rc == 0
    assert data["summary"]["status"] == "WARN"
    f = next(x for x in data["findings"] if x["rule_id"] == "PG1C006")
    assert f["severity"] == "medium"
    assert "autovacuum=off" in f["current_value"]
    assert "random_page_cost=4.0" in f["current_value"]


def test_pg1c007_stats_csv_spills_and_cache_hit(tmp_path: Path) -> None:
    csv_path = tmp_path / "stats.csv"
    csv_path.write_text(
        "queryid,calls,total_exec_time,mean_exec_time,shared_blks_hit,shared_blks_read,temp_blks_written,query\n"
        '11,100,5000.5,50.005,900,100,128,"SELECT * FROM _AccumRg100 T1 JOIN pg_temp.tt1 T2 ON T1._Fld1 = T2._Fld1"\n'
        '12,500,200.0,0.4,9900,100,0,"SELECT _IDRRef FROM _Reference55 WHERE _IDRRef = $1"\n',
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = mod.main(["--stats-csv", str(csv_path), "--out-dir", str(out_dir), "--strict"])
    assert rc == 2
    data = json.loads((out_dir / "pg_1c_audit.json").read_text(encoding="utf-8"))
    assert len(data["findings"]) == 1
    f = data["findings"][0]
    assert f["rule_id"] == "PG1C007"
    assert f["severity"] == "high"
    assert f["metrics"]["cache_hit_ratio_pct"] == "90.00"
    assert f["metrics"]["temp_blks_written"] == 128
    assert "_AccumRg100" in f["metrics"]["onec_tables"]
    assert "pg_temp" in f["metrics"]["onec_tables"]


def test_pg1c008_lock_log_deadlock_and_waits(tmp_path: Path) -> None:
    log_path = tmp_path / "pg.log"
    log_path.write_text(
        '2026-12-10 11:00:01 MSK [101] LOG:  process 101 still waiting for ExclusiveLock on tuple (1,2) of relation "_inforg77" of database 16384 after 1500.50 ms\n'
        '2026-12-10 11:00:03 MSK [102] LOG:  process 102 still waiting for ExclusiveLock on tuple (1,2) of relation "_inforg77" of database 16384 after 2500.25 ms\n'
        '2026-12-10 11:01:00 MSK [201] ERROR:  deadlock detected\n'
        '2026-12-10 11:01:00 MSK [201] CONTEXT:  while updating tuple (2,3) in relation "_document99"\n',
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = mod.main(["--lock-log", str(log_path), "--out-dir", str(out_dir), "--strict"])
    assert rc == 2
    data = json.loads((out_dir / "pg_1c_audit.json").read_text(encoding="utf-8"))
    assert len(data["findings"]) == 2
    dl = next(x for x in data["findings"] if x["parameter"] == "deadlock_detected")
    assert dl["rule_id"] == "PG1C008"
    assert dl["metrics"]["deadlock_count"] == 1
    lw = next(x for x in data["findings"] if x["parameter"].startswith("lock_wait:"))
    assert lw["metrics"]["wait_count"] == 2
    assert lw["metrics"]["max_wait_ms"] == "2500.25"
    assert lw["metrics"]["total_wait_ms"] == "4000.75"
    assert lw["metrics"]["pids"] == ["101", "102"]


def test_auto_conf_overrides_main_conf(tmp_path: Path) -> None:
    conf_path = tmp_path / "postgresql.conf"
    auto_path = tmp_path / "postgresql.auto.conf"
    conf_path.write_text(CLEAN_1C_CONF, encoding="utf-8")
    auto_path.write_text("jit = 'on'\n", encoding="utf-8")
    out_dir = tmp_path / "out"
    rc = mod.main(
        [
            "--conf",
            str(conf_path),
            "--auto-conf",
            str(auto_path),
            "--ram-gb",
            "32",
            "--cpu-cores",
            "8",
            "--out-dir",
            str(out_dir),
            "--strict",
        ]
    )
    assert rc == 2
    data = json.loads((out_dir / "pg_1c_audit.json").read_text(encoding="utf-8"))
    assert [f["rule_id"] for f in data["findings"]] == ["PG1C005"]
    assert data["findings"][0]["source"] == "postgresql.auto.conf"


def test_missing_inputs_and_missing_file_exit_1(tmp_path: Path) -> None:
    assert mod.main(["--out-dir", str(tmp_path / "out")]) == 1
    assert mod.main(["--conf", str(tmp_path / "nonexistent.conf"), "--out-dir", str(tmp_path / "out")]) == 1
    assert mod.main(["--conf", str(SKILL_DIR / "examples" / "postgresql.conf"), "--ram-gb", "-5"]) == 1


def test_csv_formula_injection_protection(tmp_path: Path) -> None:
    assert mod.sanitize_csv_cell("=CMD|' /C calc'!A0") == "'=CMD|' /C calc'!A0"
    assert mod.sanitize_csv_cell("+1+1") == "'+1+1"
    assert mod.sanitize_csv_cell("-cmd") == "'-cmd"
    assert mod.sanitize_csv_cell("@SUM(1,2)") == "'@SUM(1,2)"
    assert mod.sanitize_csv_cell("\t=1+1") == "'\t=1+1"
    assert mod.sanitize_csv_cell("\r=1+1") == "'\r=1+1"
    # Valid negative numbers stay clean
    assert mod.sanitize_csv_cell("-42") == "-42"
    assert mod.sanitize_csv_cell("-12.75") == "-12.75"

    # End-to-end CSV output protection
    csv_in = tmp_path / "evil.csv"
    csv_in.write_text(
        "queryid,calls,total_exec_time,mean_exec_time,shared_blks_hit,shared_blks_read,temp_blks_written,query\n"
        '"=HYPERLINK(""http://evil"")",10,100,10,10,90,5,"=SELECT * FROM _AccumRg1"\n',
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = mod.main(["--stats-csv", str(csv_in), "--out-dir", str(out_dir)])
    assert rc == 0
    with (out_dir / "pg_1c_audit.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 1
    assert not rows[0]["details"].startswith("=")


def test_units_and_cp1251_encoding(tmp_path: Path) -> None:
    assert mod.parse_pg_memory_mb("1024kB") == Decimal("1")
    assert mod.parse_pg_memory_mb("2GB") == Decimal("2048")
    assert mod.parse_pg_memory_mb("1TB") == Decimal("1048576")
    assert mod.parse_pg_time_seconds("500ms") == Decimal("0.5")
    assert mod.parse_pg_time_seconds("2min") == Decimal("120")

    cp_conf = tmp_path / "cp1251.conf"
    cp_conf.write_bytes("# Комментарий в cp1251\njit = on\n".encode("cp1251"))
    text, enc = mod.read_text_auto(cp_conf)
    assert enc == "cp1251"
    assert "Комментарий" in text


def test_gitverse_render_manifests() -> None:
    if publish_gitverse is None:
        pytest.skip("publishing/ not present in standalone public export")
    templates_dir = PUBLISHING_DIR / "pg-1c-tuning-audit"
    rendered = publish_gitverse.render_manifests(
        templates_dir,
        "Nvd147",
        skill_slug="pg-1c-tuning-audit",
    )
    assert set(rendered.keys()) == {"ru", "en"}
    for locale in ("ru", "en"):
        m = rendered[locale]
        assert m["name"] == "pg-1c-tuning-audit"
        assert m["category"] == "Backend"
        assert m["skill_link"] == "Nvd147/agent-skills/pg-1c-tuning-audit"
        assert m["author"] == "Nvd147"
        assert "<YOUR_GITVERSE_USERNAME>" not in json.dumps(m, ensure_ascii=False)


def test_include_directives_and_standalone_auto_conf(tmp_path: Path) -> None:
    conf_d = tmp_path / "conf.d"
    conf_d.mkdir()
    (conf_d / "10_mem.conf").write_text("shared_buffers = 8GB\nwork_mem = 64MB\n", encoding="utf-8")
    (tmp_path / "extra.conf").write_text("jit = off\n", encoding="utf-8")
    main_conf = tmp_path / "postgresql.conf"
    main_conf.write_text(
        CLEAN_1C_CONF.replace("jit = off", "jit = on")
        .replace("shared_buffers = 8GB", "shared_buffers = 128MB")
        + "\ninclude 'extra.conf'\ninclude_if_exists 'missing.conf'\ninclude_dir 'conf.d'\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_inc"
    rc = mod.main(["--conf", str(main_conf), "--ram-gb", "32", "--cpu-cores", "8", "--out-dir", str(out_dir), "--strict"])
    assert rc == 0

    # Standalone --auto-conf without --conf
    auto_only = tmp_path / "postgresql.auto.conf"
    auto_only.write_text(CLEAN_1C_CONF, encoding="utf-8")
    out_auto = tmp_path / "out_auto"
    rc_auto = mod.main(["--auto-conf", str(auto_only), "--ram-gb", "32", "--cpu-cores", "8", "--out-dir", str(out_auto), "--strict"])
    assert rc_auto == 0


def test_recommended_conf_memory_safety_merge_libs_and_locks() -> None:
    merged = {
        "max_connections": ("1000", "postgresql.conf"),
        "shared_preload_libraries": ("'$libdir/pg_stat_statements.so', auto_explain.dll", "postgresql.conf"),
        "max_locks_per_transaction": ("512", "postgresql.conf"),
    }
    rec = mod.build_recommended_conf(merged, Decimal("6"), 8)
    assert "shared_buffers = 1536MB" in rec
    assert "max_locks_per_transaction = 512" in rec
    assert "pg_stat_statements" in rec
    assert "auto_explain" in rec
    assert "online_analyze" in rec
    assert "plantuner" in rec
    # work_mem * 1000 must be <= 40% of 6GB (2457.6MB) -> <= 2MB
    wm_line = next(ln for ln in rec.splitlines() if ln.startswith("work_mem ="))
    wm_mb = mod.parse_pg_memory_mb(wm_line.split("=", 1)[1].strip(), "work_mem")
    assert wm_mb is not None
    assert wm_mb * Decimal("1000") <= Decimal("6") * Decimal("1024") * Decimal("0.40")


def test_russian_lock_log_25_line_context_and_access_share_downgrade(tmp_path: Path) -> None:
    filler = "\n".join(f"2026-12-10 12:00:00 MSK [301] DETAIL:  строка контекста {i}" for i in range(15))
    log_path = tmp_path / "pg_ru.log"
    log_path.write_text(
        '2026-12-10 12:00:00 MSK [301] ОШИБКА:  обнаружена взаимоблокировка\n'
        + filler
        + '\n2026-12-10 12:00:00 MSK [301] КОНТЕКСТ:  при изменении кортежа (1,1) в отношении "_accrg123"\n'
        '2026-12-10 12:01:00 MSK [302] СООБЩЕНИЕ:  процесс 302 всё ещё ждёт блокировку AccessShareLock на отношении "_document55" после 1200.50 мс\n'
        '2026-12-10 12:01:05 MSK [303] СООБЩЕНИЕ:  процесс 303 всё ещё ждёт блокировку ExclusiveLock на отношении "_document55" после 2400.00 мс\n',
        encoding="utf-8",
    )
    findings, summary = mod.audit_lock_log(log_path)
    assert summary["deadlock_count"] == 1
    dl = next(f for f in findings if f.parameter == "deadlock_detected")
    assert dl.severity == "critical"
    assert "_accrg123" in dl.metrics["by_relation"]

    acc_share = next(f for f in findings if "AccessShareLock" in f.parameter)
    excl = next(f for f in findings if "ExclusiveLock" in f.parameter)
    assert acc_share.severity == "medium"
    assert excl.severity == "critical"


def test_pg1c007_thresholds_delimiters_underscores_and_tables(tmp_path: Path) -> None:
    # PG16 numeric underscores & $libdir/.so/.dll stripping
    assert mod.parse_pg_memory_mb("1_024MB") == Decimal("1024")
    assert mod.parse_pg_time_seconds("15_000ms") == Decimal("15")
    assert mod.normalize_library_name("$libdir/online_analyze.so") == "online_analyze"
    assert mod.normalize_library_name("plantuner.dll") == "plantuner"

    # Low-call query (calls=2, shared_blks_read=5) must NOT trigger cache hit ratio alert
    tsv_path = tmp_path / "stats.tsv"
    tsv_path.write_text(
        "queryid\tcalls\ttotal_exec_time\tshared_blks_hit\tshared_blks_read\ttemp_blks_written\tquery\n"
        "1\t2\t10\t1\t5\t0\tSELECT * FROM _Reference1\n"
        "2\t15\t500\t50\t50\t0\tSELECT * FROM _AccRg10 JOIN _CalcRg20 ON true JOIN _ChngR30 ON true JOIN tt42 ON true\n",
        encoding="utf-8",
    )
    findings, _ = mod.audit_stats_csv(tsv_path)
    assert len(findings) == 1
    assert findings[0].metrics["queryid"] == "2"
    tables = set(findings[0].metrics["onec_tables"])
    assert {"_AccRg10", "_CalcRg20", "_ChngR30", "tt42"}.issubset(tables)

    # Pipe delimiter support
    pipe_path = tmp_path / "stats.psv"
    pipe_path.write_text(
        "queryid|calls|total_exec_time|shared_blks_hit|shared_blks_read|temp_blks_written|query\n"
        "3|1|200|10|150|0|SELECT * FROM _CalcRg99\n",
        encoding="utf-8",
    )
    pipe_findings, _ = mod.audit_stats_csv(pipe_path)
    assert len(pipe_findings) == 1
    assert pipe_findings[0].metrics["queryid"] == "3"


def test_recommended_conf_self_consistent_small_ram_and_high_max_connections(tmp_path: Path) -> None:
    for ram_gb, cpu_cores, input_mc in [
        (Decimal("2"), 4, 200),
        (Decimal("1"), 2, 1200),
        (Decimal("32"), 16, 1500),
    ]:
        merged = {"max_connections": (str(input_mc), "postgresql.conf")}
        rec = mod.build_recommended_conf(merged, ram_gb, cpu_cores)
        if input_mc > 500:
            assert "max_connections = 500" in rec
            assert "PgBouncer" in rec
        parsed = mod.parse_pg_conf_text(rec, "recommended.conf")
        findings = mod.audit_config(parsed, ram_gb, cpu_cores)
        assert findings == [], f"Expected 0 findings for RAM={ram_gb}, CPU={cpu_cores}, MC={input_mc}, got {findings}"


def test_ru_po_lock_wait_phrasing_and_context_relation_over_detail_oid(tmp_path: Path) -> None:
    log_path = tmp_path / "pg_ru_po.log"
    log_path.write_text(
        '2026-12-10 13:00:00 MSK [401] ОШИБКА:  обнаружена взаимоблокировка\n'
        '2026-12-10 13:00:00 MSK [401] ПОДРОБНОСТИ:  Процесс 401 ожидает ShareLock на отношении 16455 в базе данных 16384; заблокирован процессом 402.\n'
        '2026-12-10 13:00:00 MSK [401] КОНТЕКСТ:  при изменении кортежа (1,2) в отношении "_accumrg42"\n'
        '2026-12-10 13:01:00 MSK [403] СООБЩЕНИЕ:  процесс 403 продолжает ожидать блокировку ExclusiveLock на отношении 24576 в базе данных 16384 уже 1800.50 мс\n'
        '2026-12-10 13:01:00 MSK [403] КОНТЕКСТ:  при изменении кортежа (0,5) в отношении "_document77"\n'
        '2026-12-10 13:02:00 MSK [404] СООБЩЕНИЕ:  процесс 404 всё ещё ожидает блокировку ShareLock для отношения 32000 уже 2100.00 мс\n'
        '2026-12-10 13:02:00 MSK [404] CONTEXT:  while locking tuple (2,1) in index "_inforg88_bydims"\n',
        encoding="utf-8",
    )
    findings, summary = mod.audit_lock_log(log_path)
    assert summary["deadlock_count"] == 1
    assert summary["lock_wait_events"] == 2
    dl = next(f for f in findings if f.parameter == "deadlock_detected")
    assert "_accumrg42" in dl.metrics["by_relation"]
    assert "16455" not in dl.metrics["by_relation"]

    wait_rels = {f.metrics["relation"] for f in findings if f.parameter.startswith("lock_wait:")}
    assert wait_rels == {"_document77", "_inforg88_bydims"}


def test_diamond_include_and_missing_mandatory_include_warning(tmp_path: Path) -> None:
    # Diamond include: main -> a.conf -> common.conf, main -> b.conf -> common.conf
    # Plus override between includes: common.conf sets work_mem=64MB, a.conf sets work_mem=4MB, then b.conf re-includes common.conf -> 64MB!
    (tmp_path / "common.conf").write_text("work_mem = 64MB\n", encoding="utf-8")
    (tmp_path / "a.conf").write_text("include 'common.conf'\nwork_mem = 4MB\n", encoding="utf-8")
    (tmp_path / "b.conf").write_text("include 'common.conf'\n", encoding="utf-8")
    main_conf = tmp_path / "postgresql.conf"
    main_conf.write_text(
        CLEAN_1C_CONF + "\ninclude 'a.conf'\ninclude 'b.conf'\ninclude 'missing_mandatory.conf'\ninclude_if_exists 'missing_optional.conf'\n",
        encoding="utf-8",
    )
    missing: list[tuple[str, str]] = []
    params, _ = mod.parse_pg_conf_file(main_conf, missing_includes=missing)
    assert params["work_mem"][0] == "64MB"
    assert missing == [("missing_mandatory.conf", "postgresql.conf")]

    out_dir = tmp_path / "out_miss"
    rc = mod.main(["--conf", str(main_conf), "--ram-gb", "32", "--cpu-cores", "8", "--out-dir", str(out_dir), "--strict"])
    # Missing mandatory include is a medium warning -> --strict returns 0, but finding is emitted
    assert rc == 0
    data = json.loads((out_dir / "pg_1c_audit.json").read_text(encoding="utf-8"))
    inc_findings = [f for f in data["findings"] if f["parameter"] == "include"]
    assert len(inc_findings) == 1
    assert inc_findings[0]["severity"] == "medium"
    assert "missing_mandatory.conf" in inc_findings[0]["current_value"]


def test_cli_help_and_bad_flag_exit_codes() -> None:
    assert mod.main(["--help"]) == 0
    assert mod.main(["--nonexistent-bad-flag"]) == 1

