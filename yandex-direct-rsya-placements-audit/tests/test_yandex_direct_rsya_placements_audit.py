from __future__ import annotations

import csv
import importlib.util
import json
import sys
import zipfile
from decimal import Decimal
from pathlib import Path

import pytest

PRODUCT_DIR = Path(__file__).resolve().parents[1]
SCRIPT_PATH = PRODUCT_DIR / "scripts" / "audit_direct_rsya.py"
EXAMPLE_CSV = PRODUCT_DIR / "examples" / "direct_rsya_report.csv"


def _load_module():
    spec = importlib.util.spec_from_file_location("audit_direct_rsya", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


audit_mod = _load_module()


def test_example_report_full_pipeline(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    rc = audit_mod.main(["--input", str(EXAMPLE_CSV), "--out-dir", str(out_dir)])
    assert rc == 0

    json_path = out_dir / "rsya_audit.json"
    md_path = out_dir / "rsya_audit.md"
    csv_path = out_dir / "rsya_audit.csv"
    txt_path = out_dir / "rsya_blocklist_top1000.txt"

    assert json_path.exists()
    assert md_path.exists()
    assert csv_path.exists()
    assert txt_path.exists()

    data = json.loads(json_path.read_text(encoding="utf-8"))
    summary = data["summary"]
    assert summary["total_placements"] == 12
    assert summary["total_spend"] == "40456.25"
    assert summary["total_conversions"] == "11"
    assert summary["avg_cpa"] == "3677.84"
    assert data["meta"]["skipped_summary_rows"] == 1

    blocklist = [line for line in txt_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(blocklist) == 9
    assert blocklist[0] == "dsp-xiaomi.yandex.ru"
    assert "dzen.ru" in blocklist
    assert "ya.ru" not in blocklist
    assert "mail.yandex.ru" not in blocklist


def test_rsya001_zero_conv_threshold(tmp_path: Path) -> None:
    report = tmp_path / "r1.csv"
    report.write_text(
        "Площадка;Показы;Клики;CTR (%);Расход (руб.);Отказы (%);Конверсии\n"
        "bad-site.ru;1000;20;2,00;500,00;30,00;-\n"
        "small-site.ru;1000;10;1,00;499,99;30,00;0\n",
        encoding="utf-8-sig",
    )
    out_dir = tmp_path / "out"
    rc = audit_mod.main(
        ["--input", str(report), "--out-dir", str(out_dir), "--min-spend-zero-conv", "500"]
    )
    assert rc == 0
    data = json.loads((out_dir / "rsya_audit.json").read_text(encoding="utf-8"))
    r1_placements = [f["placement"] for f in data["findings"] if f["rule_id"] == "RSYA001"]
    assert r1_placements == ["bad-site.ru"]


def test_rsya002_misclick_patterns_and_triggers(tmp_path: Path) -> None:
    report = tmp_path / "r2.csv"
    report.write_text(
        "Площадка;Показы;Клики;CTR (%);Расход (руб.);Отказы (%);Конверсии\n"
        "dsp.adfox.net;1000;60;6,00;300,00;40,00;0\n"
        "dsp-opera.yandex.ru;1000;20;2,00;300,00;85,00;-\n"
        "com.casual.game;1000;80;8,00;2500,00;50,00;1\n"
        "org.flashlight.app;1000;70;7,00;200,00;30,00;0\n"
        "io.tapjoy.cleaner;1000;10;1,00;200,00;80,00;0\n"
        "com.good.app;1000;90;9,00;1000,00;20,00;2\n"
        "normal-blog.ru;1000;90;9,00;300,00;90,00;0\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = audit_mod.main(
        [
            "--input",
            str(report),
            "--out-dir",
            str(out_dir),
            "--target-cpa",
            "2000",
            "--misclick-ctr-pct",
            "5.0",
        ]
    )
    assert rc == 0
    data = json.loads((out_dir / "rsya_audit.json").read_text(encoding="utf-8"))
    r2 = {f["placement"] for f in data["findings"] if f["rule_id"] == "RSYA002"}
    assert r2 == {
        "dsp.adfox.net",
        "dsp-opera.yandex.ru",
        "com.casual.game",
        "org.flashlight.app",
        "io.tapjoy.cleaner",
    }
    assert "com.good.app" not in r2
    assert "normal-blog.ru" not in r2


def test_rsya003_high_cpa_and_over_2x_flag(tmp_path: Path) -> None:
    report = tmp_path / "r3.csv"
    report.write_text(
        "Площадка;Показы;Клики;Расход;Конверсии\n"
        "cpa-ok.ru;1000;50;2000,00;1\n"
        "cpa-high.ru;1000;50;3500,00;1\n"
        "cpa-extreme.ru;1000;50;4500,00;1\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = audit_mod.main(["--input", str(report), "--out-dir", str(out_dir), "--target-cpa", "2000"])
    assert rc == 0
    data = json.loads((out_dir / "rsya_audit.json").read_text(encoding="utf-8"))
    r3 = {f["placement"]: f for f in data["findings"] if f["rule_id"] == "RSYA003"}
    assert set(r3.keys()) == {"cpa-high.ru", "cpa-extreme.ru"}
    assert r3["cpa-high.ru"]["over_2x_target_cpa"] is False
    assert r3["cpa-high.ru"]["wasted_spend"] == "1500.00"
    assert r3["cpa-extreme.ru"]["over_2x_target_cpa"] is True
    assert r3["cpa-extreme.ru"]["wasted_spend"] == "2500.00"
    assert data["summary"]["rsya003_over_2x_count"] == 1


def test_rsya004_excludes_all_yandex_owned_domains_from_blocklist(tmp_path: Path) -> None:
    owned = [
        "yandex.ru",
        "ya.ru",
        "m.ya.ru",
        "mail.yandex.ru",
        "eda.yandex.by",
        "maps.yandex.kz",
        "auto.ru",
        "m.auto.ru",
        "kinopoisk.ru",
        "hd.kinopoisk.ru",
        "maps.yandex.ru",
        "music.yandex.ru",
        "weather.yandex.ru",
    ]
    rows = ["Площадка;Показы;Клики;CTR (%);Расход;Отказы (%);Конверсии"]
    for dom in owned:
        rows.append(f"{dom};10000;800;8,00;9999,00;95,00;0")
    rows.append("dsp-test.yandex.ru;10000;800;8,00;1200,00;90,00;0")
    rows.append("dzen.ru;10000;800;8,00;1500,00;90,00;0")

    report = tmp_path / "owned.csv"
    report.write_text("\n".join(rows) + "\n", encoding="utf-8")
    out_dir = tmp_path / "out"
    rc = audit_mod.main(["--input", str(report), "--out-dir", str(out_dir)])
    assert rc == 0

    data = json.loads((out_dir / "rsya_audit.json").read_text(encoding="utf-8"))
    owned_found = {item["placement"] for item in data["yandex_owned_placements"]}
    assert owned_found == set(owned)

    blocklist = [
        line.strip()
        for line in (out_dir / "rsya_blocklist_top1000.txt").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert blocklist == ["dzen.ru", "dsp-test.yandex.ru"]
    for dom in owned:
        assert dom not in blocklist


def test_slot_limit_truncation_and_tail_budget(tmp_path: Path) -> None:
    rows = ["Площадка;Расход;Конверсии"]
    # 12 blockable placements with spend 1000..12000
    for idx in range(1, 13):
        spend = idx * 1000
        rows.append(f"waste-site-{idx:02d}.ru;{spend},00;0")

    report = tmp_path / "many.csv"
    report.write_text("\n".join(rows) + "\n", encoding="utf-8")
    out_dir = tmp_path / "out"
    rc = audit_mod.main(
        ["--input", str(report), "--out-dir", str(out_dir), "--slot-limit", "5"]
    )
    assert rc == 0

    blocklist = [
        line.strip()
        for line in (out_dir / "rsya_blocklist_top1000.txt").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(blocklist) == 5
    assert blocklist == [
        "waste-site-12.ru",
        "waste-site-11.ru",
        "waste-site-10.ru",
        "waste-site-09.ru",
        "waste-site-08.ru",
    ]

    data = json.loads((out_dir / "rsya_audit.json").read_text(encoding="utf-8"))
    summary = data["summary"]
    # Top 5: 12000+11000+10000+9000+8000 = 50000.00
    # Tail 7: 7000+6000+5000+4000+3000+2000+1000 = 28000.00
    assert summary["blocklist_top_count"] == 5
    assert summary["blocklist_tail_count"] == 7
    assert summary["top_limit_saved_spend"] == "50000.00"
    assert summary["tail_over_limit_spend"] == "28000.00"
    assert summary["blockable_wasted_spend"] == "78000.00"


def test_cp1251_and_tsv_autodetection(tmp_path: Path) -> None:
    cp1251_file = tmp_path / "cp1251.csv"
    cp1251_content = (
        "Отчёт Мастера отчётов\n"
        "Период: март 2026\n"
        "Площадка;Расход (руб.);Конверсии\n"
        "cp1251-bad.ru;1 234,56;-\n"
        "Итого;1 234,56;0\n"
    )
    cp1251_file.write_bytes(cp1251_content.encode("cp1251"))
    out1 = tmp_path / "out1"
    assert audit_mod.main(["--input", str(cp1251_file), "--out-dir", str(out1)]) == 0
    d1 = json.loads((out1 / "rsya_audit.json").read_text(encoding="utf-8"))
    assert d1["meta"]["detected_encoding"] == "cp1251"
    assert d1["meta"]["detected_delimiter"] == ";"
    assert d1["summary"]["total_spend"] == "1234.56"

    tsv_file = tmp_path / "report.tsv"
    tsv_file.write_text(
        "Placement\tSpend\tConversions\n"
        "tsv-bad.ru\t750.25\t0\n"
        "Total\t750.25\t0\n",
        encoding="utf-8",
    )
    out2 = tmp_path / "out2"
    assert audit_mod.main(["--input", str(tsv_file), "--out-dir", str(out2)]) == 0
    d2 = json.loads((out2 / "rsya_audit.json").read_text(encoding="utf-8"))
    assert d2["meta"]["detected_delimiter"] == "\t"
    assert d2["summary"]["total_spend"] == "750.25"


def test_duplicate_placement_aggregation_decimal(tmp_path: Path) -> None:
    report = tmp_path / "dup.csv"
    report.write_text(
        "Кампания;Площадка;Показы;Клики;Расход;Отказы;Конверсии\n"
        "К1;https://www.multi-site.ru/;1000;30;300,10;50,00;0\n"
        "К2;multi-site.ru;1000;70;250,20;90,00;-\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    assert audit_mod.main(["--input", str(report), "--out-dir", str(out_dir)]) == 0
    data = json.loads((out_dir / "rsya_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["total_placements"] == 1
    assert data["summary"]["total_spend"] == "550.30"
    finding = data["findings"][0]
    assert finding["placement"] == "multi-site.ru"
    assert finding["campaigns"] == ["К1", "К2"]
    # Click-weighted bounce: (30*50 + 70*90) / 100 = 78.00
    assert finding["bounce_rate_pct"] == "78.00"
    assert finding["ctr_pct"] == "5.00"


def test_csv_formula_injection_protection(tmp_path: Path) -> None:
    report = tmp_path / "inject.csv"
    report.write_text(
        "Кампания;Площадка;Расход;Конверсии\n"
        "=CMD|' /C calc'!A0;+evil-site.ru;900,00;0\n"
        "@SUM(A1:A2);=HYPERLINK(\"http://x\",\"y\");800,00;0\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    assert audit_mod.main(["--input", str(report), "--out-dir", str(out_dir)]) == 0

    with (out_dir / "rsya_audit.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh, delimiter=";"))
    assert len(rows) == 2
    for row in rows:
        assert row["placement"].startswith("'")
        assert row["campaigns"].startswith("'")


def test_cli_exit_codes_strict_and_errors(tmp_path: Path) -> None:
    # 1) --strict with critical finding -> exit 2
    out1 = tmp_path / "out1"
    rc_strict_fail = audit_mod.main(
        ["--input", str(EXAMPLE_CSV), "--out-dir", str(out1), "--strict"]
    )
    assert rc_strict_fail == 2

    # 2) --strict with only Yandex-owned (RSYA004 medium) and clean placement -> exit 0
    clean_csv = tmp_path / "clean.csv"
    clean_csv.write_text(
        "Площадка;Расход;Конверсии\n"
        "ya.ru;5000,00;0\n"
        "good-partner.ru;1000,00;2\n",
        encoding="utf-8",
    )
    out2 = tmp_path / "out2"
    rc_strict_ok = audit_mod.main(
        ["--input", str(clean_csv), "--out-dir", str(out2), "--strict"]
    )
    assert rc_strict_ok == 0

    # 3) Missing file -> exit 1
    rc_missing = audit_mod.main(
        ["--input", str(tmp_path / "nonexistent.csv"), "--out-dir", str(tmp_path / "out3")]
    )
    assert rc_missing == 1

    # 4) Missing required columns -> exit 1
    bad_cols = tmp_path / "bad_cols.csv"
    bad_cols.write_text("Колонка1;Колонка2\n1;2\n", encoding="utf-8")
    rc_bad_cols = audit_mod.main(
        ["--input", str(bad_cols), "--out-dir", str(tmp_path / "out4")]
    )
    assert rc_bad_cols == 1

    # 5) Invalid CLI flag -> exit 1 (not 2); --help -> exit 0
    assert audit_mod.main(["--invalid-flag"]) == 1
    assert audit_mod.main(["--help"]) == 0


def test_markdown_contains_wizard_note_and_no_promo_links(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    assert audit_mod.main(["--input", str(EXAMPLE_CSV), "--out-dir", str(out_dir)]) == 0
    md = (out_dir / "rsya_audit.md").read_text(encoding="utf-8")
    assert "Мастер" in md
    assert "b24-growth-suite" not in md
    assert "keng147.github.io" not in md
    assert "\u2014" not in md


def _build_minimal_xlsx(path: Path, rows: list[list[str]]) -> None:
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Отчёт" sheetId="1" r:id="rId1"/></sheets>'
        "</workbook>"
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )
    row_xmls = []
    for r_i, row in enumerate(rows, start=1):
        cells = []
        for c_i, val in enumerate(row):
            col_ref = chr(65 + c_i) + str(r_i)
            esc = str(val).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            cells.append(f'<c r="{col_ref}" t="inlineStr"><is><t>{esc}</t></is></c>')
        row_xmls.append(f'<row r="{r_i}">{"".join(cells)}</row>')
    ws_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(row_xmls)}</sheetData>'
        "</worksheet>"
    )
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/worksheets/sheet1.xml", ws_xml)


def test_pure_stdlib_xlsx_support(tmp_path: Path) -> None:
    xlsx_path = tmp_path / "rsya.xlsx"
    _build_minimal_xlsx(
        xlsx_path,
        [
            ["Мастер отчётов Яндекс Директа"],
            ["Площадка", "Расход (руб.)", "Конверсии"],
            ["xlsx-waste.ru", "1 500,50", "-"],
            ["ya.ru", "3 000,00", "0"],
            ["Итого", "4 500,50", "0"],
        ],
    )

    out_dir = tmp_path / "out_xlsx"
    rc = audit_mod.main(["--input", str(xlsx_path), "--out-dir", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "rsya_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["total_spend"] == "4500.50"
    assert [e["placement"] for e in data["blocklist_top"]] == ["xlsx-waste.ru"]
    assert [e["placement"] for e in data["yandex_owned_placements"]] == ["ya.ru"]


def test_column_mapping_guards_and_two_row_metrika_goal_headers(tmp_path: Path) -> None:
    # Guard: never map 'Тип площадки' to placement or 'Конверсия (%)' / 'CR' to conversions
    cmap = audit_mod.match_column_map(
        ["Тип площадки", "Вид площадки", "Площадка", "Расход", "Конверсия (%)", "CR", "Conversion rate", "Конверсии"]
    )
    assert cmap["placement"] == 2
    assert cmap["conversions"] == 7

    # 2-row merged Metrika goal headers + Search row skip
    report = tmp_path / "two_row.csv"
    report.write_text(
        "Тип площадки;Площадка;Показы;Клики;Расход;Цель: Заявка;;;Цель: Звонок;;\n"
        ";;;;;Конверсия (%);Цена цели;Конверсии;Конверсия (%);Цена цели;Конверсии\n"
        "Поиск;Яндекс;5000;500;10000,00;2,00;1000,00;10;0,00;-;0\n"
        "Сети;Поисковая площадка;1000;100;2000,00;0,00;-;0;0,00;-;0\n"
        "Сети;good-multi-goal.ru;1000;50;3000,00;2,00;3000,00;1;2,00;3000,00;1\n"
        "Сети;bad-no-goal.ru;1000;50;1200,00;0,00;-;0;0,00;-;-\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_two_row"
    rc = audit_mod.main(["--input", str(report), "--out-dir", str(out_dir), "--target-cpa", "2000"])
    assert rc == 0
    data = json.loads((out_dir / "rsya_audit.json").read_text(encoding="utf-8"))
    # Search rows skipped; 2 network placements remain
    assert data["summary"]["total_placements"] == 2
    # good-multi-goal.ru has 1 + 1 = 2 conversions -> CPA = 1500 <= 2000 (not flagged!)
    assert [e["placement"] for e in data["blocklist_top"]] == ["bad-no-goal.ru"]
    assert data["summary"]["total_conversions"] == "2"


def test_rsya002_ios_app_ids_and_extended_prefixes(tmp_path: Path) -> None:
    report = tmp_path / "ios_apps.csv"
    report.write_text(
        "Площадка;Показы;Клики;CTR (%);Расход;Отказы (%);Конверсии\n"
        "id123456789;1000;80;8,00;300,00;40,00;0\n"
        "net.casual.runner;1000;80;8,00;300,00;40,00;0\n"
        "games.hyper.click;1000;80;8,00;300,00;40,00;0\n"
        "app.weather.widget;1000;80;8,00;300,00;40,00;0\n"
        "me.social.chat;1000;80;8,00;300,00;40,00;0\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_ios"
    rc = audit_mod.main(["--input", str(report), "--out-dir", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "rsya_audit.json").read_text(encoding="utf-8"))
    r2 = {f["placement"] for f in data["findings"] if f["rule_id"] == "RSYA002"}
    assert r2 == {
        "id123456789",
        "net.casual.runner",
        "games.hyper.click",
        "app.weather.widget",
        "me.social.chat",
    }


def test_parse_decimal_edge_cases() -> None:
    assert audit_mod.parse_decimal("-") == Decimal("0")
    assert audit_mod.parse_decimal("1 234,56") == Decimal("1234.56")
    assert audit_mod.parse_decimal("1\u00a0234,56 руб.") == Decimal("1234.56")
    assert audit_mod.parse_decimal("12,5%") == Decimal("12.5")


def test_direct_report_wizard_two_row_metric_then_goal_and_multi_goal_sum(tmp_path: Path) -> None:
    report = tmp_path / "wizard_multi_goal.csv"
    report.write_text(
        "Площадка;Показы;Клики;Расход;Конверсия (%);;Цена цели;;Конверсии;;\n"
        ";;;;Отправка формы;Звонок;Отправка формы;Звонок;Отправка формы;CPA-заявка;Звонок\n"
        "good-wizard.ru;1000;50;3000,00;2,00;2,00;3000,00;3000,00;1;1;1\n"
        "bad-wizard.ru;1000;50;1500,00;0,00;0,00;-;-;0;-;0\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_wizard"
    rc = audit_mod.main(["--input", str(report), "--out-dir", str(out_dir), "--target-cpa", "2000"])
    assert rc == 0
    data = json.loads((out_dir / "rsya_audit.json").read_text(encoding="utf-8"))
    assert data["meta"]["detected_encoding"] == "utf-8"
    assert data["meta"]["has_conversions_column"] is True
    assert data["meta"]["warnings"] == []
    # good-wizard.ru has 1 + 1 + 1 = 3 conversions -> CPA = 1000 <= 2000 (not blocked)
    assert data["summary"]["total_conversions"] == "3"
    assert [e["placement"] for e in data["blocklist_top"]] == ["bad-wizard.ru"]


def test_missing_conversions_column_warns_and_suppresses_rsya001(tmp_path: Path) -> None:
    report = tmp_path / "no_conv.csv"
    report.write_text(
        "Площадка;Показы;Клики;Расход\n"
        "high-spend-no-conv-col.ru;5000;100;5000,00\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_no_conv"
    rc = audit_mod.main(["--input", str(report), "--out-dir", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "rsya_audit.json").read_text(encoding="utf-8"))
    assert data["meta"]["has_conversions_column"] is False
    assert len(data["meta"]["warnings"]) == 1
    assert data["summary"]["counts_by_rule"]["RSYA001"] == 0
    assert data["blocklist_top"] == []
    md_text = (out_dir / "rsya_audit.md").read_text(encoding="utf-8")
    assert "отсутствует колонка конверсий" in md_text


def test_multiline_quoted_csv_and_xlsx_rph_skip(tmp_path: Path) -> None:
    report = tmp_path / "multiline.csv"
    report.write_text(
        'Кампания;Площадка;Расход;Конверсии\n'
        '"Кампания\nРСЯ 1";quoted-bad.ru;1000,00;0\n',
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_ml"
    assert audit_mod.main(["--input", str(report), "--out-dir", str(out_dir)]) == 0
    data = json.loads((out_dir / "rsya_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["total_placements"] == 1
    assert [e["placement"] for e in data["blocklist_top"]] == ["quoted-bad.ru"]

    xlsx_path = tmp_path / "rph_rsya.xlsx"
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Report" sheetId="1" r:id="rId1"/></sheets>'
        "</workbook>"
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )
    ss_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<si><t>rph-site.ru</t><rPh sb="0" eb="1"><t>PHONETIC</t></rPh></si>'
        "</sst>"
    )
    ws_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
        '<row r="1">'
        '<c r="A1" t="inlineStr"><is><t>Площадка</t></is></c>'
        '<c r="B1" t="inlineStr"><is><t>Расход</t></is></c>'
        '<c r="C1" t="inlineStr"><is><t>Конверсии</t></is></c>'
        "</row>"
        '<row r="2">'
        '<c r="A2" t="s"><v>0</v></c>'
        '<c r="B2"><v>1200</v></c>'
        '<c r="C2"><v>0</v></c>'
        "</row>"
        "</sheetData></worksheet>"
    )
    with zipfile.ZipFile(xlsx_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        zf.writestr("xl/worksheets/sheet1.xml", ws_xml)

    out_rph = tmp_path / "out_rph"
    assert audit_mod.main(["--input", str(xlsx_path), "--out-dir", str(out_rph)]) == 0
    d_rph = json.loads((out_rph / "rsya_audit.json").read_text(encoding="utf-8"))
    assert [e["placement"] for e in d_rph["blocklist_top"]] == ["rph-site.ru"]
