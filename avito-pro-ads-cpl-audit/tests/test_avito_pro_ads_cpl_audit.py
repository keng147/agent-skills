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
SCRIPT_PATH = PRODUCT_DIR / "scripts" / "audit_avito_cpl.py"
EXAMPLES_DIR = PRODUCT_DIR / "examples"


def _load_module():
    spec = importlib.util.spec_from_file_location("audit_avito_cpl", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["audit_avito_cpl"] = module
    spec.loader.exec_module(module)
    return module


MOD = _load_module()


def test_parse_ru_decimal_variants():
    assert MOD.parse_ru_decimal("1 234,56 ₽") == Decimal("1234.56")
    assert MOD.parse_ru_decimal("12\u00a0345,50 руб.") == Decimal("12345.50")
    assert MOD.parse_ru_decimal("1,500 ₽") == Decimal("1.500")
    assert MOD.parse_ru_decimal("1 500 ₽") == Decimal("1500")
    assert MOD.parse_ru_decimal("-") == Decimal("0")
    assert MOD.parse_ru_decimal("") == Decimal("0")
    assert MOD.parse_ru_decimal("1,200.50") == Decimal("1200.50")
    assert MOD.parse_ru_decimal("1,234,567") == Decimal("1234567")
    assert MOD.parse_ru_decimal("1,234") == Decimal("1.234")
    assert MOD.parse_ru_decimal("0,125") == Decimal("0.125")
    with pytest.raises(ValueError):
        MOD.parse_ru_decimal("abc")


def test_normalize_promo_variants():
    assert MOD.normalize_promo("") == "Без продвижения"
    assert MOD.normalize_promo("-") == "Без продвижения"
    assert MOD.normalize_promo("Без продвижения") == "Без продвижения"
    assert MOD.normalize_promo("До 2 раз больше просмотров (x2)") == "x2"
    assert MOD.normalize_promo("х5 на 7 дней") == "x5"
    assert MOD.normalize_promo("x10") == "x10"
    assert MOD.normalize_promo("XL-объявление") == "XL"
    assert MOD.normalize_promo("x5 + XL-объявление") == "x5 + XL"
    assert MOD.normalize_promo("XL и х5 на 7 дней") == "x5 + XL"


def test_full_example_audit_and_outputs(tmp_path: Path):
    out_dir = tmp_path / "out"
    code = MOD.main(
        [
            "--input",
            str(EXAMPLES_DIR / "avito_pro_stats.csv"),
            "--calls-csv",
            str(EXAMPLES_DIR / "ats_calls_by_city.csv"),
            "--target-cpl",
            "600",
            "--min-spend-no-contacts",
            "1000",
            "--out-dir",
            str(out_dir),
        ]
    )
    assert code == 0
    json_path = out_dir / "avito_cpl_audit.json"
    md_path = out_dir / "avito_cpl_audit.md"
    csv_path = out_dir / "avito_cpl_audit.csv"
    assert json_path.exists()
    assert md_path.exists()
    assert csv_path.exists()

    data = json.loads(json_path.read_text(encoding="utf-8"))
    summary = data["summary"]
    assert summary["total_ads"] == 10
    assert summary["total_spend"] == "36440.50"
    assert summary["waste_spend"] == "4100.50"
    assert summary["total_contacts"] == 107
    assert summary["avg_cpl"] == "340.57"

    # All 5 rules must trigger on the sample dataset
    for rule_id in ("AVCPL001", "AVCPL002", "AVCPL003", "AVCPL004", "AVCPL005"):
        assert summary["by_rule"][rule_id] >= 1, f"Expected {rule_id} to trigger"

    # Three-axis summaries present
    assert len(data["by_ad"]) == 10
    assert len(data["by_city_category"]) == 4
    assert len(data["by_promo"]) == 5

    # No promotional URLs/internal slugs & zero em-dash check
    md_text = md_path.read_text(encoding="utf-8")
    assert "b24-growth-suite" not in md_text
    assert "keng147.github.io" not in md_text
    assert "\u2014" not in md_text


def test_rule_avcpl001_budget_drain(tmp_path: Path):
    src = tmp_path / "ads.csv"
    src.write_text(
        "ID;Название;Категория;Город;Показы;Просмотры;Контакты;Избранное;Списания;Продвижение\n"
        "101;Тест 1;Услуги;Москва;1000;50;0;2;1500,00 ₽;x5\n"
        "102;Тест 2;Услуги;Москва;1000;50;0;2;999,99 ₽;x2\n",
        encoding="utf-8",
    )
    ads, _ = MOD.load_avito_ads(src)
    res = MOD.run_audit(ads, min_spend_no_contacts=Decimal("1000"))
    av001 = [f for f in res["findings"] if f["rule_id"] == "AVCPL001"]
    assert len(av001) == 1
    assert av001[0]["entity"] == "101"
    assert av001[0]["severity"] == "critical"


def test_rule_avcpl002_auto_category_2x_threshold(tmp_path: Path):
    src = tmp_path / "ads.csv"
    src.write_text(
        "ID,Название,Категория,Город,Показы,Просмотры,Контакты,Избранное,Расходы всего,Услуга продвижения\n"
        "1,Cheap A,Услуги,Москва,1000,100,20,5,2000,Без продвижения\n"
        "2,Cheap B,Услуги,Москва,1000,100,20,5,2000,Без продвижения\n"
        "3,Expensive C,Услуги,Москва,1000,100,2,5,2000,Без продвижения\n",
        encoding="utf-8",
    )
    # Category total: spend=6000, contacts=42 -> avg_cpl=142.86, 2x=285.72. Ad 3 CPL=1000.00 > 285.72
    ads, _ = MOD.load_avito_ads(src)
    res = MOD.run_audit(ads, target_cpl=None)
    av002 = [f for f in res["findings"] if f["rule_id"] == "AVCPL002"]
    assert len(av002) == 1
    assert av002[0]["entity"] == "3"
    assert av002[0]["metrics"]["mode"] == "category_2x"


def test_rule_avcpl003_unprofitable_vs_profitable_boost(tmp_path: Path):
    src = tmp_path / "ads.csv"
    src.write_text(
        "ID;Название;Категория;Город;Показы;Просмотры;Контакты;Избранное;Расходы всего;Услуга продвижения\n"
        "1;База;Ремонт;Москва;1000;100;10;5;3000;Без продвижения\n"
        "2;Хороший XL;Ремонт;Москва;2000;200;20;10;4000;XL\n"
        "3;Плохой x10;Ремонт;Москва;3000;250;5;10;3500;x10\n",
        encoding="utf-8",
    )
    # Base CPL=300, XL CPL=200 (good), x10 CPL=700 (bad)
    ads, _ = MOD.load_avito_ads(src)
    res = MOD.run_audit(ads)
    av003 = [f for f in res["findings"] if f["rule_id"] == "AVCPL003"]
    assert len(av003) == 1
    assert av003[0]["entity"] == "3"
    assert av003[0]["metrics"]["base_cpl"] == "300.00"
    assert av003[0]["metrics"]["ad_cpl"] == "700.00"


def test_rule_avcpl004_window_shopping_trap(tmp_path: Path):
    src = tmp_path / "ads.csv"
    src.write_text(
        "ID;Название;Категория;Город;Показы;Просмотры;Контакты;Избранное;Расходы всего;Услуга продвижения\n"
        "1;Ловушка;Мебель;Казань;5000;300;1;15;500;Без продвижения\n"
        "2;Норма;Мебель;Казань;5000;300;3;15;500;Без продвижения\n",
        encoding="utf-8",
    )
    # Ad 1 CR = 1/300 = 0.33% < 0.5% -> triggers AVCPL004. Ad 2 CR = 1.00% -> ok.
    ads, _ = MOD.load_avito_ads(src)
    res = MOD.run_audit(ads)
    av004 = [f for f in res["findings"] if f["rule_id"] == "AVCPL004"]
    assert len(av004) == 1
    assert av004[0]["entity"] == "1"
    assert av004[0]["severity"] == "medium"


def test_rule_avcpl005_calls_gap_and_missed(tmp_path: Path):
    ads_path = tmp_path / "ads.csv"
    calls_path = tmp_path / "calls.csv"
    ads_path.write_text(
        "ID;Название;Категория;Город;Показы;Просмотры;Контакты;Избранное;Расходы всего;Услуга продвижения\n"
        "1;Объявл 1;Услуги;Москва;1000;100;20;5;4000;Без продвижения\n"
        "2;Объявл 2;Услуги;Казань;1000;100;10;5;2000;Без продвижения\n",
        encoding="utf-8",
    )
    calls_path.write_text(
        "Город;Звонки всего;Принятые;Пропущенные\n"
        "Москва;16;10;6\n"
        "Казань;10;9;1\n",
        encoding="utf-8",
    )
    ads, _ = MOD.load_avito_ads(ads_path)
    calls, _ = MOD.load_calls_csv(calls_path)
    res = MOD.run_audit(ads, calls=calls)
    av005 = [f for f in res["findings"] if f["rule_id"] == "AVCPL005"]
    assert len(av005) == 1
    assert av005[0]["entity"] == "Москва"
    assert av005[0]["metrics"]["missed_rate_pct"] == "37.50"
    assert av005[0]["metrics"]["contact_to_answered_gap_pct"] == "50.00"
    assert av005[0]["metrics"]["real_cpl_per_answered_call"] == "400.00"


def test_cp1251_and_tsv_autodetection(tmp_path: Path):
    tsv_path = tmp_path / "stats_cp1251.tsv"
    content = (
        "Номер объявления\tНазвание\tКатегория\tГород\tПоказы\tПросмотры\tКонтакты\tИзбранное\tРасходы всего\tУслуга продвижения\n"
        "555\tОкна ПВХ\tОкна\tСамара\t2 000\t120\t6\t4\t1 800,00\tБез продвижения\n"
    )
    tsv_path.write_bytes(content.encode("cp1251"))
    ads, fmt = MOD.load_avito_ads(tsv_path)
    assert fmt["encoding"] == "cp1251"
    assert fmt["format"] == "tsv"
    assert len(ads) == 1
    assert ads[0].city == "Самара"
    assert ads[0].spend == Decimal("1800.00")
    assert ads[0].cpl == Decimal("300.00")


def test_csv_formula_injection_protection(tmp_path: Path):
    src = tmp_path / "inject.csv"
    src.write_text(
        "ID;Название;Категория;Город;Показы;Просмотры;Контакты;Избранное;Расходы всего;Услуга продвижения\n"
        "=1+1;=HYPERLINK(\"http://evil.test\");+SUM(A1:A2);@cmd;100;50;5;1;500;Без продвижения\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    code = MOD.main(["--input", str(src), "--out-dir", str(out_dir)])
    assert code == 0
    with (out_dir / "avito_cpl_audit.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh, delimiter=";"))
    assert len(rows) == 1
    assert rows[0]["ad_id"].startswith("'")
    assert rows[0]["title"].startswith("'")
    assert rows[0]["category"].startswith("'")
    assert rows[0]["city"].startswith("'")


def test_cli_exit_codes_strict_and_errors(tmp_path: Path):
    # Exit 2 with --strict when critical/high findings exist
    out_strict = tmp_path / "out_strict"
    code_strict = MOD.main(
        [
            "--input",
            str(EXAMPLES_DIR / "avito_pro_stats.csv"),
            "--out-dir",
            str(out_strict),
            "--strict",
        ]
    )
    assert code_strict == 2

    # Exit 0 with --strict on clean dataset (only ok ads)
    clean_csv = tmp_path / "clean.csv"
    clean_csv.write_text(
        "ID;Название;Категория;Город;Показы;Просмотры;Контакты;Избранное;Расходы всего;Услуга продвижения\n"
        "1;Хорошее объявление;Услуги;Москва;1000;100;10;5;2000;Без продвижения\n",
        encoding="utf-8",
    )
    code_clean = MOD.main(
        [
            "--input",
            str(clean_csv),
            "--out-dir",
            str(tmp_path / "out_clean"),
            "--target-cpl",
            "500",
            "--strict",
        ]
    )
    assert code_clean == 0

    # Exit 1 on missing file
    code_missing = MOD.main(
        [
            "--input",
            str(tmp_path / "does_not_exist.csv"),
            "--out-dir",
            str(tmp_path / "out_err"),
        ]
    )
    assert code_missing == 1

    # Exit 0 on --help and 1 on invalid CLI args
    assert MOD.main(["--help"]) == 0
    assert MOD.main(["--unknown-flag"]) == 1


def _build_minimal_xlsx(path: Path, sheets: list[tuple[str, list[list[str]]]]) -> None:
    """Create a minimal valid .xlsx archive using pure stdlib zipfile."""
    sheet_entries = []
    rels_entries = []
    for idx, (name, _) in enumerate(sheets, start=1):
        sheet_entries.append(
            f'<sheet name="{name}" sheetId="{idx}" r:id="rId{idx}"/>'
        )
        rels_entries.append(
            f'<Relationship Id="rId{idx}" '
            f'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            f'Target="worksheets/sheet{idx}.xml"/>'
        )

    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f'<sheets>{"".join(sheet_entries)}</sheets>'
        "</workbook>"
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        f'{"".join(rels_entries)}'
        "</Relationships>"
    )

    def _col_letter(n: int) -> str:
        res = ""
        n += 1
        while n:
            n, rem = divmod(n - 1, 26)
            res = chr(65 + rem) + res
        return res

    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        for idx, (_, rows) in enumerate(sheets, start=1):
            row_xmls = []
            for r_i, row in enumerate(rows, start=1):
                cell_xmls = []
                for c_i, val in enumerate(row):
                    ref = f"{_col_letter(c_i)}{r_i}"
                    esc = (
                        str(val)
                        .replace("&", "&amp;")
                        .replace("<", "&lt;")
                        .replace(">", "&gt;")
                    )
                    cell_xmls.append(f'<c r="{ref}" t="inlineStr"><is><t>{esc}</t></is></c>')
                row_xmls.append(f'<row r="{r_i}">{"".join(cell_xmls)}</row>')
            ws_xml = (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                f'<sheetData>{"".join(row_xmls)}</sheetData>'
                "</worksheet>"
            )
            zf.writestr(f"xl/worksheets/sheet{idx}.xml", ws_xml)


def test_pure_stdlib_xlsx_multi_sheet_preamble_and_totals(tmp_path: Path):
    xlsx_path = tmp_path / "avito_export.xlsx"
    _build_minimal_xlsx(
        xlsx_path,
        [
            ("Справка", [["Отчет Авито Pro"], ["Период: 01.03 - 31.03"]]),
            (
                "Объявления",
                [
                    ["Выгрузка статистики Авито Pro"],
                    ["Сформировано автоматически"],
                    [
                        "Номер объявления",
                        "Название",
                        "Категория",
                        "Город",
                        "Просмотры, шт.",
                        "Контакты, шт.",
                        "Расходы на размещение, ₽",
                        "Расходы на продвижение (руб)",
                        "Услуга продвижения",
                    ],
                    ["9001", "Ремонт крыши", "Строительство", "г. Москва", "200", "10", "500,00", "1 500,00", "x5 + XL"],
                    ["Итого", "", "", "", "200", "10", "500,00", "1 500,00", ""],
                ],
            ),
        ],
    )
    ads, fmt = MOD.load_avito_ads(xlsx_path)
    assert fmt["format"] == "xlsx"
    assert fmt["sheet"] == "Объявления"
    assert len(ads) == 1
    assert ads[0].ad_id == "9001"
    assert ads[0].spend == Decimal("2000.00")
    assert ads[0].promo == "x5 + XL"
    assert ads[0].cpl == Decimal("200.00")


def test_daily_rows_aggregated_by_ad_id(tmp_path: Path):
    src = tmp_path / "daily.csv"
    src.write_text(
        "Дата;Номер объявления;Название;Категория;Город;Показы;Просмотры;Контакты;Избранное;Расходы всего;Услуга продвижения\n"
        "2026-03-01;777;Окна;Ремонт;Москва;500;40;0;2;600;x5\n"
        "2026-03-02;777;Окна;Ремонт;Москва;500;60;0;3;600;x5\n"
        "2026-03-01;888;Двери;Ремонт;Москва;500;50;0;1;800;x2\n"
        "2026-03-02;888;Двери;Ремонт;Москва;500;50;2;1;800;Без продвижения\n",
        encoding="utf-8",
    )
    ads, _ = MOD.load_avito_ads(src)
    assert len(ads) == 2
    by_id = {a.ad_id: a for a in ads}
    assert by_id["777"].spend == Decimal("1200.00")
    assert by_id["777"].contacts == 0
    assert by_id["888"].spend == Decimal("1600.00")
    assert by_id["888"].contacts == 2
    assert by_id["888"].promo == "x2"

    res = MOD.run_audit(ads, min_spend_no_contacts=Decimal("1000"))
    av001 = [f for f in res["findings"] if f["rule_id"] == "AVCPL001"]
    assert len(av001) == 1
    assert av001[0]["entity"] == "777"


def test_city_normalization_and_no_forced_total_on_unmatched_single_city(tmp_path: Path):
    ads_path = tmp_path / "ads.csv"
    calls_path = tmp_path / "calls.csv"
    ads_path.write_text(
        "ID;Название;Категория;Город;Просмотры;Контакты;Расходы всего\n"
        "1;A;Услуги;г. Москва;100;10;2000\n"
        "2;B;Услуги;город Казань;100;10;2000\n",
        encoding="utf-8",
    )
    # 1-row regional calls CSV for an unmatched city must NOT be forced onto total
    calls_path.write_text(
        "Город;Звонки всего;Принятые;Пропущенные\n"
        "Краснодар;10;9;1\n",
        encoding="utf-8",
    )
    ads, _ = MOD.load_avito_ads(ads_path)
    calls, _ = MOD.load_calls_csv(calls_path)
    res = MOD.run_audit(ads, calls=calls)
    assert res["calls_reconciliation"][0]["match_scope"] == "unmatched"
    assert res["calls_reconciliation"][0]["avito_contacts"] == 0

    # Matching with 'г.' / 'город ' stripped
    calls_match = tmp_path / "calls_match.csv"
    calls_match.write_text(
        "Город;Звонки всего;Принятые;Пропущенные\n"
        "Москва;10;5;5\n",
        encoding="utf-8",
    )
    calls2, _ = MOD.load_calls_csv(calls_match)
    res2 = MOD.run_audit(ads, calls=calls2)
    assert res2["calls_reconciliation"][0]["match_scope"] == "city"
    assert res2["calls_reconciliation"][0]["avito_contacts"] == 10
    av005 = [f for f in res2["findings"] if f["rule_id"] == "AVCPL005"]
    assert len(av005) == 1
    assert "включает звонки и чаты Авито" in av005[0]["message"]


def test_avcpl005_uses_phone_contacts_column_when_present(tmp_path: Path):
    ads_path = tmp_path / "ads_phone.csv"
    calls_path = tmp_path / "calls.csv"
    ads_path.write_text(
        "ID;Название;Категория;Город;Просмотры;Контакты;Запросы номера телефона;Написали в чат;Расходы всего\n"
        "1;A;Услуги;Москва;200;50;10;40;5000\n",
        encoding="utf-8",
    )
    calls_path.write_text(
        "Город;Звонки всего;Принятые;Пропущенные\n"
        "Москва;10;9;1\n",
        encoding="utf-8",
    )
    ads, _ = MOD.load_avito_ads(ads_path)
    calls, _ = MOD.load_calls_csv(calls_path)
    res = MOD.run_audit(ads, calls=calls)
    rec = res["calls_reconciliation"][0]
    assert rec["comparison_basis"] == "phone_contacts"
    assert rec["avito_phone_contacts"] == 10
    assert rec["contact_to_answered_gap_pct"] == "10.00"
    assert [f for f in res["findings"] if f["rule_id"] == "AVCPL005"] == []


def test_avcpl005_markdown_shows_total_and_phone_contacts(tmp_path: Path):
    ads_path = tmp_path / "ads_phone_md.csv"
    calls_path = tmp_path / "calls_md.csv"
    ads_path.write_text(
        "ID;Название;Категория;Город;Просмотры;Контакты;Запросы номера телефона;Расходы всего\n"
        "1;A;Услуги;Москва;200;12;2;2000\n",
        encoding="utf-8",
    )
    calls_path.write_text(
        "Город;Звонки всего;Принятые;Пропущенные\n"
        "Москва;2;1;1\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_md"
    rc = MOD.main(["--input", str(ads_path), "--calls-csv", str(calls_path), "--out-dir", str(out_dir)])
    assert rc == 0
    md_text = (out_dir / "avito_cpl_audit.md").read_text(encoding="utf-8")
    assert "| Москва | 12 (тел: 2) |" in md_text
    assert "C:\\Users" not in md_text

    report = json.loads((out_dir / "avito_cpl_audit.json").read_text(encoding="utf-8"))
    assert report["meta"]["input_format"]["encoding"] == "utf-8"
    assert "C:\\Users" not in report["meta"]["input_file"]


def test_avcpl003_and_by_city_category_normalize_city(tmp_path: Path):
    src = tmp_path / "cities.csv"
    src.write_text(
        "ID;Название;Категория;Город;Просмотры;Контакты;Расходы всего;Услуга продвижения\n"
        "1;База;Ремонт;г. Москва;100;10;3000;Без продвижения\n"
        "2;Буст;Ремонт;  москва ;200;5;3500;x10\n",
        encoding="utf-8",
    )
    ads, _ = MOD.load_avito_ads(src)
    res = MOD.run_audit(ads)
    assert len(res["by_city_category"]) == 1
    assert res["by_city_category"][0]["ads_count"] == 2
    av003 = [f for f in res["findings"] if f["rule_id"] == "AVCPL003"]
    assert len(av003) == 1
    assert av003[0]["entity"] == "2"


def test_xlsx_skips_rph_phonetic_subtrees(tmp_path: Path):
    xlsx_path = tmp_path / "rph.xlsx"
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Stats" sheetId="1" r:id="rId1"/></sheets>'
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
    shared_strings_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<si><t>Москва</t><rPh sb="0" eb="1"><t>FURIGANA</t></rPh></si>'
        "</sst>"
    )
    ws_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
        '<row r="1">'
        '<c r="A1" t="inlineStr"><is><t>ID</t></is></c>'
        '<c r="B1" t="inlineStr"><is><t>Город</t></is></c>'
        '<c r="C1" t="inlineStr"><is><t>Просмотры</t></is></c>'
        '<c r="D1" t="inlineStr"><is><t>Контакты</t></is></c>'
        '<c r="E1" t="inlineStr"><is><t>Расходы всего</t></is></c>'
        "</row>"
        '<row r="2">'
        '<c r="A2" t="inlineStr"><is><t>42</t><rPh sb="0" eb="1"><t>RUBY</t></rPh></is></c>'
        '<c r="B2" t="s"><v>0</v></c>'
        '<c r="C2"><v>100</v></c>'
        '<c r="D2"><v>5</v></c>'
        '<c r="E2"><v>1000</v></c>'
        "</row>"
        "</sheetData></worksheet>"
    )
    with zipfile.ZipFile(xlsx_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/sharedStrings.xml", shared_strings_xml)
        zf.writestr("xl/worksheets/sheet1.xml", ws_xml)

    ads, _ = MOD.load_avito_ads(xlsx_path)
    assert ads[0].ad_id == "42"
    assert ads[0].city == "Москва"
