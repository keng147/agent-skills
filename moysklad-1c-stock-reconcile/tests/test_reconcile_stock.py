"""Pytest suite for moysklad-1c-stock-reconcile."""
from __future__ import annotations

import csv
import json
import sys
import zipfile
from decimal import Decimal
from pathlib import Path
from xml.sax.saxutils import escape

import pytest

SKILL_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = SKILL_DIR.parents[1]
SCRIPTS_DIR = SKILL_DIR / "scripts"
PUBLISHING_DIR = REPO_ROOT / "publishing"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
if str(PUBLISHING_DIR) not in sys.path:
    sys.path.insert(0, str(PUBLISHING_DIR))

try:
    import publish_gitverse  # noqa: E402
except ImportError:
    publish_gitverse = None  # type: ignore[assignment]
import reconcile_stock as rs  # noqa: E402


def _col_name(idx: int) -> str:
    name = ""
    n = idx + 1
    while n > 0:
        n, rem = divmod(n - 1, 26)
        name = chr(ord("A") + rem) + name
    return name


def _write_minimal_xlsx(path: Path, rows: list[list[str | int | float]]) -> None:
    """Create a valid .xlsx workbook using Python stdlib zipfile + XML only."""
    shared_strings: list[str] = []
    ss_index: dict[str, int] = {}

    def get_ss_idx(text: str) -> int:
        if text not in ss_index:
            ss_index[text] = len(shared_strings)
            shared_strings.append(text)
        return ss_index[text]

    sheet_rows_xml: list[str] = []
    for r_idx, row in enumerate(rows, start=1):
        cells_xml: list[str] = []
        for c_idx, val in enumerate(row):
            if val == "" or val is None:
                continue
            ref = f"{_col_name(c_idx)}{r_idx}"
            if isinstance(val, (int, float)):
                cells_xml.append(f'<c r="{ref}"><v>{val}</v></c>')
            else:
                idx = get_ss_idx(str(val))
                cells_xml.append(f'<c r="{ref}" t="s"><v>{idx}</v></c>')
        sheet_rows_xml.append(f'<row r="{r_idx}">{"".join(cells_xml)}</row>')

    ss_items = "".join(f"<si><t>{escape(s)}</t></si>" for s in shared_strings)
    shared_strings_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        f'count="{len(shared_strings)}" uniqueCount="{len(shared_strings)}">{ss_items}</sst>'
    )
    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(sheet_rows_xml)}</sheetData></worksheet>'
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Stock" sheetId="1" r:id="rId1"/></sheets></workbook>'
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="worksheets/sheet1.xml"/></Relationships>'
    )
    content_types_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        '<Override PartName="/xl/sharedStrings.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>'
        "</Types>"
    )

    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types_xml)
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/sharedStrings.xml", shared_strings_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)


def test_stk001_negative_qty_and_negative_valuation(tmp_path: Path) -> None:
    ms = tmp_path / "ms.csv"
    onec = tmp_path / "onec.csv"
    ms.write_text(
        "Артикул;Наименование;Остаток;Сумма\n"
        "SKU-NEG-QTY;Товар с минусом;-4; -400,00\n"
        "SKU-NEG-VAL;Товар с битой партией;10;5 000,00\n",
        encoding="utf-8",
    )
    onec.write_text(
        "Артикул;Номенклатура;Количество;Сумма\n"
        "SKU-NEG-QTY;Товар с минусом;2;200,00\n"
        "SKU-NEG-VAL;Товар с битой партией;10;-850,00\n",
        encoding="utf-8",
    )
    report = rs.reconcile_stocks(ms, onec)
    stk001 = [f for f in report["findings"] if f["rule_id"] == "STK001"]
    assert len(stk001) == 2
    assert all(f["severity"] == "critical" for f in stk001)
    issue_types = {f["extra"]["issue_type"] for f in stk001}
    assert issue_types == {"negative_qty", "negative_valuation"}


def test_stk002_qty_and_rub_discrepancy_with_tolerances(tmp_path: Path) -> None:
    ms = tmp_path / "ms.csv"
    onec = tmp_path / "onec.csv"
    ms.write_text(
        "Артикул;Наименование;Остаток;Сумма\n"
        "A-1;Товар 1;10;1000,50\n"
        "A-2;Товар 2;15;3000,00\n",
        encoding="utf-8",
    )
    onec.write_text(
        "Артикул;Номенклатура;Количество;Сумма\n"
        "A-1;Товар 1;10;1000,00\n"
        "A-2;Товар 2;12;2400,00\n",
        encoding="utf-8",
    )
    report = rs.reconcile_stocks(ms, onec, tolerance_qty=Decimal("0"), tolerance_rub=Decimal("1.00"))
    stk002 = [f for f in report["findings"] if f["rule_id"] == "STK002"]
    assert len(stk002) == 1
    assert stk002[0]["sku"] == "A-2"
    assert stk002[0]["delta_qty"] == "3"
    assert stk002[0]["delta_rub"] == "600.00"


def test_stk003_pairwise_cross_sku_swap(tmp_path: Path) -> None:
    ms = tmp_path / "ms.csv"
    onec = tmp_path / "onec.csv"
    ms.write_text(
        "Артикул;Наименование;Остаток;Сумма\n"
        "JACKET-NVY-S;Куртка зимняя синяя S;7;21 000,00\n"
        "JACKET-NVY-M;Куртка зимняя синяя M;13;39 000,00\n",
        encoding="utf-8",
    )
    onec.write_text(
        "Артикул;Номенклатура;Количество;Сумма\n"
        "JACKET-NVY-S;Куртка зимняя синяя S;10;30 000,00\n"
        "JACKET-NVY-M;Куртка зимняя синяя M;10;30 000,00\n",
        encoding="utf-8",
    )
    report = rs.reconcile_stocks(ms, onec)
    stk003 = [f for f in report["findings"] if f["rule_id"] == "STK003"]
    assert len(stk003) == 1
    assert stk003[0]["severity"] == "high"
    assert report["summary"]["swap_pairs_count"] == 1
    assert report["swap_pairs"][0]["swap_qty"] == "3"
    assert report["swap_pairs"][0]["shortage_sku"] == "JACKET-NVY-S"
    assert report["swap_pairs"][0]["surplus_sku"] == "JACKET-NVY-M"


def test_stk003_swap_by_price_band_within_15_percent(tmp_path: Path) -> None:
    ms = tmp_path / "ms.csv"
    onec = tmp_path / "onec.csv"
    ms.write_text(
        "Артикул;Наименование;Остаток;Сумма\n"
        "X-100;Кофе Арабика;8;8 000,00\n"
        "Y-200;Кофе Робуста;12;13 200,00\n",
        encoding="utf-8",
    )
    onec.write_text(
        "Артикул;Номенклатура;Количество;Сумма\n"
        "X-100;Кофе Арабика;10;10 000,00\n"
        "Y-200;Кофе Робуста;10;11 000,00\n",
        encoding="utf-8",
    )
    report = rs.reconcile_stocks(ms, onec)
    stk003 = [f for f in report["findings"] if f["rule_id"] == "STK003"]
    assert len(stk003) == 1
    assert report["swap_pairs"][0]["swap_qty"] == "2"


def test_stk004_pack_multiplier_mismatch(tmp_path: Path) -> None:
    ms = tmp_path / "ms.csv"
    onec = tmp_path / "onec.csv"
    ms.write_text(
        "Артикул;Наименование;Ед. изм.;Остаток;Сумма\n"
        "BOX-GLOVE-M;Перчатки нитриловые M;шт;240;4 800,00\n",
        encoding="utf-8",
    )
    onec.write_text(
        "Артикул;Номенклатура;Ед. изм.;Количество;Сумма\n"
        "BOX-GLOVE-M;Перчатки нитриловые M;уп;12;4 850,00\n",
        encoding="utf-8",
    )
    report = rs.reconcile_stocks(ms, onec)
    stk004 = [f for f in report["findings"] if f["rule_id"] == "STK004"]
    assert len(stk004) == 1
    assert stk004[0]["extra"]["multiplier"] == 20
    assert not any(f["rule_id"] == "STK002" for f in report["findings"])


def test_stk005_orphans_and_catalog_duplicates(tmp_path: Path) -> None:
    ms = tmp_path / "ms.csv"
    onec = tmp_path / "onec.csv"
    ms.write_text(
        "Артикул;Штрихкод;Наименование;Остаток;Сумма\n"
        "DUP-01;4600000000011;Позиция дубль A;5;500,00\n"
        "DUP-01;4600000000022;Позиция дубль B;0;0,00\n"
        "ONLY-MS;4600000000033;Только в МойСклад;3;900,00\n"
        "ZERO-ORPHAN;4600000000044;Нулевой сирота;0;0,00\n",
        encoding="utf-8",
    )
    onec.write_text(
        "Артикул;Штрихкод;Номенклатура;Количество;Сумма\n"
        "DUP-01;4600000000011;Позиция дубль A;5;500,00\n"
        "ONLY-1C;4600000000055;Только в 1С;2;400,00\n",
        encoding="utf-8",
    )
    report = rs.reconcile_stocks(ms, onec)
    stk005 = [f for f in report["findings"] if f["rule_id"] == "STK005"]
    # Expected: 1 duplicate_sku in MS + 1 orphan ONLY-MS + 1 orphan ONLY-1C (ZERO-ORPHAN ignored)
    assert len(stk005) == 3
    titles = " | ".join(f["title"] for f in stk005)
    assert "DUP-01" in titles
    assert "ONLY-MS" in titles
    assert "ONLY-1C" in titles
    assert "ZERO-ORPHAN" not in titles


def test_1c_preamble_detection_and_itogo_skipping(tmp_path: Path) -> None:
    ms = tmp_path / "ms.csv"
    onec = tmp_path / "onec_osv.csv"
    ms.write_text(
        "Артикул;Наименование;Остаток;Сумма\n"
        "ITEM-1;Товар Альфа;10;1 500,00\n",
        encoding="utf-8",
    )
    onec.write_text(
        "ООО Ромашка;;;\n"
        "Оборотно-сальдовая ведомость по счету 41;;;\n"
        "Период: 01.12.2026 - 31.12.2026;;;\n"
        "Склад: Главный;;;\n"
        ";;;\n"
        "Артикул;Номенклатура;Сальдо на конец;\n"
        ";;Количество;Сумма\n"
        "ITEM-1;Товар Альфа;10;1 500,00\n"
        "Итого;;10;1 500,00\n"
        "Всего по организации;;10;1 500,00\n",
        encoding="utf-8",
    )
    report = rs.reconcile_stocks(ms, onec)
    assert report["summary"]["onec_sku_count"] == 1
    assert report["summary"]["exact_match_count"] == 1
    assert report["meta"]["onec"]["summary_rows_skipped"] == 2
    assert report["findings"] == []


def test_matching_waterfall_priority(tmp_path: Path) -> None:
    ms = tmp_path / "ms.csv"
    onec = tmp_path / "onec.csv"
    ms.write_text(
        "Внешний код;Артикул;Штрихкод;Наименование;Остаток;Сумма\n"
        "EXT-1;SKU-X;4601111111111;Название 1;5;500\n"
        ";SKU-NORM-2;;Название 2;4;400\n"
        ";;4602222222222;Название 3;3;300\n"
        ";;;Ёжик мягкий плюшевый;2;200\n",
        encoding="utf-8",
    )
    onec.write_text(
        "Внешний код;Артикул;Штрихкод;Номенклатура;Количество;Сумма\n"
        "EXT-1;DIFFERENT-SKU;;Другое имя;5;500\n"
        ";sku norm 2;;Другое имя 2;4;400\n"
        ";;4602222222222;Другое имя 3;3;300\n"
        ";;;ежик   мягкий, плюшевый!;2;200\n",
        encoding="utf-8",
    )
    report = rs.reconcile_stocks(ms, onec)
    assert report["summary"]["exact_match_count"] == 4
    assert report["summary"]["match_methods"] == {
        "external_code": 1,
        "sku": 1,
        "barcode": 1,
        "name": 1,
    }


def test_stdlib_xlsx_and_cp1251_with_decimal_math(tmp_path: Path) -> None:
    ms_xlsx = tmp_path / "ms.xlsx"
    onec_cp1251 = tmp_path / "onec_1251.csv"

    _write_minimal_xlsx(
        ms_xlsx,
        [
            ["Отчет по остаткам МойСклад"],
            ["Артикул", "Наименование", "Остаток", "Сумма"],
            ["DEC-01", "Ткань хлопок", "1,100", "1 234,30"],
            ["DEC-02", "Фурнитура", 10, 300.10],
            ["Итого", "", 11.1, 1534.40],
        ],
    )
    onec_cp1251.write_bytes(
        (
            "Артикул;Номенклатура;Количество;Сумма\n"
            "DEC-01;Ткань хлопок;1,100;1\u00a0234,30\n"
            "DEC-02;Фурнитура;10;300,10\n"
            "Всего;;11,1;1 534,40\n"
        ).encode("cp1251")
    )
    report = rs.reconcile_stocks(ms_xlsx, onec_cp1251)
    assert report["meta"]["moysklad"]["format"] == "xlsx"
    assert "cp1251" in report["meta"]["onec"]["format"]
    assert report["summary"]["exact_match_count"] == 2
    assert report["summary"]["total_sum_ms_rub"] == "1534.40"
    assert report["summary"]["total_sum_1c_rub"] == "1534.40"
    assert report["summary"]["total_sum_delta_rub"] == "0.00"
    assert report["findings"] == []


def test_cli_clean_pass_exit_0_with_strict(tmp_path: Path) -> None:
    ms = tmp_path / "ms.csv"
    onec = tmp_path / "onec.csv"
    out_dir = tmp_path / "out"
    ms.write_text("Артикул;Наименование;Остаток;Сумма\nOK-1;Товар;5;500,00\n", encoding="utf-8")
    onec.write_text("Артикул;Номенклатура;Количество;Сумма\nOK-1;Товар;5;500,00\n", encoding="utf-8")

    code = rs.main(["--moysklad", str(ms), "--onec", str(onec), "--out-dir", str(out_dir), "--strict"])
    assert code == 0
    assert (out_dir / "stock_reconcile_audit.json").exists()
    assert (out_dir / "stock_reconcile_audit.md").exists()
    assert (out_dir / "stock_reconcile_audit.csv").exists()


def test_cli_strict_exit_2_on_high_and_critical(tmp_path: Path) -> None:
    ms = tmp_path / "ms.csv"
    onec = tmp_path / "onec.csv"
    out_dir = tmp_path / "out"
    ms.write_text("Артикул;Наименование;Остаток;Сумма\nBAD-1;Товар;10;1000\n", encoding="utf-8")
    onec.write_text("Артикул;Номенклатура;Количество;Сумма\nBAD-1;Товар;8;800\n", encoding="utf-8")

    code_strict = rs.main(["--moysklad", str(ms), "--onec", str(onec), "--out-dir", str(out_dir), "--strict"])
    assert code_strict == 2
    code_normal = rs.main(["--moysklad", str(ms), "--onec", str(onec), "--out-dir", str(out_dir)])
    assert code_normal == 0


def test_cli_invalid_inputs_exit_1(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.csv"
    valid = tmp_path / "valid.csv"
    valid.write_text("Артикул;Наименование;Остаток;Сумма\nOK-1;Товар;1;100\n", encoding="utf-8")
    assert rs.main(["--moysklad", str(missing), "--onec", str(valid), "--out-dir", str(tmp_path / "o1")]) == 1

    bad_headers = tmp_path / "bad.csv"
    bad_headers.write_text("Foo;Bar;Baz\n1;2;3\n", encoding="utf-8")
    assert rs.main(["--moysklad", str(bad_headers), "--onec", str(valid), "--out-dir", str(tmp_path / "o2")]) == 1

    assert rs.main(["--moysklad", str(valid), "--onec", str(valid), "--tolerance-rub", "-5"]) == 1


def test_csv_formula_injection_protection(tmp_path: Path) -> None:
    ms = tmp_path / "ms.csv"
    onec = tmp_path / "onec.csv"
    out_dir = tmp_path / "out"
    ms.write_text(
        "Артикул;Наименование;Остаток;Сумма\n"
        "=CMD|' /C calc'!A0;+HYPERLINK(\"http://evil.example\",\"click\");5;500,00\n"
        "@SUM(A1:A2);-1+1;10;1000,00\n",
        encoding="utf-8",
    )
    onec.write_text(
        "Артикул;Номенклатура;Количество;Сумма\n"
        "=CMD|' /C calc'!A0;+HYPERLINK(\"http://evil.example\",\"click\");8;800,00\n"
        "@SUM(A1:A2);-1+1;10;1000,00\n",
        encoding="utf-8",
    )
    code = rs.main(["--moysklad", str(ms), "--onec", str(onec), "--out-dir", str(out_dir)])
    assert code == 0

    with (out_dir / "stock_reconcile_audit.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh, delimiter=";"))
    assert len(rows) == 2
    assert rows[0]["sku"].startswith("'=CMD")
    assert rows[0]["name"].startswith("'+HYPERLINK")
    assert rows[0]["delta_qty"] == "-3"
    assert rows[1]["sku"].startswith("'@SUM")
    assert rows[1]["name"].startswith("'-1+1")


def test_bundled_examples_end_to_end(tmp_path: Path) -> None:
    examples = SKILL_DIR / "examples"
    out_dir = tmp_path / "sample_check"
    code = rs.main(
        [
            "--moysklad",
            str(examples / "moysklad_stock.csv"),
            "--onec",
            str(examples / "onec_osv41_stock.csv"),
            "--out-dir",
            str(out_dir),
            "--strict",
        ]
    )
    assert code == 2
    data = json.loads((out_dir / "stock_reconcile_audit.json").read_text(encoding="utf-8"))
    rules_found = set(data["summary"]["findings_by_rule"].keys())
    assert rules_found == {"STK001", "STK002", "STK003", "STK004", "STK005"}


def test_publish_gitverse_render_manifests() -> None:
    if publish_gitverse is None:
        pytest.skip("publishing/ not present in standalone public export")
    templates_dir = PUBLISHING_DIR / "moysklad-1c-stock-reconcile"
    rendered = publish_gitverse.render_manifests(
        templates_dir,
        "Nvd147",
        skill_slug="moysklad-1c-stock-reconcile",
    )
    assert set(rendered.keys()) == {"ru", "en"}
    for locale in ("ru", "en"):
        manifest = rendered[locale]
        assert manifest["name"] == "moysklad-1c-stock-reconcile"
        assert manifest["category"] == "Productivity"
        assert manifest["author"] == "Nvd147"
        assert "Nvd147/agent-skills/moysklad-1c-stock-reconcile" in manifest["skill_link"]
        rendered_file = templates_dir / "rendered" / locale / "moysklad-1c-stock-reconcile.json"
        assert rendered_file.exists()
        assert json.loads(rendered_file.read_text(encoding="utf-8")) == manifest


def test_1c_osv41_merged_headers_bind_ending_balance_not_opening_or_turnover(tmp_path: Path) -> None:
    ms = tmp_path / "ms.csv"
    onec = tmp_path / "onec_osv.csv"
    ms.write_text(
        "Артикул;Наименование;Остаток;Сумма\n"
        "CUP-1;Кружка белая;50;7 500,00\n",
        encoding="utf-8",
    )
    onec.write_text(
        "ООО Ромашка;;;;;;;;\n"
        "Оборотно-сальдовая ведомость по счету 41;;;;;;;;\n"
        "Артикул;Номенклатура;Сальдо на начало;;Обороты;;Сальдо на конец;\n"
        ";;Количество;Сумма;Приход;Расход;Количество;Сумма\n"
        "CUP-1;Кружка белая;10;1 500,00;60;20;50;7 500,00\n"
        "Итого;;10;1 500,00;60;20;50;7 500,00\n",
        encoding="utf-8",
    )
    report = rs.reconcile_stocks(ms, onec)
    assert report["summary"]["exact_match_count"] == 1
    assert report["summary"]["total_qty_1c"] == "50"
    assert report["summary"]["total_sum_1c_rub"] == "7500.00"
    assert report["findings"] == []


def test_1c_osv41_subkonto_stacked_bu_kol_and_skip_group_rows(tmp_path: Path) -> None:
    ms = tmp_path / "ms.csv"
    onec = tmp_path / "onec_stacked.csv"
    ms.write_text(
        "Наименование;Остаток;Сумма\n"
        "Кружка белая 300 мл;50;7 500,00\n"
        "Кабель USB-C 1м;2;300,00\n",
        encoding="utf-8",
    )
    onec.write_text(
        "ООО Торговый Дом;;;;;;;\n"
        "Субконто;Показатели;Сальдо на начало;;Обороты за период;;Сальдо на конец;\n"
        ";;Дебет;Кредит;Дебет;Кредит;Дебет;Кредит\n"
        "41.01;БУ;5 000,00;;2 800,00;;7 800,00;\n"
        ";Кол.;30;;22;;52;\n"
        "Основной склад;БУ;5 000,00;;2 800,00;;7 800,00;\n"
        ";Кол.;30;;22;;52;\n"
        "Посуда и аксессуары;БУ;5 000,00;;2 800,00;;7 800,00;\n"
        ";Кол.;30;;22;;52;\n"
        "  Кружка белая 300 мл;БУ;4 700,00;;2 800,00;;7 500,00;\n"
        ";Кол.;28;;22;;50;\n"
        "  Кабель USB-C 1м;БУ;300,00;;;;300,00;\n"
        ";Кол.;2;;;;2;\n"
        "Итого;БУ;5 000,00;;2 800,00;;7 800,00;\n"
        ";Кол.;30;;22;;52;\n",
        encoding="utf-8",
    )
    report = rs.reconcile_stocks(ms, onec)
    assert report["summary"]["onec_sku_count"] == 2
    assert report["summary"]["exact_match_count"] == 2
    assert report["summary"]["total_qty_1c"] == "52"
    assert report["summary"]["total_sum_1c_rub"] == "7800.00"
    assert report["meta"]["onec"]["group_rows_skipped"] >= 3
    assert report["findings"] == []


def test_no_internal_code_matching_and_barcode_before_sku_and_multi_warehouse_agg(tmp_path: Path) -> None:
    ms = tmp_path / "ms.csv"
    onec = tmp_path / "onec.csv"
    ms.write_text(
        "Код;Артикул;Штрихкод;Наименование;Склад;Остаток;Сумма\n"
        "00001;MS-ONLY-A;;Чайник электрический;Склад 1;5;5 000,00\n"
        "00002;SKU-DIFF;4607001111111;Товар по штрихкоду;Склад 1;4;400,00\n"
        "00002;SKU-DIFF;4607001111111;Товар по штрихкоду;Склад 2;6;600,00\n",
        encoding="utf-8",
    )
    onec.write_text(
        "Код;Артикул;Штрихкод;Номенклатура;Количество;Сумма\n"
        "00001;1C-ONLY-B;;Ботинки зимние;5;5 000,00\n"
        "99999;OTHER-SKU;4607001111111;Товар по штрихкоду (1С);10;1 000,00\n",
        encoding="utf-8",
    )
    report = rs.reconcile_stocks(ms, onec)
    # 00001 MUST NOT match across systems; barcode item aggregated (4+6=10) and matched via barcode
    assert report["summary"]["matched_count"] == 1
    assert report["summary"]["exact_match_count"] == 1
    assert report["summary"]["match_methods"] == {"barcode": 1}
    assert report["summary"]["orphan_ms_count"] == 1
    assert report["summary"]["orphan_onec_count"] == 1
    assert report["meta"]["moysklad"]["multi_warehouse_rows_aggregated"] == 1


def test_stk003_rejects_price_only_swap_and_stk004_requires_pack_uom(tmp_path: Path) -> None:
    ms = tmp_path / "ms.csv"
    onec = tmp_path / "onec.csv"
    ms.write_text(
        "Артикул;Наименование;Ед. изм.;Остаток;Сумма\n"
        "CH-01;Чайник электрический;шт;8;8 000,00\n"
        "BT-99;Ботинки зимние кожаные;шт;12;12 000,00\n"
        "SAME-UOM;Деталь металлическая;шт;20;2 000,00\n",
        encoding="utf-8",
    )
    onec.write_text(
        "Артикул;Номенклатура;Ед. изм.;Количество;Сумма\n"
        "CH-01;Чайник электрический;шт;10;10 000,00\n"
        "BT-99;Ботинки зимние кожаные;шт;10;10 000,00\n"
        "SAME-UOM;Деталь металлическая;шт;10;2 000,00\n",
        encoding="utf-8",
    )
    report = rs.reconcile_stocks(ms, onec)
    assert not any(f["rule_id"] == "STK003" for f in report["findings"])
    assert not any(f["rule_id"] == "STK004" for f in report["findings"])
    stk002 = [f for f in report["findings"] if f["rule_id"] == "STK002"]
    assert len(stk002) == 3


def test_scientific_notation_barcode_flagged_not_corrupted(tmp_path: Path) -> None:
    assert rs.is_scientific_corrupted_barcode("4.607E+12") is True
    assert rs.normalize_barcode("4.607E+12") == ""
    assert rs.normalize_barcode("4.607001000011E+12") == "4607001000011"

    ms = tmp_path / "ms.csv"
    onec = tmp_path / "onec.csv"
    ms.write_text(
        "Артикул;Штрихкод;Наименование;Остаток;Сумма\n"
        "SCI-1;4.607E+12;Товар с битым штрихкодом;5;500,00\n",
        encoding="utf-8",
    )
    onec.write_text(
        "Артикул;Штрихкод;Номенклатура;Количество;Сумма\n"
        "SCI-1;4607001000011;Товар с битым штрихкодом;5;500,00\n",
        encoding="utf-8",
    )
    report = rs.reconcile_stocks(ms, onec)
    corrupted = [f for f in report["findings"] if f.get("extra", {}).get("collision_type") == "corrupted_barcode"]
    assert len(corrupted) == 1
    assert corrupted[0]["rule_id"] == "STK005"


# ---------------------------------------------------------------------------
# Regression tests for the #37 fix list
# ---------------------------------------------------------------------------


def _write_pair(tmp_path: Path, ms_text: str, onec_text: str) -> tuple[Path, Path]:
    ms = tmp_path / "ms.csv"
    onec = tmp_path / "onec.csv"
    ms.write_text(ms_text, encoding="utf-8")
    onec.write_text(onec_text, encoding="utf-8")
    return ms, onec


def test_readme_and_skill_cli_use_relative_script_path() -> None:
    for doc in ("README.md", "SKILL.md"):
        text = (SKILL_DIR / doc).read_text(encoding="utf-8")
        assert "python scripts/reconcile_stock.py" in text
        assert "python products/" not in text


def test_konechny_ostatok_merged_header_ignores_opening_and_turnover(tmp_path: Path) -> None:
    ms, onec = _write_pair(
        tmp_path,
        "Артикул;Наименование;Остаток;Сумма\nCUP-1;Кружка;50;7 500,00\n",
        "Отчет по товарам;;;;;;;;;\n"
        "Артикул;Номенклатура;Начальный остаток;;Приход;;Расход;;Конечный остаток;\n"
        ";;Количество;Сумма;Количество;Сумма;Количество;Сумма;Количество;Сумма\n"
        "CUP-1;Кружка;10;1 500,00;60;9 000,00;20;3 000,00;50;7 500,00\n",
    )
    report = rs.reconcile_stocks(ms, onec)
    cols = report["meta"]["onec"]["columns_detected"]
    assert cols["qty"] == 8
    assert cols["sum_rub"] == 9
    assert report["summary"]["total_qty_1c"] == "50"
    assert report["summary"]["total_sum_1c_rub"] == "7500.00"
    assert report["findings"] == []


def test_single_row_header_binds_qty_to_konechny_ostatok_only() -> None:
    _score, mapping = rs._score_header_row(
        ["Артикул", "Номенклатура", "Начальный остаток", "Приход", "Расход", "Конечный остаток"]
    )
    assert mapping["qty"] == 5
    for label in ("Начальный остаток", "Приход", "Расход", "Сальдо на начало Количество"):
        assert rs._match_header_field(label)[0] not in ("qty", "sum_rub")


def test_barcode_takes_priority_over_sku_and_external_over_barcode(tmp_path: Path) -> None:
    ms, onec = _write_pair(
        tmp_path,
        "Артикул;Штрихкод;Наименование;Остаток;Сумма\nS1;4607001111111;Товар;5;500\n",
        "Артикул;Штрихкод;Номенклатура;Количество;Сумма\nS1;;Товар старый;3;300\nS9;4607001111111;Товар;5;500\n",
    )
    report = rs.reconcile_stocks(ms, onec)
    assert report["summary"]["match_methods"] == {"barcode": 1}
    assert report["summary"]["exact_match_count"] == 1

    ms2 = tmp_path / "ms2.csv"
    onec2 = tmp_path / "onec2.csv"
    ms2.write_text(
        "Внешний код;Штрихкод;Наименование;Остаток;Сумма\nEXT-1;4607001111111;Товар;5;500\n", encoding="utf-8"
    )
    onec2.write_text(
        "Внешний код;Штрихкод;Номенклатура;Количество;Сумма\n;4607001111111;Другой;3;300\nEXT-1;;Товар;5;500\n",
        encoding="utf-8",
    )
    report2 = rs.reconcile_stocks(ms2, onec2)
    assert report2["summary"]["match_methods"] == {"external_code": 1}
    assert report2["summary"]["exact_match_count"] == 1


def test_internal_code_column_is_never_a_match_key(tmp_path: Path) -> None:
    ms, onec = _write_pair(
        tmp_path,
        "Код;Наименование;Остаток;Сумма\n00001;Чайник;5;500\n",
        "Код;Номенклатура;Количество;Сумма\n00001;Ботинки;5;500\n",
    )
    report = rs.reconcile_stocks(ms, onec)
    assert report["summary"]["matched_count"] == 0
    assert report["meta"]["moysklad"]["columns_detected"]["code"] == 0


def test_1c_stacked_multi_warehouse_rows_aggregated(tmp_path: Path) -> None:
    ms, onec = _write_pair(
        tmp_path,
        "Наименование;Остаток;Сумма\nКружка белая;50;7 500,00\n",
        "Субконто;Показатели;Сальдо на начало;;Обороты за период;;Сальдо на конец;\n"
        ";;Дебет;Кредит;Дебет;Кредит;Дебет;Кредит\n"
        "41.01;БУ;;;;;7 500,00;\n;Кол.;;;;;50;\n"
        "Основной склад;БУ;;;;;4 500,00;\n;Кол.;;;;;30;\n"
        "  Кружка белая;БУ;100,00;;;;4 500,00;\n;Кол.;1;;;;30;\n"
        "Розничный склад;БУ;;;;;3 000,00;\n;Кол.;;;;;20;\n"
        "  Кружка белая;БУ;;;;;3 000,00;\n;Кол.;;;;;20;\n"
        "Итого;БУ;;;;;7 500,00;\n;Кол.;;;;;50;\n",
    )
    report = rs.reconcile_stocks(ms, onec)
    assert report["summary"]["onec_sku_count"] == 1
    assert report["meta"]["onec"]["multi_warehouse_rows_aggregated"] == 1
    assert report["summary"]["total_qty_1c"] == "50"
    assert report["summary"]["total_sum_1c_rub"] == "7500.00"
    assert report["findings"] == []


@pytest.mark.parametrize("pack_uom", ["уп", "уп.", "упак", "кор", "компл"])
def test_stk004_detects_real_pack_uoms(tmp_path: Path, pack_uom: str) -> None:
    ms, onec = _write_pair(
        tmp_path,
        "Артикул;Наименование;Ед. изм.;Остаток;Сумма\nG-1;Перчатки;шт;240;4 800,00\n",
        f"Артикул;Номенклатура;Ед. изм.;Количество;Сумма\nG-1;Перчатки;{pack_uom};12;4 800,00\n",
    )
    report = rs.reconcile_stocks(ms, onec)
    stk004 = [f for f in report["findings"] if f["rule_id"] == "STK004"]
    assert len(stk004) == 1
    assert stk004[0]["extra"]["multiplier"] == 20


def test_stk004_not_raised_without_uom_even_if_ratio_is_integer(tmp_path: Path) -> None:
    ms, onec = _write_pair(
        tmp_path,
        "Артикул;Наименование;Остаток;Сумма\nG-1;Перчатки;240;4 800,00\n",
        "Артикул;Номенклатура;Количество;Сумма\nG-1;Перчатки;12;4 800,00\n",
    )
    report = rs.reconcile_stocks(ms, onec)
    assert not any(f["rule_id"] == "STK004" for f in report["findings"])
    assert any(f["rule_id"] == "STK002" for f in report["findings"])


def test_stk003_unrelated_items_with_identical_price_not_paired(tmp_path: Path) -> None:
    ms, onec = _write_pair(
        tmp_path,
        "Артикул;Наименование;Остаток;Сумма\nAAA-1;Утюг паровой;7;7 000,00\nZZZ-9;Пылесос моющий;13;13 000,00\n",
        "Артикул;Номенклатура;Количество;Сумма\nAAA-1;Утюг паровой;10;10 000,00\nZZZ-9;Пылесос моющий;10;10 000,00\n",
    )
    report = rs.reconcile_stocks(ms, onec)
    assert report["summary"]["swap_pairs_count"] == 0
    assert not any(f["rule_id"] == "STK003" for f in report["findings"])


@pytest.mark.parametrize("raw", ["4.607E+12", "4,607E+12", "4.60700100001E+12", "4.6E+12"])
def test_scientific_barcodes_never_reconstructed(raw: str) -> None:
    assert rs.is_scientific_corrupted_barcode(raw) is True
    assert rs.normalize_barcode(raw) == ""


def test_cli_help_exit_0_and_bad_args_exit_1(capsys: pytest.CaptureFixture[str]) -> None:
    assert rs.main(["--help"]) == 0
    assert rs.main([]) == 1
    assert rs.main(["--unknown-flag"]) == 1


def test_csv_negative_numbers_not_prefixed(tmp_path: Path) -> None:
    ms, onec = _write_pair(
        tmp_path,
        "Артикул;Наименование;Остаток;Сумма\nN-1;Товар;7;700,00\n",
        "Артикул;Номенклатура;Количество;Сумма\nN-1;Товар;10;1 000,00\n",
    )
    out_dir = tmp_path / "out"
    assert rs.main(["--moysklad", str(ms), "--onec", str(onec), "--out-dir", str(out_dir)]) == 0
    with (out_dir / "stock_reconcile_audit.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh, delimiter=";"))
    assert rows[0]["delta_qty"] == "-3"
    assert rows[0]["delta_rub"] == "-300.00"


def test_sample_output_is_clean_and_relative() -> None:
    if not (Path(__file__).resolve().parents[1] / "examples" / "sample_output").is_dir():
        pytest.skip("examples/sample_output omitted in public export")
    sample_dir = SKILL_DIR / "examples" / "sample_output"
    for path in sample_dir.iterdir():
        text = path.read_text(encoding="utf-8-sig")
        assert "\u2014" not in text
        assert "C:\\" not in text and "C:/" not in text
        assert "Users" not in text
        assert "gitverse" not in text.lower()


def test_1c_83_three_row_header_and_blank_ending_balance_triggers_stk002(tmp_path: Path) -> None:
    ms_csv = tmp_path / "ms.csv"
    ms_csv.write_text(
        "Наименование;Остаток;Сумма\n"
        "Кофеварка Альфа;5;25 000,00\n"
        "Чайник Бета;10;10 000,00\n",
        encoding="utf-8-sig",
    )
    onec_csv = tmp_path / "onec_osv41_3row.csv"
    onec_csv.write_text(
        "Организация: ООО Тест\n"
        "Оборотно-сальдовая ведомость по счету 41\n"
        "Счет;Показатели;Сальдо на начало периода;;Обороты за период;;Сальдо на конец периода;\n"
        "Склады;;Дебет;Кредит;Дебет;Кредит;Дебет;Кредит\n"
        "Номенклатура;;;;;;;\n"
        "41.01;БУ;30 000,00;;;20 000,00;10 000,00;\n"
        "41.01;Кол.;15;;;5;10;\n"
        "Основной склад;БУ;30 000,00;;;20 000,00;10 000,00;\n"
        "Основной склад;Кол.;15;;;5;10;\n"
        "Кофеварка Альфа;БУ;20 000,00;;;20 000,00;;\n"
        ";Кол.;5;;;5;;\n"
        "Чайник Бета;БУ;10 000,00;;;;10 000,00;\n"
        ";Кол.;10;;;;10;\n"
        "Итого;БУ;30 000,00;;;20 000,00;10 000,00;\n",
        encoding="utf-8-sig",
    )
    out_dir = tmp_path / "out_3row"
    code = rs.main(["--moysklad", str(ms_csv), "--onec", str(onec_csv), "--out-dir", str(out_dir), "--strict"])
    assert code == 2
    report = json.loads((out_dir / "stock_reconcile_audit.json").read_text(encoding="utf-8"))
    rules = [f["rule_id"] for f in report["findings"]]
    # Кофеварка Альфа has blank ending balance in 1C (qty=0, sum=0) vs MS qty=5 -> STK002 (high), NOT STK005!
    assert "STK002" in rules
    assert "STK005" not in rules
    stk002 = [f for f in report["findings"] if f["rule_id"] == "STK002"][0]
    assert stk002["severity"] == "high"
    assert stk002["ms_qty"] == "5"
    assert stk002["onec_qty"] == "0"


def test_strict_ooxml_multisheet_and_rph_skip(tmp_path: Path) -> None:
    ms_csv = tmp_path / "ms.csv"
    ms_csv.write_text("Артикул;Наименование;Остаток;Сумма\nA-1;Чайник;10;10000\n", encoding="utf-8")

    xlsx_path = tmp_path / "onec_multi.xlsx"
    ns_main = "http://purl.oclc.org/ooxml/spreadsheetml/main"
    ns_rel = "http://purl.oclc.org/ooxml/officeDocument/relationships"
    ns_pkg = "http://schemas.openxmlformats.org/package/2006/relationships"
    wb_xml = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<workbook xmlns="{ns_main}" xmlns:r="{ns_rel}">'
        '<sheets>'
        '<sheet name="Info" sheetId="1" r:id="rId1"/>'
        '<sheet name="OSV41" sheetId="2" r:id="rId2"/>'
        '</sheets></workbook>'
    )
    rels_xml = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<Relationships xmlns="{ns_pkg}">'
        '<Relationship Id="rId1" Target="worksheets/info.xml"/>'
        '<Relationship Id="rId2" Target="worksheets/osv41.xml"/>'
        '</Relationships>'
    )
    ss_xml = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<sst xmlns="{ns_main}">'
        '<si><t>Чайник</t><rPh sb="0" eb="1"><t>PHON</t></rPh></si>'
        '</sst>'
    )
    sheet1 = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<worksheet xmlns="{ns_main}"><sheetData>'
        '<row r="1"><c r="A1" t="inlineStr"><is><t>Титульник</t></is></c></row>'
        '</sheetData></worksheet>'
    )
    sheet2 = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<worksheet xmlns="{ns_main}"><sheetData>'
        '<row r="1">'
        '<c r="A1" t="inlineStr"><is><t>Артикул</t></is></c>'
        '<c r="B1" t="inlineStr"><is><t>Номенклатура</t></is></c>'
        '<c r="C1" t="inlineStr"><is><t>Количество</t></is></c>'
        '<c r="D1" t="inlineStr"><is><t>Сумма</t></is></c>'
        '</row>'
        '<row r="2">'
        '<c r="A2" t="inlineStr"><is><t>A-1</t></is></c>'
        '<c r="B2" t="s"><v>0</v></c>'
        '<c r="C2"><v>10</v></c>'
        '<c r="D2"><v>10000</v></c>'
        '</row>'
        '</sheetData></worksheet>'
    )
    with zipfile.ZipFile(xlsx_path, "w") as zf:
        zf.writestr("xl/workbook.xml", wb_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        zf.writestr("xl/worksheets/info.xml", sheet1)
        zf.writestr("xl/worksheets/osv41.xml", sheet2)

    items, _meta = rs.load_stock_items(xlsx_path, "1C")
    assert len(items) == 1
    assert items[0].name == "Чайник"

    out_dir = tmp_path / "out_xlsx"
    assert rs.main(["--moysklad", str(ms_csv), "--onec", str(xlsx_path), "--out-dir", str(out_dir), "--strict"]) == 0
    report = json.loads((out_dir / "stock_reconcile_audit.json").read_text(encoding="utf-8"))
    assert report["findings"] == []
