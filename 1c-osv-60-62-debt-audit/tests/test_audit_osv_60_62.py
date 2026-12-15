from __future__ import annotations

import csv
import json
import sys
import zipfile
from datetime import date
from decimal import Decimal
from pathlib import Path

import pytest

PRODUCT_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = PRODUCT_DIR.parents[1]
SCRIPTS_DIR = PRODUCT_DIR / "scripts"
PUBLISHING_DIR = REPO_ROOT / "publishing"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
if str(PUBLISHING_DIR) not in sys.path:
    sys.path.insert(0, str(PUBLISHING_DIR))

import audit_osv_60_62 as mod  # noqa: E402
try:
    import publish_gitverse  # noqa: E402
except ImportError:
    publish_gitverse = None  # type: ignore[assignment]


def _write_minimal_xlsx(path: Path, rows: list[list[str]]) -> None:
    """Create a valid .xlsx archive using stdlib zipfile only (sharedStrings + inlineStr + numbers)."""
    shared_strings: list[str] = []
    ss_index: dict[str, int] = {}

    def get_ss_idx(text: str) -> int:
        if text not in ss_index:
            ss_index[text] = len(shared_strings)
            shared_strings.append(text)
        return ss_index[text]

    def col_letter(idx: int) -> str:
        res = ""
        n = idx + 1
        while n > 0:
            n, rem = divmod(n - 1, 26)
            res = chr(ord("A") + rem) + res
        return res

    def xml_escape(s: str) -> str:
        return (
            s.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
        )

    sheet_rows_xml: list[str] = []
    for r_idx, row in enumerate(rows, start=1):
        cells_xml: list[str] = []
        for c_idx, val in enumerate(row):
            if val == "":
                continue
            ref = f"{col_letter(c_idx)}{r_idx}"
            if r_idx % 2 == 0 and not val.replace(".", "", 1).replace("-", "", 1).isdigit():
                cells_xml.append(
                    f'<c r="{ref}" t="inlineStr"><is><t>{xml_escape(val)}</t></is></c>'
                )
            elif val.replace(".", "", 1).replace("-", "", 1).isdigit() and not (
                len(val) in (10, 12) and val.isdigit()
            ):
                cells_xml.append(f'<c r="{ref}"><v>{xml_escape(val)}</v></c>')
            else:
                idx = get_ss_idx(val)
                cells_xml.append(f'<c r="{ref}" t="s"><v>{idx}</v></c>')
        sheet_rows_xml.append(f'<row r="{r_idx}">{"".join(cells_xml)}</row>')

    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(sheet_rows_xml)}</sheetData>'
        "</worksheet>"
    )
    ss_items = "".join(f"<si><t>{xml_escape(s)}</t></si>" for s in shared_strings)
    shared_strings_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        f'count="{len(shared_strings)}" uniqueCount="{len(shared_strings)}">'
        f"{ss_items}</sst>"
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="OSV" sheetId="1" r:id="rId1"/></sheets>'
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
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/sharedStrings.xml", shared_strings_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)


def test_osv001_unoffset_buyer_and_supplier_advances(tmp_path: Path) -> None:
    osv_csv = tmp_path / "osv.csv"
    osv_csv.write_text(
        "Счет;Контрагент;ИНН;Договор;Дата документа;Сальдо конечное Дебет;Сальдо конечное Кредит\n"
        "62.01;ООО Покупатель;7736207543;Дог 1;2026-10-01;500 000,50;0\n"
        "62.02;ООО Покупатель;7736207543;Дог 1;2026-10-15;0;175 250,25\n"
        "60.01;ООО Поставщик;7702070139;Дог 2;2026-10-01;0;90 000,00\n"
        "60.02;ООО Поставщик;7702070139;Дог 2;2026-10-10;120 000,00;0\n",
        encoding="utf-8-sig",
    )
    out_dir = tmp_path / "out"
    code = mod.main(["--osv", str(osv_csv), "--as-of", "2026-12-11", "--out-dir", str(out_dir)])
    assert code == 0

    report = json.loads((out_dir / "osv_60_62_audit.json").read_text(encoding="utf-8"))
    osv001 = [f for f in report["findings"] if f["rule_id"] == "OSV001"]
    assert len(osv001) == 2
    amounts = sorted(Decimal(f["amount_rub"]) for f in osv001)
    assert amounts == [Decimal("90000.00"), Decimal("175250.25")]
    assert report["summary"]["total_offsettable_rub"] == "265250.25"


def test_osv002_red_negative_balances(tmp_path: Path) -> None:
    osv_csv = tmp_path / "osv_red.csv"
    osv_csv.write_text(
        "Счет;Контрагент;ИНН;Договор;Дата документа;Дебет;Кредит\n"
        "62.01;ООО Минус Дт;7736207543;Дог 1;2026-11-01;-15 000,50;0\n"
        "60.01;ООО Минус Кт;7702070139;Дог 2;2026-11-01;0;(8 400,25)\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    code = mod.main(["--osv", str(osv_csv), "--as-of", "2026-12-11", "--out-dir", str(out_dir), "--strict"])
    assert code == 2

    report = json.loads((out_dir / "osv_60_62_audit.json").read_text(encoding="utf-8"))
    osv002 = [f for f in report["findings"] if f["rule_id"] == "OSV002"]
    assert len(osv002) == 2
    assert report["summary"]["total_red_balance_rub"] == "23400.75"


def test_osv003_valid_advance_vat_rates_and_exempt(tmp_path: Path) -> None:
    osv_csv = tmp_path / "osv.csv"
    osv_csv.write_text(
        "Счет;Контрагент;ИНН;Договор;Дата документа;Дебет;Кредит;Без НДС\n"
        "62.02;ООО Ставка 22;7736207543;Д1;2026-11-01;0;122 000,00;Нет\n"
        "62.02;ООО Ставка 20;7702070139;Д2;2026-11-01;0;120 000,00;Нет\n"
        "62.02;ООО Ставка 10;7728168971;Д3;2026-11-01;0;110 000,00;Нет\n"
        "62.02;ООО Ставка 7;7710140679;Д4;2026-11-01;0;107 000,00;Нет\n"
        "62.02;ИП Ставка 5;500100732259;Д5;2026-11-01;0;105 000,00;Нет\n"
        "62.02;ООО Без НДС;7706107510;Д6;2026-11-01;0;50 000,00;Без НДС\n",
        encoding="utf-8",
    )
    vat_csv = tmp_path / "vat.csv"
    vat_csv.write_text(
        "Счет;Контрагент;ИНН;Дебет;Кредит\n"
        "76.АВ;ООО Ставка 22;7736207543;22 000,50;0\n"
        "76.АВ;ООО Ставка 20;7702070139;20 000,00;0\n"
        "76.АВ;ООО Ставка 10;7728168971;10 000,00;0\n"
        "76.АВ;ООО Ставка 7;7710140679;7 000,00;0\n"
        "76.АВ;ИП Ставка 5;500100732259;5 000,00;0\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    code = mod.main([
        "--osv", str(osv_csv),
        "--vat-advances", str(vat_csv),
        "--as-of", "2026-12-11",
        "--out-dir", str(out_dir),
        "--strict",
    ])
    assert code == 0
    report = json.loads((out_dir / "osv_60_62_audit.json").read_text(encoding="utf-8"))
    assert report["summary"]["by_rule"]["OSV003"] == 0


def test_osv003_stuck_missing_and_incompatible_vat(tmp_path: Path) -> None:
    osv_csv = tmp_path / "osv.csv"
    osv_csv.write_text(
        "Счет;Контрагент;ИНН;Договор;Дата документа;Дебет;Кредит\n"
        "62.02;ООО Нет 76АВ;7736207543;Д1;2026-11-01;0;120 000,00\n"
        "62.02;ООО Кривой НДС;7702070139;Д2;2026-11-01;0;122 000,00\n",
        encoding="utf-8",
    )
    vat_csv = tmp_path / "vat.csv"
    vat_csv.write_text(
        "Счет;Контрагент;ИНН;Дебет;Кредит\n"
        "76.АВ;ООО Кривой НДС;7702070139;15 000,00;0\n"
        "76.АВ;ООО Зависший НДС;7728168971;9 500,00;0\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    code = mod.main([
        "--osv", str(osv_csv),
        "--vat-advances", str(vat_csv),
        "--as-of", "2026-12-11",
        "--out-dir", str(out_dir),
        "--strict",
    ])
    assert code == 2
    report = json.loads((out_dir / "osv_60_62_audit.json").read_text(encoding="utf-8"))
    osv003 = [f for f in report["findings"] if f["rule_id"] == "OSV003"]
    assert len(osv003) == 3
    inns = {f["inn"] for f in osv003}
    assert inns == {"7736207543", "7702070139", "7728168971"}


def test_osv004_statute_of_limitations_boundaries(tmp_path: Path) -> None:
    # Exact 3-calendar-year rule (Art. 196, 191, 192 GK RF), leap-year safe.
    # as_of = 2026-12-11 (2024 is a leap year):
    # - 2023-12-10 -> deadline 2026-12-10 -> expired (remaining = -1, age = 1097)
    # - 2023-12-11 -> deadline 2026-12-11 -> last day of 3y period, soon (remaining = 0, age = 1096)
    # - 2023-12-12 -> deadline 2026-12-12 -> 1095 days old, NOT expired yet, soon (remaining = 1, age = 1095)
    # - 2024-03-16 -> deadline 2027-03-16 -> soon (remaining = 95)
    # - 2024-03-17 -> deadline 2027-03-17 -> ok (remaining = 96, no finding)
    as_of = date(2026, 12, 11)
    assert mod.statute_status(date(2024, 2, 29), date(2027, 2, 28)) == ("soon", date(2027, 2, 28), 0)
    assert mod.statute_status(date(2024, 2, 29), date(2027, 3, 1)) == ("expired", date(2027, 2, 28), -1)

    osv_csv = tmp_path / "osv_sid.csv"
    osv_csv.write_text(
        "Счет;Контрагент;ИНН;Договор;Дата документа;Дебет;Кредит\n"
        "62.01;ООО 96 Дней До;7736207543;Д1;2024-03-17;10000;0\n"
        "62.01;ООО 95 Дней До;7702070139;Д2;2024-03-16;20000;0\n"
        "62.01;ООО 1095 Дней Не Истек;7728168971;Д3;2023-12-12;25000;0\n"
        "62.01;ООО Последний День;7710140679;Д4;2023-12-11;30000;0\n"
        "62.01;ООО Истек 3 Года;7706107510;Д5;2023-12-10;40000;0\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    code = mod.main(["--osv", str(osv_csv), "--as-of", as_of.isoformat(), "--out-dir", str(out_dir)])
    assert code == 0

    report = json.loads((out_dir / "osv_60_62_audit.json").read_text(encoding="utf-8"))
    osv004 = [f for f in report["findings"] if f["rule_id"] == "OSV004"]
    assert len(osv004) == 4
    assert report["summary"]["total_expired_debt_rub"] == "40000.00"
    assert report["summary"]["total_expiring_soon_debt_rub"] == "75000.00"


def test_fns_inn_checksum_validation() -> None:
    assert mod.validate_fns_inn("7707083893")[0] is True
    assert mod.validate_fns_inn("500100732259")[0] is True
    assert mod.validate_fns_inn("7707083894")[0] is False
    assert mod.validate_fns_inn("500100732258")[0] is False
    assert mod.validate_fns_inn("0000000000")[0] is False
    assert mod.validate_fns_inn("12345")[0] is False
    assert mod.validate_fns_inn("770708389A")[0] is False


def test_osv005_duplicates_invalid_inn_and_no_contract(tmp_path: Path) -> None:
    osv_csv = tmp_path / "osv_005.csv"
    osv_csv.write_text(
        "Счет;Контрагент;ИНН;Договор;Дата документа;Дебет;Кредит\n"
        "62.01;ООО Ромашка;7736207543;Дог 1;2026-11-01;10000;0\n"
        "62.01;ООО Ромашка-Трейд;7736207543;Без договора;2026-11-02;5000;0\n"
        "60.01;ООО Кривой ИНН;7707083894;;2026-11-03;0;7000\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    # Only medium findings -> --strict should still exit 0
    code = mod.main(["--osv", str(osv_csv), "--as-of", "2026-12-11", "--out-dir", str(out_dir), "--strict"])
    assert code == 0

    report = json.loads((out_dir / "osv_60_62_audit.json").read_text(encoding="utf-8"))
    osv005 = [f for f in report["findings"] if f["rule_id"] == "OSV005"]
    # 1 duplicate INN + 1 invalid INN + 2 contractless balances = 4 findings
    assert len(osv005) == 4
    assert report["summary"]["by_severity"]["medium"] == 4


def test_1c_preamble_and_two_row_merged_header_and_summary_skip(tmp_path: Path) -> None:
    osv_csv = tmp_path / "osv_preamble.csv"
    osv_csv.write_text(
        "Организация: ООО Тест\n"
        "Оборотно-сальдовая ведомость по счетам 60, 62\n"
        "Период: 01.01.2026 - 11.12.2026\n"
        "Показатели: БУ\n"
        "\n"
        "Счет;Контрагент;ИНН;Договор;Сальдо начальное;;Сальдо на конец периода;\n"
        ";;;;Дебет;Кредит;Дебет;Кредит\n"
        "62.01;ООО Клиент;7736207543;Дог 1;1000;0;50 000,00;0\n"
        "62.02;ООО Клиент;7736207543;Дог 1;0;500;0;20 000,00\n"
        "Итого;;;;1000;500;50 000,00;20 000,00\n"
        "Всего по организации;;;;1000;500;50 000,00;20 000,00\n",
        encoding="utf-8-sig",
    )
    out_dir = tmp_path / "out"
    code = mod.main(["--osv", str(osv_csv), "--as-of", "2026-12-11", "--out-dir", str(out_dir)])
    assert code == 0
    report = json.loads((out_dir / "osv_60_62_audit.json").read_text(encoding="utf-8"))
    assert report["meta"]["rows_parsed"] == 2
    assert report["summary"]["total_offsettable_rub"] == "20000.00"


def test_stdlib_xlsx_reader_end_to_end(tmp_path: Path) -> None:
    xlsx_path = tmp_path / "osv_1c.xlsx"
    rows = [
        ["ООО Тест-XLSX"],
        ["Оборотно-сальдовая ведомость по счетам 60, 62"],
        [""],
        ["Счет", "Контрагент", "ИНН", "Договор", "Дата документа", "Сальдо конечное Дебет", "Сальдо конечное Кредит"],
        ["62.01", "ООО Эксель", "7736207543", "Дог XLSX", "2026-10-01", "100000", "0"],
        ["62.02", "ООО Эксель", "7736207543", "Дог XLSX", "2026-10-15", "0", "35000.50"],
        ["Итого", "", "", "", "", "100000", "35000.50"],
    ]
    _write_minimal_xlsx(xlsx_path, rows)

    out_dir = tmp_path / "out_xlsx"
    code = mod.main(["--osv", str(xlsx_path), "--as-of", "2026-12-11", "--out-dir", str(out_dir), "--strict"])
    assert code == 2

    report = json.loads((out_dir / "osv_60_62_audit.json").read_text(encoding="utf-8"))
    assert report["meta"]["rows_parsed"] == 2
    assert report["summary"]["by_rule"]["OSV001"] == 1
    assert report["summary"]["total_offsettable_rub"] == "35000.50"


def test_cp1251_encoding_and_tab_delimiter(tmp_path: Path) -> None:
    csv_path = tmp_path / "osv_cp1251.tsv"
    content = (
        "Оборотно-сальдовая ведомость\n"
        "Счет\tКонтрагент\tИНН\tДоговор\tДата документа\tДебет\tКредит\n"
        "60.01\tООО Кириллица\t7702070139\tДог № 5\t15.10.2026\t0,00\t1 250 000,50 руб.\n"
        "60.02\tООО Кириллица\t7702070139\tДог № 5\t20.10.2026\t250 000,50 руб.\t0,00\n"
    )
    csv_path.write_bytes(content.encode("cp1251"))

    out_dir = tmp_path / "out_cp1251"
    code = mod.main(["--osv", str(csv_path), "--as-of", "2026-12-11", "--out-dir", str(out_dir)])
    assert code == 0

    report = json.loads((out_dir / "osv_60_62_audit.json").read_text(encoding="utf-8"))
    assert report["summary"]["by_rule"]["OSV001"] == 1
    assert report["summary"]["total_offsettable_rub"] == "250000.50"


def test_clean_pass_exit_0_and_all_outputs_created(tmp_path: Path) -> None:
    osv_csv = tmp_path / "clean.csv"
    osv_csv.write_text(
        "Счет;Контрагент;ИНН;Договор;Дата документа;Дебет;Кредит\n"
        "62.01;ООО Чистый Покупатель;7736207543;Дог 1;2026-11-01;150 000,00;0\n"
        "60.01;ООО Чистый Поставщик;7702070139;Дог 2;2026-11-05;0;80 000,00\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "clean_out"
    code = mod.main(["--osv", str(osv_csv), "--as-of", "2026-12-11", "--out-dir", str(out_dir), "--strict"])
    assert code == 0
    assert (out_dir / "osv_60_62_audit.json").exists()
    assert (out_dir / "osv_60_62_audit.md").exists()
    assert (out_dir / "osv_60_62_audit.csv").exists()
    report = json.loads((out_dir / "osv_60_62_audit.json").read_text(encoding="utf-8"))
    assert report["summary"]["total_findings"] == 0


def test_invalid_inputs_return_exit_1(tmp_path: Path) -> None:
    out_dir = tmp_path / "err_out"
    # 1. Missing file
    assert mod.main(["--osv", str(tmp_path / "missing.csv"), "--out-dir", str(out_dir)]) == 1
    # 2. Bad --as-of date
    valid_csv = tmp_path / "valid.csv"
    valid_csv.write_text("Счет;Контрагент;Дебет;Кредит\n62.01;ООО А;100;0\n", encoding="utf-8")
    assert mod.main(["--osv", str(valid_csv), "--as-of", "not-a-date", "--out-dir", str(out_dir)]) == 1
    # 3. Missing required columns
    bad_csv = tmp_path / "bad.csv"
    bad_csv.write_text("Колонка1;Колонка2\n1;2\n", encoding="utf-8")
    assert mod.main(["--osv", str(bad_csv), "--out-dir", str(out_dir)]) == 1


def test_csv_formula_injection_protection(tmp_path: Path) -> None:
    osv_csv = tmp_path / "inject.csv"
    osv_csv.write_text(
        "Счет;Контрагент;ИНН;Договор;Дата документа;Дебет;Кредит\n"
        "62.01;=HYPERLINK(\"http://evil.local\");7736207543;Без договора;2026-11-01;1000;0\n"
        "60.01;+cmd|' /C calc'!A0;7702070139;Без договора;2026-11-01;0;2000\n"
        "62.01;@SUM(1+1);7728168971;Без договора;2026-11-01;3000;0\n"
        "62.01;-2+3;7710140679;Без договора;2026-11-01;4000;0\n"
        "62.01;ООО Отрицательное Число;7706107510;Дог 1;2026-11-01;-15000.50;0\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "inj_out"
    code = mod.main(["--osv", str(osv_csv), "--as-of", "2026-12-11", "--out-dir", str(out_dir)])
    assert code == 0

    with (out_dir / "osv_60_62_audit.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh, delimiter=";"))
    formula_rows = [r for r in rows if r["rule_id"] == "OSV005"]
    assert len(formula_rows) == 4
    cps = {r["counterparty"] for r in formula_rows}
    assert all(cp.startswith("'") for cp in cps)

    red_rows = [r for r in rows if r["rule_id"] == "OSV002"]
    assert len(red_rows) == 1
    assert red_rows[0]["amount_rub"] == "-15000.50"
    assert red_rows[0]["delta_rub"] == "-15000.50"


def test_sample_files_end_to_end(tmp_path: Path) -> None:
    osv_sample = PRODUCT_DIR / "examples" / "osv_60_62_sample.csv"
    vat_sample = PRODUCT_DIR / "examples" / "osv_76av_sample.csv"
    out_dir = tmp_path / "sample_run"

    code = mod.main([
        "--osv", str(osv_sample),
        "--vat-advances", str(vat_sample),
        "--as-of", "2026-12-11",
        "--out-dir", str(out_dir),
        "--strict",
    ])
    assert code == 2
    report = json.loads((out_dir / "osv_60_62_audit.json").read_text(encoding="utf-8"))
    for rule in ("OSV001", "OSV002", "OSV003", "OSV004", "OSV005"):
        assert report["summary"]["by_rule"][rule] >= 1


def test_publish_gitverse_render_manifests() -> None:
    if publish_gitverse is None:
        pytest.skip("publishing/ not present in standalone public export")
    templates_dir = PUBLISHING_DIR / "1c-osv-60-62-debt-audit"
    rendered = publish_gitverse.render_manifests(
        templates_dir,
        "Nvd147",
        skill_slug="1c-osv-60-62-debt-audit",
    )
    assert set(rendered.keys()) == {"ru", "en"}
    for locale in ("ru", "en"):
        data = rendered[locale]
        assert data["name"] == "1c-osv-60-62-debt-audit"
        assert data["category"] == "Productivity"
        assert data["author"] == "Nvd147"
        assert "Nvd147/agent-skills/1c-osv-60-62-debt-audit" in data["skill_link"]
        rendered_file = templates_dir / "rendered" / locale / "1c-osv-60-62-debt-audit.json"
        assert rendered_file.exists()
        assert json.loads(rendered_file.read_text(encoding="utf-8")) == data


def test_1c_hierarchical_subconto_layout_and_nu_skip(tmp_path: Path) -> None:
    osv_csv = tmp_path / "osv_hier.csv"
    osv_csv.write_text(
        "ООО Тест-Иерархия\n"
        "Оборотно-сальдовая ведомость по счетам 60, 62\n"
        "\n"
        "Субконто;Показатели;Сальдо на конец периода;\n"
        ";;Дебет;Кредит\n"
        "62.01;БУ;150 000,00;\n"
        "62.01;НУ;150 000,00;\n"
        "ООО Альфа (ИНН 7736207543);БУ;150 000,00;\n"
        "ООО Альфа (ИНН 7736207543);НУ;150 000,00;\n"
        "Договор № 10 от 01.01.2026;БУ;150 000,00;\n"
        "Реализация 0012 от 15.10.2026;БУ;100 000,00;\n"
        "Реализация 0012 от 15.10.2026;НУ;100 000,00;\n"
        "Реализация 0001 от 01.11.2023;БУ;50 000,00;\n"
        "62.02;БУ;;40 000,00\n"
        "ООО Альфа (ИНН 7736207543);БУ;;40 000,00\n"
        "Договор № 10 от 01.01.2026;БУ;;40 000,00\n"
        "Поступление на расчетный счет 0045 от 20.10.2026;БУ;;40 000,00\n"
        "Поступление на расчетный счет 0045 от 20.10.2026;НУ;;40 000,00\n"
        "Итого;БУ;150 000,00;40 000,00\n",
        encoding="utf-8-sig",
    )
    out_dir = tmp_path / "hier_out"
    code = mod.main(["--osv", str(osv_csv), "--as-of", "2026-12-11", "--out-dir", str(out_dir), "--strict"])
    assert code == 2
    report = json.loads((out_dir / "osv_60_62_audit.json").read_text(encoding="utf-8"))
    assert report["meta"]["rows_parsed"] == 3
    assert report["summary"]["total_offsettable_same_contract_rub"] == "40000.00"
    assert report["summary"]["total_expired_debt_rub"] == "50000.00"


def test_multi_column_forward_fill_and_embedded_document_date(tmp_path: Path) -> None:
    osv_csv = tmp_path / "osv_ffill.csv"
    osv_csv.write_text(
        "Счет;Контрагент;ИНН;Договор;Документ расчетов с контрагентами;Дебет;Кредит\n"
        "62.01;ООО Форвард;7736207543;;;150000;0\n"
        ";;;Дог 1;Реализация 0012 от 15.10.2026;100000;0\n"
        ";;;;Реализация 0001 от 10.11.2023;50000;0\n"
        "62.02;ООО Форвард;7736207543;Дог 1;Поступление 0005 от 20.10.2026;0;30000\n",
        encoding="utf-8-sig",
    )
    out_dir = tmp_path / "ffill_out"
    code = mod.main(["--osv", str(osv_csv), "--as-of", "2026-12-11", "--out-dir", str(out_dir)])
    assert code == 0
    report = json.loads((out_dir / "osv_60_62_audit.json").read_text(encoding="utf-8"))
    assert report["meta"]["rows_parsed"] == 3
    assert report["summary"]["total_offsettable_same_contract_rub"] == "30000.00"
    assert report["summary"]["total_expired_debt_rub"] == "50000.00"


def test_name_fallback_join_for_76av_without_inn_and_76va_vs_60_02(tmp_path: Path) -> None:
    osv_csv = tmp_path / "osv_join.csv"
    osv_csv.write_text(
        "Счет;Контрагент;ИНН;Договор;Дата документа;Дебет;Кредит\n"
        "62.02;ООО \"Ромашка\";7736207543;Дог 1;2026-10-15;0;122000\n"
        "60.02;ООО \"Поставщик-ОК\";7702070139;Дог П1;2026-10-15;122000;0\n"
        "60.02;ООО \"Поставщик-БезВычета\";7728168971;Дог П2;2026-10-15;122000;0\n"
        "60.02;ООО \"Поставщик-Перебор\";7710140679;Дог П3;2026-10-15;122000;0\n",
        encoding="utf-8-sig",
    )
    vat_csv = tmp_path / "vat_join.csv"
    vat_csv.write_text(
        "Счет;Контрагент;Дебет;Кредит\n"
        "76.АВ;Общество с ограниченной ответственностью «Ромашка»;22000;0\n"
        "76.ВА;ООО Поставщик-ОК;0;22000\n"
        "76.ВА;ООО Поставщик-Перебор;0;30000\n"
        "76.ВА;ООО Зависший-76ВА;0;11000\n",
        encoding="utf-8-sig",
    )
    out_dir = tmp_path / "join_out"
    code = mod.main([
        "--osv", str(osv_csv),
        "--vat-advances", str(vat_csv),
        "--as-of", "2026-12-11",
        "--out-dir", str(out_dir),
        "--strict",
    ])
    assert code == 2
    report = json.loads((out_dir / "osv_60_62_audit.json").read_text(encoding="utf-8"))
    osv003 = [f for f in report["findings"] if f["rule_id"] == "OSV003"]
    # Only 2 findings: 76.VA excess on Поставщик-Перебор (8000) and stuck 76.VA on Зависший-76ВА (11000).
    # 76.AV joined by normalized name (Ромашка), 76.VA OK (Поставщик-ОК), and no 76.VA (Поставщик-БезВычета) are clean.
    assert len(osv003) == 2
    assert {f["account"] for f in osv003} == {"76.ВА/60.02"}
    assert report["summary"]["total_vat_mismatch_rub"] == "19000.00"


def test_osv001_split_same_contract_critical_and_cross_contract_high(tmp_path: Path) -> None:
    osv_csv = tmp_path / "osv_split.csv"
    osv_csv.write_text(
        "Счет;Контрагент;ИНН;Договор;Дата документа;Дебет;Кредит\n"
        "62.01;ООО Смешанный;7736207543;Дог 1;2026-10-01;100000;0\n"
        "62.02;ООО Смешанный;7736207543;Дог 1;2026-10-05;0;40000\n"
        "62.02;ООО Смешанный;7736207543;Дог 2;2026-10-10;0;25000\n",
        encoding="utf-8-sig",
    )
    out_dir = tmp_path / "split_out"
    code = mod.main(["--osv", str(osv_csv), "--as-of", "2026-12-11", "--out-dir", str(out_dir), "--strict"])
    assert code == 2
    report = json.loads((out_dir / "osv_60_62_audit.json").read_text(encoding="utf-8"))
    osv001 = [f for f in report["findings"] if f["rule_id"] == "OSV001"]
    assert len(osv001) == 2
    by_sev = {f["severity"]: f for f in osv001}
    assert set(by_sev.keys()) == {"critical", "high"}
    assert by_sev["critical"]["amount_rub"] == "40000.00"
    assert by_sev["high"]["amount_rub"] == "25000.00"
    assert "410 ГК РФ" in by_sev["high"]["message"]
    assert report["summary"]["total_offsettable_same_contract_rub"] == "40000.00"
    assert report["summary"]["total_offsettable_cross_contract_rub"] == "25000.00"
    assert report["summary"]["total_offsettable_rub"] == "65000.00"


def test_osv002_wrong_side_positive_balances(tmp_path: Path) -> None:
    osv_csv = tmp_path / "osv_wrong_side.csv"
    osv_csv.write_text(
        "Счет;Контрагент;ИНН;Договор;Дата документа;Дебет;Кредит\n"
        "62.01;ООО 6201 Кт;7736207543;Д1;2026-11-01;0;10000\n"
        "62.02;ООО 6202 Дт;7702070139;Д2;2026-11-01;20000;0\n"
        "60.01;ООО 6001 Дт;7728168971;Д3;2026-11-01;30000;0\n"
        "60.02;ООО 6002 Кт;7710140679;Д4;2026-11-01;0;40000\n",
        encoding="utf-8-sig",
    )
    out_dir = tmp_path / "ws_out"
    code = mod.main(["--osv", str(osv_csv), "--as-of", "2026-12-11", "--out-dir", str(out_dir), "--strict"])
    assert code == 2
    report = json.loads((out_dir / "osv_60_62_audit.json").read_text(encoding="utf-8"))
    osv002 = [f for f in report["findings"] if f["rule_id"] == "OSV002"]
    assert len(osv002) == 4
    assert all(f["severity"] == "high" for f in osv002)
    assert report["summary"]["total_wrong_side_balance_rub"] == "100000.00"
    assert report["summary"]["total_red_balance_rub"] == "0.00"


def test_osv003_default_22_122_for_2026_and_mixed_rate_portfolios(tmp_path: Path) -> None:
    osv_csv = tmp_path / "osv_mixed_vat.csv"
    osv_csv.write_text(
        "Счет;Контрагент;ИНН;Договор;Дата документа;Дебет;Кредит\n"
        "62.02;ООО Микс 20+22;7736207543;Дог 1;2025-12-20;0;120000\n"
        "62.02;ООО Микс 20+22;7736207543;Дог 1;2026-02-10;0;122000\n"
        "62.02;ООО Микс 22+10;7702070139;Дог А;2026-05-01;0;122000\n"
        "62.02;ООО Микс 22+10;7702070139;Дог Б;2026-05-02;0;110000\n"
        "62.02;ООО Нет 76АВ 2026;7728168971;Дог 2026;2026-10-01;0;122000\n"
        "62.02;ООО Нет 76АВ 2025;7710140679;Дог 2025;2025-12-15;0;120000\n",
        encoding="utf-8-sig",
    )
    vat_csv = tmp_path / "vat_mixed.csv"
    vat_csv.write_text(
        "Счет;Контрагент;ИНН;Дебет;Кредит\n"
        "76.АВ;ООО Микс 20+22;7736207543;42000;0\n"
        "76.АВ;ООО Микс 22+10;7702070139;32000;0\n",
        encoding="utf-8-sig",
    )
    out_dir = tmp_path / "mixed_out"
    code = mod.main([
        "--osv", str(osv_csv),
        "--vat-advances", str(vat_csv),
        "--as-of", "2026-12-11",
        "--out-dir", str(out_dir),
    ])
    assert code == 0
    report = json.loads((out_dir / "osv_60_62_audit.json").read_text(encoding="utf-8"))
    osv003 = {f["inn"]: f for f in report["findings"] if f["rule_id"] == "OSV003"}
    # Both mixed-rate portfolios pass with 0 findings; missing 76.AV uses 22/122 for 2026 and 20/120 for 2025.
    assert set(osv003.keys()) == {"7728168971", "7710140679"}
    assert osv003["7728168971"]["expected_rub"] == "22000.00"
    assert osv003["7710140679"]["expected_rub"] == "20000.00"


def test_cli_help_returns_zero() -> None:
    assert mod.main(["--help"]) == 0
    assert mod.main(["--nonexistent-bad-flag"]) == 1


def test_fractional_excel_datetime_serial_parsed() -> None:
    assert mod.parse_date_value("45214.60") == date(2023, 10, 15)
    assert mod.parse_date_value("45214,60") == date(2023, 10, 15)


def test_hierarchical_legal_entity_priority_balance_math_and_flat_counterparty(tmp_path: Path) -> None:
    osv_csv = tmp_path / "osv_hier_r2.csv"
    osv_csv.write_text(
        "Субконто;Показатели;Сальдо на конец периода;\n"
        ";;Дебет;Кредит\n"
        "62.01;БУ;350 000,00;\n"
        "Контракт-Сервис ООО;БУ;150 000,00;\n"
        "Основной;БУ;100 000,00;\n"
        "Счет-оферта № 5;БУ;50 000,00;\n"
        "Договор-Логистик ООО;БУ;120 000,00;\n"
        "  Поставка 2026;БУ;70 000,00;\n"
        "  Проект Б;БУ;50 000,00;\n"
        "ООО Контракт-Флэт (ИНН 7736207543);БУ;80 000,00;\n"
        "62.02;БУ;;100 000,00\n"
        "Контракт-Сервис ООО;БУ;;100 000,00\n"
        "Основной;БУ;;100 000,00\n"
        "Итого;БУ;350 000,00;100 000,00\n",
        encoding="utf-8-sig",
    )
    rows = mod.load_osv_rows(osv_csv)
    # 2 contracts for Контракт-Сервис (62.01) + 2 indented contracts for Договор-Логистик (62.01)
    # + 1 flat counterparty ООО Контракт-Флэт (62.01) + 1 contract for Контракт-Сервис (62.02) = 6 rows (no 2x!)
    assert len(rows) == 6
    by_cp = {}
    for r in rows:
        by_cp.setdefault(r.counterparty, []).append(r)
    assert "Контракт-Сервис ООО" in by_cp
    assert "Договор-Логистик ООО" in by_cp
    assert "ООО Контракт-Флэт" in by_cp
    assert sum((r.debit for r in by_cp["Контракт-Сервис ООО"]), Decimal("0")) == Decimal("150000.00")
    assert sum((r.credit for r in by_cp["Контракт-Сервис ООО"]), Decimal("0")) == Decimal("100000.00")
    assert by_cp["ООО Контракт-Флэт"][0].contract == "(без разбивки по договорам)"
    assert by_cp["ООО Контракт-Флэт"][0].debit == Decimal("80000.00")

    out_dir = tmp_path / "out_hier_r2"
    code = mod.main(["--osv", str(osv_csv), "--as-of", "2026-12-11", "--out-dir", str(out_dir)])
    assert code == 0
    report = json.loads((out_dir / "osv_60_62_audit.json").read_text(encoding="utf-8"))
    assert report["summary"]["total_offsettable_same_contract_rub"] == "100000.00"
    assert report["summary"]["by_rule"]["OSV005"] == 0


def test_strict_ooxml_multisheet_and_rph_skip(tmp_path: Path) -> None:
    xlsx_path = tmp_path / "strict_multi.xlsx"
    ns_main = "http://purl.oclc.org/ooxml/spreadsheetml/main"
    ns_rel = "http://purl.oclc.org/ooxml/officeDocument/relationships"
    ns_pkg = "http://schemas.openxmlformats.org/package/2006/relationships"
    wb_xml = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<workbook xmlns="{ns_main}" xmlns:r="{ns_rel}">'
        '<sheets>'
        '<sheet name="Cover" sheetId="1" r:id="rId1"/>'
        '<sheet name="OSV" sheetId="2" r:id="rId2"/>'
        '</sheets></workbook>'
    )
    rels_xml = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<Relationships xmlns="{ns_pkg}">'
        '<Relationship Id="rId1" Target="worksheets/sheet_cover.xml"/>'
        '<Relationship Id="rId2" Target="worksheets/sheet_data.xml"/>'
        '</Relationships>'
    )
    ss_xml = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<sst xmlns="{ns_main}">'
        '<si><t>ООО Альфа</t><rPh sb="0" eb="1"><t>PHONETIC</t></rPh></si>'
        '</sst>'
    )
    sheet1 = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<worksheet xmlns="{ns_main}"><sheetData>'
        '<row r="1"><c r="A1" t="inlineStr"><is><t>Титульный лист</t></is></c></row>'
        '</sheetData></worksheet>'
    )
    sheet2 = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<worksheet xmlns="{ns_main}"><sheetData>'
        '<row r="1">'
        '<c r="A1" t="inlineStr"><is><t>Счет</t></is></c>'
        '<c r="B1" t="inlineStr"><is><t>Контрагент</t></is></c>'
        '<c r="C1" t="inlineStr"><is><t>ИНН</t></is></c>'
        '<c r="D1" t="inlineStr"><is><t>Договор</t></is></c>'
        '<c r="E1" t="inlineStr"><is><t>Дебет</t></is></c>'
        '<c r="F1" t="inlineStr"><is><t>Кредит</t></is></c>'
        '</row>'
        '<row r="2">'
        '<c r="A2" t="inlineStr"><is><t>62.01</t></is></c>'
        '<c r="B2" t="s"><v>0</v></c>'
        '<c r="C2" t="inlineStr"><is><t>7736207543</t></is></c>'
        '<c r="D2" t="inlineStr"><is><t>Дог 1</t></is></c>'
        '<c r="E2"><v>50000</v></c>'
        '<c r="F2"><v>0</v></c>'
        '</row>'
        '</sheetData></worksheet>'
    )
    with zipfile.ZipFile(xlsx_path, "w") as zf:
        zf.writestr("xl/workbook.xml", wb_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        zf.writestr("xl/worksheets/sheet_cover.xml", sheet1)
        zf.writestr("xl/worksheets/sheet_data.xml", sheet2)

    rows = mod.load_osv_rows(xlsx_path)
    assert len(rows) == 1
    assert rows[0].counterparty == "ООО Альфа"
    assert rows[0].debit == Decimal("50000.00")
