from __future__ import annotations

import csv
import json
import sys
import zipfile
from datetime import date
from pathlib import Path
from xml.sax.saxutils import escape

import pytest

SKILL_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPTS_DIR = SKILL_ROOT / "scripts"
PUBLISHING_DIR = REPO_ROOT / "publishing"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
if str(PUBLISHING_DIR) not in sys.path:
    sys.path.insert(0, str(PUBLISHING_DIR))

import audit_crm_export as mod
try:
    import publish_gitverse
except ImportError:
    publish_gitverse = None  # type: ignore[assignment]


def _write_minimal_xlsx(path: Path, rows: list[list[str]]) -> None:
    """Build a minimal valid .xlsx zip using stdlib only (sharedStrings + sheet1)."""
    shared: list[str] = []
    shared_index: dict[str, int] = {}

    def get_ss_idx(text: str) -> int:
        if text not in shared_index:
            shared_index[text] = len(shared)
            shared.append(text)
        return shared_index[text]

    def col_letter(idx: int) -> str:
        res = ""
        n = idx + 1
        while n > 0:
            n, rem = divmod(n - 1, 26)
            res = chr(ord("A") + rem) + res
        return res

    sheet_rows_xml: list[str] = []
    for r_idx, row in enumerate(rows, start=1):
        cells_xml: list[str] = []
        for c_idx, val in enumerate(row):
            if val == "":
                continue
            ref = f"{col_letter(c_idx)}{r_idx}"
            if r_idx > 1 and val.isdigit():
                cells_xml.append(f'<c r="{ref}"><v>{escape(val)}</v></c>')
            else:
                s_idx = get_ss_idx(val)
                cells_xml.append(f'<c r="{ref}" t="s"><v>{s_idx}</v></c>')
        sheet_rows_xml.append(f'<row r="{r_idx}">{"".join(cells_xml)}</row>')

    ss_items = "".join(f"<si><t>{escape(s)}</t></si>" for s in shared)
    shared_strings_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        f'count="{len(shared)}" uniqueCount="{len(shared)}">{ss_items}</sst>'
    )
    sheet1_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(sheet_rows_xml)}</sheetData>'
        "</worksheet>"
    )

    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/sharedStrings.xml", shared_strings_xml.encode("utf-8"))
        zf.writestr("xl/worksheets/sheet1.xml", sheet1_xml.encode("utf-8"))


def test_crm001_corrupted_phones_scientific_and_invalid(tmp_path: Path) -> None:
    csv_path = tmp_path / "phones.csv"
    csv_path.write_text(
        "Название;Стадия;Сумма;Телефон;Ответственный;Дата изменения\n"
        "Сделка 1;Новый лид;10000;7,99E+10;Иванов;2026-04-10\n"
        "Сделка 2;Новый лид;20000;8.916E+10;Иванов;2026-04-10\n"
        "Сделка 3;Новый лид;30000;8916123;Иванов;2026-04-10\n"
        "Сделка 4;Новый лид;40000;нет телефона;Иванов;2026-04-10\n",
        encoding="utf-8",
    )
    report = mod.audit_crm_export(csv_path, tmp_path / "out", as_of=date(2026, 4, 15))
    crm001 = [f for f in report["findings"] if f["rule_id"] == "CRM001"]
    assert len(crm001) == 4
    assert all(f["severity"] == "critical" for f in crm001)
    raw_vals = {f["raw_value"] for f in crm001}
    assert "7,99E+10" in raw_vals
    assert "8.916E+10" in raw_vals
    assert "8916123" in raw_vals
    assert "нет телефона" in raw_vals


def test_crm002_transitive_union_find_duplicates(tmp_path: Path) -> None:
    # Row 2 links to Row 3 via phone (multi-phone cell), Row 3 links to Row 4 via email,
    # Row 4 links to Row 5 via INN -> all 4 rows must be in ONE cluster DUP-001.
    csv_path = tmp_path / "dups.csv"
    csv_path.write_text(
        "Название;Стадия;Сумма;Телефон;Email;ИНН;Ответственный;Дата изменения\n"
        "Заявка A;Новый лид;100000;8 (916) 111-22-33 / +7 495 000-11-22;a@corp.ru;;Иванов;2026-04-14\n"
        "Заявка B;Переговоры;150000;+79161112233;SHARED@CORP.RU;;Петров;2026-04-14\n"
        "Заявка C;КП;200000;+7 (926) 999-88-77;shared@corp.ru;7707083893;Иванов;2026-04-14\n"
        "Заявка D;Договор;250000;89035554433;d@corp.ru;7707083893;Сидоров;2026-04-14\n"
        "Уникальная E;Новый лид;50000;+79051234567;unique@other.ru;7710140679;Иванов;2026-04-14\n",
        encoding="utf-8",
    )
    report = mod.audit_crm_export(csv_path, tmp_path / "out", as_of=date(2026, 4, 15))
    clusters = report["duplicate_clusters"]
    assert len(clusters) == 1
    assert clusters[0]["cluster_id"] == "DUP-001"
    assert clusters[0]["row_numbers"] == [2, 3, 4, 5]
    assert clusters[0]["cluster_size"] == 4
    assert clusters[0]["cluster_total_amount"] == "700000.00"
    assert report["summary"]["by_rule"]["CRM002"] == 1


def test_crm003_stale_active_and_late_stage_zero(tmp_path: Path) -> None:
    csv_path = tmp_path / "stale.csv"
    csv_path.write_text(
        "Название;Стадия;Сумма;Телефон;Ответственный;Дата изменения\n"
        "Зависшая;Переговоры;120000;+79161110001;Иванов;2026-03-01\n"
        "Свежая нулевая КП;КП;0;+79161110002;Иванов;2026-04-12\n"
        "Старая закрытая;Успешно реализовано;500000;+79161110003;Иванов;2025-12-01\n"
        "Старая проваленная;Сделка провалена;100000;+79161110004;Иванов;2025-11-01\n",
        encoding="utf-8",
    )
    report = mod.audit_crm_export(csv_path, tmp_path / "out", stale_days=14, as_of=date(2026, 4, 15))
    crm003 = [f for f in report["findings"] if f["rule_id"] == "CRM003"]
    assert len(crm003) == 2
    assert report["summary"]["stale_deals_count"] == 1
    assert report["summary"]["late_stage_zero_amount_count"] == 1


def test_crm004_utm_broken_and_revenue_concentration(tmp_path: Path) -> None:
    csv_path = tmp_path / "utm.csv"
    csv_path.write_text(
        "Название;Стадия;Сумма;Телефон;Ответственный;Дата изменения;UTM_SOURCE;UTM_MEDIUM;UTM_CAMPAIGN\n"
        "Сделка 1;Новый лид;100000;+79161110001;Иванов;2026-04-14;%D0%AF%D0%BD%D0%B4%D0%B5%D0%BA%D1%81;cpc;camp1\n"
        "Сделка 2;Новый лид;100000;+79161110002;Иванов;2026-04-14;yаndex;cpc;camp2\n"
        "Сделка 3;Новый лид;300000;+79161110003;Иванов;2026-04-14;;cpc;camp3\n",
        encoding="utf-8",
    )
    report = mod.audit_crm_export(csv_path, tmp_path / "out", as_of=date(2026, 4, 15))
    crm004 = [f for f in report["findings"] if f["rule_id"] == "CRM004"]
    # 1 url_encoded + 1 mixed_cyrillic_latin + 1 orphan medium/campaign + 1 aggregate concentration (60%)
    assert len(crm004) == 4
    assert report["summary"]["no_utm_revenue_share_pct"] == "60.00"


def test_crm005_unassigned_and_won_zero_amount(tmp_path: Path) -> None:
    csv_path = tmp_path / "crm005.csv"
    csv_path.write_text(
        "Название;Стадия;Сумма;Телефон;Ответственный;Дата изменения\n"
        "Ничья сделка;Новый лид;50000;+79161110001;;2026-04-14\n"
        "Выигранная без денег;Сделка успешна;0;+79161110002;Иванов;2026-04-14\n"
        "WON negative;WON;-100;+79161110003;Иванов;2026-04-14\n",
        encoding="utf-8",
    )
    report = mod.audit_crm_export(csv_path, tmp_path / "out", as_of=date(2026, 4, 15))
    crm005 = [f for f in report["findings"] if f["rule_id"] == "CRM005"]
    assert len(crm005) == 3
    assert report["summary"]["unassigned_deals_count"] == 1
    assert report["summary"]["won_zero_amount_count"] == 2


def test_crm006_malformed_row_delimiter_shift(tmp_path: Path) -> None:
    csv_path = tmp_path / "malformed.csv"
    csv_path.write_text(
        "Название;Стадия;Сумма;Телефон;Ответственный;Дата изменения\n"
        "Нормальная;Новый лид;10000;+79161110001;Иванов;2026-04-14\n"
        "Сломанная; лишняя точка с запятой;Новый лид;20000;+79161110002;Иванов;2026-04-14\n",
        encoding="utf-8",
    )
    report = mod.audit_crm_export(csv_path, tmp_path / "out", as_of=date(2026, 4, 15))
    assert report["summary"]["malformed_rows"] == 1
    assert report["summary"]["by_rule"]["CRM006"] == 1


def test_cp1251_amocrm_headers_autodetect(tmp_path: Path) -> None:
    csv_path = tmp_path / "amocrm_cp1251.csv"
    content = (
        "Сделка;Этап сделки;Бюджет;Рабочий телефон;Ответственный;Дата обновления\n"
        "Внедрение amoCRM;Переговоры;250 000,50;8 (926) 333-44-55;Петрова;10.04.2026\n"
    )
    csv_path.write_bytes(content.encode("cp1251"))
    report = mod.audit_crm_export(csv_path, tmp_path / "out", as_of=date(2026, 4, 15))
    assert report["detected_encoding"] == "cp1251"
    assert report["crm_platform_guess"] == "amocrm"
    assert report["summary"]["total_pipeline_amount"] == "250000.50"
    assert report["summary"]["findings_total"] == 0


def test_stdlib_xlsx_reader_fixture(tmp_path: Path) -> None:
    xlsx_path = tmp_path / "deals.xlsx"
    _write_minimal_xlsx(
        xlsx_path,
        [
            ["Название", "Стадия", "Сумма", "Телефон", "Email", "Ответственный", "Дата изменения"],
            ["ООО Ромашка", "Счёт", "0", "7,99E+10", "rom@corp.ru", "Иванов", "2026-03-01"],
            ["ООО Лютик", "Успешно реализовано", "180000", "8 (916) 777-66-55", "lut@corp.ru", "Петрова", "2026-04-12"],
        ],
    )
    report = mod.audit_crm_export(xlsx_path, tmp_path / "out", stale_days=14, as_of=date(2026, 4, 15))
    assert report["detected_format"] == "xlsx"
    assert report["summary"]["valid_rows"] == 2
    assert report["summary"]["won_revenue_amount"] == "180000.00"
    assert report["summary"]["by_rule"]["CRM001"] == 1
    assert report["summary"]["by_rule"]["CRM003"] == 2  # stale + late-stage 0


def test_cleaned_reimport_csv_verification(tmp_path: Path) -> None:
    csv_path = tmp_path / "reimport_src.csv"
    csv_path.write_text(
        "Название;Стадия;Сумма;Телефон;Email;Ответственный;Дата изменения;UTM_SOURCE;UTM_MEDIUM;UTM_CAMPAIGN\n"
        "Лид 1;Новый лид;50000;8 (916) 222-33-44;test@ex.ru;Иванов;2026-04-14;%D0%AF%D0%BD%D0%B4%D0%B5%D0%BA%D1%81;CPC;Spring 2026\n"
        "Лид 2;Новый лид;60000;+7 916 222 33 44;other@ex.ru;Петров;2026-04-14;vk;cpc;retarget\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    mod.audit_crm_export(csv_path, out_dir, as_of=date(2026, 4, 15))
    reimport_path = out_dir / "crm_cleaned_reimport.csv"
    raw_bytes = reimport_path.read_bytes()
    assert raw_bytes.startswith(b"\xef\xbb\xbf")  # UTF-8-sig BOM

    with reimport_path.open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.reader(fh, delimiter=";"))
    assert rows[0][-1] == "duplicate_cluster_id"
    assert rows[1][3] == "+79162223344"
    assert rows[1][7] == "яндекс"
    assert rows[1][8] == "cpc"
    assert rows[1][9] == "spring_2026"
    assert rows[1][-1] == "DUP-001"
    assert rows[2][-1] == "DUP-001"

    # Round-trip check: re-auditing crm_cleaned_reimport.csv produces 0 CRM001 phone errors
    roundtrip_report = mod.audit_crm_export(reimport_path, tmp_path / "out_rt", as_of=date(2026, 4, 15))
    assert roundtrip_report["summary"]["by_rule"]["CRM001"] == 0


def test_csv_formula_injection_protection(tmp_path: Path) -> None:
    assert mod.sanitize_csv_cell("=HYPERLINK(\"http://evil\")") == "'=HYPERLINK(\"http://evil\")"
    assert mod.sanitize_csv_cell("+1+1") == "'+1+1"
    assert mod.sanitize_csv_cell("@SUM(A1:A2)") == "'@SUM(A1:A2)"
    assert mod.sanitize_csv_cell("-cmd|' /C calc'!A0") == "'-cmd|' /C calc'!A0"
    assert mod.sanitize_csv_cell("\t=1+1") == "'\t=1+1"
    assert mod.sanitize_csv_cell("\r=1+1") == "'\r=1+1"
    # Valid negative numbers and normalized phones must remain clean
    assert mod.sanitize_csv_cell("-1500.50") == "-1500.50"
    assert mod.sanitize_csv_cell("-42") == "-42"
    assert mod.sanitize_csv_cell("+79161112233") == "+79161112233"
    assert mod.sanitize_csv_cell("+79161112233, +74950001122") == "+79161112233, +74950001122"

    csv_path = tmp_path / "inject.csv"
    csv_path.write_text(
        "Название;Стадия;Сумма;Телефон;Ответственный;Дата изменения\n"
        "=CMD|' /C calc'!A0;Новый лид;-500.25;+79161112233;@evil;2026-04-14\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    mod.audit_crm_export(csv_path, out_dir, as_of=date(2026, 4, 15))
    with (out_dir / "crm_cleaned_reimport.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.reader(fh, delimiter=";"))
    assert rows[1][0].startswith("'")
    assert rows[1][2] == "-500.25"
    assert rows[1][4] == "'@evil"


def test_cli_clean_pass_exit_0_even_strict(tmp_path: Path) -> None:
    csv_path = tmp_path / "clean.csv"
    csv_path.write_text(
        "Название;Стадия;Сумма;Телефон;Email;ИНН;Ответственный;Дата изменения;UTM_SOURCE;UTM_MEDIUM;UTM_CAMPAIGN\n"
        "ООО Чистая сделка;Переговоры;150000;+7 (916) 100-20-30;clean@biz.ru;7707083893;Иванов;2026-04-14;yandex;cpc;brand\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = mod.main([
        "--input", str(csv_path),
        "--out-dir", str(out_dir),
        "--as-of", "2026-04-15",
        "--strict",
    ])
    assert rc == 0
    data = json.loads((out_dir / "crm_export_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["findings_total"] == 0


def test_cli_strict_exit_2_on_critical_or_high(tmp_path: Path) -> None:
    csv_path = tmp_path / "bad.csv"
    csv_path.write_text(
        "Название;Стадия;Сумма;Телефон;Ответственный;Дата изменения\n"
        "Битый телефон;Новый лид;50000;7,99E+10;Иванов;2026-04-14\n",
        encoding="utf-8",
    )
    rc = mod.main([
        "--input", str(csv_path),
        "--out-dir", str(tmp_path / "out"),
        "--as-of", "2026-04-15",
        "--strict",
    ])
    assert rc == 2


def test_cli_invalid_input_exit_1(tmp_path: Path) -> None:
    # Missing file
    assert mod.main(["--input", str(tmp_path / "missing.csv"), "--out-dir", str(tmp_path / "out")]) == 1
    # Bad --as-of format
    csv_path = tmp_path / "ok.csv"
    csv_path.write_text("Название;Стадия\nA;Новый\n", encoding="utf-8")
    assert mod.main(["--input", str(csv_path), "--as-of", "15-04-2026", "--out-dir", str(tmp_path / "out")]) == 1
    # Unrecognized headers
    weird = tmp_path / "weird.csv"
    weird.write_text("foo;bar;baz\n1;2;3\n", encoding="utf-8")
    assert mod.main(["--input", str(weird), "--out-dir", str(tmp_path / "out")]) == 1
    # Invalid CLI flag -> exit 1; --help -> exit 0
    assert mod.main(["--bad-flag"]) == 1
    assert mod.main(["--help"]) == 0


def test_multiline_quoted_csv_and_secondary_phone_clearing(tmp_path: Path) -> None:
    csv_path = tmp_path / "multiline.csv"
    csv_path.write_text(
        'Название;Стадия;Сумма;Телефон;Мобильный телефон;Комментарий;Ответственный;Дата изменения\n'
        '"ООО Альфа";Переговоры;150000|RUB;8 (495) 111-22-33 доб. 105;8 (916) 222-33-44;"Адрес:\nМосква, ул. Ленина 1";Иванов;2026-04-14\n',
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    report = mod.audit_crm_export(csv_path, out_dir, as_of=date(2026, 4, 15))
    assert report["summary"]["malformed_rows"] == 0
    assert report["summary"]["by_rule"]["CRM001"] == 0
    assert report["summary"]["by_rule"]["CRM006"] == 0
    assert report["summary"]["total_pipeline_amount"] == "150000.00"

    with (out_dir / "crm_cleaned_reimport.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.reader(fh, delimiter=";"))
    assert rows[1][3] == "+74951112233, +79162223344"
    assert rows[1][4] == ""  # secondary phone column cleared after consolidation


def test_bitrix24_currency_suffixes_and_stage_classification() -> None:
    from decimal import Decimal

    assert mod.parse_decimal_amount("150000|RUB") == Decimal("150000.00")
    assert mod.parse_decimal_amount("12 500,50|USD") == Decimal("12500.50")
    assert mod.parse_decimal_amount("3000|EUR") == Decimal("3000.00")
    assert mod.parse_decimal_amount("4200|BYN") == Decimal("4200.00")
    assert mod.parse_decimal_amount("990000|KZT") == Decimal("990000.00")
    assert mod.parse_decimal_amount("#N/A") == Decimal("0.00")

    assert mod.classify_stage("Счёт (не оплачено)") == ("active", True)
    assert mod.classify_stage("Оплачено") == ("won", False)
    assert mod.classify_stage("Расчет стоимости") == ("active", False)
    assert mod.classify_stage("Выставлен счёт") == ("active", True)


def test_b2b_extensions_multi_email_and_closed_won_repeat_orders(tmp_path: Path) -> None:
    csv_path = tmp_path / "b2b.csv"
    csv_path.write_text(
        "Название;Стадия;Сумма;Телефон;Email;ИНН;Ответственный;Дата изменения\n"
        "Повторный заказ #1;Успешно реализовано;500000;+7 (495) 123-45-67 доб. 105;sales@b2b.ru;7707083893;Иванов;2026-01-15\n"
        "Повторный заказ #2;Успешно реализовано;600000;8 (495) 123-45-67 ext. 208;sales@b2b.ru;7707083893;Иванов;2026-02-20\n"
        "Активная сделка 1;Новый лид;100000;+7 (916) 555-66-77;a@corp.ru, shared@corp.ru;;Петров;2026-04-14\n"
        "Активная сделка 2;Переговоры;120000;+7 (926) 888-99-00;shared@corp.ru, b@corp.ru;;Сидоров;2026-04-14\n",
        encoding="utf-8",
    )
    report = mod.audit_crm_export(csv_path, tmp_path / "out", as_of=date(2026, 4, 15))
    assert report["summary"]["by_rule"]["CRM001"] == 0
    # Only the 2 open/active deals cluster via shared@corp.ru; closed-won repeat orders are NOT flagged!
    assert len(report["duplicate_clusters"]) == 1
    assert report["duplicate_clusters"][0]["row_numbers"] == [4, 5]


def test_xlsx_workbook_sheet_ordering_and_formula_error_na(tmp_path: Path) -> None:
    xlsx_path = tmp_path / "ordered.xlsx"
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets>'
        '<sheet name="Сделки" sheetId="2" r:id="rId2"/>'
        '<sheet name="Заметки" sheetId="1" r:id="rId1"/>'
        '</sheets>'
        '</workbook>'
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>'
        '</Relationships>'
    )
    sheet1_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Служебная заметка</t></is></c></row></sheetData>'
        '</worksheet>'
    )
    sheet2_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<sheetData>'
        '<row r="1">'
        '<c r="A1" t="inlineStr"><is><t>Название</t></is></c>'
        '<c r="B1" t="inlineStr"><is><t>Стадия</t></is></c>'
        '<c r="C1" t="inlineStr"><is><t>Сумма</t></is></c>'
        '<c r="D1" t="inlineStr"><is><t>Телефон</t></is></c>'
        '<c r="E1" t="inlineStr"><is><t>Ответственный</t></is></c>'
        '<c r="F1" t="inlineStr"><is><t>Дата изменения</t></is></c>'
        '</row>'
        '<row r="2">'
        '<c r="A2" t="inlineStr"><is><t>Сделка с формулой</t></is></c>'
        '<c r="B2" t="inlineStr"><is><t>Новый лид</t></is></c>'
        '<c r="C2" t="e"><v>#N/A</v></c>'
        '<c r="D2" t="e"><v>#N/A</v></c>'
        '<c r="E2" t="inlineStr"><is><t>Иванов</t></is></c>'
        '<c r="F2" t="inlineStr"><is><t>2026-04-14</t></is></c>'
        '</row>'
        '</sheetData>'
        '</worksheet>'
    )
    with zipfile.ZipFile(xlsx_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet1_xml)
        zf.writestr("xl/worksheets/sheet2.xml", sheet2_xml)

    report = mod.audit_crm_export(xlsx_path, tmp_path / "out_xlsx", as_of=date(2026, 4, 15))
    assert report["summary"]["valid_rows"] == 1
    assert report["summary"]["by_rule"]["CRM001"] == 0
    assert report["summary"]["total_pipeline_amount"] == "0.00"


def test_sample_file_end_to_end(tmp_path: Path) -> None:
    sample_csv = SKILL_ROOT / "examples" / "crm_deals_sample.csv"
    report = mod.audit_crm_export(sample_csv, tmp_path / "out", stale_days=14, as_of=date(2026, 4, 15))
    by_rule = report["summary"]["by_rule"]
    for i in range(1, 7):
        assert by_rule[f"CRM00{i}"] >= 1, f"Expected at least 1 finding for CRM00{i}"


def test_publish_gitverse_render_manifests() -> None:
    if publish_gitverse is None:
        pytest.skip("publishing/ not present in standalone public export")
    templates_dir = REPO_ROOT / "publishing" / "b24-amo-crm-export-audit"
    rendered = publish_gitverse.render_manifests(
        templates_dir,
        "Nvd147",
        skill_slug="b24-amo-crm-export-audit",
    )
    assert set(rendered.keys()) == {"ru", "en"}
    for loc in ("ru", "en"):
        data = rendered[loc]
        assert data["name"] == "b24-amo-crm-export-audit"
        assert data["category"] == "Productivity"
        assert data["author"] == "Nvd147"
        assert "Nvd147/agent-skills/b24-amo-crm-export-audit" in data["skill_link"]
        assert "<YOUR_GITVERSE_USERNAME>" not in json.dumps(data, ensure_ascii=False)


def test_crm006_quarantined_rows_excluded_from_reimport_and_idempotent_roundtrip(tmp_path: Path) -> None:
    csv_path = tmp_path / "with_malformed.csv"
    csv_path.write_text(
        "Название;Стадия;Сумма;Телефон;Ответственный;Дата изменения;utm_source_clean\n"
        "Сделка A;Новый лид;50000;8 (916) 111-22-33;Иванов;2026-04-14;\n"
        "Сделка B;Переговоры;60000;+7 916 111 22 33;Петров;2026-04-14;\n"
        "Сломанная;лишняя;колонка;Новый лид;20000;+79161110002;Иванов;2026-04-14\n",
        encoding="utf-8",
    )
    out1 = tmp_path / "out1"
    report1 = mod.audit_crm_export(csv_path, out1, as_of=date(2026, 4, 15))
    assert report1["summary"]["malformed_rows"] == 1
    assert report1["summary"]["quarantined_rows_count"] == 1
    assert report1["detected_encoding"] == "utf-8"
    assert not Path(report1["input_file"]).is_absolute()

    reimport_path = out1 / "crm_cleaned_reimport.csv"
    quarantined_path = out1 / "crm_quarantined_rows.csv"
    assert quarantined_path.exists()

    with reimport_path.open("r", encoding="utf-8-sig", newline="") as fh:
        reimport_rows = list(csv.reader(fh, delimiter=";"))
    assert len(reimport_rows) == 3  # header + 2 valid rows only (malformed excluded)
    assert reimport_rows[0].count("duplicate_cluster_id") == 1
    assert reimport_rows[1][-1] == "DUP-001"
    assert reimport_rows[2][-1] == "DUP-001"

    with quarantined_path.open("r", encoding="utf-8-sig", newline="") as fh:
        q_rows = list(csv.reader(fh, delimiter=";"))
    assert len(q_rows) == 2  # header + 1 quarantined row
    assert q_rows[1][0] == "4"
    assert q_rows[1][1] == "7"  # expected
    assert q_rows[1][2] == "8"  # actual (untruncated)
    assert "2026-04-14" in q_rows[1]

    # Idempotent round-trip: re-auditing crm_cleaned_reimport.csv does not duplicate columns
    out2 = tmp_path / "out2"
    report2 = mod.audit_crm_export(reimport_path, out2, as_of=date(2026, 4, 15))
    assert report2["summary"]["malformed_rows"] == 0
    with (out2 / "crm_cleaned_reimport.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rt_rows = list(csv.reader(fh, delimiter=";"))
    assert rt_rows[0] == reimport_rows[0]
    assert rt_rows[0].count("duplicate_cluster_id") == 1
    assert rt_rows[0].count("utm_source_clean") == 1


def test_phone_extension_and_unparseable_secondary_token_preserved(tmp_path: Path) -> None:
    csv_path = tmp_path / "phone_notes.csv"
    csv_path.write_text(
        "Название;Стадия;Сумма;Телефон;Ответственный;Дата изменения\n"
        "Офис;Переговоры;100000;8 (495) 111-22-33 доб. 105;Иванов;2026-04-14\n"
        "Смешанный;Переговоры;120000;+7 (916) 222-33-44; 12345;Петров;2026-04-14\n",
        encoding="utf-8",
    )
    # Note: quote the semicolon inside phone cell for row 2
    csv_path.write_text(
        'Название;Стадия;Сумма;Телефон;Ответственный;Дата изменения\n'
        'Офис;Переговоры;100000;8 (495) 111-22-33 доб. 105;Иванов;2026-04-14\n'
        'Смешанный;Переговоры;120000;"+7 (916) 222-33-44; 12345";Петров;2026-04-14\n',
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    report = mod.audit_crm_export(csv_path, out_dir, as_of=date(2026, 4, 15))
    crm001 = [f for f in report["findings"] if f["rule_id"] == "CRM001"]
    assert len(crm001) == 1
    assert crm001[0]["raw_value"] == "12345"

    with (out_dir / "crm_cleaned_reimport.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.reader(fh, delimiter=";"))
    assert "phone_notes" in rows[0]
    notes_idx = rows[0].index("phone_notes")
    assert rows[1][3] == "+74951112233"
    assert "доб. 105" in rows[1][notes_idx]
    assert rows[2][3] == "+79162223344"
    assert "12345" in rows[2][notes_idx]


def test_utm_homoglyph_normalization_and_zero_inn_rejection(tmp_path: Path) -> None:
    assert mod.normalize_inn("0000000000") == ""
    assert mod.normalize_inn("000000000000") == ""
    cleaned, issues = mod.inspect_utm("y\u0430ndex")
    assert cleaned == "yandex"
    assert "mixed_cyrillic_latin" in issues

    csv_path = tmp_path / "homoglyph_inn.csv"
    csv_path.write_text(
        "Название;Стадия;Сумма;Телефон;ИНН;Ответственный;Дата изменения;UTM_SOURCE\n"
        "Сделка 1;Новый лид;10000;+79161110001;0000000000;Иванов;2026-04-14;y\u0430ndex\n"
        "Сделка 2;Новый лид;20000;+79161110002;0000000000;Петров;2026-04-14;google\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    report = mod.audit_crm_export(csv_path, out_dir, as_of=date(2026, 4, 15))
    assert report["duplicate_clusters"] == []
    with (out_dir / "crm_cleaned_reimport.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.reader(fh, delimiter=";"))
    assert rows[1][7] == "yandex"


def test_header_currency_suffixes_quoted_delim_and_xlsx_rph_skip(tmp_path: Path) -> None:
    csv_path = tmp_path / "comma_quoted.csv"
    csv_path.write_text(
        'Название,"Сумма, руб.",Стадия,Телефон,Ответственный,Дата изменения\n'
        '"ООО; Рога; и; Копыта",150000,Переговоры,+79161112233,Иванов,2026-04-14\n',
        encoding="utf-8",
    )
    report = mod.audit_crm_export(csv_path, tmp_path / "out_csv", as_of=date(2026, 4, 15))
    assert report["detected_delimiter"] == ","
    assert report["detected_encoding"] == "utf-8"
    assert report["summary"]["total_pipeline_amount"] == "150000.00"

    # XLSX with <rPh> phonetic run inside <si>
    xlsx_path = tmp_path / "rph.xlsx"
    ss_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="4" uniqueCount="4">'
        '<si><t>Название</t><rPh sb="0" eb="1"><t>PHONETIC</t></rPh></si>'
        '<si><t>Стадия</t></si>'
        '<si><t>Бюджет (руб)</t></si>'
        '<si><t>Сделка 1</t><rPh sb="0" eb="1"><t>FURIGANA</t></rPh></si>'
        '</sst>'
    )
    sheet1_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<sheetData>'
        '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c></row>'
        '<row r="2"><c r="A2" t="s"><v>3</v></c><c r="B2" t="inlineStr"><is><t>Переговоры</t><rPh sb="0" eb="1"><t>SKIPME</t></rPh></is></c><c r="C2"><v>75000</v></c></row>'
        '</sheetData>'
        '</worksheet>'
    )
    with zipfile.ZipFile(xlsx_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/sharedStrings.xml", ss_xml.encode("utf-8"))
        zf.writestr("xl/worksheets/sheet1.xml", sheet1_xml.encode("utf-8"))

    rows = mod.read_xlsx_stdlib(xlsx_path)
    assert rows[0] == ["Название", "Стадия", "Бюджет (руб)"]
    assert rows[1] == ["Сделка 1", "Переговоры", "75000"]
    xlsx_report = mod.audit_crm_export(xlsx_path, tmp_path / "out_xlsx", as_of=date(2026, 4, 15))
    assert xlsx_report["summary"]["total_pipeline_amount"] == "75000.00"
