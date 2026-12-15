from __future__ import annotations

import csv
import json
import sys
from decimal import Decimal
from pathlib import Path

import pytest

SKILL_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = SKILL_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_npd_risks as mod  # noqa: E402


def make_valid_inn12(prefix10: str) -> str:
    digits = [int(c) for c in prefix10]
    w11 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    w12 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    c11 = (sum(a * b for a, b in zip(digits, w11)) % 11) % 10
    digits.append(c11)
    c12 = (sum(a * b for a, b in zip(digits, w12)) % 11) % 10
    digits.append(c12)
    return "".join(str(d) for d in digits)


def test_inn12_checksum_validation() -> None:
    valid_inn = make_valid_inn12("7701234567")
    ok, _ = mod.validate_individual_inn_12(valid_inn)
    assert ok is True

    bad_last = valid_inn[:-1] + str((int(valid_inn[-1]) + 1) % 10)
    ok_bad, reason = mod.validate_individual_inn_12(bad_last)
    assert ok_bad is False
    assert "mod 11" in reason

    ok_10, _ = mod.validate_individual_inn_12("7707083893")
    assert ok_10 is False

    ok_zero, _ = mod.validate_individual_inn_12("000000000000")
    assert ok_zero is False


def test_npd001_former_and_active_employees(tmp_path: Path) -> None:
    inn_active = make_valid_inn12("7702000001")
    inn_recent = make_valid_inn12("7702000002")
    inn_old = make_valid_inn12("7702000003")

    emp_csv = tmp_path / "employees.csv"
    emp_csv.write_text(
        "\n".join(
            [
                "ИНН;ФИО;Дата увольнения",
                f"{inn_active};Активный Сотрудник;",
                f"{inn_recent};Недавний Сотрудник;2024-06-01",
                f"{inn_old};Давний Сотрудник;2024-01-01",
            ]
        ),
        encoding="utf-8",
    )

    pay_csv = tmp_path / "payments.csv"
    pay_csv.write_text(
        "\n".join(
            [
                "ИНН;ФИО;Дата;Сумма;Назначение;Номер чека",
                f"{inn_active};Активный Сотрудник;2026-02-01;50000.00;Услуги по акту 1;c1",
                f"{inn_recent};Недавний Сотрудник;2026-02-01;70000.00;Услуги по акту 2;c2",
                f"{inn_old};Давний Сотрудник;2026-02-01;80000.00;Услуги по акту 3;c3",
            ]
        ),
        encoding="utf-8",
    )

    out_dir = tmp_path / "out"
    rc = mod.main(
        [
            "--payments",
            str(pay_csv),
            "--former-employees",
            str(emp_csv),
            "--audit-date",
            "2026-03-01",
            "--out-dir",
            str(out_dir),
            "--strict",
        ]
    )
    assert rc == 2

    data = json.loads((out_dir / "npd_risk_audit.json").read_text(encoding="utf-8"))
    npd001 = [f for f in data["findings"] if f["rule_id"] == "NPD001"]
    assert len(npd001) == 2
    flagged_inns = {f["inn"] for f in npd001}
    assert flagged_inns == {inn_active, inn_recent}
    assert all(f["severity"] == "critical" for f in npd001)


def test_npd002_annual_limit_boundaries(tmp_path: Path) -> None:
    inn_crit = make_valid_inn12("7703000001")
    inn_exact_limit = make_valid_inn12("7703000002")
    inn_warn = make_valid_inn12("7703000003")
    inn_ok = make_valid_inn12("7703000004")

    pay_csv = tmp_path / "payments.csv"
    pay_csv.write_text(
        "\n".join(
            [
                "ИНН;ФИО;Дата;Сумма;Назначение",
                f"{inn_crit};Превысил;2026-01-15;1200000.00;Акт 1",
                f"{inn_crit};Превысил;2026-02-15;1200000.01;Акт 2",
                f"{inn_exact_limit};Ровно 2.4М;2026-01-15;2400000.00;Акт 3",
                f"{inn_warn};Порог 2.1М;2026-01-15;2100000.00;Акт 4",
                f"{inn_ok};Ниже 2.1М;2026-01-15;2099999.99;Акт 5",
            ]
        ),
        encoding="utf-8",
    )

    out_dir = tmp_path / "out"
    rc = mod.main(["--payments", str(pay_csv), "--out-dir", str(out_dir)])
    assert rc == 0

    data = json.loads((out_dir / "npd_risk_audit.json").read_text(encoding="utf-8"))
    by_inn = {f["inn"]: f for f in data["findings"] if f["rule_id"] == "NPD002"}
    assert by_inn[inn_crit]["severity"] == "critical"
    assert by_inn[inn_crit]["evidence"]["excess"] == "0.01"
    assert by_inn[inn_exact_limit]["severity"] == "high"
    assert by_inn[inn_warn]["severity"] == "high"
    assert inn_ok not in by_inn


def test_npd003_order_838n_macro_indicator_threshold(tmp_path: Path) -> None:
    def run_with_count(n_contractors: int, tag: str) -> dict:
        lines = ["ИНН;ФИО;Дата;Сумма;Назначение"]
        for i in range(1, n_contractors + 1):
            inn = make_valid_inn12(f"7704{i:06d}")
            # 4 distinct months (> 3), 40,000 RUB/month (> 35,000)
            for m, amt in [(1, "38000.00"), (2, "42000.00"), (3, "39000.00"), (4, "45000.00")]:
                lines.append(f"{inn};Исполнитель {i};2026-0{m}-15;{amt};Услуги по акту {i}-{m}")
        p = tmp_path / f"pay_{tag}.csv"
        p.write_text("\n".join(lines), encoding="utf-8")
        out_dir = tmp_path / f"out_{tag}"
        rc = mod.main(["--payments", str(p), "--out-dir", str(out_dir), "--strict"])
        data = json.loads((out_dir / "npd_risk_audit.json").read_text(encoding="utf-8"))
        return {"rc": rc, "data": data}

    res_35 = run_with_count(35, "35")
    assert res_35["data"]["summary"]["order_838n_qualifying_count"] == 35
    assert res_35["data"]["summary"]["order_838n_triggered"] is False
    assert res_35["data"]["summary"]["findings_by_rule"]["NPD003"] == 0

    res_36 = run_with_count(36, "36")
    assert res_36["rc"] == 2
    assert res_36["data"]["summary"]["order_838n_qualifying_count"] == 36
    assert res_36["data"]["summary"]["order_838n_triggered"] is True
    npd003 = [f for f in res_36["data"]["findings"] if f["rule_id"] == "NPD003"]
    assert len(npd003) == 1
    assert npd003[0]["severity"] == "critical"
    assert npd003[0]["inn"] == "COMPANY"


def test_npd004_fixed_amount_and_twice_monthly_rhythm(tmp_path: Path) -> None:
    inn_fixed = make_valid_inn12("7705000001")
    inn_rhythm = make_valid_inn12("7705000002")
    inn_varied = make_valid_inn12("7705000003")

    pay_csv = tmp_path / "payments.csv"
    pay_csv.write_text(
        "\n".join(
            [
                "ИНН;ФИО;Дата;Сумма;Назначение",
                # Fixed within <= 3% spread across 3 consecutive months
                f"{inn_fixed};Фикс Исполнитель;2026-01-20;100000.00;Акт 1",
                f"{inn_fixed};Фикс Исполнитель;2026-02-20;101500.00;Акт 2",
                f"{inn_fixed};Фикс Исполнитель;2026-03-20;99000.00;Акт 3",
                # Twice-monthly salary rhythm with varying amounts
                f"{inn_rhythm};Ритм Исполнитель;2026-01-10;20000.00;Акт 1a",
                f"{inn_rhythm};Ритм Исполнитель;2026-01-25;35000.00;Акт 1b",
                f"{inn_rhythm};Ритм Исполнитель;2026-02-10;40000.00;Акт 2a",
                f"{inn_rhythm};Ритм Исполнитель;2026-02-25;60000.00;Акт 2b",
                f"{inn_rhythm};Ритм Исполнитель;2026-03-10;15000.00;Акт 3a",
                f"{inn_rhythm};Ритм Исполнитель;2026-03-25;25000.00;Акт 3b",
                # Varied amounts (> 3% spread) and once per month -> clean
                f"{inn_varied};Проектный Исполнитель;2026-01-18;30000.00;Акт 1",
                f"{inn_varied};Проектный Исполнитель;2026-02-12;85000.00;Акт 2",
                f"{inn_varied};Проектный Исполнитель;2026-03-27;45000.00;Акт 3",
            ]
        ),
        encoding="utf-8",
    )

    out_dir = tmp_path / "out"
    rc = mod.main(["--payments", str(pay_csv), "--out-dir", str(out_dir)])
    assert rc == 0

    data = json.loads((out_dir / "npd_risk_audit.json").read_text(encoding="utf-8"))
    npd004 = {f["inn"]: f for f in data["findings"] if f["rule_id"] == "NPD004"}
    assert inn_fixed in npd004
    assert inn_rhythm in npd004
    assert inn_varied not in npd004
    assert npd004[inn_fixed]["severity"] == "high"


def test_npd005_labor_stop_phrases(tmp_path: Path) -> None:
    inn = make_valid_inn12("7706000001")
    pay_csv = tmp_path / "payments.csv"
    pay_csv.write_text(
        "\n".join(
            [
                "ИНН;ФИО;Дата;Сумма;Назначение",
                f"{inn};Тестовый;2026-01-15;50000.00;Выплата заработной платы и аванс",
                f"{inn};Тестовый;2026-02-15;55000.00;Оклад, отпускные и премия по должности в штате",
                f"{inn};Тестовый;2026-03-15;48000.00;Оплата за смены и за отработанный месяц",
                f"{inn};Тестовый;2026-04-15;60000.00;Оплата по договору ГПХ № 10, акт № 4 (верстка лендинга)",
            ]
        ),
        encoding="utf-8",
    )

    out_dir = tmp_path / "out"
    rc = mod.main(["--payments", str(pay_csv), "--out-dir", str(out_dir), "--strict"])
    assert rc == 2

    data = json.loads((out_dir / "npd_risk_audit.json").read_text(encoding="utf-8"))
    npd005 = [f for f in data["findings"] if f["rule_id"] == "NPD005"]
    assert len(npd005) == 3
    all_matched = set()
    for f in npd005:
        assert f["severity"] == "critical"
        all_matched.update(f["evidence"]["matched_phrases"])
    for expected in ("заработная плата", "оклад", "отпускные", "премия", "должность", "штат", "за смены", "за отработанный месяц"):
        assert expected in all_matched
    assert "аванс" not in all_matched


def test_npd005_lawful_civil_phrases_not_flagged(tmp_path: Path) -> None:
    inn = make_valid_inn12("7706000099")
    pay_csv = tmp_path / "payments.csv"
    pay_csv.write_text(
        "\n".join(
            [
                "ИНН;ФИО;Дата;Сумма;Назначение",
                f"{inn};Исполнитель ГПХ;2026-01-15;50000.00;Аванс 30% по договору ГПХ № 10 от 10.01.2026",
                f"{inn};Исполнитель ГПХ;2026-02-15;85000.00;Техническая поддержка сайта в штатном режиме по акту № 2",
            ]
        ),
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = mod.main(["--payments", str(pay_csv), "--out-dir", str(out_dir), "--strict"])
    assert rc == 0
    data = json.loads((out_dir / "npd_risk_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["findings_by_rule"]["NPD005"] == 0


def test_npd006_receipt_missing_and_duplicates(tmp_path: Path) -> None:
    inn1 = make_valid_inn12("7707000001")
    inn2 = make_valid_inn12("7707000002")

    pay_csv = tmp_path / "payments.csv"
    pay_csv.write_text(
        "\n".join(
            [
                "ИНН;ФИО;Дата;Сумма;Назначение;Номер чека",
                f"{inn1};Первый;2026-01-15;40000.00;Акт 1;RCPT-DUP-1",
                f"{inn2};Второй;2026-01-16;50000.00;Акт 2;RCPT-DUP-1",
                f"{inn2};Второй;2026-02-16;35000.00;Акт 3;",
            ]
        ),
        encoding="utf-8",
    )

    out_dir = tmp_path / "out"
    rc = mod.main(["--payments", str(pay_csv), "--out-dir", str(out_dir)])
    assert rc == 0

    data = json.loads((out_dir / "npd_risk_audit.json").read_text(encoding="utf-8"))
    npd006 = [f for f in data["findings"] if f["rule_id"] == "NPD006"]
    assert len(npd006) == 2
    titles = " | ".join(f["title"] for f in npd006)
    assert "Дублирование номера чека" in titles
    assert "Отсутствует номер чека" in titles


def test_parse_kl_to_1c_cp1251_and_ignore_incoming(tmp_path: Path) -> None:
    sample_kl = SKILL_ROOT / "examples" / "sample_kl_to_1c.txt"
    former_csv = SKILL_ROOT / "examples" / "former_employees.csv"
    assert sample_kl.exists()

    # Verify sample_kl_to_1c.txt is genuinely CP1251 (not UTF-8)
    raw = sample_kl.read_bytes()
    with pytest.raises(UnicodeDecodeError):
        raw.decode("utf-8")
    decoded = raw.decode("cp1251")
    assert "1CClientBankExchange" in decoded

    out_dir = tmp_path / "out_kl"
    rc = mod.main(
        [
            "--payments",
            str(sample_kl),
            "--former-employees",
            str(former_csv),
            "--audit-date",
            "2026-03-31",
            "--out-dir",
            str(out_dir),
            "--strict",
        ]
    )
    assert rc == 2

    data = json.loads((out_dir / "npd_risk_audit.json").read_text(encoding="utf-8"))
    assert data["input_format"] == "1c_client_bank_exchange"
    # 3 outgoing payments; 1 incoming payment with ДатаПоступило must be skipped
    assert data["summary"]["payments_count"] == 3
    assert data["summary"]["total_amount"] == "192000.00"
    rules_found = {f["rule_id"] for f in data["findings"]}
    assert {"NPD001", "NPD005", "NPD006"}.issubset(rules_found)


def test_cp1251_csv_autodetect_and_russian_money_format(tmp_path: Path) -> None:
    inn = make_valid_inn12("7708000001")
    csv_text = (
        "ИНН;ФИО;Дата;Сумма;Назначение;Номер чека\n"
        f"{inn};Кузнецов Иван;15.03.2026;125 430,55 руб.;Услуги по договору ГПХ № 5;chk001\n"
    )
    p = tmp_path / "cp1251_payments.csv"
    p.write_bytes(csv_text.encode("cp1251"))

    out_dir = tmp_path / "out"
    rc = mod.main(["--payments", str(p), "--out-dir", str(out_dir), "--strict"])
    assert rc == 0

    data = json.loads((out_dir / "npd_risk_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["total_amount"] == "125430.55"
    assert data["summary"]["findings_total"] == 0


def test_csv_formula_injection_protection(tmp_path: Path) -> None:
    assert mod.csv_safe("=HYPERLINK(\"http://evil\")").startswith("'")
    assert mod.csv_safe("+1+1").startswith("'")
    assert mod.csv_safe("-2+3").startswith("'")
    assert mod.csv_safe("@SUM(A1:A2)").startswith("'")
    assert mod.csv_safe("  =1+1").startswith("'")
    assert mod.csv_safe("Обычный текст") == "Обычный текст"

    inn = make_valid_inn12("7709000001")
    pay_csv = tmp_path / "inj.csv"
    pay_csv.write_text(
        "\n".join(
            [
                "ИНН;ФИО;Дата;Сумма;Назначение",
                f"{inn};=CMD|' /C calc'!A0;2026-03-10;50000.00;Зарплата за март",
            ]
        ),
        encoding="utf-8",
    )

    out_dir = tmp_path / "out"
    mod.main(["--payments", str(pay_csv), "--out-dir", str(out_dir)])
    rows = list(csv.reader((out_dir / "npd_risk_audit.csv").open(encoding="utf-8-sig"), delimiter=";"))
    assert len(rows) == 2
    assert rows[1][3].startswith("'=CMD")


def test_cli_error_exit_code_1(tmp_path: Path) -> None:
    rc_missing = mod.main(["--payments", str(tmp_path / "nope.csv"), "--out-dir", str(tmp_path / "out")])
    assert rc_missing == 1

    bad_csv = tmp_path / "bad.csv"
    bad_csv.write_text("Колонка1;Колонка2\n1;2\n", encoding="utf-8")
    rc_bad = mod.main(["--payments", str(bad_csv), "--out-dir", str(tmp_path / "out2")])
    assert rc_bad == 1


def test_end_to_end_examples_outputs(tmp_path: Path) -> None:
    out_dir = tmp_path / "out_e2e"
    rc = mod.main(
        [
            "--payments",
            str(SKILL_ROOT / "examples" / "npd_payments.csv"),
            "--former-employees",
            str(SKILL_ROOT / "examples" / "former_employees.csv"),
            "--audit-date",
            "2026-03-31",
            "--out-dir",
            str(out_dir),
            "--strict",
        ]
    )
    assert rc == 2
    assert (out_dir / "npd_risk_audit.json").exists()
    assert (out_dir / "npd_risk_audit.md").exists()
    assert (out_dir / "npd_risk_audit.csv").exists()

    report = json.loads((out_dir / "npd_risk_audit.json").read_text(encoding="utf-8"))
    assert report["summary"]["payments_count"] == 18
    assert report["summary"]["contractors_count"] == 8
    assert report["summary"]["findings_by_rule"]["NPD001"] == 2
    assert report["summary"]["findings_by_rule"]["NPD002"] == 2
    assert report["summary"]["findings_by_rule"]["NPD004"] == 2
    assert report["summary"]["findings_by_rule"]["NPD005"] == 2
    assert report["summary"]["findings_by_rule"]["NPD006"] == 3
    md_text = (out_dir / "npd_risk_audit.md").read_text(encoding="utf-8")
    assert "\u2014" not in md_text


def test_decimal_precision_no_float_drift() -> None:
    assert mod.parse_decimal_amount("0,10") + mod.parse_decimal_amount("0,20") == Decimal("0.30")
    assert mod.parse_decimal_amount("1 234 567,89 ₽") == Decimal("1234567.89")


def _build_minimal_xlsx(path: Path, rows: list[list[tuple[str, str]]]) -> None:
    """Create a minimal valid .xlsx file using stdlib zipfile (no openpyxl).

    Each cell is (kind, value):
      - ('s', text) -> shared string
      - ('n', num_str) -> plain number
      - ('d', serial_str) -> date style (s='1')
    """
    import zipfile

    shared_strings: list[str] = []
    ss_index: dict[str, int] = {}

    def get_ss(text: str) -> int:
        if text not in ss_index:
            ss_index[text] = len(shared_strings)
            shared_strings.append(text)
        return ss_index[text]

    def col_letter(idx: int) -> str:
        res = ""
        n = idx + 1
        while n:
            n, rem = divmod(n - 1, 26)
            res = chr(65 + rem) + res
        return res

    sheet_rows_xml: list[str] = []
    for r_idx, row in enumerate(rows, start=1):
        cells_xml: list[str] = []
        for c_idx, (kind, val) in enumerate(row):
            ref = f"{col_letter(c_idx)}{r_idx}"
            if kind == "s":
                idx = get_ss(val)
                cells_xml.append(f'<c r="{ref}" t="s"><v>{idx}</v></c>')
            elif kind == "d":
                cells_xml.append(f'<c r="{ref}" s="1"><v>{val}</v></c>')
            else:
                cells_xml.append(f'<c r="{ref}"><v>{val}</v></c>')
        sheet_rows_xml.append(f'<row r="{r_idx}">{"".join(cells_xml)}</row>')

    ss_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        + "".join(f"<si><t>{s}</t></si>" for s in shared_strings)
        + "</sst>"
    )
    styles_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<cellXfs count="2"><xf numFmtId="0"/><xf numFmtId="14"/></cellXfs>'
        "</styleSheet>"
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets>'
        "</workbook>"
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )
    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(sheet_rows_xml)}</sheetData>'
        "</worksheet>"
    )

    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/styles.xml", styles_xml)
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)


def test_pure_stdlib_xlsx_preamble_totals_and_regional_inn(tmp_path: Path) -> None:
    # Regional INN starting with '01' (Adygea) stored as 11-digit number in Excel!
    regional_inn = make_valid_inn12("0105123456")
    assert regional_inn.startswith("01")
    numeric_inn_without_leading_zero = str(int(regional_inn))
    assert len(numeric_inn_without_leading_zero) == 11

    xlsx_path = tmp_path / "1c_export.xlsx"
    # Excel serial 46068 -> 2026-02-15
    _build_minimal_xlsx(
        xlsx_path,
        [
            [("s", "ООО Ромашка")],
            [("s", "Реестр выплат самозанятым за 1 кв. 2026")],
            [("s", "ИНН"), ("s", "ФИО"), ("s", "Дата"), ("s", "Сумма"), ("s", "Назначение"), ("s", "Номер чека")],
            [
                ("n", numeric_inn_without_leading_zero),
                ("s", "Адыгейский Мастер"),
                ("d", "46068"),
                ("n", "48500.50"),
                ("s", "Услуги монтажа по акту № 7"),
                ("s", "rcpt01"),
            ],
            [("s", "Итого"), ("s", ""), ("s", ""), ("n", "48500.50"), ("s", ""), ("s", "")],
            [("s", "Всего"), ("s", ""), ("s", ""), ("n", "48500.50"), ("s", ""), ("s", "")],
        ],
    )

    out_dir = tmp_path / "out_xlsx"
    rc = mod.main(["--payments", str(xlsx_path), "--out-dir", str(out_dir), "--strict"])
    assert rc == 0
    data = json.loads((out_dir / "npd_risk_audit.json").read_text(encoding="utf-8"))
    assert data["input_format"] == "xlsx"
    assert data["summary"]["payments_count"] == 1
    assert data["summary"]["total_amount"] == "48500.50"
    assert data["contractors"][0]["inn"] == regional_inn
    assert data["contractors"][0]["inn_valid"] is True


def test_scientific_notation_inn_caught() -> None:
    sci = mod.normalize_inn("7.70123E+11")
    ok, reason = mod.validate_individual_inn_12(sci)
    assert ok is False
    assert "scientific notation" in reason.lower() or "экспоненциальн" in reason.lower()


def test_kl_to_1c_filters_non_npd_and_supports_payment_order(tmp_path: Path) -> None:
    inn_npd = make_valid_inn12("7711000001")
    inn_order = make_valid_inn12("7711000002")
    inn_emp = make_valid_inn12("7711000003")

    kl_text = "\n".join(
        [
            "1CClientBankExchange",
            "ВерсияФормата=1.03",
            "СекцияДокумент=Платежное поручение",
            "ДатаСписано=15.02.2026",
            "Сумма=50000.00",
            "Получатель=ООО Поставщик Сырья",
            "ПолучательИНН=7707083893",
            "НазначениеПлатежа=Оплата по счету № 12 за материалы. В т.ч. НДС 20%",
            "КонецДокумента",
            "СекцияДокумент=Платежное поручение",
            "ДатаСписано=16.02.2026",
            "Сумма=120000.00",
            "Получатель=УФК по г. Москве (ИФНС № 1)",
            "ПолучательИНН=7701234567",
            "ПолучательСчет=03100643000000018500",
            "ПоказательКБК=18201061201010000510",
            "НазначениеПлатежа=Единый налоговый платеж",
            "КонецДокумента",
            "СекцияДокумент=Платежное поручение",
            "ДатаСписано=17.02.2026",
            "Сумма=80000.00",
            "Получатель=Петров Петр Петрович",
            f"ПолучательИНН={inn_emp}",
            "НазначениеПлатежа=Заработная плата за первую половину февраля 2026",
            "КонецДокумента",
            "СекцияДокумент=Платежное поручение",
            "ДатаСписано=18.02.2026",
            "Сумма=60000.00",
            "Получатель=Самозанятый Дизайнер",
            f"ПолучательИНН={inn_npd}",
            "НазначениеПлатежа=Услуги дизайна по договору ГПХ № 1, акт № 1",
            "КонецДокумента",
            "СекцияДокумент=Платежный ордер",
            "ДатаСписано=19.02.2026",
            "Сумма=30000.00",
            "Получатель=Курьер Самозанятый",
            f"ПолучательИНН={inn_order}",
            "ПолучательСчет=40817810000000001234",
            "НазначениеПлатежа=Оплата услуг самозанятого НПД по акту № 2",
            "КонецДокумента",
            "КонецФайла",
        ]
    )
    p = tmp_path / "kl_to_1c.txt"
    p.write_bytes(kl_text.encode("cp1251"))

    out_dir = tmp_path / "out_kl_filter"
    rc = mod.main(["--payments", str(p), "--out-dir", str(out_dir), "--strict"])
    assert rc == 0
    data = json.loads((out_dir / "npd_risk_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["payments_count"] == 2
    assert data["summary"]["total_amount"] == "90000.00"
    inns = {c["inn"] for c in data["contractors"]}
    assert inns == {inn_npd, inn_order}


def test_npd001_exact_two_calendar_years_leap_year_safe(tmp_path: Path) -> None:
    inn_jan = make_valid_inn12("7712000001")
    inn_feb29 = make_valid_inn12("7712000002")
    inn_feb29_ok = make_valid_inn12("7712000003")

    emp_csv = tmp_path / "emp.csv"
    emp_csv.write_text(
        "\n".join(
            [
                "ИНН;ФИО;Дата увольнения",
                f"{inn_jan};Январь;2024-01-01",
                f"{inn_feb29};Високосный Наруш;2024-02-29",
                f"{inn_feb29_ok};Високосный Ок;2024-02-29",
            ]
        ),
        encoding="utf-8",
    )
    pay_csv = tmp_path / "pay.csv"
    pay_csv.write_text(
        "\n".join(
            [
                "ИНН;ФИО;Дата;Сумма;Назначение",
                # 2025-12-31 is 730 days after 2024-01-01, but < 2026-01-01 (leap year 2024) -> VIOLATION!
                f"{inn_jan};Январь;2025-12-31;40000.00;Акт 1",
                # 2026-02-27 < 2026-02-28 -> VIOLATION
                f"{inn_feb29};Високосный Наруш;2026-02-27;40000.00;Акт 2",
                # 2026-02-28 >= 2026-02-28 -> ALLOWED
                f"{inn_feb29_ok};Високосный Ок;2026-02-28;40000.00;Акт 3",
            ]
        ),
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_leap"
    rc = mod.main(
        ["--payments", str(pay_csv), "--former-employees", str(emp_csv), "--out-dir", str(out_dir), "--strict"]
    )
    assert rc == 2
    data = json.loads((out_dir / "npd_risk_audit.json").read_text(encoding="utf-8"))
    flagged = {f["inn"] for f in data["findings"] if f["rule_id"] == "NPD001"}
    assert flagged == {inn_jan, inn_feb29}


def test_npd003_per_quarter_and_75pct_note(tmp_path: Path) -> None:
    lines = ["ИНН;ФИО;Дата;Сумма;Назначение"]
    # 20 contractors active in 2025-Q1..Q2, 20 DIFFERENT contractors active in 2026-Q1..Q2 -> 40 total, max 20/quarter
    for i in range(1, 21):
        inn = make_valid_inn12(f"7713{i:06d}")
        for m in (1, 2, 3, 4):
            lines.append(f"{inn};Группа2025 {i};2025-0{m}-15;40000.00;Акт {m}")
    for i in range(21, 41):
        inn = make_valid_inn12(f"7713{i:06d}")
        for m in (1, 2, 3, 4):
            lines.append(f"{inn};Группа2026 {i};2026-0{m}-15;40000.00;Акт {m}")
    p = tmp_path / "pay_quarters.csv"
    p.write_text("\n".join(lines), encoding="utf-8")
    out_dir = tmp_path / "out_q"
    mod.main(["--payments", str(p), "--out-dir", str(out_dir)])
    data = json.loads((out_dir / "npd_risk_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["order_838n_qualifying_count"] == 20
    assert data["summary"]["order_838n_triggered"] is False
    md_text = (out_dir / "npd_risk_audit.md").read_text(encoding="utf-8")
    assert "75%" in md_text


def test_npd006_consolidated_monthly_receipt_allowed(tmp_path: Path) -> None:
    inn = make_valid_inn12("7714000001")
    pay_csv = tmp_path / "pay_rcpt.csv"
    pay_csv.write_text(
        "\n".join(
            [
                "ИНН;ФИО;Дата;Сумма;Назначение;Номер чека",
                # Same INN + same month + same receipt -> allowed (Art. 14 422-FZ)
                f"{inn};Консолидированный;2026-01-10;30000.00;Этап 1;CONS-JAN",
                f"{inn};Консолидированный;2026-01-25;45000.00;Этап 2;CONS-JAN",
                # Same INN + DIFFERENT months + same receipt -> duplicate flagged!
                f"{inn};Консолидированный;2026-02-10;35000.00;Этап 3;DUP-CROSS-MONTH",
                f"{inn};Консолидированный;2026-03-10;55000.00;Этап 4;DUP-CROSS-MONTH",
            ]
        ),
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_rcpt"
    mod.main(["--payments", str(pay_csv), "--out-dir", str(out_dir)])
    data = json.loads((out_dir / "npd_risk_audit.json").read_text(encoding="utf-8"))
    npd006 = [f for f in data["findings"] if f["rule_id"] == "NPD006"]
    assert len(npd006) == 1
    assert npd006[0]["evidence"]["receipt"] == "DUP-CROSS-MONTH"


def test_numeric_excel_inn_leading_zero_restored_for_int_float_and_string() -> None:
    for prefix in ("0105123456", "0312345678", "0901234567"):
        inn = make_valid_inn12(prefix)
        as_int = int(inn)
        assert mod.normalize_inn(as_int) == inn
        assert mod.normalize_inn(float(as_int)) == inn
        assert mod.normalize_inn(str(as_int)) == inn
        assert mod.normalize_inn(f"{as_int}.0") == inn
    # Lossy scientific notation from Excel stays flagged
    assert mod.validate_individual_inn_12(mod.normalize_inn("1.05E+10"))[0] is False


def test_kl_to_1c_40817_account_without_inn_and_ooo_with_npd_word(tmp_path: Path) -> None:
    kl_text = "\n".join(
        [
            "1CClientBankExchange",
            "ВерсияФормата=1.03",
            "СекцияДокумент=Платежное поручение",
            "ДатаСписано=10.03.2026",
            "Сумма=15000.00",
            "Получатель=Иванова Анна Сергеевна",
            "ПолучательИНН=",
            "ПолучательСчет=40817810500000000777",
            "НазначениеПлатежа=Оплата по договору оказания услуг № 5, акт № 5",
            "КонецДокумента",
            "СекцияДокумент=Платежное поручение",
            "ДатаСписано=11.03.2026",
            "Сумма=99000.00",
            "Получатель=ООО Агрегатор Самозанятых",
            "ПолучательИНН=7707083893",
            "НазначениеПлатежа=Вознаграждение платформы за выплаты самозанятым НПД",
            "КонецДокумента",
            "СекцияДокумент=Платежное поручение",
            "ДатаСписано=12.03.2026",
            "Сумма=7000.00",
            "Получатель=Казначейство России (ФНС России)",
            "ПолучательИНН=7727406020",
            "ПолучательСчет=03100643000000018500",
            "НазначениеПлатежа=Налог НПД за самозанятого",
            "КонецДокумента",
            "КонецФайла",
        ]
    )
    p = tmp_path / "kl_to_1c.txt"
    p.write_bytes(kl_text.encode("cp1251"))
    out_dir = tmp_path / "out_40817"
    mod.main(["--payments", str(p), "--out-dir", str(out_dir)])
    data = json.loads((out_dir / "npd_risk_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["payments_count"] == 1
    assert data["summary"]["total_amount"] == "15000.00"


def test_npd001_uses_calendar_years_not_730_days() -> None:
    assert not hasattr(mod, "FORMER_EMPLOYEE_DAYS")
    from datetime import date

    assert mod.add_calendar_years(date(2024, 1, 1), 2) == date(2026, 1, 1)
    assert mod.add_calendar_years(date(2024, 2, 29), 2) == date(2026, 2, 28)
    # 730 days after 2024-01-01 is 2025-12-31: still inside the 2-year ban
    assert (date(2025, 12, 31) - date(2024, 1, 1)).days == 730


def test_npd003_triggers_within_single_quarter(tmp_path: Path) -> None:
    lines = ["ИНН;ФИО;Дата;Сумма;Назначение"]
    for i in range(1, 37):
        inn = make_valid_inn12(f"7715{i:06d}")
        for m in (1, 2, 3, 4):
            lines.append(f"{inn};Исполнитель {i};2026-0{m}-15;40000.00;Акт {m}")
    p = tmp_path / "pay_q_trigger.csv"
    p.write_text("\n".join(lines), encoding="utf-8")
    out_dir = tmp_path / "out_q_trigger"
    rc = mod.main(["--payments", str(p), "--out-dir", str(out_dir), "--strict"])
    assert rc == 2
    data = json.loads((out_dir / "npd_risk_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["order_838n_triggered"] is True
    npd003 = [f for f in data["findings"] if f["rule_id"] == "NPD003"]
    assert len(npd003) == 1
    assert npd003[0]["evidence"]["peak_quarter"] == "2026-Q2"
    assert "75%" in npd003[0]["details"]


def test_csv_negative_numbers_not_prefixed_but_formulas_escaped() -> None:
    assert mod.csv_safe("-1500.00") == "-1500.00"
    assert mod.csv_safe("-7") == "-7"
    assert mod.csv_safe("-1+2") == "'-1+2"
    assert mod.csv_safe("=SUM(A1)") == "'=SUM(A1)"
    assert mod.csv_safe("@cmd") == "'@cmd"


def test_cli_help_exit_0_and_bad_args_exit_1(tmp_path: Path) -> None:
    assert mod.main(["--help"]) == 0
    assert mod.main(["--nonexistent-bad-flag"]) == 1
    assert mod.main(["--payments", str(tmp_path / "missing.csv"), "--out-dir", str(tmp_path / "o")]) == 1


def test_combined_inn_kpp_and_quoted_or_spelled_legal_entities() -> None:
    assert mod.normalize_inn("7707083893/770701001") == "7707083893"
    assert mod.normalize_inn(" 7707083893 / 770701001 ") == "7707083893"
    for name in (
        '"ООО Ромашка"',
        '«ООО "Вектор"»',
        "'ООО Тест'",
        'Общество с ограниченной ответственностью "Альфа"',
        'Акционерное общество "Банк"',
    ):
        assert mod._is_npd_or_individual_payout({}, "", name, "Оплата услуг НПД") is False


def test_kl_to_1c_excludes_self_transfer_vat_b2b_and_accountable_ops_keeps_bez_nds(tmp_path: Path) -> None:
    own_ip_inn = make_valid_inn12("7720000001")
    ip_vat_inn = make_valid_inn12("7720000002")
    emp_podotchet_inn = make_valid_inn12("7720000003")
    real_npd_inn = make_valid_inn12("7720000004")

    kl_text = "\n".join(
        [
            "1CClientBankExchange",
            "ВерсияФормата=1.03",
            "Кодировка=DOS",
            # 1. Self-transfer (payer_inn == payee_inn) -> EXCLUDE
            "СекцияДокумент=Платежное поручение",
            "ДатаСписано=10.03.2026",
            "Сумма=200000.00",
            f"ПлательщикИНН={own_ip_inn}",
            f"ПолучательИНН={own_ip_inn}",
            "Получатель=ИП Смирнов А.А.",
            "НазначениеПлатежа=Перевод собственных средств ИП. Без НДС",
            "КонецДокумента",
            # 2. VAT-bearing B2B IP supplier (5% / 22%) -> EXCLUDE
            "СекцияДокумент=Платежное поручение",
            "ДатаСписано=11.03.2026",
            "Сумма=150000.00",
            f"ПлательщикИНН={own_ip_inn}",
            f"ПолучательИНН={ip_vat_inn}",
            "Получатель=ИП Поставщик НДС",
            "НазначениеПлатежа=Оплата по счету № 5. В т.ч. НДС 5%",
            "КонецДокумента",
            # 3. Accountable employee / corporate card -> EXCLUDE
            "СекцияДокумент=Платежное поручение",
            "ДатаСписано=12.03.2026",
            "Сумма=25000.00",
            f"ПлательщикИНН={own_ip_inn}",
            f"ПолучательИНН={emp_podotchet_inn}",
            "Получатель=Козлов С.С.",
            "НазначениеПлатежа=Выдача денежных средств под отчет на командировку",
            "КонецДокумента",
            "СекцияДокумент=Платежное поручение",
            "ДатаСписано=12.03.2026",
            "Сумма=10000.00",
            f"ПлательщикИНН={own_ip_inn}",
            f"ПолучательИНН={emp_podotchet_inn}",
            "Получатель=Козлов С.С.",
            "НазначениеПлатежа=Пополнение корпоративной карты и внесение наличных",
            "КонецДокумента",
            # 4. Real NPD payout with "Без НДС" -> KEEP!
            "СекцияДокумент=Платежное поручение",
            "ДатаСписано=15.03.2026",
            "Сумма=45000.00",
            f"ПлательщикИНН={own_ip_inn}",
            f"ПолучательИНН={real_npd_inn}",
            "Получатель=Сидорова Мария Ивановна",
            "НазначениеПлатежа=Оплата услуг дизайна по договору ГПХ № 3. Без НДС",
            "КонецДокумента",
            "КонецФайла",
        ]
    )
    p = tmp_path / "kl_dos.txt"
    p.write_bytes(kl_text.encode("cp866"))

    out_dir = tmp_path / "out_dos"
    rc = mod.main(["--payments", str(p), "--out-dir", str(out_dir), "--strict"])
    assert rc == 0
    data = json.loads((out_dir / "npd_risk_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["payments_count"] == 1
    assert data["summary"]["total_amount"] == "45000.00"
    assert data["contractors"][0]["inn"] == real_npd_inn


def test_cross_inn_duplicate_receipt_attributed_to_risk_exposure_and_contractors(tmp_path: Path) -> None:
    inn1 = make_valid_inn12("7721000001")
    inn2 = make_valid_inn12("7721000002")
    pay_csv = tmp_path / "dup.csv"
    pay_csv.write_text(
        "\n".join(
            [
                "ИНН;ФИО;Дата;Сумма;Назначение;Номер чека",
                f"{inn1};Первый Исполнитель;2026-01-15;40000.00;Акт 1;SHARED-RCPT",
                f"{inn2};Второй Исполнитель;2026-01-16;60000.00;Акт 2;SHARED-RCPT",
            ]
        ),
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_dup"
    rc = mod.main(["--payments", str(pay_csv), "--out-dir", str(out_dir), "--strict"])
    assert rc == 2
    data = json.loads((out_dir / "npd_risk_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["risk_exposure_amount"] == "100000.00"
    by_inn = {c["inn"]: c for c in data["contractors"]}
    assert "NPD006" in by_inn[inn1]["rules_triggered"]
    assert "NPD006" in by_inn[inn2]["rules_triggered"]


def test_xlsx_excel365_xruid_and_rph_phonetic_runs_skipped(tmp_path: Path) -> None:
    import zipfile

    inn = make_valid_inn12("7722000001")
    xlsx_path = tmp_path / "excel365_rph.xlsx"
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
        'xmlns:xr="http://schemas.microsoft.com/office/spreadsheetml/2014/revision">'
        '<sheets><sheet name="Sheet1" sheetId="1" xr:uid="{DEAD-BEEF}" r:id="rId1"/></sheets>'
        "</workbook>"
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )
    ss_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<si><t>ИНН</t><rPh sb="0" eb="3"><t>PHONETIC</t></rPh></si>'
        "<si><t>ФИО</t></si>"
        "<si><t>Дата</t></si>"
        "<si><t>Сумма</t></si>"
        "<si><t>Назначение</t></si>"
        f'<si><t>{inn}</t></si>'
        '<si><t>Иванов</t><rPh sb="0" eb="6"><t>FURIGANA</t></rPh></si>'
        "<si><t>2026-03-01</t></si>"
        "<si><t>Услуги по акту 1</t></si>"
        "</sst>"
    )
    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<sheetData>"
        '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c><c r="D1" t="s"><v>3</v></c><c r="E1" t="s"><v>4</v></c></row>'
        '<row r="2"><c r="A2" t="s"><v>5</v></c><c r="B2" t="s"><v>6</v></c><c r="C2" t="s"><v>7</v></c><c r="D2"><v>50000</v></c><c r="E2" t="s"><v>8</v></c></row>'
        "</sheetData></worksheet>"
    )
    with zipfile.ZipFile(xlsx_path, "w") as zf:
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)

    rows = mod.read_xlsx_rows_stdlib(xlsx_path)
    assert rows[0][0] == "ИНН"
    assert rows[1][1] == "Иванов"
    out_dir = tmp_path / "out_rph"
    rc = mod.main(["--payments", str(xlsx_path), "--out-dir", str(out_dir), "--strict"])
    assert rc == 0
