"""Comprehensive pytest suite for hr-tabel-t13-overtime-audit."""

from __future__ import annotations

import csv
import json
import sys
import zipfile
from decimal import Decimal
from pathlib import Path

import pytest


SKILL_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = SKILL_DIR.parents[1]
SCRIPTS_DIR = SKILL_DIR / "scripts"
PUBLISHING_DIR = REPO_ROOT / "publishing"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
if str(PUBLISHING_DIR) not in sys.path:
    sys.path.insert(0, str(PUBLISHING_DIR))

import audit_tabel_t13 as audit  # noqa: E402
try:
    import publish_gitverse  # noqa: E402
except ImportError:
    publish_gitverse = None  # type: ignore[assignment]


def _write_csv(path: Path, text: str, encoding: str = "utf-8-sig") -> Path:
    path.write_text(text.lstrip("\n"), encoding=encoding)
    return path


def _build_minimal_xlsx(path: Path, rows: list[list[str | int | float]]) -> Path:
    """Create a valid minimal .xlsx workbook using Python stdlib zipfile only."""
    shared_strings: list[str] = []
    ss_index: dict[str, int] = {}

    def intern_str(s: str) -> int:
        if s not in ss_index:
            ss_index[s] = len(shared_strings)
            shared_strings.append(s)
        return ss_index[s]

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
            if val == "" or val is None:
                continue
            ref = f"{col_letter(c_idx)}{r_idx}"
            if isinstance(val, (int, float)):
                cells_xml.append(f'<c r="{ref}"><v>{val}</v></c>')
            else:
                s_idx = intern_str(str(val))
                cells_xml.append(f'<c r="{ref}" t="s"><v>{s_idx}</v></c>')
        sheet_rows_xml.append(f'<row r="{r_idx}">{"".join(cells_xml)}</row>')

    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(sheet_rows_xml)}</sheetData>'
        "</worksheet>"
    )
    ss_items = "".join(
        f"<si><t>{s.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')}</t></si>"
        for s in shared_strings
    )
    shared_strings_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="{len(shared_strings)}" uniqueCount="{len(shared_strings)}">'
        f"{ss_items}</sst>"
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Tabel" sheetId="1" r:id="rId1"/></sheets>'
        "</workbook>"
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )

    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/sharedStrings.xml", shared_strings_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)
    return path


def test_t13_001_two_day_sliding_window_overtime_breach(tmp_path: Path) -> None:
    csv_file = _write_csv(
        tmp_path / "ot_window.csv",
        """
Табельный номер;Сотрудник;Дата;Код;Часы
001;Иванов И.И.;2026-03-02;Я;8
001;Иванов И.И.;2026-03-02;С;2.5
001;Иванов И.И.;2026-03-03;Я;8
001;Иванов И.И.;2026-03-03;С;2.0
002;Петров П.П.;2026-03-02;С;2.0
002;Петров П.П.;2026-03-03;С;2.0
""",
    )
    rows, _, _ = audit.parse_timesheet(csv_file)
    _, findings = audit.audit_timesheet(rows)
    t13_001 = [f for f in findings if f.rule_id == "T13_001"]
    assert len(t13_001) == 1
    assert t13_001[0].severity == "critical"
    assert t13_001[0].employee_id == "001"
    assert t13_001[0].date_or_period == "2026-03-02..2026-03-03"
    assert "4.50" in t13_001[0].metric_value


def test_t13_001_annual_120h_cap_critical_and_high_warning(tmp_path: Path) -> None:
    csv_file = _write_csv(
        tmp_path / "ytd_cap.csv",
        """
Табельный номер;Сотрудник;Дата;Код;Часы;Накоплено сверхурочных с начала года
001;Сидоров С.С.;2026-03-02;С;2;119
002;Кузнецов К.К.;2026-03-02;С;2;105
003;Орлов О.О.;2026-03-02;С;2;50
""",
    )
    rows, _, _ = audit.parse_timesheet(csv_file)
    _, findings = audit.audit_timesheet(rows)
    by_emp = {f.employee_id: f for f in findings if f.rule_id == "T13_001"}
    assert by_emp["001"].severity == "critical"
    assert "121.00" in by_emp["001"].metric_value
    assert by_emp["002"].severity == "high"
    assert "107.00" in by_emp["002"].metric_value
    assert "003" not in by_emp


def test_t13_002_protected_categories_and_consent(tmp_path: Path) -> None:
    csv_file = _write_csv(
        tmp_path / "protected.csv",
        """
Табельный номер;Сотрудник;Дата;Код;Часы;Категория льготника;Письменное согласие
001;Беременная А.А.;2026-03-02;С;2;беременная;да
002;Несовершеннолетний Б.Б.;2026-03-02;Н;3;<18;да
003;Инвалид В.В.;2026-03-02;РВ;4;инвалид;нет
004;Инвалид Г.Г.;2026-03-02;РВ;4;инвалид;да
""",
    )
    rows, _, _ = audit.parse_timesheet(csv_file)
    _, findings = audit.audit_timesheet(rows)
    t13_002 = [f for f in findings if f.rule_id == "T13_002"]
    flagged_ids = {f.employee_id for f in t13_002}
    assert flagged_ids == {"001", "002", "003"}
    assert all(f.severity == "critical" for f in t13_002)


def test_t13_003_sick_leave_and_vacation_collision(tmp_path: Path) -> None:
    csv_file = _write_csv(
        tmp_path / "collision.csv",
        """
Табельный номер;Сотрудник;Дата;Код;Часы
001;Больной И.И.;2026-03-05;Я;8
001;Больной И.И.;2026-03-05;Б;0
002;Отпускник П.П.;2026-03-06;РВ;4
002;Отпускник П.П.;2026-03-06;ОТ;0
""",
    )
    rows, _, _ = audit.parse_timesheet(csv_file)
    _, findings = audit.audit_timesheet(rows)
    t13_003 = [f for f in findings if f.rule_id == "T13_003"]
    assert len(t13_003) == 2
    assert all(f.severity == "critical" for f in t13_003)


def test_t13_003_impossible_hours_over_24(tmp_path: Path) -> None:
    csv_file = _write_csv(
        tmp_path / "over24.csv",
        """
Табельный номер;Сотрудник;Дата;Код;Часы
001;Сверхчеловек С.С.;2026-03-10;Я;16
001;Сверхчеловек С.С.;2026-03-10;С;10
""",
    )
    rows, _, _ = audit.parse_timesheet(csv_file)
    _, findings = audit.audit_timesheet(rows)
    over24 = [f for f in findings if f.rule_id == "T13_003" and "26.00" in f.metric_value]
    assert len(over24) == 1
    assert over24[0].severity == "critical"


def test_t13_004_consecutive_working_days_over_six(tmp_path: Path) -> None:
    csv_file = _write_csv(
        tmp_path / "streak.csv",
        """
Табельный номер;Сотрудник;Дата;Код;Часы
001;Безвыходный А.А.;2026-03-02;Я;8
001;Безвыходный А.А.;2026-03-03;Я;8
001;Безвыходный А.А.;2026-03-04;Я;8
001;Безвыходный А.А.;2026-03-05;Я;8
001;Безвыходный А.А.;2026-03-06;Я;8
001;Безвыходный А.А.;2026-03-07;Я;8
001;Безвыходный А.А.;2026-03-08;РВ;8
002;Нормальный Б.Б.;2026-03-02;Я;8
002;Нормальный Б.Б.;2026-03-03;Я;8
002;Нормальный Б.Б.;2026-03-04;Я;8
002;Нормальный Б.Б.;2026-03-05;Я;8
002;Нормальный Б.Б.;2026-03-06;Я;8
002;Нормальный Б.Б.;2026-03-07;Я;8
002;Нормальный Б.Б.;2026-03-08;В;0
""",
    )
    rows, _, _ = audit.parse_timesheet(csv_file)
    employees, findings = audit.audit_timesheet(rows)
    t13_004 = [f for f in findings if f.rule_id == "T13_004"]
    assert len(t13_004) == 1
    assert t13_004[0].severity == "high"
    assert t13_004[0].employee_id == "001"
    assert "7 дн." in t13_004[0].metric_value
    emp_map = {e.employee_id: e for e in employees}
    assert emp_map["001"].max_consecutive_work_days == 7
    assert emp_map["002"].max_consecutive_work_days == 6


def test_t13_005_exact_decimal_overtime_weekend_night_pay_math(tmp_path: Path) -> None:
    # Rate = 333.33 RUB/h
    # Day 1: Я=8 (2666.64), С=3.5 -> 2*333.33*1.5 (999.99) + 1.5*333.33*2.0 (999.99) = 1999.98
    # Day 2: РВ=4 -> 4*333.33*2.0 = 2666.64
    # Day 3: Я=8 (2666.64) + Н=3 (+20% surcharge: 3*333.33*0.20 = 199.998 -> 200.00)
    # Statutory total = 2666.64 + 2666.64 + 999.99 + 999.99 + 2666.64 + 200.00 = 10199.90
    csv_file = _write_csv(
        tmp_path / "pay.csv",
        """
Табельный номер;Сотрудник;Дата;Код;Часы;Часовая ставка;Начислено
001;Точный Расчет;2026-03-02;Я;8;333.33;2666.64
001;Точный Расчет;2026-03-02;С;3.5;333.33;1166.66
001;Точный Расчет;2026-03-03;РВ;4;333.33;1333.32
001;Точный Расчет;2026-03-04;Я;8;333.33;2666.64
001;Точный Расчет;2026-03-04;Н;3;333.33;0
""",
    )
    rows, _, _ = audit.parse_timesheet(csv_file)
    employees, findings = audit.audit_timesheet(rows)
    emp = employees[0]
    assert emp.overtime_15_pay == Decimal("999.99")
    assert emp.overtime_20_pay == Decimal("999.99")
    assert emp.weekend_pay == Decimal("2666.64")
    assert emp.night_surcharge_pay == Decimal("200.00")
    assert emp.statutory_total_pay == Decimal("10199.90")
    assert emp.actual_accrued_pay == Decimal("7833.26")
    assert emp.underpayment_rub == Decimal("2366.64")

    t13_005 = [f for f in findings if f.rule_id == "T13_005"]
    assert len(t13_005) == 1
    assert t13_005[0].severity == "high"
    assert "2366.64" in t13_005[0].metric_value


def test_t13_005_standalone_night_shift_and_full_payment_zero_spam(tmp_path: Path) -> None:
    # Standalone Н=8 at 500/h => base 4000 + 20% surcharge 800 = 4800; clean employee produces 0 findings
    csv_file = _write_csv(
        tmp_path / "night_ok.csv",
        """
Табельный номер;Сотрудник;Дата;Код;Часы;Часовая ставка;Начислено
001;Ночная Смена;2026-03-02;Н;8;500;4800
""",
    )
    rows, _, _ = audit.parse_timesheet(csv_file)
    employees, findings = audit.audit_timesheet(rows)
    assert employees[0].statutory_total_pay == Decimal("4800.00")
    assert employees[0].underpayment_rub == Decimal("0.00")
    assert len(findings) == 0


def test_stdlib_xlsx_reader_and_serial_dates(tmp_path: Path) -> None:
    # Excel serial date 46083 == 2026-03-02 (1899-12-30 + 46083 days)
    xlsx_path = _build_minimal_xlsx(
        tmp_path / "tabel.xlsx",
        [
            ["Табельный номер", "Сотрудник", "Дата", "Код", "Часы", "Часовая ставка", "Начислено"],
            ["101", "Эксель Тестов", 46083, "Я", 8, 500, 4000],
            ["101", "Эксель Тестов", 46083, "С", 3, 500, 1500],
        ],
    )
    rows, encoding, fmt = audit.parse_timesheet(xlsx_path)
    assert encoding == "xlsx"
    assert fmt == "xlsx"
    assert len(rows) == 2
    assert rows[0].work_date.isoformat() == "2026-03-02"
    employees, findings = audit.audit_timesheet(rows)
    assert employees[0].underpayment_rub == Decimal("1000.00")
    assert any(f.rule_id == "T13_005" and f.severity == "high" for f in findings)


def test_cp1251_and_tsv_autodetect(tmp_path: Path) -> None:
    cp1251_path = _write_csv(
        tmp_path / "tabel_cp1251.csv",
        """
Табельный номер;Сотрудник;Дата;Код;Часы
001;Иванов Иван;02.03.2026;Я;8
001;Иванов Иван;02.03.2026;С;2
""",
        encoding="cp1251",
    )
    rows, encoding, fmt = audit.parse_timesheet(cp1251_path)
    assert encoding == "cp1251"
    assert fmt == "csv"
    assert rows[0].employee_name == "Иванов Иван"

    tsv_path = _write_csv(
        tmp_path / "tabel.tsv",
        "Табельный номер\tСотрудник\tДата\tКод\tЧасы\n002\tПетров Петр\t2026-03-02\t01\t8\n",
        encoding="utf-8",
    )
    rows_tsv, enc_tsv, fmt_tsv = audit.parse_timesheet(tsv_path)
    assert enc_tsv == "utf-8"
    assert fmt_tsv == "tsv"
    assert rows_tsv[0].code == "Я"


def test_cli_clean_pass_exit_0_even_with_strict(tmp_path: Path) -> None:
    csv_file = _write_csv(
        tmp_path / "clean.csv",
        """
Табельный номер;Сотрудник;Дата;Код;Часы;Часовая ставка;Начислено
001;Чистый Табель;2026-03-02;Я;8;500;4000
001;Чистый Табель;2026-03-03;Я;8;500;4000
001;Чистый Табель;2026-03-04;В;0;500;0
""",
    )
    out_dir = tmp_path / "out_clean"
    rc = audit.main(
        ["--input", str(csv_file), "--norm-hours", "160", "--out-dir", str(out_dir), "--strict"]
    )
    assert rc == 0
    report = json.loads((out_dir / "tabel_t13_audit.json").read_text(encoding="utf-8"))
    assert report["summary"]["compliance_status"] == "OK"
    assert report["meta"]["norm_hours"] == "160.00"
    assert (out_dir / "tabel_t13_audit.md").exists()
    assert (out_dir / "tabel_t13_audit.csv").exists()


def test_cli_strict_exit_2_on_high_or_critical(tmp_path: Path) -> None:
    out_dir = tmp_path / "out_strict"
    sample_csv = SKILL_DIR / "examples" / "tabel_t13_sample.csv"
    rc = audit.main(["--input", str(sample_csv), "--out-dir", str(out_dir), "--strict"])
    assert rc == 2
    report = json.loads((out_dir / "tabel_t13_audit.json").read_text(encoding="utf-8"))
    rule_ids = {f["rule_id"] for f in report["findings"]}
    assert rule_ids == {"T13_001", "T13_002", "T13_003", "T13_004", "T13_005"}


def test_cli_invalid_input_exit_1(tmp_path: Path) -> None:
    assert audit.main(["--input", str(tmp_path / "does_not_exist.csv")]) == 1

    bad_csv = _write_csv(tmp_path / "bad_headers.csv", "col1;col2\n1;2\n")
    assert audit.main(["--input", str(bad_csv), "--out-dir", str(tmp_path / "o1")]) == 1

    good_csv = _write_csv(
        tmp_path / "good.csv",
        "Табельный номер;Сотрудник;Дата;Код;Часы\n001;Тест;2026-03-02;Я;8\n",
    )
    assert audit.main(["--input", str(good_csv), "--norm-hours", "-10"]) == 1


def test_csv_formula_injection_protection(tmp_path: Path) -> None:
    csv_file = _write_csv(
        tmp_path / "injection.csv",
        """
Табельный номер;Сотрудник;Дата;Код;Часы
=CMD|' /C calc'!A0;@SUM(1+1);2026-03-02;Я;8
=CMD|' /C calc'!A0;@SUM(1+1);2026-03-02;Б;0
""",
    )
    out_dir = tmp_path / "out_inj"
    rc = audit.main(["--input", str(csv_file), "--out-dir", str(out_dir)])
    assert rc == 0
    with (out_dir / "tabel_t13_audit.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh, delimiter=";")
        rows = list(reader)
    assert len(rows) == 1
    assert rows[0]["employee_id"].startswith("'=CMD")
    assert rows[0]["employee_name"].startswith("'@SUM")


def test_gitverse_render_manifests() -> None:
    if publish_gitverse is None:
        pytest.skip("publishing/ not present in standalone public export")
    skill_pub_dir = PUBLISHING_DIR / "hr-tabel-t13-overtime-audit"
    rendered = publish_gitverse.render_manifests(
        skill_pub_dir,
        "Nvd147",
        skill_slug="hr-tabel-t13-overtime-audit",
    )
    assert set(rendered.keys()) == {"ru", "en"}
    for lang in ("ru", "en"):
        assert rendered[lang]["name"] == "hr-tabel-t13-overtime-audit"
        assert rendered[lang]["author"] == "Nvd147"
        assert rendered[lang]["category"] == "Productivity"
        rendered_file = skill_pub_dir / "rendered" / lang / "hr-tabel-t13-overtime-audit.json"
        assert rendered_file.exists()
        saved = json.loads(rendered_file.read_text(encoding="utf-8"))
        assert saved == rendered[lang]


def test_real_1c_t13_4row_matrix_xlsx_with_preamble_and_slash_cells(tmp_path: Path) -> None:
    # 12-row preamble with Goskomstat 05.01.2004 decree date + actual reporting period March 2026
    sheet_rows: list[list[str | int | float]] = [
        ["Унифицированная форма № Т-13"],
        ["Утверждена Постановлением Госкомстата России от 05.01.2004 № 1"],
        ["ООО Ромашка", "", "", "", "Код ОКУД", "0301008"],
        ["Структурное подразделение: Производство"],
        ["ТАБЕЛЬ УЧЕТА РАБОЧЕГО ВРЕМЕНИ"],
        ["Номер документа", "12", "Дата составления", "31.03.2026"],
        ["Отчетный период", "с 01.03.2026 по 31.03.2026"],
        [""],
        ["Номер по порядку", "Фамилия, инициалы, должность", "Табельный номер", "Отметки о явках и неявках"],
        ["", "", "", 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, "X"],
        ["", "", "", 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31],
        [1, 2, 3, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4],
        # Employee 1 (4 stacked rows): slash cells Я/Н (8/2) on Mar 2, Я/С (8/3) on Mar 3, Я/С (8/2) on Mar 4
        [1, "Иванов И.И.\nОператор", "001", "В", "Я/Н", "Я/С", "Я/С", "Я", "Я", "В", "В", "Я", "Я", "Я", "Я", "Я", "В", "В", "X"],
        ["", "", "", "", "8/2", "8/3", "8/2", 8, 8, "", "", 8, 8, 8, 8, 8, "", "", ""],
        ["", "", "", "Я", "Я", "Я", "Я", "Я", "В", "В", "Я", "Я", "Я", "Я", "Я", "В", "В", "Я", "Я"],
        ["", "", "", 8, 8, 8, 8, 8, "", "", 8, 8, 8, 8, 8, "", "", 8, 8],
        ["Итого", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", ""],
    ]
    xlsx_path = _build_minimal_xlsx(tmp_path / "t13_4row.xlsx", sheet_rows)
    rows, enc, fmt = audit.parse_timesheet(xlsx_path)
    assert enc == "xlsx"
    assert fmt == "xlsx-t13-4row"
    # Verify March 2026 dates (not 2004!) and slash cell splitting
    mar2 = [(r.code, r.hours) for r in rows if r.work_date.isoformat() == "2026-03-02"]
    mar3 = [(r.code, r.hours) for r in rows if r.work_date.isoformat() == "2026-03-03"]
    mar31 = [(r.code, r.hours) for r in rows if r.work_date.isoformat() == "2026-03-31"]
    assert mar2 == [("Я", Decimal("8")), ("Н", Decimal("2"))]
    assert mar3 == [("Я", Decimal("8")), ("С", Decimal("3"))]
    assert mar31 == [("Я", Decimal("8"))]
    _, findings = audit.audit_timesheet(rows)
    # Mar 3 (3h) + Mar 4 (2h) = 5h > 4h over 2 consecutive days -> T13_001
    assert any(f.rule_id == "T13_001" and f.date_or_period == "2026-03-03..2026-03-04" for f in findings)


def test_real_1c_t13_2row_matrix_csv_wide_1_to_31(tmp_path: Path) -> None:
    days_hdr = ";".join(str(d) for d in range(1, 32))
    codes_1 = ";".join(["Я/Н", "Я/С"] + ["Я"] * 29)
    hours_1 = ";".join(["8/2", "8/3"] + ["8"] * 29)
    csv_file = _write_csv(
        tmp_path / "t13_2row.csv",
        f"""
Табель учета рабочего времени за февраль 2026;;;;
;;;;
Таб. №;ФИО;{days_hdr}
105;Петров П.П.;{codes_1}
;;{hours_1}
Итого;;
""",
    )
    rows, _, fmt = audit.parse_timesheet(csv_file)
    assert fmt == "csv-t13-2row"
    # February 2026 has 28 days (days 29..31 skipped)
    dates = {r.work_date.isoformat() for r in rows}
    assert "2026-02-01" in dates
    assert "2026-02-28" in dates
    assert "2026-02-29" not in dates
    feb1 = [(r.code, r.hours) for r in rows if r.work_date.isoformat() == "2026-02-01"]
    assert feb1 == [("Я", Decimal("8")), ("Н", Decimal("2"))]


def test_t13_002_written_consent_not_sticky_across_dates(tmp_path: Path) -> None:
    csv_file = _write_csv(
        tmp_path / "consent_per_row.csv",
        """
Табельный номер;Сотрудник;Дата;Код;Часы;Категория льготника;Письменное согласие
001;Инвалид А.А.;2026-03-02;С;2;инвалид;да
001;Инвалид А.А.;2026-03-10;С;2;инвалид;нет
""",
    )
    rows, _, _ = audit.parse_timesheet(csv_file)
    _, findings = audit.audit_timesheet(rows)
    t13_002 = [f for f in findings if f.rule_id == "T13_002"]
    assert len(t13_002) == 1
    assert t13_002[0].date_or_period == "2026-03-10"


def test_unified_night_hours_no_over24_false_positive_and_no_phantom_base_pay(tmp_path: Path) -> None:
    # Day 1: Я=22 + Н=8 -> total shift is 22h (<=24h), NOT 30h
    # Day 2: РВ=8 + Н=4 at 500/h -> 8*500*2.0 (8000) + 4*500*0.20 (400) = 8400 (NO phantom +2000 base)
    # Day 3: С=3 + Н=2 at 500/h -> 2*500*1.5 (1500) + 1*500*2.0 (1000) + 2*500*0.20 (200) = 2700 (NO phantom +1000)
    csv_file = _write_csv(
        tmp_path / "night_unified.csv",
        """
Табельный номер;Сотрудник;Дата;Код;Часы;Часовая ставка;Начислено
001;Сменщик Н.Н.;2026-03-02;Я;22;500;11800
001;Сменщик Н.Н.;2026-03-02;Н;8;500;0
001;Сменщик Н.Н.;2026-03-05;РВ;8;500;8400
001;Сменщик Н.Н.;2026-03-05;Н;4;500;0
001;Сменщик Н.Н.;2026-03-07;С;3;500;2700
001;Сменщик Н.Н.;2026-03-07;Н;2;500;0
""",
    )
    rows, _, _ = audit.parse_timesheet(csv_file)
    employees, findings = audit.audit_timesheet(rows)
    assert not any(f.rule_id == "T13_003" for f in findings)
    emp = employees[0]
    # Day1: 11000 + 800 = 11800; Day2: 8000 + 400 = 8400; Day3: 2500 + 200 = 2700 -> total 22900
    assert emp.regular_pay == Decimal("11000.00")
    assert emp.weekend_pay == Decimal("8000.00")
    assert emp.overtime_15_pay == Decimal("1500.00")
    assert emp.overtime_20_pay == Decimal("1000.00")
    assert emp.night_surcharge_pay == Decimal("1400.00")
    assert emp.statutory_total_pay == Decimal("22900.00")
    assert emp.underpayment_rub == Decimal("0.00")
    assert not any(f.rule_id == "T13_005" for f in findings)


def test_t13_003_extended_absence_codes_and_legal_trip_rv(tmp_path: Path) -> None:
    csv_file = _write_csv(
        tmp_path / "absences.csv",
        """
Табельный номер;Сотрудник;Дата;Код;Часы
001;Тест ОД;2026-03-02;Я;8
001;Тест ОД;2026-03-02;ОД;0
002;Тест ПР;2026-03-02;Я;8
002;Тест ПР;2026-03-02;ПР;0
003;Тест Р;2026-03-02;Я;8
003;Тест Р;2026-03-02;Р;0
004;Тест ОЖ;2026-03-02;Я;8
004;Тест ОЖ;2026-03-02;ОЖ;0
005;Тест НН;2026-03-02;Я;8
005;Тест НН;2026-03-02;НН;0
006;Командировка Выходной;2026-03-07;К;0
006;Командировка Выходной;2026-03-07;РВ;8
""",
    )
    rows, _, _ = audit.parse_timesheet(csv_file)
    _, findings = audit.audit_timesheet(rows)
    flagged = {f.employee_id for f in findings if f.rule_id == "T13_003"}
    assert flagged == {"001", "002", "003", "004", "005"}


def test_t13_004_rest_code_does_not_mask_rv_work_on_sunday(tmp_path: Path) -> None:
    csv_file = _write_csv(
        tmp_path / "v_plus_rv.csv",
        """
Табельный номер;Сотрудник;Дата;Код;Часы
001;Воскресный РВ;2026-03-02;Я;8
001;Воскресный РВ;2026-03-03;Я;8
001;Воскресный РВ;2026-03-04;Я;8
001;Воскресный РВ;2026-03-05;Я;8
001;Воскресный РВ;2026-03-06;Я;8
001;Воскресный РВ;2026-03-07;Я;8
001;Воскресный РВ;2026-03-08;В;0
001;Воскресный РВ;2026-03-08;РВ;8
""",
    )
    rows, _, _ = audit.parse_timesheet(csv_file)
    employees, findings = audit.audit_timesheet(rows)
    assert employees[0].max_consecutive_work_days == 7
    assert any(f.rule_id == "T13_004" for f in findings)


def test_t13_005_deduplicate_repeated_monthly_accrued_and_fz91_note(tmp_path: Path) -> None:
    # Monthly total 14000 repeated on all 4 rows; statutory = 3*8*500 (12000) + 3h OT (2500) = 14500 -> underpay 500
    csv_file = _write_csv(
        tmp_path / "repeated_accrued.csv",
        """
Табельный номер;Сотрудник;Дата;Код;Часы;Часовая ставка;Начислено
001;Окладник О.О.;2026-03-02;Я;8;500;14000
001;Окладник О.О.;2026-03-03;Я;8;500;14000
001;Окладник О.О.;2026-03-04;Я;8;500;14000
001;Окладник О.О.;2026-03-04;С;3;500;14000
""",
    )
    rows, _, _ = audit.parse_timesheet(csv_file)
    employees, findings = audit.audit_timesheet(rows)
    assert employees[0].actual_accrued_pay == Decimal("14000.00")
    assert employees[0].underpayment_rub == Decimal("500.00")
    t13_005 = [f for f in findings if f.rule_id == "T13_005"]
    assert len(t13_005) == 1
    assert "ФЗ-91" in t13_005[0].details


def test_norm_hours_summarized_overtime_finding(tmp_path: Path) -> None:
    csv_file = _write_csv(
        tmp_path / "summarized.csv",
        """
Табельный номер;Сотрудник;Дата;Код;Часы
001;Суммированный С.С.;2026-03-02;Я;12
001;Суммированный С.С.;2026-03-03;Я;12
001;Суммированный С.С.;2026-03-04;Я;12
""",
    )
    rows, _, _ = audit.parse_timesheet(csv_file)
    employees, findings = audit.audit_timesheet(rows, norm_hours=Decimal("32"))
    assert employees[0].norm_hours_delta == Decimal("4.00")
    t13_001 = [f for f in findings if f.rule_id == "T13_001" and "104" in f.article_tk_rf]
    assert len(t13_001) == 1
    assert t13_001[0].severity == "high"
    assert "+4.00" in t13_001[0].metric_value


def _read_fixture_rows(path: Path) -> list[list[str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as fh:
        return [row for row in csv.reader(fh, delimiter=";")]


def _assert_matrix_fixture_semantics(rows: list[audit.TimesheetRow]) -> None:
    by_key: dict[tuple[str, str], list[tuple[str, Decimal]]] = {}
    for r in rows:
        by_key.setdefault((r.employee_id, r.work_date.isoformat()), []).append((r.code, r.hours))
    assert {r.employee_id for r in rows} == {"0001", "0002", "0003"}
    assert {r.work_date.year for r in rows} == {2026}
    assert {r.work_date.month for r in rows} == {3}
    assert by_key[("0001", "2026-03-02")] == [("Я", Decimal("8")), ("Н", Decimal("2"))]
    assert by_key[("0001", "2026-03-03")] == [("Я", Decimal("8")), ("С", Decimal("3"))]
    assert by_key[("0001", "2026-03-31")] == [("Я", Decimal("8"))]
    assert by_key[("0002", "2026-03-02")] == [("Я", Decimal("22")), ("Н", Decimal("8"))]
    assert by_key[("0002", "2026-03-08")] == [("РВ", Decimal("8")), ("Н", Decimal("2"))]
    assert by_key[("0003", "2026-03-07")] == [("К", Decimal("0")), ("РВ", Decimal("8"))]
    names = {r.employee_id: r.employee_name for r in rows}
    assert names["0002"] == "Петрова А.С., охранник"

    employees, findings = audit.audit_timesheet(rows, norm_hours=Decimal("176"))
    # Я=22 + Н=8 inside one 24h shift is NOT a > 24h day
    assert not any(f.rule_id == "T13_003" and f.employee_id == "0002" for f in findings)
    # Legal К + РВ on a business trip weekend is NOT a collision, but the real Я/Б on 12.03 is
    t13_003 = [(f.employee_id, f.date_or_period) for f in findings if f.rule_id == "T13_003"]
    assert t13_003 == [("0003", "2026-03-12")]
    assert any(
        f.rule_id == "T13_001" and f.employee_id == "0001" and f.date_or_period == "2026-03-03..2026-03-04"
        for f in findings
    )
    # No rates in a pure T-13 matrix: zero T13_005 spam
    assert not any(f.rule_id == "T13_005" for f in findings)
    assert len(employees) == 3


def test_realistic_1c_t13_matrix_fixture_csv_and_xlsx(tmp_path: Path) -> None:
    fixture = SKILL_DIR / "examples" / "tabel_t13_1c_matrix.csv"
    raw = _read_fixture_rows(fixture)
    # 10-20 row preamble before the day header
    header_idx = next(i for i, r in enumerate(raw) if len(r) > 4 and r[3] == "1" and r[4] == "2")
    assert 10 <= header_idx <= 20

    rows_csv, enc, fmt = audit.parse_timesheet(fixture)
    assert enc == "utf-8-sig"
    assert fmt == "csv-t13-4row"
    _assert_matrix_fixture_semantics(rows_csv)

    xlsx_path = _build_minimal_xlsx(tmp_path / "t13_fixture.xlsx", raw)
    rows_xlsx, enc_x, fmt_x = audit.parse_timesheet(xlsx_path)
    assert enc_x == "xlsx"
    assert fmt_x == "xlsx-t13-4row"
    _assert_matrix_fixture_semantics(rows_xlsx)
    assert [(r.employee_id, r.work_date, r.code, r.hours) for r in rows_xlsx] == [
        (r.employee_id, r.work_date, r.code, r.hours) for r in rows_csv
    ]


def test_matrix_fixture_cli_runs_and_flat_skud_still_works(tmp_path: Path) -> None:
    fixture = SKILL_DIR / "examples" / "tabel_t13_1c_matrix.csv"
    out_dir = tmp_path / "out_matrix"
    assert audit.main(["--input", str(fixture), "--out-dir", str(out_dir), "--strict"]) == 2
    report = json.loads((out_dir / "tabel_t13_audit.json").read_text(encoding="utf-8"))
    assert report["meta"]["format"] == "csv-t13-4row"
    assert report["meta"]["employees_count"] == 3
    # Absolute input path is reduced to the file name (no local paths leak into reports)
    assert report["meta"]["input_file"] == "tabel_t13_1c_matrix.csv"
    flat = SKILL_DIR / "examples" / "tabel_t13_sample.csv"
    rows, _, fmt = audit.parse_timesheet(flat)
    assert fmt == "csv"
    assert len(rows) == 22


def test_consent_yes_never_overrides_later_no_same_employee(tmp_path: Path) -> None:
    csv_file = _write_csv(
        tmp_path / "consent_mix.csv",
        """
Табельный номер;Сотрудник;Дата;Код;Часы;Категория льготника;Письменное согласие
001;Инвалид Б.Б.;2026-03-02;РВ;8;инвалид;да
001;Инвалид Б.Б.;2026-03-03;Н;4;инвалид;да
001;Инвалид Б.Б.;2026-03-04;С;2;инвалид;нет
001;Инвалид Б.Б.;2026-03-05;С;1;инвалид;да
""",
    )
    rows, _, _ = audit.parse_timesheet(csv_file)
    employees, findings = audit.audit_timesheet(rows)
    t13_002 = [f.date_or_period for f in findings if f.rule_id == "T13_002"]
    assert t13_002 == ["2026-03-04"]
    assert employees[0].written_consent is False


def test_t13_005_zero_spam_for_clean_staff_and_negative_accrual_anomaly(tmp_path: Path) -> None:
    csv_file = _write_csv(
        tmp_path / "multi_clean.csv",
        """
Табельный номер;Сотрудник;Дата;Код;Часы;Часовая ставка;Начислено
001;Чистый А;2026-03-02;Я;8;500;4000
001;Чистый А;2026-03-02;С;2;500;1500
002;Чистый Б;2026-03-08;РВ;8;400;6400
003;Чистый В;2026-03-02;Я;8;600;4800
003;Чистый В;2026-03-02;Н;2;600;240
004;Сторно Г;2026-03-02;Я;8;500;-100
""",
    )
    rows, _, _ = audit.parse_timesheet(csv_file)
    employees, findings = audit.audit_timesheet(rows)
    t13_005 = [f for f in findings if f.rule_id == "T13_005"]
    assert [f.employee_id for f in t13_005] == ["004"]
    assert t13_005[0].metric_value == "Начислено -100.00 руб."
    assert {e.employee_id: e.underpayment_rub for e in employees}["001"] == Decimal("0.00")


def test_csv_keeps_plain_negative_numbers_but_escapes_formulas() -> None:
    assert audit.sanitize_csv_cell("-12.50") == "-12.50"
    assert audit.sanitize_csv_cell("-4,00") == "-4,00"
    assert audit.sanitize_csv_cell("-1+1") == "'-1+1"
    assert audit.sanitize_csv_cell("=HYPERLINK(1)") == "'=HYPERLINK(1)"
    assert audit.sanitize_csv_cell("+7") == "'+7"


def test_cli_help_exit_0_and_missing_args_exit_1(capsys: pytest.CaptureFixture[str]) -> None:
    assert audit.main(["--help"]) == 0
    assert audit.main([]) == 1
    assert audit.main(["--input"]) == 1
    assert audit.main(["--nonexistent-bad-flag"]) == 1


def test_t13_4row_matrix_blank_and_omitted_vacation_hours_row_no_shift(tmp_path: Path) -> None:
    # Employee 1 is on vacation (ОТ) for the entire first half (1..15) so their hours sub-row is completely blank.
    # Employee 2 is on sick leave (Б) for 1..15 with the blank hours row physically omitted from the export.
    # Employee 3 works normal shifts; must NOT shift or crash with Invalid decimal value: 'Я'.
    csv_file = _write_csv(
        tmp_path / "t13_vacation_blank.csv",
        """
Отчетный период;с 01.03.2026 по 31.03.2026;;;;;;;;;;;;;;;;;
Номер по порядку;Фамилия, инициалы;Табельный номер;Отметки;;;;;;;;;;;;;;;
;;;1;2;3;4;5;6;7;8;9;10;11;12;13;14;15;X
;;;16;17;18;19;20;21;22;23;24;25;26;27;28;29;30;31
1;2;3;4;4;4;4;4;4;4;4;4;4;4;4;4;4;4;4
1;Отпускной И.И.;001;ОТ;ОТ;ОТ;ОТ;ОТ;ОТ;ОТ;ОТ;ОТ;ОТ;ОТ;ОТ;ОТ;ОТ;ОТ;X
;;;;;;;;;;;;;;;;;;
;;;Я;Я;Я;Я;Я;В;В;Я;Я;Я;Я;Я;В;В;Я;Я
;;;8;8;8;8;8;;;8;8;8;8;8;;;8;8
2;Больничный П.П.;002;Б;Б;Б;Б;Б;Б;Б;Б;Б;Б;Б;Б;Б;Б;Б;X
;;;Я;Я;Я;Я;Я;В;В;Я;Я;Я;Я;Я;В;В;Я;Я
;;;8;8;8;8;8;;;8;8;8;8;8;;;8;8
3;Рабочий С.С.;003;Я;Я;Я;Я;Я;В;В;Я;Я;Я;Я;Я;В;В;Я;X
;;;8;8;8;8;8;;;8;8;8;8;8;;;8;
;;;Я;Я;Я;Я;Я;В;В;Я;Я;Я;Я;Я;В;В;Я;Я
;;;8;8;8;8;8;;;8;8;8;8;8;;;8;8
Итого;;;;;;;;;;;;;;;;;;
""",
    )
    rows, _, fmt = audit.parse_timesheet(csv_file)
    assert fmt == "csv-t13-4row"
    by_emp: dict[str, list[audit.TimesheetRow]] = {}
    for r in rows:
        by_emp.setdefault(r.employee_id, []).append(r)

    assert set(by_emp.keys()) == {"001", "002", "003"}
    # Employee 001: days 1..15 are ОТ with 0 hours; day 16 is Я with 8 hours
    emp1_by_day = {r.work_date.day: (r.code, r.hours) for r in by_emp["001"]}
    assert emp1_by_day[1] == ("ОТ", Decimal("0"))
    assert emp1_by_day[15] == ("ОТ", Decimal("0"))
    assert emp1_by_day[16] == ("Я", Decimal("8"))
    # Employee 002 (omitted hours row): days 1..15 are Б with 0 hours; day 16 is Я with 8 hours
    emp2_by_day = {r.work_date.day: (r.code, r.hours) for r in by_emp["002"]}
    assert emp2_by_day[1] == ("Б", Decimal("0"))
    assert emp2_by_day[16] == ("Я", Decimal("8"))
    # Employee 003: day 1 is Я with 8 hours (never shifted)
    emp3_by_day = {r.work_date.day: (r.code, r.hours) for r in by_emp["003"]}
    assert emp3_by_day[1] == ("Я", Decimal("8"))
    assert emp3_by_day[31] == ("Я", Decimal("8"))


def test_t13_preamble_excel_serial_date_and_multisheet_rph_xlsx(tmp_path: Path) -> None:
    # Excel serial 46082 == 2026-03-01 (1899-12-30 + 46082 days)
    yr, mo = audit._extract_period_from_preamble([["Отчетный период", "46082", "46112"]])
    assert (yr, mo) == (2026, 3)

    # Multi-sheet .xlsx: Sheet1 is a cover page, Sheet2 has the flat timesheet; sharedStrings contains <rPh>
    xlsx_path = tmp_path / "multisheet_rph.xlsx"
    ss_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="7" uniqueCount="7">'
        "<si><t>Табельный номер</t><rPh sb=\"0\" eb=\"2\"><t>PHONETIC</t></rPh></si>"
        "<si><t>Сотрудник</t></si>"
        "<si><t>Дата</t></si>"
        "<si><t>Код</t></si>"
        "<si><t>Часы</t></si>"
        "<si><t>Иванов И.И.</t><rPh sb=\"0\" eb=\"6\"><t>IVANOV_RUBY</t></rPh></si>"
        "<si><t>Я</t></si>"
        "</sst>"
    )
    cover_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Титульный лист</t></is></c></row></sheetData>'
        "</worksheet>"
    )
    data_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<sheetData>"
        '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c><c r="D1" t="s"><v>3</v></c><c r="E1" t="s"><v>4</v></c></row>'
        '<row r="2"><c r="A2"><v>77</v></c><c r="B2" t="s"><v>5</v></c><c r="C2"><v>46083</v></c><c r="D2" t="s"><v>6</v></c><c r="E2"><v>8</v></c></row>'
        "</sheetData>"
        "</worksheet>"
    )
    wb_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets>'
        '<sheet name="Титул" sheetId="1" r:id="rId1"/>'
        '<sheet name="Табель" sheetId="2" r:id="rId2"/>'
        "</sheets></workbook>"
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>'
        "</Relationships>"
    )
    with zipfile.ZipFile(xlsx_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", wb_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        zf.writestr("xl/worksheets/sheet1.xml", cover_xml)
        zf.writestr("xl/worksheets/sheet2.xml", data_xml)

    rows, enc, fmt = audit.parse_timesheet(xlsx_path)
    assert enc == "xlsx"
    assert fmt == "xlsx"
    assert len(rows) == 1
    assert rows[0].employee_id == "77"
    assert rows[0].employee_name == "Иванов И.И."
    assert rows[0].work_date.isoformat() == "2026-03-02"


def test_readme_documents_fz91_and_matrix_and_sample_output_clean() -> None:
    if not (Path(__file__).resolve().parents[1] / "examples" / "sample_output").is_dir():
        pytest.skip("examples/sample_output omitted in public export")
    readme = (SKILL_DIR / "README.md").read_text(encoding="utf-8")
    assert "ФЗ-91" in readme
    assert "tabel_t13_1c_matrix.csv" in readme
    out_dir = SKILL_DIR / "examples" / "sample_output"
    for name in ("tabel_t13_audit.json", "tabel_t13_audit.md", "tabel_t13_audit.csv"):
        text = (out_dir / name).read_text(encoding="utf-8-sig")
        assert "C:\\Users" not in text and "C:/Users" not in text and "C:\\\\Users" not in text
        assert "\u2014" not in text
    md = (out_dir / "tabel_t13_audit.md").read_text(encoding="utf-8")
    assert "ФЗ-91" in md
