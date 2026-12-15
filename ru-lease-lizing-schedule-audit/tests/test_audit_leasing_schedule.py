from __future__ import annotations

import csv
import json
import sys
import zipfile
from datetime import date, timedelta
from decimal import Decimal
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import audit_leasing_schedule as als
try:
    from publishing import publish_gitverse
except ImportError:
    publish_gitverse = None  # type: ignore[assignment]


def _write_csv(path: Path, header: list[str], rows: list[list[str]], *, delimiter: str = ";", encoding: str = "utf-8-sig") -> Path:
    lines = [delimiter.join(header)] + [delimiter.join(r) for r in rows]
    path.write_bytes(("\n".join(lines) + "\n").encode(encoding))
    return path


def _build_minimal_xlsx(path: Path, rows: list[list[str | int | float]]) -> Path:
    """Create a valid minimal .xlsx workbook using stdlib zipfile only."""
    shared_strings: list[str] = []
    ss_index: dict[str, int] = {}

    def _ss_idx(text: str) -> int:
        if text not in ss_index:
            ss_index[text] = len(shared_strings)
            shared_strings.append(text)
        return ss_index[text]

    def _col_letter(idx: int) -> str:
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
            ref = f"{_col_letter(c_idx)}{r_idx}"
            if isinstance(val, (int, float)):
                cells_xml.append(f'<c r="{ref}"><v>{val}</v></c>')
            else:
                idx = _ss_idx(str(val))
                cells_xml.append(f'<c r="{ref}" t="s"><v>{idx}</v></c>')
        sheet_rows_xml.append(f'<row r="{r_idx}">{"".join(cells_xml)}</row>')

    ss_items = "".join(f"<si><t>{s}</t></si>" for s in shared_strings)
    shared_strings_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f"{ss_items}</sst>"
    )
    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(sheet_rows_xml)}</sheetData>'
        "</worksheet>"
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Schedule" sheetId="1" r:id="rId1"/></sheets>'
        "</workbook>"
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )

    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/sharedStrings.xml", shared_strings_xml)
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)
    return path


def _make_clean_annuity_rows(
    start: date,
    months: int,
    payment: Decimal,
    vat_rate: Decimal = Decimal("22"),
    buyout: Decimal = Decimal("50000.00"),
) -> list[list[str]]:
    rows: list[list[str]] = []
    for m in range(1, months + 1):
        dt = start + timedelta(days=30 * m)
        vat = als.q2(payment * vat_rate / (Decimal("100") + vat_rate))
        rows.append([dt.isoformat(), "Лизинговый платеж", str(payment), str(vat)])
    if buyout > 0:
        dt_end = start + timedelta(days=30 * months)
        vat_b = als.q2(buyout * vat_rate / (Decimal("100") + vat_rate))
        rows.append([dt_end.isoformat(), "Выкупной платеж", str(buyout), str(vat_b)])
    return rows


def test_xirr_known_annuity_accuracy() -> None:
    """Verify exact XIRR solver matches analytical effective annual rate 20.00%."""
    d0 = date(2026, 1, 1)
    target_r = 0.20
    principal = 1_000_000.0
    # 12 equal payments spaced by 30 days: compute exact annuity payment for 20% effective XIRR
    dates = [d0 + timedelta(days=30 * i) for i in range(1, 13)]
    discount_sum = sum(1.0 / ((1.0 + target_r) ** ((dt - d0).days / 365.0)) for dt in dates)
    pmt = als.q2(Decimal(str(principal / discount_sum)))

    cfs: list[tuple[date, Decimal]] = [(d0, Decimal("1000000.00"))]
    for dt in dates:
        cfs.append((dt, -pmt))

    solved = als.solve_xirr_pct(cfs)
    assert abs(solved - Decimal("20.00")) <= Decimal("0.01")


def test_leas001_hidden_effective_rate(tmp_path: Path) -> None:
    sched = tmp_path / "expensive.csv"
    rows = [["2026-01-15", "Аванс", "1000000.00", "180327.87"]]
    for m in range(1, 25):
        dt = date(2026, 1, 15) + timedelta(days=30 * m)
        rows.append([dt.isoformat(), "Лизинговый платеж", "240000.00", "43278.69"])
    _write_csv(sched, ["Дата", "Тип платежа", "Сумма с НДС", "НДС"], rows)

    res = als.audit_single_schedule(
        sched,
        asset_price_gross=Decimal("5000000"),
        tax_regime="osno",
        vat_rate_pct=Decimal("22"),
        profit_tax_rate_pct=Decimal("25"),
        loan_rate_pct=None,
    )
    codes = {f.rule_id: f.severity for f in res.findings}
    assert codes.get("LEAS001") == "critical"
    assert res.xirr_pre_tax_pct > Decimal("35.00")


def test_leas002_vat_and_total_mismatch(tmp_path: Path) -> None:
    sched = tmp_path / "bad_vat.csv"
    rows = [
        ["2026-01-15", "Лизинговый платеж", "122000.00", "10000.00"],  # wrong VAT (should be 22000.00)
        ["2026-02-15", "Лизинговый платеж", "122000.00", "22000.00"],
        ["Итого", "", "300000.00", "32000.00"],  # wrong declared total (sum is 244000)
    ]
    _write_csv(sched, ["Дата", "Тип платежа", "Сумма с НДС", "НДС"], rows)

    res = als.audit_single_schedule(
        sched,
        asset_price_gross=Decimal("220000"),
        tax_regime="osno",
        vat_rate_pct=Decimal("22"),
        profit_tax_rate_pct=Decimal("25"),
        loan_rate_pct=None,
    )
    leas002 = [f for f in res.findings if f.rule_id == "LEAS002"]
    assert len(leas002) == 1
    assert leas002[0].severity == "high"
    assert "итоговая строка" in leas002[0].details


def test_leas003_nominal_buyout_fns_risk(tmp_path: Path) -> None:
    sched = tmp_path / "nominal_buyout.csv"
    rows = _make_clean_annuity_rows(date(2026, 1, 1), 12, Decimal("90000.00"), buyout=Decimal("500.00"))
    _write_csv(sched, ["Дата", "Тип платежа", "Сумма с НДС", "НДС"], rows)

    res = als.audit_single_schedule(
        sched,
        asset_price_gross=Decimal("1000000"),
        tax_regime="osno",
        vat_rate_pct=Decimal("22"),
        profit_tax_rate_pct=Decimal("25"),
        loan_rate_pct=None,
    )
    leas003 = [f for f in res.findings if f.rule_id == "LEAS003"]
    assert len(leas003) == 1
    assert leas003[0].severity == "high"
    assert res.buyout_gross == Decimal("500.00")


def test_leas003_balloon_buyout_risk(tmp_path: Path) -> None:
    sched = tmp_path / "balloon_buyout.csv"
    rows = _make_clean_annuity_rows(date(2026, 1, 1), 12, Decimal("65000.00"), buyout=Decimal("350000.00"))
    _write_csv(sched, ["Дата", "Тип платежа", "Сумма с НДС", "НДС"], rows)

    res = als.audit_single_schedule(
        sched,
        asset_price_gross=Decimal("1000000"),
        tax_regime="osno",
        vat_rate_pct=Decimal("22"),
        profit_tax_rate_pct=Decimal("25"),
        loan_rate_pct=None,
    )
    leas003 = [f for f in res.findings if f.rule_id == "LEAS003"]
    assert len(leas003) == 1
    assert leas003[0].severity == "high"
    assert res.buyout_gross == Decimal("350000.00")


def test_leas004_front_loaded_schedule(tmp_path: Path) -> None:
    sched = tmp_path / "front_loaded.csv"
    # 70% paid on day 0 + first 3 months, small tail over rest of 2-year term
    rows = [
        ["2026-01-01", "Аванс", "3500000.00", "631147.54"],
        ["2026-02-01", "Лизинговый платеж", "500000.00", "90163.93"],
        ["2026-03-01", "Лизинговый платеж", "500000.00", "90163.93"],
        ["2026-09-01", "Лизинговый платеж", "500000.00", "90163.93"],
        ["2027-06-01", "Лизинговый платеж", "500000.00", "90163.93"],
        ["2028-01-01", "Лизинговый платеж", "500000.00", "90163.93"],
    ]
    _write_csv(sched, ["Дата", "Тип платежа", "Сумма с НДС", "НДС"], rows)

    res = als.audit_single_schedule(
        sched,
        asset_price_gross=Decimal("5000000"),
        tax_regime="osno",
        vat_rate_pct=Decimal("22"),
        profit_tax_rate_pct=Decimal("25"),
        loan_rate_pct=None,
    )
    leas004 = [f for f in res.findings if f.rule_id == "LEAS004"]
    assert len(leas004) == 1
    assert leas004[0].severity == "high"
    assert res.front_loaded_share_pct > Decimal("60.00")


def test_leas005_usn_6_zero_tax_shield(tmp_path: Path) -> None:
    sched = tmp_path / "usn6.csv"
    rows = _make_clean_annuity_rows(date(2026, 1, 1), 12, Decimal("90000.00"), buyout=Decimal("20000.00"))
    _write_csv(sched, ["Дата", "Тип платежа", "Сумма с НДС", "НДС"], rows)

    res = als.audit_single_schedule(
        sched,
        asset_price_gross=Decimal("1000000"),
        tax_regime="usn_income_6",
        vat_rate_pct=Decimal("22"),
        profit_tax_rate_pct=Decimal("25"),
        loan_rate_pct=None,
    )
    assert res.tax_shield_vat_rub == Decimal("0.00")
    assert res.tax_shield_profit_rub == Decimal("0.00")
    assert res.xirr_after_tax_pct == res.xirr_pre_tax_pct
    assert res.effective_cost_after_tax_rub == res.total_payments_gross
    assert any(f.rule_id == "LEAS005" and f.severity == "medium" for f in res.findings)


def test_osno_25_profit_22_vat_vs_usn_15_and_usn_6(tmp_path: Path) -> None:
    sched = tmp_path / "compare_regimes.csv"
    rows = _make_clean_annuity_rows(date(2026, 1, 1), 12, Decimal("95000.00"), buyout=Decimal("20000.00"))
    _write_csv(sched, ["Дата", "Тип платежа", "Сумма с НДС", "НДС"], rows)

    osno = als.audit_single_schedule(
        sched, Decimal("1000000"), "osno", Decimal("22"), Decimal("25"), None
    )
    usn15 = als.audit_single_schedule(
        sched, Decimal("1000000"), "usn_income_expense_15", Decimal("22"), Decimal("25"), None
    )
    usn6 = als.audit_single_schedule(
        sched, Decimal("1000000"), "usn_income_6", Decimal("22"), Decimal("25"), None
    )

    assert osno.tax_shield_vat_rub == osno.total_vat
    assert osno.tax_shield_profit_rub == als.q2(osno.total_payments_net * Decimal("0.25"))
    assert usn15.tax_shield_vat_rub == Decimal("0.00")
    assert usn15.tax_shield_profit_rub == als.q2(usn15.total_payments_gross * Decimal("0.15"))
    assert usn6.tax_shield_vat_rub == Decimal("0.00")
    assert usn6.tax_shield_profit_rub == Decimal("0.00")
    assert osno.xirr_after_tax_pct < usn15.xirr_after_tax_pct < usn6.xirr_after_tax_pct


def test_leas005_loses_to_bank_loan_benchmark(tmp_path: Path) -> None:
    sched = tmp_path / "vs_loan.csv"
    rows = _make_clean_annuity_rows(date(2026, 1, 1), 12, Decimal("98000.00"), buyout=Decimal("20000.00"))
    _write_csv(sched, ["Дата", "Тип платежа", "Сумма с НДС", "НДС"], rows)

    res = als.audit_single_schedule(
        sched, Decimal("1000000"), "osno", Decimal("22"), Decimal("25"), Decimal("15.00")
    )
    leas005 = [f for f in res.findings if f.rule_id == "LEAS005"]
    assert len(leas005) == 1
    assert "банковского кредита" in leas005[0].details


def test_multi_file_directory_ranking(tmp_path: Path) -> None:
    proposals = tmp_path / "proposals"
    proposals.mkdir()
    _write_csv(
        proposals / "offer_high.csv",
        ["Дата", "Тип платежа", "Сумма с НДС", "НДС"],
        _make_clean_annuity_rows(date(2026, 1, 1), 12, Decimal("102000.00"), buyout=Decimal("20000.00")),
    )
    _write_csv(
        proposals / "offer_best.csv",
        ["Дата", "Тип платежа", "Сумма с НДС", "НДС"],
        _make_clean_annuity_rows(date(2026, 1, 1), 12, Decimal("88000.00"), buyout=Decimal("20000.00")),
    )
    _write_csv(
        proposals / "offer_mid.csv",
        ["Дата", "Тип платежа", "Сумма с НДС", "НДС"],
        _make_clean_annuity_rows(date(2026, 1, 1), 12, Decimal("94000.00"), buyout=Decimal("20000.00")),
    )

    out_dir = tmp_path / "out"
    rc = als.main([
        "--input", str(proposals),
        "--asset-price-gross", "1000000",
        "--tax-regime", "osno",
        "--vat-rate", "22",
        "--out-dir", str(out_dir),
    ])
    assert rc == 0
    report = json.loads((out_dir / "leasing_schedule_audit.json").read_text(encoding="utf-8"))
    assert report["schedules_count"] == 3
    names = [s["schedule_name"] for s in report["schedules"]]
    assert names == ["offer_best.csv", "offer_mid.csv", "offer_high.csv"]
    assert [s["rank"] for s in report["schedules"]] == [1, 2, 3]


def test_stdlib_xlsx_reader(tmp_path: Path) -> None:
    xlsx_path = tmp_path / "schedule.xlsx"
    # Excel serial date for 2026-01-15 is (date(2026,1,15) - date(1899,12,30)).days = 46037
    base_serial = (date(2026, 1, 15) - date(1899, 12, 30)).days
    xlsx_rows: list[list[str | int | float]] = [
        ["Дата платежа", "Тип платежа", "Сумма с НДС", "НДС"],
    ]
    for m in range(1, 13):
        xlsx_rows.append([base_serial + 30 * m, "Лизинговый платеж", 91000.00, 16409.84])
    xlsx_rows.append([base_serial + 360, "Выкупной платеж", 20000.00, 3606.56])
    _build_minimal_xlsx(xlsx_path, xlsx_rows)

    res = als.audit_single_schedule(
        xlsx_path, Decimal("1000000"), "osno", Decimal("22"), Decimal("25"), None
    )
    assert res.row_count == 13
    assert res.total_payments_gross == Decimal("1112000.00")
    assert res.buyout_gross == Decimal("20000.00")
    assert not any(f.rule_id == "LEAS002" for f in res.findings)


def test_cp1251_semicolon_csv_autodetect(tmp_path: Path) -> None:
    sched = tmp_path / "cp1251_schedule.csv"
    rows = [
        ["15.02.2026", "Лизинговый платеж", "91 000,00 руб.", "16 409,84"],
        ["15.03.2026", "Лизинговый платеж", "91 000,00 руб.", "16 409,84"],
        ["15.04.2026", "Лизинговый платеж", "91 000,00 руб.", "16 409,84"],
        ["15.05.2026", "Лизинговый платеж", "91 000,00 руб.", "16 409,84"],
        ["15.06.2026", "Лизинговый платеж", "91 000,00 руб.", "16 409,84"],
        ["15.07.2026", "Лизинговый платеж", "91 000,00 руб.", "16 409,84"],
        ["15.08.2026", "Лизинговый платеж", "91 000,00 руб.", "16 409,84"],
        ["15.09.2026", "Лизинговый платеж", "91 000,00 руб.", "16 409,84"],
        ["15.10.2026", "Лизинговый платеж", "91 000,00 руб.", "16 409,84"],
        ["15.11.2026", "Лизинговый платеж", "91 000,00 руб.", "16 409,84"],
        ["15.12.2026", "Лизинговый платеж", "91 000,00 руб.", "16 409,84"],
        ["15.01.2027", "Лизинговый платеж", "91 000,00 руб.", "16 409,84"],
    ]
    _write_csv(sched, ["Дата", "Тип платежа", "Сумма с НДС", "НДС"], rows, delimiter=";", encoding="cp1251")

    res = als.audit_single_schedule(
        sched, Decimal("1000000"), "osno", Decimal("22"), Decimal("25"), None
    )
    assert res.row_count == 12
    assert res.total_payments_gross == Decimal("1092000.00")


def test_clean_pass_exit_0_even_with_strict(tmp_path: Path) -> None:
    sched = tmp_path / "clean.csv"
    # Modest rate ~12% XIRR, 0 advance, normal 20k buyout, valid VAT, beats 20% loan
    rows = _make_clean_annuity_rows(date(2026, 1, 1), 12, Decimal("87000.00"), buyout=Decimal("20000.00"))
    _write_csv(sched, ["Дата", "Тип платежа", "Сумма с НДС", "НДС"], rows)

    out_dir = tmp_path / "out_clean"
    rc = als.main([
        "--input", str(sched),
        "--asset-price-gross", "1000000",
        "--tax-regime", "osno",
        "--vat-rate", "22",
        "--profit-tax-rate", "25",
        "--loan-rate-pct", "20",
        "--out-dir", str(out_dir),
        "--strict",
    ])
    assert rc == 0
    report = json.loads((out_dir / "leasing_schedule_audit.json").read_text(encoding="utf-8"))
    assert report["schedules"][0]["findings"] == []


def test_strict_mode_exit_2_on_high_or_critical(tmp_path: Path) -> None:
    sched = tmp_path / "risky.csv"
    rows = _make_clean_annuity_rows(date(2026, 1, 1), 12, Decimal("90000.00"), buyout=Decimal("100.00"))
    _write_csv(sched, ["Дата", "Тип платежа", "Сумма с НДС", "НДС"], rows)

    rc = als.main([
        "--input", str(sched),
        "--asset-price-gross", "1000000",
        "--out-dir", str(tmp_path / "out_strict"),
        "--strict",
    ])
    assert rc == 2


def test_invalid_input_exit_1(tmp_path: Path) -> None:
    rc_missing = als.main([
        "--input", str(tmp_path / "nonexistent.csv"),
        "--asset-price-gross", "1000000",
        "--out-dir", str(tmp_path / "out1"),
    ])
    assert rc_missing == 1

    sched = tmp_path / "ok.csv"
    _write_csv(
        sched,
        ["Дата", "Тип платежа", "Сумма с НДС"],
        _make_clean_annuity_rows(date(2026, 1, 1), 12, Decimal("90000.00")),
    )
    rc_bad_price = als.main([
        "--input", str(sched),
        "--asset-price-gross", "-500",
        "--out-dir", str(tmp_path / "out2"),
    ])
    assert rc_bad_price == 1


def test_csv_formula_injection_protection(tmp_path: Path) -> None:
    assert als.sanitize_csv_cell("=CMD|' /C calc'!A0") == "'=CMD|' /C calc'!A0"
    assert als.sanitize_csv_cell("+1+1") == "'+1+1"
    assert als.sanitize_csv_cell("@SUM(A1:A2)") == "'@SUM(A1:A2)"
    assert als.sanitize_csv_cell("-SUM(A1:A2)") == "'-SUM(A1:A2)"
    assert als.sanitize_csv_cell("-150.25") == "-150.25"

    malicious_name = "=HYPERLINK(\"http://evil.test\").csv"
    # On Windows, quotes are not valid in filenames; use formula prefix valid on Windows
    sched = tmp_path / "=SUM(A1)+1.csv"
    rows = _make_clean_annuity_rows(date(2026, 1, 1), 12, Decimal("90000.00"), buyout=Decimal("20000.00"))
    _write_csv(sched, ["Дата", "Тип платежа", "Сумма с НДС", "НДС"], rows)

    out_dir = tmp_path / "out_csv"
    rc = als.main([
        "--input", str(sched),
        "--asset-price-gross", "1000000",
        "--out-dir", str(out_dir),
    ])
    assert rc == 0
    with (out_dir / "leasing_schedule_audit.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        csv_rows = list(csv.DictReader(fh, delimiter=";"))
    assert csv_rows[0]["schedule_name"].startswith("'=SUM(A1)+1.csv")
    assert malicious_name  # keep reference clean


def test_publish_gitverse_render_manifests() -> None:
    if publish_gitverse is None:
        pytest.skip("publishing/ not present in standalone public export")
    templates_dir = REPO_ROOT / "publishing" / "ru-lease-lizing-schedule-audit"
    rendered = publish_gitverse.render_manifests(
        templates_dir,
        "Nvd147",
        skill_slug="ru-lease-lizing-schedule-audit",
    )
    assert set(rendered.keys()) == {"ru", "en"}
    for locale in ("ru", "en"):
        assert rendered[locale]["name"] == "ru-lease-lizing-schedule-audit"
        assert rendered[locale]["category"] == "Productivity"
        assert rendered[locale]["author"] == "Nvd147"
        assert "Nvd147/agent-skills/ru-lease-lizing-schedule-audit" == rendered[locale]["skill_link"]
        saved_path = templates_dir / "rendered" / locale / "ru-lease-lizing-schedule-audit.json"
        assert saved_path.exists()
        assert json.loads(saved_path.read_text(encoding="utf-8")) == rendered[locale]


def _build_multisheet_xlsx(
    path: Path,
    sheets: list[tuple[str, list[list[str | int | float]]]],
) -> Path:
    """Create a valid multi-sheet .xlsx workbook using stdlib zipfile only."""
    shared_strings: list[str] = []
    ss_index: dict[str, int] = {}

    def _ss_idx(text: str) -> int:
        if text not in ss_index:
            ss_index[text] = len(shared_strings)
            shared_strings.append(text)
        return ss_index[text]

    def _col_letter(idx: int) -> str:
        res = ""
        n = idx + 1
        while n > 0:
            n, rem = divmod(n - 1, 26)
            res = chr(ord("A") + rem) + res
        return res

    sheet_xml_map: dict[str, str] = {}
    wb_sheet_tags: list[str] = []
    rel_tags: list[str] = []

    for s_idx, (s_name, rows) in enumerate(sheets, start=1):
        sheet_rows_xml: list[str] = []
        for r_idx, row in enumerate(rows, start=1):
            cells_xml: list[str] = []
            for c_idx, val in enumerate(row):
                ref = f"{_col_letter(c_idx)}{r_idx}"
                if isinstance(val, (int, float)):
                    cells_xml.append(f'<c r="{ref}"><v>{val}</v></c>')
                else:
                    idx = _ss_idx(str(val))
                    cells_xml.append(f'<c r="{ref}" t="s"><v>{idx}</v></c>')
            sheet_rows_xml.append(f'<row r="{r_idx}">{"".join(cells_xml)}</row>')

        sheet_xml_map[f"xl/worksheets/sheet{s_idx}.xml"] = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            f'<sheetData>{"".join(sheet_rows_xml)}</sheetData>'
            "</worksheet>"
        )
        wb_sheet_tags.append(
            f'<sheet name="{s_name}" sheetId="{s_idx}" r:id="rId{s_idx}"/>'
        )
        rel_tags.append(
            f'<Relationship Id="rId{s_idx}" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            f'Target="worksheets/sheet{s_idx}.xml"/>'
        )

    ss_items = "".join(f"<si><t>{s}</t></si>" for s in shared_strings)
    shared_strings_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f"{ss_items}</sst>"
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f'<sheets>{"".join(wb_sheet_tags)}</sheets>'
        "</workbook>"
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        f'{"".join(rel_tags)}'
        "</Relationships>"
    )

    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/sharedStrings.xml", shared_strings_xml)
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        for s_path, s_xml in sheet_xml_map.items():
            zf.writestr(s_path, s_xml)
    return path


def test_readme_uses_relative_script_path() -> None:
    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    assert "python scripts/audit_leasing_schedule.py" in readme
    assert "python products/" not in readme


def test_cli_help_exit_0_and_bad_start_date_exit_1(tmp_path: Path) -> None:
    assert als.main(["--help"]) == 0
    sched = tmp_path / "s.csv"
    _write_csv(
        sched,
        ["Дата", "Тип платежа", "Сумма с НДС"],
        _make_clean_annuity_rows(date(2026, 1, 1), 12, Decimal("90000.00")),
    )
    rc_bad_date = als.main([
        "--input", str(sched),
        "--asset-price-gross", "1000000",
        "--start-date", "2026-99-99",
        "--out-dir", str(tmp_path / "out_bad_date"),
    ])
    assert rc_bad_date == 1


def test_zero_advance_inferred_start_date_and_explicit_override(tmp_path: Path) -> None:
    sched = tmp_path / "zero_advance_12m.csv"
    rows: list[list[str]] = []
    for m in range(1, 13):
        dt = als._add_months(date(2026, 1, 15), m)
        rows.append([dt.isoformat(), "Лизинговый платеж", "91000.00", "16409.84"])
    _write_csv(sched, ["Дата", "Тип платежа", "Сумма с НДС", "НДС"], rows)

    inferred = als.audit_single_schedule(
        sched, Decimal("1000000"), "osno", Decimal("22"), Decimal("25"), None
    )
    assert inferred.start_date == "2026-01-15"
    assert inferred.end_date == "2027-01-15"
    assert inferred.term_days == 365

    explicit = als.audit_single_schedule(
        sched,
        Decimal("1000000"),
        "osno",
        Decimal("22"),
        Decimal("25"),
        None,
        start_date=date(2026, 1, 1),
    )
    assert explicit.start_date == "2026-01-01"
    assert explicit.term_days == 379


def test_apples_to_apples_loan_comparison(tmp_path: Path) -> None:
    sched = tmp_path / "loan_cmp.csv"
    # 12 monthly payments of 95,000 on 1,000,000 -> pre-tax XIRR ~26%, after-tax OSNO ~19.5%
    rows = _make_clean_annuity_rows(date(2026, 1, 1), 12, Decimal("95000.00"), buyout=Decimal("0.00"))
    _write_csv(sched, ["Дата", "Тип платежа", "Сумма с НДС", "НДС"], rows)

    # Against 24% pre-tax loan (18.00% after-tax on OSNO 25%), after-tax XIRR (~19.5%) > 18% AND pre-tax > 24%
    osno = als.audit_single_schedule(
        sched, Decimal("1000000"), "osno", Decimal("22"), Decimal("25"), Decimal("24.00")
    )
    assert osno.loan_rate_after_tax_pct == Decimal("18.00")
    assert osno.xirr_after_tax_pct > osno.loan_rate_after_tax_pct
    assert osno.xirr_after_tax_pct < Decimal("24.00")
    leas005 = [f for f in osno.findings if f.rule_id == "LEAS005"]
    assert len(leas005) == 1
    assert "после налогов" in leas005[0].details
    assert "до налогов" in leas005[0].details

    usn15 = als.audit_single_schedule(
        sched, Decimal("1000000"), "usn_income_expense_15", Decimal("22"), Decimal("25"), Decimal("20.00")
    )
    assert usn15.loan_rate_after_tax_pct == Decimal("17.00")

    usn6 = als.audit_single_schedule(
        sched, Decimal("1000000"), "usn_income_6", Decimal("22"), Decimal("25"), Decimal("20.00")
    )
    assert usn6.loan_rate_after_tax_pct == Decimal("20.00")


def test_advance_shield_spread_and_outright_purchase_comparison(tmp_path: Path) -> None:
    sched = tmp_path / "advance_30pct.csv"
    # 30% advance (1,500,000) on day 0 + 24 monthly payments of 185,000 on 5,000,000 asset
    rows = [["2026-01-15", "Авансовый платеж", "1500000.00", "270491.80"]]
    for m in range(1, 25):
        dt = als._add_months(date(2026, 1, 15), m)
        rows.append([dt.isoformat(), "Лизинговый платеж", "185000.00", "33360.66"])
    _write_csv(sched, ["Дата", "Тип платежа", "Сумма с НДС", "НДС"], rows)

    res = als.audit_single_schedule(
        sched, Decimal("5000000"), "osno", Decimal("22"), Decimal("25"), None
    )

    # Naive Day-0 lump deduction would reduce day-0 advance outflow by shield_factor, lowering XIRR
    asset_net = als.q2(Decimal("5000000") * Decimal("100") / Decimal("122"))
    net_overpayment = res.total_payments_net - asset_net
    naive_factor = Decimal("1") - (net_overpayment / res.total_payments_net) * Decimal("0.25")
    parsed_rows, _, _ = als.parse_schedule_file(sched)
    naive_cfs = [(date(2026, 1, 15), asset_net)]
    for r in parsed_rows:
        r_net = als.q2(r.payment_gross - (r.explicit_vat or Decimal("0")))
        naive_cfs.append((r.payment_date, -als.q2(r_net * naive_factor)))
    naive_xirr = als.solve_xirr_pct(naive_cfs)
    assert res.xirr_after_tax_pct > naive_xirr

    # Outright purchase on OSNO: asset_net (4,098,360.66) - 25% depreciation shield (1,024,590.17) = 3,073,770.49
    assert res.outright_purchase_after_tax_rub == Decimal("3073770.49")
    assert res.net_overpayment_vs_purchase_after_tax_rub == als.q2(
        res.effective_cost_after_tax_rub - res.outright_purchase_after_tax_rub
    )
    assert res.net_overpayment_vs_purchase_after_tax_rub > Decimal("0.00")

    usn15 = als.audit_single_schedule(
        sched, Decimal("5000000"), "usn_income_expense_15", Decimal("22"), Decimal("25"), None
    )
    assert usn15.outright_purchase_after_tax_rub == Decimal("4250000.00")

    usn6 = als.audit_single_schedule(
        sched, Decimal("5000000"), "usn_income_6", Decimal("22"), Decimal("25"), None
    )
    assert usn6.outright_purchase_after_tax_rub == Decimal("5000000.00")


def test_lessor_vat_20_separated_from_lessee_usn_regimes(tmp_path: Path) -> None:
    sched = tmp_path / "vat20.csv"
    rows = _make_clean_annuity_rows(
        date(2026, 1, 1), 12, Decimal("96000.00"), vat_rate=Decimal("20"), buyout=Decimal("20000.00")
    )
    _write_csv(sched, ["Дата", "Тип платежа", "Сумма с НДС", "НДС"], rows)

    usn15 = als.audit_single_schedule(
        sched, Decimal("1000000"), "usn_income_expense_15", Decimal("20"), Decimal("25"), None
    )
    assert not any(f.rule_id == "LEAS002" for f in usn15.findings)
    assert usn15.tax_shield_vat_rub == Decimal("0.00")
    assert usn15.tax_shield_profit_rub == als.q2(usn15.total_payments_gross * Decimal("0.15"))

    # If audited with wrong lessor VAT rate (22%), LEAS002 fires even on USN 6%
    usn6_wrong_vat = als.audit_single_schedule(
        sched, Decimal("1000000"), "usn_income_6", Decimal("22"), Decimal("25"), None
    )
    assert any(f.rule_id == "LEAS002" for f in usn6_wrong_vat.findings)
    assert usn6_wrong_vat.tax_shield_vat_rub == Decimal("0.00")


def test_multisheet_xlsx_45_preamble_and_break_at_itogo(tmp_path: Path) -> None:
    xlsx_path = tmp_path / "multisheet_offer.xlsx"
    cover_rows: list[list[str | int | float]] = [
        ["Коммерческое предложение по лизингу"],
        ["Стоимость предмета лизинга", "4 500 000,00 руб."],
    ]
    # 35 preamble rows before header on sheet "График платежей"
    sched_rows: list[list[str | int | float]] = [
        [f"Служебная строка {i}"] for i in range(1, 36)
    ]
    sched_rows.append(["Дата платежа", "Тип платежа", "Сумма с НДС", "НДС"])
    base_serial = (date(2026, 1, 15) - date(1899, 12, 30)).days
    for m in range(1, 13):
        sched_rows.append([base_serial + 30 * m, "Лизинговый платеж", 410000.00, 73934.43])
    sched_rows.append(["Итого", "", 4920000.00, 887213.16])
    # Secondary accrual table below "Итого" that must NOT be summed (2x bug prevention)
    sched_rows.append(["График начислений (справочно)", "", "", ""])
    for m in range(1, 13):
        sched_rows.append([base_serial + 30 * m, "Начисление", 410000.00, 73934.43])

    _build_multisheet_xlsx(
        xlsx_path,
        [
            ("Параметры сделки", cover_rows),
            ("График платежей", sched_rows),
        ],
    )

    out_dir = tmp_path / "out_xlsx"
    rc = als.main([
        "--input", str(xlsx_path),
        "--tax-regime", "osno",
        "--vat-rate", "22",
        "--out-dir", str(out_dir),
    ])
    assert rc == 0
    report = json.loads((out_dir / "leasing_schedule_audit.json").read_text(encoding="utf-8"))
    s = report["schedules"][0]
    assert s["asset_price_gross"] == "4500000.00"
    assert s["row_count"] == 12
    assert s["total_payments_gross"] == "4920000.00"


def test_relative_labels_and_mm_yyyy_dates(tmp_path: Path) -> None:
    rel_csv = tmp_path / "relative.csv"
    rel_rows = [["Аванс", "500000.00", "90163.93"]]
    for m in range(1, 13):
        rel_rows.append([f"Месяц {m}", "150000.00", "27049.18"])
    rel_rows.append(["Выкупной платеж", "20000.00", "3606.56"])
    _write_csv(rel_csv, ["Период", "Сумма с НДС", "НДС"], rel_rows)

    res_rel = als.audit_single_schedule(
        rel_csv,
        Decimal("2000000"),
        "osno",
        Decimal("22"),
        Decimal("25"),
        None,
        start_date=date(2026, 1, 15),
    )
    assert res_rel.row_count == 14
    assert res_rel.start_date == "2026-01-15"
    assert res_rel.end_date == "2027-01-15"
    assert res_rel.buyout_gross == Decimal("20000.00")

    mm_csv = tmp_path / "mm_yyyy.csv"
    mm_rows = [
        [f"{((m % 12) + 1):02d}.{2026 + (m // 12)}", "Лизинговый платеж", "90000.00", "16229.51"]
        for m in range(1, 13)
    ]
    _write_csv(mm_csv, ["Месяц", "Тип платежа", "Сумма с НДС", "НДС"], mm_rows)
    res_mm = als.audit_single_schedule(
        mm_csv, Decimal("1000000"), "osno", Decimal("22"), Decimal("25"), None
    )
    assert res_mm.row_count == 12
    assert res_mm.start_date == "2026-01-01"
    assert res_mm.end_date == "2027-01-01"


def test_directory_mode_per_file_preamble_asset_price(tmp_path: Path) -> None:
    d = tmp_path / "dir_offers"
    d.mkdir()

    def _write_with_preamble(path: Path, price_str: str, monthly: Decimal) -> None:
        lines = [
            f"Стоимость предмета лизинга;{price_str};;",
            "Дата;Тип платежа;Сумма с НДС;НДС",
        ]
        for m in range(1, 13):
            dt = als._add_months(date(2026, 1, 15), m)
            vat = als.q2(monthly * Decimal("22") / Decimal("122"))
            lines.append(f"{dt.isoformat()};Лизинговый платеж;{monthly};{vat}")
        path.write_bytes(("\n".join(lines) + "\n").encode("utf-8-sig"))

    _write_with_preamble(d / "offer_a.csv", "3 000 000,00 руб.", Decimal("270000.00"))
    _write_with_preamble(d / "offer_b.csv", "6 000 000,00 руб.", Decimal("560000.00"))

    out_dir = tmp_path / "out_dir_preamble"
    rc = als.main([
        "--input", str(d),
        "--tax-regime", "osno",
        "--vat-rate", "22",
        "--out-dir", str(out_dir),
    ])
    assert rc == 0
    report = json.loads((out_dir / "leasing_schedule_audit.json").read_text(encoding="utf-8"))
    by_name = {s["schedule_name"]: s for s in report["schedules"]}
    assert by_name["offer_a.csv"]["asset_price_gross"] == "3000000.00"
    assert by_name["offer_b.csv"]["asset_price_gross"] == "6000000.00"
    # source_path must never leak absolute host paths
    for s in report["schedules"]:
        assert "C:\\" not in s["source_path"]
        assert "C:/" not in s["source_path"]
        assert s["source_path"] == s["schedule_name"]


def test_both_period_number_and_calendar_date_columns_preserve_exact_calendar_xirr(tmp_path: Path) -> None:
    sched = tmp_path / "both_cols.csv"
    rows = [["0", "2026-01-15", "1000000.00", "180327.87"]]
    for m in range(1, 13):
        dt = als._add_months(date(2026, 1, 15), m)
        rows.append([str(m), dt.isoformat(), "380000.00", "68524.59"])
    _write_csv(sched, ["№ платежа", "Дата платежа", "Сумма с НДС", "НДС"], rows)

    res = als.audit_single_schedule(
        sched, Decimal("5000000"), "osno", Decimal("22"), Decimal("25"), None
    )
    # Must use exact calendar dates from Дата платежа (2026-01-15..2027-01-15), NOT relative dates from № платежа!
    assert res.start_date == "2026-01-15"
    assert res.end_date == "2027-01-15"
    assert res.term_days == 365
    # Row with № платежа == 0 detected as Day-0 advance even without Вид платежа column
    assert res.advance_rub == Decimal("1000000.00")
    assert res.financed_principal_rub == Decimal("4000000.00")


def test_relative_period_only_starting_at_zero_and_unlabeled_day0_advance(tmp_path: Path) -> None:
    # 1. Relative-only schedule with '0 мес' and '1..12'
    rel0 = tmp_path / "rel_zero.csv"
    rel_rows = [["0 мес", "1200000.00"]]
    for m in range(1, 13):
        rel_rows.append([str(m), "360000.00"])
    _write_csv(rel0, ["№ платежа", "Сумма с НДС"], rel_rows)

    res_rel = als.audit_single_schedule(
        rel0, Decimal("5000000"), "osno", Decimal("22"), Decimal("25"), None, start_date=date(2026, 2, 1)
    )
    assert res_rel.start_date == "2026-02-01"
    assert res_rel.end_date == "2027-02-01"
    assert res_rel.advance_rub == Decimal("1200000.00")
    assert res_rel.financed_principal_rub == Decimal("3800000.00")

    # 2. Unlabeled Day-0 advance (no Вид платежа, no № платежа column):
    # Row 1 = 1,500,000 (>= 2.5x median 350,000) on contract date 2026-03-01
    unlabeled = tmp_path / "unlabeled_adv.csv"
    u_rows = [["2026-03-01", "1500000.00"]]
    for m in range(1, 13):
        dt = als._add_months(date(2026, 3, 1), m)
        u_rows.append([dt.isoformat(), "350000.00"])
    _write_csv(unlabeled, ["Дата платежа", "Сумма с НДС"], u_rows)

    res_u = als.audit_single_schedule(
        unlabeled, Decimal("5000000"), "osno", Decimal("22"), Decimal("25"), None
    )
    assert res_u.start_date == "2026-03-01"
    assert res_u.advance_rub == Decimal("1500000.00")
    assert res_u.financed_principal_rub == Decimal("3500000.00")


def test_xlsx_rph_skipping_and_cli_bad_flag_and_contract_date_alias(tmp_path: Path) -> None:
    assert als.main(["--nonexistent-bad-flag"]) == 1

    xlsx_path = tmp_path / "rph_lease.xlsx"
    ss_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<si><t>Дата платежа</t><rPh sb=\"0\" eb=\"2\"><t>PHONETIC</t></rPh></si>"
        "<si><t>Сумма с НДС</t></si>"
        "</sst>"
    )
    base_serial = (date(2026, 1, 15) - date(1899, 12, 30)).days
    rows_xml = [
        '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row>',
        f'<row r="2"><c r="A2"><v>{base_serial}</v></c><c r="B2"><v>1000000</v></c></row>',
    ]
    for m in range(1, 13):
        rows_xml.append(
            f'<row r="{m + 2}"><c r="A{m + 2}"><v>{base_serial + 30 * m}</v></c><c r="B{m + 2}"><v>370000</v></c></row>'
        )
    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(rows_xml)}</sheetData></worksheet>'
    )
    wb_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="График" sheetId="1" r:id="rId1"/></sheets></workbook>'
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )
    with zipfile.ZipFile(xlsx_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        zf.writestr("xl/workbook.xml", wb_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)

    out_dir = tmp_path / "out_rph"
    rc = als.main([
        "--input", str(xlsx_path),
        "--asset-price-gross", "5000000",
        "--contract-date", "2026-01-15",
        "--out-dir", str(out_dir),
    ])
    assert rc == 0
    report = json.loads((out_dir / "leasing_schedule_audit.json").read_text(encoding="utf-8"))
    s = report["schedules"][0]
    assert s["advance_rub"] == "1000000.00"
    assert s["financed_principal_rub"] == "4000000.00"
    assert s["source_path"] == "rph_lease.xlsx"
