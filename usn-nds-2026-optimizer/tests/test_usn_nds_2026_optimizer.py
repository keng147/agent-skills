import csv
import json
import sys
from decimal import Decimal
from pathlib import Path

import openpyxl
import pytest

SKILL_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL_DIR / "scripts"))

import calc_usn_nds as calc  # noqa: E402


def test_parse_decimal_and_month_formats():
    assert calc.parse_decimal("4 800 000,00 ₽") == Decimal("4800000.00")
    assert calc.parse_decimal("(1 250,50)") == Decimal("-1250.50")
    assert calc.parse_month("15.04.2026") == "2026-04"
    assert calc.parse_month("2026-05-01") == "2026-05"
    with pytest.raises(ValueError):
        calc.parse_month("invalid-date")


def test_examples_end_to_end_crosses_20m_and_compares_regimes(tmp_path: Path):
    out_dir = tmp_path / "out"
    code = calc.main([
        "--kudir", str(SKILL_DIR / "examples" / "kudir_operations_2026.csv"),
        "--out-dir", str(out_dir),
        "--xlsx",
        "--strict",
    ])
    assert code == 2  # crossed 20M threshold in 2026-04

    data = json.loads((out_dir / "usn_nds_report.json").read_text(encoding="utf-8"))
    s = data["summary"]
    assert s["months_count"] == 6
    assert s["total_income"] == "33800000.00"
    assert s["thresholds"]["vat_20m_crossed_month"] == "2026-04"
    assert s["thresholds"]["vat_272_5m_crossed_month"] is None
    assert s["thresholds"]["usn_490_5m_crossed_month"] is None
    assert s["vat_effective_month"] == "2026-05"
    assert s["vat_taxable_income"] == "12300000.00"  # May 5.8M + Jun 6.5M
    assert s["vat_deductible_input"] == "1210000.00"  # May 560k + Jun 650k

    by_id = {r["regime_id"]: r for r in data["regimes"]}
    assert by_id["usn_6_vat_0"]["eligible"] is False
    assert by_id["usn_6_vat_5"]["eligible"] is True
    assert by_id["usn_15_vat_22"]["eligible"] is True
    # VAT 22% output = 12_300_000 * 22 / 122 = 2_218_032.79; minus 1_210_000 = 1_008_032.79
    assert by_id["usn_15_vat_22"]["output_vat"] == "2218032.79"
    assert by_id["usn_15_vat_22"]["vat_payable"] == "1008032.79"

    assert (out_dir / "usn_nds_report.md").exists()
    assert (out_dir / "usn_nds_report.csv").exists()
    assert (out_dir / "usn_nds_report.xlsx").exists()


def test_all_three_thresholds_20m_272_5m_and_490_5m(tmp_path: Path):
    kudir = tmp_path / "big.csv"
    kudir.write_text(
        "Дата;Тип операции;Сумма;С НДС\n"
        "2026-01-10;Доход;25 000 000,00;Нет\n"
        "2026-02-10;Доход;260 000 000,00;Нет\n"
        "2026-03-10;Доход;210 000 000,00;Нет\n",
        encoding="cp1251",
    )
    ops, _ = calc.load_kudir(kudir)
    res = calc.analyze_usn_nds(ops)
    th = res["summary"]["thresholds"]
    assert th["vat_20m_crossed_month"] == "2026-01"
    assert th["vat_272_5m_crossed_month"] == "2026-02"
    assert th["usn_490_5m_crossed_month"] == "2026-03"
    assert res["summary"]["recommended_regime_id"] is None
    assert all(not r["eligible"] for r in res["regimes"])


def test_under_20m_stays_vat_exempt_and_min_tax_1_pct(tmp_path: Path):
    kudir = tmp_path / "small.csv"
    kudir.write_text(
        "Дата,Тип операции,Сумма,С НДС\n"
        "2026-01-10,Доход,10000000,Нет\n"
        "2026-01-20,Расход,9800000,Нет\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_small"
    code = calc.main(["--kudir", str(kudir), "--out-dir", str(out_dir), "--strict"])
    assert code == 0  # no thresholds crossed

    data = json.loads((out_dir / "usn_nds_report.json").read_text(encoding="utf-8"))
    by_id = {r["regime_id"]: r for r in data["regimes"]}
    assert by_id["usn_15_vat_0"]["eligible"] is True
    # profit = 200_000 -> 15% = 30_000, min tax 1% of 10M = 100_000 -> min_tax_applied
    assert by_id["usn_15_vat_0"]["min_tax_applied"] is True
    assert by_id["usn_15_vat_0"]["usn_tax"] == "100000.00"
    assert data["summary"]["recommended_regime_id"] == "usn_15_vat_0"


def test_xlsx_input_and_csv_formula_injection_safety(tmp_path: Path):
    xlsx_path = tmp_path / "kudir.xlsx"
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["Дата", "Тип операции", "Сумма", "С НДС", "Содержание операции"])
    ws.append(["2026-01-15", "Доход", 5000000, "Нет", "=CMD|' /C calc'!A0"])
    ws.append(["2026-01-20", "Расход", 1200000, "Да", "+Поставщик"])
    wb.save(xlsx_path)

    ops, _ = calc.load_kudir(xlsx_path)
    assert ops[1].input_vat == Decimal("216393.44")  # 1.2M * 22 / 122
    assert calc.csv_safe("=SUM(A1:A2)").startswith("'=")
    assert calc.csv_safe("+100").startswith("'+")


def test_missing_required_column_raises(tmp_path: Path):
    bad = tmp_path / "bad.csv"
    bad.write_text("Дата;Сумма\n2026-01-01;1000\n", encoding="utf-8")
    with pytest.raises(ValueError):
        calc.load_kudir(bad)


def test_cli_help_bad_flag_dash_placeholders_and_corrupt_xlsx(tmp_path: Path, capsys):
    assert calc.main(["--help"]) == 0
    assert calc.main(["--nonexistent-bad-flag"]) == 1

    for placeholder in ("-", "\u2014", "\u2013", "--"):
        assert calc.parse_decimal(placeholder, default_zero=True) == Decimal("0.00")
        with pytest.raises(ValueError):
            calc.parse_decimal(placeholder, default_zero=False)

    bad_xlsx = tmp_path / "corrupt.xlsx"
    bad_xlsx.write_bytes(b"not-a-valid-zip-xlsx")
    code = calc.main(["--kudir", str(bad_xlsx), "--out-dir", str(tmp_path / "out")])
    assert code == 1
    assert "Ошибка:" in capsys.readouterr().err
