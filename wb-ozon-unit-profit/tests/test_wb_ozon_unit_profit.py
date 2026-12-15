import csv
import json
import sys
from decimal import Decimal
from pathlib import Path

import openpyxl
import pytest

SKILL_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL_DIR / "scripts"))

import calc_profit as cp  # noqa: E402


def test_parse_decimal_russian_formats():
    assert cp.parse_decimal("150 000,00 ₽") == Decimal("150000.00")
    assert cp.parse_decimal("1\u00a0234,56") == Decimal("1234.56")
    assert cp.parse_decimal("(450,50)") == Decimal("-450.50")
    assert cp.parse_decimal("", default_zero=True) == Decimal("0.00")
    with pytest.raises(ValueError):
        cp.parse_decimal("abc")


def test_examples_end_to_end_usn_income(tmp_path: Path):
    out_dir = tmp_path / "out"
    code = cp.main([
        "--report", str(SKILL_DIR / "examples" / "mp_realization_report.csv"),
        "--cogs", str(SKILL_DIR / "examples" / "sku_cogs.csv"),
        "--tax-mode", "usn_income",
        "--tax-rate", "6.0",
        "--out-dir", str(out_dir),
        "--xlsx",
        "--strict",
    ])
    assert code == 2  # loss-making SKU + missing COGS

    data = json.loads((out_dir / "unit_profit.json").read_text(encoding="utf-8"))
    s = data["summary"]
    assert s["sku_count"] == 4
    assert s["net_revenue"] == "265000.00"
    assert s["loss_making_count"] == 1
    assert s["low_margin_count"] == 1
    assert s["missing_cogs_count"] == 1
    assert s["missing_cogs_units"] == 10
    assert s["is_complete_calculation"] is False
    assert s["confirmed_net_profit"] == "4200.00"
    assert s["unconfirmed_profit_missing_cogs"] == "6840.00"

    md_text = (out_dir / "unit_profit.md").read_text(encoding="utf-8")
    assert "РАСЧЁТ НЕПОЛНЫЙ" in md_text
    assert "Предварительный итог (неполный расчёт, без COGS по 1 SKU)" in md_text
    assert "Подтверждённая чистая прибыль" in md_text
    assert "4200.00" in md_text

    wb_check = openpyxl.load_workbook(out_dir / "unit_profit.xlsx", read_only=True)
    assert "Сводка" in wb_check.sheetnames
    wb_check.close()

    by_sku = {r["sku"]: r for r in data["skus"]}
    assert by_sku["WB-HOODIE-BLK"]["net_profit"] == "26950.00"
    assert by_sku["WB-HOODIE-BLK"]["status"] == "ok"
    assert by_sku["WB-DRESS-RED"]["net_profit"] == "-26380.00"
    assert by_sku["WB-DRESS-RED"]["status"] == "loss_making"
    assert by_sku["WB-DRESS-RED"]["buyout_pct"] == "40.00"
    assert by_sku["OZ-THERMOS-01"]["net_profit"] == "3630.00"
    assert by_sku["OZ-THERMOS-01"]["status"] == "low_margin"
    assert by_sku["OZ-MUG-NEW"]["missing_cogs"] is True

    alert_types = {a["type"] for a in data["alerts"]}
    assert {"loss_making_sku", "low_margin_sku", "high_return_rate", "high_drr", "missing_cogs"} <= alert_types
    assert (out_dir / "unit_profit.md").exists()
    assert (out_dir / "unit_profit.csv").exists()
    assert (out_dir / "unit_profit.xlsx").exists()


def test_tax_modes_usn_profit_vs_none_and_ppvz_derivation(tmp_path: Path):
    report_csv = tmp_path / "wb_ppvz.csv"
    report_csv.write_text(
        "Артикул поставщика;Обоснование для оплаты;Кол-во;Вайлдберриз реализовал Товар (Пр);К перечислению Продавцу за реализованный Товар;Услуги по доставке товара покупателю\n"
        "SKU-1;Продажа;10;10 000,00;8 000,00;500,00\n",
        encoding="cp1251",
    )
    cogs_csv = tmp_path / "cogs.csv"
    cogs_csv.write_text("Артикул;Себестоимость;Упаковка\nSKU-1;300;50\n", encoding="cp1251")

    buckets, _ = cp.load_report(report_csv)
    cogs, _ = cp.load_cogs(cogs_csv)

    # commission = 10000 - 8000 = 2000; payout = 10000 - 2000 - 500 = 7500; cogs = 3500; profit_before_tax = 4000
    res_profit = cp.calculate_unit_profit(buckets, cogs, tax_mode="usn_profit", tax_rate=Decimal("15.00"))
    assert res_profit["skus"][0]["commission"] == "2000.00"
    assert res_profit["skus"][0]["tax_amount"] == "600.00"
    assert res_profit["skus"][0]["net_profit"] == "3400.00"

    res_none = cp.calculate_unit_profit(buckets, cogs, tax_mode="none", tax_rate=Decimal("0.00"))
    assert res_none["skus"][0]["tax_amount"] == "0.00"
    assert res_none["skus"][0]["net_profit"] == "4000.00"


def test_xlsx_input_and_csv_formula_injection_safety(tmp_path: Path):
    rep_xlsx = tmp_path / "rep.xlsx"
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["SKU", "Наименование", "Кол-во", "Выручка", "Комиссия", "Логистика"])
    ws.append(["SKU-X", "+Товар из XLSX", 5, 5000, 1000, 500])
    wb.save(rep_xlsx)

    out_dir = tmp_path / "out_xlsx"
    code = cp.main(["--report", str(rep_xlsx), "--out-dir", str(out_dir)])
    assert code == 0

    with (out_dir / "unit_profit.csv").open("r", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f, delimiter=";"))
    assert rows[0]["title"] == "'+Товар из XLSX"

    rep_csv = tmp_path / "inj.csv"
    rep_csv.write_text("SKU;Наименование;Кол-во;Выручка;Комиссия;Логистика\nSKU-Y;=CMD|' /C calc'!A0;2;2000;400;200\n", encoding="utf-8")
    out_csv = tmp_path / "out_csv"
    cp.main(["--report", str(rep_csv), "--out-dir", str(out_csv)])
    with (out_csv / "unit_profit.csv").open("r", encoding="utf-8-sig") as f:
        csv_rows = list(csv.DictReader(f, delimiter=";"))
    assert csv_rows[0]["title"].startswith("'=CMD")


def test_missing_sku_column_raises(tmp_path: Path):
    bad = tmp_path / "bad.csv"
    bad.write_text("Выручка;Комиссия\n1000;200\n", encoding="utf-8")
    with pytest.raises(ValueError):
        cp.load_report(bad)


def test_dash_placeholders_corrupt_xlsx_and_cli_contract(tmp_path: Path):
    for token in ("-", "\u2014", "\u2013", "--"):
        assert cp.parse_decimal(token, default_zero=True) == Decimal("0.00")

    corrupt = tmp_path / "corrupt.xlsx"
    corrupt.write_bytes(b"corrupt zip")
    assert cp.main(["--report", str(corrupt), "--out-dir", str(tmp_path / "out_bad")]) == 1
    assert cp.main(["--help"]) == 0
    assert cp.main(["--nonexistent-bad-flag"]) == 1
