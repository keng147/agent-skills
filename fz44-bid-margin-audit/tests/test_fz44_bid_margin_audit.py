import csv
import json
import sys
from decimal import Decimal
from pathlib import Path

import openpyxl
import pytest

SKILL_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL_DIR / "scripts"))

import audit_tender_bid as tb  # noqa: E402


def test_examples_end_to_end_usn_income_go(tmp_path: Path):
    out_dir = tmp_path / "out"
    code = tb.main([
        "--spec", str(SKILL_DIR / "examples" / "fz44_lot_spec.csv"),
        "--bid-drop-pct", "10.0",
        "--min-margin", "12.0",
        "--tax-mode", "usn_income",
        "--tax-rate", "6.0",
        "--out-dir", str(out_dir),
        "--xlsx",
        "--strict",
    ])
    assert code == 0

    data = json.loads((out_dir / "tender_bid_audit.json").read_text(encoding="utf-8"))
    s = data["summary"]
    assert s["nmck_total"] == "1500000.00"
    assert s["proposed_bid"] == "1350000.00"
    assert s["total_cogs"] == "1038000.00"
    assert s["total_logistics"] == "28000.00"
    assert s["anti_dumping_triggered"] is False
    assert Decimal(s["net_margin_pct"]) >= Decimal("12.00")
    assert s["decision"] == "go"

    assert (out_dir / "tender_bid_audit.md").exists()
    assert (out_dir / "tender_bid_audit.csv").exists()
    assert (out_dir / "tender_bid_audit.xlsx").exists()


def test_antidumping_44fz_art37_trigger_and_perf_security_1_5x(tmp_path: Path):
    out_dir = tmp_path / "out_ad"
    code = tb.main([
        "--spec", str(SKILL_DIR / "examples" / "fz44_lot_spec.csv"),
        "--bid-drop-pct", "25.0",
        "--min-margin", "5.0",
        "--perf-security-pct", "5.0",
        "--bg-fee-pct", "2.5",
        "--out-dir", str(out_dir),
        "--strict",
    ])
    assert code == 2
    data = json.loads((out_dir / "tender_bid_audit.json").read_text(encoding="utf-8"))
    s = data["summary"]
    assert s["anti_dumping_triggered"] is True
    assert s["perf_security_multiplier"] == "1.50"
    # NMCK = 1,500,000; 5% * 1.5 = 7.5% -> 112,500.00
    assert s["perf_security_amount"] == "112500.00"
    warning_codes = {w["code"] for w in data["warnings"]}
    assert "anti_dumping_44fz_art37" in warning_codes


def test_min_viable_bid_exact_walk_away_boundary():
    params = tb.BidParams(
        bid_drop_pct=Decimal("10.00"),
        min_margin_pct=Decimal("12.00"),
        bid_security_pct=Decimal("1.00"),
        perf_security_pct=Decimal("5.00"),
        bg_fee_pct=Decimal("2.50"),
        payment_days=30,
        rate_annual_pct=Decimal("20.00"),
        tax_mode="usn_income",
        tax_rate_pct=Decimal("6.00"),
    )
    nmck = Decimal("1000000.00")
    cogs = Decimal("650000.00")
    logistics = Decimal("20000.00")
    min_bid = tb.find_min_viable_bid(nmck, cogs, logistics, params)

    ev_at = tb.evaluate_bid(nmck, cogs, logistics, min_bid, params)
    ev_below = tb.evaluate_bid(nmck, cogs, logistics, min_bid - Decimal("0.01"), params)
    assert ev_at["net_margin_pct"] >= Decimal("12.00")
    assert ev_below["net_margin_pct"] < Decimal("12.00")


def test_tax_modes_usn_profit_and_osno_vat(tmp_path: Path):
    spec_csv = tmp_path / "spec.csv"
    spec_csv.write_text(
        "item;qty;nmck_unit_price;unit_cogs;logistics_per_unit\n"
        "Оборудование;10;100000,00;60000,00;2000,00\n",
        encoding="cp1251",
    )
    items, _ = tb.load_spec_items(spec_csv)

    res_profit = tb.audit_tender(
        items,
        tb.BidParams(bid_drop_pct=Decimal("10.00"), tax_mode="usn_profit", tax_rate_pct=Decimal("15.00")),
    )
    assert Decimal(res_profit["summary"]["vat_payable"]) == Decimal("0.00")
    assert Decimal(res_profit["summary"]["income_tax"]) > Decimal("0.00")
    assert Decimal(res_profit["summary"]["net_profit"]) > Decimal("0.00")

    res_osno = tb.audit_tender(
        items,
        tb.BidParams(
            bid_drop_pct=Decimal("10.00"),
            tax_mode="osno_vat",
            tax_rate_pct=Decimal("20.00"),
            vat_rate_pct=Decimal("20.00"),
        ),
    )
    assert Decimal(res_osno["summary"]["vat_payable"]) > Decimal("0.00")
    assert Decimal(res_osno["summary"]["income_tax"]) > Decimal("0.00")


def test_xlsx_input_and_csv_formula_injection_safety(tmp_path: Path):
    xlsx_path = tmp_path / "lot.xlsx"
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["Позиция", "Кол-во", "НМЦК за ед.", "Себестоимость ед.", "Логистика ед."])
    ws.append(["+Принтер лазерный", 5, 20000, 12000, 500])
    wb.save(xlsx_path)

    out_dir = tmp_path / "out_xlsx"
    code = tb.main(["--spec", str(xlsx_path), "--out-dir", str(out_dir)])
    assert code == 0

    with (out_dir / "tender_bid_audit.csv").open("r", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f, delimiter=";"))
    assert rows[0]["item"].startswith("'+Принтер лазерный")
    assert tb.csv_safe("=SUM(A1:A2)").startswith("'=")


def test_osno_vat_default_rates_and_usn_default_rate(tmp_path: Path):
    out_osno = tmp_path / "out_osno"
    code = tb.main([
        "--spec", str(SKILL_DIR / "examples" / "fz44_lot_spec.csv"),
        "--tax-mode", "osno_vat",
        "--out-dir", str(out_osno),
    ])
    assert code == 0
    osno_data = json.loads((out_osno / "tender_bid_audit.json").read_text(encoding="utf-8"))
    assert osno_data["parameters"]["vat_rate_pct"] == "22.00"
    assert osno_data["parameters"]["tax_rate_pct"] == "25.00"

    out_usn = tmp_path / "out_usn"
    code_u = tb.main([
        "--spec", str(SKILL_DIR / "examples" / "fz44_lot_spec.csv"),
        "--tax-mode", "usn_income",
        "--out-dir", str(out_usn),
    ])
    assert code_u == 0
    usn_data = json.loads((out_usn / "tender_bid_audit.json").read_text(encoding="utf-8"))
    assert usn_data["parameters"]["tax_rate_pct"] == "6.00"


def test_cli_help_bad_flag_dash_placeholders_and_corrupt_xlsx(tmp_path: Path, capsys):
    assert tb.main(["--help"]) == 0
    assert tb.main(["--nonexistent-bad-flag"]) == 1

    for placeholder in ("-", "\u2014", "\u2013", "--"):
        assert tb.parse_decimal(placeholder, default_zero=True) == Decimal("0.00")
        with pytest.raises(ValueError):
            tb.parse_decimal(placeholder, default_zero=False)

    bad_xlsx = tmp_path / "corrupt.xlsx"
    bad_xlsx.write_bytes(b"not-a-zip")
    code = tb.main(["--spec", str(bad_xlsx), "--out-dir", str(tmp_path / "out")])
    assert code == 1
    assert "Ошибка:" in capsys.readouterr().err
