import csv
import json
import sys
from decimal import Decimal
from pathlib import Path

import pytest

SKILL_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL_DIR / "scripts"))

import simulate_rescue as sr  # noqa: E402


def test_examples_end_to_end_rescue_verdicts(tmp_path: Path):
    out_dir = tmp_path / "out"
    code = sr.main([
        "--report", str(SKILL_DIR / "examples" / "mp_realization_report.csv"),
        "--cogs", str(SKILL_DIR / "examples" / "sku_cogs.csv"),
        "--tax-mode", "usn_income",
        "--tax-rate", "6.0",
        "--target-margin", "15.0",
        "--out-dir", str(out_dir),
        "--xlsx",
        "--strict",
    ])
    assert code == 2

    data = json.loads((out_dir / "sku_rescue.json").read_text(encoding="utf-8"))
    s = data["summary"]
    assert s["sku_count"] == 4
    assert s["structural_loss_count"] == 1

    by_sku = {r["sku"]: r for r in data["skus"]}

    # WB-DRESS-RED: even at 0 ads, profit is -4380.00 -> structural loss
    dress = by_sku["WB-DRESS-RED"]
    assert dress["profit_at_zero_ads"] == "-4380.00"
    assert dress["structural_loss"] is True
    assert dress["verdict"] == "kill_or_reprice_hard"
    assert dress["max_drr_breakeven_pct"] == "0.00"
    assert Decimal(dress["breakeven_price"]) > Decimal(dress["current_price"])
    assert Decimal(dress["breakeven_buyout_pct_zero_ads"]) > Decimal("40.00")

    # OZ-THERMOS-01: at 0 ads profit = 3630 + 4500 = 8130 (15.06% >= 15%) -> cut_ads
    thermos = by_sku["OZ-THERMOS-01"]
    assert thermos["profit_at_zero_ads"] == "8130.00"
    assert thermos["structural_loss"] is False
    assert thermos["verdict"] == "cut_ads"

    # WB-HOODIE-BLK: healthy margin 19.96% -> ok
    hoodie = by_sku["WB-HOODIE-BLK"]
    assert hoodie["verdict"] == "ok"

    # OZ-MUG-NEW: missing COGS -> missing_cogs
    mug = by_sku["OZ-MUG-NEW"]
    assert mug["verdict"] == "missing_cogs"

    assert (out_dir / "sku_rescue.md").exists()
    assert (out_dir / "sku_rescue.csv").exists()
    assert (out_dir / "sku_rescue.xlsx").exists()


def test_usn_profit_mode_and_cp1251(tmp_path: Path):
    rep = tmp_path / "rep_cp1251.csv"
    rep.write_text(
        "Артикул;Кол-во;Возвраты шт;Реализовано;Возвраты руб;Комиссия;Логистика;Реклама\n"
        "SKU-1;20;0;40 000,00;0;8 000,00;4 000,00;10 000,00\n",
        encoding="cp1251",
    )
    cogs = tmp_path / "cogs.csv"
    cogs.write_text("Артикул;Себестоимость;Упаковка\nSKU-1;700;50\n", encoding="cp1251")

    buckets, _ = sr.load_report(rep)
    cat, _ = sr.load_cogs(cogs)
    res = sr.simulate_sku_rescue(buckets, cat, tax_mode="usn_profit", tax_rate=Decimal("15.00"), target_margin=Decimal("15.00"))
    row = res["skus"][0]
    # No ads: 40000 - 8000 - 4000 - 15000 = 13000 pretax -> 11050 after 15% tax (27.63% >= 15%) -> cut_ads
    assert row["verdict"] == "cut_ads"
    assert row["profit_at_zero_ads"] == "11050.00"
    assert Decimal(row["max_drr_target_pct"]) > Decimal("10.00")


def test_csv_formula_injection_safety(tmp_path: Path):
    rep = tmp_path / "inj.csv"
    rep.write_text("SKU;Наименование;Кол-во;Выручка;Комиссия;Логистика\nSKU-X;=HYPERLINK(\"http://x\");5;5000;1000;500\n", encoding="utf-8")
    out = tmp_path / "out"
    code = sr.main(["--report", str(rep), "--out-dir", str(out)])
    assert code == 0
    with (out / "sku_rescue.csv").open("r", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f, delimiter=";"))
    assert rows[0]["title"].startswith("'=HYPERLINK")


def test_cli_help_bad_flag_dash_placeholders_and_corrupt_xlsx(tmp_path: Path):
    assert sr.main(["--help"]) == 0
    assert sr.main(["--nonexistent-bad-flag"]) == 1

    for token in ("-", "\u2014", "\u2013", "--"):
        assert sr.parse_decimal(token, default_zero=True) == Decimal("0.00")

    corrupt = tmp_path / "corrupt.xlsx"
    corrupt.write_bytes(b"not a valid zip file")
    assert sr.main(["--report", str(corrupt), "--out-dir", str(tmp_path / "out_corrupt")]) == 1
