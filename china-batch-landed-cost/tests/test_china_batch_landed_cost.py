import csv
import importlib.util
import json
import sys
from decimal import Decimal
from pathlib import Path

import pytest

SKILL_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = SKILL_DIR.parent
sys.path.insert(0, str(SKILL_DIR / "scripts"))

import calc_landed_cost as clc  # noqa: E402


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_examples_end_to_end_and_exact_freight_allocation(tmp_path: Path):
    out_dir = tmp_path / "out"
    code = clc.main([
        "--batches", str(SKILL_DIR / "examples" / "china_batches.csv"),
        "--old-cogs", str(SKILL_DIR / "examples" / "old_sku_cogs.csv"),
        "--out-dir", str(out_dir),
        "--xlsx",
        "--strict",
    ])
    assert code == 2

    data = json.loads((out_dir / "landed_cost_report.json").read_text(encoding="utf-8"))
    s = data["summary"]
    assert s["unique_batch_count"] == 2
    assert s["sku_count"] == 4
    assert s["stale_understated_count"] == 3
    assert s["export_mode_applied"] == "remaining"
    assert s["total_freight_rub"] == "130000.00"
    assert s["total_hidden_loss_rub"] == "58211.60"

    # Penny-exact shared freight sum per batch
    freight_sep = sum(
        (Decimal(b["freight_rub"]) for b in data["batches"] if b["batch_id"] == "CN-2026-09"),
        Decimal("0.00"),
    )
    freight_nov = sum(
        (Decimal(b["freight_rub"]) for b in data["batches"] if b["batch_id"] == "CN-2026-11"),
        Decimal("0.00"),
    )
    assert freight_sep == Decimal("52000.00")
    assert freight_nov == Decimal("78000.00")

    by_sku = {r["sku"]: r for r in data["skus"]}
    assert by_sku["OZ-THERMOS-01"]["recommended_unit_cogs"] == "958.39"
    assert by_sku["OZ-THERMOS-01"]["status"] == "stale_understated"
    assert by_sku["WB-DRESS-RED"]["recommended_unit_cogs"] == "1417.08"
    assert by_sku["WB-HOODIE-BLK"]["recommended_unit_cogs"] == "1218.32"
    assert by_sku["OZ-LAMP-LED"]["status"] == "new_sku_no_old_cogs"

    for fname in (
        "sku_cogs.csv",
        "landed_cost_report.json",
        "landed_cost_report.md",
        "landed_cost_report.csv",
        "landed_cost_report.xlsx",
    ):
        assert (out_dir / fname).exists()


def test_allocation_modes_and_conflict_validation(tmp_path: Path):
    f = tmp_path / "batches_vol.csv"
    f.write_text(
        "Партия;Дата оплаты;Артикул;Кол-во;Цена CNY;Курс оплаты;Общая доставка партии руб;Объем ед м3\n"
        "B1;01.10.2026;SKU-A;10;100;13,00;10000;0,01\n"
        "B1;01.10.2026;SKU-B;10;100;13,00;;0,03\n",
        encoding="cp1251",
    )
    rows, has_rem, _ = clc.load_batches(f)
    assert has_rem is False
    rep = clc.calculate_landed_costs(rows, has_remaining_col=False, allocation="volume", export_mode="latest")
    by_sku = {b["sku"]: b for b in rep["batches"]}
    assert by_sku["SKU-A"]["freight_rub"] == "2500.00"
    assert by_sku["SKU-B"]["freight_rub"] == "7500.00"
    assert by_sku["SKU-A"]["freight_allocation_basis"] == "volume"

    # Conflicting batch shared freight must raise ValueError -> CLI exit 1
    bad = tmp_path / "bad_conflict.csv"
    bad.write_text(
        "Партия;Артикул;Кол-во;Цена CNY;Курс оплаты;Общая доставка партии руб\n"
        "B1;SKU-A;10;100;13,00;10000\n"
        "B1;SKU-B;10;100;13,00;12000\n",
        encoding="utf-8",
    )
    assert clc.main(["--batches", str(bad), "--out-dir", str(tmp_path / "out_bad")]) == 1


def test_export_modes_defects_and_unmatched_old_preservation(tmp_path: Path):
    f = tmp_path / "multi.csv"
    f.write_text(
        "Партия;Дата оплаты;SKU;Кол-во;Брак шт;Остаток шт;Цена CNY;Курс оплаты\n"
        "P1;10.08.2026;SKU-1;100;0;10;10;12,00\n"
        "P2;10.11.2026;SKU-1;100;10;90;10;15,00\n",
        encoding="utf-8",
    )
    old = tmp_path / "old.csv"
    old.write_text(
        "Артикул;Себестоимость;Упаковка;Реклама\n"
        "SKU-1;120;40;500\n"
        "SKU-LOCAL;300;25;100\n",
        encoding="utf-8",
    )
    rows, has_rem, _ = clc.load_batches(f)
    old_cat, _ = clc.load_old_cogs(old)
    assert has_rem is True

    rep_weighted = clc.calculate_landed_costs(rows, has_remaining_col=True, old_cogs=old_cat, export_mode="weighted")
    # P1: 1200 / 100 = 120.00; P2: 15000 / 90 = 166.67; weighted_all = (12000+15000)/190 = 142.11
    s1 = rep_weighted["skus"][0]
    assert s1["first_batch_unit_cogs"] == "120.00"
    assert s1["latest_batch_unit_cogs"] == "166.67"
    assert s1["weighted_all_unit_cogs"] == "142.11"
    assert s1["recommended_unit_cogs"] == "142.11"
    assert rep_weighted["summary"]["unmatched_old_skus_preserved"] == ["SKU-LOCAL"]

    exported = {r["Артикул поставщика"]: r for r in rep_weighted["exported_cogs_rows"]}
    assert exported["SKU-1"]["Упаковка"] == "40.00"
    assert exported["SKU-1"]["Реклама"] == "500.00"
    assert exported["SKU-LOCAL"]["Себестоимость"] == "300.00"


def test_csv_formula_injection_safety(tmp_path: Path):
    f = tmp_path / "inj.csv"
    f.write_text(
        "Партия;Артикул;Наименование;Кол-во;Цена CNY;Курс оплаты\n"
        "B1;SKU-X;=CMD|' /C calc'!A0;10;50;13,50\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_inj"
    code = clc.main(["--batches", str(f), "--out-dir", str(out_dir)])
    assert code == 0
    with (out_dir / "landed_cost_report.csv").open("r", encoding="utf-8-sig") as fp:
        rows = list(csv.DictReader(fp, delimiter=";"))
    assert rows[0]["title"].startswith("'=CMD")


def test_pipeline_integration_with_wb_ozon_skills(tmp_path: Path):
    unit_profit_script = REPO_ROOT / "wb-ozon-unit-profit" / "scripts" / "calc_profit.py"
    sku_rescue_script = REPO_ROOT / "wb-ozon-sku-rescue" / "scripts" / "simulate_rescue.py"
    sample_report = REPO_ROOT / "wb-ozon-unit-profit" / "examples" / "mp_realization_report.csv"
    if not (unit_profit_script.exists() and sku_rescue_script.exists() and sample_report.exists()):
        pytest.skip("Sibling wb-ozon skills not present in standalone layout")

    landed_out = tmp_path / "landed"
    assert clc.main([
        "--batches", str(SKILL_DIR / "examples" / "china_batches.csv"),
        "--old-cogs", str(SKILL_DIR / "examples" / "old_sku_cogs.csv"),
        "--out-dir", str(landed_out),
    ]) == 0
    generated_cogs = landed_out / "sku_cogs.csv"
    assert generated_cogs.exists()

    cp = _load_module("wb_unit_profit_mod", unit_profit_script)
    sr = _load_module("wb_sku_rescue_mod", sku_rescue_script)

    profit_out = tmp_path / "profit"
    assert cp.main([
        "--report", str(sample_report),
        "--cogs", str(generated_cogs),
        "--tax-mode", "usn_income",
        "--tax-rate", "6.0",
        "--out-dir", str(profit_out),
    ]) == 0
    profit_data = json.loads((profit_out / "unit_profit.json").read_text(encoding="utf-8"))
    # With updated China batch COGS, confirmed net profit flips deeply negative and a 2nd SKU turns loss-making!
    assert Decimal(profit_data["summary"]["confirmed_net_profit"]) < Decimal("0.00")
    assert profit_data["summary"]["loss_making_count"] == 2

    rescue_out = tmp_path / "rescue"
    assert sr.main([
        "--report", str(sample_report),
        "--cogs", str(generated_cogs),
        "--tax-mode", "usn_income",
        "--tax-rate", "6.0",
        "--target-margin", "15.0",
        "--out-dir", str(rescue_out),
    ]) == 0
    rescue_data = json.loads((rescue_out / "sku_rescue.json").read_text(encoding="utf-8"))
    by_sku = {r["sku"]: r for r in rescue_data["skus"]}
    assert by_sku["WB-DRESS-RED"]["structural_loss"] is True
    assert by_sku["OZ-THERMOS-01"]["verdict"] in ("cut_ads", "fix_buyout_or_price", "kill_or_reprice_hard")


def test_dash_placeholders_corrupt_xlsx_and_cli_contract(tmp_path: Path):
    for token in ("-", "\u2014", "\u2013", "--"):
        assert clc.parse_decimal(token, default_zero=True) == Decimal("0.00")
        assert clc.parse_optional_decimal(token) is None

    corrupt = tmp_path / "corrupt.xlsx"
    corrupt.write_bytes(b"corrupt zip")
    assert clc.main(["--batches", str(corrupt), "--out-dir", str(tmp_path / "out_bad")]) == 1
    assert clc.main(["--help"]) == 0
    assert clc.main(["--nonexistent-bad-flag"]) == 1
