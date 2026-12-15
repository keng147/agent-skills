import csv
import json
import sys
from decimal import Decimal
from pathlib import Path

import openpyxl
import pytest

SKILL_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL_DIR / "scripts"))

import reconcile_ens as rec  # noqa: E402


def test_parse_decimal_and_op_classification():
    assert rec.parse_decimal("120 000,00 ₽") == Decimal("120000.00")
    assert rec.parse_decimal("4 320,50") == Decimal("4320.50")
    assert rec.classify_op_type("Начисление") == "accrual"
    assert rec.classify_op_type("Пополнение ЕНП") == "payment"
    assert rec.classify_op_type("Пени") == "penalty"
    assert rec.classify_op_type("Списание ФНС") == "writeoff"
    with pytest.raises(ValueError):
        rec.classify_op_type("неизвестно")


def test_examples_end_to_end_flags_all_discrepancy_types(tmp_path: Path):
    out_dir = tmp_path / "out"
    code = rec.main([
        "--ens", str(SKILL_DIR / "examples" / "ens_fns_statement.csv"),
        "--accruals", str(SKILL_DIR / "examples" / "accounting_tax_accruals.csv"),
        "--out-dir", str(out_dir),
        "--xlsx",
        "--strict",
    ])
    assert code == 2

    data = json.loads((out_dir / "ens_reconcile.json").read_text(encoding="utf-8"))
    s = data["summary"]
    assert s["buckets_count"] == 4
    assert s["discrepancy_buckets_count"] == 2
    # FNS saldo = (120000+85400+150000) - (120000+85400+210000) - 4320.50 - 18500 = -82820.50
    # 1C saldo  = (120000+85400+150000) - (120000+85400+210000) = -60000.00
    # delta     = -22820.50
    assert s["fns_saldo"] == "-82820.50"
    assert s["acc_saldo"] == "-60000.00"
    assert s["saldo_delta"] == "-22820.50"

    alert_types = {a["type"] for a in data["alerts"]}
    assert {"penalty_charge", "unexplained_writeoff", "unpaid_accrual", "saldo_delta"} <= alert_types

    assert (out_dir / "ens_reconcile.md").exists()
    assert (out_dir / "ens_reconcile.csv").exists()
    assert (out_dir / "ens_reconcile.xlsx").exists()


def test_clean_reconciliation_returns_zero_in_strict_mode(tmp_path: Path):
    ens_csv = tmp_path / "ens.csv"
    acc_csv = tmp_path / "acc.csv"
    ens_csv.write_text(
        "Дата;КБК;Период;Тип операции;Сумма\n"
        "2026-01-28;18210102010011000110;2026-01;Начисление;50 000,00\n"
        "2026-01-28;18210102010011000110;2026-01;Пополнение;50 000,00\n",
        encoding="cp1251",
    )
    acc_csv.write_text(
        "Дата;КБК;Период;Тип операции;Сумма\n"
        "2026-01-25;18210102010011000110;2026-01;Начисление;50 000,00\n"
        "2026-01-28;18210102010011000110;2026-01;Оплата;50 000,00\n",
        encoding="cp1251",
    )
    out_dir = tmp_path / "out_clean"
    code = rec.main(["--ens", str(ens_csv), "--accruals", str(acc_csv), "--out-dir", str(out_dir), "--strict"])
    assert code == 0
    data = json.loads((out_dir / "ens_reconcile.json").read_text(encoding="utf-8"))
    assert data["summary"]["saldo_delta"] == "0.00"
    assert data["alerts"] == []


def test_xlsx_input_and_csv_formula_injection_safety(tmp_path: Path):
    ens_xlsx = tmp_path / "ens.xlsx"
    acc_xlsx = tmp_path / "acc.xlsx"
    for path, desc in [(ens_xlsx, "=CMD|' /C calc'!A0"), (acc_xlsx, "+НДФЛ формула")]:
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.append(["Дата", "КБК", "Период", "Тип операции", "Сумма", "Основание"])
        ws.append(["2026-02-28", "18210102010011000110", "2026-02", "Начисление", 10000, desc])
        ws.append(["2026-02-28", "18210102010011000110", "2026-02", "Оплата", 10000, desc])
        wb.save(path)

    out_dir = tmp_path / "out_xlsx"
    code = rec.main(["--ens", str(ens_xlsx), "--accruals", str(acc_xlsx), "--out-dir", str(out_dir)])
    assert code == 0
    with (out_dir / "ens_reconcile.csv").open("r", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f, delimiter=";"))
    assert rows[0]["tax_name"] == "'+НДФЛ формула"


def test_missing_kbk_column_raises(tmp_path: Path):
    bad = tmp_path / "bad.csv"
    bad.write_text("Дата;Период;Тип операции;Сумма\n2026-01-01;2026-01;Начисление;1000\n", encoding="utf-8")
    with pytest.raises(ValueError):
        rec.load_ops(bad, rec.ENS_ALIASES, "description")


def test_cli_help_bad_flag_dash_placeholders_and_corrupt_xlsx(tmp_path: Path, capsys):
    assert rec.main(["--help"]) == 0
    assert rec.main(["--nonexistent-bad-flag"]) == 1

    for placeholder in ("-", "\u2014", "\u2013", "--"):
        assert rec.parse_decimal(placeholder, default_zero=True) == Decimal("0.00")
        with pytest.raises(ValueError):
            rec.parse_decimal(placeholder, default_zero=False)

    bad_xlsx = tmp_path / "corrupt.xlsx"
    bad_xlsx.write_bytes(b"not-a-zip")
    code = rec.main([
        "--ens", str(bad_xlsx),
        "--accruals", str(SKILL_DIR / "examples" / "accounting_tax_accruals.csv"),
        "--out-dir", str(tmp_path / "out"),
    ])
    assert code == 1
    assert "Ошибка:" in capsys.readouterr().err
