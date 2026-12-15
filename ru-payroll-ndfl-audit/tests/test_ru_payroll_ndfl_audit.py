import csv
import json
import sys
from decimal import Decimal
from pathlib import Path

import openpyxl
import pytest

SKILL_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL_DIR / "scripts"))

import audit_payroll as ap  # noqa: E402


def test_five_bracket_progressive_ndfl_exact_boundaries():
    # 13% up to 2.4M: 2_400_000 * 0.13 = 312_000
    assert ap.calc_period_ndfl(Decimal("0.00"), Decimal("2400000.00")) == Decimal("312000.00")
    # Crossing 2.4M -> 5M: 200k at 13% (26k) + 150k at 15% (22.5k) = 48.5k
    assert ap.calc_period_ndfl(Decimal("2200000.00"), Decimal("350000.00")) == Decimal("48500.00")
    # Crossing 5M -> 20M: 400k at 15% (60k) + 500k at 18% (90k) = 150k
    assert ap.calc_period_ndfl(Decimal("4600000.00"), Decimal("900000.00")) == Decimal("150000.00")
    # Crossing 20M -> 50M: 1M at 18% (180k) + 1M at 20% (200k) = 380k
    assert ap.calc_period_ndfl(Decimal("19000000.00"), Decimal("2000000.00")) == Decimal("380000.00")
    # Above 50M: 1M at 20% (200k) + 1M at 22% (220k) = 420k
    assert ap.calc_period_ndfl(Decimal("49000000.00"), Decimal("2000000.00")) == Decimal("420000.00")


def test_sme_contributions_1_5x_mrot():
    # MROT = 27093 -> 1.5 * MROT = 40639.50
    # Below threshold: 38000 * 0.30 = 11400.00
    assert ap.calc_contributions(Decimal("38000.00"), Decimal("27093.00")) == Decimal("11400.00")
    # Above threshold: 40639.50 * 0.30 + (120000 - 40639.50) * 0.15 = 12191.85 + 11904.075 = 24095.93
    assert ap.calc_contributions(Decimal("120000.00"), Decimal("27093.00")) == Decimal("24095.93")
    # Standard mode: 120000 * 0.30 = 36000.00
    assert ap.calc_contributions(Decimal("120000.00"), Decimal("27093.00"), contrib_mode="standard") == Decimal("36000.00")


def test_examples_end_to_end_flags_ndfl_and_contrib_errors(tmp_path: Path):
    out_dir = tmp_path / "out"
    code = ap.main([
        "--register", str(SKILL_DIR / "examples" / "payroll_register_2026.csv"),
        "--mrot", "27093",
        "--out-dir", str(out_dir),
        "--xlsx",
        "--strict",
    ])
    assert code == 2

    data = json.loads((out_dir / "payroll_audit.json").read_text(encoding="utf-8"))
    s = data["summary"]
    assert s["employees_rows"] == 4
    assert s["discrepancy_rows"] == 3
    assert s["sme_threshold_1_5x_mrot"] == "40639.50"

    by_emp = {r["employee"]: r for r in data["employees"]}
    assert by_emp["Иванов А.С."]["status"] == "ok"
    assert by_emp["Петрова Е.В."]["ndfl_delta"] == "-3000.00"
    assert "ndfl_underwithheld" in by_emp["Петрова Е.В."]["flags"]
    assert "contrib_overpaid" in by_emp["Сидоров Д.М."]["flags"]
    assert "contrib_underpaid" in by_emp["Козлов И.П."]["flags"]

    assert (out_dir / "payroll_audit.md").exists()
    assert (out_dir / "payroll_audit.csv").exists()
    assert (out_dir / "payroll_audit.xlsx").exists()


def test_cp1251_clean_register_returns_zero(tmp_path: Path):
    reg = tmp_path / "clean.csv"
    reg.write_text(
        "Сотрудник;Месяц;Начислено;Доход с начала года до месяца;Вычет;Удержано НДФЛ;Страховые взносы\n"
        "Смирнов В.А.;2026-01;100 000,00;0,00;0,00;13 000,00;21 095,93\n",
        encoding="cp1251",
    )
    out_dir = tmp_path / "out_clean"
    code = ap.main(["--register", str(reg), "--mrot", "27093", "--out-dir", str(out_dir), "--strict"])
    assert code == 0


def test_xlsx_input_and_csv_formula_injection_safety(tmp_path: Path):
    reg_xlsx = tmp_path / "reg.xlsx"
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["Сотрудник", "Месяц", "Начислено", "Удержано НДФЛ", "Страховые взносы"])
    ws.append(["+Сотрудник из XLSX", "2026-01", 100000, 13000, 21095.93])
    wb.save(reg_xlsx)

    out_dir = tmp_path / "out_xlsx"
    code = ap.main(["--register", str(reg_xlsx), "--mrot", "27093", "--out-dir", str(out_dir)])
    assert code == 0
    with (out_dir / "payroll_audit.csv").open("r", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f, delimiter=";"))
    assert rows[0]["employee"] == "'+Сотрудник из XLSX"

    reg_csv = tmp_path / "inj.csv"
    reg_csv.write_text(
        "Сотрудник;Месяц;Начислено;Удержано НДФЛ;Страховые взносы\n"
        "=CMD|' /C calc'!A0;2026-01;100000;13000;21095.93\n",
        encoding="utf-8",
    )
    out_csv = tmp_path / "out_csv"
    assert ap.main(["--register", str(reg_csv), "--mrot", "27093", "--out-dir", str(out_csv)]) == 0
    with (out_csv / "payroll_audit.csv").open("r", encoding="utf-8-sig") as f:
        csv_rows = list(csv.DictReader(f, delimiter=";"))
    assert csv_rows[0]["employee"].startswith("'=CMD")


def test_missing_required_column_raises(tmp_path: Path):
    bad = tmp_path / "bad.csv"
    bad.write_text("Сотрудник;Месяц;Начислено\nИванов;2026-01;50000\n", encoding="utf-8")
    with pytest.raises(ValueError):
        ap.load_register(bad)


def test_cli_help_bad_flag_dash_placeholders_and_corrupt_xlsx(tmp_path: Path, capsys):
    assert ap.main(["--help"]) == 0
    assert ap.main(["--nonexistent-bad-flag"]) == 1

    for placeholder in ("-", "\u2014", "\u2013", "--"):
        assert ap.parse_decimal(placeholder, default_zero=True) == Decimal("0.00")
        with pytest.raises(ValueError):
            ap.parse_decimal(placeholder, default_zero=False)

    bad_xlsx = tmp_path / "corrupt.xlsx"
    bad_xlsx.write_bytes(b"not-a-zip")
    code = ap.main(["--register", str(bad_xlsx), "--out-dir", str(tmp_path / "out")])
    assert code == 1
    assert "Ошибка:" in capsys.readouterr().err
