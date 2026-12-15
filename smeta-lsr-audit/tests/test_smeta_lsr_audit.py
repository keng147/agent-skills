from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parents[1]
SCRIPT = SKILL_DIR / "scripts" / "audit_smeta.py"
EXAMPLES = SKILL_DIR / "examples"


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def test_examples_audit_detects_all_issue_types(tmp_path: Path) -> None:
    proc = run_cli(
        "--smeta", str(EXAMPLES / "smeta_lsr_plan.csv"),
        "--ks2", str(EXAMPLES / "ks2_completion_act.csv"),
        "--vat-rate", "20",
        "--out-dir", str(tmp_path),
        "--xlsx",
        "--strict",
    )
    assert proc.returncode == 2
    assert (tmp_path / "smeta_audit.json").exists()
    assert (tmp_path / "smeta_audit.md").exists()
    assert (tmp_path / "smeta_audit.csv").exists()
    assert (tmp_path / "smeta_audit.xlsx").exists()

    data = json.loads((tmp_path / "smeta_audit.json").read_text(encoding="utf-8"))
    finding_types = {f["type"] for f in data["findings"]}
    assert "arithmetic_mismatch" in finding_types
    assert "duplicate_rate_code" in finding_types
    assert "non_positive_qty" in finding_types
    assert "ks2_volume_overrun" in finding_types
    assert "ks2_price_overrun" in finding_types
    assert "ks2_unplanned_code" in finding_types


def test_clean_smeta_passes_strict(tmp_path: Path) -> None:
    smeta = tmp_path / "clean.csv"
    smeta.write_text(
        "code;name;unit;qty;unit_price;coeff;index;nr_pct;sp_pct;row_total\n"
        "ФЕР01-01-001-01;Разработка грунта;1000 м3;2;10000,00;1,0;1,10;10;5;25300,00\n",
        encoding="utf-8-sig",
    )
    proc = run_cli("--smeta", str(smeta), "--out-dir", str(tmp_path), "--strict")
    assert proc.returncode == 0
    data = json.loads((tmp_path / "smeta_audit.json").read_text(encoding="utf-8"))
    assert data["findings_count"] == 0
    assert data["meta"]["vat_rate_pct"] == "22.00"
    assert data["lsr_summary"]["subtotal_calc"] == "25300.00"
    assert data["lsr_summary"]["vat_calc"] == "5566.00"
    assert data["lsr_summary"]["grand_total_calc"] == "30866.00"


def test_cp1251_and_comma_delimiter(tmp_path: Path) -> None:
    smeta = tmp_path / "cp1251.csv"
    content = (
        "Шифр,Наименование,Ед. изм.,Объём,Цена за ед.,Коэффициент,Индекс,НР %,СП %,Итого\n"
        "ТЕР06-01-001-01,Бетонирование плиты,м3,10,5000.00,1,1,10,5,57500.00\n"
    )
    smeta.write_bytes(content.encode("cp1251"))
    proc = run_cli("--smeta", str(smeta), "--out-dir", str(tmp_path), "--strict")
    assert proc.returncode == 0
    data = json.loads((tmp_path / "smeta_audit.json").read_text(encoding="utf-8"))
    assert "cp1251" in data["meta"]["smeta_format"]
    assert data["lsr_summary"]["subtotal_calc"] == "57500.00"


def test_csv_formula_injection_neutralized(tmp_path: Path) -> None:
    smeta = tmp_path / "inj.csv"
    smeta.write_text(
        "code;name;unit;qty;unit_price;row_total\n"
        "ФЕР01-01;=CMD|' /C calc'!A0;м3;1;100;100\n",
        encoding="utf-8",
    )
    proc = run_cli("--smeta", str(smeta), "--out-dir", str(tmp_path))
    assert proc.returncode == 0
    csv_text = (tmp_path / "smeta_audit.csv").read_text(encoding="utf-8-sig")
    assert "'=CMD|" in csv_text


def test_negative_qty_and_missing_file(tmp_path: Path) -> None:
    smeta = tmp_path / "neg.csv"
    smeta.write_text(
        "code;name;unit;qty;unit_price;row_total\n"
        "ФЕР09-01;-5;м3;-5;1000;-5000\n",
        encoding="utf-8",
    )
    proc = run_cli("--smeta", str(smeta), "--out-dir", str(tmp_path), "--strict")
    assert proc.returncode == 2
    data = json.loads((tmp_path / "smeta_audit.json").read_text(encoding="utf-8"))
    assert any(f["type"] == "non_positive_qty" for f in data["findings"])

    missing_proc = run_cli("--smeta", str(tmp_path / "nope.csv"), "--out-dir", str(tmp_path))
    assert missing_proc.returncode == 1


def test_cli_help_bad_flag_dash_placeholders_and_corrupt_xlsx(tmp_path: Path) -> None:
    help_proc = run_cli("--help")
    assert help_proc.returncode == 0
    bad_proc = run_cli("--nonexistent-bad-flag")
    assert bad_proc.returncode == 1

    bad_xlsx = tmp_path / "corrupt.xlsx"
    bad_xlsx.write_bytes(b"not-a-zip")
    corrupt_proc = run_cli("--smeta", str(bad_xlsx), "--out-dir", str(tmp_path / "out"))
    assert corrupt_proc.returncode == 1
    assert corrupt_proc.stderr.strip()

    smeta = tmp_path / "dashes.csv"
    smeta.write_text(
        "code;name;unit;qty;unit_price;coeff;index;nr_pct;sp_pct;row_total\n"
        "ФЕР01-01;Работа;м3;1;1000;\u2014;\u2013;--;-;1000\n",
        encoding="utf-8",
    )
    dash_proc = run_cli("--smeta", str(smeta), "--out-dir", str(tmp_path / "out_dash"), "--strict")
    assert dash_proc.returncode == 0
