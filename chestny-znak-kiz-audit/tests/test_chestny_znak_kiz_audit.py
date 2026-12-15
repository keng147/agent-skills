from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parents[1]
SCRIPT = SKILL_DIR / "scripts" / "validate_kiz.py"
EXAMPLES = SKILL_DIR / "examples"


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def test_examples_detect_invalid_gtin_duplicate_missing_crypto_and_upd_diff(tmp_path: Path) -> None:
    proc = run_cli(
        "--kiz", str(EXAMPLES / "tsd_scanned_kiz.csv"),
        "--upd", str(EXAMPLES / "upd_marked_codes.xml"),
        "--out-dir", str(tmp_path),
        "--strict",
    )
    assert proc.returncode == 2
    assert (tmp_path / "kiz_audit.json").exists()
    assert (tmp_path / "kiz_audit.md").exists()
    assert (tmp_path / "kiz_audit.csv").exists()

    data = json.loads((tmp_path / "kiz_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["total_scanned"] == 6
    assert data["summary"]["valid_count"] == 3
    assert data["summary"]["duplicate_rows"] == 1
    assert data["summary"]["invalid_gtin_count"] == 1
    assert data["summary"]["missing_crypto_count"] == 1

    rec = data["upd_reconciliation"]
    assert rec["matched_count"] == 3
    assert "010460555111222421MISS9999" in rec["missing_in_tsd"]
    assert "010460700489012321NOCRPT01" in rec["extra_in_tsd"]


def test_clean_txt_and_matching_upd_passes_strict(tmp_path: Path) -> None:
    kiz_txt = tmp_path / "scans.txt"
    kiz_txt.write_text(
        "010460123456789321ABC12345\x1d91EE06\x1d92dGVzdGNyeXB0b3RhaWxleGFtcGxlMTIzNDU2Nzg5MDEyMw==\n"
        "010460700489012321XYZ98765\x1d93aB12\n",
        encoding="utf-8",
    )
    upd_xml = tmp_path / "upd.xml"
    upd_xml.write_text(
        '<?xml version="1.0" encoding="utf-8"?>'
        "<Файл><КИЗ>010460123456789321ABC12345</КИЗ>"
        "<НомСредИдентТов>010460700489012321XYZ98765</НомСредИдентТов></Файл>",
        encoding="utf-8",
    )
    proc = run_cli("--kiz", str(kiz_txt), "--upd", str(upd_xml), "--out-dir", str(tmp_path), "--strict")
    assert proc.returncode == 0
    data = json.loads((tmp_path / "kiz_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["valid_count"] == 2
    assert data["summary"]["invalid_count"] == 0
    assert data["upd_reconciliation"]["matched_count"] == 2
    assert data["upd_reconciliation"]["missing_in_tsd"] == []
    assert data["upd_reconciliation"]["extra_in_tsd"] == []


def test_parenthesized_gs1_format_and_invalid_serial_charset(tmp_path: Path) -> None:
    kiz_txt = tmp_path / "paren.txt"
    kiz_txt.write_text(
        "(01)04601234567893(21)OKSER01(93)aB12\n"
        "010460123456789321КИРИЛЛИЦА<GS>93aB12\n",
        encoding="utf-8",
    )
    proc = run_cli("--kiz", str(kiz_txt), "--out-dir", str(tmp_path), "--strict")
    assert proc.returncode == 2
    data = json.loads((tmp_path / "kiz_audit.json").read_text(encoding="utf-8"))
    assert data["items"][0]["is_valid"] is True
    assert "invalid_serial_charset" in data["items"][1]["errors"]


def test_csv_formula_injection_neutralized(tmp_path: Path) -> None:
    kiz_csv = tmp_path / "inj.csv"
    kiz_csv.write_text("КИЗ\n=1+1\n", encoding="utf-8")
    proc = run_cli("--kiz", str(kiz_csv), "--out-dir", str(tmp_path))
    assert proc.returncode == 0
    csv_text = (tmp_path / "kiz_audit.csv").read_text(encoding="utf-8-sig")
    assert "'=1+1" in csv_text


def test_cp1251_xml_upd_and_missing_file_error(tmp_path: Path) -> None:
    kiz_txt = tmp_path / "s.txt"
    kiz_txt.write_text("010460555111222421ITEM0001<GS>93aB12\n", encoding="utf-8")
    upd_xml = tmp_path / "upd_cp1251.xml"
    xml_str = (
        '<?xml version="1.0" encoding="windows-1251"?>'
        "<Файл><КИЗ>010460555111222421ITEM0001</КИЗ></Файл>"
    )
    upd_xml.write_bytes(xml_str.encode("cp1251"))

    proc = run_cli("--kiz", str(kiz_txt), "--upd", str(upd_xml), "--out-dir", str(tmp_path), "--strict")
    assert proc.returncode == 0

    bad = run_cli("--kiz", str(tmp_path / "missing.csv"), "--out-dir", str(tmp_path))
    assert bad.returncode == 1


def test_corrupt_xlsx_and_cli_contract(tmp_path: Path) -> None:
    corrupt = tmp_path / "corrupt.xlsx"
    corrupt.write_bytes(b"corrupt xlsx bytes")
    proc_bad = run_cli("--kiz", str(corrupt), "--out-dir", str(tmp_path))
    assert proc_bad.returncode == 1
    assert run_cli("--help").returncode == 0
    assert run_cli("--nonexistent-bad-flag").returncode == 1
