from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parents[1]
SCRIPT = SKILL_DIR / "scripts" / "check_rekvizity.py"
EXAMPLES = SKILL_DIR / "examples"


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def test_examples_batch_detects_checksums_and_duplicates(tmp_path: Path) -> None:
    proc = run_cli(
        "--input", str(EXAMPLES / "counterparties_batch.csv"),
        "--out-dir", str(tmp_path),
        "--xlsx",
        "--strict",
    )
    assert proc.returncode == 2
    assert (tmp_path / "rekvizity_audit.json").exists()
    assert (tmp_path / "rekvizity_audit.md").exists()
    assert (tmp_path / "rekvizity_audit.csv").exists()
    assert (tmp_path / "rekvizity_audit.xlsx").exists()

    data = json.loads((tmp_path / "rekvizity_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["total_checked"] == 6
    # Row 2 (ИП Соколов) is unique & completely valid
    assert data["items"][1]["status"] == "OK"
    assert data["items"][1]["entity_type"] == "IP_FL"

    # Row 4 (Опечатка-ИНН) has bad INN, bad OGRN, bad RS, bad KS
    err4 = set(data["items"][3]["errors"])
    assert "invalid_inn_checksum" in err4
    assert "invalid_ogrn_checksum" in err4
    assert "invalid_account_checksum" in err4
    assert "invalid_corr_account_checksum" in err4

    # Duplicate INN & duplicate account detected
    assert data["summary"]["duplicate_inn_count"] == 2
    assert data["summary"]["duplicate_account_count"] == 2


def test_clean_ul_and_ip_pass_strict(tmp_path: Path) -> None:
    csv_file = tmp_path / "clean.csv"
    csv_file.write_text(
        "name;inn;kpp;ogrn;bik;account;corr_account\n"
        "ООО «Альфа-Поставка»;7707123458;770701001;1027700123450;044525225;40702810700001234567;30101810400000000225\n"
        "ИП Соколов А. В.;771512345691;;318774600123452;044525974;40802810500007654321;30101810900000000974\n",
        encoding="utf-8-sig",
    )
    proc = run_cli("--input", str(csv_file), "--out-dir", str(tmp_path), "--strict")
    assert proc.returncode == 0
    data = json.loads((tmp_path / "rekvizity_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["valid_count"] == 2
    assert data["summary"]["invalid_count"] == 0


def test_stoplist_match_flags_counterparty(tmp_path: Path) -> None:
    csv_file = tmp_path / "clean.csv"
    csv_file.write_text(
        "name;inn;kpp;ogrn;bik;account;corr_account\n"
        "ООО «Альфа-Поставка»;7707123458;770701001;1027700123450;044525225;40702810700001234567;30101810400000000225\n",
        encoding="utf-8",
    )
    stoplist = tmp_path / "stop.csv"
    stoplist.write_text("ИНН\n7707123458\n", encoding="utf-8")

    proc = run_cli("--input", str(csv_file), "--stoplist", str(stoplist), "--out-dir", str(tmp_path), "--strict")
    assert proc.returncode == 2
    data = json.loads((tmp_path / "rekvizity_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["stoplist_matches"] == 1
    assert "stoplist_match_inn" in data["items"][0]["errors"]


def test_invalid_inn12_and_ogrnip_detected(tmp_path: Path) -> None:
    csv_file = tmp_path / "bad_ip.csv"
    csv_file.write_text(
        "name,inn,kpp,ogrn,bik,account,corr_account\n"
        "ИП Неверный,771512345690,,318774600123459,044525974,40802810500007654321,30101810900000000974\n",
        encoding="cp1251",
    )
    proc = run_cli("--input", str(csv_file), "--out-dir", str(tmp_path), "--strict")
    assert proc.returncode == 2
    data = json.loads((tmp_path / "rekvizity_audit.json").read_text(encoding="utf-8"))
    errs = set(data["items"][0]["errors"])
    assert "invalid_inn_checksum" in errs
    assert "invalid_ogrnip_checksum" in errs
    assert "cp1251" in data["meta"]["input_format"]


def test_csv_formula_injection_and_missing_file(tmp_path: Path) -> None:
    csv_file = tmp_path / "inj.csv"
    csv_file.write_text(
        "name;inn\n"
        "=HYPERLINK(\"http://evil\");7707123458\n",
        encoding="utf-8",
    )
    proc = run_cli("--input", str(csv_file), "--out-dir", str(tmp_path))
    assert proc.returncode == 0
    csv_text = (tmp_path / "rekvizity_audit.csv").read_text(encoding="utf-8-sig")
    assert "'=HYPERLINK(" in csv_text

    bad = run_cli("--input", str(tmp_path / "nope.csv"), "--out-dir", str(tmp_path))
    assert bad.returncode == 1


def test_corrupt_xlsx_and_cli_contract(tmp_path: Path) -> None:
    corrupt = tmp_path / "corrupt.xlsx"
    corrupt.write_bytes(b"corrupt xlsx bytes")
    proc_bad = run_cli("--input", str(corrupt), "--out-dir", str(tmp_path))
    assert proc_bad.returncode == 1
    assert run_cli("--help").returncode == 0
    assert run_cli("--nonexistent-bad-flag").returncode == 1
