import csv
import json
import sys
from decimal import Decimal
from pathlib import Path

import openpyxl
import pytest

SKILL_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL_DIR / "scripts"))

import reconcile as rec  # noqa: E402


def test_parse_decimal_russian_and_negative_formats():
    assert rec.parse_decimal("1 234,56") == Decimal("1234.56")
    assert rec.parse_decimal("15\u00a0400,50 ₽") == Decimal("15400.50")
    assert rec.parse_decimal("(500,00)") == Decimal("-500.00")
    assert rec.parse_decimal("1,234.56") == Decimal("1234.56")
    with pytest.raises(ValueError):
        rec.parse_decimal("не число")


def test_examples_end_to_end_reconciliation(tmp_path: Path):
    out_dir = tmp_path / "out"
    code = rec.main([
        "--docs", str(SKILL_DIR / "examples" / "docs_registry.csv"),
        "--bank", str(SKILL_DIR / "examples" / "bank_statement.csv"),
        "--out-dir", str(out_dir),
        "--xlsx",
        "--strict",
    ])
    assert code == 2  # expected discrepancies (partial, unmatched doc, unmatched payment)

    data = json.loads((out_dir / "reconciliation.json").read_text(encoding="utf-8"))
    s = data["summary"]
    assert s["total_docs"] == 7
    assert s["total_payments"] == 7
    assert s["docs_total_amount"] == "191450.50"
    assert s["payments_total_amount"] == "162200.50"
    assert s["matched_groups"] == 4  # exact 1to1 (2: incoming+outgoing), consolidated 1toN, split Nto1
    assert s["partial_or_overpaid_count"] == 1
    assert s["unmatched_docs_count"] == 1
    assert s["unmatched_payments_count"] == 1

    match_types = {m["match_type"] for m in data["matched"]}
    assert {"exact_ref_1to1", "consolidated_1toN", "split_Nto1"} <= match_types
    assert data["partial_or_overpaid"][0]["status"] == "partially_paid"
    assert data["partial_or_overpaid"][0]["delta"] == "-20000.00"
    assert data["unmatched_docs"][0]["doc_number"] == "УПД-501"
    assert data["unmatched_payments"][0]["payment_number"] == "107"

    assert (out_dir / "reconciliation.md").exists()
    assert (out_dir / "reconciliation.csv").exists()
    assert (out_dir / "reconciliation.xlsx").exists()


def test_cp1251_debit_credit_and_overpayment(tmp_path: Path):
    docs_csv = tmp_path / "docs_1251.csv"
    bank_csv = tmp_path / "bank_1251.csv"
    docs_csv.write_text(
        "Номер;Дата;Контрагент;ИНН;Сумма\n"
        "СЧ-10;01.11.2026;ООО Вектор;7701112233;10 000,00\n",
        encoding="cp1251",
    )
    bank_csv.write_text(
        "П/П;Дата операции;Плательщик;ИНН;Кредит;Дебет;Назначение\n"
        "55;02.11.2026;ООО Вектор;7701112233;12 500,00;;Оплата по счету СЧ-10\n",
        encoding="cp1251",
    )

    out_dir = tmp_path / "out_1251"
    code = rec.main(["--docs", str(docs_csv), "--bank", str(bank_csv), "--out-dir", str(out_dir)])
    assert code == 0

    data = json.loads((out_dir / "reconciliation.json").read_text(encoding="utf-8"))
    assert data["partial_or_overpaid"][0]["status"] == "overpaid"
    assert data["partial_or_overpaid"][0]["delta"] == "2500.00"


def test_xlsx_input_duplicates_invalid_inn_and_csv_formula_safety(tmp_path: Path):
    docs_xlsx = tmp_path / "docs.xlsx"
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["Номер", "Дата", "Контрагент", "ИНН", "Сумма"])
    ws.append(["УПД-1", "05.11.2026", "ООО Тест", "12345", 5000])
    ws.append(["УПД-1", "05.11.2026", "ООО Тест", "12345", 5000])
    wb.save(docs_xlsx)

    bank_csv = tmp_path / "bank.csv"
    bank_csv.write_text(
        "Номер,Дата,Контрагент,ИНН,Сумма,Назначение\n"
        "1,06.11.2026,ООО Тест,12345,5000,Оплата УПД-1\n"
        "2,06.11.2026,ООО Тест,12345,5000,Оплата УПД-1\n"
        "3,07.11.2026,=HYPERLINK(\"http://bad\" \"ООО Инъекция\"),7701234567,900,=CMD|' /C calc'!A0\n",
        encoding="utf-8",
    )

    out_dir = tmp_path / "out_xlsx"
    rec.main(["--docs", str(docs_xlsx), "--bank", str(bank_csv), "--out-dir", str(out_dir)])
    data = json.loads((out_dir / "reconciliation.json").read_text(encoding="utf-8"))
    anomaly_types = {a["type"] for a in data["anomalies"]}
    assert {"invalid_inn", "duplicate_doc_suspect", "duplicate_payment_suspect"} <= anomaly_types

    with (out_dir / "reconciliation.csv").open("r", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f, delimiter=";"))
    unmatched = [r for r in rows if r["status"] == "unmatched_payment"][0]
    assert unmatched["counterparty"].startswith("'=HYPERLINK")
    assert unmatched["details"].startswith("'=CMD")


def test_missing_required_column_exits_with_code_1(tmp_path: Path):
    bad_docs = tmp_path / "bad.csv"
    bad_docs.write_text("Дата;Контрагент\n01.11.2026;ООО Тест\n", encoding="utf-8")
    bank_csv = tmp_path / "bank.csv"
    bank_csv.write_text("Дата;Контрагент;Сумма\n01.11.2026;ООО Тест;100\n", encoding="utf-8")

    with pytest.raises(ValueError):
        rec.load_documents(bad_docs)


def test_doc_ref_regex_word_boundaries_single_digit_and_dash_placeholders(tmp_path: Path):
    assert rec.extract_doc_refs("Оплата по счету № 5 от 01.03.2026") == ["5"]
    assert rec.extract_doc_refs("УПД № 1") == ["1"]
    assert rec.extract_doc_refs("УПД-1") == ["1"]
    assert rec.extract_doc_refs("Оплата по счёту 7") == ["7"]
    assert rec.extract_doc_refs("инв. 42 и дог. 9/2026") == ["42", "9/2026"]
    assert rec.extract_doc_refs("Оплата по контракту поставки") == []

    for token in ("-", "\u2014", "\u2013", "--"):
        assert rec.parse_decimal(token, default_zero=True) == Decimal("0.00")

    docs_csv = tmp_path / "docs_dash.csv"
    bank_csv = tmp_path / "bank_dash.csv"
    docs_csv.write_text("Номер;Дата;Контрагент;ИНН;Сумма\nСЧ-5;01.03.2026;ООО Альфа;7701112233;1000,00\n", encoding="utf-8")
    bank_csv.write_text(
        "П/П;Дата;Контрагент;ИНН;Кредит;Дебет;Назначение\n"
        "10;02.03.2026;ООО Альфа;7701112233;1000,00;\u2014;Оплата по счету № 5\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_dash"
    assert rec.main(["--docs", str(docs_csv), "--bank", str(bank_csv), "--out-dir", str(out_dir)]) == 0
    data = json.loads((out_dir / "reconciliation.json").read_text(encoding="utf-8"))
    assert data["summary"]["matched_groups"] == 1

    corrupt = tmp_path / "corrupt.xlsx"
    corrupt.write_bytes(b"corrupt xlsx bytes")
    assert rec.main(["--docs", str(corrupt), "--bank", str(bank_csv), "--out-dir", str(tmp_path / "out_bad")]) == 1
    assert rec.main(["--help"]) == 0
    assert rec.main(["--nonexistent-bad-flag"]) == 1
