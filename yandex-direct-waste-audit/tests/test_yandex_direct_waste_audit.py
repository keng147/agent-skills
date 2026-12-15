import csv
import json
import sys
from decimal import Decimal
from pathlib import Path

import openpyxl
import pytest

SKILL_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL_DIR / "scripts"))

import audit_direct as ad  # noqa: E402


def test_examples_end_to_end_with_metadata_skip_and_strict(tmp_path: Path):
    out_dir = tmp_path / "out"
    code = ad.main([
        "--report", str(SKILL_DIR / "examples" / "direct_search_queries.csv"),
        "--min-waste-spend", "500",
        "--target-cpa", "1500",
        "--out-dir", str(out_dir),
        "--xlsx",
        "--strict",
    ])
    assert code == 2

    data = json.loads((out_dir / "direct_audit.json").read_text(encoding="utf-8"))
    assert data["meta"]["skipped_top_rows"] == 2
    s = data["summary"]
    assert s["query_rows"] == 8
    assert s["total_spend"] == "14770.50"
    assert s["total_conversions"] == 11
    assert s["zero_conversion_waste_count"] == 3
    assert s["waste_spend"] == "3550.50"
    assert s["high_cpa_count"] == 1
    assert s["duplicate_query_count"] == 1
    assert s["utm_issue_count"] == 2

    neg_words = set(data["negative_keywords"]["safe_negative_words"])
    assert {"бесплатно", "инструкция", "реферат", "скачать", "авито", "даром"} <= neg_words
    assert "окна" not in neg_words
    assert "пластиковые" not in neg_words

    assert (out_dir / "direct_audit.md").exists()
    assert (out_dir / "direct_audit.csv").exists()
    assert (out_dir / "direct_audit.xlsx").exists()


def test_cp1251_tsv_and_clean_strict_exit_zero(tmp_path: Path):
    tsv_path = tmp_path / "clean.tsv"
    tsv_path.write_text(
        "Отчёт Мастера отчётов\n"
        "Кампания\tПоисковый запрос\tПоказы\tКлики\tРасход (руб.)\tКонверсии\tURL\n"
        "Кампания 1\tкупить шкаф\t500\t50\t2000,00\t4\thttps://example.ru/cat?utm_source=yandex&utm_medium=cpc&utm_campaign=c1\n",
        encoding="cp1251",
    )
    out_dir = tmp_path / "out_clean"
    code = ad.main([
        "--report", str(tsv_path),
        "--min-waste-spend", "500",
        "--target-cpa", "1500",
        "--out-dir", str(out_dir),
        "--strict",
    ])
    assert code == 0
    data = json.loads((out_dir / "direct_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["avg_cpa"] == "500.00"
    assert data["summary"]["zero_conversion_waste_count"] == 0
    assert data["summary"]["utm_issue_count"] == 0


def test_utm_inspection_edge_cases():
    assert ad.inspect_utm("") == ["missing_url"]
    assert "missing_utm_campaign" in ad.inspect_utm("https://site.ru/?utm_source=yandex&utm_medium=cpc")
    assert "empty_utm_medium" in ad.inspect_utm("https://site.ru/?utm_source=yandex&utm_medium=&utm_campaign=test")
    assert "malformed_query_multiple_qmark" in ad.inspect_utm(
        "https://site.ru/?a=1?utm_source=yandex&utm_medium=cpc&utm_campaign=test"
    )
    assert ad.inspect_utm("https://site.ru/?utm_source=yandex&utm_medium=cpc&utm_campaign=ok") == []


def test_xlsx_input_and_csv_formula_injection_safety(tmp_path: Path):
    xlsx_path = tmp_path / "direct.xlsx"
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["Служебная строка отчёта"])
    ws.append(["Campaign", "Query", "Impressions", "Clicks", "Spend", "Conversions", "URL"])
    ws.append(["@CMD()", "+купить двери", 100, 10, 650, 0, "https://site.ru/p"])
    wb.save(xlsx_path)

    out_dir = tmp_path / "out_xlsx"
    code = ad.main(["--report", str(xlsx_path), "--out-dir", str(out_dir)])
    assert code == 0

    with (out_dir / "direct_audit.csv").open("r", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f, delimiter=";"))
    assert rows[0]["campaign"].startswith("'@CMD()")
    assert rows[0]["query"].startswith("'+купить двери")
    assert ad.csv_safe("=HYPERLINK(\"http://evil\")").startswith("'=")


def test_duplicate_queries_and_aggregation(tmp_path: Path):
    csv_path = tmp_path / "dups.csv"
    csv_path.write_text(
        "Кампания,Запрос,Клики,Расход,Конверсии\n"
        "Камп_А,ремонт кофемашин,10,600.00,0\n"
        "Камп_А,Ремонт   кофемашин,5,400.00,0\n"
        "Камп_Б,ремонт кофемашин,8,800.00,1\n",
        encoding="utf-8",
    )
    headers, records, _ = ad.read_direct_table(csv_path)
    res = ad.audit_direct_report(headers, records, min_waste_spend=Decimal("500"), target_cpa=Decimal("1000"))
    assert res["summary"]["query_rows"] == 2
    assert res["summary"]["duplicate_query_count"] == 1
    assert res["duplicate_queries"][0]["total_spend"] == "1800.00"
    assert res["zero_conversion_waste"][0]["spend"] == "1000.00"


def test_two_bucket_negatives_and_seed_phrases_protection(tmp_path: Path):
    # Without --seed-phrases, domain words 'пвх' and 'ремонт' must be in review_candidates, NOT safe_negative_words
    out_no_seed = tmp_path / "out_no_seed"
    assert ad.main([
        "--report", str(SKILL_DIR / "examples" / "direct_search_queries.csv"),
        "--out-dir", str(out_no_seed),
    ]) == 0
    d1 = json.loads((out_no_seed / "direct_audit.json").read_text(encoding="utf-8"))
    neg1 = d1["negative_keywords"]
    assert "пвх" not in neg1["safe_negative_words"]
    assert "ремонт" not in neg1["safe_negative_words"]
    assert "пвх" in neg1["review_candidates"]
    assert "ремонт" in neg1["review_candidates"]

    # With inline --seed-phrases, 'пвх' is rescued into protected_by_seeds and excluded from review_candidates
    out_seed = tmp_path / "out_seed"
    assert ad.main([
        "--report", str(SKILL_DIR / "examples" / "direct_search_queries.csv"),
        "--seed-phrases", "купить окна пвх с установкой",
        "--out-dir", str(out_seed),
    ]) == 0
    d2 = json.loads((out_seed / "direct_audit.json").read_text(encoding="utf-8"))
    neg2 = d2["negative_keywords"]
    assert "пвх" not in neg2["review_candidates"]
    assert "пвх" in neg2["protected_by_seeds"]
    assert "ремонт" in neg2["review_candidates"]

    # Also test --seed-phrases from a .txt file
    seeds_file = tmp_path / "seeds.txt"
    seeds_file.write_text("купить окна пвх с установкой\nремонт окон в москве\n", encoding="utf-8")
    out_file = tmp_path / "out_file"
    assert ad.main([
        "--report", str(SKILL_DIR / "examples" / "direct_search_queries.csv"),
        "--seed-phrases", str(seeds_file),
        "--out-dir", str(out_file),
    ]) == 0
    d3 = json.loads((out_file / "direct_audit.json").read_text(encoding="utf-8"))
    assert "пвх" not in d3["negative_keywords"]["review_candidates"]
    assert "ремонт" not in d3["negative_keywords"]["review_candidates"]
    assert {"пвх", "ремонт"} <= set(d3["negative_keywords"]["protected_by_seeds"])


def test_full_phrase_seed_conflict_routed_to_review_phrases(tmp_path: Path):
    csv_path = tmp_path / "seed_conflict.csv"
    csv_path.write_text(
        "Кампания,Поисковый запрос,Показы,Клики,Расход,Конверсии\n"
        "Камп_Поиск,купить окна пвх,120,12,900.00,0\n"
        "Камп_Поиск,ремонт окон реферат скачать,90,19,780.00,0\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_conflict"
    code = ad.main([
        "--report", str(csv_path),
        "--min-waste-spend", "500",
        "--seed-phrases", "купить окна пвх",
        "--out-dir", str(out_dir),
        "--xlsx",
    ])
    assert code == 0
    data = json.loads((out_dir / "direct_audit.json").read_text(encoding="utf-8"))
    neg = data["negative_keywords"]
    assert "купить окна пвх" not in neg["negative_phrases"]
    assert "купить окна пвх" in neg["review_negative_phrases"]
    assert "ремонт окон реферат скачать" in neg["negative_phrases"]
    assert "ремонт окон реферат скачать" not in neg["review_negative_phrases"]
    md_text = (out_dir / "direct_audit.md").read_text(encoding="utf-8")
    assert "Полные фразы с пересечением по эталонам" in md_text
    assert "`купить окна пвх`" in md_text


def test_dash_placeholders_corrupt_xlsx_and_cli_contract(tmp_path: Path):
    for token in ("-", "\u2014", "\u2013", "--"):
        assert ad.parse_decimal(token, default_zero=True) == Decimal("0.00")

    corrupt = tmp_path / "corrupt.xlsx"
    corrupt.write_bytes(b"corrupt zip")
    assert ad.main(["--report", str(corrupt), "--out-dir", str(tmp_path / "out_bad")]) == 1
    assert ad.main(["--help"]) == 0
    assert ad.main(["--nonexistent-bad-flag"]) == 1
