import csv
import json
import sys
from pathlib import Path

import openpyxl
import pytest

SKILL_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL_DIR / "scripts"))

import audit_avito_feed as af  # noqa: E402


def test_examples_xml_end_to_end_strict(tmp_path: Path):
    out_dir = tmp_path / "out"
    code = af.main([
        "--feed", str(SKILL_DIR / "examples" / "avito_autoload_sample.xml"),
        "--out-dir", str(out_dir),
        "--strict",
    ])
    assert code == 2

    data = json.loads((out_dir / "avito_feed_audit.json").read_text(encoding="utf-8"))
    s = data["summary"]
    assert s["total_ads"] == 5
    assert s["invalid_ads"] == 5  # AV-1001 duplicated twice, plus AV-1002, AV-1004, AV-1005
    assert s["duplicate_id_count"] == 1
    assert s["duplicate_title_address_groups"] == 1

    codes = set(s["issues_by_code"].keys())
    assert {
        "duplicate_id",
        "duplicate_title_address",
        "title_too_long",
        "prohibited_phone_in_description",
        "prohibited_url_in_description",
        "invalid_price",
        "missing_images",
        "missing_category",
        "missing_description",
    } <= codes

    assert (out_dir / "avito_feed_audit.md").exists()
    assert (out_dir / "avito_feed_audit.csv").exists()


def test_valid_xml_feed_strict_exit_zero(tmp_path: Path):
    xml_path = tmp_path / "valid.xml"
    xml_path.write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<Ads formatVersion="3">\n'
        '  <Ad>\n'
        '    <Id>OK-1</Id>\n'
        '    <Category>Электроника</Category>\n'
        '    <Title>Монитор 27 дюймов IPS</Title>\n'
        '    <Description>Новый монитор с гарантией 12 месяцев.</Description>\n'
        '    <Price>19990</Price>\n'
        '    <Address>Москва</Address>\n'
        '    <Images><Image url="https://cdn.example.ru/1.jpg"/></Images>\n'
        '  </Ad>\n'
        '</Ads>\n',
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_ok"
    code = af.main(["--feed", str(xml_path), "--out-dir", str(out_dir), "--strict"])
    assert code == 0
    data = json.loads((out_dir / "avito_feed_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["valid_ads"] == 1
    assert data["summary"]["total_issues"] == 0


def test_cp1251_csv_feed_and_phone_detection(tmp_path: Path):
    csv_path = tmp_path / "feed.csv"
    csv_path.write_text(
        "Id;Category;Title;Description;Price;Address;Images\n"
        "C-1;Услуги;Ремонт холодильников;Выезд мастера, звоните 8 (916) 555-44-33;1500;Москва;https://cdn.example.ru/a.jpg\n",
        encoding="cp1251",
    )
    out_dir = tmp_path / "out_csv"
    code = af.main(["--feed", str(csv_path), "--out-dir", str(out_dir), "--strict"])
    assert code == 2
    data = json.loads((out_dir / "avito_feed_audit.json").read_text(encoding="utf-8"))
    assert "prohibited_phone_in_description" in data["ads"][0]["issue_codes"]


def test_xlsx_feed_and_csv_formula_injection_safety(tmp_path: Path):
    xlsx_path = tmp_path / "feed.xlsx"
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["Id", "Category", "Title", "Description", "Price", "Address", "Images"])
    ws.append(["@ID1", "Товары", "+Шкаф купе", "Хороший шкаф", 12000, "Пермь", "https://cdn.example.ru/x.jpg"])
    wb.save(xlsx_path)

    out_dir = tmp_path / "out_xlsx"
    code = af.main(["--feed", str(xlsx_path), "--out-dir", str(out_dir)])
    assert code == 0

    with (out_dir / "avito_feed_audit.csv").open("r", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f, delimiter=";"))
    assert rows[0]["id"].startswith("'@ID1")
    assert rows[0]["title"].startswith("'+Шкаф купе")
    assert af.csv_safe("=SUM(A1:A2)").startswith("'=")


def test_rejects_xxe_doctype_in_xml(tmp_path: Path):
    bad_xml = tmp_path / "xxe.xml"
    bad_xml.write_text(
        '<?xml version="1.0"?>\n<!DOCTYPE foo [<!ENTITY xxe "boom">]>\n<Ads formatVersion="3"></Ads>',
        encoding="utf-8",
    )
    code = af.main(["--feed", str(bad_xml), "--out-dir", str(tmp_path / "out")])
    assert code == 1


def test_empty_feed_code_306_and_expired_date_end_3007(tmp_path: Path):
    empty_xml = tmp_path / "empty.xml"
    empty_xml.write_text('<?xml version="1.0" encoding="utf-8"?>\n<Ads formatVersion="3"></Ads>\n', encoding="utf-8")
    out_empty = tmp_path / "out_empty"
    assert af.main(["--feed", str(empty_xml), "--out-dir", str(out_empty), "--strict"]) == 2
    empty_data = json.loads((out_empty / "avito_feed_audit.json").read_text(encoding="utf-8"))
    assert empty_data["summary"]["issues_by_code"]["empty_feed_306"] == 1
    assert empty_data["feed_issues"][0]["code"] == "empty_feed_306"

    dated_xml = tmp_path / "dated.xml"
    dated_xml.write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<Ads formatVersion="3">\n'
        '  <Ad>\n'
        '    <Id>EXP-1</Id>\n'
        '    <Category>Мебель</Category>\n'
        '    <Title>Стул офисный чёрный</Title>\n'
        '    <Description>Новый стул в наличии.</Description>\n'
        '    <Price>3500</Price>\n'
        '    <Address>Москва</Address>\n'
        '    <DateBegin>2026-01-01</DateBegin>\n'
        '    <DateEnd>2026-06-01</DateEnd>\n'
        '    <Images><Image url="https://cdn.example.ru/1.jpg"/></Images>\n'
        '  </Ad>\n'
        '  <Ad>\n'
        '    <Id>REV-2</Id>\n'
        '    <Category>Мебель</Category>\n'
        '    <Title>Стол рабочий дуб</Title>\n'
        '    <Description>Новый стол.</Description>\n'
        '    <Price>7900</Price>\n'
        '    <Address>Москва</Address>\n'
        '    <DateBegin>2027-05-01</DateBegin>\n'
        '    <DateEnd>2027-01-01</DateEnd>\n'
        '    <Images><Image url="https://cdn.example.ru/2.jpg"/></Images>\n'
        '  </Ad>\n'
        '</Ads>\n',
        encoding="utf-8",
    )
    out_dated = tmp_path / "out_dated"
    assert af.main(["--feed", str(dated_xml), "--as-of-date", "2026-12-05", "--out-dir", str(out_dated), "--strict"]) == 2
    dated_data = json.loads((out_dated / "avito_feed_audit.json").read_text(encoding="utf-8"))
    by_id = {a["id"]: a["issue_codes"] for a in dated_data["ads"]}
    assert "expired_date_end_3007" in by_id["EXP-1"]
    assert "invalid_date_range" in by_id["REV-2"]


def test_avito_checker_url_ssrf_validation_corrupt_xlsx_and_cli_contract(tmp_path: Path):
    assert af.validate_avito_checker_url("https://www.avito.ru/autoload/xml_checker") == "https://www.avito.ru/autoload/xml_checker"
    assert af.validate_avito_checker_url("https://avito.ru/autoload/xml_checker") == "https://avito.ru/autoload/xml_checker"

    xml_path = tmp_path / "ok.xml"
    xml_path.write_text('<?xml version="1.0" encoding="utf-8"?><Ads formatVersion="3"></Ads>', encoding="utf-8")
    for bad_url in (
        "file:///etc/passwd",
        "http://169.254.169.254/latest/meta-data",
        "http://localhost:8080/check",
        "http://www.avito.ru/autoload/xml_checker",
        "https://evil-avito.ru/autoload/xml_checker",
        "https://avito.ru.attacker.example/check",
    ):
        assert af.main([
            "--feed", str(xml_path),
            "--avito-xml-check",
            "--avito-checker-url", bad_url,
            "--out-dir", str(tmp_path / "out_ssrf"),
        ]) == 1

    corrupt = tmp_path / "corrupt.xlsx"
    corrupt.write_bytes(b"not a zip archive")
    assert af.main(["--feed", str(corrupt), "--out-dir", str(tmp_path / "out_corrupt")]) == 1
    assert af.main(["--help"]) == 0
    assert af.main(["--nonexistent-bad-flag"]) == 1
