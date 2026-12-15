"""Comprehensive pytest suite for ru-csv-152fz-anonymizer (152-FZ & RKN Order No. 140)."""
from __future__ import annotations

import csv
import json
import sys
import zipfile
from decimal import Decimal
from pathlib import Path

import pytest

SKILL_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = SKILL_DIR.parents[1]
SCRIPTS_DIR = SKILL_DIR / "scripts"
PUBLISHING_DIR = REPO_ROOT / "publishing"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
if str(PUBLISHING_DIR) not in sys.path:
    sys.path.insert(0, str(PUBLISHING_DIR))

import anonymize_152fz as mod  # noqa: E402
try:
    import publish_gitverse  # noqa: E402
except ImportError:
    publish_gitverse = None  # type: ignore[assignment]


def _make_minimal_xlsx(path: Path, rows: list[list[str]]) -> Path:
    """Create a real .xlsx archive using stdlib zipfile + XML (with sharedStrings and inlineStr)."""
    shared: list[str] = []
    shared_idx: dict[str, int] = {}

    def _get_sst(val: str) -> int:
        if val not in shared_idx:
            shared_idx[val] = len(shared)
            shared.append(val)
        return shared_idx[val]

    def _col_letter(idx: int) -> str:
        res = ""
        n = idx + 1
        while n > 0:
            n, rem = divmod(n - 1, 26)
            res = chr(ord("A") + rem) + res
        return res

    sheet_rows_xml: list[str] = []
    for r_i, row in enumerate(rows, start=1):
        cells_xml: list[str] = []
        for c_i, val in enumerate(row):
            if val == "":
                continue  # Test sparse cell handling
            ref = f"{_col_letter(c_i)}{r_i}"
            s_i = _get_sst(val)
            cells_xml.append(f'<c r="{ref}" t="s"><v>{s_i}</v></c>')
        sheet_rows_xml.append(f'<row r="{r_i}">{"".join(cells_xml)}</row>')

    sst_items = "".join(
        f"<si><t>{s.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')}</t></si>"
        for s in shared
    )
    sst_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="{len(shared)}" uniqueCount="{len(shared)}">'
        f"{sst_items}</sst>"
    )
    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(sheet_rows_xml)}</sheetData></worksheet>'
    )
    wb_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Clients" sheetId="1" r:id="rId1"/></sheets></workbook>'
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="worksheets/sheet1.xml"/></Relationships>'
    )

    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", wb_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/sharedStrings.xml", sst_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)
    return path


def test_cross_file_referential_integrity_and_zero_leak(tmp_path: Path) -> None:
    examples_data = SKILL_DIR / "examples" / "data"
    out_dir = tmp_path / "anon_out"
    vault_dir = tmp_path / "rkn140_vault"

    rc = mod.main([
        "--input", str(examples_data),
        "--out-dir", str(out_dir),
        "--mapping-dir", str(vault_dir),
        "--salt", "test-salt-fk-001",
    ])
    assert rc == 0

    # Read anonymized clients_ru.csv and orders_ru.json
    with (out_dir / "clients_ru.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        clients = list(csv.DictReader(fh))
    orders_data = json.loads((out_dir / "orders_ru.json").read_text(encoding="utf-8"))
    orders = orders_data["orders"]

    # Verify 100% FK join match across CSV and JSON
    assert clients[0]["inn"] == orders[0]["client_inn"]
    assert clients[1]["inn"] == orders[1]["client_inn"]
    assert clients[0]["email"] == orders[0]["client_email"]
    assert clients[1]["email"] == orders[1]["client_email"]
    assert clients[0]["card_number"] == orders[0]["card_number"]
    assert clients[0]["phone"] == orders[0]["client_phone"]
    # Inline FIO and phone inside orders_ru.json comment match clients_ru.csv
    assert clients[0]["fio"] in orders[0]["comment"]
    assert orders[0]["client_phone"] in orders[0]["comment"]

    # Zero raw PII and zero salt anywhere in --out-dir
    forbidden_raw = [
        "771234567859", "781234567943", "501234568073", "7707083893",
        "112-233-445 95", "123-456-789 64", "234-567-891 00",
        "2200700112345672", "2202200223456789", "2200150334567895",
        "p.ivanov@demo-company.ru", "e.petrova@demo-company.ru", "a.sidorov@demo-company.ru",
        "Иванов Петр Сергеевич", "Петрова Елена Викторовна", "Сидоров Андрей Олегович",
        "test-salt-fk-001",
    ]
    for fpath in out_dir.rglob("*"):
        if fpath.is_file():
            content = fpath.read_text(encoding="utf-8")
            for raw in forbidden_raw:
                assert raw not in content, f"Leaked {raw!r} in {fpath.name}"

    # Verify isolated vault exists ONLY in --mapping-dir
    assert (vault_dir / "rkn140_mapping.json").exists()
    assert not (out_dir / "rkn140_mapping.json").exists()


def test_synthetic_inn_passes_fns_checksum() -> None:
    anon = mod.DeterministicAnonymizer(salt="inn-salt", salt_source="provided")
    synth10 = anon.anonymize_inn("7707083893")
    synth12 = anon.anonymize_inn("771234567859")
    assert len(synth10) == 10 and synth10 != "7707083893"
    assert len(synth12) == 12 and synth12 != "771234567859"
    assert mod.is_valid_inn(synth10)
    assert mod.is_valid_inn(synth12)
    # Deterministic on repeat
    assert anon.anonymize_inn("7707083893") == synth10
    assert anon.anonymize_inn("771234567859") == synth12


def test_synthetic_snils_passes_sfr_mod101_checksum() -> None:
    anon = mod.DeterministicAnonymizer(salt="snils-salt", salt_source="provided")
    synth = anon.anonymize_snils("112-233-445 95")
    assert synth != "112-233-445 95"
    assert len(synth) == 14  # XXX-XXX-XXX YY
    assert synth[3] == "-" and synth[7] == "-" and synth[11] == " "
    assert mod.is_valid_snils(synth)
    # Unformatted input maps to same synthetic SNILS
    assert anon.anonymize_snils("11223344595") == synth


def test_synthetic_mir_card_passes_luhn_checksum() -> None:
    anon = mod.DeterministicAnonymizer(salt="card-salt", salt_source="provided")
    synth = anon.anonymize_bank_card("2200700112345672")
    assert len(synth) == 16
    assert synth.startswith("2200")
    assert synth != "2200700112345672"
    assert mod.is_valid_luhn(synth)
    assert anon.anonymize_bank_card("2200 7001 1234 5672") == synth


def test_rkn140_mapping_dir_overlap_rejected_exit_1(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    csv_file = tmp_path / "in.csv"
    csv_file.write_text("inn\n7707083893\n", encoding="utf-8")

    # Case 1: mapping_dir == out_dir
    same_dir = tmp_path / "same"
    assert mod.main(["--input", str(csv_file), "--out-dir", str(same_dir), "--mapping-dir", str(same_dir)]) == 1
    assert "140" in capsys.readouterr().err

    # Case 2: mapping_dir inside out_dir
    out_dir = tmp_path / "out_parent"
    nested_map = out_dir / "vault"
    assert mod.main(["--input", str(csv_file), "--out-dir", str(out_dir), "--mapping-dir", str(nested_map)]) == 1
    assert "140" in capsys.readouterr().err

    # Case 3: out_dir inside mapping_dir
    map_parent = tmp_path / "map_parent"
    nested_out = map_parent / "output"
    assert mod.main(["--input", str(csv_file), "--out-dir", str(nested_out), "--mapping-dir", str(map_parent)]) == 1
    assert "140" in capsys.readouterr().err


def test_sql_single_file_explicitly_rejected_exit_1(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sql_file = tmp_path / "dump.sql"
    sql_file.write_text("INSERT INTO clients VALUES ('7707083893');\n", encoding="utf-8")

    rc = mod.main([
        "--input", str(sql_file),
        "--out-dir", str(tmp_path / "out"),
        "--mapping-dir", str(tmp_path / "vault"),
    ])
    assert rc == 1
    err = capsys.readouterr().err
    assert ".sql" in err


def test_directory_scan_skips_sql_emits_anon004_and_strict_exits_2(tmp_path: Path) -> None:
    src = tmp_path / "mixed"
    src.mkdir()
    (src / "clients.csv").write_text("inn,email\n7707083893,test@corp.ru\n", encoding="utf-8")
    (src / "backup.sql").write_text("SELECT 1;\n", encoding="utf-8")

    out_dir = tmp_path / "out"
    vault_dir = tmp_path / "vault"

    rc = mod.main([
        "--input", str(src),
        "--out-dir", str(out_dir),
        "--mapping-dir", str(vault_dir),
        "--strict",
    ])
    assert rc == 2
    audit = json.loads((out_dir / "anonymize_152fz_audit.json").read_text(encoding="utf-8"))
    anon004 = [f for f in audit["findings"] if f["rule_id"] == "ANON004"]
    assert len(anon004) == 1
    assert anon004[0]["severity"] == "high"
    assert "backup.sql" in anon004[0]["file"]


def test_stdlib_xlsx_reader_and_anonymization(tmp_path: Path) -> None:
    xlsx_path = _make_minimal_xlsx(
        tmp_path / "export.xlsx",
        [
            ["fio", "inn", "snils", "empty_col", "phone", "birth_date"],
            ["Иванов Петр Сергеевич", "771234567859", "112-233-445 95", "", "+79161112233", "14.07.1985"],
        ],
    )
    out_dir = tmp_path / "out"
    vault_dir = tmp_path / "vault"

    rc = mod.main([
        "--input", str(xlsx_path),
        "--out-dir", str(out_dir),
        "--mapping-dir", str(vault_dir),
        "--salt", "xlsx-salt",
    ])
    assert rc == 0

    out_csv = out_dir / "export.csv"
    assert out_csv.exists()
    with out_csv.open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 1
    assert rows[0]["fio"] != "Иванов Петр Сергеевич"
    assert mod.is_valid_inn(rows[0]["inn"])
    assert mod.is_valid_snils(rows[0]["snils"])
    assert rows[0]["empty_col"] == ""
    assert rows[0]["birth_date"] == "1985-01-01"
    assert rows[0]["phone"].startswith("+7900")


def test_jsonl_and_tsv_support(tmp_path: Path) -> None:
    src = tmp_path / "data"
    src.mkdir()
    (src / "events.jsonl").write_text(
        json.dumps({"inn": "7707083893", "email": "alice@test.ru"}, ensure_ascii=False) + "\n"
        + json.dumps({"inn": "771234567859", "email": "bob@test.ru"}, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    (src / "users.tsv").write_text(
        "inn\temail\n7707083893\talice@test.ru\n",
        encoding="utf-8",
    )

    out_dir = tmp_path / "out"
    vault_dir = tmp_path / "vault"
    assert mod.main(["--input", str(src), "--out-dir", str(out_dir), "--mapping-dir", str(vault_dir)]) == 0

    jsonl_rows = [json.loads(ln) for ln in (out_dir / "events.jsonl").read_text(encoding="utf-8").splitlines() if ln]
    tsv_lines = (out_dir / "users.tsv").read_text(encoding="utf-8").splitlines()
    tsv_inn, tsv_email = tsv_lines[1].split("\t")
    assert jsonl_rows[0]["inn"] == tsv_inn
    assert jsonl_rows[0]["email"] == tsv_email
    assert mod.is_valid_inn(tsv_inn)


def test_cp1251_csv_support(tmp_path: Path) -> None:
    cp_csv = tmp_path / "legacy_1c.csv"
    content = "ФИО;ИНН;Телефон\nКузнецов Иван Петрович;771234567859;+79051234567\n"
    cp_csv.write_bytes(content.encode("cp1251"))

    out_dir = tmp_path / "out"
    vault_dir = tmp_path / "vault"
    assert mod.main(["--input", str(cp_csv), "--out-dir", str(out_dir), "--mapping-dir", str(vault_dir)]) == 0

    out_text = (out_dir / "legacy_1c.csv").read_text(encoding="utf-8-sig")
    assert "Кузнецов Иван Петрович" not in out_text
    assert "771234567859" not in out_text
    assert "+7900" in out_text


def test_csv_formula_injection_protection(tmp_path: Path) -> None:
    inj_csv = tmp_path / "formula.csv"
    inj_csv.write_text(
        'client_id,note,inn\n'
        '1,"=CMD|\'/C calc\'!A0",7707083893\n'
        '2,"@SUM(1+1)",771234567859\n'
        '3,"-2+3",781234567943\n',
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    vault_dir = tmp_path / "vault"
    assert mod.main(["--input", str(inj_csv), "--out-dir", str(out_dir), "--mapping-dir", str(vault_dir)]) == 0

    with (out_dir / "formula.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert rows[0]["note"].startswith("'=")
    assert rows[1]["note"].startswith("'@")
    assert rows[2]["note"].startswith("'-")


def test_quasi_identifier_risk_anon003_and_decimal_precision(tmp_path: Path) -> None:
    qi_csv = tmp_path / "staff.csv"
    qi_csv.write_text(
        "fio,birth_date,city,position\n"
        "Иванов Иван Иванович,1985-05-01,Москва,Директор\n"
        "Петров Петр Петрович,1990-06-15,Москва,Инженер\n"
        "Сидоров Сергей Сергеевич,1990-08-20,Москва,Инженер\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    vault_dir = tmp_path / "vault"
    assert mod.main(["--input", str(qi_csv), "--out-dir", str(out_dir), "--mapping-dir", str(vault_dir)]) == 0

    audit = json.loads((out_dir / "anonymize_152fz_audit.json").read_text(encoding="utf-8"))
    anon003 = [f for f in audit["findings"] if f["rule_id"] == "ANON003"]
    assert len(anon003) == 1
    # Row 1 is unique (1985-01-01, Москва, Директор); rows 2 & 3 share (1990-01-01, Москва, Инженер)
    assert anon003[0]["details"]["unique_k1_rows"] == 1
    assert anon003[0]["details"]["unique_k1_pct"] == "33.33"
    assert mod.pct_decimal(1, 3) == Decimal("33.33")


def test_auto_generated_salt_stored_only_in_mapping_dir(tmp_path: Path) -> None:
    csv_file = tmp_path / "c.csv"
    csv_file.write_text("inn\n7707083893\n", encoding="utf-8")
    out_dir = tmp_path / "out"
    vault_dir = tmp_path / "vault"

    assert mod.main(["--input", str(csv_file), "--out-dir", str(out_dir), "--mapping-dir", str(vault_dir)]) == 0
    vault = json.loads((vault_dir / "rkn140_mapping.json").read_text(encoding="utf-8"))
    assert vault["salt_source"] == "generated"
    assert len(vault["salt"]) == 64

    # Salt must never appear in --out-dir
    for p in out_dir.rglob("*"):
        if p.is_file():
            assert vault["salt"] not in p.read_text(encoding="utf-8")


def test_sample_vault_not_committed() -> None:
    assert not (SKILL_DIR / "examples" / "sample_vault").exists()


def test_50_unique_surnames_no_infinite_loop() -> None:
    anon = mod.DeterministicAnonymizer(salt="pool-saturation-salt", salt_source="provided")
    surnames = [f"Тестфамилия{i}" for i in range(50)]
    results_fio = [anon.anonymize_fio(s) for s in surnames]
    assert len(set(results_fio)) == 50
    for orig, synth in zip(surnames, results_fio):
        assert synth != orig

    results_last = [anon.anonymize_name_part(s, "last_name") for s in surnames]
    assert len(set(results_last)) == 50


def test_csv_preserves_valid_phones_and_negative_numbers() -> None:
    assert mod.sanitize_csv_cell("+79001234567") == "+79001234567"
    assert mod.sanitize_csv_cell("-42") == "-42"
    assert mod.sanitize_csv_cell("-123.45") == "-123.45"
    assert mod.sanitize_csv_cell("-123,45") == "-123,45"
    assert mod.sanitize_csv_cell("-2+3") == "'-2+3"
    assert mod.sanitize_csv_cell("=SUM(A1:A2)") == "'=SUM(A1:A2)"


def test_input_overlap_with_out_dir_or_mapping_dir_blocked(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "a.csv").write_text("inn\n7707083893\n", encoding="utf-8")

    # out_dir == input_dir
    assert mod.main(["--input", str(src_dir), "--out-dir", str(src_dir), "--mapping-dir", str(tmp_path / "v1")]) == 1
    # out_dir inside input_dir
    assert mod.main(["--input", str(src_dir), "--out-dir", str(src_dir / "out"), "--mapping-dir", str(tmp_path / "v2")]) == 1
    # mapping_dir inside input_dir
    assert mod.main(["--input", str(src_dir), "--out-dir", str(tmp_path / "o1"), "--mapping-dir", str(src_dir / "vault")]) == 1
    # out_dir == input file parent
    f_in = src_dir / "a.csv"
    assert mod.main(["--input", str(f_in), "--out-dir", str(src_dir), "--mapping-dir", str(tmp_path / "v3")]) == 1


def test_split_names_landline_initials_raw_snils_address(tmp_path: Path) -> None:
    csv_in = tmp_path / "extended.csv"
    csv_in.write_text(
        "first_name,last_name,patronymic,name,phone,address,note\n"
        'Иван,Иванов,Сергеевич,Петров П.С.,+7 (495) 123-45-67,"г. Москва, ул. Тверская, д. 12, кв. 34",'
        '"Звонил Сидоров Андрей (+7 (812) 987-65-43), СНИЛС 11223344595, адрес ул. Ленина, д. 5"\n',
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    vault_dir = tmp_path / "vault"
    assert mod.main(["--input", str(csv_in), "--out-dir", str(out_dir), "--mapping-dir", str(vault_dir)]) == 0

    out_text = (out_dir / "extended.csv").read_text(encoding="utf-8-sig")
    for raw in (
        "Иванов", "Петров П.С.", "Сидоров Андрей",
        "495", "812", "11223344595", "Тверская", "Ленина",
    ):
        assert raw not in out_text, f"Raw value {raw!r} leaked into output"
    assert "+7900" in out_text

    # Audit CSV must be UTF-8-sig and ;-delimited
    raw_audit_csv = (out_dir / "anonymize_152fz_audit.csv").read_bytes()
    assert raw_audit_csv.startswith(b"\xef\xbb\xbf")
    first_line = raw_audit_csv.decode("utf-8-sig").splitlines()[0]
    assert first_line == "rule_id;severity;file;message"


def test_xlsx_all_sheets_and_excel_date_serial(tmp_path: Path) -> None:
    xlsx_path = tmp_path / "multi.xlsx"
    wb_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets>'
        '<sheet name="Clients" sheetId="1" r:id="rId1"/>'
        '<sheet name="Contacts" sheetId="2" r:id="rId2"/>'
        '</sheets></workbook>'
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>'
        '</Relationships>'
    )
    sheet1_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
        '<row r="1"><c r="A1" t="inlineStr"><is><t>inn</t></is></c><c r="B1" t="inlineStr"><is><t>birth_date</t></is></c></row>'
        '<row r="2"><c r="A2" t="inlineStr"><is><t>7707083893</t></is></c><c r="B2"><v>31242</v></c></row>'
        '</sheetData></worksheet>'
    )
    sheet2_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
        '<row r="1"><c r="A1" t="inlineStr"><is><t>email</t></is></c></row>'
        '<row r="2"><c r="A2" t="inlineStr"><is><t>second.sheet@corp.ru</t></is></c></row>'
        '</sheetData></worksheet>'
    )
    with zipfile.ZipFile(xlsx_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", wb_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet1_xml)
        zf.writestr("xl/worksheets/sheet2.xml", sheet2_xml)

    out_dir = tmp_path / "out"
    vault_dir = tmp_path / "vault"
    assert mod.main(["--input", str(xlsx_path), "--out-dir", str(out_dir), "--mapping-dir", str(vault_dir)]) == 0

    s1_csv = out_dir / "multi__Clients.csv"
    s2_csv = out_dir / "multi__Contacts.csv"
    assert s1_csv.exists()
    assert s2_csv.exists()
    with s1_csv.open("r", encoding="utf-8-sig", newline="") as fh:
        s1_rows = list(csv.DictReader(fh))
    assert s1_rows[0]["birth_date"] == "1985-01-01"
    assert "second.sheet@corp.ru" not in s2_csv.read_text(encoding="utf-8-sig")


def test_anon002_independent_post_scan_catches_missed_pii(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    leaked_file = out_dir / "leaked.csv"
    leaked_file.write_text("col\nmissed.user@realbank.ru\n112-233-445 95\n", encoding="utf-8")
    # Empty anonymizer with NO original_secrets registered
    anon = mod.DeterministicAnonymizer(salt="empty-salt", salt_source="provided")
    findings = mod.verify_zero_leaks(out_dir, [leaked_file], anon)
    assert len(findings) == 1
    assert findings[0].rule_id == "ANON002"
    assert findings[0].details["independent_scan_matches"] >= 2


def test_gitverse_manifest_rendering() -> None:
    if publish_gitverse is None:
        pytest.skip("publishing/ not present in standalone public export")
    rendered = publish_gitverse.render_manifests(
        PUBLISHING_DIR / "ru-csv-152fz-anonymizer",
        "Nvd147",
        skill_slug="ru-csv-152fz-anonymizer",
    )
    assert set(rendered.keys()) == {"ru", "en"}
    for loc in ("ru", "en"):
        data = rendered[loc]
        assert data["name"] == "ru-csv-152fz-anonymizer"
        assert data["category"] == "Development"
        assert data["author"] == "Nvd147"
        assert "Nvd147/agent-skills/ru-csv-152fz-anonymizer" == data["skill_link"]
        assert "<YOUR_GITVERSE_USERNAME>" not in json.dumps(data, ensure_ascii=False)


FORBIDDEN_OUTPUT_TOKENS = (
    "keng" + "147",
    "ru-office" + "-extensions",
    "03-step" + "-recorder",
    "b24-growth" + "-suite",
    "skills" + "-pilot",
    "C:" + "\\Users",
    "C:" + "\\\\Users",
    "\u2014",
)


def test_cli_help_exit_0_and_bad_args_exit_1(capsys: pytest.CaptureFixture[str]) -> None:
    assert mod.main(["--help"]) == 0
    assert mod.main([]) == 1
    assert mod.main(["--input", "x.csv"]) == 1
    capsys.readouterr()


def test_no_mapping_vault_anywhere_under_examples() -> None:
    examples = SKILL_DIR / "examples"
    assert not list(examples.rglob("rkn140_mapping*.json"))
    assert not any(p.is_dir() and "vault" in p.name.lower() for p in examples.rglob("*"))


def test_russian_split_name_columns_and_negative_numbers_end_to_end(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "staff.csv").write_text(
        "фамилия;имя;отчество;phone;balance\n"
        "Кузнецова;Мария;Ивановна;+79161234567;-1500.50\n",
        encoding="utf-8",
    )
    (src / "staff.json").write_text(
        json.dumps(
            [{"phone": "+79161234567", "balance": "-1500.50", "фамилия": "Кузнецова"}],
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    assert mod.main(["--input", str(src), "--out-dir", str(out_dir), "--mapping-dir", str(tmp_path / "v")]) == 0
    with (out_dir / "staff.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh, delimiter=";"))
    json_rows = json.loads((out_dir / "staff.json").read_text(encoding="utf-8"))
    row = rows[0]
    assert row["фамилия"] != "Кузнецова" and row["имя"] != "Мария" and row["отчество"] != "Ивановна"
    assert row["phone"].startswith("+7900") and not row["phone"].startswith("'")
    assert row["balance"] == "-1500.50"
    # CSV and JSON outputs join 1:1 on the synthetic phone and surname
    assert row["phone"] == json_rows[0]["phone"]
    assert row["фамилия"] == json_rows[0]["фамилия"]


def test_inline_two_word_fio_and_initials_are_replaced(tmp_path: Path) -> None:
    csv_in = tmp_path / "notes.csv"
    csv_in.write_text(
        "comment\n"
        '"Менеджер Смирнов Алексей принял заявку"\n'
        '"Подписал Смирнов А.В. вчера"\n',
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    assert mod.main(["--input", str(csv_in), "--out-dir", str(out_dir), "--mapping-dir", str(tmp_path / "v")]) == 0
    out_text = (out_dir / "notes.csv").read_text(encoding="utf-8-sig")
    assert "Смирнов Алексей" not in out_text
    assert "Смирнов А.В." not in out_text


def test_anon002_checksum_scan_catches_inn_and_card(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    leaked = out_dir / "leaked.csv"
    leaked.write_text("note\nИНН 7707083893 карта 2200700112345672\n", encoding="utf-8")
    clean = out_dir / "clean.csv"
    clean.write_text("note\nИНН 7707083890 код 1234567890123456\n", encoding="utf-8")
    anon = mod.DeterministicAnonymizer(salt="post-scan", salt_source="provided")
    findings = mod.verify_zero_leaks(out_dir, [leaked, clean], anon)
    assert [f.file for f in findings] == ["leaked.csv"]
    assert findings[0].details["independent_scan_matches"] >= 2
    assert findings[0].details["original_secret_matches"] == 0


def test_sample_output_hygiene_and_relative_paths() -> None:
    if not (Path(__file__).resolve().parents[1] / "examples" / "sample_output").is_dir():
        pytest.skip("examples/sample_output omitted in public export")
    sample_out = SKILL_DIR / "examples" / "sample_output"
    files = [p for p in sample_out.iterdir() if p.is_file()]
    assert files
    for path in files:
        text = path.read_text(encoding="utf-8-sig")
        for token in FORBIDDEN_OUTPUT_TOKENS:
            assert token not in text, f"{token!r} found in {path.name}"
    script_text = (SCRIPTS_DIR / "anonymize_152fz.py").read_text(encoding="utf-8")
    for token in FORBIDDEN_OUTPUT_TOKENS[:5]:
        assert token not in script_text


def test_fio_inline_does_not_cross_tsv_tabs_or_newlines(tmp_path: Path) -> None:
    tsv_path = tmp_path / "split_cols.tsv"
    tsv_path.write_text(
        "фамилия\tимя\tотчество\n"
        "Кузнецов\tАлексей\tПетрович\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    vault_dir = tmp_path / "vault"
    # Synthetic split columns separated by tabs must NOT trigger ANON002 in --strict mode
    rc = mod.main([
        "--input", str(tsv_path),
        "--out-dir", str(out_dir),
        "--mapping-dir", str(vault_dir),
        "--salt", "tsv-fio-salt",
        "--strict",
    ])
    assert rc == 0
    assert mod.RE_FIO_INLINE.search("Соколов\tАлексей\tАлександрович") is None
    assert mod.RE_FIO_INLINE.search("Соколов\nАлексей\nАлександрович") is None
    assert mod.RE_FIO_INLINE.search("Соколов Алексей Александрович") is not None


def test_post_scan_exempts_synthetic_fio_triples_and_catches_bare_inn12(tmp_path: Path) -> None:
    anon = mod.DeterministicAnonymizer(salt="synth-fio-salt", salt_source="provided")
    # Synthetic triple from pools (even if not in anon.mappings["fio"]) must be exempt
    assert mod._independent_pii_post_scan("Клиент Соколов Алексей Александрович оплатил заказ", anon) == 0
    assert mod._independent_pii_post_scan("Клиент Соколов-A1B2 Алексей Александрович оплатил заказ", anon) == 0
    # Real non-pool FIO must still be caught
    assert mod._independent_pii_post_scan("Клиент Кузнецов Василий Петрович оплатил заказ", anon) >= 1

    # Bare checksum-valid 12-digit INN must be caught; invalid 12-digit number must not
    assert mod._independent_pii_post_scan("id=771234567859", anon) == 1
    assert mod._independent_pii_post_scan("id=771234567850", anon) == 0
    # Synthetic 12-digit INN registered in anon.mappings["inn"] must not trigger
    synth_inn = anon.anonymize_inn("771234567859")
    assert mod._independent_pii_post_scan(f"id={synth_inn}", anon) == 0


def test_classify_column_short_3char_pii_stems_on_boundaries(tmp_path: Path) -> None:
    assert mod.classify_column("инн_клиента") == "inn"
    assert mod.classify_column("user_inn") == "inn"
    assert mod.classify_column("фио_клиента") == "fio"
    assert mod.classify_column("client_fio") == "fio"
    assert mod.classify_column("имя_клиента") == "first_name"
    assert mod.classify_column("user_dob") == "birthdate"
    assert mod.classify_column("тел_клиента") == "phone"
    assert mod.classify_column("client_tel") == "phone"
    # Must NOT match inside unrelated words
    assert mod.classify_column("dinner_type") is None
    assert mod.classify_column("hotel_rating") is None

    # End-to-end anonymization with 3-char stem columns in --strict mode
    csv_in = tmp_path / "short_cols.csv"
    csv_in.write_text(
        "инн_клиента,user_inn,фио_клиента,client_fio,имя_клиента,user_dob\n"
        "771234567859,781234567943,Кузнецов Иван Петрович,Смирнова Ольга Сергеевна,Дарья,1992-04-15\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    vault_dir = tmp_path / "vault"
    rc = mod.main([
        "--input", str(csv_in),
        "--out-dir", str(out_dir),
        "--mapping-dir", str(vault_dir),
        "--salt", "short-stems-salt",
        "--strict",
    ])
    assert rc == 0
    with (out_dir / "short_cols.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        row = list(csv.DictReader(fh))[0]
    assert row["инн_клиента"] != "771234567859" and mod.is_valid_inn(row["инн_клиента"])
    assert row["user_inn"] != "781234567943" and mod.is_valid_inn(row["user_inn"])
    assert row["фио_клиента"] != "Кузнецов Иван Петрович"
    assert row["client_fio"] != "Смирнова Ольга Сергеевна"
    assert row["имя_клиента"] != "Дарья"
    assert row["user_dob"] == "1992-01-01"


def test_cli_help_and_bad_flag_exit_codes() -> None:
    assert mod.main(["--help"]) == 0
    assert mod.main(["--nonexistent-bad-flag"]) == 1
