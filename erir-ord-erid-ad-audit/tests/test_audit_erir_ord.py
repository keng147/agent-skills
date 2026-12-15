from __future__ import annotations

import csv
from datetime import date
from decimal import Decimal
import json
from pathlib import Path
import sys
import zipfile

import pytest

SKILL_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = SKILL_ROOT.parents[1]
sys.path.insert(0, str(SKILL_ROOT / "scripts"))
sys.path.insert(0, str(REPO_ROOT / "publishing"))

import audit_erir_ord as mod
try:
    import publish_gitverse
except ImportError:
    publish_gitverse = None  # type: ignore[assignment]


def _write_csv(path: Path, headers: list[str], rows: list[list[str]], *, encoding: str = "utf-8", delimiter: str = ";") -> Path:
    lines = [delimiter.join(headers)]
    for r in rows:
        lines.append(delimiter.join(r))
    path.write_bytes(("\n".join(lines) + "\n").encode(encoding))
    return path


def _build_minimal_xlsx(path: Path, headers: list[str], rows: list[list[str]]) -> Path:
    """Create a valid minimal .xlsx workbook using Python stdlib zipfile only."""
    shared_strings: list[str] = []
    ss_index: dict[str, int] = {}

    def get_ss(val: str) -> int:
        if val not in ss_index:
            ss_index[val] = len(shared_strings)
            shared_strings.append(val)
        return ss_index[val]

    def col_letter(idx: int) -> str:
        res = ""
        n = idx + 1
        while n > 0:
            n, rem = divmod(n - 1, 26)
            res = chr(ord("A") + rem) + res
        return res

    def xml_escape(s: str) -> str:
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    all_rows = [headers] + rows
    sheet_rows_xml: list[str] = []
    for r_idx, row in enumerate(all_rows, start=1):
        cells_xml: list[str] = []
        for c_idx, val in enumerate(row):
            if val == "":
                continue
            ref = f"{col_letter(c_idx)}{r_idx}"
            if r_idx > 1 and val.replace(".", "", 1).isdigit() and not (len(val) in (10, 12) and val.isdigit()):
                cells_xml.append(f'<c r="{ref}"><v>{xml_escape(val)}</v></c>')
            else:
                s_idx = get_ss(val)
                cells_xml.append(f'<c r="{ref}" t="s"><v>{s_idx}</v></c>')
        sheet_rows_xml.append(f'<row r="{r_idx}">{"".join(cells_xml)}</row>')

    ss_items = "".join(f"<si><t>{xml_escape(s)}</t></si>" for s in shared_strings)
    shared_strings_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="{len(shared_strings)}" uniqueCount="{len(shared_strings)}">'
        f"{ss_items}</sst>"
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>'
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )
    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(sheet_rows_xml)}</sheetData></worksheet>'
    )

    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/sharedStrings.xml", shared_strings_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)
    return path


def test_erir001_missing_malformed_and_unregistered_erid(tmp_path: Path) -> None:
    creatives = _write_csv(
        tmp_path / "creatives.csv",
        ["record_type", "placement_id", "erid", "creative_name", "platform", "status", "display_month", "impressions", "cost", "stats_submitted"],
        [
            ["creative", "CR-1", "2VtzqwX9p3K1", "Реестровый креатив", "Яндекс", "active", "2026-03", "0", "0", "да"],
            ["placement", "PL-OK", "2VtzqwX9p3K1", "Валидный", "Яндекс", "active", "2026-03", "10000", "5000", "да"],
            ["placement", "PL-MISS", "", "Без токена", "Telegram", "active", "2026-03", "10000", "5000", "да"],
            ["placement", "PL-BAD", "test", "Заглушка", "VK", "active", "2026-03", "10000", "5000", "да"],
            ["placement", "PL-UNREG", "LjN8K4m2P9Qx", "Нет в реестре", "Дзен", "active", "2026-03", "10000", "5000", "да"],
            ["placement", "PL-ARCH", "", "Архивный", "Дзен", "archived", "2026-03", "0", "0", "да"],
        ],
    )
    ord_acts = _write_csv(
        tmp_path / "ord_acts.csv",
        ["act_number", "act_date", "display_month", "submitted_date", "role", "contractor_name", "contractor_inn", "act_amount", "vat_rate", "deallocated_amounts"],
        [["АКТ-1", "2026-03-31", "2026-03", "2026-04-20", "Издатель", "ООО Яндекс", "7736207543", "12000.00", "20", "12000.00"]],
    )
    report = mod.audit_erir_ord(creatives, ord_acts, as_of=date(2026, 5, 5))
    erir001 = [f for f in report["findings"] if f["rule_id"] == "ERIR001"]
    assert len(erir001) == 3
    assert {f["entity_id"] for f in erir001} == {"PL-MISS", "PL-BAD", "PL-UNREG"}
    assert report["summary"]["koap_art14_3_fine_risk_min_rub"] == "600000.00"
    assert report["summary"]["koap_art14_3_fine_risk_max_rub"] == "1500000.00"


def test_erir002_deallocation_and_1c_reconciliation(tmp_path: Path) -> None:
    creatives = _write_csv(
        tmp_path / "creatives.csv",
        ["placement_id", "erid", "status", "display_month", "impressions", "cost", "stats_submitted"],
        [["PL-1", "2VtzqwX9p3K1", "active", "2026-03", "50000", "10000", "да"]],
    )
    ord_acts = _write_csv(
        tmp_path / "ord_acts.csv",
        ["act_number", "act_date", "display_month", "submitted_date", "role", "contractor_name", "contractor_inn", "act_amount", "vat_rate", "deallocated_amounts"],
        [
            ["АКТ-1", "2026-03-31", "2026-03", "2026-04-15", "Издатель", "ООО Яндекс", "7736207543", "100000.00", "20", "60000.00|39999.99"],
            ["АКТ-2", "2026-03-31", "2026-03", "2026-04-15", "Издатель", "ООО ВК", "7743001840", "50000.00", "20", "49900.00"],
            ["АКТ-3", "2026-03-31", "2026-03", "2026-04-15", "Издатель", "ООО Озон", "7704217370", "30000.00", "20", "30000.00"],
        ],
    )
    acc_acts = _write_csv(
        tmp_path / "acc_acts.csv",
        ["act_number", "act_date", "contractor_inn", "contractor_name", "amount"],
        [
            ["АКТ-1", "2026-03-31", "7736207543", "ООО Яндекс", "100000.00"],
            ["АКТ-2", "2026-03-31", "7743001840", "ООО ВК", "55000.00"],
            ["АКТ-ONLY-1C", "2026-03-31", "7707083893", "ПАО Сбер", "25000.00"],
        ],
    )
    report = mod.audit_erir_ord(creatives, ord_acts, accounting_acts_path=acc_acts, as_of=date(2026, 5, 5))
    erir002 = [f for f in report["findings"] if f["rule_id"] == "ERIR002"]
    # АКТ-1 within 0.01 tolerance -> OK; АКТ-2 dealloc mismatch + 1C amount mismatch; АКТ-3 missing in 1C; АКТ-ONLY-1C missing in ORD
    assert len(erir002) == 4
    assert all(f["severity"] == "critical" for f in erir002)


def test_erir003_30_day_deadline_edge_case_and_eternal_creative(tmp_path: Path) -> None:
    # March 2026 ends 2026-03-31 -> +30 days = 2026-04-30 (exact deadline OK, 2026-05-01 late!)
    creatives = _write_csv(
        tmp_path / "creatives.csv",
        ["placement_id", "erid", "status", "display_month", "impressions", "cost", "stats_submitted", "stats_submitted_date"],
        [
            ["PL-ON-TIME", "2VtzqwX9p3K1", "active", "2026-03", "20000", "10000", "да", "2026-04-30"],
            ["PL-ETERNAL", "LjN8K4m2P9Qx", "active", "2026-03", "15000", "8000", "нет", ""],
        ],
    )
    ord_acts = _write_csv(
        tmp_path / "ord_acts.csv",
        ["act_number", "act_date", "display_month", "submitted_date", "role", "contractor_name", "contractor_inn", "act_amount", "vat_rate", "deallocated_amounts"],
        [
            ["АКТ-EXACT-30", "2026-03-31", "2026-03", "2026-04-30", "Издатель", "ООО Яндекс", "7736207543", "12000.00", "20", "12000.00"],
            ["АКТ-DAY-31", "2026-03-31", "2026-03", "2026-05-01", "Издатель", "ООО ВК", "7743001840", "12000.00", "20", "12000.00"],
        ],
    )
    report = mod.audit_erir_ord(creatives, ord_acts, as_of=date(2026, 5, 5))
    erir003 = [f for f in report["findings"] if f["rule_id"] == "ERIR003"]
    assert {f["entity_id"] for f in erir003} == {"PL-ETERNAL", "АКТ-DAY-31"}
    assert all(f["severity"] == "high" for f in erir003)


def test_erir004_agency_chain_duplicate_and_inn_checksum(tmp_path: Path) -> None:
    creatives = _write_csv(
        tmp_path / "creatives.csv",
        ["placement_id", "erid", "status", "display_month", "impressions", "cost", "stats_submitted"],
        [["PL-1", "2VtzqwX9p3K1", "active", "2026-03", "10000", "5000", "да"]],
    )
    ord_acts = _write_csv(
        tmp_path / "ord_acts.csv",
        ["act_number", "act_date", "display_month", "submitted_date", "role", "contractor_name", "contractor_inn", "initial_contract_number", "initial_advertiser_inn", "act_amount", "vat_rate", "deallocated_amounts", "agency_commission"],
        [
            ["АКТ-10", "2026-03-31", "2026-03", "2026-04-20", "Агент", "ООО Агент1", "7707083893", "", "", "120000.00", "20", "120000.00", "12000.00"],
            ["АКТ-10", "2026-03-31", "2026-03", "2026-04-20", "Агент", "ООО Агент1", "7707083893", "Д-1", "7704217370", "120000.00", "20", "120000.00", "12000.00"],
            ["АКТ-11", "2026-03-31", "2026-03", "2026-04-20", "Издатель", "ООО ОшибкаИНН", "7707083899", "", "", "10000.00", "0", "10000.00", "0.00"],
        ],
    )
    report = mod.audit_erir_ord(creatives, ord_acts, as_of=date(2026, 4, 25))
    erir004 = [f for f in report["findings"] if f["rule_id"] == "ERIR004"]
    assert len(erir004) == 3  # broken agency chain + duplicate act + invalid contractor INN


def test_fns_inn_checksum_10_and_12_digits() -> None:
    assert mod.validate_fns_inn("7707083893")[0] is True
    assert mod.validate_fns_inn("7736207543")[0] is True
    assert mod.validate_fns_inn("500100732259")[0] is True
    assert mod.validate_fns_inn("7707083894")[0] is False
    assert mod.validate_fns_inn("500100732258")[0] is False
    assert mod.validate_fns_inn("0000000000")[0] is False
    assert mod.validate_fns_inn("12345")[0] is False


def test_erir005_zero_impressions_and_unit_cost_anomalies(tmp_path: Path) -> None:
    creatives = _write_csv(
        tmp_path / "creatives.csv",
        ["placement_id", "erid", "status", "display_month", "impressions", "cost", "stats_submitted"],
        [
            ["PL-ZERO", "2VtzqwX9p3K1", "active", "2026-03", "0", "25000.00", "да"],
            ["PL-CPM-HIGH", "LjN8K4m2P9Qx", "active", "2026-03", "10", "10000.00", "да"],
            ["PL-NEG-COST", "Kra23xYz90Ab", "active", "2026-03", "5000", "-100.00", "да"],
            ["PL-NORMAL", "LatgC5aB29Mn", "active", "2026-03", "100000", "20000.00", "да"],
        ],
    )
    ord_acts = _write_csv(
        tmp_path / "ord_acts.csv",
        ["act_number", "act_date", "display_month", "submitted_date", "role", "contractor_name", "contractor_inn", "act_amount", "vat_rate", "deallocated_amounts"],
        [["АКТ-1", "2026-03-31", "2026-03", "2026-04-20", "Издатель", "ООО Яндекс", "7736207543", "55000.00", "0", "55000.00"]],
    )
    report = mod.audit_erir_ord(creatives, ord_acts, as_of=date(2026, 4, 25))
    erir005 = [f for f in report["findings"] if f["rule_id"] == "ERIR005"]
    assert {f["entity_id"] for f in erir005} == {"PL-ZERO", "PL-CPM-HIGH", "PL-NEG-COST"}
    assert all(f["severity"] == "medium" for f in erir005)


def test_decimal_3pct_levy_direct_vs_agency_and_overcharge_risk(tmp_path: Path) -> None:
    creatives = _write_csv(
        tmp_path / "creatives.csv",
        ["placement_id", "erid", "status", "display_month", "impressions", "cost", "stats_submitted"],
        [["PL-1", "2VtzqwX9p3K1", "active", "2026-03", "50000", "10000.00", "да"]],
    )
    ord_acts = _write_csv(
        tmp_path / "ord_acts.csv",
        ["act_number", "act_date", "display_month", "submitted_date", "role", "contractor_name", "contractor_inn", "initial_contract_number", "initial_advertiser_inn", "act_amount", "vat_rate", "deallocated_amounts", "agency_commission"],
        [
            # Direct 120000 gross / 20% VAT -> net 100000.00 -> 3% = 3000.00
            ["АКТ-DIR", "2026-03-31", "2026-03", "2026-04-15", "Рекламораспространитель", "ООО Яндекс", "7736207543", "", "", "120000.00", "20", "120000.00", "0.00"],
            # Valid agency 240000 gross / 20% VAT, commission 24000 gross -> net comm 20000.00 -> 3% = 600.00, overcharge = 0.00
            ["АКТ-AG-OK", "2026-03-31", "2026-03", "2026-04-15", "Агент", "ООО АгентОК", "7707083893", "ДОГ-1", "7704217370", "240000.00", "20", "100000.00|140000.00", "24000.00"],
            # Broken agency (no initial contract) 180000 gross / 20% VAT -> net 150000.00, comm 18000 gross -> net comm 15000.00
            # Expected 3% = 450.00; full 3% = 4500.00; overcharge risk = 4050.00
            ["АКТ-AG-BAD", "2026-04-30", "2026-04", "2026-05-15", "Посредник", "ООО АгентСбой", "7743001840", "", "", "180000.00", "20", "180000.00", "18000.00"],
        ],
    )
    report = mod.audit_erir_ord(creatives, ord_acts, as_of=date(2026, 5, 20))
    s = report["summary"]
    assert Decimal(s["total_act_net_rub"]) == Decimal("450000.00")
    assert Decimal(s["levy_3pct_expected_rub"]) == Decimal("4050.00")
    assert Decimal(s["levy_overcharge_risk_rub"]) == Decimal("4050.00")
    assert report["quarterly_levy_3pct"]["2026-Q1"]["levy_3pct_expected_rub"] == "3600.00"
    assert report["quarterly_levy_3pct"]["2026-Q2"]["levy_overcharge_risk_rub"] == "4050.00"


def test_stdlib_xlsx_reader_and_cp1251_csv(tmp_path: Path) -> None:
    xlsx_creatives = _build_minimal_xlsx(
        tmp_path / "creatives.xlsx",
        ["placement_id", "erid", "creative_name", "platform", "status", "display_month", "impressions", "cost", "stats_submitted"],
        [["PL-XLSX", "2VtzqwX9p3K1", "Баннер XLSX", "Яндекс Директ", "active", "2026-03", "50000", "25000.00", "да"]],
    )
    cp1251_acts = _write_csv(
        tmp_path / "ord_acts_cp1251.csv",
        ["номер_акта", "дата_акта", "месяц_показа", "дата_подачи", "роль", "контрагент", "инн_контрагента", "сумма_акта", "ставка_ндс", "разаллокации"],
        [["АКТ-CP1251", "31.03.2026", "2026-03", "20.04.2026", "Издатель", "ООО Яндекс", "7736207543", "60000,00", "20%", "60000,00"]],
        encoding="cp1251",
        delimiter=";",
    )
    report = mod.audit_erir_ord(xlsx_creatives, cp1251_acts, as_of=date(2026, 4, 25))
    assert report["meta"]["creatives_format"]["format"] == "xlsx"
    assert report["meta"]["ord_acts_format"]["encoding"] == "cp1251"
    assert report["summary"]["total_findings"] == 0
    assert report["summary"]["levy_3pct_expected_rub"] == "1500.00"


def test_cli_clean_pass_exit_0(tmp_path: Path) -> None:
    creatives = _write_csv(
        tmp_path / "creatives.csv",
        ["placement_id", "erid", "status", "display_month", "impressions", "cost", "stats_submitted"],
        [["PL-1", "2VtzqwX9p3K1", "active", "2026-03", "80000", "24000.00", "да"]],
    )
    ord_acts = _write_csv(
        tmp_path / "ord_acts.csv",
        ["act_number", "act_date", "display_month", "submitted_date", "role", "contractor_name", "contractor_inn", "act_amount", "vat_rate", "deallocated_amounts"],
        [["АКТ-OK", "2026-03-31", "2026-03", "2026-04-20", "Издатель", "ООО Яндекс", "7736207543", "24000.00", "20", "24000.00"]],
    )
    out_dir = tmp_path / "out"
    rc = mod.main([
        "--creatives", str(creatives),
        "--ord-acts", str(ord_acts),
        "--as-of", "2026-04-25",
        "--out-dir", str(out_dir),
        "--strict",
    ])
    assert rc == 0
    assert (out_dir / "erir_ord_audit.json").exists()
    assert (out_dir / "erir_ord_audit.md").exists()
    assert (out_dir / "erir_ord_audit.csv").exists()


def test_cli_strict_exit_2_on_critical_or_high(tmp_path: Path) -> None:
    out_dir = tmp_path / "strict_out"
    rc = mod.main([
        "--creatives", str(SKILL_ROOT / "examples" / "ord_creatives_placements.csv"),
        "--ord-acts", str(SKILL_ROOT / "examples" / "ord_acts.csv"),
        "--accounting-acts", str(SKILL_ROOT / "examples" / "accounting_1c_acts.csv"),
        "--as-of", "2026-05-05",
        "--out-dir", str(out_dir),
        "--strict",
    ])
    assert rc == 2


def test_cli_invalid_inputs_exit_1(tmp_path: Path) -> None:
    assert mod.main(["--creatives", str(tmp_path / "missing.csv"), "--ord-acts", str(tmp_path / "missing2.csv")]) == 1
    assert mod.main(["--creatives", str(SKILL_ROOT / "examples" / "ord_creatives_placements.csv"), "--ord-acts", str(SKILL_ROOT / "examples" / "ord_acts.csv"), "--as-of", "not-a-date"]) == 1
    assert mod.main(["--unknown-flag"]) == 1


def test_csv_formula_injection_protection(tmp_path: Path) -> None:
    creatives = _write_csv(
        tmp_path / "creatives.csv",
        ["placement_id", "erid", "creative_name", "platform", "status", "display_month", "impressions", "cost", "stats_submitted"],
        [
            ["=CMD|' /C calc'!A0", "", "+HYPERLINK(\"http://evil\")", "@SUM(1,1)", "active", "2026-03", "1000", "5000", "да"],
            ["-1+1", "", "-2+3", "VK", "active", "2026-03", "1000", "5000", "да"],
        ],
    )
    ord_acts = _write_csv(
        tmp_path / "ord_acts.csv",
        ["act_number", "act_date", "display_month", "submitted_date", "role", "contractor_name", "contractor_inn", "act_amount", "vat_rate", "deallocated_amounts"],
        [["@ACT1", "2026-03-31", "2026-03", "2026-04-20", "Издатель", "=1+1", "7707083899", "10000.00", "0", "10000.00"]],
    )
    out_dir = tmp_path / "csv_inj"
    rc = mod.main(["--creatives", str(creatives), "--ord-acts", str(ord_acts), "--as-of", "2026-04-25", "--out-dir", str(out_dir)])
    assert rc == 0

    with (out_dir / "erir_ord_audit.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.reader(fh, delimiter=";"))
    assert len(rows) > 1
    for row in rows[1:]:
        for cell in row:
            if cell:
                assert not cell.startswith(("=", "+", "@", "\t", "\r")), f"Unsafe CSV cell: {cell!r}"
                if cell.startswith("-"):
                    assert mod.PURE_NEGATIVE_NUMBER_RE.match(cell), f"Unsafe minus CSV cell: {cell!r}"


def test_gitverse_manifest_rendering() -> None:
    if publish_gitverse is None:
        pytest.skip("publishing/ not present in standalone public export")
    templates_dir = REPO_ROOT / "publishing" / "erir-ord-erid-ad-audit"
    rendered = publish_gitverse.render_manifests(
        templates_dir,
        "Nvd147",
        skill_slug="erir-ord-erid-ad-audit",
    )
    assert set(rendered.keys()) == {"ru", "en"}
    for locale in ("ru", "en"):
        data = rendered[locale]
        assert data["name"] == "erir-ord-erid-ad-audit"
        assert data["category"] == "Productivity"
        assert data["author"] == "Nvd147"
        assert "Nvd147/agent-skills/erir-ord-erid-ad-audit" == data["skill_link"]
        saved = json.loads((templates_dir / "rendered" / locale / "erir-ord-erid-ad-audit.json").read_text(encoding="utf-8"))
        assert saved == data


def test_multirow_ord_deallocation_and_pipe_initial_inns(tmp_path: Path) -> None:
    creatives = _write_csv(
        tmp_path / "creatives.csv",
        ["placement_id", "erid", "status", "display_month", "impressions", "cost", "stats_submitted"],
        [["PL-1", "2VtzqwX9p3K1", "active", "2026-03", "50000", "10000.00", "да"]],
    )
    ord_acts = _write_csv(
        tmp_path / "ord_acts.csv",
        ["act_number", "act_date", "display_month", "submitted_date", "role", "contractor_name", "contractor_inn", "initial_contract_number", "initial_advertiser_inn", "act_amount", "vat_rate", "deallocated_amounts", "agency_commission"],
        [
            # Multi-row deallocation export for АКТ-MULTI (60k + 40k = 100k)
            ["АКТ-MULTI", "2026-03-31", "2026-03", "2026-04-15", "Агент", "ООО Агент", "7707083893", "ДОГ-1", "7704217370", "100000.00", "20", "60000.00", "12000.00"],
            ["АКТ-MULTI", "2026-03-31", "2026-03", "2026-04-15", "Агент", "ООО Агент", "7707083893", "ДОГ-2", "7736207543", "100000.00", "20", "40000.00", "12000.00"],
            # Single-row pipe syntax with multiple pipe-separated initial INNs
            ["АКТ-PIPE", "2026-03-31", "2026-03", "2026-04-15", "Агент", "ООО Агент", "7707083893", "ДОГ-A|ДОГ-B", "7704217370|7736207543", "120000.00", "20", "70000.00|50000.00", "12000.00"],
        ],
    )
    report = mod.audit_erir_ord(creatives, ord_acts, as_of=date(2026, 4, 25))
    assert report["summary"]["total_findings"] == 0
    # Commission net for each act: 12000 / 1.2 = 10000 -> total comm net = 20000 -> 3% = 600.00
    assert report["summary"]["levy_3pct_expected_rub"] == "600.00"


def test_vat_rate_formats_and_commission_vat_stripping(tmp_path: Path) -> None:
    assert mod.parse_vat_rate("20/120") == Decimal("20")
    assert mod.parse_vat_rate("22/122") == Decimal("22")
    assert mod.parse_vat_rate("5/105") == Decimal("5")
    assert mod.parse_vat_rate("7/107") == Decimal("7")
    assert mod.parse_vat_rate("НДС 20%") == Decimal("20")
    assert mod.parse_vat_rate("без НДС") == Decimal("0")

    creatives = _write_csv(
        tmp_path / "creatives.csv",
        ["placement_id", "erid", "status", "display_month", "impressions", "cost", "stats_submitted"],
        [["PL-1", "2VtzqwX9p3K1", "active", "2026-03", "50000", "10000.00", "да"]],
    )
    ord_acts = _write_csv(
        tmp_path / "ord_acts.csv",
        ["act_number", "act_date", "display_month", "submitted_date", "role", "contractor_name", "contractor_inn", "initial_contract_number", "initial_advertiser_inn", "act_amount", "vat_rate", "vat_amount", "deallocated_amounts", "agency_commission"],
        [
            # 22/122 -> net 100000.00 -> 3% = 3000.00
            ["АКТ-22", "2026-03-31", "2026-03", "2026-04-15", "Издатель", "ООО Я", "7736207543", "", "", "122000.00", "22/122", "", "122000.00", "0.00"],
            # 5/105 -> net 100000.00, comm gross 10500 -> comm net 10000.00 -> 3% = 300.00
            ["АКТ-5", "2026-03-31", "2026-03", "2026-04-15", "Агент", "ООО А", "7707083893", "Д-1", "7704217370", "105000.00", "5/105", "", "105000.00", "10500.00"],
            # Explicit vat_amount only (no vat_rate): 120000 gross, 20000 vat -> comm gross 12000 -> comm net 10000.00 -> 3% = 300.00
            ["АКТ-EXP", "2026-03-31", "2026-03", "2026-04-15", "Агент", "ООО Б", "7743001840", "Д-2", "7704217370", "120000.00", "", "20000.00", "120000.00", "12000.00"],
        ],
    )
    report = mod.audit_erir_ord(creatives, ord_acts, as_of=date(2026, 4, 25))
    assert report["summary"]["total_findings"] == 0
    assert report["summary"]["levy_3pct_expected_rub"] == "3600.00"


def test_advertiser_exempt_and_quarterly_rounded_levy(tmp_path: Path) -> None:
    creatives = _write_csv(
        tmp_path / "creatives.csv",
        ["placement_id", "erid", "status", "display_month", "impressions", "cost", "stats_submitted"],
        [["PL-1", "2VtzqwX9p3K1", "active", "2026-03", "50000", "10000.00", "да"]],
    )
    ord_acts = _write_csv(
        tmp_path / "ord_acts.csv",
        ["act_number", "act_date", "display_month", "submitted_date", "role", "contractor_name", "contractor_inn", "act_amount", "vat_rate", "deallocated_amounts"],
        [
            # Pure advertiser -> exempt from 3% levy!
            ["АКТ-ADV", "2026-03-31", "2026-03", "2026-04-15", "Рекламодатель", "ООО Бренд", "7704217370", "500000.00", "0", "500000.00"],
            # Three acts of 100.10 net each: per-act rounded sum = 9.00, quarterly-rounded = q2(300.30 * 0.03) = 9.01!
            ["АКТ-R1", "2026-03-31", "2026-03", "2026-04-15", "Издатель", "ООО Я", "7736207543", "100.10", "0", "100.10"],
            ["АКТ-R2", "2026-03-31", "2026-03", "2026-04-15", "Издатель", "ООО Я", "7736207543", "100.10", "0", "100.10"],
            ["АКТ-R3", "2026-03-31", "2026-03", "2026-04-15", "Издатель", "ООО Я", "7736207543", "100.10", "0", "100.10"],
        ],
    )
    report = mod.audit_erir_ord(creatives, ord_acts, as_of=date(2026, 4, 25))
    assert report["summary"]["levy_3pct_expected_rub"] == "9.01"
    assert report["quarterly_levy_3pct"]["2026-Q1"]["levy_3pct_expected_rub"] == "9.01"


def test_1c_vs_ord_never_matches_different_inns_and_inactive_statuses_and_weekend_deadline(tmp_path: Path) -> None:
    # Art. 193 GK RF: April 2026 -> 2026-04-30 + 30d = 2026-05-30 (Sat) -> shifts to Monday 2026-06-01
    assert mod.ord_submission_deadline(2026, 4) == date(2026, 6, 1)

    creatives = _write_csv(
        tmp_path / "creatives.csv",
        ["placement_id", "erid", "status", "display_month", "impressions", "cost", "stats_submitted"],
        [
            ["PL-DRAFT", "", "черновик", "2026-04", "0", "0", "нет"],
            ["PL-MOD", "", "модерация", "2026-04", "0", "0", "нет"],
            ["PL-REJ", "", "отклонён", "2026-04", "0", "0", "нет"],
        ],
    )
    ord_acts = _write_csv(
        tmp_path / "ord_acts.csv",
        ["act_number", "act_date", "display_month", "submitted_date", "role", "contractor_name", "contractor_inn", "act_amount", "vat_rate", "deallocated_amounts"],
        # Submitted on 2026-06-01 (Monday after Sat 2026-05-30) -> ON TIME under Art. 193 GK RF!
        [["АКТ-1", "2026-04-30", "2026-04", "2026-06-01", "Издатель", "ООО Яндекс", "7736207543", "50000.00", "0", "50000.00"]],
    )
    acc_acts = _write_csv(
        tmp_path / "acc_acts.csv",
        ["act_number", "act_date", "contractor_inn", "contractor_name", "amount"],
        # Same act_number 'АКТ-1', DIFFERENT contractor_inn -> MUST NOT match!
        [["АКТ-1", "2026-04-30", "7707083893", "ПАО Сбер", "50000.00"]],
    )
    report = mod.audit_erir_ord(creatives, ord_acts, accounting_acts_path=acc_acts, as_of=date(2026, 6, 5))
    assert report["summary"]["counts_by_rule"]["ERIR001"] == 0
    assert report["summary"]["counts_by_rule"]["ERIR003"] == 0
    # Both sides unmatched -> 2 ERIR002 findings
    assert report["summary"]["counts_by_rule"]["ERIR002"] == 2


def test_non_live_status_variants_and_advertiser_role_variants(tmp_path: Path) -> None:
    for status in ("черновик", "Черновик креатива", "модерация", "На модерации ОРД", "отклонен", "Отклонён ОРД", "draft", "Rejected"):
        assert mod.is_live_status(status) is False, status
    for status in ("", "active", "активен", "Размещён", "в работе"):
        assert mod.is_live_status(status) is True, status

    creatives = _write_csv(
        tmp_path / "creatives.csv",
        ["placement_id", "erid", "status", "display_month", "impressions", "cost", "stats_submitted"],
        [
            ["PL-DRAFT2", "", "Черновик креатива", "2026-03", "0", "0", "нет"],
            ["PL-MOD2", "", "На модерации ОРД", "2026-03", "0", "0", "нет"],
            ["PL-LIVE", "", "активен", "2026-03", "1000", "100.00", "да"],
        ],
    )
    ord_acts = _write_csv(
        tmp_path / "ord_acts.csv",
        ["act_number", "act_date", "display_month", "submitted_date", "role", "contractor_name", "contractor_inn", "act_amount", "vat_rate", "deallocated_amounts"],
        [
            ["АКТ-ADV2", "2026-03-31", "2026-03", "2026-04-15", "Рекламодатель (прямой договор)", "ООО Бренд", "7704217370", "120000.00", "20/120", "120000.00"],
            ["АКТ-PUB", "2026-03-31", "2026-03", "2026-04-15", "Издатель", "ООО Я", "7736207543", "120000.00", "НДС 20%", "120000.00"],
        ],
    )
    report = mod.audit_erir_ord(creatives, ord_acts, as_of=date(2026, 4, 25))
    # Only the truly live placement without erid is flagged
    erir001 = [f for f in report["findings"] if f["rule_id"] == "ERIR001"]
    assert [f["entity_id"] for f in erir001] == ["PL-LIVE"]
    # Advertiser exempt; publisher net 100000.00 -> 3000.00
    assert report["summary"]["levy_3pct_expected_rub"] == "3000.00"
    adv = [d for d in report["act_levy_details"] if d["act_number"] == "АКТ-ADV2"][0]
    assert adv["is_advertiser_exempt"] is True


def test_deadline_sunday_shift_and_weekday_unchanged() -> None:
    # 2026-01-31 + 30d = 2026-03-02 (Mon): unchanged
    assert mod.ord_submission_deadline(2026, 1) == date(2026, 3, 2)
    # 2026-02-28 + 30d = 2026-03-30 (Mon): unchanged
    assert mod.ord_submission_deadline(2026, 2) == date(2026, 3, 30)
    # 2025-07-31 + 30d = 2025-08-30 (Sat) -> 2025-09-01 (Mon)
    assert mod.ord_submission_deadline(2025, 7) == date(2025, 9, 1)
    # 2025-10-31 + 30d = 2025-11-30 (Sun) -> 2025-12-01 (Mon)
    assert mod.ord_submission_deadline(2025, 10) == date(2025, 12, 1)


def test_1c_matches_same_number_when_one_side_inn_empty(tmp_path: Path) -> None:
    creatives = _write_csv(
        tmp_path / "creatives.csv",
        ["placement_id", "erid", "status", "display_month", "impressions", "cost", "stats_submitted"],
        [["PL-1", "2VtzqwX9p3K1", "active", "2026-03", "50000", "10000.00", "да"]],
    )
    ord_acts = _write_csv(
        tmp_path / "ord_acts.csv",
        ["act_number", "act_date", "display_month", "submitted_date", "role", "contractor_name", "contractor_inn", "act_amount", "vat_rate", "deallocated_amounts"],
        [["Акт № 77", "2026-03-31", "2026-03", "2026-04-15", "Издатель", "ООО Я", "7736207543", "50000.00", "0", "50000.00"]],
    )
    acc_acts = _write_csv(
        tmp_path / "acc_acts.csv",
        ["act_number", "act_date", "contractor_inn", "contractor_name", "amount"],
        [["77", "2026-03-31", "", "ООО Я", "50000.00"]],
    )
    report = mod.audit_erir_ord(creatives, ord_acts, accounting_acts_path=acc_acts, as_of=date(2026, 4, 25))
    assert report["summary"]["counts_by_rule"]["ERIR002"] == 0


def test_cli_help_exit_0_and_unknown_flag_exit_1(tmp_path: Path) -> None:
    assert mod.main(["--help"]) == 0
    assert mod.main(["--bogus"]) == 1
    bad_xlsx = tmp_path / "broken.xlsx"
    bad_xlsx.write_bytes(b"not a zip")
    rc = mod.main(["--creatives", str(bad_xlsx), "--ord-acts", str(bad_xlsx), "--out-dir", str(tmp_path / "o")])
    assert rc == 1


def test_csv_negative_numbers_kept_and_formulas_escaped() -> None:
    assert mod.sanitize_csv_cell("-100.00") == "-100.00"
    assert mod.sanitize_csv_cell("-5") == "-5"
    assert mod.sanitize_csv_cell("-1+1") == "'-1+1"
    assert mod.sanitize_csv_cell("=HYPERLINK(1)") == "'=HYPERLINK(1)"


def test_multirow_per_slice_missing_initial_contract_triggers_erir004_and_overcharge(tmp_path: Path) -> None:
    creatives = _write_csv(
        tmp_path / "creatives.csv",
        ["placement_id", "erid", "status", "display_month", "impressions", "cost", "stats_submitted"],
        [["PL-1", "2VtzqwX9p3K1", "active", "2026-03", "50000", "10000.00", "да"]],
    )
    ord_acts = _write_csv(
        tmp_path / "ord_acts.csv",
        ["act_number", "act_date", "display_month", "submitted_date", "role", "contractor_name", "contractor_inn", "initial_contract_number", "initial_advertiser_inn", "act_amount", "vat_rate", "deallocated_amounts", "agency_commission"],
        [
            # Row 1 has initial contract + INN; Row 2 is MISSING both -> MUST trigger ERIR004 + overcharge!
            ["АКТ-SLICE", "2026-03-31", "2026-03", "2026-04-15", "Агент", "ООО Агент", "7707083893", "ДОГ-1", "7704217370", "120000.00", "20", "70000.00", "12000.00"],
            ["АКТ-SLICE", "2026-03-31", "2026-03", "2026-04-15", "Агент", "ООО Агент", "7707083893", "", "", "120000.00", "20", "50000.00", "12000.00"],
        ],
    )
    report = mod.audit_erir_ord(creatives, ord_acts, as_of=date(2026, 4, 25))
    erir004 = [f for f in report["findings"] if f["rule_id"] == "ERIR004"]
    assert len(erir004) == 1
    # Net act = 100000, net comm = 10000 -> overcharge = (100000 - 10000) * 3% = 2700.00
    assert report["summary"]["levy_overcharge_risk_rub"] == "2700.00"


def test_multirow_dealloc_exceeds_act_inconsistent_act_amount_and_small_slice_commission(tmp_path: Path) -> None:
    creatives = _write_csv(
        tmp_path / "creatives.csv",
        ["placement_id", "erid", "status", "display_month", "impressions", "cost", "stats_submitted"],
        [["PL-1", "2VtzqwX9p3K1", "active", "2026-03", "50000", "10000.00", "да"]],
    )
    ord_acts = _write_csv(
        tmp_path / "ord_acts.csv",
        ["act_number", "act_date", "display_month", "submitted_date", "role", "contractor_name", "contractor_inn", "initial_contract_number", "initial_advertiser_inn", "act_amount", "vat_rate", "deallocated_amounts", "agency_commission"],
        [
            # 1. Small slice (5000) < repeated act-level commission (12000), but 12000 <= total act (120000) -> NO false ERIR004!
            ["АКТ-COMM-OK", "2026-03-31", "2026-03", "2026-04-15", "Агент", "ООО Агент", "7707083893", "ДОГ-1", "7704217370", "120000.00", "20", "115000.00", "12000.00"],
            ["АКТ-COMM-OK", "2026-03-31", "2026-03", "2026-04-15", "Агент", "ООО Агент", "7707083893", "ДОГ-2", "7736207543", "120000.00", "20", "5000.00", "12000.00"],
            # 2. sum(dealloc) = 130000 > act_amount = 100000 -> ERIR002!
            ["АКТ-OVER", "2026-03-31", "2026-03", "2026-04-15", "Агент", "ООО Агент", "7707083893", "ДОГ-3", "7704217370", "100000.00", "0", "70000.00", "10000.00"],
            ["АКТ-OVER", "2026-03-31", "2026-03", "2026-04-15", "Агент", "ООО Агент", "7707083893", "ДОГ-4", "7736207543", "100000.00", "0", "60000.00", "10000.00"],
            # 3. Inconsistent act_amount across slices (100000 vs 80000) -> ERIR002!
            ["АКТ-INCON", "2026-03-31", "2026-03", "2026-04-15", "Агент", "ООО Агент", "7707083893", "ДОГ-5", "7704217370", "100000.00", "0", "60000.00", "10000.00"],
            ["АКТ-INCON", "2026-03-31", "2026-03", "2026-04-15", "Агент", "ООО Агент", "7707083893", "ДОГ-6", "7736207543", "80000.00", "0", "40000.00", "10000.00"],
        ],
    )
    report = mod.audit_erir_ord(creatives, ord_acts, as_of=date(2026, 4, 25))
    erir004 = [f for f in report["findings"] if f["rule_id"] == "ERIR004"]
    assert erir004 == []
    erir002_ids = {f["entity_id"] for f in report["findings"] if f["rule_id"] == "ERIR002"}
    assert "АКТ-COMM-OK" not in erir002_ids
    assert "АКТ-OVER" in erir002_ids
    assert "АКТ-INCON" in erir002_ids


def test_fractional_excel_date_vat_pct_advertiser_roles_and_xlsx_xruid_rph(tmp_path: Path) -> None:
    # Fractional Excel datetime serial (46132.604166 -> 2026-04-20)
    assert mod.parse_date("46132.604166") == date(2026, 4, 20)
    # Excel percentage-formatted fractional VAT cells
    assert mod.parse_vat_rate("0.2") == Decimal("20")
    assert mod.parse_vat_rate("0.22") == Decimal("22")
    assert mod.parse_vat_rate("0.05") == Decimal("5")
    assert mod.parse_vat_rate("0.07") == Decimal("7")

    # Advertiser role variants + Excel 365 xr:uid + <rPh> phonetic runs
    xlsx_acts = tmp_path / "acts_365.xlsx"
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
        'xmlns:xr="http://schemas.microsoft.com/office/spreadsheetml/2014/revision">'
        '<sheets><sheet name="Sheet1" sheetId="1" xr:uid="{DEAD-BEEF}" r:id="rId1"/></sheets></workbook>'
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )
    ss_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<si><t>act_number</t><rPh sb="0" eb="10"><t>NOISE</t></rPh></si>'
        "<si><t>act_date</t></si>"
        "<si><t>display_month</t></si>"
        "<si><t>submitted_date</t></si>"
        "<si><t>role</t></si>"
        "<si><t>contractor_name</t></si>"
        "<si><t>contractor_inn</t></si>"
        "<si><t>act_amount</t></si>"
        "<si><t>vat_rate</t></si>"
        "<si><t>deallocated_amounts</t></si>"
        "<si><t>АКТ-END</t></si>"
        "<si><t>2026-03</t></si>"
        "<si><t>конечный рекламодатель</t></si>"
        "<si><t>ООО Бренд 1</t></si>"
        "<si><t>7704217370</t></si>"
        "<si><t>АКТ-INIT</t></si>"
        "<si><t>изначальный рекламодатель</t></si>"
        "<si><t>ООО Бренд 2</t></si>"
        "<si><t>7736207543</t></si>"
        "</sst>"
    )
    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
        '<row r="1">'
        '<c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c>'
        '<c r="D1" t="s"><v>3</v></c><c r="E1" t="s"><v>4</v></c><c r="F1" t="s"><v>5</v></c>'
        '<c r="G1" t="s"><v>6</v></c><c r="H1" t="s"><v>7</v></c><c r="I1" t="s"><v>8</v></c>'
        '<c r="J1" t="s"><v>9</v></c>'
        "</row>"
        '<row r="2">'
        '<c r="A2" t="s"><v>10</v></c><c r="B2"><v>46112.5</v></c><c r="C2" t="s"><v>11</v></c>'
        '<c r="D2"><v>46132.604166</v></c><c r="E2" t="s"><v>12</v></c><c r="F2" t="s"><v>13</v></c>'
        '<c r="G2" t="s"><v>14</v></c><c r="H2"><v>120000</v></c><c r="I2"><v>0.2</v></c>'
        '<c r="J2"><v>120000</v></c>'
        "</row>"
        '<row r="3">'
        '<c r="A3" t="s"><v>15</v></c><c r="B3"><v>46112.5</v></c><c r="C3" t="s"><v>11</v></c>'
        '<c r="D3"><v>46132.604166</v></c><c r="E3" t="s"><v>16</v></c><c r="F3" t="s"><v>17</v></c>'
        '<c r="G3" t="s"><v>18</v></c><c r="H3"><v>122000</v></c><c r="I3"><v>0.22</v></c>'
        '<c r="J3"><v>122000</v></c>'
        "</row>"
        "</sheetData></worksheet>"
    )
    with zipfile.ZipFile(xlsx_acts, "w") as zf:
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)

    creatives = _write_csv(
        tmp_path / "creatives.csv",
        ["placement_id", "erid", "status", "display_month", "impressions", "cost", "stats_submitted"],
        [["PL-1", "2VtzqwX9p3K1", "active", "2026-03", "50000", "10000.00", "да"]],
    )
    report = mod.audit_erir_ord(creatives, xlsx_acts, as_of=date(2026, 4, 25))
    assert report["summary"]["total_findings"] == 0
    assert report["summary"]["levy_3pct_expected_rub"] == "0.00"
    assert all(d["is_advertiser_exempt"] is True for d in report["act_levy_details"])
    assert report["summary"]["total_act_net_rub"] == "200000.00"
