from __future__ import annotations

import csv
import json
import sys
import zipfile
from decimal import Decimal
from pathlib import Path
from xml.sax.saxutils import escape

import pytest

SKILL_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = SKILL_DIR.parents[1]
SCRIPTS_DIR = SKILL_DIR / "scripts"
PUBLISHING_DIR = REPO_ROOT / "publishing"

sys.path.insert(0, str(SCRIPTS_DIR))
sys.path.insert(0, str(PUBLISHING_DIR))

import audit_fuel_waybills as afw
try:
    import publish_gitverse
except ImportError:
    publish_gitverse = None  # type: ignore[assignment]


def _col_letter(idx: int) -> str:
    res = ""
    n = idx + 1
    while n > 0:
        n, rem = divmod(n - 1, 26)
        res = chr(ord("A") + rem) + res
    return res


def _write_minimal_xlsx(path: Path, rows: list[list[str]], use_shared_strings: bool = True) -> None:
    """Create a valid minimal .xlsx workbook using Python stdlib zipfile only."""
    shared: list[str] = []
    shared_index: dict[str, int] = {}

    def get_ss_idx(text: str) -> int:
        if text not in shared_index:
            shared_index[text] = len(shared)
            shared.append(text)
        return shared_index[text]

    sheet_rows_xml: list[str] = []
    for r_idx, row in enumerate(rows, start=1):
        cells_xml: list[str] = []
        for c_idx, val in enumerate(row):
            if val == "":
                continue
            ref = f"{_col_letter(c_idx)}{r_idx}"
            if use_shared_strings:
                s_idx = get_ss_idx(val)
                cells_xml.append(f'<c r="{ref}" t="s"><v>{s_idx}</v></c>')
            else:
                cells_xml.append(f'<c r="{ref}" t="inlineStr"><is><t>{escape(val)}</t></is></c>')
        sheet_rows_xml.append(f'<row r="{r_idx}">{"".join(cells_xml)}</row>')

    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(sheet_rows_xml)}</sheetData>'
        "</worksheet>"
    )
    ss_items = "".join(f"<si><t>{escape(s)}</t></si>" for s in shared)
    ss_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f"{ss_items}</sst>"
    )
    wb_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets>'
        "</workbook>"
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )
    content_types = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        "</Types>"
    )

    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("xl/workbook.xml", wb_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)
        if use_shared_strings:
            zf.writestr("xl/sharedStrings.xml", ss_xml)


def test_fuel001_tank_capacity_exceeded(tmp_path: Path) -> None:
    tx_file = tmp_path / "tx.csv"
    fleet_file = tmp_path / "fleet.csv"
    out_dir = tmp_path / "out"

    tx_file.write_text(
        "card_number,tx_datetime,fuel_type,liters,amount_rub\n"
        "70050001,2026-03-02 10:00,ДТ,95.50,6207.50\n",
        encoding="utf-8",
    )
    fleet_file.write_text(
        "card_number,vehicle_plate,tank_capacity_liters,expected_fuel_type\n"
        "70050001,А111АА77,80,ДТ\n",
        encoding="utf-8",
    )

    rc = afw.main(["--transactions", str(tx_file), "--fleet", str(fleet_file), "--out-dir", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "fuel_waybill_audit.json").read_text(encoding="utf-8"))
    f001 = [f for f in data["findings"] if f["rule_id"] == "FUEL001"]
    assert len(f001) == 1
    assert f001[0]["severity"] == "critical"
    assert f001[0]["excess_liters"] == "15.50"
    assert f001[0]["excess_rub"] == "1007.50"


def test_fuel002_wrong_fuel_grade_both_directions(tmp_path: Path) -> None:
    tx_file = tmp_path / "tx.csv"
    fleet_file = tmp_path / "fleet.csv"
    out_dir = tmp_path / "out"

    tx_file.write_text(
        "card_number;tx_datetime;fuel_type;liters;amount_rub\n"
        "C1;2026-03-02 10:00;АИ-95;40.00;2400.00\n"
        "C2;2026-03-02 11:00;ДТ Евро;30.00;1950.00\n",
        encoding="utf-8",
    )
    fleet_file.write_text(
        "card_number;vehicle_plate;tank_capacity_liters;expected_fuel_type\n"
        "C1;А001АА77;80;ДТ\n"
        "C2;А002АА77;60;АИ-92\n",
        encoding="utf-8",
    )

    rc = afw.main(["--transactions", str(tx_file), "--fleet", str(fleet_file), "--out-dir", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "fuel_waybill_audit.json").read_text(encoding="utf-8"))
    f002 = [f for f in data["findings"] if f["rule_id"] == "FUEL002"]
    assert len(f002) == 2
    assert all(f["severity"] == "critical" for f in f002)


def test_fuel003_no_active_waybill_and_off_duty(tmp_path: Path) -> None:
    tx_file = tmp_path / "tx.csv"
    fleet_file = tmp_path / "fleet.csv"
    out_dir = tmp_path / "out"

    tx_file.write_text(
        "card_number,tx_datetime,fuel_type,liters,amount_rub\n"
        "C1,2026-03-02 09:00,АИ-92,20.00,1100.00\n"
        "C1,2026-03-07 12:00,АИ-92,25.00,1375.00\n"
        "C1,2026-03-08 12:00,АИ-92,15.00,825.00\n",
        encoding="utf-8",
    )
    fleet_file.write_text(
        "card_number,vehicle_plate,tank_capacity_liters,expected_fuel_type,waybill_start,waybill_end,driver_status\n"
        "C1,В222ВВ77,55,АИ-92,2026-03-02,2026-03-05,на линии\n"
        "C1,В222ВВ77,55,АИ-92,2026-03-07,2026-03-07,выходной\n",
        encoding="utf-8",
    )

    rc = afw.main(["--transactions", str(tx_file), "--fleet", str(fleet_file), "--out-dir", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "fuel_waybill_audit.json").read_text(encoding="utf-8"))
    f003 = [f for f in data["findings"] if f["rule_id"] == "FUEL003"]
    assert len(f003) == 2
    dates = {f["details"]["tx_date"] for f in f003}
    assert dates == {"2026-03-07", "2026-03-08"}


def test_fuel003_mintrans_norm_decimal_precision(tmp_path: Path) -> None:
    tx_file = tmp_path / "tx.csv"
    fleet_file = tmp_path / "fleet.csv"
    out_dir = tmp_path / "out"

    # mileage = 333 km, norm = 11.35 l/100km
    # allowed = 333 / 100 * 11.35 * 1.10 = 41.57505 -> quantized 41.58
    # actual = 50.00 l -> excess exact = 8.42495 -> quantized 8.42
    # avg price = 3250.00 / 50.00 = 65.00 -> excess_rub = 8.42 * 65.00 = 547.30
    tx_file.write_text(
        "card_number,tx_datetime,fuel_type,liters,amount_rub\n"
        "C1,2026-03-02 10:00,ДТ,50.00,3250.00\n",
        encoding="utf-8",
    )
    fleet_file.write_text(
        "card_number,vehicle_plate,tank_capacity_liters,expected_fuel_type,waybill_date,mileage_km,norm_l_100km\n"
        "C1,Е333ЕЕ77,80,ДТ,2026-03-02,333,11.35\n",
        encoding="utf-8",
    )

    rc = afw.main(["--transactions", str(tx_file), "--fleet", str(fleet_file), "--out-dir", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "fuel_waybill_audit.json").read_text(encoding="utf-8"))
    f003 = [f for f in data["findings"] if f["rule_id"] == "FUEL003"]
    assert len(f003) == 1
    assert f003[0]["details"]["allowed_liters"] == "41.58"
    assert f003[0]["excess_liters"] == "8.42"
    assert f003[0]["excess_rub"] == "547.30"
    assert Decimal(f003[0]["excess_liters"]) == Decimal("8.42")


def test_fuel004_repeat_fueling_60_min_window(tmp_path: Path) -> None:
    tx_file = tmp_path / "tx.csv"
    out_dir = tmp_path / "out"

    tx_file.write_text(
        "card_number,tx_datetime,fuel_type,liters,amount_rub\n"
        "C1,2026-03-02 10:00,АИ-95,20.00,1200.00\n"
        "C1,2026-03-02 11:00,АИ-95,20.00,1200.00\n"  # exactly 60 min -> flagged
        "C1,2026-03-02 12:01,АИ-95,20.00,1200.00\n",  # 61 min -> clean
        encoding="utf-8",
    )

    rc = afw.main(["--transactions", str(tx_file), "--out-dir", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "fuel_waybill_audit.json").read_text(encoding="utf-8"))
    f004 = [f for f in data["findings"] if f["rule_id"] == "FUEL004"]
    assert len(f004) == 1
    assert f004[0]["severity"] == "high"
    assert f004[0]["details"]["delta_minutes"] == "60.00"


def test_fuel005_night_shift_exemption_vs_daytime(tmp_path: Path) -> None:
    tx_file = tmp_path / "tx.csv"
    fleet_file = tmp_path / "fleet.csv"
    out_dir = tmp_path / "out"

    tx_file.write_text(
        "card_number,tx_datetime,fuel_type,liters,amount_rub\n"
        "C-DAY,2026-03-02 02:30,АИ-92,30.00,1620.00\n"
        "C-NIGHT,2026-03-02 02:30,ДТ,100.00,6500.00\n"
        "C-DAY,2026-03-02 05:01,АИ-92,20.00,1080.00\n",
        encoding="utf-8",
    )
    fleet_file.write_text(
        "card_number,vehicle_plate,tank_capacity_liters,expected_fuel_type,night_shift\n"
        "C-DAY,К100КК77,60,АИ-92,нет\n"
        "C-NIGHT,М200ММ77,300,ДТ,да\n",
        encoding="utf-8",
    )

    rc = afw.main(["--transactions", str(tx_file), "--fleet", str(fleet_file), "--out-dir", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "fuel_waybill_audit.json").read_text(encoding="utf-8"))
    f005 = [f for f in data["findings"] if f["rule_id"] == "FUEL005"]
    assert len(f005) == 1
    assert f005[0]["card_number"] == "C-DAY"
    assert f005[0]["details"]["subrule"] == "night_fueling_daytime_vehicle"


def test_fuel005_orphan_unassigned_card(tmp_path: Path) -> None:
    tx_file = tmp_path / "tx.csv"
    fleet_file = tmp_path / "fleet.csv"
    out_dir = tmp_path / "out"

    tx_file.write_text(
        "card_number,tx_datetime,fuel_type,liters,amount_rub\n"
        "C-ORPHAN,2026-03-02 12:00,АИ-95,35.00,2100.00\n",
        encoding="utf-8",
    )
    fleet_file.write_text(
        "card_number,vehicle_plate,tank_capacity_liters,expected_fuel_type\n"
        "C-KNOWN,А123ВС77,60,АИ-95\n",
        encoding="utf-8",
    )

    rc = afw.main(["--transactions", str(tx_file), "--fleet", str(fleet_file), "--out-dir", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "fuel_waybill_audit.json").read_text(encoding="utf-8"))
    f005 = [f for f in data["findings"] if f["rule_id"] == "FUEL005"]
    assert len(f005) == 1
    assert f005[0]["details"]["subrule"] == "orphan_card"
    assert f005[0]["excess_rub"] == "2100.00"


def test_stdlib_xlsx_reader_shared_and_inline_strings(tmp_path: Path) -> None:
    tx_xlsx = tmp_path / "transactions.xlsx"
    fleet_xlsx = tmp_path / "fleet.xlsx"
    out_dir = tmp_path / "out"

    _write_minimal_xlsx(
        tx_xlsx,
        [
            ["Номер карты", "Дата и время", "Вид топлива", "Количество, л", "Сумма, руб"],
            ["7005 1111", "02.03.2026 10:15", "ДТ Евро", "85.00", "5525.00"],
        ],
        use_shared_strings=True,
    )
    _write_minimal_xlsx(
        fleet_xlsx,
        [
            ["Номер карты", "Госномер", "Объем бака, л", "Тип топлива ТС", "Дата ПЛ", "Пробег, км", "Норма л/100 км"],
            ["7005 1111", "Н555НН77", "70", "ДТ", "02.03.2026", "500", "16.0"],
        ],
        use_shared_strings=False,
    )

    rc = afw.main(["--transactions", str(tx_xlsx), "--fleet", str(fleet_xlsx), "--out-dir", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "fuel_waybill_audit.json").read_text(encoding="utf-8"))
    rules = {f["rule_id"] for f in data["findings"]}
    assert "FUEL001" in rules
    assert data["summary"]["matched_vehicles"] == 1


def test_cp1251_semicolon_csv_autodetect(tmp_path: Path) -> None:
    tx_file = tmp_path / "opti24_cp1251.csv"
    out_dir = tmp_path / "out"

    csv_text = (
        "Номер карты;Дата операции;Время операции;Номенклатура;Объём, л;Сумма, руб;Объем бака, л;Тип топлива ТС\n"
        "7005 7777;03.03.2026;14:00;АИ-95;65,00;3900,00;60;ДТ\n"
    )
    tx_file.write_bytes(csv_text.encode("cp1251"))

    rc = afw.main(["--transactions", str(tx_file), "--out-dir", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "fuel_waybill_audit.json").read_text(encoding="utf-8"))
    rules = {f["rule_id"] for f in data["findings"]}
    assert rules == {"FUEL001", "FUEL002"}


def test_clean_pass_strict_exit_0(tmp_path: Path) -> None:
    tx_file = tmp_path / "clean_tx.csv"
    fleet_file = tmp_path / "clean_fleet.csv"
    out_dir = tmp_path / "out"

    tx_file.write_text(
        "card_number,tx_datetime,fuel_type,liters,amount_rub\n"
        "C-OK,2026-03-02 10:00,ДТ,50.00,3250.00\n",
        encoding="utf-8",
    )
    fleet_file.write_text(
        "card_number,vehicle_plate,tank_capacity_liters,expected_fuel_type,waybill_date,mileage_km,norm_l_100km\n"
        "C-OK,О777ОО77,80,ДТ,2026-03-02,500,12.0\n",
        encoding="utf-8",
    )

    rc = afw.main(["--transactions", str(tx_file), "--fleet", str(fleet_file), "--out-dir", str(out_dir), "--strict"])
    assert rc == 0
    data = json.loads((out_dir / "fuel_waybill_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["findings_count"] == 0
    assert data["summary"]["strict_failed"] is False


def test_strict_mode_exit_2_on_critical_or_high(tmp_path: Path) -> None:
    tx_file = tmp_path / "high_tx.csv"
    out_dir = tmp_path / "out"

    tx_file.write_text(
        "card_number,tx_datetime,fuel_type,liters,amount_rub\n"
        "C1,2026-03-02 10:00,АИ-95,20.00,1200.00\n"
        "C1,2026-03-02 10:20,АИ-95,20.00,1200.00\n",
        encoding="utf-8",
    )

    rc_non_strict = afw.main(["--transactions", str(tx_file), "--out-dir", str(out_dir)])
    rc_strict = afw.main(["--transactions", str(tx_file), "--out-dir", str(out_dir), "--strict"])
    assert rc_non_strict == 0
    assert rc_strict == 2


def test_invalid_inputs_exit_1(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"

    # Missing file
    rc_missing = afw.main(["--transactions", str(tmp_path / "does_not_exist.csv"), "--out-dir", str(out_dir)])
    assert rc_missing == 1

    # Missing required columns
    bad_csv = tmp_path / "bad.csv"
    bad_csv.write_text("foo,bar\n1,2\n", encoding="utf-8")
    rc_bad_cols = afw.main(["--transactions", str(bad_csv), "--out-dir", str(out_dir)])
    assert rc_bad_cols == 1

    # Corrupted xlsx
    bad_xlsx = tmp_path / "corrupt.xlsx"
    bad_xlsx.write_bytes(b"not a zip archive")
    rc_bad_xlsx = afw.main(["--transactions", str(bad_xlsx), "--out-dir", str(out_dir)])
    assert rc_bad_xlsx == 1


def test_csv_formula_injection_protection(tmp_path: Path) -> None:
    tx_file = tmp_path / "inject_tx.csv"
    fleet_file = tmp_path / "inject_fleet.csv"
    out_dir = tmp_path / "out"

    tx_file.write_text(
        "card_number,tx_datetime,fuel_type,liters,amount_rub,driver\n"
        "=CMD|' /C calc'!A0,2026-03-02 02:00,АИ-95,90.00,5400.00,+SUM(1;2)\n",
        encoding="utf-8",
    )
    fleet_file.write_text(
        "card_number,vehicle_plate,driver,tank_capacity_liters,expected_fuel_type\n"
        "=CMD|' /C calc'!A0,@HYPERLINK(\"http://evil\"),-1+1,60,ДТ\n",
        encoding="utf-8",
    )

    rc = afw.main(["--transactions", str(tx_file), "--fleet", str(fleet_file), "--out-dir", str(out_dir)])
    assert rc == 0

    csv_path = out_dir / "fuel_waybill_audit.csv"
    with csv_path.open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh, delimiter=";"))
    assert len(rows) >= 2
    for row in rows:
        for val in row.values():
            if val:
                assert val[0] not in ("=", "+", "-", "@", "\t", "\r"), f"Unprotected CSV cell: {val!r}"
    assert rows[0]["card_number"].startswith("'=")
    assert rows[0]["vehicle_plate"].startswith("'@")
    assert rows[0]["driver"].startswith("'-")


def test_examples_cover_all_five_rules(tmp_path: Path) -> None:
    out_dir = tmp_path / "examples_out"
    rc = afw.main(
        [
            "--transactions",
            str(SKILL_DIR / "examples" / "fuel_transactions.csv"),
            "--fleet",
            str(SKILL_DIR / "examples" / "fleet_waybills.csv"),
            "--out-dir",
            str(out_dir),
            "--strict",
        ]
    )
    assert rc == 2
    data = json.loads((out_dir / "fuel_waybill_audit.json").read_text(encoding="utf-8"))
    for rule_id in ("FUEL001", "FUEL002", "FUEL003", "FUEL004", "FUEL005"):
        assert data["summary"]["by_rule"][rule_id] >= 1, f"Missing rule {rule_id} in examples"
    assert (out_dir / "fuel_waybill_audit.md").exists()
    assert (out_dir / "fuel_waybill_audit.csv").exists()


def test_publish_gitverse_render_manifests() -> None:
    if publish_gitverse is None:
        pytest.skip("publishing/ not present in standalone public export")
    templates_dir = REPO_ROOT / "publishing" / "ru-fuel-cards-waybill-audit"
    rendered = publish_gitverse.render_manifests(
        templates_dir,
        "Nvd147",
        skill_slug="ru-fuel-cards-waybill-audit",
    )
    assert set(rendered.keys()) == {"ru", "en"}
    for loc in ("ru", "en"):
        assert rendered[loc]["name"] == "ru-fuel-cards-waybill-audit"
        assert rendered[loc]["category"] == "Productivity"
        assert rendered[loc]["author"] == "Nvd147"
        assert "Nvd147/agent-skills/ru-fuel-cards-waybill-audit" == rendered[loc]["skill_link"]
        saved_path = templates_dir / "rendered" / loc / "ru-fuel-cards-waybill-audit.json"
        assert saved_path.exists()
        assert json.loads(saved_path.read_text(encoding="utf-8")) == rendered[loc]


def test_classify_fuel_family_gazpromneft_and_sparkling_water_and_octane_mismatch(tmp_path: Path) -> None:
    assert afw.classify_fuel_family("АИ-95 Газпромнефть") == "petrol"
    assert afw.classify_fuel_family("G-Drive 95 Газпромнефть") == "petrol"
    assert afw.classify_fuel_family("Вода газированная 0.5л") == "non_fuel"
    assert afw.classify_fuel_family("СУГ пропан") == "gas"
    assert afw.classify_fuel_family("Метан") == "gas"
    assert afw.classify_fuel_family("Газ ПБА") == "gas"

    tx_file = tmp_path / "tx_oct.csv"
    fleet_file = tmp_path / "fleet_oct.csv"
    out_dir = tmp_path / "out"
    tx_file.write_text(
        "card_number;tx_datetime;fuel_type;liters;amount_rub\n"
        "C1;2026-03-02 10:00;АИ-95 Газпромнефть;30.00;1800.00\n"
        "C2;2026-03-02 11:00;АИ-100;25.00;1875.00\n"
        "C1;2026-03-02 11:05;Вода газированная;1.50;120.00\n",
        encoding="utf-8",
    )
    fleet_file.write_text(
        "card_number;vehicle_plate;tank_capacity_liters;expected_fuel_type\n"
        "C1;А111АА77;60;АИ-95\n"
        "C2;В222ВВ77;60;АИ-92\n",
        encoding="utf-8",
    )
    rc = afw.main(["--transactions", str(tx_file), "--fleet", str(fleet_file), "--out-dir", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "fuel_waybill_audit.json").read_text(encoding="utf-8"))
    # C1 poured АИ-95 Газпромнефть into АИ-95 vehicle -> clean! Non-fuel excluded from total_liters (30 + 25 = 55)
    assert data["summary"]["total_liters"] == "55.00"
    f002 = [f for f in data["findings"] if f["rule_id"] == "FUEL002"]
    assert len(f002) == 1
    assert f002[0]["card_number"] == "C2"
    assert f002[0]["details"]["subrule"] == "octane_grade_mismatch"


def test_deduplicate_overlapping_excess_liters_and_rub(tmp_path: Path) -> None:
    # Single 90L (5400 RUB) transaction triggers FUEL001 (30L), FUEL002 (90L), FUEL003 no_active_waybill (90L),
    # and FUEL003 mintrans_norm_exceeded -> total deduplicated excess MUST be 90.00 L / 5400.00 RUB, never 200+ L!
    tx_file = tmp_path / "tx_overlap.csv"
    fleet_file = tmp_path / "fleet_overlap.csv"
    out_dir = tmp_path / "out"
    tx_file.write_text(
        "card_number;tx_datetime;fuel_type;liters;amount_rub\n"
        "C1;2026-03-07 10:00;АИ-95;90.00;5400.00\n",
        encoding="utf-8",
    )
    fleet_file.write_text(
        "card_number;vehicle_plate;tank_capacity_liters;expected_fuel_type;waybill_date;mileage_km;norm_l_100km\n"
        "C1;А111АА77;60;ДТ;2026-03-02;200;10.0\n",
        encoding="utf-8",
    )
    rc = afw.main(["--transactions", str(tx_file), "--fleet", str(fleet_file), "--out-dir", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "fuel_waybill_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["by_rule"]["FUEL001"] == 1
    assert data["summary"]["by_rule"]["FUEL002"] == 1
    assert data["summary"]["by_rule"]["FUEL003"] == 2
    assert data["summary"]["estimated_excess_liters"] == "90.00"
    assert data["summary"]["estimated_excess_rub"] == "5400.00"


def test_per_waybill_mintrans_norm_tank_balances_and_pool_card_keying(tmp_path: Path) -> None:
    # Pool card POOL-1 rotated between А111АА77 (Mar 2-3, winter 14.0 + summer 10.0 norms, tank open=20, close=30)
    # and В222ВВ77 (Mar 4, norm 12.0). Neither vehicle overwrites the other!
    tx_file = tmp_path / "tx_pool.csv"
    fleet_file = tmp_path / "fleet_pool.csv"
    out_dir = tmp_path / "out"
    tx_file.write_text(
        "card_number;tx_datetime;vehicle_plate;fuel_type;liters;amount_rub\n"
        "POOL-1;2026-03-02 10:00;А111АА77;ДТ;36.00;2340.00\n"
        "POOL-1;2026-03-04 10:00;В222ВВ77;ДТ;40.00;2600.00\n",
        encoding="utf-8",
    )
    # А111АА77: wb1 100km*14=14L + wb2 100km*10=10L => base 24L * 1.10 = 26.40L allowed.
    # Purchased 36L + open 20L - close 30L = 26.00L consumed <= 26.40L -> OK!
    # В222ВВ77: wb3 200km*12=24L * 1.10 = 26.40L allowed; purchased 40L -> over_norm by 13.60L!
    fleet_file.write_text(
        "card_number;vehicle_plate;tank_capacity_liters;expected_fuel_type;waybill_number;waybill_date;mileage_km;norm_l_100km;opening_tank_liters;closing_tank_liters\n"
        "POOL-1;А111АА77;80;ДТ;ПЛ-1;2026-03-02;100;14.0;20;25\n"
        "POOL-1;А111АА77;80;ДТ;ПЛ-2;2026-03-03;100;10.0;25;30\n"
        "POOL-1;В222ВВ77;80;ДТ;ПЛ-3;2026-03-04;200;12.0;;\n",
        encoding="utf-8",
    )
    rc = afw.main(["--transactions", str(tx_file), "--fleet", str(fleet_file), "--out-dir", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "fuel_waybill_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["matched_vehicles"] == 2
    norms_by_plate = {v["vehicle_plate"]: v for v in data["vehicle_norms"]}
    assert norms_by_plate["А111АА77"]["allowed_liters"] == "26.40"
    assert norms_by_plate["А111АА77"]["actual_liters"] == "26.00"
    assert norms_by_plate["А111АА77"]["status"] == "ok"
    assert norms_by_plate["В222ВВ77"]["status"] == "over_norm"
    assert norms_by_plate["В222ВВ77"]["excess_liters"] == "13.60"


def test_preamble_header_scan_itogo_skip_and_pump_reversal_netting(tmp_path: Path) -> None:
    # 12-row OPTI-24/Likard preamble, negative reversal -12.00L netted against 62.00L -> 50.00L (no FUEL001!),
    # plus 'Итого' footer skipped
    tx_file = tmp_path / "opti24_preamble.csv"
    fleet_file = tmp_path / "fleet_rev.csv"
    out_dir = tmp_path / "out"
    tx_file.write_text(
        "ООО Газпромнефть-Корпоративные продажи\n"
        "Детализация транзакций по топливным картам\n"
        "Период: 01.03.2026 - 31.03.2026\n"
        "Договор № 12345\n"
        "\n"
        "Номер карты;Дата и время;Вид топлива;Количество, л;Сумма, руб\n"
        "7005 1234;02.03.2026 10:00;ДТ Евро;62,00;4030,00\n"
        "7005 1234;02.03.2026 10:02;ДТ Евро;-12,00;-780,00\n"
        "Итого;;;50,00;3250,00\n",
        encoding="utf-8-sig",
    )
    fleet_file.write_text(
        "Номер карты;Госномер;Объем бака, л;Тип топлива ТС\n"
        "7005 1234;А555АА77;60;ДТ\n",
        encoding="utf-8-sig",
    )
    rc = afw.main(["--transactions", str(tx_file), "--fleet", str(fleet_file), "--out-dir", str(out_dir), "--strict"])
    assert rc == 0
    data = json.loads((out_dir / "fuel_waybill_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["transactions_count"] == 1
    assert data["summary"]["total_liters"] == "50.00"
    assert data["summary"]["total_amount_rub"] == "3250.00"
    assert data["summary"]["findings_count"] == 0


def test_twenty_row_preamble_header_scan_and_itogo_footer(tmp_path: Path) -> None:
    # Exactly 20 preamble rows before the header (Rosneft / Likard style), plus 'Итого' footers
    preamble = [f"Строка шапки отчета {i};;;;" for i in range(1, 21)]
    tx_file = tmp_path / "rosneft_20_preamble.csv"
    tx_file.write_text(
        "\n".join(preamble)
        + "\nНомер карты;Дата и время;Вид топлива;Количество, л;Сумма, руб\n"
        "7826 0001;03.03.2026 09:00;АИ-92;30,00;1620,00\n"
        "7826 0001;04.03.2026 09:00;АИ-92;20,00;1080,00\n"
        "Итого по карте 7826 0001;;;50,00;2700,00\n"
        "Итого:;;;50,00;2700,00\n",
        encoding="utf-8-sig",
    )
    txs = afw.load_transactions(tx_file)
    assert len(txs) == 2
    assert sum((t.liters for t in txs), Decimal("0")) == Decimal("50.00")


def test_reversal_with_positive_amount_and_non_fuel_isolation(tmp_path: Path) -> None:
    # Reversal exported as -12.00 L with a POSITIVE sum must still reduce RUB; a non-fuel refund
    # must never net against a fuel fill, and non-fuel items stay out of the fuel totals.
    tx_file = tmp_path / "tx_rev.csv"
    tx_file.write_text(
        "card_number;tx_datetime;fuel_type;liters;amount_rub\n"
        "C1;2026-03-02 10:00;ДТ;62.00;4030.00\n"
        "C1;2026-03-02 10:01;Кофе;1.00;150.00\n"
        "C1;2026-03-02 10:02;ДТ;-12.00;780.00\n"
        "C1;2026-03-02 10:03;Масло моторное 5W-40;4.00;3200.00\n"
        "C1;2026-03-02 10:04;Кофе;-1.00;-150.00\n",
        encoding="utf-8",
    )
    txs = afw.load_transactions(tx_file)
    diesel = [t for t in txs if t.fuel_family == "diesel"]
    assert len(diesel) == 1
    assert diesel[0].liters == Decimal("50.00")
    assert diesel[0].amount_rub == Decimal("3250.00")
    assert afw.classify_fuel_family("Масло моторное 5W-40") == "non_fuel"
    report = afw.run_audit(txs)
    assert report["summary"]["total_liters"] == "50.00"
    assert report["summary"]["total_amount_rub"] == "3250.00"


def test_octane_upgrade_98_on_92_card_flagged() -> None:
    txs = [
        afw.FuelTransaction(
            row_index=2,
            tx_id="T1",
            card_number="C9",
            card_key="C9",
            tx_datetime=afw.dt.datetime(2026, 3, 2, 12, 0),
            has_time=True,
            fuel_type="АИ-98 Ultimate",
            fuel_family=afw.classify_fuel_family("АИ-98 Ultimate"),
            liters=Decimal("30.00"),
            amount_rub=Decimal("2400.00"),
            price_rub=Decimal("80.00"),
            inline_expected_fuel="АИ-92",
        )
    ]
    report = afw.run_audit(txs)
    f002 = [f for f in report["findings"] if f["rule_id"] == "FUEL002"]
    assert len(f002) == 1
    assert f002[0]["details"]["subrule"] == "octane_grade_mismatch"
    assert f002[0]["details"]["poured_octane"] == 98
    assert f002[0]["details"]["expected_octane"] == 92


def test_pool_card_active_waybill_beats_other_vehicle_off_duty(tmp_path: Path) -> None:
    # POOL-2: vehicle А is off duty on Mar 5 (listed first), vehicle В has an active waybill on Mar 5.
    # A transaction without a plate on Mar 5 must resolve to В and raise NO off-duty alert.
    tx_file = tmp_path / "tx_pool2.csv"
    fleet_file = tmp_path / "fleet_pool2.csv"
    tx_file.write_text(
        "card_number;tx_datetime;fuel_type;liters;amount_rub\n"
        "POOL-2;2026-03-05 10:00;ДТ;40.00;2600.00\n",
        encoding="utf-8",
    )
    fleet_file.write_text(
        "card_number;vehicle_plate;tank_capacity_liters;expected_fuel_type;waybill_number;waybill_date;driver_status\n"
        "POOL-2;А111АА77;80;ДТ;ПЛ-10;2026-03-05;выходной\n"
        "POOL-2;В222ВВ77;80;ДТ;ПЛ-11;2026-03-05;на линии\n",
        encoding="utf-8",
    )
    by_card, by_plate, profiles = afw.load_fleet(fleet_file)
    assert len(profiles) == 2
    report = afw.run_audit(afw.load_transactions(tx_file), by_card, by_plate, profiles)
    assert report["summary"]["by_rule"]["FUEL003"] == 0
    assert report["summary"]["findings_count"] == 0


def test_csv_keeps_plain_negative_numbers_but_escapes_formulas() -> None:
    assert afw.sanitize_csv_cell("-12.00") == "-12.00"
    assert afw.sanitize_csv_cell("-780,50") == "-780,50"
    assert afw.sanitize_csv_cell("-1+1") == "'-1+1"
    assert afw.sanitize_csv_cell("=SUM(A1)") == "'=SUM(A1)"
    assert afw.sanitize_csv_cell("@cmd") == "'@cmd"


def test_sample_output_consistent_and_relative_paths() -> None:
    if not (Path(__file__).resolve().parents[1] / "examples" / "sample_output").is_dir():
        pytest.skip("examples/sample_output omitted in public export")
    out_dir = SKILL_DIR / "examples" / "sample_output"
    data = json.loads((out_dir / "fuel_waybill_audit.json").read_text(encoding="utf-8"))
    s = data["summary"]
    # Deduplicated total never exceeds the sum of purchased fuel liters
    assert Decimal(s["estimated_excess_liters"]) <= Decimal(s["total_liters"])
    for name in ("fuel_waybill_audit.json", "fuel_waybill_audit.md", "fuel_waybill_audit.csv"):
        text = (out_dir / name).read_text(encoding="utf-8-sig")
        assert "C:\\Users" not in text and "C:/Users" not in text
        assert "\u2014" not in text


def test_reverse_chronological_pump_reversal_netting_within_60_min(tmp_path: Path) -> None:
    # Newest-first export (OPTI-24 / Likard / Rosneft style):
    # -12.00 L return at 10:02 appears BEFORE +62.00 L fill at 10:00 -> must net to 50.00 L (<= 60 L tank, no FUEL001)
    tx_file = tmp_path / "newest_first_tx.csv"
    fleet_file = tmp_path / "fleet.csv"
    out_dir = tmp_path / "out_rev_chrono"
    tx_file.write_text(
        "Номер карты;Дата и время;Вид топлива;Количество, л;Сумма, руб\n"
        "7005 9999;02.03.2026 10:02;ДТ Евро;-12,00;-780,00\n"
        "7005 9999;02.03.2026 10:00;ДТ Евро;62,00;4030,00\n",
        encoding="utf-8-sig",
    )
    fleet_file.write_text(
        "Номер карты;Госномер;Объем бака, л;Тип топлива ТС\n"
        "7005 9999;А777АА77;60;ДТ\n",
        encoding="utf-8-sig",
    )
    rc = afw.main(["--transactions", str(tx_file), "--fleet", str(fleet_file), "--out-dir", str(out_dir), "--strict"])
    assert rc == 0
    data = json.loads((out_dir / "fuel_waybill_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["transactions_count"] == 1
    assert data["summary"]["total_liters"] == "50.00"
    assert data["summary"]["total_amount_rub"] == "3250.00"
    assert data["summary"]["findings_count"] == 0


def test_reverse_chronological_waybills_tank_balances_and_odometer_gaps(tmp_path: Path) -> None:
    # Waybills exported newest-first:
    # Mar 4 (latest): open=25, close=40, odo 1150..1250 (100 km, +50 km gap from Mar 2 end 1100!)
    # Mar 2 (earliest): open=10, close=25, odo 1000..1100 (100 km)
    # Purchased 50L + earliest open 10L - latest close 40L = 20L actual (vs 200km*10=20L * 1.1 = 22L -> OK)
    tx_file = tmp_path / "tx_wb.csv"
    fleet_file = tmp_path / "fleet_wb_rev.csv"
    tx_file.write_text(
        "card_number;tx_datetime;fuel_type;liters;amount_rub\n"
        "C1;2026-03-02 10:00;ДТ;25.00;1625.00\n"
        "C1;2026-03-04 10:00;ДТ;25.00;1625.00\n",
        encoding="utf-8",
    )
    fleet_file.write_text(
        "card_number;vehicle_plate;tank_capacity_liters;expected_fuel_type;waybill_number;waybill_date;odometer_start;odometer_end;norm_l_100km;opening_tank_liters;closing_tank_liters\n"
        "C1;А111АА77;80;ДТ;ПЛ-2;2026-03-04;1150;1250;10.0;25;40\n"
        "C1;А111АА77;80;ДТ;ПЛ-1;2026-03-02;1000;1100;10.0;10;25\n",
        encoding="utf-8",
    )
    by_card, by_plate, profiles = afw.load_fleet(fleet_file)
    assert len(profiles) == 1
    assert profiles[0].opening_tank_liters == Decimal("10")
    assert profiles[0].closing_tank_liters == Decimal("40")
    assert len(profiles[0].odometer_gaps) == 1
    assert profiles[0].odometer_gaps[0]["gap_km"] == "50.00"

    report = afw.run_audit(afw.load_transactions(tx_file), by_card, by_plate, profiles)
    assert report["vehicle_norms"][0]["actual_liters"] == "20.00"
    assert report["vehicle_norms"][0]["status"] == "ok"
    odo_findings = [f for f in report["findings"] if f["details"].get("subrule") == "odometer_gap"]
    assert len(odo_findings) == 1
    assert odo_findings[0]["details"]["gap_km"] == "50.00"


def test_multisheet_xlsx_discovery_and_rph_skipping_and_bad_flag_exit_1(tmp_path: Path) -> None:
    assert afw.main(["--help"]) == 0
    assert afw.main(["--nonexistent-bad-flag"]) == 1

    xlsx_path = tmp_path / "multisheet_fuel.xlsx"
    ss_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<si><t>Номер карты</t><rPh sb=\"0\" eb=\"2\"><t>PHONETIC</t></rPh></si>"
        "<si><t>Дата и время</t></si>"
        "<si><t>Вид топлива</t></si>"
        "<si><t>Количество, л</t></si>"
        "<si><t>Сумма, руб</t></si>"
        "<si><t>7005 1111</t></si>"
        "<si><t>02.03.2026 10:15</t></si>"
        "<si><t>ДТ Евро</t><rPh sb=\"0\" eb=\"2\"><t>DT_RUBY</t></rPh></si>"
        "<si><t>45.00</t></si>"
        "<si><t>2925.00</t></si>"
        "</sst>"
    )
    cover_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Сводка</t></is></c></row></sheetData>'
        "</worksheet>"
    )
    data_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<sheetData>"
        '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c><c r="D1" t="s"><v>3</v></c><c r="E1" t="s"><v>4</v></c></row>'
        '<row r="2"><c r="A2" t="s"><v>5</v></c><c r="B2" t="s"><v>6</v></c><c r="C2" t="s"><v>7</v></c><c r="D2" t="s"><v>8</v></c><c r="E2" t="s"><v>9</v></c></row>'
        "</sheetData>"
        "</worksheet>"
    )
    wb_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets>'
        '<sheet name="Титул" sheetId="1" r:id="rId1"/>'
        '<sheet name="Транзакции" sheetId="2" r:id="rId2"/>'
        "</sheets></workbook>"
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>'
        "</Relationships>"
    )
    with zipfile.ZipFile(xlsx_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", wb_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        zf.writestr("xl/worksheets/sheet1.xml", cover_xml)
        zf.writestr("xl/worksheets/sheet2.xml", data_xml)

    txs = afw.load_transactions(xlsx_path)
    assert len(txs) == 1
    assert txs[0].fuel_type == "ДТ Евро"
    assert txs[0].liters == Decimal("45.00")
