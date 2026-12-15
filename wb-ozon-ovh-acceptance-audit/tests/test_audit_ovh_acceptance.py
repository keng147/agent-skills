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

import audit_ovh_acceptance as mod
try:
    import publish_gitverse
except ImportError:
    publish_gitverse = None  # type: ignore[assignment]


def _make_minimal_xlsx(path: Path, rows: list[list[str | int | float]], use_shared_strings: bool = True) -> None:
    """Create a valid minimal .xlsx archive using stdlib zipfile only."""
    shared_strings: list[str] = []
    ss_index: dict[str, int] = {}

    def _col_name(idx: int) -> str:
        name = ""
        n = idx + 1
        while n > 0:
            n, rem = divmod(n - 1, 26)
            name = chr(ord("A") + rem) + name
        return name

    row_xml_parts: list[str] = []
    for r_idx, row in enumerate(rows, start=1):
        cells: list[str] = []
        for c_idx, val in enumerate(row):
            if val == "" or val is None:
                continue
            ref = f"{_col_name(c_idx)}{r_idx}"
            if isinstance(val, (int, float)):
                cells.append(f'<c r="{ref}"><v>{val}</v></c>')
            else:
                text = str(val)
                if use_shared_strings:
                    if text not in ss_index:
                        ss_index[text] = len(shared_strings)
                        shared_strings.append(text)
                    cells.append(f'<c r="{ref}" t="s"><v>{ss_index[text]}</v></c>')
                else:
                    cells.append(
                        f'<c r="{ref}" t="inlineStr"><is><t>{escape(text)}</t></is></c>'
                    )
        row_xml_parts.append(f'<row r="{r_idx}">{"".join(cells)}</row>')

    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f"<sheetData>{''.join(row_xml_parts)}</sheetData>"
        "</worksheet>"
    )
    sst_items = "".join(f"<si><t>{escape(s)}</t></si>" for s in shared_strings)
    sst_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f"{sst_items}"
        "</sst>"
    )

    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml.encode("utf-8"))
        if use_shared_strings:
            zf.writestr("xl/sharedStrings.xml", sst_xml.encode("utf-8"))


def test_decimal_liters_and_rounding() -> None:
    # (15.5 * 11.3 * 7.7) / 1000 = 1.348655 -> 1.349 with ROUND_HALF_UP
    liters = mod.compute_liters(Decimal("15.5"), Decimal("11.3"), Decimal("7.7"))
    assert liters == Decimal("1.349")
    # Halfway rounding check: (10 * 10 * 10.005) / 1000 = 1.0005 -> 1.001
    half = mod.compute_liters(Decimal("10"), Decimal("10"), Decimal("10.005"))
    assert half == Decimal("1.001")


def test_ovh001_warehouse_inflation_and_overcharge_math(tmp_path: Path) -> None:
    catalog = tmp_path / "cat.csv"
    catalog.write_text(
        "sku;barcode;title;real_l_cm;real_w_cm;real_h_cm;expected_fee_rub\n"
        "A1;4600001;Mug;20;10;10;50.55\n",
        encoding="utf-8",
    )
    meas = tmp_path / "meas.csv"
    meas.write_text(
        "marketplace;act_id;warehouse;sku;barcode;measured_l_cm;measured_w_cm;measured_h_cm;actual_fee_rub;expected_fee_rub;units;coef;penalty_rub\n"
        "WB;ACT-1;Коледино;A1;4600001;25;12;10;82.80;50.55;13;1.00;250.50\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = mod.main(["--measurements", str(meas), "--catalog", str(catalog), "--out-dir", str(out_dir)])
    assert rc == 0

    data = json.loads((out_dir / "ovh_acceptance_audit.json").read_text(encoding="utf-8"))
    ovh001 = [f for f in data["findings"] if f["rule_id"] == "OVH001"]
    assert len(ovh001) == 1
    # real = 2.000 L, measured = 3.000 L
    # logistics overcharge = (82.80 - 50.55) * 13 = 32.25 * 13 = 419.25
    # OVH001 impact_rub = logistics overcharge ONLY (419.25); OVH002 impact_rub = penalty ONLY (250.50)
    assert ovh001[0]["details"]["real_liters"] == "2.000"
    assert ovh001[0]["details"]["measured_liters"] == "3.000"
    assert ovh001[0]["details"]["logistics_overcharge_rub"] == "419.25"
    assert ovh001[0]["impact_rub"] == "419.25"
    ovh002 = [f for f in data["findings"] if f["rule_id"] == "OVH002"]
    assert len(ovh002) == 1
    assert ovh002[0]["impact_rub"] == "250.50"
    # Summary == sum of claims table 100% (no double-counting!)
    assert data["summary"]["logistics_overcharge_rub"] == "419.25"
    assert data["summary"]["penalty_rub"] == "250.50"
    assert data["summary"]["total_claim_rub"] == "669.75"
    claims_sum = sum(Decimal(c["impact_rub"]) for c in data["claims"])
    assert claims_sum == Decimal(data["summary"]["total_claim_rub"])


def test_ovh001_proportional_expected_fee_fallback(tmp_path: Path) -> None:
    catalog = tmp_path / "cat.csv"
    catalog.write_text(
        "sku;real_l_cm;real_w_cm;real_h_cm\n"
        "A2;10;10;10\n",
        encoding="utf-8",
    )
    meas = tmp_path / "meas.csv"
    meas.write_text(
        "marketplace;sku;measured_l_cm;measured_w_cm;measured_h_cm;actual_fee_rub;units\n"
        "Ozon;A2;20;10;10;100.00;5\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = mod.main(["--measurements", str(meas), "--catalog", str(catalog), "--out-dir", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "ovh_acceptance_audit.json").read_text(encoding="utf-8"))
    # real = 1L, measured = 2L -> expected_fee = 50.00 -> overcharge = 50 * 5 = 250.00
    assert data["findings"][0]["rule_id"] == "OVH001"
    assert data["findings"][0]["impact_rub"] == "250.00"


def test_ovh002_direct_penalty_and_card_underdeclaration(tmp_path: Path) -> None:
    catalog = tmp_path / "cat.csv"
    catalog.write_text(
        "sku;real_l_cm;real_w_cm;real_h_cm;card_l_cm;card_w_cm;card_h_cm\n"
        "C1;20;20;10;15;15;10\n"
        "C2;20;10;10;20;10;10\n",
        encoding="utf-8",
    )
    meas = tmp_path / "meas.csv"
    meas.write_text(
        "marketplace;sku;measured_l_cm;measured_w_cm;measured_h_cm;actual_fee_rub;units;coef;penalty_rub\n"
        "WB;C1;20;20;10;80;10;1.00;0\n"
        "WB;C2;20;10;10;80;10;3.00;1200.00\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = mod.main(["--measurements", str(meas), "--catalog", str(catalog), "--out-dir", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "ovh_acceptance_audit.json").read_text(encoding="utf-8"))
    ovh002 = [f for f in data["findings"] if f["rule_id"] == "OVH002"]
    assert len(ovh002) == 2
    by_sku = {f["sku"]: f for f in ovh002}
    assert by_sku["C1"]["details"]["has_card_underdeclaration"] is True
    assert by_sku["C1"]["details"]["has_direct_penalty"] is False
    assert "x5-x10" in by_sku["C1"]["summary"]
    assert by_sku["C2"]["details"]["has_direct_penalty"] is True
    assert by_sku["C2"]["impact_rub"] == "1200.00"


def test_ovh003_shortage_valuation_and_catalog_cost_fallback(tmp_path: Path) -> None:
    catalog = tmp_path / "cat.csv"
    catalog.write_text(
        "sku;barcode;title;real_l_cm;real_w_cm;real_h_cm;unit_cost_rub\n"
        "S1;4600101;Item 1;10;10;10;333.35\n",
        encoding="utf-8",
    )
    acc = tmp_path / "acc.csv"
    acc.write_text(
        "marketplace;shipment_id;acceptance_date;claim_window_days;sku;barcode;shipped_qty;accepted_qty;unit_cost_rub\n"
        "WB;SUP-1;2026-12-10;7;S1;4600101;20;17;\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = mod.main(
        [
            "--acceptance",
            str(acc),
            "--catalog",
            str(catalog),
            "--as-of",
            "2026-12-11",
            "--out-dir",
            str(out_dir),
        ]
    )
    assert rc == 0
    data = json.loads((out_dir / "ovh_acceptance_audit.json").read_text(encoding="utf-8"))
    ovh003 = [f for f in data["findings"] if f["rule_id"] == "OVH003"]
    assert len(ovh003) == 1
    # 3 * 333.35 = 1000.05
    assert ovh003[0]["impact_rub"] == "1000.05"
    assert data["summary"]["shortage_rub"] == "1000.05"
    assert data["summary"]["shortage_units"] == "3"


def test_ovh004_deadline_boundaries(tmp_path: Path) -> None:
    # as-of = 2026-12-11
    # WB default window = 7d:
    #   2026-12-08 -> deadline 2026-12-15 -> 4 days left (NO alert)
    #   2026-12-07 -> deadline 2026-12-14 -> 3 days left (URGENT alert)
    #   2026-12-04 -> deadline 2026-12-11 -> 0 days left (URGENT today)
    #   2026-12-03 -> deadline 2026-12-10 -> -1 day left (EXPIRED)
    # Ozon default window = 7d (5 business days):
    #   2026-12-05 -> deadline 2026-12-12 -> 1 day left (URGENT)
    acc = tmp_path / "acc.csv"
    acc.write_text(
        "marketplace;shipment_id;acceptance_date;sku;barcode;shipped_qty;accepted_qty;unit_cost_rub\n"
        "WB;SAFE-4D;2026-12-08;S1;1001;10;9;100\n"
        "WB;URG-3D;2026-12-07;S2;1002;10;9;100\n"
        "WB;URG-0D;2026-12-04;S3;1003;10;9;100\n"
        "WB;EXP-1D;2026-12-03;S4;1004;10;9;100\n"
        "Ozon;OZ-1D;2026-12-05;S5;1005;10;9;100\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = mod.main(["--acceptance", str(acc), "--as-of", "2026-12-11", "--out-dir", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "ovh_acceptance_audit.json").read_text(encoding="utf-8"))
    ovh004 = {f["document_id"]: f for f in data["findings"] if f["rule_id"] == "OVH004"}
    assert "SAFE-4D" not in ovh004
    assert ovh004["URG-3D"]["days_left"] == 3
    assert ovh004["URG-3D"]["details"]["urgency"] == "urgent"
    assert ovh004["URG-0D"]["days_left"] == 0
    assert ovh004["URG-0D"]["details"]["urgency"] == "urgent"
    assert ovh004["EXP-1D"]["days_left"] == -1
    assert ovh004["EXP-1D"]["details"]["urgency"] == "expired"
    assert ovh004["OZ-1D"]["days_left"] == 1
    assert ovh004["OZ-1D"]["details"]["claim_window_days"] == 7


def test_ovh005_surplus_and_nameless_obezlichka(tmp_path: Path) -> None:
    acc = tmp_path / "acc.csv"
    acc.write_text(
        "marketplace;shipment_id;acceptance_date;claim_window_days;sku;barcode;shipped_qty;accepted_qty;unit_cost_rub\n"
        "Ozon;OZ-1;2026-12-10;30;S1;4600101;10;14;200\n"
        "WB;WB-2;2026-12-10;14;;обезличка;0;3;0\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = mod.main(["--acceptance", str(acc), "--as-of", "2026-12-11", "--out-dir", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "ovh_acceptance_audit.json").read_text(encoding="utf-8"))
    ovh005 = [f for f in data["findings"] if f["rule_id"] == "OVH005"]
    assert len(ovh005) == 2
    assert data["summary"]["surplus_units"] == "7"
    assert any(f["details"]["unknown_barcode"] is True for f in ovh005)


def test_stdlib_xlsx_reader_shared_and_inline_strings(tmp_path: Path) -> None:
    cat_xlsx = tmp_path / "catalog.xlsx"
    _make_minimal_xlsx(
        cat_xlsx,
        [
            ["sku", "barcode", "title", "real_l_cm", "real_w_cm", "real_h_cm", "expected_fee_rub"],
            ["X1", "4609001", "Чайник", 20, 15, 10, 70],
        ],
        use_shared_strings=True,
    )
    meas_xlsx = tmp_path / "measurements.xlsx"
    _make_minimal_xlsx(
        meas_xlsx,
        [
            ["marketplace", "sku", "warehouse", "measured_l_cm", "measured_w_cm", "measured_h_cm", "actual_fee_rub", "units"],
            ["WB", "X1", "Коледино", 25, 20, 10, 110, 10],
        ],
        use_shared_strings=False,
    )
    out_dir = tmp_path / "out"
    rc = mod.main(["--measurements", str(meas_xlsx), "--catalog", str(cat_xlsx), "--out-dir", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "ovh_acceptance_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["by_rule"]["OVH001"] == 1
    # real=3L, measured=5L, (110-70)*10 = 400.00
    assert data["summary"]["logistics_overcharge_rub"] == "400.00"


def test_cp1251_russian_headers_csv(tmp_path: Path) -> None:
    cat = tmp_path / "cat_cp1251.csv"
    cat.write_bytes(
        (
            "Артикул;Баркод;Наименование;Длина;Ширина;Высота;Ожидаемая логистика\n"
            "РУС-1;4607777;Кружка;10;10;10;50,00\n"
        ).encode("cp1251")
    )
    meas = tmp_path / "meas_cp1251.csv"
    meas.write_bytes(
        (
            "Площадка;Склад;Артикул;Длина обмера;Ширина обмера;Высота обмера;Факт логистика;Количество;Штраф\n"
            "ВБ;Коледино;РУС-1;20;10;10;95,50;4;100,00\n"
        ).encode("cp1251")
    )
    out_dir = tmp_path / "out"
    rc = mod.main(["--measurements", str(meas), "--catalog", str(cat), "--out-dir", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "ovh_acceptance_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["by_rule"]["OVH001"] == 1
    assert data["summary"]["by_rule"]["OVH002"] == 1
    # (95.50 - 50.00) * 4 = 182.00 + penalty 100.00 = 282.00
    assert data["summary"]["total_claim_rub"] == "282.00"


def test_clean_pass_returns_zero_even_with_strict(tmp_path: Path) -> None:
    cat = tmp_path / "cat.csv"
    cat.write_text(
        "sku;barcode;real_l_cm;real_w_cm;real_h_cm;card_l_cm;card_w_cm;card_h_cm;expected_fee_rub\n"
        "OK-1;4600009;20;10;10;20;10;10;60.00\n",
        encoding="utf-8",
    )
    meas = tmp_path / "meas.csv"
    meas.write_text(
        "marketplace;sku;barcode;measured_l_cm;measured_w_cm;measured_h_cm;actual_fee_rub;units;coef;penalty_rub\n"
        "WB;OK-1;4600009;20;10;10;60.00;10;1.00;0.00\n",
        encoding="utf-8",
    )
    acc = tmp_path / "acc.csv"
    acc.write_text(
        "marketplace;shipment_id;acceptance_date;sku;barcode;shipped_qty;accepted_qty;unit_cost_rub\n"
        "WB;SUP-OK;2026-12-01;OK-1;4600009;50;50;300.00\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = mod.main(
        [
            "--measurements",
            str(meas),
            "--catalog",
            str(cat),
            "--acceptance",
            str(acc),
            "--as-of",
            "2026-12-11",
            "--out-dir",
            str(out_dir),
            "--strict",
        ]
    )
    assert rc == 0
    data = json.loads((out_dir / "ovh_acceptance_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["total_findings"] == 0
    md = (out_dir / "ovh_acceptance_audit.md").read_text(encoding="utf-8")
    assert "Нарушений и расхождений не выявлено" in md


def test_strict_exit_code_2_on_critical_or_high(tmp_path: Path) -> None:
    acc = tmp_path / "acc.csv"
    acc.write_text(
        "marketplace;shipment_id;acceptance_date;sku;barcode;shipped_qty;accepted_qty;unit_cost_rub\n"
        "WB;SUP-BAD;2026-12-10;S1;4601;10;8;500\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = mod.main(
        ["--acceptance", str(acc), "--as-of", "2026-12-11", "--out-dir", str(out_dir), "--strict"]
    )
    assert rc == 2


def test_strict_exit_code_0_when_only_medium_finding(tmp_path: Path) -> None:
    acc = tmp_path / "acc.csv"
    acc.write_text(
        "marketplace;shipment_id;acceptance_date;claim_window_days;sku;barcode;shipped_qty;accepted_qty;unit_cost_rub\n"
        "Ozon;OZ-MED;2026-12-10;30;S1;4601;10;12;500\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = mod.main(
        ["--acceptance", str(acc), "--as-of", "2026-12-11", "--out-dir", str(out_dir), "--strict"]
    )
    assert rc == 0
    data = json.loads((out_dir / "ovh_acceptance_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["by_severity"] == {"critical": 0, "high": 0, "medium": 1}


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--measurements", "only_meas.csv"],
        ["--catalog", "only_cat.csv"],
        ["--acceptance", "nonexistent_file.csv"],
        ["--acceptance", "any.csv", "--as-of", "not-a-date"],
    ],
)
def test_invalid_inputs_return_exit_1(tmp_path: Path, argv: list[str]) -> None:
    rc = mod.main(argv + ["--out-dir", str(tmp_path / "out")])
    assert rc == 1


def test_csv_formula_injection_protection(tmp_path: Path) -> None:
    acc = tmp_path / "acc.csv"
    acc.write_text(
        "marketplace;shipment_id;acceptance_date;claim_window_days;sku;barcode;shipped_qty;accepted_qty;unit_cost_rub\n"
        "WB;=CMD|' /C calc'!A0;2026-12-10;30;+SKU1;@4601;10;5;100\n"
        "Ozon;-2+3;2026-12-10;30;=SUM(A1);4602;10;12;100\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = mod.main(["--acceptance", str(acc), "--as-of", "2026-12-11", "--out-dir", str(out_dir)])
    assert rc == 0

    csv_path = out_dir / "ovh_acceptance_audit.csv"
    with csv_path.open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh, delimiter=";"))
    assert len(rows) == 2
    assert rows[0]["document_id"].startswith("'=")
    assert rows[0]["sku"].startswith("'+")
    assert rows[0]["barcode"].startswith("'@")
    assert rows[1]["document_id"].startswith("'-")
    assert rows[1]["sku"].startswith("'=")


def test_markdown_contains_claim_table_on_examples(tmp_path: Path) -> None:
    examples = SKILL_DIR / "examples"
    out_dir = tmp_path / "out"
    rc = mod.main(
        [
            "--measurements",
            str(examples / "wb_measurements.csv"),
            "--catalog",
            str(examples / "sku_catalog.csv"),
            "--acceptance",
            str(examples / "acceptance_acts.csv"),
            "--as-of",
            "2026-12-11",
            "--out-dir",
            str(out_dir),
        ]
    )
    assert rc == 0
    md = (out_dir / "ovh_acceptance_audit.md").read_text(encoding="utf-8")
    assert "## Готовая таблица претензий в поддержку WB / Ozon" in md
    for rule in ("OVH001", "OVH002", "OVH003", "OVH004", "OVH005"):
        assert rule in md


def test_publish_gitverse_render_manifests() -> None:
    if publish_gitverse is None:
        pytest.skip("publishing/ not present in standalone public export")
    templates_dir = REPO_ROOT / "publishing" / "wb-ozon-ovh-acceptance-audit"
    rendered = publish_gitverse.render_manifests(
        templates_dir,
        "Nvd147",
        skill_slug="wb-ozon-ovh-acceptance-audit",
    )
    assert set(rendered.keys()) == {"ru", "en"}
    for locale in ("ru", "en"):
        data = rendered[locale]
        assert data["name"] == "wb-ozon-ovh-acceptance-audit"
        assert data["author"] == "Nvd147"
        assert data["category"] == "Productivity"
        assert "Nvd147/agent-skills/wb-ozon-ovh-acceptance-audit" == data["skill_link"]
        saved = json.loads(
            (templates_dir / "rendered" / locale / "wb-ozon-ovh-acceptance-audit.json").read_text(
                encoding="utf-8"
            )
        )
        assert saved == data


def test_examples_claims_sum_equals_total_claim_rub_no_double_counting(tmp_path: Path) -> None:
    examples = SKILL_DIR / "examples"
    out_dir = tmp_path / "out"
    rc = mod.main(
        [
            "--measurements",
            str(examples / "wb_measurements.csv"),
            "--catalog",
            str(examples / "sku_catalog.csv"),
            "--acceptance",
            str(examples / "acceptance_acts.csv"),
            "--as-of",
            "2026-12-11",
            "--out-dir",
            str(out_dir),
        ]
    )
    assert rc == 0
    data = json.loads((out_dir / "ovh_acceptance_audit.json").read_text(encoding="utf-8"))
    claims_sum = sum(Decimal(c["impact_rub"]) for c in data["claims"])
    assert claims_sum == Decimal(data["summary"]["total_claim_rub"])


def test_wb_ozon_mm_to_cm_and_extended_aliases_with_preamble(tmp_path: Path) -> None:
    cat = tmp_path / "ozon_cat.csv"
    cat.write_text(
        "Отчет Ozon каталог;;;;;;\n"
        "Период: Декабрь 2026;;;;;;\n"
        "Ozon ID;Длина, мм;Ширина, мм;Высота, мм;Ожидаемая логистика\n"
        "OZ-777;200;100;100;60,00 р.\n",
        encoding="utf-8-sig",
    )
    meas = tmp_path / "wb_meas.csv"
    meas.write_text(
        "Выгрузка обмеров WB;;;;;;;\n"
        "Артикул поставщика;Длина, см;Ширина, см;Высота, см;Логистика;Общая сумма штрафов;Коэффициент логистики и хранения;Количество\n"
        "OZ-777;30;10;10;90,00 р.;500,00 р.;1,50;2\n",
        encoding="utf-8-sig",
    )
    acc = tmp_path / "acc_ru.csv"
    acc.write_text(
        "Акт приемки поставки;;;;;\n"
        "Код номенклатуры;Заявлено, шт;Принято, шт.;Цена;Дата приемки\n"
        "OZ-777;10;8;250,00 р.;2026-12-10\n",
        encoding="utf-8-sig",
    )
    out_dir = tmp_path / "out"
    rc = mod.main(
        [
            "--measurements",
            str(meas),
            "--catalog",
            str(cat),
            "--acceptance",
            str(acc),
            "--as-of",
            "2026-12-11",
            "--out-dir",
            str(out_dir),
        ]
    )
    assert rc == 0
    data = json.loads((out_dir / "ovh_acceptance_audit.json").read_text(encoding="utf-8"))
    ovh001 = [f for f in data["findings"] if f["rule_id"] == "OVH001"]
    assert len(ovh001) == 1
    assert ovh001[0]["details"]["real_liters"] == "2.000"
    assert ovh001[0]["details"]["measured_liters"] == "3.000"
    assert ovh001[0]["impact_rub"] == "60.00"
    ovh002 = [f for f in data["findings"] if f["rule_id"] == "OVH002"]
    assert len(ovh002) == 1
    assert ovh002[0]["impact_rub"] == "500.00"
    ovh003 = [f for f in data["findings"] if f["rule_id"] == "OVH003"]
    assert len(ovh003) == 1
    assert ovh003[0]["impact_rub"] == "500.00"


def test_multi_sheet_xlsx_and_missing_required_columns_exit_1(tmp_path: Path) -> None:
    # Build a 2-sheet xlsx where sheet1 is summary text and sheet2 has the actual acceptance table with preamble
    xlsx_path = tmp_path / "multi.xlsx"
    sheet1_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Инструкция к отчету</t></is></c></row></sheetData>'
        "</worksheet>"
    )
    sheet2_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
        '<row r="1"><c r="A1" t="inlineStr"><is><t>Акт приемки WB</t></is></c></row>'
        '<row r="2">'
        '<c r="A2" t="inlineStr"><is><t>Артикул поставщика</t></is></c>'
        '<c r="B2" t="inlineStr"><is><t>Плановое количество</t></is></c>'
        '<c r="C2" t="inlineStr"><is><t>Фактическое количество</t></is></c>'
        '<c r="D2" t="inlineStr"><is><t>Цена</t></is></c>'
        "</row>"
        '<row r="3">'
        '<c r="A3" t="inlineStr"><is><t>MS-1</t></is></c>'
        '<c r="B3"><v>10</v></c>'
        '<c r="C3"><v>7</v></c>'
        '<c r="D3"><v>100</v></c>'
        "</row>"
        "</sheetData></worksheet>"
    )
    with zipfile.ZipFile(xlsx_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/worksheets/sheet1.xml", sheet1_xml.encode("utf-8"))
        zf.writestr("xl/worksheets/sheet2.xml", sheet2_xml.encode("utf-8"))

    out_dir = tmp_path / "out"
    rc = mod.main(["--acceptance", str(xlsx_path), "--as-of", "2026-12-11", "--out-dir", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "ovh_acceptance_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["shortage_rub"] == "300.00"

    # Missing required columns must exit 1 (never silent 0 findings)
    bad_acc = tmp_path / "bad_acc.csv"
    bad_acc.write_text("Колонка1;Колонка2\n1;2\n", encoding="utf-8")
    assert mod.main(["--acceptance", str(bad_acc), "--out-dir", str(tmp_path / "bad_out")]) == 1


def test_ovh001_dimension_and_zero_rub_tolerance_and_na_handling(tmp_path: Path) -> None:
    cat = tmp_path / "cat.csv"
    cat.write_text(
        "sku;real_l_cm;real_w_cm;real_h_cm;expected_fee_rub\n"
        "TOL-1;20;10;10;60.00\n"
        "ZERO-1;20;10;10;60.00\n",
        encoding="utf-8",
    )
    meas = tmp_path / "meas.csv"
    meas.write_text(
        "marketplace;sku;measured_l_cm;measured_w_cm;measured_h_cm;actual_fee_rub;units;penalty_rub\n"
        "WB;TOL-1;20.4;10.3;10.2;80.00;5;#N/A\n"
        "WB;ZERO-1;25;12;10;60.00;5;#N/A\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = mod.main(["--measurements", str(meas), "--catalog", str(cat), "--out-dir", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "ovh_acceptance_audit.json").read_text(encoding="utf-8"))
    assert data["findings"] == []


# ---------------------------------------------------------------------------
# Regression tests for checklist #42
# ---------------------------------------------------------------------------

SAMPLE_DIR = SKILL_DIR / "examples" / "sample_output"


def _md_claim_rows_sum(md: str) -> Decimal:
    total = Decimal("0")
    in_table = False
    for line in md.splitlines():
        line = line.strip()
        if line.startswith("| Площадка |"):
            in_table = True
            continue
        if in_table:
            if not line.startswith("|"):
                break
            cells = [c.strip() for c in line.strip("|").split("|")]
            if cells[0].startswith(":"):
                continue
            total += Decimal(cells[6])
    return total


def test_sample_output_totals_equal_sum_of_claim_rows() -> None:
    if not (Path(__file__).resolve().parents[1] / "examples" / "sample_output").is_dir():
        pytest.skip("examples/sample_output omitted in public export")
    data = json.loads((SAMPLE_DIR / "ovh_acceptance_audit.json").read_text(encoding="utf-8"))
    s = data["summary"]
    total = Decimal(s["total_claim_rub"])
    assert sum(Decimal(c["impact_rub"]) for c in data["claims"]) == total
    assert sum(Decimal(f["impact_rub"]) for f in data["findings"]) == total
    assert Decimal(s["logistics_overcharge_rub"]) == sum(
        Decimal(f["impact_rub"]) for f in data["findings"] if f["rule_id"] == "OVH001"
    )
    assert Decimal(s["penalty_rub"]) == sum(
        Decimal(f["impact_rub"]) for f in data["findings"] if f["rule_id"] == "OVH002"
    )
    md = (SAMPLE_DIR / "ovh_acceptance_audit.md").read_text(encoding="utf-8")
    assert f"**{s['total_claim_rub']} руб.**" in md
    assert _md_claim_rows_sum(md) == total


def test_sample_output_matches_fresh_run(tmp_path: Path) -> None:
    if not (Path(__file__).resolve().parents[1] / "examples" / "sample_output").is_dir():
        pytest.skip("examples/sample_output omitted in public export")
    examples = SKILL_DIR / "examples"
    out_dir = tmp_path / "out"
    rc = mod.main(
        [
            "--measurements", str(examples / "wb_measurements.csv"),
            "--catalog", str(examples / "sku_catalog.csv"),
            "--acceptance", str(examples / "acceptance_acts.csv"),
            "--as-of", "2026-12-11",
            "--out-dir", str(out_dir),
        ]
    )
    assert rc == 0
    fresh = json.loads((out_dir / "ovh_acceptance_audit.json").read_text(encoding="utf-8"))
    saved = json.loads((SAMPLE_DIR / "ovh_acceptance_audit.json").read_text(encoding="utf-8"))
    assert fresh == saved


def test_sample_output_and_skill_files_clean() -> None:
    if not (Path(__file__).resolve().parents[1] / "examples" / "sample_output").is_dir():
        pytest.skip("examples/sample_output omitted in public export")
    files = [p for p in SKILL_DIR.rglob("*") if p.is_file() and p.suffix in (".md", ".csv", ".json", ".py")]
    pub = REPO_ROOT / "publishing" / "wb-ozon-ovh-acceptance-audit"
    if pub.exists():
        files += [p for p in pub.rglob("*") if p.is_file()]
    win_path = "C:" + "\\" + "Users"
    posix_path = "C:" + "/" + "Users"
    for p in files:
        text = p.read_text(encoding="utf-8-sig", errors="replace")
        assert chr(0x2014) not in text, p
        assert win_path not in text and posix_path not in text, p
    for p in SAMPLE_DIR.iterdir():
        text = p.read_text(encoding="utf-8-sig")
        assert "http://" not in text and "https://" not in text, p
    script_text = (SCRIPTS_DIR / "audit_ovh_acceptance.py").read_text(encoding="utf-8")
    assert "http://" not in script_text and "https://" not in script_text


def test_penalty_not_double_counted_with_inflation_and_penalty_same_row(tmp_path: Path) -> None:
    cat = tmp_path / "cat.csv"
    cat.write_text("sku;real_l_cm;real_w_cm;real_h_cm;expected_fee_rub\nP1;10;10;10;40.00\n", encoding="utf-8")
    meas = tmp_path / "meas.csv"
    meas.write_text(
        "sku;measured_l_cm;measured_w_cm;measured_h_cm;actual_fee_rub;units;coef;penalty_rub\n"
        "P1;20;10;10;60.00;3;2.00;700.00\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    assert mod.main(["--measurements", str(meas), "--catalog", str(cat), "--out-dir", str(out_dir)]) == 0
    data = json.loads((out_dir / "ovh_acceptance_audit.json").read_text(encoding="utf-8"))
    by_rule = {f["rule_id"]: f for f in data["findings"]}
    assert by_rule["OVH001"]["impact_rub"] == "60.00"
    assert by_rule["OVH002"]["impact_rub"] == "700.00"
    assert data["summary"]["total_claim_rub"] == "760.00"
    md = (out_dir / "ovh_acceptance_audit.md").read_text(encoding="utf-8")
    assert _md_claim_rows_sum(md) == Decimal("760.00")


@pytest.mark.parametrize(
    "header,alias_map,expected",
    [
        ("Артикул поставщика", mod.MEASUREMENT_ALIASES, "sku"),
        ("Код номенклатуры", mod.MEASUREMENT_ALIASES, "sku"),
        ("Длина, см", mod.MEASUREMENT_ALIASES, "measured_l_cm"),
        ("Логистика", mod.MEASUREMENT_ALIASES, "actual_fee_rub"),
        ("Общая сумма штрафов", mod.MEASUREMENT_ALIASES, "penalty_rub"),
        ("Коэффициент логистики и хранения", mod.MEASUREMENT_ALIASES, "coef"),
        ("Ozon ID", mod.MEASUREMENT_ALIASES, "sku"),
        ("Длина, мм", mod.MEASUREMENT_ALIASES, "measured_l_cm"),
        ("Ширина, мм", mod.MEASUREMENT_ALIASES, "measured_w_cm"),
        ("Высота, мм", mod.MEASUREMENT_ALIASES, "measured_h_cm"),
        ("Длина, мм", mod.CATALOG_ALIASES, "real_l_cm"),
        ("Ozon ID", mod.CATALOG_ALIASES, "sku"),
        ("Плановое количество", mod.ACCEPTANCE_ALIASES, "shipped_qty"),
        ("Фактическое количество", mod.ACCEPTANCE_ALIASES, "accepted_qty"),
        ("Принято, шт.", mod.ACCEPTANCE_ALIASES, "accepted_qty"),
        ("Заявлено, шт", mod.ACCEPTANCE_ALIASES, "shipped_qty"),
        ("Код номенклатуры", mod.ACCEPTANCE_ALIASES, "sku"),
        ("Артикул поставщика", mod.ACCEPTANCE_ALIASES, "sku"),
    ],
)
def test_wb_ozon_header_aliases_normalized(header: str, alias_map: dict, expected: str) -> None:
    assert mod._match_alias_for_header(header, alias_map) == expected


def test_mm_headers_converted_to_cm() -> None:
    assert mod.is_mm_header("Длина, мм") is True
    assert mod.is_mm_header("Длина, см") is False
    row, mm_fields = mod.normalize_row(
        {"Ozon ID": "1", "Длина, мм": "250", "Ширина, мм": "120", "Высота, мм": "105"}, mod.MEASUREMENT_ALIASES
    )
    assert mm_fields == {"measured_l_cm", "measured_w_cm", "measured_h_cm"}
    assert mod.parse_dim_cm(row["measured_l_cm"], "measured_l_cm" in mm_fields) == Decimal("25")
    assert mod.parse_dim_cm(row["measured_h_cm"], "measured_h_cm" in mm_fields) == Decimal("10.5")


def _write_two_sheet_xlsx(path: Path, sheet2_rows: list[list[str | int]]) -> None:
    def cell(ref: str, val: str | int) -> str:
        if isinstance(val, int):
            return f'<c r="{ref}"><v>{val}</v></c>'
        return f'<c r="{ref}" t="inlineStr"><is><t>{escape(val)}</t></is></c>'

    rows_xml = []
    for r_idx, row in enumerate(sheet2_rows, start=1):
        cells = "".join(cell(f"{chr(ord('A') + c)}{r_idx}", v) for c, v in enumerate(row) if v != "")
        rows_xml.append(f'<row r="{r_idx}">{cells}</row>')
    ns = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
    sheet1 = f'<?xml version="1.0" encoding="UTF-8"?><worksheet {ns}><sheetData><row r="1">{cell("A1", "Сводка")}</row></sheetData></worksheet>'
    sheet2 = f'<?xml version="1.0" encoding="UTF-8"?><worksheet {ns}><sheetData>{"".join(rows_xml)}</sheetData></worksheet>'
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("xl/worksheets/sheet1.xml", sheet1)
        zf.writestr("xl/worksheets/sheet2.xml", sheet2)


def test_xlsx_second_sheet_with_long_preamble_header_scan(tmp_path: Path) -> None:
    preamble = [[f"Строка преамбулы {i}"] for i in range(15)]
    rows = preamble + [
        ["Ozon ID", "Заявлено, шт", "Принято, шт.", "Цена"],
        ["OZ-1", 12, 9, "100 р."],
    ]
    xlsx_path = tmp_path / "ozon_acc.xlsx"
    _write_two_sheet_xlsx(xlsx_path, rows)
    out_dir = tmp_path / "out"
    assert mod.main(["--acceptance", str(xlsx_path), "--as-of", "2026-12-11", "--out-dir", str(out_dir)]) == 0
    data = json.loads((out_dir / "ovh_acceptance_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["shortage_rub"] == "300.00"
    assert data["summary"]["shortage_units"] == "3"


def test_header_beyond_20_rows_exits_1_not_silent(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rows = [[f"Строка {i}"] for i in range(25)] + [["Ozon ID", "Заявлено, шт", "Принято, шт."], ["OZ-1", 5, 3]]
    xlsx_path = tmp_path / "late_header.xlsx"
    _write_two_sheet_xlsx(xlsx_path, rows)
    assert mod.main(["--acceptance", str(xlsx_path), "--out-dir", str(tmp_path / "o")]) == 1
    assert "колонки количества" in capsys.readouterr().err


def test_measurements_without_dimension_columns_exit_1(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cat = tmp_path / "cat.csv"
    cat.write_text("sku;real_l_cm;real_w_cm;real_h_cm\nA1;10;10;10\n", encoding="utf-8")
    meas = tmp_path / "meas.csv"
    meas.write_text("Артикул поставщика;Логистика;Количество\nA1;100;2\n", encoding="utf-8")
    assert mod.main(["--measurements", str(meas), "--catalog", str(cat), "--out-dir", str(tmp_path / "o")]) == 1
    assert "колонки замеров" in capsys.readouterr().err

    meas_partial = tmp_path / "meas_partial.csv"
    meas_partial.write_text("Артикул поставщика;Длина, см;Логистика\nA1;30;100\n", encoding="utf-8")
    assert mod.main(["--measurements", str(meas_partial), "--catalog", str(cat), "--out-dir", str(tmp_path / "o2")]) == 1
    assert "не все габариты" in capsys.readouterr().err


def test_catalog_without_real_dimensions_exit_1(tmp_path: Path) -> None:
    cat = tmp_path / "cat.csv"
    cat.write_text("sku;title\nA1;Кружка\n", encoding="utf-8")
    meas = tmp_path / "meas.csv"
    meas.write_text("sku;measured_l_cm;measured_w_cm;measured_h_cm;actual_fee_rub\nA1;30;10;10;90\n", encoding="utf-8")
    assert mod.main(["--measurements", str(meas), "--catalog", str(cat), "--out-dir", str(tmp_path / "o")]) == 1


def test_default_ozon_fbo_claim_window_is_7_days() -> None:
    if not (Path(__file__).resolve().parents[1] / "examples" / "sample_output").is_dir():
        pytest.skip("examples/sample_output omitted in public export")
    assert mod.default_claim_window("Ozon") == 7
    assert mod.default_claim_window("Ozon FBO") == 7
    assert mod.default_claim_window("Озон") == 7
    assert mod.default_claim_window("WB") == 7
    data = json.loads((SAMPLE_DIR / "ovh_acceptance_audit.json").read_text(encoding="utf-8"))
    oz = [f for f in data["findings"] if f["document_id"] == "OZ-55190" and f["rule_id"] == "OVH005"]
    assert oz and oz[0]["deadline_date"] == "2026-12-12"


def test_na_and_rub_suffix_parsing() -> None:
    assert mod.parse_decimal("#N/A") is None
    assert mod.parse_decimal("#Н/Д") is None
    assert mod.parse_decimal("1 250,50 р.") == Decimal("1250.50")
    assert mod.parse_decimal("90 руб.") == Decimal("90")
    assert mod.parse_decimal("-15,5") == Decimal("-15.5")


def test_na_quantity_does_not_create_fake_shortage(tmp_path: Path) -> None:
    acc = tmp_path / "acc.csv"
    acc.write_text(
        "sku;shipped_qty;accepted_qty;unit_cost_rub\nA1;10;#N/A;100\nA2;10;7;100 р.\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    assert mod.main(["--acceptance", str(acc), "--as-of", "2026-12-11", "--out-dir", str(out_dir)]) == 0
    data = json.loads((out_dir / "ovh_acceptance_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["shortage_rub"] == "300.00"
    assert data["summary"]["acceptance_rows_checked"] == 2


def test_ovh001_small_noise_below_tolerance_ignored(tmp_path: Path) -> None:
    cat = tmp_path / "cat.csv"
    cat.write_text("sku;real_l_cm;real_w_cm;real_h_cm;expected_fee_rub\nN1;20;10;10;50.00\n", encoding="utf-8")
    meas = tmp_path / "meas.csv"
    meas.write_text(
        "sku;measured_l_cm;measured_w_cm;measured_h_cm;actual_fee_rub;units\n"
        "N1;20.4;10.4;10.4;55.00;10\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    assert mod.main(["--measurements", str(meas), "--catalog", str(cat), "--out-dir", str(out_dir)]) == 0
    data = json.loads((out_dir / "ovh_acceptance_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["by_rule"]["OVH001"] == 0
    assert data["summary"]["total_claim_rub"] == "0.00"


def test_cli_help_exits_0_and_bad_args_exit_1(tmp_path: Path) -> None:
    assert mod.main(["--help"]) == 0
    assert mod.main(["--unknown-flag"]) == 1
    assert mod.main(["--acceptance"]) == 1


def test_csv_negative_numbers_not_prefixed(tmp_path: Path) -> None:
    if not (Path(__file__).resolve().parents[1] / "examples" / "sample_output").is_dir():
        pytest.skip("examples/sample_output omitted in public export")
    assert mod.sanitize_csv_cell("-6") == "-6"
    assert mod.sanitize_csv_cell("-12.50") == "-12.50"
    assert mod.sanitize_csv_cell(-3) == "-3"
    assert mod.sanitize_csv_cell("-2+3") == "'-2+3"
    assert mod.sanitize_csv_cell("=SUM(A1)") == "'=SUM(A1)"
    assert mod.sanitize_csv_cell("@cmd") == "'@cmd"
    with (SAMPLE_DIR / "ovh_acceptance_audit.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh, delimiter=";"))
    expired = [r for r in rows if r["document_id"] == "SUP-88350" and r["rule_id"] == "OVH004"]
    assert expired and expired[0]["days_left"] == "-6"


def test_r2_expanded_aliases_and_volume_inflation_without_fee_column(tmp_path: Path) -> None:
    assert mod._match_alias_for_header("Логистика и хранение", mod.MEASUREMENT_ALIASES) == "actual_fee_rub"
    assert mod._match_alias_for_header("Стоимость логистики, руб.", mod.MEASUREMENT_ALIASES) == "actual_fee_rub"
    assert mod._match_alias_for_header("Длина упаковки, мм", mod.MEASUREMENT_ALIASES) == "measured_l_cm"
    assert mod._match_alias_for_header("Ширина упаковки, см", mod.MEASUREMENT_ALIASES) == "measured_w_cm"
    assert mod._match_alias_for_header("Высота упаковки, мм", mod.MEASUREMENT_ALIASES) == "measured_h_cm"
    assert mod._match_alias_for_header("Артикул WB", mod.ACCEPTANCE_ALIASES) == "sku"
    assert mod._match_alias_for_header("Артикул Ozon", mod.ACCEPTANCE_ALIASES) == "sku"
    assert mod._match_alias_for_header("Артикул продавца", mod.ACCEPTANCE_ALIASES) == "sku"
    assert mod._match_alias_for_header("NM ID", mod.ACCEPTANCE_ALIASES) == "sku"

    cat = tmp_path / "cat.csv"
    cat.write_text("sku;real_l_cm;real_w_cm;real_h_cm\nP-NOFEE;10;10;10\n", encoding="utf-8")
    meas = tmp_path / "meas_nofee.csv"
    meas.write_text(
        "Артикул WB;Длина упаковки, мм;Ширина упаковки, мм;Высота упаковки, мм\n"
        "P-NOFEE;250;120;100\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_nofee"
    rc = mod.main(["--measurements", str(meas), "--catalog", str(cat), "--out-dir", str(out_dir), "--strict"])
    assert rc == 2
    data = json.loads((out_dir / "ovh_acceptance_audit.json").read_text(encoding="utf-8"))
    ovh001 = [f for f in data["findings"] if f["rule_id"] == "OVH001"]
    assert len(ovh001) == 1
    assert ovh001[0]["details"]["measured_liters"] == "3.000"
    assert ovh001[0]["details"]["real_liters"] == "1.000"


def test_r2_acceptance_without_identifier_column_exits_1(tmp_path: Path) -> None:
    acc = tmp_path / "acc_noid.csv"
    acc.write_text("Отгружено;Принято;Цена\n10;8;100\n", encoding="utf-8")
    assert mod.main(["--acceptance", str(acc), "--out-dir", str(tmp_path / "out")]) == 1


def test_r2_strict_ooxml_rph_skipped_in_shared_strings(tmp_path: Path) -> None:
    xlsx_path = tmp_path / "rph_acc.xlsx"
    ns_main = "http://purl.oclc.org/ooxml/spreadsheetml/main"
    ns_rel = "http://purl.oclc.org/ooxml/officeDocument/relationships"
    ns_pkg = "http://schemas.openxmlformats.org/package/2006/relationships"
    wb_xml = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<workbook xmlns="{ns_main}" xmlns:r="{ns_rel}">'
        '<sheets><sheet name="Acc" sheetId="1" r:id="rId1"/></sheets></workbook>'
    )
    rels_xml = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<Relationships xmlns="{ns_pkg}">'
        '<Relationship Id="rId1" Target="worksheets/acc.xml"/>'
        '</Relationships>'
    )
    ss_xml = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<sst xmlns="{ns_main}">'
        '<si><t>WB-123</t><rPh sb="0" eb="2"><t>RUBY</t></rPh></si>'
        '</sst>'
    )
    sheet_xml = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<worksheet xmlns="{ns_main}"><sheetData>'
        '<row r="1">'
        '<c r="A1" t="inlineStr"><is><t>NM ID</t></is></c>'
        '<c r="B1" t="inlineStr"><is><t>Отгружено</t></is></c>'
        '<c r="C1" t="inlineStr"><is><t>Принято</t></is></c>'
        '<c r="D1" t="inlineStr"><is><t>Цена</t></is></c>'
        '</row>'
        '<row r="2">'
        '<c r="A2" t="s"><v>0</v></c>'
        '<c r="B2"><v>10</v></c>'
        '<c r="C2"><v>8</v></c>'
        '<c r="D2"><v>100</v></c>'
        '</row>'
        '</sheetData></worksheet>'
    )
    with zipfile.ZipFile(xlsx_path, "w") as zf:
        zf.writestr("xl/workbook.xml", wb_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        zf.writestr("xl/worksheets/acc.xml", sheet_xml)

    out_dir = tmp_path / "out_rph"
    assert mod.main(["--acceptance", str(xlsx_path), "--as-of", "2026-12-11", "--out-dir", str(out_dir)]) == 0
    data = json.loads((out_dir / "ovh_acceptance_audit.json").read_text(encoding="utf-8"))
    assert data["findings"][0]["sku"] == "WB-123"
    assert data["summary"]["shortage_rub"] == "200.00"
