from __future__ import annotations

import csv
import json
import sys
import zipfile
from decimal import Decimal
from pathlib import Path

import pytest

PRODUCT_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = PRODUCT_DIR.parents[1]
SCRIPTS_DIR = PRODUCT_DIR / "scripts"
PUBLISHING_DIR = REPO_ROOT / "publishing"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
if str(PUBLISHING_DIR) not in sys.path:
    sys.path.insert(0, str(PUBLISHING_DIR))

import audit_courier_cod as mod
try:
    import publish_gitverse
except ImportError:
    publish_gitverse = None  # type: ignore[assignment]


def _write_csv(path: Path, headers: list[str], rows: list[list[str]], *, encoding: str = "utf-8-sig", delimiter: str = ";") -> Path:
    lines = [delimiter.join(headers)]
    for row in rows:
        lines.append(delimiter.join(row))
    path.write_bytes(("\n".join(lines) + "\n").encode(encoding))
    return path


def _write_minimal_xlsx(path: Path, rows: list[list[str]]) -> Path:
    """Create a valid minimal .xlsx workbook using Python stdlib zipfile only."""
    shared_strings: list[str] = []
    ss_index: dict[str, int] = {}

    def _get_ss(val: str) -> int:
        if val not in ss_index:
            ss_index[val] = len(shared_strings)
            shared_strings.append(val)
        return ss_index[val]

    def _col_name(idx: int) -> str:
        name = ""
        n = idx + 1
        while n > 0:
            n, rem = divmod(n - 1, 26)
            name = chr(ord("A") + rem) + name
        return name

    row_xml_parts: list[str] = []
    for r_idx, row in enumerate(rows, start=1):
        cells_xml: list[str] = []
        for c_idx, val in enumerate(row):
            if val == "":
                continue
            ref = f"{_col_name(c_idx)}{r_idx}"
            s_idx = _get_ss(val)
            cells_xml.append(f'<c r="{ref}" t="s"><v>{s_idx}</v></c>')
        row_xml_parts.append(f'<row r="{r_idx}">{"".join(cells_xml)}</row>')

    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(row_xml_parts)}</sheetData>'
        "</worksheet>"
    )
    ss_items = "".join(
        f"<si><t>{s.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')}</t></si>"
        for s in shared_strings
    )
    ss_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f"{ss_items}</sst>"
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets>'
        "</workbook>"
    )
    content_types = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        '<Override PartName="/xl/sharedStrings.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>'
        "</Types>"
    )

    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)
    return path


def test_rpo_checksum_math() -> None:
    assert mod.compute_rpo_check_digit("1400518012345") == 0
    assert mod.compute_rpo_check_digit("8008519023456") == 1
    assert mod.compute_rpo_check_digit("1090124567890") == 0
    assert mod.validate_rpo_checksum("14005180123450") is True
    assert mod.validate_rpo_checksum("80085190234561") is True
    assert mod.validate_rpo_checksum("80085190234569") is False
    assert mod.validate_rpo_checksum("1400518012345") is False


def test_cod001_scientific_notation_corruption(tmp_path: Path) -> None:
    carrier = _write_csv(
        tmp_path / "carrier.csv",
        ["Номер заказа", "Трек-номер", "Служба доставки", "Город", "Статус доставки", "Наложенный платёж", "Перечислено", "Тариф доставки", "Комиссия НП"],
        [
            ["ORD-1", "1,40051E+13", "Почта России", "Москва", "Вручен", "3000,00", "2600,00", "310,00", "90,00"],
            ["ORD-2", "8.0085E+13", "Почта России", "Казань", "Вручен", "2500,00", "2150,00", "275,00", "75,00"],
        ],
    )
    orders = _write_csv(
        tmp_path / "orders.csv",
        ["Номер заказа", "Статус заказа", "Сумма заказа", "Себестоимость"],
        [
            ["ORD-1", "Выполнен", "3000,00", "1500,00"],
            ["ORD-2", "Выполнен", "2500,00", "1200,00"],
        ],
    )
    report = mod.audit_courier_cod(carrier, orders)
    cod001 = [f for f in report["findings"] if f["rule_id"] == "COD001"]
    assert len(cod001) == 2
    assert all(f["severity"] == "critical" for f in cod001)


def test_cod001_invalid_rpo_checksum(tmp_path: Path) -> None:
    carrier = _write_csv(
        tmp_path / "carrier.csv",
        ["order_id", "tracking", "carrier", "city", "status", "expected_cod", "payout", "delivery_fee"],
        [
            ["ORD-10", "80085190234569", "Почта России", "Пермь", "Вручен", "4000.00", "3600.00", "400.00"],
            ["ORD-11", "80085190234561", "Почта России", "Пермь", "Вручен", "4000.00", "3600.00", "400.00"],
        ],
    )
    orders = _write_csv(
        tmp_path / "orders.csv",
        ["order_id", "crm_status", "order_amount", "cogs"],
        [
            ["ORD-10", "Выполнен", "4000.00", "2000.00"],
            ["ORD-11", "Выполнен", "4000.00", "2000.00"],
        ],
    )
    report = mod.audit_courier_cod(carrier, orders)
    cod001 = [f for f in report["findings"] if f["rule_id"] == "COD001"]
    assert len(cod001) == 1
    assert cod001[0]["order_id"] == "ORD-10"


def test_cod002_payout_shortfall_and_tolerance(tmp_path: Path) -> None:
    carrier = _write_csv(
        tmp_path / "carrier.csv",
        ["order_id", "tracking", "carrier", "city", "status", "expected_cod", "payout", "delivery_fee", "cod_commission"],
        [
            # Shortfall of 500.55 RUB (> 1.00 RUB tolerance) -> triggers COD002
            ["ORD-20", "1542000001", "СДЭК", "Москва", "Доставлен", "5000.00", "4099.45", "300.00", "100.00"],
            # Difference of 0.80 RUB (<= 1.00 RUB tolerance) -> no COD002
            ["ORD-21", "1542000002", "СДЭК", "Москва", "Доставлен", "5000.00", "4599.20", "300.00", "100.00"],
        ],
    )
    orders = _write_csv(
        tmp_path / "orders.csv",
        ["order_id", "crm_status", "order_amount", "cogs"],
        [
            ["ORD-20", "Выполнен", "5000.00", "2000.00"],
            ["ORD-21", "Выполнен", "5000.00", "2000.00"],
        ],
    )
    report = mod.audit_courier_cod(carrier, orders)
    cod002 = [f for f in report["findings"] if f["rule_id"] == "COD002"]
    assert len(cod002) == 1
    assert cod002[0]["order_id"] == "ORD-20"
    assert cod002[0]["impact_rub"] == "500.55"
    assert report["summary"]["total_cod_shortfall_rub"] == "500.55"


def test_cod002_zero_payout_on_paid_cod(tmp_path: Path) -> None:
    carrier = _write_csv(
        tmp_path / "carrier.csv",
        ["order_id", "tracking", "carrier", "city", "status", "expected_cod", "payout", "delivery_fee"],
        [["ORD-30", "BBX-12345", "Boxberry", "Сочи", "Вручен", "3200.00", "0.00", "350.00"]],
    )
    orders = _write_csv(
        tmp_path / "orders.csv",
        ["order_id", "crm_status", "order_amount", "cogs"],
        [["ORD-30", "Выполнен", "3200.00", "1200.00"]],
    )
    report = mod.audit_courier_cod(carrier, orders)
    cod002 = [f for f in report["findings"] if f["rule_id"] == "COD002"]
    assert len(cod002) == 1
    assert cod002[0]["severity"] == "critical"
    assert cod002[0]["impact_rub"] == "2850.00"


def test_cod003_status_desync_both_directions(tmp_path: Path) -> None:
    carrier = _write_csv(
        tmp_path / "carrier.csv",
        ["order_id", "tracking", "carrier", "city", "status", "expected_cod", "payout", "delivery_fee"],
        [
            ["ORD-40", "1542000040", "СДЭК", "Самара", "Вручен", "4000.00", "3600.00", "400.00"],
            ["ORD-41", "14005180123450", "Почта России", "Уфа", "Не востребован", "4000.00", "0.00", "0.00"],
        ],
    )
    orders = _write_csv(
        tmp_path / "orders.csv",
        ["order_id", "crm_status", "order_amount", "cogs"],
        [
            ["ORD-40", "Отменён", "4000.00", "1800.00"],
            ["ORD-41", "Выполнен", "4000.00", "1800.00"],
        ],
    )
    report = mod.audit_courier_cod(carrier, orders)
    cod003 = [f for f in report["findings"] if f["rule_id"] == "COD003"]
    assert len(cod003) == 2
    assert {f["order_id"] for f in cod003} == {"ORD-40", "ORD-41"}
    assert all(f["severity"] == "high" for f in cod003)


def test_cod004_non_redemption_double_tariff_aggregation(tmp_path: Path) -> None:
    carrier = _write_csv(
        tmp_path / "carrier.csv",
        ["order_id", "tracking", "carrier", "city", "status", "expected_cod", "payout", "delivery_fee", "storage_fee", "return_fee"],
        [
            ["ORD-50", "1542000050", "СДЭК", "Екатеринбург", "Возврат", "5000.00", "0.00", "450.50", "100.25", "450.50"],
            ["ORD-51", "1542000051", "СДЭК", "Екатеринбург", "Возврат", "3000.00", "0.00", "320.00", "50.00", "320.00"],
            ["ORD-52", "14005180123450", "Почта России", "Новосибирск", "Не востребован", "4200.00", "0.00", "410.00", "140.00", "410.00"],
        ],
    )
    orders = _write_csv(
        tmp_path / "orders.csv",
        ["order_id", "crm_status", "order_amount", "cogs"],
        [
            ["ORD-50", "Возврат", "5000.00", "2500.00"],
            ["ORD-51", "Возврат", "3000.00", "1500.00"],
            ["ORD-52", "Возврат", "4200.00", "2000.00"],
        ],
    )
    report = mod.audit_courier_cod(carrier, orders)
    cod004 = [f for f in report["findings"] if f["rule_id"] == "COD004"]
    assert len(cod004) == 3
    # 1001.25 + 690.00 + 960.00 = 2651.25
    assert report["summary"]["total_non_redemption_loss_rub"] == "2651.25"
    by_carrier = {r["carrier"]: r["loss_rub"] for r in report["non_redemption_by_carrier"]}
    assert by_carrier["СДЭК"] == "1691.25"
    assert by_carrier["Почта России"] == "960.00"
    by_city = {r["city"]: r["loss_rub"] for r in report["non_redemption_by_city"]}
    assert by_city["Екатеринбург"] == "1691.25"
    assert by_city["Новосибирск"] == "960.00"


def test_cod005_excessive_delivery_share_and_negative_margin(tmp_path: Path) -> None:
    carrier = _write_csv(
        tmp_path / "carrier.csv",
        ["order_id", "tracking", "carrier", "city", "status", "expected_cod", "payout", "delivery_fee"],
        [
            # Share = 600 / 2000 = 30.00% (> 25.0%), margin = 2000 - 1000 - 600 = +400
            ["ORD-60", "BBX-60", "Boxberry", "Хабаровск", "Доставлен", "2000.00", "1400.00", "600.00"],
            # Share = 400 / 2000 = 20.00% (<= 25.0%), margin = 2000 - 1750 - 400 = -150.00
            ["ORD-61", "BBX-61", "Boxberry", "Москва", "Доставлен", "2000.00", "1600.00", "400.00"],
        ],
    )
    orders = _write_csv(
        tmp_path / "orders.csv",
        ["order_id", "crm_status", "order_amount", "cogs"],
        [
            ["ORD-60", "Выполнен", "2000.00", "1000.00"],
            ["ORD-61", "Выполнен", "2000.00", "1750.00"],
        ],
    )
    report = mod.audit_courier_cod(carrier, orders, max_delivery_share_pct=Decimal("25.0"))
    cod005 = [f for f in report["findings"] if f["rule_id"] == "COD005"]
    assert len(cod005) == 2
    assert all(f["severity"] == "medium" for f in cod005)
    assert report["summary"]["total_negative_margin_loss_rub"] == "150.00"


def test_stdlib_xlsx_reader_and_cp1251_csv(tmp_path: Path) -> None:
    xlsx_path = _write_minimal_xlsx(
        tmp_path / "carrier.xlsx",
        [
            ["Номер заказа", "Трек-номер", "Служба доставки", "Город", "Статус доставки", "Наложенный платёж", "Перечислено", "Тариф доставки"],
            ["ORD-70", "14005180123450", "Почта России", "Тверь", "Вручен", "5000,00", "4500,00", "500,00"],
            ["ORD-71", "1,40051E+13", "Почта России", "Тула", "Вручен", "3000,00", "2700,00", "300,00"],
        ],
    )
    orders_cp1251 = _write_csv(
        tmp_path / "orders_cp1251.csv",
        ["Номер заказа", "Статус заказа", "Сумма заказа", "Себестоимость"],
        [
            ["ORD-70", "Выполнен", "5000,00", "2500,00"],
            ["ORD-71", "Выполнен", "3000,00", "1400,00"],
        ],
        encoding="cp1251",
        delimiter=";",
    )
    report = mod.audit_courier_cod(xlsx_path, orders_cp1251)
    assert report["meta"]["carrier_format"]["format"] == "xlsx"
    assert report["meta"]["orders_format"]["encoding"] == "cp1251"
    assert report["summary"]["carrier_rows_analyzed"] == 2
    assert report["summary"]["rules_triggered"] == {"COD001": 1}


def test_cli_clean_pass_exit_0_with_strict(tmp_path: Path) -> None:
    carrier = _write_csv(
        tmp_path / "carrier.csv",
        ["Номер заказа", "Трек-номер", "Служба доставки", "Город", "Статус доставки", "Наложенный платёж", "Перечислено", "Тариф доставки", "Комиссия НП"],
        [["ORD-80", "14005180123450", "Почта России", "Москва", "Вручен", "5000,00", "4500,00", "350,00", "150,00"]],
    )
    orders = _write_csv(
        tmp_path / "orders.csv",
        ["Номер заказа", "Статус заказа", "Сумма заказа", "Себестоимость"],
        [["ORD-80", "Выполнен", "5000,00", "2500,00"]],
    )
    out_dir = tmp_path / "out"
    code = mod.main(["--carrier", str(carrier), "--orders", str(orders), "--out-dir", str(out_dir), "--strict"])
    assert code == 0
    assert (out_dir / "courier_cod_audit.json").exists()
    assert (out_dir / "courier_cod_audit.md").exists()
    assert (out_dir / "courier_cod_audit.csv").exists()


def test_cli_strict_exit_2_on_critical_or_high(tmp_path: Path) -> None:
    carrier = PRODUCT_DIR / "examples" / "carrier_cod_registry.csv"
    orders = PRODUCT_DIR / "examples" / "crm_orders.csv"
    out_dir = tmp_path / "out_strict"
    code = mod.main(["--carrier", str(carrier), "--orders", str(orders), "--out-dir", str(out_dir), "--strict"])
    assert code == 2
    data = json.loads((out_dir / "courier_cod_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["critical_count"] > 0
    assert data["summary"]["high_count"] > 0


def test_cli_strict_exit_0_when_only_medium_findings(tmp_path: Path) -> None:
    carrier = _write_csv(
        tmp_path / "carrier.csv",
        ["order_id", "tracking", "carrier", "city", "status", "expected_cod", "payout", "delivery_fee"],
        [["ORD-90", "BBX-90", "Boxberry", "Магадан", "Доставлен", "2000.00", "1400.00", "600.00"]],
    )
    orders = _write_csv(
        tmp_path / "orders.csv",
        ["order_id", "crm_status", "order_amount", "cogs"],
        [["ORD-90", "Выполнен", "2000.00", "1000.00"]],
    )
    out_dir = tmp_path / "out_med"
    code = mod.main(["--carrier", str(carrier), "--orders", str(orders), "--out-dir", str(out_dir), "--strict"])
    assert code == 0


def test_cli_invalid_input_exit_1(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.csv"
    orders = PRODUCT_DIR / "examples" / "crm_orders.csv"
    code = mod.main(["--carrier", str(missing), "--orders", str(orders), "--out-dir", str(tmp_path / "out")])
    assert code == 1


def test_csv_formula_injection_protection(tmp_path: Path) -> None:
    carrier = _write_csv(
        tmp_path / "carrier.csv",
        ["order_id", "tracking", "carrier", "city", "status", "expected_cod", "payout", "delivery_fee"],
        [
            ["=CMD|' /C calc'!A0", "1,40051E+13", "+HYPERLINK(\"http://evil\")", "@SUM(1+1)", "Вручен", "3000.00", "0.00", "300.00"],
            ["-2+3", "80085190234569", "Почта России", "Москва", "Вручен", "3000.00", "2700.00", "300.00"],
        ],
    )
    orders = _write_csv(
        tmp_path / "orders.csv",
        ["order_id", "crm_status", "order_amount", "cogs"],
        [
            ["=CMD|' /C calc'!A0", "Выполнен", "3000.00", "1500.00"],
            ["-2+3", "Выполнен", "3000.00", "1500.00"],
        ],
    )
    out_dir = tmp_path / "out_csv"
    code = mod.main(["--carrier", str(carrier), "--orders", str(orders), "--out-dir", str(out_dir)])
    assert code == 0
    csv_path = out_dir / "courier_cod_audit.csv"
    with csv_path.open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh, delimiter=";"))
    assert len(rows) >= 3
    order_ids = {r["order_id"] for r in rows}
    assert "'=CMD|' /C calc'!A0" in order_ids
    assert "'-2+3" in order_ids
    carriers = {r["carrier"] for r in rows}
    assert "'+HYPERLINK(\"http://evil\")" in carriers
    cities = {r["city"] for r in rows}
    assert "'@SUM(1+1)" in cities


def test_publish_gitverse_render_manifests() -> None:
    if publish_gitverse is None:
        pytest.skip("publishing/ not present in standalone public export")
    templates_dir = PUBLISHING_DIR / "courier-route-delivery-cost-audit"
    rendered = publish_gitverse.render_manifests(
        templates_dir,
        "Nvd147",
        skill_slug="courier-route-delivery-cost-audit",
    )
    assert set(rendered.keys()) == {"ru", "en"}
    for locale in ("ru", "en"):
        assert rendered[locale]["name"] == "courier-route-delivery-cost-audit"
        assert rendered[locale]["author"] == "Nvd147"
        assert rendered[locale]["skill_link"] == "Nvd147/agent-skills/courier-route-delivery-cost-audit"
        saved_path = templates_dir / "rendered" / locale / "courier-route-delivery-cost-audit.json"
        assert saved_path.exists()
        assert json.loads(saved_path.read_text(encoding="utf-8")) == rendered[locale]


def test_russian_post_word_boundaries_alphanumeric_typo_and_tracking_mismatch(tmp_path: Path) -> None:
    assert mod._is_russian_post_carrier("СДЭК Экспресс") is False
    assert mod._is_russian_post_carrier("Пони Экспресс") is False
    assert mod._is_russian_post_carrier("Почта России") is True
    assert mod._is_russian_post_carrier("ПР") is True

    carrier = _write_csv(
        tmp_path / "carrier.csv",
        ["order_id", "tracking", "carrier", "city", "status", "expected_cod", "payout", "delivery_fee"],
        [
            # Non-Russian Post 14-digit tracking MUST NOT fail RPO mod-10 checksum
            ["ORD-SDEK", "12345678901239", "СДЭК Экспресс", "Москва", "Вручен", "3000.00", "2700.00", "300.00"],
            # Russian Post alphanumeric SHPI typo (letter O instead of 0) -> COD001
            ["ORD-TYPO", "1400518O123450", "Почта России", "Москва", "Вручен", "3000.00", "2700.00", "300.00"],
            # CRM-vs-Carrier tracking mismatch -> COD001
            ["ORD-MISM", "1542000111", "Boxberry", "Москва", "Вручен", "3000.00", "2700.00", "300.00"],
        ],
    )
    orders = _write_csv(
        tmp_path / "orders.csv",
        ["order_id", "tracking", "crm_status", "order_amount", "cogs"],
        [
            ["ORD-SDEK", "12345678901239", "Выполнен", "3000.00", "1500.00"],
            ["ORD-TYPO", "14005180123450", "Выполнен", "3000.00", "1500.00"],
            ["ORD-MISM", "1542000999", "Выполнен", "3000.00", "1500.00"],
        ],
    )
    report = mod.audit_courier_cod(carrier, orders)
    cod001 = {f["order_id"]: f for f in report["findings"] if f["rule_id"] == "COD001"}
    assert "ORD-SDEK" not in cod001
    assert "ORD-TYPO" in cod001
    assert "ORD-MISM" in cod001


def test_full_outer_join_missing_crm_cod_and_expected_cod_vs_crm_amount(tmp_path: Path) -> None:
    carrier = _write_csv(
        tmp_path / "carrier.csv",
        ["order_id", "tracking", "carrier", "city", "status", "expected_cod", "payout", "delivery_fee"],
        [
            # Carrier understated expected_cod (3000) vs CRM order_amount (5000) -> COD002 for 2000.00
            ["ORD-UNDER", "1542001", "СДЭК", "Москва", "Вручен", "3000.00", "2700.00", "300.00"],
        ],
    )
    orders = _write_csv(
        tmp_path / "orders.csv",
        ["order_id", "tracking", "crm_status", "order_amount", "cogs", "payment_method", "carrier", "city"],
        [
            ["ORD-UNDER", "1542001", "Выполнен", "5000.00", "2000.00", "Наложенный платёж", "СДЭК", "Москва"],
            # Shipped/delivered CRM COD order missing from carrier payout act -> CRITICAL COD002
            ["ORD-MISSING", "1542002", "Доставлен", "4200.00", "1800.00", "Наложенный платёж", "СДЭК", "Казань"],
            # Cancelled CRM order missing from carrier -> NOT COD002
            ["ORD-CANCEL", "1542003", "Отменён", "2500.00", "1000.00", "Наложенный платёж", "СДЭК", "Казань"],
            # Prepaid CRM order missing from carrier COD payout act -> NOT COD002
            ["ORD-PREPAID", "1542004", "Выполнен", "3100.00", "1200.00", "Предоплата онлайн", "СДЭК", "Москва"],
        ],
    )
    report = mod.audit_courier_cod(carrier, orders)
    cod002 = {f["order_id"]: f for f in report["findings"] if f["rule_id"] == "COD002"}
    assert set(cod002.keys()) == {"ORD-UNDER", "ORD-MISSING"}
    assert cod002["ORD-UNDER"]["impact_rub"] == "2000.00"
    assert cod002["ORD-MISSING"]["impact_rub"] == "4200.00"
    assert cod002["ORD-MISSING"]["severity"] == "critical"


def test_preamble_itogo_skip_and_date_column_does_not_hijack_order_id(tmp_path: Path) -> None:
    carrier = tmp_path / "carrier_preamble.csv"
    carrier.write_text(
        "ООО СДЭК-Глобал;;;;;;;\n"
        "Реестр наложенных платежей за Декабрь 2026;;;;;;;\n"
        "Дата заказа;Заказ №;Трек-номер;Служба доставки;Город;Статус доставки;Наложенный платёж;Перечислено;Тариф доставки\n"
        "2026-12-01;ORD-P1;1542009;СДЭК;Москва;Вручен;4000,00;3600,00;400,00\n"
        "Итого;;;;;;4000,00;3600,00;400,00\n",
        encoding="utf-8-sig",
    )
    orders = tmp_path / "orders_preamble.csv"
    orders.write_text(
        "Выгрузка CRM;;;;\n"
        "Дата заказа;Заказ №;Статус заказа;Сумма заказа;Себестоимость\n"
        "2026-12-01;ORD-P1;Выполнен;4000,00;2000,00\n"
        "Всего;;;4000,00;2000,00\n",
        encoding="utf-8-sig",
    )
    report = mod.audit_courier_cod(carrier, orders)
    assert report["summary"]["carrier_rows_analyzed"] == 1
    assert report["summary"]["crm_orders_loaded"] == 1
    assert report["orders"][0]["order_id"] == "ORD-P1"
    assert report["findings"] == []


def test_partial_delivery_excluded_returned_expected_cod_and_russian_purchase_price_term(tmp_path: Path) -> None:
    carrier = _write_csv(
        tmp_path / "carrier.csv",
        ["order_id", "tracking", "carrier", "city", "status", "expected_cod", "payout", "delivery_fee", "return_fee"],
        [
            # Partial redemption: customer paid 2500 of 5000 -> NO false full-shortfall COD002
            ["ORD-PART", "BBX-1", "Boxberry", "Москва", "Частичное вручение", "5000.00", "2200.00", "300.00", "0.00"],
            # Returned order: MUST be excluded from total_expected_cod
            ["ORD-RET", "BBX-2", "Boxberry", "Москва", "Возврат", "4000.00", "0.00", "300.00", "300.00"],
            # Negative margin order: message must use "закупочная цена", NOT "COGS"
            ["ORD-NEG", "BBX-3", "Boxberry", "Москва", "Вручен", "2000.00", "1600.00", "400.00", "0.00"],
        ],
    )
    orders = _write_csv(
        tmp_path / "orders.csv",
        ["order_id", "crm_status", "order_amount", "cogs"],
        [
            ["ORD-PART", "Выполнен", "5000.00", "2000.00"],
            ["ORD-RET", "Возврат", "4000.00", "2000.00"],
            ["ORD-NEG", "Выполнен", "2000.00", "1800.00"],
        ],
    )
    report = mod.audit_courier_cod(carrier, orders)
    cod002 = [f for f in report["findings"] if f["rule_id"] == "COD002"]
    assert cod002 == []
    # total_expected_cod = 5000 + 2000 = 7000.00 (4000 returned excluded)
    assert report["summary"]["total_expected_cod_rub"] == "7000.00"
    cod005 = [f for f in report["findings"] if f["rule_id"] == "COD005"]
    assert len(cod005) == 1
    assert "закупочная цена" in cod005[0]["message"]
    assert "COGS" not in cod005[0]["message"]


# ---------------------------------------------------------------------------
# Checklist #44 regression tests
# ---------------------------------------------------------------------------

_CARRIER_HDR = ["order_id", "tracking", "carrier", "city", "status", "expected_cod", "payout", "delivery_fee"]


def test_s10_check_digit_math() -> None:
    assert mod.compute_s10_check_digit("12345678") == 5
    assert mod.validate_s10_tracking("RA123456785RU") is True
    assert mod.validate_s10_tracking("ra 123456785 ru") is True
    assert mod.validate_s10_tracking("RA123456789RU") is False
    assert mod.validate_s10_tracking("RA12345678RU") is False


@pytest.mark.parametrize("carrier_name", ["СДЭК Экспресс", "Пони Экспресс", "СДЭК", "Boxberry"])
def test_rpo_checksum_not_applied_to_non_russian_post(tmp_path: Path, carrier_name: str) -> None:
    assert mod._is_russian_post_carrier(carrier_name) is False
    # 12345678901239 fails the RPO mod-10 checksum but must be ignored for non-Russian-Post carriers
    assert mod.validate_rpo_checksum("12345678901239") is False
    carrier = _write_csv(
        tmp_path / "carrier.csv",
        _CARRIER_HDR,
        [["ORD-X", "12345678901239", carrier_name, "Москва", "Вручен", "3000.00", "2700.00", "300.00"]],
    )
    orders = _write_csv(
        tmp_path / "orders.csv",
        ["order_id", "tracking", "crm_status", "order_amount", "purchase_price"],
        [["ORD-X", "12345678901239", "Выполнен", "3000.00", "1500.00"]],
    )
    report = mod.audit_courier_cod(carrier, orders)
    assert [f for f in report["findings"] if f["rule_id"] == "COD001"] == []


def test_rpo_checksum_applied_for_russian_post(tmp_path: Path) -> None:
    carrier = _write_csv(
        tmp_path / "carrier.csv",
        _CARRIER_HDR,
        [["ORD-RP", "12345678901239", "Почта России", "Москва", "Вручен", "3000.00", "2700.00", "300.00"]],
    )
    orders = _write_csv(
        tmp_path / "orders.csv",
        ["order_id", "crm_status", "order_amount", "purchase_price"],
        [["ORD-RP", "Выполнен", "3000.00", "1500.00"]],
    )
    report = mod.audit_courier_cod(carrier, orders)
    cod001 = [f for f in report["findings"] if f["rule_id"] == "COD001"]
    assert len(cod001) == 1
    assert "контрольную сумму" in cod001[0]["message"]


def test_cod001_international_s10_typo_flagged_and_valid_s10_passes(tmp_path: Path) -> None:
    carrier = _write_csv(
        tmp_path / "carrier.csv",
        _CARRIER_HDR,
        [
            ["ORD-S10-BAD", "RA123456789RU", "Почта России", "Тюмень", "Вручен", "2900.00", "2600.00", "300.00"],
            ["ORD-S10-OK", "RA123456785RU", "Почта России", "Тюмень", "Вручен", "2900.00", "2600.00", "300.00"],
            # RU-suffixed S10 is validated even if the carrier column is empty/unknown
            ["ORD-S10-RU", "RA123456789RU", "", "Тюмень", "Вручен", "2900.00", "2600.00", "300.00"],
        ],
    )
    orders = _write_csv(
        tmp_path / "orders.csv",
        ["order_id", "crm_status", "order_amount", "purchase_price"],
        [
            ["ORD-S10-BAD", "Выполнен", "2900.00", "1400.00"],
            ["ORD-S10-OK", "Выполнен", "2900.00", "1400.00"],
            ["ORD-S10-RU", "Выполнен", "2900.00", "1400.00"],
        ],
    )
    report = mod.audit_courier_cod(carrier, orders)
    cod001 = {f["order_id"]: f for f in report["findings"] if f["rule_id"] == "COD001"}
    assert set(cod001) == {"ORD-S10-BAD", "ORD-S10-RU"}
    assert "S10" in cod001["ORD-S10-BAD"]["message"]
    assert cod001["ORD-S10-BAD"]["severity"] == "critical"


def test_cod001_crm_vs_carrier_tracking_mismatch_message(tmp_path: Path) -> None:
    carrier = _write_csv(
        tmp_path / "carrier.csv",
        _CARRIER_HDR,
        [["ORD-M", "1542000111", "СДЭК", "Москва", "Вручен", "3000.00", "2700.00", "300.00"]],
    )
    orders = _write_csv(
        tmp_path / "orders.csv",
        ["order_id", "tracking", "crm_status", "order_amount", "purchase_price"],
        [["ORD-M", "1542000999", "Выполнен", "3000.00", "1500.00"]],
    )
    report = mod.audit_courier_cod(carrier, orders)
    cod001 = [f for f in report["findings"] if f["rule_id"] == "COD001"]
    assert len(cod001) == 1
    assert "Расхождение трек-номера" in cod001[0]["message"]


@pytest.mark.parametrize(
    ("crm_status", "expected_flag"),
    [
        ("Доставлен", True),
        ("Отгружен", True),
        ("Отправлен", True),
        ("Выполнен", True),
        ("Новый", False),
        ("В сборке", False),
        ("Отменён", False),
    ],
)
def test_two_way_join_missing_from_act_only_delivered_or_shipped(
    tmp_path: Path, crm_status: str, expected_flag: bool
) -> None:
    carrier = _write_csv(
        tmp_path / "carrier.csv",
        _CARRIER_HDR,
        [["ORD-IN", "1542100", "СДЭК", "Москва", "Вручен", "3000.00", "2700.00", "300.00"]],
    )
    orders = _write_csv(
        tmp_path / "orders.csv",
        ["order_id", "tracking", "crm_status", "order_amount", "purchase_price", "payment_method"],
        [
            ["ORD-IN", "1542100", "Выполнен", "3000.00", "1500.00", "Наложенный платёж"],
            ["ORD-OUT", "1542101", crm_status, "4200.00", "1800.00", "Наложенный платёж"],
        ],
    )
    report = mod.audit_courier_cod(carrier, orders)
    missing = [f for f in report["findings"] if f["order_id"] == "ORD-OUT"]
    if expected_flag:
        assert len(missing) == 1
        assert missing[0]["rule_id"] == "COD002"
        assert missing[0]["severity"] == "critical"
        assert missing[0]["impact_rub"] == "4200.00"
        assert "отсутствует в реестре" in missing[0]["message"]
    else:
        assert missing == []


def test_two_way_join_matches_by_tracking_when_carrier_lacks_order_id(tmp_path: Path) -> None:
    carrier = _write_csv(
        tmp_path / "carrier.csv",
        ["Трек-номер", "Служба доставки", "Статус доставки", "Наложенный платёж", "Перечислено", "Тариф доставки"],
        [["1542200", "СДЭК", "Вручен", "3000,00", "2700,00", "300,00"]],
    )
    orders = _write_csv(
        tmp_path / "orders.csv",
        ["Номер заказа", "Трек-номер", "Статус заказа", "Сумма заказа", "Закупочная цена"],
        [["ORD-T", "1542200", "Выполнен", "3000,00", "1500,00"]],
    )
    report = mod.audit_courier_cod(carrier, orders)
    assert report["findings"] == []
    assert report["orders"][0]["order_id"] == "ORD-T"


def test_expected_cod_compared_to_crm_order_amount(tmp_path: Path) -> None:
    carrier = _write_csv(
        tmp_path / "carrier.csv",
        _CARRIER_HDR,
        # Carrier act shows 3000 NP and pays exactly 3000 - fees, but CRM order is 5000
        [["ORD-U", "1542300", "СДЭК", "Москва", "Вручен", "3000.00", "2700.00", "300.00"]],
    )
    orders = _write_csv(
        tmp_path / "orders.csv",
        ["order_id", "crm_status", "order_amount", "purchase_price", "payment_method"],
        [["ORD-U", "Выполнен", "5000.00", "2000.00", "Наложенный платёж"]],
    )
    report = mod.audit_courier_cod(carrier, orders)
    cod002 = [f for f in report["findings"] if f["rule_id"] == "COD002"]
    assert len(cod002) == 1
    assert cod002[0]["impact_rub"] == "2000.00"
    assert "заниженный НП" in cod002[0]["message"]


def test_header_scan_long_preamble_within_20_rows_and_itogo_skipped(tmp_path: Path) -> None:
    preamble = "".join(f"Строка шапки отчёта {i};;;;;\n" for i in range(15))
    carrier = tmp_path / "carrier.csv"
    carrier.write_text(
        preamble
        + "Дата заказа;Номер заказа;Трек-номер;Статус доставки;Наложенный платёж;Перечислено;Тариф доставки\n"
        + "01.12.2026;ORD-L1;1542400;Вручен;3000,00;2700,00;300,00\n"
        + "02.12.2026;ORD-L2;1542401;Вручен;2000,00;1800,00;200,00\n"
        + "Итого:;;;;5000,00;4500,00;500,00\n"
        + "Всего по реестру;;;;5000,00;4500,00;500,00\n",
        encoding="utf-8-sig",
    )
    orders = _write_csv(
        tmp_path / "orders.csv",
        ["Дата заказа", "Номер заказа", "Статус заказа", "Сумма заказа", "Закупочная цена"],
        [
            ["01.12.2026", "ORD-L1", "Выполнен", "3000,00", "1500,00"],
            ["02.12.2026", "ORD-L2", "Выполнен", "2000,00", "1000,00"],
            ["Итого", "", "", "5000,00", "2500,00"],
        ],
    )
    report = mod.audit_courier_cod(carrier, orders)
    assert report["summary"]["carrier_rows_analyzed"] == 2
    assert report["summary"]["crm_orders_loaded"] == 2
    assert {o["order_id"] for o in report["orders"]} == {"ORD-L1", "ORD-L2"}
    assert report["summary"]["total_expected_cod_rub"] == "5000.00"
    assert report["findings"] == []


def test_map_columns_exact_match_beats_substring_date_never_order_id() -> None:
    cols = mod.map_columns(["Дата заказа", "Номер заказа", "Сумма заказа"], mod.CRM_COLUMN_ALIASES)
    assert cols["order_id"] == "Номер заказа"
    assert cols["order_amount"] == "Сумма заказа"
    cols2 = mod.map_columns(["Дата заказа", "№ заказа"], mod.CARRIER_COLUMN_ALIASES)
    assert cols2["order_id"] == "№ заказа"
    cols3 = mod.map_columns(["Дата заказа", "Трек-номер"], mod.CARRIER_COLUMN_ALIASES)
    assert "order_id" not in cols3
    cols4 = mod.map_columns(["Сумма заказа", "Закупочная цена"], mod.CRM_COLUMN_ALIASES)
    assert cols4["purchase_price"] == "Закупочная цена"
    assert cols4["order_amount"] == "Сумма заказа"


@pytest.mark.parametrize("status", ["Частичное вручение", "Частичный выкуп", "Частично вручён"])
def test_partial_delivery_no_false_full_shortfall(tmp_path: Path, status: str) -> None:
    assert mod.normalize_carrier_status(status) == "partial_delivery"
    carrier = _write_csv(
        tmp_path / "carrier.csv",
        _CARRIER_HDR,
        [
            ["ORD-P", "BBX-P", "Boxberry", "Москва", status, "5000.00", "2200.00", "300.00"],
            ["ORD-P0", "BBX-P0", "Boxberry", "Москва", status, "5000.00", "0.00", "300.00"],
        ],
    )
    orders = _write_csv(
        tmp_path / "orders.csv",
        ["order_id", "crm_status", "order_amount", "purchase_price", "payment_method"],
        [
            ["ORD-P", "Выполнен", "5000.00", "2000.00", "Наложенный платёж"],
            ["ORD-P0", "Выполнен", "5000.00", "2000.00", "Наложенный платёж"],
        ],
    )
    report = mod.audit_courier_cod(carrier, orders)
    cod002 = {f["order_id"] for f in report["findings"] if f["rule_id"] == "COD002"}
    # Partial with real payout: no shortfall; partial with zero payout: still flagged
    assert cod002 == {"ORD-P0"}
    assert report["summary"]["total_cod_shortfall_rub"] == "5000.00"


def test_returned_orders_excluded_from_total_expected_cod(tmp_path: Path) -> None:
    carrier = _write_csv(
        tmp_path / "carrier.csv",
        _CARRIER_HDR,
        [
            ["ORD-D", "1542500", "СДЭК", "Москва", "Вручен", "3000.00", "2700.00", "300.00"],
            ["ORD-R1", "1542501", "СДЭК", "Москва", "Возврат", "4000.00", "0.00", "300.00"],
            ["ORD-R2", "1542502", "СДЭК", "Москва", "Не востребован", "1500.00", "0.00", "200.00"],
        ],
    )
    orders = _write_csv(
        tmp_path / "orders.csv",
        ["order_id", "crm_status", "order_amount", "purchase_price"],
        [
            ["ORD-D", "Выполнен", "3000.00", "1500.00"],
            ["ORD-R1", "Возврат", "4000.00", "2000.00"],
            ["ORD-R2", "Невыкуп", "1500.00", "700.00"],
        ],
    )
    report = mod.audit_courier_cod(carrier, orders)
    assert report["summary"]["total_expected_cod_rub"] == "3000.00"


def test_purchase_price_term_everywhere_user_facing(tmp_path: Path) -> None:
    carrier = PRODUCT_DIR / "examples" / "carrier_cod_registry.csv"
    orders = PRODUCT_DIR / "examples" / "crm_orders.csv"
    out_dir = tmp_path / "out_terms"
    assert mod.main(["--carrier", str(carrier), "--orders", str(orders), "--out-dir", str(out_dir)]) == 0
    data = json.loads((out_dir / "courier_cod_audit.json").read_text(encoding="utf-8"))
    assert all("purchase_price_rub" in o and "cogs_rub" not in o for o in data["orders"])
    texts = [
        (out_dir / "courier_cod_audit.json").read_text(encoding="utf-8"),
        (out_dir / "courier_cod_audit.md").read_text(encoding="utf-8"),
        (out_dir / "courier_cod_audit.csv").read_text(encoding="utf-8-sig"),
        (PRODUCT_DIR / "README.md").read_text(encoding="utf-8"),
        (PRODUCT_DIR / "SKILL.md").read_text(encoding="utf-8"),
    ]
    texts += [p.read_text(encoding="utf-8") for p in (PRODUCT_DIR / "examples" / "sample_output").glob("*")]
    texts += [p.read_text(encoding="utf-8") for p in (PUBLISHING_DIR / "courier-route-delivery-cost-audit").rglob("*.json")]
    for text in texts:
        assert "cogs" not in text.lower()
    assert "закупочная цена" in (PRODUCT_DIR / "README.md").read_text(encoding="utf-8")
    assert "закупочная цена" in (PRODUCT_DIR / "SKILL.md").read_text(encoding="utf-8")


def test_cli_help_exit_0_and_bad_args_exit_1(capsys: pytest.CaptureFixture[str]) -> None:
    assert mod.main(["--help"]) == 0
    assert mod.main([]) == 1
    assert mod.main(["--carrier", "x.csv"]) == 1
    assert mod.main(["--unknown-flag"]) == 1


def test_csv_sanitize_keeps_valid_negative_numbers() -> None:
    assert mod.sanitize_csv_cell("-150.00") == "-150.00"
    assert mod.sanitize_csv_cell("-150,50") == "-150,50"
    assert mod.sanitize_csv_cell("-2+3") == "'-2+3"
    assert mod.sanitize_csv_cell("-cmd") == "'-cmd"
    assert mod.sanitize_csv_cell("=1+1") == "'=1+1"
    assert mod.sanitize_csv_cell("+7") == "'+7"
    assert mod.sanitize_csv_cell("@x") == "'@x"


def test_examples_cover_checklist_and_sample_output_is_clean(tmp_path: Path) -> None:
    if not (Path(__file__).resolve().parents[1] / "examples" / "sample_output").is_dir():
        pytest.skip("examples/sample_output omitted in public export")
    carrier = PRODUCT_DIR / "examples" / "carrier_cod_registry.csv"
    orders = PRODUCT_DIR / "examples" / "crm_orders.csv"
    report = mod.audit_courier_cod(carrier, orders)
    by_order: dict[str, set[str]] = {}
    for f in report["findings"]:
        by_order.setdefault(f["order_id"], set()).add(f["rule_id"])
    assert "COD001" in by_order.get("ORD-1011", set())  # S10 typo
    assert "ORD-1012" not in by_order  # partial redemption, no false shortfall
    assert "ORD-1013" not in by_order  # "СДЭК Экспресс" is not Russian Post
    assert "COD002" in by_order.get("ORD-1014", set())  # missing from carrier act
    assert "ORD-1015" not in by_order  # new CRM order, not shipped yet
    assert report["summary"]["carrier_rows_analyzed"] == 13  # preamble and "Итого" skipped

    sample_dir = PRODUCT_DIR / "examples" / "sample_output"
    em_dash = chr(0x2014)
    for path in sample_dir.glob("*"):
        text = path.read_text(encoding="utf-8-sig")
        assert em_dash not in text
        assert "C:\\" not in text and "C:/" not in text and "\\\\" not in text
        assert "http" not in text
    sample = json.loads((sample_dir / "courier_cod_audit.json").read_text(encoding="utf-8"))
    assert sample["summary"] == report["summary"]


def test_r2_normalized_tracking_fallback_join_no_false_cod002(tmp_path: Path) -> None:
    carrier = _write_csv(
        tmp_path / "carrier.csv",
        ["tracking", "carrier", "city", "status", "expected_cod", "payout", "delivery_fee"],
        [
            ["1005-8899-01", "СДЭК", "Москва", "Вручен", "4000.00", "3700.00", "300.00"],
        ],
    )
    orders = _write_csv(
        tmp_path / "orders.csv",
        ["order_id", "tracking", "crm_status", "order_amount", "purchase_price", "payment_method"],
        [
            ["ORD-TR-1", "1005 8899 01", "Выполнен", "4000.00", "2000.00", "Наложенный платёж"],
        ],
    )
    report = mod.audit_courier_cod(carrier, orders)
    assert report["findings"] == []
    assert report["summary"]["total_expected_cod_rub"] == "4000.00"
    assert report["summary"]["total_cod_shortfall_rub"] == "0.00"
    assert len(report["orders"]) == 1
    assert report["orders"][0]["order_id"] == "ORD-TR-1"


def test_r2_strict_ooxml_multisheet_and_rph_skip(tmp_path: Path) -> None:
    xlsx_path = tmp_path / "carrier_multi.xlsx"
    ns_main = "http://purl.oclc.org/ooxml/spreadsheetml/main"
    ns_rel = "http://purl.oclc.org/ooxml/officeDocument/relationships"
    ns_pkg = "http://schemas.openxmlformats.org/package/2006/relationships"
    wb_xml = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<workbook xmlns="{ns_main}" xmlns:r="{ns_rel}">'
        '<sheets>'
        '<sheet name="Cover" sheetId="1" r:id="rId1"/>'
        '<sheet name="Registry" sheetId="2" r:id="rId2"/>'
        '</sheets></workbook>'
    )
    rels_xml = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<Relationships xmlns="{ns_pkg}">'
        '<Relationship Id="rId1" Target="worksheets/cover.xml"/>'
        '<Relationship Id="rId2" Target="worksheets/registry.xml"/>'
        '</Relationships>'
    )
    ss_xml = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<sst xmlns="{ns_main}">'
        '<si><t>ORD-X1</t><rPh sb="0" eb="1"><t>PHON</t></rPh></si>'
        '</sst>'
    )
    sheet1 = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<worksheet xmlns="{ns_main}"><sheetData>'
        '<row r="1"><c r="A1" t="inlineStr"><is><t>Титул</t></is></c></row>'
        '</sheetData></worksheet>'
    )
    sheet2 = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<worksheet xmlns="{ns_main}"><sheetData>'
        '<row r="1">'
        '<c r="A1" t="inlineStr"><is><t>Номер заказа</t></is></c>'
        '<c r="B1" t="inlineStr"><is><t>Трек-номер</t></is></c>'
        '<c r="C1" t="inlineStr"><is><t>Служба доставки</t></is></c>'
        '<c r="D1" t="inlineStr"><is><t>Статус</t></is></c>'
        '<c r="E1" t="inlineStr"><is><t>Наложенный платёж</t></is></c>'
        '<c r="F1" t="inlineStr"><is><t>Перечислено</t></is></c>'
        '<c r="G1" t="inlineStr"><is><t>Тариф доставки</t></is></c>'
        '</row>'
        '<row r="2">'
        '<c r="A2" t="s"><v>0</v></c>'
        '<c r="B2" t="inlineStr"><is><t>TRK-01</t></is></c>'
        '<c r="C2" t="inlineStr"><is><t>СДЭК</t></is></c>'
        '<c r="D2" t="inlineStr"><is><t>Вручен</t></is></c>'
        '<c r="E2"><v>3000</v></c>'
        '<c r="F2"><v>2700</v></c>'
        '<c r="G2"><v>300</v></c>'
        '</row>'
        '</sheetData></worksheet>'
    )
    with zipfile.ZipFile(xlsx_path, "w") as zf:
        zf.writestr("xl/workbook.xml", wb_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        zf.writestr("xl/worksheets/cover.xml", sheet1)
        zf.writestr("xl/worksheets/registry.xml", sheet2)

    orders = _write_csv(
        tmp_path / "orders.csv",
        ["order_id", "tracking", "crm_status", "order_amount", "purchase_price", "payment_method"],
        [["ORD-X1", "TRK-01", "Выполнен", "3000.00", "1500.00", "Наложенный платёж"]],
    )
    report = mod.audit_courier_cod(xlsx_path, orders)
    assert report["findings"] == []
    assert report["summary"]["total_expected_cod_rub"] == "3000.00"
