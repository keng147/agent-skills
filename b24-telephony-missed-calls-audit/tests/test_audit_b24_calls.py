from __future__ import annotations

import csv
import importlib.util
import json
import sys
import zipfile
from datetime import datetime, time
from decimal import Decimal
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
SKILL_DIR = Path(__file__).resolve().parents[1]
SCRIPT_PATH = SKILL_DIR / "scripts" / "audit_b24_calls.py"
PUBLISHING_DIR = REPO_ROOT / "publishing" / "b24-telephony-missed-calls-audit"

spec = importlib.util.spec_from_file_location("audit_b24_calls", SCRIPT_PATH)
assert spec is not None and spec.loader is not None
audit_mod = importlib.util.module_from_spec(spec)
sys.modules["audit_b24_calls"] = audit_mod
spec.loader.exec_module(audit_mod)


def _create_minimal_xlsx(path: Path, rows: list[list[str]]) -> None:
    """Create a valid minimal .xlsx archive using stdlib zipfile only."""
    shared_strings: list[str] = []
    ss_index: dict[str, int] = {}

    def _get_ss(val: str) -> int:
        if val not in ss_index:
            ss_index[val] = len(shared_strings)
            shared_strings.append(val)
        return ss_index[val]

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
                continue
            ref = f"{_col_letter(c_i)}{r_i}"
            # Store pure integers as numeric cells to test both numeric & shared string paths
            if val.isdigit():
                cells_xml.append(f'<c r="{ref}"><v>{val}</v></c>')
            else:
                s_idx = _get_ss(val)
                cells_xml.append(f'<c r="{ref}" t="s"><v>{s_idx}</v></c>')
        sheet_rows_xml.append(f'<row r="{r_i}">{"".join(cells_xml)}</row>')

    ss_items = "".join(
        f"<si><t>{s.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')}</t></si>"
        for s in shared_strings
    )
    shared_strings_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f"{ss_items}</sst>"
    )
    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(sheet_rows_xml)}</sheetData>'
        "</worksheet>"
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Calls" sheetId="1" r:id="rId1"/></sheets>'
        "</workbook>"
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )

    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/sharedStrings.xml", shared_strings_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)


def test_call001_unrecovered_and_decimal_lost_revenue(tmp_path: Path) -> None:
    cdr = tmp_path / "calls.csv"
    cdr.write_text(
        "timestamp,phone,direction,status,duration,manager,trunk\n"
        "2026-03-10 10:00:00,+79161234567,in,missed,0,Ivanov,SIP-1\n"
        "2026-03-10 10:05:00,8 (916) 123-45-67,in,missed,0,Ivanov,SIP-1\n"
        "2026-03-10 11:00:00,+79269876543,in,missed,0,Petrov,SIP-1\n"
        "2026-03-10 11:10:00,+79035554433,in,missed,0,Petrov,SIP-1\n"
        "2026-03-10 11:15:00,+79035554433,out,answered,45,Petrov,SIP-1\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = audit_mod.main(
        [
            "--input",
            str(cdr),
            "--avg-check",
            "12345.67",
            "--conv-rate",
            "0.175",
            "--out-dir",
            str(out_dir),
        ]
    )
    assert rc == 0
    report = json.loads((out_dir / "b24_calls_audit.json").read_text(encoding="utf-8"))
    # 2 unique unrecovered clients (+79161234567 missed twice counts as 1 unique client, +79269876543 counts as 1)
    assert report["summary"]["unrecovered_unique_clients"] == 2
    # 2 * 12345.67 * 0.175 = 4320.9845 -> ROUND_HALF_UP = 4320.98
    assert report["summary"]["estimated_lost_revenue_rub"] == "4320.98"
    call001 = [f for f in report["findings"] if f["rule_id"] == "CALL001"]
    assert len(call001) == 2
    assert all(f["severity"] == "critical" for f in call001)


def test_call002_sla_breach_and_exact_boundary(tmp_path: Path) -> None:
    cdr = tmp_path / "sla.csv"
    cdr.write_text(
        "timestamp;phone;direction;status;duration;manager;trunk\n"
        "10.03.2026 10:00:00;+79160000001;Входящий;Пропущенный;0;M1;T1\n"
        "10.03.2026 10:15:00;+79160000001;Исходящий;Принятый;60;M1;T1\n"
        "10.03.2026 11:00:00;+79160000002;Входящий;Пропущенный;0;M1;T1\n"
        "10.03.2026 11:15:01;+79160000002;Исходящий;Принятый;60;M1;T1\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = audit_mod.main(["--input", str(cdr), "--sla-minutes", "15", "--out-dir", str(out_dir)])
    assert rc == 0
    report = json.loads((out_dir / "b24_calls_audit.json").read_text(encoding="utf-8"))
    call002 = [f for f in report["findings"] if f["rule_id"] == "CALL002"]
    assert len(call002) == 1
    assert call002[0]["phone"] == "+7916***0002"
    assert report["summary"]["within_sla_episodes"] == 1
    assert report["summary"]["sla_breach_episodes"] == 1
    assert report["summary"]["sla_compliance_rate_pct"] == "50.00"


def test_off_hours_sla_boundary_math() -> None:
    ws, we = time(9, 0), time(19, 0)
    # Missed at 21:30 -> callback at 09:10 next day = 10 work min (600 sec)
    assert (
        audit_mod.calculate_work_seconds(
            datetime(2026, 3, 10, 21, 30, 0),
            datetime(2026, 3, 11, 9, 10, 0),
            ws,
            we,
        )
        == 600
    )
    # Missed at 21:30 -> callback at 09:20 next day = 20 work min (1200 sec)
    assert (
        audit_mod.calculate_work_seconds(
            datetime(2026, 3, 10, 21, 30, 0),
            datetime(2026, 3, 11, 9, 20, 0),
            ws,
            we,
        )
        == 1200
    )
    # Missed at 18:55 (5 min before close) -> callback at 09:08 next day (8 min after open) = 13 min (780 sec)
    assert (
        audit_mod.calculate_work_seconds(
            datetime(2026, 3, 10, 18, 55, 0),
            datetime(2026, 3, 11, 9, 8, 0),
            ws,
            we,
        )
        == 780
    )
    # Missed before work window 07:30 -> callback at 08:45 (still before window) = 0 sec
    assert (
        audit_mod.calculate_work_seconds(
            datetime(2026, 3, 10, 7, 30, 0),
            datetime(2026, 3, 10, 8, 45, 0),
            ws,
            we,
        )
        == 0
    )


def test_off_hours_sla_cli_end_to_end(tmp_path: Path) -> None:
    cdr = tmp_path / "night.csv"
    cdr.write_text(
        "timestamp,phone,direction,status,duration,manager,trunk\n"
        "2026-03-10 21:30:00,+79161111111,in,missed,0,M1,T1\n"
        "2026-03-11 09:10:00,+79161111111,out,answered,30,M1,T1\n"
        "2026-03-10 18:55:00,+79162222222,in,missed,0,M1,T1\n"
        "2026-03-11 09:15:00,+79162222222,out,answered,30,M1,T1\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = audit_mod.main(
        ["--input", str(cdr), "--sla-minutes", "15", "--work-hours", "09:00-19:00", "--out-dir", str(out_dir)]
    )
    assert rc == 0
    report = json.loads((out_dir / "b24_calls_audit.json").read_text(encoding="utf-8"))
    call002 = [f for f in report["findings"] if f["rule_id"] == "CALL002"]
    assert len(call002) == 1
    assert call002[0]["phone"] == "+7916***2222"


def test_call003_fake_short_callbacks(tmp_path: Path) -> None:
    cdr = tmp_path / "fake.csv"
    cdr.write_text(
        "timestamp,phone,direction,status,duration,manager,trunk\n"
        # Client 1: missed -> 5s outbound -> never served => CALL001 + CALL003
        "2026-03-10 10:00:00,+79161110001,in,missed,0,M1,T1\n"
        "2026-03-10 10:05:00,+79161110001,out,answered,5,M1,T1\n"
        # Client 2: missed -> 4s outbound -> 60s real outbound within SLA => NO CALL003, NO CALL001
        "2026-03-10 11:00:00,+79161110002,in,missed,0,M1,T1\n"
        "2026-03-10 11:02:00,+79161110002,out,answered,4,M1,T1\n"
        "2026-03-10 11:04:00,+79161110002,out,answered,60,M1,T1\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = audit_mod.main(["--input", str(cdr), "--out-dir", str(out_dir)])
    assert rc == 0
    report = json.loads((out_dir / "b24_calls_audit.json").read_text(encoding="utf-8"))
    call003 = [f for f in report["findings"] if f["rule_id"] == "CALL003"]
    assert len(call003) == 1
    assert call003[0]["severity"] == "high"
    assert call003[0]["phone"] == "+7916***0001"


def test_call004_frustrated_repeat_callers(tmp_path: Path) -> None:
    cdr = tmp_path / "repeat.csv"
    cdr.write_text(
        "timestamp,phone,direction,status,duration,manager,trunk\n"
        "2026-03-10 10:00:00,+79991112233,in,missed,0,M1,T1\n"
        "2026-03-10 10:03:00,+79991112233,in,missed,0,M1,T1\n"
        "2026-03-10 10:06:00,+79991112233,in,missed,0,M1,T1\n"
        "2026-03-10 10:10:00,+79991112233,in,answered,120,M1,T1\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = audit_mod.main(["--input", str(cdr), "--out-dir", str(out_dir)])
    assert rc == 0
    report = json.loads((out_dir / "b24_calls_audit.json").read_text(encoding="utf-8"))
    call004 = [f for f in report["findings"] if f["rule_id"] == "CALL004"]
    assert len(call004) == 1
    assert call004[0]["severity"] == "medium"
    assert "3 пропущенных" in call004[0]["metric_value"]


def test_call005_bottlenecks_and_min_threshold(tmp_path: Path) -> None:
    cdr = tmp_path / "bottleneck.csv"
    cdr.write_text(
        "timestamp,phone,direction,status,duration,manager,trunk\n"
        # Manager BadMgr: 5 inbound, 2 missed = 40% >= 20% -> CALL005
        "2026-03-10 14:01:00,+79160001001,in,missed,0,BadMgr,SIP-A\n"
        "2026-03-10 14:02:00,+79160001002,in,missed,0,BadMgr,SIP-A\n"
        "2026-03-10 14:03:00,+79160001003,in,answered,50,BadMgr,SIP-A\n"
        "2026-03-10 14:04:00,+79160001004,in,answered,50,BadMgr,SIP-A\n"
        "2026-03-10 14:05:00,+79160001005,in,answered,50,BadMgr,SIP-A\n"
        # Manager SmallMgr: 4 inbound, 2 missed = 50% but < 5 inbound -> NO CALL005 for SmallMgr
        "2026-03-10 15:01:00,+79160002001,in,missed,0,SmallMgr,SIP-B\n"
        "2026-03-10 15:02:00,+79160002002,in,missed,0,SmallMgr,SIP-B\n"
        "2026-03-10 15:03:00,+79160002003,in,answered,50,SmallMgr,SIP-B\n"
        "2026-03-10 15:04:00,+79160002004,in,answered,50,SmallMgr,SIP-B\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = audit_mod.main(["--input", str(cdr), "--out-dir", str(out_dir)])
    assert rc == 0
    report = json.loads((out_dir / "b24_calls_audit.json").read_text(encoding="utf-8"))
    call005 = [f for f in report["findings"] if f["rule_id"] == "CALL005"]
    managers_flagged = {f["manager"] for f in call005 if f["manager"]}
    trunks_flagged = {f["trunk"] for f in call005 if f["trunk"]}
    hours_flagged = {f["timestamp"] for f in call005 if f["timestamp"] != "-"}
    assert "BadMgr" in managers_flagged
    assert "SmallMgr" not in managers_flagged
    assert "SIP-A" in trunks_flagged
    assert "SIP-B" not in trunks_flagged
    assert "14:00-14:59" in hours_flagged
    assert "15:00-15:59" not in hours_flagged


def test_phone_masking_default_vs_no_mask(tmp_path: Path) -> None:
    cdr = tmp_path / "mask.csv"
    cdr.write_text(
        "timestamp,phone,direction,status,duration,manager,trunk\n"
        "2026-03-10 10:00:00,8 (916) 123-45-67,in,missed,0,M1,T1\n",
        encoding="utf-8",
    )
    out_masked = tmp_path / "out_masked"
    audit_mod.main(["--input", str(cdr), "--out-dir", str(out_masked)])
    rep_masked = json.loads((out_masked / "b24_calls_audit.json").read_text(encoding="utf-8"))
    assert rep_masked["findings"][0]["phone"] == "+7916***4567"
    assert "+79161234567" not in (out_masked / "b24_calls_audit.md").read_text(encoding="utf-8")

    out_plain = tmp_path / "out_plain"
    audit_mod.main(["--input", str(cdr), "--no-mask", "--out-dir", str(out_plain)])
    rep_plain = json.loads((out_plain / "b24_calls_audit.json").read_text(encoding="utf-8"))
    assert rep_plain["findings"][0]["phone"] == "+79161234567"
    assert "+79161234567" in (out_plain / "b24_calls_audit.md").read_text(encoding="utf-8")


def test_html_xls_cp1251_fixture(tmp_path: Path) -> None:
    xls_path = tmp_path / "mango_export.xls"
    html_content = (
        "<html><head><meta charset='windows-1251'></head><body>"
        "<table>"
        "<tr><th>Дата и время</th><th>Абонент</th><th>Направление</th><th>Статус</th><th>Длительность</th><th>Сотрудник</th><th>Линия</th></tr>"
        "<tr><td>10.03.2026 09:30:00</td><td>8 (916) 777-88-99</td><td>Входящий</td><td>Пропущенный</td><td>00:00:00</td><td>Сидоров В.</td><td>Mango-01</td></tr>"
        "<tr><td>10.03.2026 10:00:00</td><td>+7 916 777-88-99</td><td>Исходящий</td><td>Принятый</td><td>00:01:20</td><td>Сидоров В.</td><td>Mango-01</td></tr>"
        "</table></body></html>"
    )
    xls_path.write_bytes(html_content.encode("cp1251"))
    out_dir = tmp_path / "out_xls"
    rc = audit_mod.main(["--input", str(xls_path), "--sla-minutes", "15", "--out-dir", str(out_dir)])
    assert rc == 0
    report = json.loads((out_dir / "b24_calls_audit.json").read_text(encoding="utf-8"))
    assert report["source"]["format_encoding"] == "html-xls/cp1251"
    assert report["summary"]["total_calls"] == 2
    assert report["summary"]["sla_breach_episodes"] == 1
    assert report["findings"][0]["rule_id"] == "CALL002"
    assert report["findings"][0]["phone"] == "+7916***8899"


def test_stdlib_xlsx_fixture(tmp_path: Path) -> None:
    xlsx_path = tmp_path / "bitrix24_calls.xlsx"
    _create_minimal_xlsx(
        xlsx_path,
        [
            ["Дата звонка", "Телефон клиента", "Тип звонка", "Статус", "Длительность", "Ответственный", "SIP-линия"],
            ["10.03.2026 11:00:00", "+79165551122", "Входящий", "Не отвечен", "0", "Кузнецова О.", "B24-SIP"],
            ["10.03.2026 11:05:00", "+79165551122", "Исходящий", "Принятый", "3", "Кузнецова О.", "B24-SIP"],
        ],
    )
    out_dir = tmp_path / "out_xlsx"
    rc = audit_mod.main(["--input", str(xlsx_path), "--out-dir", str(out_dir)])
    assert rc == 0
    report = json.loads((out_dir / "b24_calls_audit.json").read_text(encoding="utf-8"))
    assert report["source"]["format_encoding"] == "xlsx-xml"
    rules = {f["rule_id"] for f in report["findings"]}
    assert rules == {"CALL001", "CALL003"}


def test_cp1251_csv_fixture(tmp_path: Path) -> None:
    csv_path = tmp_path / "sipuni_cp1251.csv"
    content = (
        "Дата;Телефон;Направление;Статус;Длительность;Менеджер;Линия\n"
        "10.03.2026 12:00:00;89031112233;Входящий;Пропущенный;0;Волков Д.;Sipuni-Main\n"
    )
    csv_path.write_bytes(content.encode("cp1251"))
    out_dir = tmp_path / "out_cp1251"
    rc = audit_mod.main(["--input", str(csv_path), "--out-dir", str(out_dir)])
    assert rc == 0
    report = json.loads((out_dir / "b24_calls_audit.json").read_text(encoding="utf-8"))
    assert report["source"]["format_encoding"] == "cp1251"
    assert report["summary"]["unrecovered_unique_clients"] == 1
    assert report["findings"][0]["manager"] == "Волков Д."


def test_csv_formula_injection_protection(tmp_path: Path) -> None:
    cdr = tmp_path / "injection.csv"
    cdr.write_text(
        "timestamp,phone,direction,status,duration,manager,trunk\n"
        "2026-03-10 10:00:00,+79161234567,in,missed,0,=CMD|' /C calc'!A0,@SUM(A1:A5)\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_inj"
    rc = audit_mod.main(["--input", str(cdr), "--out-dir", str(out_dir)])
    assert rc == 0
    with (out_dir / "b24_calls_audit.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 1
    assert rows[0]["manager"].startswith("'=CMD")
    assert rows[0]["trunk"].startswith("'@SUM")
    assert rows[0]["phone"].startswith("'+7916***4567")


def test_clean_pass_strict_exit_0(tmp_path: Path) -> None:
    cdr = tmp_path / "clean.tsv"
    cdr.write_text(
        "timestamp\tphone\tdirection\tstatus\tduration\tmanager\ttrunk\n"
        "2026-03-10 10:00:00\t+79161112233\tin\tanswered\t120\tM1\tT1\n"
        "2026-03-10 10:10:00\t+79162223344\tin\tmissed\t0\tM1\tT1\n"
        "2026-03-10 10:20:00\t+79162223344\tout\tanswered\t80\tM1\tT1\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_clean"
    rc = audit_mod.main(["--input", str(cdr), "--strict", "--out-dir", str(out_dir)])
    assert rc == 0
    report = json.loads((out_dir / "b24_calls_audit.json").read_text(encoding="utf-8"))
    assert report["summary"]["findings_total"] == 0
    assert report["summary"]["estimated_lost_revenue_rub"] == "0.00"


def test_strict_exit_2_on_critical_or_high(tmp_path: Path) -> None:
    cdr = tmp_path / "strict_fail.csv"
    cdr.write_text(
        "timestamp,phone,direction,status,duration,manager,trunk\n"
        "2026-03-10 10:00:00,+79169998877,in,missed,0,M1,T1\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_strict"
    rc = audit_mod.main(["--input", str(cdr), "--strict", "--out-dir", str(out_dir)])
    assert rc == 2


def test_invalid_inputs_exit_1(tmp_path: Path) -> None:
    # Missing file
    assert audit_mod.main(["--input", str(tmp_path / "missing.csv"), "--out-dir", str(tmp_path / "o1")]) == 1

    # Unsupported extension
    bad_ext = tmp_path / "report.pdf"
    bad_ext.write_text("dummy", encoding="utf-8")
    assert audit_mod.main(["--input", str(bad_ext), "--out-dir", str(tmp_path / "o2")]) == 1

    # Binary BIFF .xls
    biff_xls = tmp_path / "legacy.xls"
    biff_xls.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 32)
    assert audit_mod.main(["--input", str(biff_xls), "--out-dir", str(tmp_path / "o3")]) == 1

    # Invalid --work-hours
    valid_csv = tmp_path / "ok.csv"
    valid_csv.write_text("timestamp,phone,direction,status,duration\n2026-03-10 10:00:00,+79161112233,in,answered,30\n", encoding="utf-8")
    assert audit_mod.main(["--input", str(valid_csv), "--work-hours", "19:00-09:00", "--out-dir", str(tmp_path / "o4")]) == 1

    # Invalid --conv-rate
    assert audit_mod.main(["--input", str(valid_csv), "--conv-rate", "1.5", "--out-dir", str(tmp_path / "o5")]) == 1

    # Invalid --work-days
    assert audit_mod.main(["--input", str(valid_csv), "--work-days", "1-8", "--out-dir", str(tmp_path / "o6")]) == 1


def test_two_column_cdr_and_bitrix_external_number(tmp_path: Path) -> None:
    # Two-column CDR: Кто звонил / Кому
    cdr = tmp_path / "two_col.csv"
    cdr.write_text(
        "Дата;Кто звонил;Кому;Направление;Статус;Время звонка;Менеджер\n"
        "10.03.2026 10:00:00;+79161112233;101;Входящий;Пропущенный;0 сек;Иванов\n"
        "10.03.2026 10:05:00;101;+79161112233;Исходящий;Принятый;1 мин 24 сек;Иванов\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_two_col"
    rc = audit_mod.main(["--input", str(cdr), "--out-dir", str(out_dir)])
    assert rc == 0
    rep = json.loads((out_dir / "b24_calls_audit.json").read_text(encoding="utf-8"))
    assert rep["summary"]["total_calls"] == 2
    assert rep["summary"]["recovered_episodes"] == 1
    assert rep["summary"]["within_sla_episodes"] == 1
    assert rep["summary"]["findings_total"] == 0

    # Bitrix24 Russian header "Внешний номер" + "Обратный звонок"
    b24_cdr = tmp_path / "b24_ext.csv"
    b24_cdr.write_text(
        "Дата звонка;Внешний номер;Тип звонка;Статус;Время звонка;Сотрудник\n"
        "10.03.2026 12:00:00;+79263334455;Обратный звонок;Пропущенный;0 сек;Петров\n",
        encoding="utf-8",
    )
    out_b24 = tmp_path / "out_b24"
    rc2 = audit_mod.main(["--input", str(b24_cdr), "--out-dir", str(out_b24)])
    assert rc2 == 0
    rep2 = json.loads((out_b24 / "b24_calls_audit.json").read_text(encoding="utf-8"))
    assert rep2["summary"]["unrecovered_unique_clients"] == 1
    assert rep2["findings"][0]["rule_id"] == "CALL001"


def test_russian_duration_parsing() -> None:
    assert audit_mod.parse_duration("1 мин 24 сек") == 84
    assert audit_mod.parse_duration("2 м 10 с") == 130
    assert audit_mod.parse_duration("45 сек") == 45
    assert audit_mod.parse_duration("1 ч 2 мин 3 сек") == 3723


def test_internal_extensions_and_scientific_notation_phones(tmp_path: Path) -> None:
    cdr = tmp_path / "mixed.csv"
    cdr.write_text(
        "Дата;Откуда;Куда;Направление;Статус;Длительность\n"
        # Internal PBX extension call (<=5 digits) -> excluded
        "10.03.2026 10:00:00;101;102;Входящий;Пропущенный;0\n"
        # Direction "Внутренний" -> excluded
        "10.03.2026 10:01:00;+79160000001;+79160000002;Внутренний;Пропущенный;0\n"
        # Excel scientific notation phone -> flagged in data_quality, NOT mangled to 79910
        "10.03.2026 10:02:00;7,99E+10;101;Входящий;Пропущенный;0\n"
        # Normal valid missed call
        "10.03.2026 10:05:00;+79165556677;101;Входящий;Пропущенный;0\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_mixed"
    rc = audit_mod.main(["--input", str(cdr), "--out-dir", str(out_dir)])
    assert rc == 0
    rep = json.loads((out_dir / "b24_calls_audit.json").read_text(encoding="utf-8"))
    assert rep["summary"]["total_calls"] == 1
    assert rep["data_quality"]["skipped_internal_calls"] == 2
    assert rep["data_quality"]["corrupted_sci_notation_phones"] == 1
    assert "7,99E+10" in rep["data_quality"]["corrupted_sci_notation_samples"]
    md_text = (out_dir / "b24_calls_audit.md").read_text(encoding="utf-8")
    assert "79910" not in md_text
    assert "7,99E+10" in md_text
    assert "keng147.github.io" not in md_text
    assert "b24-growth-suite" not in md_text


def test_weekend_exclusion_and_configurable_work_days() -> None:
    ws, we = time(9, 0), time(19, 0)
    # 2026-03-13 is Friday, 2026-03-14 is Saturday, 2026-03-15 is Sunday, 2026-03-16 is Monday
    # Missed Friday 18:55 (5 min left on Fri) -> Callback Monday 09:08 (8 min on Mon) = 13 min (780 sec)
    sec_mon_fri = audit_mod.calculate_work_seconds(
        datetime(2026, 3, 13, 18, 55, 0),
        datetime(2026, 3, 16, 9, 8, 0),
        ws,
        we,
    )
    assert sec_mon_fri == 780

    # With Saturday included (--work-days 1-6), Saturday adds 10h = 36000 sec
    sec_with_sat = audit_mod.calculate_work_seconds(
        datetime(2026, 3, 13, 18, 55, 0),
        datetime(2026, 3, 16, 9, 8, 0),
        ws,
        we,
        work_days=audit_mod.parse_work_days("1-6"),
    )
    assert sec_with_sat == 780 + 36000


def test_talk_duration_preference_call003_rules_and_nested_html_xls(tmp_path: Path) -> None:
    # 1. Prefer "Время разговора" (talk_duration) over "Длительность" (ring+talk)
    #    Unanswered outbound with 5s ring and 0s talk must NOT trigger CALL003.
    #    Answered 4s outbound followed by client's own 60s inbound call must NOT trigger CALL003.
    cdr = tmp_path / "talk_pref.csv"
    cdr.write_text(
        "Дата;Телефон;Направление;Статус;Длительность;Время разговора;Менеджер\n"
        # Client A: missed -> unanswered outbound (ring=8s, talk=0s) => CALL001 only, NO CALL003
        "10.03.2026 10:00:00;+79160000101;Входящий;Пропущенный;15;0;M1\n"
        "10.03.2026 10:05:00;+79160000101;Исходящий;Не отвечен;8;0;M1\n"
        # Client B: missed -> answered 4s outbound -> client calls back and talks 60s => NO CALL003
        "10.03.2026 11:00:00;+79160000102;Входящий;Пропущенный;12;0;M1\n"
        "10.03.2026 11:02:00;+79160000102;Исходящий;Принятый;14;4;M1\n"
        "10.03.2026 11:05:00;+79160000102;Входящий;Принятый;65;60;M1\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_talk"
    rc = audit_mod.main(["--input", str(cdr), "--out-dir", str(out_dir)])
    assert rc == 0
    rep = json.loads((out_dir / "b24_calls_audit.json").read_text(encoding="utf-8"))
    assert [f["rule_id"] for f in rep["findings"]] == ["CALL001"]

    # 2. Nested HTML <table> inside outer layout <table> in .xls
    nested_xls = tmp_path / "nested.xls"
    nested_html = (
        "<html><body>"
        "<table><tr><td>Header Banner</td></tr><tr><td>"
        "<table>"
        "<tr><th>Дата</th><th>Телефон</th><th>Направление</th><th>Статус</th><th>Время разговора</th></tr>"
        "<tr><td>10.03.2026 14:00:00</td><td>+79168889900</td><td>Входящий</td><td>Пропущенный</td><td>0 сек</td></tr>"
        "</table>"
        "</td></tr></table>"
        "</body></html>"
    )
    nested_xls.write_bytes(nested_html.encode("utf-8"))
    out_xls = tmp_path / "out_nested"
    rc2 = audit_mod.main(["--input", str(nested_xls), "--out-dir", str(out_xls)])
    assert rc2 == 0
    rep2 = json.loads((out_xls / "b24_calls_audit.json").read_text(encoding="utf-8"))
    assert rep2["summary"]["total_calls"] == 1
    assert rep2["summary"]["unrecovered_unique_clients"] == 1


def test_publish_gitverse_render_manifests() -> None:
    sys.path.insert(0, str(REPO_ROOT))
    try:
        from publishing import publish_gitverse
    except ImportError:
        pytest.skip("publishing/ not present in standalone public export")

    rendered = publish_gitverse.render_manifests(
        PUBLISHING_DIR,
        "Nvd147",
        skill_slug="b24-telephony-missed-calls-audit",
    )
    assert set(rendered.keys()) == {"ru", "en"}
    for locale in ("ru", "en"):
        data = rendered[locale]
        assert data["name"] == "b24-telephony-missed-calls-audit"
        assert data["category"] == "Productivity"
        assert data["author"] == "Nvd147"
        assert "Nvd147/agent-skills/b24-telephony-missed-calls-audit" in data["skill_link"]
        assert "<YOUR_GITVERSE_USERNAME>" not in json.dumps(data, ensure_ascii=False)


def test_sip_uris_and_human_labels_in_callback_and_directionless_cdr(tmp_path: Path) -> None:
    assert audit_mod.is_internal_extension("sip:101@vpbx.ru") is True
    assert audit_mod.is_internal_extension("sip:79991234567@vpbx.ru") is False
    assert audit_mod.is_internal_extension("Иванов А.") is True
    assert audit_mod.is_internal_extension("Отдел продаж") is True
    assert audit_mod.normalize_phone("sip:79991234567@vpbx24.ru:5060") == "+79991234567"

    cdr = tmp_path / "sip_and_labels.csv"
    cdr.write_text(
        "Дата;Кто звонил;Кому;Направление;Статус;Длительность\n"
        # Directionless 2-col inbound: client -> Отдел продаж
        "10.03.2026 10:00:00;sip:79991234567@vpbx.ru;Отдел продаж;;Пропущенный;0\n"
        # Directionless 2-col outbound recovery: Иванов А. -> client
        "10.03.2026 10:05:00;Иванов А.;sip:79991234567@vpbx.ru;;Принятый;60\n"
        # Bitrix24 callback with department label as caller and real phone as callee
        "10.03.2026 11:00:00;Отдел продаж;+79991112233;Обратный звонок;Пропущенный;0\n"
        # Internal SIP-to-SIP call -> skipped
        "10.03.2026 11:05:00;sip:101@vpbx.ru;sip:102@vpbx.ru;;Пропущенный;0\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_sip"
    rc = audit_mod.main(["--input", str(cdr), "--out-dir", str(out_dir)])
    assert rc == 0
    rep = json.loads((out_dir / "b24_calls_audit.json").read_text(encoding="utf-8"))
    assert rep["source"]["format_encoding"] == "utf-8"
    assert rep["summary"]["total_calls"] == 3
    assert rep["summary"]["recovered_episodes"] == 1
    assert rep["summary"]["unrecovered_unique_clients"] == 1
    assert rep["data_quality"]["skipped_internal_calls"] == 1
    call001 = [f for f in rep["findings"] if f["rule_id"] == "CALL001"]
    assert len(call001) == 1
    assert call001[0]["phone"] == "+7999***2233"


def test_xlsx_multisheet_preamble_rph_and_fractional_time_durations(tmp_path: Path) -> None:
    xlsx_path = tmp_path / "multisheet_time.xlsx"
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets>'
        '<sheet name="Справка" sheetId="1" r:id="rId1"/>'
        '<sheet name="Звонки" sheetId="2" r:id="rId2"/>'
        '</sheets></workbook>'
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>'
        "</Relationships>"
    )
    styles_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<cellXfs count="2">'
        '<xf numFmtId="0"/>'
        '<xf numFmtId="21"/>'
        "</cellXfs></styleSheet>"
    )
    ss_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<si><t>Петров</t><rPh sb="0" eb="1"><t>FURIGANA</t></rPh></si>'
        "</sst>"
    )
    sheet1_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
        '<row r="1"><c r="A1" t="inlineStr"><is><t>Описание отчёта</t></is></c></row>'
        "</sheetData></worksheet>"
    )
    preamble_rows = "".join(
        f'<row r="{i}"><c r="A{i}" t="inlineStr"><is><t>Служебная строка {i}</t></is></c></row>'
        for i in range(1, 13)
    )
    sheet2_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
        f"{preamble_rows}"
        '<row r="13">'
        '<c r="A13" t="inlineStr"><is><t>Дата звонка</t></is></c>'
        '<c r="B13" t="inlineStr"><is><t>Телефон клиента</t></is></c>'
        '<c r="C13" t="inlineStr"><is><t>Направление</t></is></c>'
        '<c r="D13" t="inlineStr"><is><t>Статус</t></is></c>'
        '<c r="E13" t="inlineStr"><is><t>Длительность</t></is></c>'
        '<c r="F13" t="inlineStr"><is><t>Менеджер</t></is></c>'
        "</row>"
        '<row r="14">'
        '<c r="A14" t="inlineStr"><is><t>10.03.2026 10:00:00</t></is></c>'
        '<c r="B14" t="inlineStr"><is><t>+79161110001</t></is></c>'
        '<c r="C14" t="inlineStr"><is><t>Входящий</t></is></c>'
        '<c r="D14" t="inlineStr"><is><t>Пропущенный</t></is></c>'
        '<c r="E14"><v>0</v></c>'
        '<c r="F14" t="s"><v>0</v></c>'
        "</row>"
        # Styled Excel time cell 0.01 -> 864 sec (recovered!)
        '<row r="15">'
        '<c r="A15" t="inlineStr"><is><t>10.03.2026 10:05:00</t></is></c>'
        '<c r="B15" t="inlineStr"><is><t>+79161110001</t></is></c>'
        '<c r="C15" t="inlineStr"><is><t>Исходящий</t></is></c>'
        '<c r="D15" t="inlineStr"><is><t>Принятый</t></is></c>'
        '<c r="E15" s="1"><v>0.01</v></c>'
        '<c r="F15" t="s"><v>0</v></c>'
        "</row>"
        # Unstyled Excel float 0.025 -> 2160 sec (recovered!)
        '<row r="16">'
        '<c r="A16" t="inlineStr"><is><t>10.03.2026 11:00:00</t></is></c>'
        '<c r="B16" t="inlineStr"><is><t>+79161110002</t></is></c>'
        '<c r="C16" t="inlineStr"><is><t>Входящий</t></is></c>'
        '<c r="D16" t="inlineStr"><is><t>Пропущенный</t></is></c>'
        '<c r="E16"><v>0</v></c>'
        '<c r="F16" t="s"><v>0</v></c>'
        "</row>"
        '<row r="17">'
        '<c r="A17" t="inlineStr"><is><t>10.03.2026 11:05:00</t></is></c>'
        '<c r="B17" t="inlineStr"><is><t>+79161110002</t></is></c>'
        '<c r="C17" t="inlineStr"><is><t>Исходящий</t></is></c>'
        '<c r="D17" t="inlineStr"><is><t>Принятый</t></is></c>'
        '<c r="E17"><v>0.025</v></c>'
        '<c r="F17" t="s"><v>0</v></c>'
        "</row>"
        "</sheetData></worksheet>"
    )
    with zipfile.ZipFile(xlsx_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/styles.xml", styles_xml)
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet1_xml)
        zf.writestr("xl/worksheets/sheet2.xml", sheet2_xml)

    rows, enc = audit_mod.load_table(xlsx_path)
    assert enc == "xlsx-xml"
    calls = audit_mod.parse_calls(rows, from_xlsx=True)
    assert len(calls) == 4
    assert calls[0].manager == "Петров"
    assert calls[1].duration_sec == 864
    assert calls[3].duration_sec == 2160
    assert audit_mod.parse_duration("45", from_xlsx=True) == 45
    assert audit_mod.parse_duration("45.5", from_xlsx=True) == 46

    assert audit_mod.main(["--help"]) == 0
    assert audit_mod.main(["--nonexistent-bad-flag"]) == 1
