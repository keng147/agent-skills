from __future__ import annotations

import csv
import datetime as dt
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

import audit_115fz as mod
try:
    import publish_gitverse
except ImportError:
    publish_gitverse = None  # type: ignore[assignment]


def _make_1c_statement(
    *,
    bank: str,
    account: str,
    docs: list[dict[str, str]],
    opening: str = "100000.00",
    closing: str = "100000.00",
) -> str:
    lines = [
        "1CClientBankExchange",
        "ВерсияФормата=1.03",
        f"Отправитель={bank}",
        f"РасчСчет={account}",
        "СекцияРасчСчет",
        "ДатаНачала=01.03.2026",
        "ДатаКонца=31.03.2026",
        f"РасчСчет={account}",
        f"НачальныйОстаток={opening}",
        f"КонечныйОстаток={closing}",
        "КонецРасчСчет",
    ]
    for doc in docs:
        lines.append("СекцияДокумент=Платежное поручение")
        for k, v in doc.items():
            lines.append(f"{k}={v}")
        lines.append("КонецДокумента")
    lines.append("КонецФайла")
    return "\n".join(lines) + "\n"


def _create_minimal_xlsx(path: Path, rows: list[list[str]]) -> None:
    """Create a valid minimal OOXML .xlsx file using stdlib zipfile only."""
    shared_strings: list[str] = []
    ss_index: dict[str, int] = {}

    def get_ss_idx(text: str) -> int:
        if text not in ss_index:
            ss_index[text] = len(shared_strings)
            shared_strings.append(text)
        return ss_index[text]

    def col_letter(idx: int) -> str:
        res = ""
        n = idx + 1
        while n > 0:
            n, rem = divmod(n - 1, 26)
            res = chr(ord("A") + rem) + res
        return res

    sheet_rows_xml: list[str] = []
    for r_idx, row in enumerate(rows, start=1):
        cells_xml: list[str] = []
        for c_idx, val in enumerate(row):
            ref = f"{col_letter(c_idx)}{r_idx}"
            if val.startswith("__EXCEL_DATE__:"):
                serial = val.split(":", 1)[1]
                cells_xml.append(f'<c r="{ref}" s="1"><v>{serial}</v></c>')
            else:
                s_id = get_ss_idx(val)
                cells_xml.append(f'<c r="{ref}" t="s"><v>{s_id}</v></c>')
        sheet_rows_xml.append(f'<row r="{r_idx}">{"".join(cells_xml)}</row>')

    ss_items = "".join(f"<si><t>{s.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')}</t></si>" for s in shared_strings)
    shared_strings_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="{len(shared_strings)}" uniqueCount="{len(shared_strings)}">'
        f"{ss_items}</sst>"
    )
    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(sheet_rows_xml)}</sheetData></worksheet>'
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Statement" sheetId="1" r:id="rId1"/></sheets></workbook>'
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )
    styles_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<cellXfs count="2">'
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="0"/>'
        '<xf numFmtId="14" fontId="0" fillId="0" borderId="0" applyNumberFormat="1"/>'
        "</cellXfs></styleSheet>"
    )

    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/sharedStrings.xml", shared_strings_xml)
        zf.writestr("xl/styles.xml", styles_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)


def test_fz115_001_tax_load_critical_and_high():
    own_inn = "7707123456"
    # Case 1: 0.50% -> critical (commercial payment with "в т.ч. НДС 20%" must NOT be counted as tax)
    txs_crit = [
        mod.Transaction(
            source_file="a.txt", bank_name="Sber", doc_number="1", op_date=dt.date(2026, 3, 5),
            amount=Decimal("1000000.00"), direction="debit", payer_inn=own_inn, payee_inn="7701111111",
            payee_name="ООО Поставщик", purpose="Оплата товара по договору N 1 от 01.03.2026, в т.ч. НДС 20% 166666.67",
        ),
        mod.Transaction(
            source_file="a.txt", bank_name="Sber", doc_number="2", op_date=dt.date(2026, 3, 25),
            amount=Decimal("5000.00"), direction="debit", payer_inn=own_inn, payee_inn="7727406020",
            payee_name="Казначейство России (ФНС России)", kbk="18201061201010000510",
            payer_status="01", purpose="Единый налоговый платеж (ЕНП)",
        ),
    ]
    rep_crit = mod.run_audit(txs_crit, [mod.StatementMeta("a.txt", "Sber")], own_inn, set())
    f001_crit = [f for f in rep_crit["findings"] if f["rule_id"] == "FZ115_001"]
    assert len(f001_crit) == 1
    assert f001_crit[0]["severity"] == "critical"
    assert rep_crit["summary"]["consolidated_tax_load_pct"] == "0.50"

    # Case 2: 1.19% (12000 / 1012000) -> high
    txs_high = [
        mod.Transaction(
            source_file="a.txt", bank_name="Sber", doc_number="1", op_date=dt.date(2026, 3, 5),
            amount=Decimal("1000000.00"), direction="debit", payer_inn=own_inn, payee_inn="7701111111",
            payee_name="ООО Поставщик", purpose="Аренда офиса по договору N 2 от 01.03.2026, в т.ч. НДС 20%",
        ),
        mod.Transaction(
            source_file="a.txt", bank_name="Sber", doc_number="2", op_date=dt.date(2026, 3, 25),
            amount=Decimal("12000.00"), direction="debit", payer_inn=own_inn, payee_inn="7727406020",
            payee_name="УФК по г. Москве (МИФНС)", kbk="18201061201010000510",
            payer_status="01", purpose="Уплата ЕНП за март 2026",
        ),
    ]
    rep_high = mod.run_audit(txs_high, [mod.StatementMeta("a.txt", "Sber")], own_inn, set())
    f001_high = [f for f in rep_high["findings"] if f["rule_id"] == "FZ115_001"]
    assert len(f001_high) == 1
    assert f001_high[0]["severity"] == "high"
    assert rep_high["summary"]["consolidated_tax_load_pct"] == "1.19"


def test_fz115_002_rapid_transit():
    own_inn = "7707123456"
    txs = [
        mod.Transaction(
            source_file="s.txt", bank_name="Sber", doc_number="1", op_date=dt.date(2026, 3, 10),
            amount=Decimal("2000000.00"), direction="credit", payer_inn="7701000001", payee_inn=own_inn,
            purpose="Оплата по договору N 10 от 01.03.2026, в т.ч. НДС 20%",
        ),
        mod.Transaction(
            source_file="s.txt", bank_name="Sber", doc_number="2", op_date=dt.date(2026, 3, 11),
            amount=Decimal("1900000.00"), direction="debit", payer_inn=own_inn, payee_inn="7702000002",
            purpose="Оплата поставщику по договору N 11 от 02.03.2026, в т.ч. НДС 20%",
        ),
        mod.Transaction(
            source_file="s.txt", bank_name="Sber", doc_number="3", op_date=dt.date(2026, 3, 25),
            amount=Decimal("40000.00"), direction="debit", payer_inn=own_inn, payee_inn="7727406020",
            payee_name="Казначейство России", kbk="18201061201010000510",
            purpose="ЕНП за март 2026",
        ),
    ]
    rep = mod.run_audit(txs, [mod.StatementMeta("s.txt", "Sber", opening_balance=Decimal("10000.00"))], own_inn, set())
    f002 = [f for f in rep["findings"] if f["rule_id"] == "FZ115_002"]
    assert len(f002) == 1
    assert f002[0]["severity"] == "critical"
    assert Decimal(rep["summary"]["transit_ratio_pct"]) == Decimal("95.00")


def test_fz115_003_vat_break():
    own_inn = "7707123456"
    txs = [
        mod.Transaction(
            source_file="s.txt", bank_name="Sber", doc_number="1", op_date=dt.date(2026, 3, 1),
            amount=Decimal("1000000.00"), direction="credit", payer_inn="7701000001", payee_inn=own_inn,
            purpose="Оплата за услуги по счету N 5 от 01.03.2026, в т.ч. НДС 20%",
        ),
        mod.Transaction(
            source_file="s.txt", bank_name="Sber", doc_number="2", op_date=dt.date(2026, 3, 15),
            amount=Decimal("800000.00"), direction="debit", payer_inn=own_inn, payee_inn="771512345678",
            payee_name="ИП Смирнов А.А.", purpose="Оплата по договору N 7 от 05.03.2026. Без НДС.",
        ),
        mod.Transaction(
            source_file="s.txt", bank_name="Sber", doc_number="3", op_date=dt.date(2026, 3, 25),
            amount=Decimal("2000.00"), direction="debit", payer_inn=own_inn, payee_inn="7727406020",
            payee_name="Казначейство России", kbk="18201061201010000510",
            purpose="ЕНП",
        ),
    ]
    rep = mod.run_audit(txs, [mod.StatementMeta("s.txt", "Sber")], own_inn, set())
    f003 = [f for f in rep["findings"] if f["rule_id"] == "FZ115_003"]
    assert len(f003) == 1
    assert f003[0]["severity"] == "critical"
    assert rep["summary"]["incoming_with_vat_pct"] == "100.00"
    assert rep["summary"]["outgoing_no_vat_pct"] == "100.00"


def test_fz115_004_cash_and_p2p_with_and_without_ndfl():
    own_inn = "7707123456"
    # Without commensurate NDFL -> triggers FZ115_004
    txs = [
        mod.Transaction(
            source_file="s.txt", bank_name="TBank", doc_number="1", op_date=dt.date(2026, 3, 5),
            amount=Decimal("500000.00"), direction="debit", payer_inn=own_inn, payee_inn="7701000001",
            payee_name="ООО Аренда", purpose="Аренда офиса по договору N 1 от 01.01.2026",
        ),
        mod.Transaction(
            source_file="s.txt", bank_name="TBank", doc_number="2", op_date=dt.date(2026, 3, 10),
            amount=Decimal("400000.00"), direction="debit", payer_inn=own_inn, payee_inn="772300000001",
            payee_account="40817810000000111222", payee_name="Иванов И.И.",
            purpose="Перевод на карту физлицу по СБП",
        ),
    ]
    rep = mod.run_audit(txs, [mod.StatementMeta("s.txt", "TBank")], own_inn, set())
    f004 = [f for f in rep["findings"] if f["rule_id"] == "FZ115_004"]
    assert len(f004) == 1
    assert f004[0]["severity"] == "high"

    # With commensurate NDFL (>= 10% of 400k = 40k) -> does NOT trigger FZ115_004
    txs_with_ndfl = list(txs) + [
        mod.Transaction(
            source_file="s.txt", bank_name="TBank", doc_number="3", op_date=dt.date(2026, 3, 28),
            amount=Decimal("52000.00"), direction="debit", payer_inn=own_inn, payee_inn="7727406020",
            payee_name="Казначейство России", kbk="18210102010011000110",
            purpose="НДФЛ с выплат физлицам за март 2026",
        )
    ]
    rep2 = mod.run_audit(txs_with_ndfl, [mod.StatementMeta("s.txt", "TBank")], own_inn, set())
    assert not any(f["rule_id"] == "FZ115_004" for f in rep2["findings"])


def test_fz115_005_threshold_structuring_smurfing():
    own_inn = "7707123456"
    txs = [
        mod.Transaction(
            source_file="s.txt", bank_name="Sber", doc_number="1", op_date=dt.date(2026, 3, 5),
            amount=Decimal("590000.00"), direction="debit", payer_inn=own_inn, payee_inn="7709998877",
            payee_name="ООО Вектор", purpose="Оплата по счету N 1 от 04.03.2026, в т.ч. НДС 20%",
        ),
        mod.Transaction(
            source_file="s.txt", bank_name="Sber", doc_number="2", op_date=dt.date(2026, 3, 12),
            amount=Decimal("595000.00"), direction="debit", payer_inn=own_inn, payee_inn="7709998877",
            payee_name="ООО Вектор", purpose="Оплата по счету N 2 от 11.03.2026, в т.ч. НДС 20%",
        ),
    ]
    rep = mod.run_audit(txs, [mod.StatementMeta("s.txt", "Sber")], own_inn, set())
    f005 = [f for f in rep["findings"] if f["rule_id"] == "FZ115_005"]
    assert len(f005) == 1
    assert f005[0]["severity"] == "high"
    assert f005[0]["evidence"][0]["payments_count"] == 2


def test_fz115_006_missing_operating_and_vague_purpose():
    own_inn = "7707123456"
    txs = [
        mod.Transaction(
            source_file="s.txt", bank_name="Sber", doc_number="1", op_date=dt.date(2026, 3, 5),
            amount=Decimal("400000.00"), direction="debit", payer_inn=own_inn, payee_inn="7701222333",
            payee_name="ООО Поставщик", purpose="Оплата услуг",
        ),
        mod.Transaction(
            source_file="s.txt", bank_name="Sber", doc_number="2", op_date=dt.date(2026, 3, 15),
            amount=Decimal("300000.00"), direction="debit", payer_inn=own_inn, payee_inn="7701222333",
            payee_name="ООО Поставщик", purpose="За товар",
        ),
    ]
    rep = mod.run_audit(txs, [mod.StatementMeta("s.txt", "Sber")], own_inn, set())
    f006 = [f for f in rep["findings"] if f["rule_id"] == "FZ115_006"]
    assert len(f006) == 1
    assert f006[0]["severity"] == "medium"
    assert rep["summary"]["operating_expenses_count"] == 0
    assert rep["summary"]["vague_purpose_count"] == 2


def test_multibank_internal_transfer_exclusion(tmp_path: Path):
    """Internal sweeps between own accounts in 2 banks must NOT dilute tax load."""
    own_inn = "7707123456"
    sber_txt = _make_1c_statement(
        bank="СберБанк",
        account="40702810438000111111",
        docs=[
            {
                "Номер": "1", "Дата": "01.03.2026", "ДатаПоступило": "01.03.2026", "Сумма": "1000000.00",
                "ПлательщикИНН": "7701000001", "Плательщик1": "ООО Клиент",
                "ПолучательИНН": own_inn, "ПолучательСчет": "40702810438000111111", "Получатель1": "ООО Наша",
                "НазначениеПлатежа": "Оплата по договору N 1 от 01.03.2026, в т.ч. НДС 20%",
            },
            {
                "Номер": "2", "Дата": "02.03.2026", "ДатаСписано": "02.03.2026", "Сумма": "5000000.00",
                "ПлательщикИНН": own_inn, "ПлательщикСчет": "40702810438000111111", "Плательщик1": "ООО Наша",
                "ПолучательИНН": own_inn, "ПолучательСчет": "40702810900000222222", "Получатель1": "ООО Наша",
                "НазначениеПлатежа": "Перевод собственных средств между своими счетами",
            },
            {
                "Номер": "3", "Дата": "15.03.2026", "ДатаСписано": "15.03.2026", "Сумма": "200000.00",
                "ПлательщикИНН": own_inn, "ПлательщикСчет": "40702810438000111111", "Плательщик1": "ООО Наша",
                "ПолучательИНН": "7702000002", "Получатель1": "ООО Офис",
                "НазначениеПлатежа": "Аренда офиса по договору N 5 от 01.01.2026, в т.ч. НДС 20%",
            },
        ],
    )
    tbank_txt = _make_1c_statement(
        bank="Т-Банк",
        account="40702810900000222222",
        docs=[
            {
                "Номер": "2", "Дата": "02.03.2026", "ДатаПоступило": "02.03.2026", "Сумма": "5000000.00",
                "ПлательщикИНН": own_inn, "ПлательщикСчет": "40702810438000111111", "Плательщик1": "ООО Наша",
                "ПолучательИНН": own_inn, "ПолучательСчет": "40702810900000222222", "Получатель1": "ООО Наша",
                "НазначениеПлатежа": "Перевод собственных средств между своими счетами",
            },
            {
                "Номер": "4", "Дата": "25.03.2026", "ДатаСписано": "25.03.2026", "Сумма": "20000.00",
                "ПлательщикИНН": own_inn, "ПлательщикСчет": "40702810900000222222", "Плательщик1": "ООО Наша",
                "ПолучательИНН": "7727406020", "Получатель1": "Казначейство России (ФНС России)",
                "ПоказательКБК": "18201061201010000510", "СтатусСоставителя": "01",
                "НазначениеПлатежа": "Единый налоговый платеж (ЕНП) за март 2026",
            },
        ],
    )
    f1 = tmp_path / "sber.txt"
    f2 = tmp_path / "tbank.txt"
    f1.write_text(sber_txt, encoding="utf-8")
    f2.write_text(tbank_txt, encoding="utf-8")

    txs, metas = mod.load_statements([f1, f2])
    det_inn, own_accs = mod.detect_own_inn(txs, metas, None)
    assert det_inn == own_inn
    rep = mod.run_audit(txs, metas, det_inn, own_accs)

    # External debit must be 220,000.00 (NOT 5,220,000.00!) and internal_total counted once (debit leg only = 5,000,000.00)
    assert rep["summary"]["external_debit_turnover_rub"] == "220000.00"
    assert rep["summary"]["internal_transfers_count"] == 2
    assert rep["summary"]["internal_transfers_excluded_rub"] == "5000000.00"
    assert rep["summary"]["consolidated_tax_load_pct"] == "9.09"
    assert rep["zsk_risk_zone"] == "GREEN"


def test_cp1251_1c_clientbank_parsing(tmp_path: Path):
    content = _make_1c_statement(
        bank="ПАО Сбербанк",
        account="40702810438000123456",
        docs=[
            {
                "Номер": "15", "Дата": "10.03.2026", "ДатаСписано": "10.03.2026", "Сумма": "50000.00",
                "ПлательщикИНН": "7707123456", "ПлательщикСчет": "40702810438000123456", "Плательщик1": "ООО Ромашка",
                "ПолучательИНН": "7727406020", "Получатель1": "Казначейство России (ФНС России)",
                "ПоказательКБК": "18201061201010000510", "СтатусСоставителя": "01",
                "НазначениеПлатежа": "Единый налоговый платеж за 1 кв 2026",
            }
        ],
    )
    p = tmp_path / "kl_to_1c_cp1251.txt"
    p.write_bytes(content.encode("cp1251"))

    txs, meta = mod.parse_1c_clientbank(p)
    assert len(txs) == 1
    assert meta.bank_name == "ПАО Сбербанк"
    assert txs[0].payer_name == "ООО Ромашка"
    assert txs[0].amount == Decimal("50000.00")
    assert mod.is_tax_payment(txs[0]) is True


def test_stdlib_xlsx_parsing(tmp_path: Path):
    xlsx_path = tmp_path / "statement.xlsx"
    # Excel date serial 46091 == 2026-03-10
    rows = [
        ["Дата", "Сумма", "Направление", "ИНН плательщика", "ИНН получателя", "Получатель", "Назначение платежа", "КБК", "Банк"],
        ["__EXCEL_DATE__:46091", "100000.50", "Дебет", "7707123456", "7701234567", "ООО Связь", "Услуги связи и интернет по договору N 4 от 01.01.2026, в т.ч. НДС 20%", "", "Альфа-Банк"],
        ["15.03.2026", "25000.00", "Дебет", "7707123456", "7727406020", "Казначейство России", "Единый налоговый платеж", "18201061201010000510", "Альфа-Банк"],
    ]
    _create_minimal_xlsx(xlsx_path, rows)

    txs, meta = mod.parse_tabular_statement(xlsx_path)
    assert len(txs) == 2
    assert meta.bank_name == "Альфа-Банк"
    assert txs[0].op_date == dt.date(2026, 3, 10)
    assert txs[0].amount == Decimal("100000.50")
    assert txs[1].kbk == "18201061201010000510"


def test_csv_statement_parsing(tmp_path: Path):
    csv_path = tmp_path / "bank.csv"
    content = (
        "Дата операции;Дебет;Кредит;ИНН плательщика;ИНН получателя;Получатель;Назначение платежа;КБК\n"
        "05.03.2026;;500 000,00;7701111222;7707123456;ООО Наша;Оплата по счету N 1 от 01.03.2026, в т.ч. НДС 20%;\n"
        "20.03.2026;150 000,00;;7707123456;7702222333;ООО Офис;Аренда офиса по договору N 9 от 01.01.2026, в т.ч. НДС 20%;\n"
        "28.03.2026;10 000,00;;7707123456;7727406020;Казначейство России;ЕНП за март 2026;18201061201010000510\n"
    )
    csv_path.write_bytes(content.encode("cp1251"))

    txs, _ = mod.parse_tabular_statement(csv_path)
    assert len(txs) == 3
    assert txs[0].direction == "credit"
    assert txs[0].amount == Decimal("500000.00")
    assert txs[1].direction == "debit"
    assert txs[2].kbk == "18201061201010000510"


def test_decimal_precision_round_half_up():
    # 895 / 100000 = 0.895% -> ROUND_HALF_UP => 0.90% (high, not critical)
    assert mod.q_pct((Decimal("895.00") / Decimal("100000.00")) * Decimal("100")) == Decimal("0.90")
    # 894 / 100000 = 0.894% -> ROUND_HALF_UP => 0.89% (critical)
    assert mod.q_pct((Decimal("894.00") / Decimal("100000.00")) * Decimal("100")) == Decimal("0.89")


def test_clean_green_pass_and_strict_exit_0(tmp_path: Path):
    stmt = tmp_path / "clean.txt"
    stmt.write_text(
        _make_1c_statement(
            bank="СберБанк",
            account="40702810438000123456",
            opening="500000.00",
            closing="850000.00",
            docs=[
                {
                    "Номер": "1", "Дата": "02.03.2026", "ДатаПоступило": "02.03.2026", "Сумма": "1000000.00",
                    "ПлательщикИНН": "7701000001", "Плательщик1": "ООО Покупатель",
                    "ПолучательИНН": "7707123456", "ПолучательСчет": "40702810438000123456", "Получатель1": "ООО Чистая",
                    "НазначениеПлатежа": "Оплата по договору N 10 от 01.02.2026, в т.ч. НДС 20%",
                },
                {
                    "Номер": "2", "Дата": "15.03.2026", "ДатаСписано": "15.03.2026", "Сумма": "400000.00",
                    "ПлательщикИНН": "7707123456", "ПлательщикСчет": "40702810438000123456", "Плательщик1": "ООО Чистая",
                    "ПолучательИНН": "7702000002", "Получатель1": "ООО БизнесЦентр",
                    "НазначениеПлатежа": "Аренда офиса по договору N 5 от 01.01.2026, в т.ч. НДС 20%",
                },
                {
                    "Номер": "3", "Дата": "25.03.2026", "ДатаСписано": "25.03.2026", "Сумма": "200000.00",
                    "ПлательщикИНН": "7707123456", "ПлательщикСчет": "40702810438000123456", "Плательщик1": "ООО Чистая",
                    "ПолучательИНН": "7703000003", "Получатель1": "ООО Поставщик",
                    "НазначениеПлатежа": "Оплата комплектующих по счету N 44 от 20.03.2026, в т.ч. НДС 20%",
                },
                {
                    "Номер": "4", "Дата": "28.03.2026", "ДатаСписано": "28.03.2026", "Сумма": "50000.00",
                    "ПлательщикИНН": "7707123456", "ПлательщикСчет": "40702810438000123456", "Плательщик1": "ООО Чистая",
                    "ПолучательИНН": "7727406020", "Получатель1": "Казначейство России (ФНС России)",
                    "ПоказательКБК": "18201061201010000510", "СтатусСоставителя": "01",
                    "НазначениеПлатежа": "Единый налоговый платеж (ЕНП) за март 2026",
                },
            ],
        ),
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    code = mod.main(["--input", str(stmt), "--out-dir", str(out_dir), "--strict"])
    assert code == 0
    data = json.loads((out_dir / "clientbank_115fz_audit.json").read_text(encoding="utf-8"))
    assert data["zsk_risk_zone"] == "GREEN"
    assert data["risk_score"] == 0
    assert data["summary"]["findings_count"] == 0


def test_strict_exit_2_on_examples_directory(tmp_path: Path):
    out_dir = tmp_path / "out_strict"
    examples_dir = PRODUCT_DIR / "examples"
    code = mod.main(["--input", str(examples_dir), "--out-dir", str(out_dir), "--strict"])
    assert code == 2
    assert (out_dir / "clientbank_115fz_audit.json").exists()
    assert (out_dir / "clientbank_115fz_audit.md").exists()
    assert (out_dir / "clientbank_115fz_audit.csv").exists()


def test_invalid_input_returns_exit_1(tmp_path: Path):
    missing = tmp_path / "does_not_exist.txt"
    code = mod.main(["--input", str(missing), "--out-dir", str(tmp_path / "out")])
    assert code == 1


def test_cli_help_returns_0_and_bad_args_returns_1():
    assert mod.main(["--help"]) == 0
    assert mod.main(["--unknown-flag-xyz"]) == 1
    assert mod.main([]) == 1


def test_csv_formula_injection_protection(tmp_path: Path):
    assert mod.sanitize_csv_cell("=CMD|' /C calc'!A0") == "'=CMD|' /C calc'!A0"
    assert mod.sanitize_csv_cell("+1+1") == "'+1+1"
    assert mod.sanitize_csv_cell("-2+3") == "'-2+3"
    assert mod.sanitize_csv_cell("@SUM(A1:A2)") == "'@SUM(A1:A2)"
    assert mod.sanitize_csv_cell("-100") == "-100"
    assert mod.sanitize_csv_cell("-1234.56") == "-1234.56"
    assert mod.sanitize_csv_cell("+79991234567") == "+79991234567"
    assert mod.sanitize_csv_cell("+7 (999) 123-45-67") == "+7 (999) 123-45-67"
    assert mod.sanitize_csv_cell("+7+1") == "'+7+1"
    assert mod.sanitize_csv_cell("Normal text") == "Normal text"

    # End-to-end check on generated CSV
    report = {
        "zsk_risk_zone": "RED",
        "risk_score": 35,
        "own_inn": "7707123456",
        "period": {"start": "2026-03-01", "end": "2026-03-31"},
        "summary": {
            "files_processed": 1, "banks_count": 1, "total_transactions": 1,
            "external_debit_count": 1, "external_credit_count": 0, "internal_transfers_count": 0,
            "external_debit_turnover_rub": "100.00", "external_credit_turnover_rub": "0.00",
            "internal_transfers_excluded_rub": "0.00", "tax_payments_rub": "0.00",
            "consolidated_tax_load_pct": "0.00", "transit_ratio_pct": "0.00",
            "avg_eod_retained_pct": "100.00", "incoming_with_vat_pct": "0.00",
            "outgoing_no_vat_pct": "0.00", "cash_p2p_share_pct": "0.00",
            "operating_expenses_count": 0, "vague_purpose_count": 1,
            "findings_count": 1, "critical_count": 1, "high_count": 0, "medium_count": 0,
        },
        "banks": [],
        "findings": [
            {
                "rule_id": "FZ115_006",
                "severity": "medium",
                "title": "=HYPERLINK(\"http://evil.example\")",
                "metric_name": "+metric",
                "metric_value": "-100.50",
                "threshold": "@check",
                "summary": "-2+3",
                "recommendation": "Safe text",
                "evidence": [{"purpose": "=SUM(A1:A10)"}],
            }
        ],
    }
    mod.write_outputs(report, tmp_path)
    with (tmp_path / "clientbank_115fz_audit.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh, delimiter=";"))
    assert len(rows) == 1
    assert rows[0]["title"].startswith("'=")
    assert rows[0]["metric_name"].startswith("'+")
    # Valid negative decimals remain unquoted in CSV
    assert rows[0]["metric_value"] == "-100.50"
    assert rows[0]["threshold"].startswith("'@")
    # Formula starting with minus IS quoted
    assert rows[0]["summary"].startswith("'-")


def test_publish_gitverse_render_manifests():
    if publish_gitverse is None:
        pytest.skip("publishing/ not present in standalone public export")
    manifests = publish_gitverse.render_manifests(
        REPO_ROOT / "publishing" / "clientbank-115fz-risk-audit",
        "Nvd147",
        skill_slug="clientbank-115fz-risk-audit",
    )
    assert set(manifests.keys()) == {"ru", "en"}
    for loc in ("ru", "en"):
        assert manifests[loc]["name"] == "clientbank-115fz-risk-audit"
        assert manifests[loc]["category"] == "Productivity"
        assert manifests[loc]["author"] == "Nvd147"
        assert "Nvd147/agent-skills/clientbank-115fz-risk-audit" in manifests[loc]["skill_link"]


def test_inn_kpp_split_daily_opening_balance_dos_cp866_and_purpose_concat(tmp_path: Path):
    assert mod.normalize_inn("7707123456/770701001") == "7707123456"
    assert mod.normalize_inn("500100732259 / 000000000") == "500100732259"

    dos_lines = [
        "1CClientBankExchange",
        "ВерсияФормата=1.03",
        "Кодировка=DOS",
        "Отправитель=Банк Тест ДОС",
        "РасчСчет=40702810438000999999",
        "СекцияРасчСчет",
        "ДатаНачала=02.03.2026",
        "ДатаКонца=02.03.2026",
        "РасчСчет=40702810438000999999",
        "НачальныйОстаток=900000.00",
        "КонечныйОстаток=850000.00",
        "КонецРасчСчет",
        "СекцияРасчСчет",
        "ДатаНачала=01.03.2026",
        "ДатаКонца=01.03.2026",
        "РасчСчет=40702810438000999999",
        "НачальныйОстаток=250000.00",
        "КонечныйОстаток=900000.00",
        "КонецРасчСчет",
        "СекцияДокумент=Платежное поручение",
        "Номер=1",
        "Дата=02.03.2026",
        "ДатаСписано=02.03.2026",
        "Сумма=50000.00",
        "ПлательщикИНН=7707123456/770701001",
        "Плательщик1=ООО Наша Компания",
        "ПолучательИНН=7701112233/770101001",
        "Получатель1=ООО Поставщик",
        "НазначениеПлатежа=Оплата по договору N 5",
        "НазначениеПлатежа1=от 01.03.2026 за оборудование.",
        "НазначениеПлатежа2=В т.ч. НДС 20% 8333.33",
        "КонецДокумента",
        "КонецФайла",
    ]
    p = tmp_path / "dos_kl_to_1c.txt"
    p.write_bytes(("\r\n".join(dos_lines) + "\r\n").encode("cp866"))

    txs, meta = mod.parse_1c_clientbank(p)
    assert meta.bank_name == "Банк Тест ДОС"
    # Earliest block (01.03.2026) opening balance = 250000.00, NEVER summed with 02.03.2026!
    assert meta.opening_balance == Decimal("250000.00")
    assert meta.closing_balance == Decimal("850000.00")
    assert len(txs) == 1
    assert txs[0].payer_inn == "7707123456"
    assert txs[0].payee_inn == "7701112233"
    assert "от 01.03.2026" in txs[0].purpose
    assert "НДС 20%" in txs[0].purpose


def test_commercial_usn_not_tax_and_payroll_bank_fee_excluded():
    own_inn = "7707123456"
    # Commercial payment mentioning "(УСН)" must NEVER be counted as FNS tax
    tx_usn = mod.Transaction(
        source_file="a.txt", bank_name="Sber", doc_number="1", op_date=dt.date(2026, 3, 5),
        amount=Decimal("200000.00"), direction="debit", payer_inn=own_inn, payee_inn="7701111111",
        payee_name="ООО Поставщик УСН", purpose="Оплата по счету N 5 от 01.03.2026. Без НДС (УСН)",
    )
    assert mod.is_tax_payment(tx_usn) is False

    # Treasury account 03100... IS a tax payment
    tx_treasury = mod.Transaction(
        source_file="a.txt", bank_name="Sber", doc_number="2", op_date=dt.date(2026, 3, 25),
        amount=Decimal("50000.00"), direction="debit", payer_inn=own_inn, payee_inn="7727406020",
        payee_account="03100643000000018500", payee_name="Управление", purpose="Платеж",
    )
    assert mod.is_tax_payment(tx_treasury) is True

    # White payroll to employee card 40817... excluded from FZ115_003 (no-VAT) and FZ115_004 (cash/P2P)
    tx_payroll = mod.Transaction(
        source_file="a.txt", bank_name="Sber", doc_number="3", op_date=dt.date(2026, 3, 10),
        amount=Decimal("300000.00"), direction="debit", payer_inn=own_inn, payee_inn="772300000001",
        payee_account="40817810000000111222", payee_name="Петров П.П.",
        purpose="Заработная плата за февраль 2026. Без НДС.",
    )
    assert mod.is_outgoing_without_vat(tx_payroll) is False
    assert mod.is_cash_or_p2p(tx_payroll) is False

    # Bank fee excluded from FZ115_003 and FZ115_004
    tx_fee = mod.Transaction(
        source_file="a.txt", bank_name="Sber", doc_number="4", op_date=dt.date(2026, 3, 12),
        amount=Decimal("5000.00"), direction="debit", payer_inn=own_inn, payee_inn="7707083893",
        payee_name="ПАО Сбербанк", purpose="Комиссия банка за ведение счета. Без НДС.",
    )
    assert mod.is_outgoing_without_vat(tx_fee) is False
    assert mod.is_cash_or_p2p(tx_fee) is False


def test_fz115_005_smurfing_requires_7_day_cluster_and_short_period_note():
    own_inn = "7707123456"
    # Two near-600k payments 25 days apart -> NOT a <= 7-day smurfing cluster!
    txs = [
        mod.Transaction(
            source_file="s.txt", bank_name="Sber", doc_number="1", op_date=dt.date(2026, 3, 1),
            amount=Decimal("590000.00"), direction="debit", payer_inn=own_inn, payee_inn="7709998877",
            payee_name="ООО Вектор", purpose="Оплата по счету N 1 от 01.03.2026, в т.ч. НДС 20%",
        ),
        mod.Transaction(
            source_file="s.txt", bank_name="Sber", doc_number="2", op_date=dt.date(2026, 3, 26),
            amount=Decimal("595000.00"), direction="debit", payer_inn=own_inn, payee_inn="7709998877",
            payee_name="ООО Вектор", purpose="Оплата по счету N 2 от 25.03.2026, в т.ч. НДС 20%",
        ),
    ]
    rep = mod.run_audit(txs, [mod.StatementMeta("s.txt", "Sber")], own_inn, set())
    assert not any(f["rule_id"] == "FZ115_005" for f in rep["findings"])
    # Period is 26 days (< 90) -> tax-calendar note present!
    assert "90" in rep["summary"]["short_period_tax_calendar_note"]
    md = mod.render_markdown_report(rep)
    assert "налогового календаря" in md


def test_single_sided_tabular_csv_never_picks_counterparty_as_own_inn_or_flips_direction(tmp_path: Path):
    csv_path = tmp_path / "single_sided.csv"
    content = (
        "Дата операции;Дебет;Кредит;ИНН контрагента;Контрагент;Назначение платежа;КБК\n"
        "05.03.2026;;1000000.00;7701111222;ООО Клиент;Оплата по счету N 1 от 01.03.2026, в т.ч. НДС 20%;\n"
        "10.03.2026;300000.00;;7702222333;ООО Поставщик;Оплата по договору N 2 от 01.03.2026, в т.ч. НДС 20%;\n"
        "12.03.2026;200000.00;;7702222333;ООО Поставщик;Аренда офиса по договору N 2 от 01.03.2026, в т.ч. НДС 20%;\n"
        "25.03.2026;25000.00;;7727406020;Казначейство России;ЕНП за март 2026;18201061201010000510\n"
    )
    csv_path.write_text(content, encoding="utf-8")

    txs, meta = mod.parse_tabular_statement(csv_path)
    assert len(txs) == 4
    det_inn, own_accs = mod.detect_own_inn(txs, [meta], None)
    # Must NOT pick counterparty 7702222333 as own_inn!
    assert det_inn == ""

    rep = mod.run_audit(txs, [meta], det_inn, own_accs)
    assert rep["summary"]["external_credit_turnover_rub"] == "1000000.00"
    assert rep["summary"]["external_debit_turnover_rub"] == "525000.00"
    assert rep["summary"]["tax_payments_rub"] == "25000.00"

    # Even if classify_directions is called with a matching INN, explicit tabular debit/credit is NEVER flipped
    tx_explicit = mod.Transaction(
        source_file="t.csv", bank_name="B", doc_number="1", op_date=dt.date(2026, 3, 10),
        amount=Decimal("10000.00"), direction="debit", payer_inn="", payee_inn="7702222333",
        purpose="Оплата по счету N 1 от 01.03.2026",
    )
    mod.classify_directions([tx_explicit], "7702222333", set())
    assert tx_explicit.direction == "debit"


def test_float_inn_and_scientific_notation_decimal():
    assert mod.normalize_inn("7707123456.0") == "7707123456"
    assert mod.normalize_inn("7707123456.00") == "7707123456"
    assert mod.normalize_inn(7707123456.0) == "7707123456"
    assert mod.normalize_inn("7707123456.5") == ""
    assert mod.normalize_inn("7707123456.50") == ""
    assert mod.normalize_inn(7707123456.5) == ""

    assert mod.parse_decimal("1e+06") == Decimal("1000000.00")
    assert mod.parse_decimal("2.5E+05") == Decimal("250000.00")
    assert mod.parse_decimal("-1.5e+04") == Decimal("-15000.00")


def test_xlsx_excel365_xruid_and_rph_skipped(tmp_path: Path):
    xlsx_path = tmp_path / "excel365_rph.xlsx"
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
        'xmlns:xr="http://schemas.microsoft.com/office/spreadsheetml/2014/revision">'
        '<sheets><sheet name="Statement" sheetId="1" xr:uid="{DEAD-BEEF}" r:id="rId1"/></sheets></workbook>'
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )
    ss_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<si><t>Дата</t><rPh sb="0" eb="4"><t>NOISE</t></rPh></si>'
        "<si><t>Дебет</t></si>"
        "<si><t>ИНН контрагента</t></si>"
        "<si><t>Назначение платежа</t></si>"
        "<si><t>15.03.2026</t></si>"
        '<si><t>Аренда офиса</t><rPh sb="0" eb="6"><t>FURIGANA</t></rPh></si>'
        "</sst>"
    )
    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
        '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c><c r="D1" t="s"><v>3</v></c></row>'
        '<row r="2"><c r="A2" t="s"><v>4</v></c><c r="B2"><v>1e+06</v></c><c r="C2"><v>7707123456.0</v></c><c r="D2" t="s"><v>5</v></c></row>'
        "</sheetData></worksheet>"
    )
    with zipfile.ZipFile(xlsx_path, "w") as zf:
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)

    txs, _ = mod.parse_tabular_statement(xlsx_path)
    assert len(txs) == 1
    assert txs[0].amount == Decimal("1000000.00")
    assert txs[0].payee_inn == "7707123456"
    assert txs[0].purpose == "Аренда офиса"
