from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

import pytest

SKILL_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = SKILL_ROOT.parents[1]
sys.path.insert(0, str(SKILL_ROOT / "scripts"))
sys.path.insert(0, str(REPO_ROOT / "publishing"))

import audit_onec_exchange as auditor  # noqa: E402
try:
    import publish_gitverse  # noqa: E402
except ImportError:
    publish_gitverse = None  # type: ignore[assignment]


def _write_xml(tmp_path: Path, name: str, content: str) -> Path:
    target = tmp_path / name
    target.write_text(content.strip() + "\n", encoding="utf-8")
    return target


def test_edx001_zero_empty_and_malformed_guids(tmp_path: Path) -> None:
    xml_path = _write_xml(
        tmp_path,
        "bad_guids.xml",
        """
        <Message xmlns="http://www.1c.ru/SSL/Exchange/Message">
          <Header>
            <From>UT11</From>
            <To>BP30</To>
            <MessageNo>10</MessageNo>
            <ReceivedNo>9</ReceivedNo>
          </Header>
          <Body>
            <Справочник.Контрагенты>
              <Ссылка>00000000-0000-0000-0000-000000000000</Ссылка>
              <УникальныйИдентификатор></УникальныйИдентификатор>
              <GUID>NOT-A-VALID-GUID</GUID>
            </Справочник.Контрагенты>
          </Body>
        </Message>
        """,
    )
    code, report = auditor.run_audit(xml_path, tmp_path / "out", strict=True)
    assert code == 2
    edx001 = [f for f in report["findings"] if f["rule_id"] == "EDX001"]
    assert len(edx001) == 3
    assert all(f["severity"] == "critical" for f in edx001)


def test_edx002_fns_inn_10_and_12_checksum() -> None:
    # Valid 10-digit INN (Sberbank) and valid 12-digit INN (FNS algorithm)
    assert auditor.validate_inn("7707083893")[0] is True
    assert auditor.validate_inn("500100732259")[0] is True
    # Invalid checksums, wrong length, all zeros
    assert auditor.validate_inn("7707083899")[0] is False
    assert auditor.validate_inn("500100732250")[0] is False
    assert auditor.validate_inn("12345")[0] is False
    assert auditor.validate_inn("0000000000")[0] is False


def test_edx002_kpp_mandatory_keys_and_dangling_ref(tmp_path: Path) -> None:
    xml_path = _write_xml(
        tmp_path,
        "bad_edx002.xml",
        """
        <Message>
          <Header>
            <From>UT11</From>
            <To>BP30</To>
            <MessageNo>5</MessageNo>
            <ReceivedNo>4</ReceivedNo>
          </Header>
          <Body>
            <Справочник.Контрагенты>
              <Ссылка>11111111-1111-4111-8111-111111111111</Ссылка>
              <ИНН>7707083890</ИНН>
              <КПП>7736bad01</КПП>
            </Справочник.Контрагенты>
            <Документ.РеализацияТоваровУслуг>
              <КлючевыеСвойства>
                <Ссылка>22222222-2222-4222-8222-222222222222</Ссылка>
                <Номер></Номер>
                <Дата>0001-01-01T00:00:00</Дата>
              </КлючевыеСвойства>
              <Договор>
                <Ссылка>99999999-9999-4999-8999-999999999999</Ссылка>
              </Договор>
            </Документ.РеализацияТоваровУслуг>
          </Body>
        </Message>
        """,
    )
    code, report = auditor.run_audit(xml_path, tmp_path / "out", strict=True)
    assert code == 2
    edx002 = [f for f in report["findings"] if f["rule_id"] == "EDX002"]
    # 1 bad INN + 1 bad KPP + 1 empty Номер + 1 zero Дата + 1 dangling ref
    assert len(edx002) == 5


def test_edx003_tabular_math_and_header_sum(tmp_path: Path) -> None:
    xml_path = _write_xml(
        tmp_path,
        "bad_math.xml",
        """
        <Message>
          <Header>
            <From>UT11</From>
            <To>BP30</To>
            <MessageNo>2</MessageNo>
            <ReceivedNo>1</ReceivedNo>
          </Header>
          <Body>
            <Документ.РеализацияТоваровУслуг>
              <КлючевыеСвойства>
                <Ссылка>11111111-1111-4111-8111-111111111111</Ссылка>
                <Номер>РТ-1</Номер>
                <Дата>2026-01-20T12:00:00</Дата>
              </КлючевыеСвойства>
              <СуммаВключаетНДС>true</СуммаВключаетНДС>
              <СуммаДокумента>5000.00</СуммаДокумента>
              <Товары>
                <Строка>
                  <Количество>3</Количество>
                  <Цена>1000.00</Цена>
                  <Сумма>3200.00</Сумма>
                  <СтавкаНДС>20%</СтавкаНДС>
                  <СуммаНДС>533.33</СуммаНДС>
                </Строка>
              </Товары>
            </Документ.РеализацияТоваровУслуг>
          </Body>
        </Message>
        """,
    )
    code, report = auditor.run_audit(xml_path, tmp_path / "out", strict=True)
    assert code == 2
    edx003 = [f for f in report["findings"] if f["rule_id"] == "EDX003"]
    assert len(edx003) == 2  # line math + header sum


def test_edx003_vat_2025_2026_rates_valid(tmp_path: Path) -> None:
    # Tests 5%, 7%, 10%, 20%, 22%, 5/105, 7/107, 22/122, 0%, БезНДС cleanly
    xml_included = _write_xml(
        tmp_path,
        "vat_included.xml",
        """
        <Message>
          <Header>
            <From>UT11</From>
            <To>BP30</To>
            <MessageNo>10</MessageNo>
            <ReceivedNo>10</ReceivedNo>
          </Header>
          <Body>
            <Документ.РеализацияТоваровУслуг>
              <КлючевыеСвойства>
                <Ссылка>11111111-1111-4111-8111-111111111111</Ссылка>
                <Номер>РТ-2026-1</Номер>
                <Дата>2026-02-01T10:00:00</Дата>
              </КлючевыеСвойства>
              <СуммаВключаетНДС>true</СуммаВключаетНДС>
              <СуммаДокумента>6640.00</СуммаДокумента>
              <Товары>
                <Строка><Количество>1</Количество><Цена>1050.00</Цена><Сумма>1050.00</Сумма><СтавкаНДС>5%</СтавкаНДС><СуммаНДС>50.00</СуммаНДС></Строка>
                <Строка><Количество>1</Количество><Цена>1070.00</Цена><Сумма>1070.00</Сумма><СтавкаНДС>7%</СтавкаНДС><СуммаНДС>70.00</СуммаНДС></Строка>
                <Строка><Количество>1</Количество><Цена>1100.00</Цена><Сумма>1100.00</Сумма><СтавкаНДС>10%</СтавкаНДС><СуммаНДС>100.00</СуммаНДС></Строка>
                <Строка><Количество>1</Количество><Цена>1200.00</Цена><Сумма>1200.00</Сумма><СтавкаНДС>20%</СтавкаНДС><СуммаНДС>200.00</СуммаНДС></Строка>
                <Строка><Количество>1</Количество><Цена>1220.00</Цена><Сумма>1220.00</Сумма><СтавкаНДС>22%</СтавкаНДС><СуммаНДС>220.00</СуммаНДС></Строка>
                <Строка><Количество>1</Количество><Цена>500.00</Цена><Сумма>500.00</Сумма><СтавкаНДС>0%</СтавкаНДС><СуммаНДС>0.00</СуммаНДС></Строка>
                <Строка><Количество>1</Количество><Цена>500.00</Цена><Сумма>500.00</Сумма><СтавкаНДС>БезНДС</СтавкаНДС><СуммаНДС>0.00</СуммаНДС></Строка>
              </Товары>
            </Документ.РеализацияТоваровУслуг>
          </Body>
        </Message>
        """,
    )
    code1, report1 = auditor.run_audit(xml_included, tmp_path / "out1", strict=True)
    assert code1 == 0
    assert report1["findings"] == []

    xml_on_top = _write_xml(
        tmp_path,
        "vat_on_top.xml",
        """
        <Message>
          <Header>
            <From>UT11</From>
            <To>BP30</To>
            <MessageNo>11</MessageNo>
            <ReceivedNo>10</ReceivedNo>
          </Header>
          <Body>
            <Документ.РеализацияТоваровУслуг>
              <КлючевыеСвойства>
                <Ссылка>22222222-2222-4222-8222-222222222222</Ссылка>
                <Номер>РТ-2026-2</Номер>
                <Дата>2026-02-02T10:00:00</Дата>
              </КлючевыеСвойства>
              <СуммаВключаетНДС>false</СуммаВключаетНДС>
              <СуммаДокумента>4540.00</СуммаДокумента>
              <Товары>
                <Строка><Количество>1</Количество><Цена>1000.00</Цена><Сумма>1000.00</Сумма><СтавкаНДС>5%</СтавкаНДС><СуммаНДС>50.00</СуммаНДС></Строка>
                <Строка><Количество>1</Количество><Цена>1000.00</Цена><Сумма>1000.00</Сумма><СтавкаНДС>7%</СтавкаНДС><СуммаНДС>70.00</СуммаНДС></Строка>
                <Строка><Количество>1</Количество><Цена>1000.00</Цена><Сумма>1000.00</Сумма><СтавкаНДС>20%</СтавкаНДС><СуммаНДС>200.00</СуммаНДС></Строка>
                <Строка><Количество>1</Количество><Цена>1000.00</Цена><Сумма>1000.00</Сумма><СтавкаНДС>22%</СтавкаНДС><СуммаНДС>220.00</СуммаНДС></Строка>
              </Товары>
            </Документ.РеализацияТоваровУслуг>
          </Body>
        </Message>
        """,
    )
    code2, report2 = auditor.run_audit(xml_on_top, tmp_path / "out2", strict=True)
    assert code2 == 0
    assert report2["findings"] == []


def test_edx003_vat_2025_2026_mismatches(tmp_path: Path) -> None:
    xml_path = _write_xml(
        tmp_path,
        "bad_vat.xml",
        """
        <Message>
          <Header>
            <From>UT11</From>
            <To>BP30</To>
            <MessageNo>3</MessageNo>
            <ReceivedNo>2</ReceivedNo>
          </Header>
          <Body>
            <Документ.РеализацияТоваровУслуг>
              <КлючевыеСвойства>
                <Ссылка>11111111-1111-4111-8111-111111111111</Ссылка>
                <Номер>РТ-3</Номер>
                <Дата>2026-03-01T10:00:00</Дата>
              </КлючевыеСвойства>
              <СуммаВключаетНДС>true</СуммаВключаетНДС>
              <СуммаДокумента>4000.00</СуммаДокумента>
              <Товары>
                <Строка><Количество>1</Количество><Цена>1000.00</Цена><Сумма>1000.00</Сумма><СтавкаНДС>5%</СтавкаНДС><СуммаНДС>100.00</СуммаНДС></Строка>
                <Строка><Количество>1</Количество><Цена>1000.00</Цена><Сумма>1000.00</Сумма><СтавкаНДС>7%</СтавкаНДС><СуммаНДС>200.00</СуммаНДС></Строка>
                <Строка><Количество>1</Количество><Цена>1000.00</Цена><Сумма>1000.00</Сумма><СтавкаНДС>22%</СтавкаНДС><СуммаНДС>166.67</СуммаНДС></Строка>
                <Строка><Количество>1</Количество><Цена>1000.00</Цена><Сумма>1000.00</Сумма><СтавкаНДС>БезНДС</СтавкаНДС><СуммаНДС>50.00</СуммаНДС></Строка>
              </Товары>
            </Документ.РеализацияТоваровУслуг>
          </Body>
        </Message>
        """,
    )
    code, report = auditor.run_audit(xml_path, tmp_path / "out", strict=True)
    assert code == 2
    edx003 = [f for f in report["findings"] if f["rule_id"] == "EDX003"]
    assert len(edx003) == 4


def test_edx004_header_anomalies(tmp_path: Path) -> None:
    xml_no_header = _write_xml(
        tmp_path,
        "no_header.xml",
        """
        <Message>
          <Body>
            <Справочник.Контрагенты>
              <Ссылка>11111111-1111-4111-8111-111111111111</Ссылка>
            </Справочник.Контрагенты>
          </Body>
        </Message>
        """,
    )
    code1, report1 = auditor.run_audit(xml_no_header, tmp_path / "out1", strict=True)
    assert code1 == 2
    assert any(f["rule_id"] == "EDX004" for f in report1["findings"])

    xml_bad_seq = _write_xml(
        tmp_path,
        "bad_seq.xml",
        """
        <Message>
          <Header>
            <From>NODE_A</From>
            <To>NODE_A</To>
            <MessageNo>10</MessageNo>
            <ReceivedNo>-1</ReceivedNo>
          </Header>
          <Body/>
        </Message>
        """,
    )
    code2, report2 = auditor.run_audit(xml_bad_seq, tmp_path / "out2", strict=True)
    assert code2 == 2
    edx004 = [f for f in report2["findings"] if f["rule_id"] == "EDX004"]
    assert len(edx004) == 2  # negative ReceivedNo and From == To


def test_edx004_received_echo_loop_detection(tmp_path: Path) -> None:
    sent = _write_xml(
        tmp_path,
        "sent.xml",
        """
        <Message>
          <Header><From>UT11</From><To>BP30</To><MessageNo>20</MessageNo><ReceivedNo>19</ReceivedNo></Header>
          <Body>
            <Справочник.Контрагенты>
              <Ссылка>aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa</Ссылка>
            </Справочник.Контрагенты>
          </Body>
        </Message>
        """,
    )
    received = _write_xml(
        tmp_path,
        "received.xml",
        """
        <Message>
          <Header><From>BP30</From><To>UT11</To><MessageNo>21</MessageNo><ReceivedNo>20</ReceivedNo></Header>
          <Body>
            <Справочник.Контрагенты>
              <Ссылка>aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa</Ссылка>
            </Справочник.Контрагенты>
          </Body>
        </Message>
        """,
    )
    code, report = auditor.run_audit(sent, tmp_path / "out", received_path=received, strict=True)
    assert code == 2
    assert report["summary"]["echo_loop_guids"] == 1
    assert any(f["rule_id"] == "EDX004" and "echo-loop" in f["message"] for f in report["findings"])


def test_edx005_kd2_pko_cycle_detection(tmp_path: Path) -> None:
    kd2 = _write_xml(
        tmp_path,
        "ПравилаОбмена.xml",
        """
        <ПравилаОбмена>
          <ПравилаКонвертацииОбъектов>
            <Правило>
              <Код>ПКО_А</Код>
              <Свойства><Свойство><КодПравилаКонвертации>ПКО_Б</КодПравилаКонвертации></Свойство></Свойства>
            </Правило>
            <Правило>
              <Код>ПКО_Б</Код>
              <Свойства><Свойство><КодПравилаКонвертации>ПКО_В</КодПравилаКонвертации></Свойство></Свойства>
            </Правило>
            <Правило>
              <Код>ПКО_В</Код>
              <Свойства><Свойство><КодПравилаКонвертации>ПКО_А</КодПравилаКонвертации></Свойство></Свойства>
            </Правило>
          </ПравилаКонвертацииОбъектов>
        </ПравилаОбмена>
        """,
    )
    code, report = auditor.run_audit(kd2, tmp_path / "out", strict=True)
    assert code == 2
    cycles = [f for f in report["findings"] if f["rule_id"] == "EDX005" and "цикл" in f["message"].lower()]
    assert len(cycles) == 1
    assert cycles[0]["details"]["cycle"] == ["ПКО_А", "ПКО_Б", "ПКО_В", "ПКО_А"]


def test_edx005_kd2_disabled_empty_pvd_and_execute(tmp_path: Path) -> None:
    kd2 = _write_xml(
        tmp_path,
        "kd2_defects.xml",
        """
        <ПравилаОбмена>
          <ПравилаКонвертацииОбъектов>
            <Правило>
              <Код>ПКО_Товары</Код>
              <ПередВыгрузкой>
                // Комментарий: Выполнить("безопасно")
                Execute("Код = 1;");
              </ПередВыгрузкой>
            </Правило>
          </ПравилаКонвертацииОбъектов>
          <ПравилаВыгрузкиДанных>
            <Правило>
              <Код>ПВД_Откл</Код>
              <Отключить>true</Отключить>
              <ОбъектВыборки>СправочникСсылка.Номенклатура</ОбъектВыборки>
              <ПравилоКонвертации>ПКО_Товары</ПравилоКонвертации>
            </Правило>
            <Правило>
              <Код>ПВД_Пустой</Код>
              <Отключить>false</Отключить>
            </Правило>
          </ПравилаВыгрузкиДанных>
          <Алгоритмы>
            <Алгоритм>
              <Имя>ОпасныйАлгоритм</Имя>
              <Текст>Выполнить(ТекстЗапроса);</Текст>
            </Алгоритм>
          </Алгоритмы>
        </ПравилаОбмена>
        """,
    )
    code, report = auditor.run_audit(kd2, tmp_path / "out", strict=True)
    assert code == 2
    edx005 = [f for f in report["findings"] if f["rule_id"] == "EDX005"]
    # 1 Execute in PKO + 1 disabled PVD + 1 empty PVD + 1 Выполнить in Алгоритм
    assert len(edx005) == 4


def test_edx006_chestny_znak_marking_codes(tmp_path: Path) -> None:
    xml_path = _write_xml(
        tmp_path,
        "marking.xml",
        """
        <Message>
          <Header><From>UT11</From><To>BP30</To><MessageNo>1</MessageNo><ReceivedNo>0</ReceivedNo></Header>
          <Body>
            <Документ.РеализацияТоваровУслуг>
              <КлючевыеСвойства>
                <Ссылка>11111111-1111-4111-8111-111111111111</Ссылка>
                <Номер>РТ-М1</Номер>
                <Дата>2026-03-10T10:00:00</Дата>
              </КлючевыеСвойства>
              <Товары>
                <Строка>
                  <Номенклатура>Вода питьевая</Номенклатура>
                  <ПодлежитМаркировке>true</ПодлежитМаркировке>
                  <КодыМаркировки></КодыМаркировки>
                </Строка>
                <Строка>
                  <Номенклатура>Обувь мужская</Номенклатура>
                  <МаркированныйТовар>true</МаркированныйТовар>
                  <КИЗ>010460000000000121abc1234567890</КИЗ>
                </Строка>
              </Товары>
            </Документ.РеализацияТоваровУслуг>
          </Body>
        </Message>
        """,
    )
    # Only medium severity finding -> strict mode must still return 0
    code, report = auditor.run_audit(xml_path, tmp_path / "out", strict=True)
    assert code == 0
    edx006 = [f for f in report["findings"] if f["rule_id"] == "EDX006"]
    assert len(edx006) == 1
    assert edx006[0]["severity"] == "medium"


def test_clean_pass_exit_0_and_reports_created(tmp_path: Path) -> None:
    xml_path = _write_xml(
        tmp_path,
        "clean.xml",
        """
        <msg:Message
            xmlns:msg="http://www.1c.ru/SSL/Exchange/Message"
            xmlns:ed="http://v8.1c.ru/edi/edi_stnd/EnterpriseData/1.15">
          <msg:Header>
            <msg:From>UT11</msg:From>
            <msg:To>BP30</msg:To>
            <msg:MessageNo>100</msg:MessageNo>
            <msg:ReceivedNo>99</msg:ReceivedNo>
          </msg:Header>
          <msg:Body>
            <ed:Справочник.Контрагенты>
              <ed:Ссылка>11111111-1111-4111-8111-111111111111</ed:Ссылка>
              <ed:ИНН>7707083893</ed:ИНН>
              <ed:КПП>773601001</ed:КПП>
            </ed:Справочник.Контрагенты>
            <ed:Документ.РеализацияТоваровУслуг>
              <ed:КлючевыеСвойства>
                <ed:Ссылка>22222222-2222-4222-8222-222222222222</ed:Ссылка>
                <ed:Номер>РТ-100</ed:Номер>
                <ed:Дата>2026-04-01T15:30:00</ed:Дата>
              </ed:КлючевыеСвойства>
              <ed:Контрагент>
                <ed:Ссылка>11111111-1111-4111-8111-111111111111</ed:Ссылка>
              </ed:Контрагент>
              <ed:СуммаВключаетНДС>true</ed:СуммаВключаетНДС>
              <ed:СуммаДокумента>2440.00</ed:СуммаДокумента>
              <ed:Товары>
                <ed:Строка>
                  <ed:Количество>2</ed:Количество>
                  <ed:Цена>1220.00</ed:Цена>
                  <ed:Сумма>2440.00</ed:Сумма>
                  <ed:СтавкаНДС>22%</ed:СтавкаНДС>
                  <ed:СуммаНДС>440.00</ed:СуммаНДС>
                </ed:Строка>
              </ed:Товары>
            </ed:Документ.РеализацияТоваровУслуг>
          </msg:Body>
        </msg:Message>
        """,
    )
    out_dir = tmp_path / "out"
    exit_code = auditor.main(["--input", str(xml_path), "--out-dir", str(out_dir), "--strict"])
    assert exit_code == 0
    assert (out_dir / "onec_exchange_audit.json").exists()
    assert (out_dir / "onec_exchange_audit.md").exists()
    assert (out_dir / "onec_exchange_audit.csv").exists()
    data = json.loads((out_dir / "onec_exchange_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["total_findings"] == 0


def test_strict_vs_non_strict_exit_codes(tmp_path: Path) -> None:
    xml_path = _write_xml(
        tmp_path,
        "broken.xml",
        """
        <Message>
          <Header><From>A</From><To>A</To><MessageNo>1</MessageNo><ReceivedNo>-5</ReceivedNo></Header>
          <Body/>
        </Message>
        """,
    )
    assert auditor.main(["--input", str(xml_path), "--out-dir", str(tmp_path / "out1")]) == 0
    assert auditor.main(["--input", str(xml_path), "--out-dir", str(tmp_path / "out2"), "--strict"]) == 2


def test_malformed_xml_and_missing_file_exit_1(tmp_path: Path) -> None:
    bad_xml = _write_xml(tmp_path, "broken.xml", "<Message><Header></Message>")
    assert auditor.main(["--input", str(bad_xml), "--out-dir", str(tmp_path / "out1")]) == 1
    assert auditor.main(["--input", str(tmp_path / "missing.xml"), "--out-dir", str(tmp_path / "out2")]) == 1


def test_csv_formula_injection_protection(tmp_path: Path) -> None:
    assert auditor.sanitize_csv_cell("=HYPERLINK(\"http://evil\")").startswith("'")
    assert auditor.sanitize_csv_cell("+cmd|' /C calc'!A0").startswith("'")
    assert auditor.sanitize_csv_cell("-1+1").startswith("'")
    assert auditor.sanitize_csv_cell("@SUM(1+1)").startswith("'")
    assert auditor.sanitize_csv_cell("  =1+1").startswith("'")
    assert auditor.sanitize_csv_cell("normal text") == "normal text"

    xml_path = _write_xml(
        tmp_path,
        "formula.xml",
        """
        <Message>
          <Header><From>=HYPERLINK("http://evil")</From><To>=HYPERLINK("http://evil")</To><MessageNo>1</MessageNo><ReceivedNo>0</ReceivedNo></Header>
          <Body>
            <Справочник.Контрагенты>
              <Ссылка>=1+1</Ссылка>
            </Справочник.Контрагенты>
          </Body>
        </Message>
        """,
    )
    out_dir = tmp_path / "out"
    auditor.run_audit(xml_path, out_dir)
    csv_path = out_dir / "onec_exchange_audit.csv"
    assert csv_path.read_bytes().startswith(b"\xef\xbb\xbf")
    with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert rows
    for row in rows:
        for val in row.values():
            if val:
                assert not val.startswith(("=", "+", "-", "@"))


def test_publish_gitverse_render_manifests() -> None:
    if publish_gitverse is None:
        pytest.skip("publishing/ not present in standalone public export")
    templates_dir = REPO_ROOT / "publishing" / "onec-exchange-plan-xml-audit"
    rendered = publish_gitverse.render_manifests(
        templates_dir,
        "Nvd147",
        skill_slug="onec-exchange-plan-xml-audit",
    )
    assert set(rendered.keys()) == {"ru", "en"}
    for loc in ("ru", "en"):
        assert rendered[loc]["name"] == "onec-exchange-plan-xml-audit"
        assert rendered[loc]["category"] == "Development"
        assert rendered[loc]["author"] == "Nvd147"
        assert rendered[loc]["skill_link"] == "Nvd147/agent-skills/onec-exchange-plan-xml-audit"


def test_edx004_allows_single_packet_received_gt_message_and_flags_cross_packet(tmp_path: Path) -> None:
    sent = _write_xml(
        tmp_path,
        "sent.xml",
        """
        <Message>
          <Header><From>UT11</From><To>BP30</To><MessageNo>10</MessageNo><ReceivedNo>500</ReceivedNo></Header>
          <Body/>
        </Message>
        """,
    )
    code_single, report_single = auditor.run_audit(sent, tmp_path / "out_single", strict=True)
    assert code_single == 0
    assert report_single["findings"] == []

    received = _write_xml(
        tmp_path,
        "received.xml",
        """
        <Message>
          <Header><From>BP30</From><To>UT11</To><MessageNo>501</MessageNo><ReceivedNo>12</ReceivedNo></Header>
          <Body/>
        </Message>
        """,
    )
    code_pair, report_pair = auditor.run_audit(sent, tmp_path / "out_pair", received_path=received, strict=True)
    assert code_pair == 2
    assert any(f["rule_id"] == "EDX004" and "ReceivedNo (12)" in f["message"] for f in report_pair["findings"])


def test_edx002_external_ref_with_key_props_exempt_unless_full_dump(tmp_path: Path) -> None:
    xml_path = _write_xml(
        tmp_path,
        "delta.xml",
        """
        <Message>
          <Header><From>UT11</From><To>BP30</To><MessageNo>5</MessageNo><ReceivedNo>4</ReceivedNo></Header>
          <Body>
            <Документ.РеализацияТоваровУслуг>
              <КлючевыеСвойства>
                <Ссылка>11111111-1111-4111-8111-111111111111</Ссылка>
                <Номер>РТ-5</Номер>
                <Дата>2026-04-01T10:00:00</Дата>
              </КлючевыеСвойства>
              <Контрагент>
                <Ссылка>99999999-9999-4999-8999-999999999999</Ссылка>
                <КлючевыеСвойства>
                  <Наименование>ООО Внешний Контрагент</Наименование>
                </КлючевыеСвойства>
              </Контрагент>
            </Документ.РеализацияТоваровУслуг>
          </Body>
        </Message>
        """,
    )
    code_delta, report_delta = auditor.run_audit(xml_path, tmp_path / "out_delta", strict=True, full_dump=False)
    assert code_delta == 0
    assert report_delta["findings"] == []

    code_full, report_full = auditor.run_audit(xml_path, tmp_path / "out_full", strict=True, full_dump=True)
    assert code_full == 2
    assert any(f["rule_id"] == "EDX002" for f in report_full["findings"])


def test_native_kd2_data_and_bare_enterprise_data_root(tmp_path: Path) -> None:
    kd2_data = _write_xml(
        tmp_path,
        "kd2_data.xml",
        """
        <_1CV8DtUD xmlns:V8Exch="http://www.1c.ru/V8/1CV8DtUD/">
          <V8Exch:Data>
            <Справочник.Контрагенты>
              <Ссылка>00000000-0000-0000-0000-000000000000</Ссылка>
            </Справочник.Контрагенты>
          </V8Exch:Data>
        </_1CV8DtUD>
        """,
    )
    code1, rep1 = auditor.run_audit(kd2_data, tmp_path / "out1", strict=True)
    assert code1 == 2
    assert rep1["summary"]["objects_scanned"] == 1
    assert any(f["rule_id"] == "EDX001" for f in rep1["findings"])

    bare_ed = _write_xml(
        tmp_path,
        "bare_ed.xml",
        """
        <EnterpriseData>
          <Документ.РеализацияТоваровУслуг>
            <КлючевыеСвойства>
              <Ссылка>11111111-1111-4111-8111-111111111111</Ссылка>
              <Номер>РТ-9</Номер>
              <Дата>2026-04-02T10:00:00</Дата>
            </КлючевыеСвойства>
            <ДанныеВзаиморасчетов>
              <СуммаВключаетНДС>true</СуммаВключаетНДС>
              <Сумма>1000.00</Сумма>
            </ДанныеВзаиморасчетов>
            <Товары>
              <Строка>
                <Количество>2</Количество>
                <Цена>500.00</Цена>
                <Сумма>1000.00</Сумма>
                <СтавкаНДС>НеОблагаетсяНДС</СтавкаНДС>
                <СуммаНДС>0.00</СуммаНДС>
              </Строка>
            </Товары>
          </Документ.РеализацияТоваровУслуг>
        </EnterpriseData>
        """,
    )
    code2, rep2 = auditor.run_audit(bare_ed, tmp_path / "out2", strict=True)
    assert code2 == 0
    assert rep2["summary"]["objects_scanned"] == 1
    assert rep2["findings"] == []


def test_kd2_hierarchical_self_ref_strip_comments_and_dir_excludes_received(tmp_path: Path) -> None:
    # strip_bsl_comments must not truncate URLs inside strings
    code_str = 'Адрес = "https://example.com/api"; // Execute("комментарий")\nExecute("bad");'
    stripped = auditor.strip_bsl_comments(code_str)
    assert "https://example.com/api" in stripped
    assert "комментарий" not in stripped
    assert 'Execute("bad")' in stripped

    # Hierarchical Родитель/Владелец self-referencing PKO must NOT be flagged as cycle
    kd2 = _write_xml(
        tmp_path,
        "hier.xml",
        """
        <ПравилаОбмена>
          <ПравилаКонвертацииОбъектов>
            <Правило>
              <Код>ПКО_Номенклатура</Код>
              <Свойства>
                <Свойство>
                  <Источник Имя="Родитель"/>
                  <Приемник Имя="Родитель"/>
                  <КодПравилаКонвертации>ПКО_Номенклатура</КодПравилаКонвертации>
                </Свойство>
                <Свойство>
                  <Источник>Владелец</Источник>
                  <КодПравилаКонвертации>ПКО_Номенклатура</КодПравилаКонвертации>
                </Свойство>
              </Свойства>
            </Правило>
          </ПравилаКонвертацииОбъектов>
        </ПравилаОбмена>
        """,
    )
    code_k, rep_k = auditor.run_audit(kd2, tmp_path / "out_k", strict=True)
    assert code_k == 0
    assert rep_k["findings"] == []

    # Directory --input must exclude --received file so it does not self-echo
    batch_dir = tmp_path / "batch"
    batch_dir.mkdir()
    _write_xml(
        batch_dir,
        "sent.xml",
        """
        <Message>
          <Header><From>UT11</From><To>BP30</To><MessageNo>1</MessageNo><ReceivedNo>0</ReceivedNo></Header>
          <Body><Справочник.Контрагенты><Ссылка>11111111-1111-4111-8111-111111111111</Ссылка></Справочник.Контрагенты></Body>
        </Message>
        """,
    )
    rec = _write_xml(
        batch_dir,
        "received.xml",
        """
        <Message>
          <Header><From>BP30</From><To>UT11</To><MessageNo>1</MessageNo><ReceivedNo>1</ReceivedNo></Header>
          <Body><Справочник.Контрагенты><Ссылка>22222222-2222-4222-8222-222222222222</Ссылка></Справочник.Контрагенты></Body>
        </Message>
        """,
    )
    code_b, rep_b = auditor.run_audit(batch_dir, tmp_path / "out_b", received_path=rec, strict=True)
    assert code_b == 0
    assert rep_b["summary"]["echo_loop_guids"] == 0
    assert rep_b["summary"]["files_scanned"] == 2


def test_nested_enterprise_data_confirmation_and_nested_data_property(tmp_path: Path) -> None:
    xml_path = _write_xml(
        tmp_path,
        "nested_ed.xml",
        """
        <msg:Message
            xmlns:msg="http://www.1c.ru/SSL/Exchange/Message"
            xmlns:ed="http://v8.1c.ru/edi/edi_stnd/EnterpriseData/1.15">
          <msg:Header>
            <msg:Format>http://v8.1c.ru/edi/edi_stnd/EnterpriseData/1.15</msg:Format>
            <msg:Confirmation>
              <msg:From>UT11</msg:From>
              <msg:To>BP30</msg:To>
              <msg:MessageNo>42</msg:MessageNo>
              <msg:ReceivedNo>41</msg:ReceivedNo>
            </msg:Confirmation>
          </msg:Header>
          <msg:Body>
            <ed:EnterpriseData>
              <ed:Справочник.Контрагенты>
                <ed:Ссылка>11111111-1111-4111-8111-111111111111</ed:Ссылка>
                <ed:ИНН>7707083893</ed:ИНН>
                <ed:Данные>
                  <ed:Имя>Вложенное свойство</ed:Имя>
                  <ed:Код>001</ed:Код>
                </ed:Данные>
              </ed:Справочник.Контрагенты>
              <ed:Документ.РеализацияТоваровУслуг>
                <ed:КлючевыеСвойства>
                  <ed:Ссылка>22222222-2222-4222-8222-222222222222</ed:Ссылка>
                  <ed:Номер>РТ-42</ed:Номер>
                  <ed:Дата>2026-04-05T10:00:00</ed:Дата>
                </ed:КлючевыеСвойства>
                <ed:Контрагент>
                  <ed:Ссылка>11111111-1111-4111-8111-111111111111</ed:Ссылка>
                </ed:Контрагент>
              </ed:Документ.РеализацияТоваровУслуг>
            </ed:EnterpriseData>
          </msg:Body>
        </msg:Message>
        """,
    )
    code, report = auditor.run_audit(xml_path, tmp_path / "out", strict=True)
    assert code == 0
    assert report["findings"] == []
    # Exactly 2 top-level objects: Контрагенты and РеализацияТоваровУслуг (NOT <EnterpriseData>, NOT <Данные> children)
    assert report["summary"]["objects_scanned"] == 2
    assert report["files"][0]["header"]["From"] == "UT11"
    assert report["files"][0]["header"]["MessageNo"] == "42"

    # Confirmation directly inside <Message> before <Body>
    xml_conf = _write_xml(
        tmp_path,
        "msg_conf.xml",
        """
        <Message>
          <Confirmation>
            <From>UT11</From>
            <To>BP30</To>
            <MessageNo>7</MessageNo>
            <ReceivedNo>6</ReceivedNo>
          </Confirmation>
          <Body>
            <EnterpriseData>
              <Справочник.Контрагенты>
                <Ссылка>33333333-3333-4333-8333-333333333333</Ссылка>
              </Справочник.Контрагенты>
            </EnterpriseData>
          </Body>
        </Message>
        """,
    )
    code2, rep2 = auditor.run_audit(xml_conf, tmp_path / "out2", strict=True)
    assert code2 == 0
    assert rep2["summary"]["objects_scanned"] == 1
    assert rep2["files"][0]["header"]["MessageNo"] == "7"


def test_xdto_direct_natural_keys_and_kd2_nested_groups(tmp_path: Path) -> None:
    xml_path = _write_xml(
        tmp_path,
        "xdto_keys.xml",
        """
        <Message>
          <Header><From>UT11</From><To>BP30</To><MessageNo>1</MessageNo><ReceivedNo>0</ReceivedNo></Header>
          <Body>
            <EnterpriseData>
              <Документ.РеализацияТоваровУслуг>
                <КлючевыеСвойства>
                  <Ссылка>11111111-1111-4111-8111-111111111111</Ссылка>
                  <Номер>РТ-77</Номер>
                  <Дата>2026-04-06T12:00:00</Дата>
                </КлючевыеСвойства>
                <Контрагент>
                  <Ссылка>99999999-9999-4999-8999-999999999999</Ссылка>
                  <Наименование>ООО Внешний</Наименование>
                  <ИНН>7707083893</ИНН>
                </Контрагент>
                <Номенклатура>
                  <Ссылка>88888888-8888-4888-8888-888888888888</Ссылка>
                  <Артикул>ART-001</Артикул>
                </Номенклатура>
              </Документ.РеализацияТоваровУслуг>
            </EnterpriseData>
          </Body>
        </Message>
        """,
    )
    code_delta, rep_delta = auditor.run_audit(xml_path, tmp_path / "out_d", strict=True, full_dump=False)
    assert code_delta == 0
    assert rep_delta["findings"] == []

    code_full, rep_full = auditor.run_audit(xml_path, tmp_path / "out_f", strict=True, full_dump=True)
    assert code_full == 2
    assert len([f for f in rep_full["findings"] if f["rule_id"] == "EDX002"]) == 2

    # KD2 rules nested inside <Группа> folders
    kd2 = _write_xml(
        tmp_path,
        "kd2_groups.xml",
        """
        <ПравилаОбмена>
          <ПравилаКонвертацииОбъектов>
            <Группа>
              <Код>Справочники</Код>
              <Правило>
                <Код>ПКО_А</Код>
                <Свойства><Свойство><КодПравилаКонвертации>ПКО_Б</КодПравилаКонвертации></Свойство></Свойства>
              </Правило>
              <Группа>
                <Код>Подгруппа</Код>
                <Правило>
                  <Код>ПКО_Б</Код>
                  <Свойства><Свойство><КодПравилаКонвертации>ПКО_А</КодПравилаКонвертации></Свойство></Свойства>
                </Правило>
              </Группа>
            </Группа>
          </ПравилаКонвертацииОбъектов>
          <ПравилаВыгрузкиДанных>
            <Группа>
              <Код>Выгрузка</Код>
              <Правило>
                <Код>ПВД_Откл</Код>
                <Отключить>true</Отключить>
                <ОбъектВыборки>СправочникСсылка.Контрагенты</ОбъектВыборки>
              </Правило>
            </Группа>
          </ПравилаВыгрузкиДанных>
        </ПравилаОбмена>
        """,
    )
    code_k, rep_k = auditor.run_audit(kd2, tmp_path / "out_k", strict=True)
    assert code_k == 2
    assert rep_k["summary"]["pko_scanned"] == 2
    assert rep_k["summary"]["pvd_scanned"] == 1
    assert any("цикл" in f["message"].lower() for f in rep_k["findings"])
    assert any("Отключенное" in f["message"] for f in rep_k["findings"])


def test_cli_help_and_bad_flag_exit_codes() -> None:
    assert auditor.main(["--help"]) == 0
    assert auditor.main(["--nonexistent-bad-flag"]) == 1
