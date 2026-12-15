from __future__ import annotations

import csv
import json
import sys
from decimal import Decimal
from pathlib import Path

import pytest

PRODUCT_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = PRODUCT_DIR.parents[1]
SCRIPTS_DIR = PRODUCT_DIR / "scripts"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import audit_onec_roles_rls as auditor  # noqa: E402
try:
    from publishing import publish_gitverse  # noqa: E402
except ImportError:
    publish_gitverse = None  # type: ignore[assignment]


def _write_role(base: Path, role_name: str, body: str, encoding: str = "utf-8") -> Path:
    role_file = base / role_name / "Ext" / "Rights.xml"
    role_file.parent.mkdir(parents=True, exist_ok=True)
    xml_text = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<Rights xmlns="http://v8.1c.ru/8.2/roles" version="2.17">\n'
        f"{body}\n"
        "</Rights>\n"
    )
    role_file.write_bytes(xml_text.encode(encoding))
    return role_file


def test_rls001_dangerous_admin_privileges_on_non_admin_role(tmp_path: Path) -> None:
    roles_dir = tmp_path / "Roles"
    _write_role(
        roles_dir,
        "ОператорСклада",
        """
        <setForNewObjects>true</setForNewObjects>
        <object>
            <name>Configuration.ERP</name>
            <right><name>Administration</name><value>true</value></right>
            <right><name>ExclusiveMode</name><value>true</value></right>
            <right><name>InteractiveOpenExtDataProcessors</name><value>true</value></right>
        </object>
        """,
    )
    report, findings, errors = auditor.audit_roles(roles_dir)
    assert not errors
    rls001 = [f for f in findings if f.rule_id == "RLS001"]
    assert len(rls001) == 4
    assert all(f.severity == "critical" for f in rls001)
    assert {f.right_name for f in rls001} == {
        "setForNewObjects",
        "Administration",
        "ExclusiveMode",
        "InteractiveOpenExtDataProcessors",
    }
    assert report["summary"]["by_rule"]["RLS001"] == 4


def test_rls001_admin_roles_exempt(tmp_path: Path) -> None:
    roles_dir = tmp_path / "Roles"
    for admin_name in ("ПолныеПрава", "Администратор", "АдминистраторСистемы", "FullAccess", "SystemAdministrator"):
        _write_role(
            roles_dir,
            admin_name,
            """
            <setForNewObjects>true</setForNewObjects>
            <object>
                <name>Configuration.ERP</name>
                <right><name>Administration</name><value>true</value></right>
                <right><name>DataAdministration</name><value>true</value></right>
                <right><name>UpdateDataBaseConfiguration</name><value>true</value></right>
                <right><name>InteractiveOpenExtReports</name><value>true</value></right>
            </object>
            <object>
                <name>Catalog.ФизическиеЛица</name>
                <right><name>Read</name><value>true</value></right>
                <right><name>InteractiveDelete</name><value>true</value></right>
            </object>
            """,
        )
    report, findings, errors = auditor.audit_roles(roles_dir)
    assert not errors
    non_clone = [f for f in findings if f.rule_id != "RLS006"]
    assert non_clone == []
    assert len(report["summary"]["admin_roles"]) == 5


def test_rls002_interactive_delete_on_operational_role(tmp_path: Path) -> None:
    roles_dir = tmp_path / "Roles"
    _write_role(
        roles_dir,
        "МенеджерЗакупок",
        """
        <setForNewObjects>false</setForNewObjects>
        <object>
            <name>Document.ПоступлениеТоваров</name>
            <right><name>InteractiveDelete</name><value>true</value></right>
            <right><name>InteractiveDeleteMarked</name><value>true</value></right>
        </object>
        <object>
            <name>Catalog.Номенклатура</name>
            <right><name>InteractiveDeletePredefinedData</name><value>true</value></right>
        </object>
        <object>
            <name>ChartOfAccounts.Хозрасчетный</name>
            <right><name>InteractiveClearDeletionMarkPredefinedData</name><value>true</value></right>
        </object>
        <object>
            <name>AccumulationRegister.ТоварыНаСкладах</name>
            <right><name>InteractiveDelete</name><value>true</value></right>
        </object>
        """,
    )
    _, findings, errors = auditor.audit_roles(roles_dir)
    assert not errors
    rls002 = [f for f in findings if f.rule_id == "RLS002"]
    assert len(rls002) == 5
    assert all(f.severity == "critical" for f in rls002)


def test_rls003_sensitive_pii_without_and_with_rls(tmp_path: Path) -> None:
    roles_dir = tmp_path / "Roles"
    _write_role(
        roles_dir,
        "СпециалистКадров",
        """
        <setForNewObjects>false</setForNewObjects>
        <object>
            <name>Catalog.ФизическиеЛица</name>
            <right><name>Read</name><value>true</value></right>
            <right><name>Update</name><value>true</value></right>
        </object>
        <object>
            <name>Catalog.Сотрудники</name>
            <right>
                <name>Read</name>
                <value>true</value>
                <restrictionByCondition>
                    <condition>ГДЕ Организация В (&amp;ДоступныеОрганизации)</condition>
                </restrictionByCondition>
            </right>
        </object>
        <object>
            <name>InformationRegister.ПаспортныеДанные</name>
            <right><name>Insert</name><value>true</value></right>
        </object>
        """,
    )
    _, findings, errors = auditor.audit_roles(roles_dir)
    assert not errors
    rls003 = [f for f in findings if f.rule_id == "RLS003"]
    assert len(rls003) == 2
    assert {f.object_name for f in rls003} == {
        "Catalog.ФизическиеЛица",
        "InformationRegister.ПаспортныеДанные",
    }
    assert all(f.severity == "high" for f in rls003)


def test_rls004_heavy_rls_query_patterns(tmp_path: Path) -> None:
    roles_dir = tmp_path / "Roles"
    _write_role(
        roles_dir,
        "АналитикПродаж",
        """
        <setForNewObjects>false</setForNewObjects>
        <object>
            <name>Document.ЗаказКлиента</name>
            <right>
                <name>Read</name>
                <value>true</value>
                <restrictionByCondition>
                    <condition>ГДЕ Контрагент В (ВЫБРАТЬ Т.Ссылка ИЗ Справочник.Контрагенты КАК Т ГДЕ Т.Наименование ПОДОБНО "%ООО%")</condition>
                </restrictionByCondition>
            </right>
        </object>
        <object>
            <name>Document.СчетНаОплату</name>
            <right>
                <name>Read</name>
                <value>true</value>
                <restrictionByCondition>
                    <condition>ГДЕ Организация.ГоловнаяОрганизация = &amp;Организация ИЛИ Подразделение.Владелец = &amp;Подразделение</condition>
                </restrictionByCondition>
            </right>
        </object>
        """,
    )
    _, findings, errors = auditor.audit_roles(roles_dir)
    assert not errors
    rls004 = [f for f in findings if f.rule_id == "RLS004"]
    assert len(rls004) == 2
    assert all(f.severity == "high" for f in rls004)
    messages = " ".join(f.message for f in rls004)
    assert "ВЫБРАТЬ" in messages
    assert "ПОДОБНО" in messages
    assert "ИЛИ" in messages


def test_rls005_broken_syntax_guid_and_empty_condition(tmp_path: Path) -> None:
    roles_dir = tmp_path / "Roles"
    _write_role(
        roles_dir,
        "БухгалтерБанк",
        """
        <setForNewObjects>false</setForNewObjects>
        <object>
            <name>Catalog.РасчетныеСчета</name>
            <right>
                <name>Read</name>
                <value>true</value>
                <restrictionByCondition>
                    <condition>ГДЕ Владелец = УникальныйИдентификатор("123e4567-e89b-12d3-a456-426614174000"</condition>
                </restrictionByCondition>
            </right>
            <right>
                <name>Update</name>
                <value>true</value>
                <restrictionByCondition>
                    <condition>   </condition>
                </restrictionByCondition>
            </right>
        </object>
        <object>
            <name>Document.ПлатежноеПоручение</name>
            <right>
                <name>Read</name>
                <value>true</value>
                <restrictionByCondition>
                    <condition>ГДЕ Комментарий = "незакрытая кавычка</condition>
                </restrictionByCondition>
            </right>
        </object>
        """,
    )
    _, findings, errors = auditor.audit_roles(roles_dir)
    assert not errors
    rls005 = [f for f in findings if f.rule_id == "RLS005"]
    assert len(rls005) == 4
    joined = " | ".join(f.message for f in rls005)
    assert "несбалансированные скобки" in joined
    assert "несбалансированные кавычки" in joined
    assert "GUID" in joined
    assert "пустым условием" in joined


def test_rls006_clone_role_jaccard_decimal_threshold(tmp_path: Path) -> None:
    roles_dir = tmp_path / "Roles"
    shared_objects = "\n".join(
        f"<object><name>Catalog.Справочник{i}</name><right><name>Read</name><value>true</value></right></object>"
        for i in range(1, 10)
    )
    # RoleA has 9 rights; RoleB has 10 rights (9 shared -> 9/10 = 90.00% -> RLS006)
    _write_role(roles_dir, "РольА", f"<setForNewObjects>false</setForNewObjects>\n{shared_objects}")
    _write_role(
        roles_dir,
        "РольБ",
        f"<setForNewObjects>false</setForNewObjects>\n{shared_objects}\n"
        "<object><name>Catalog.Доп1</name><right><name>Read</name><value>true</value></right></object>",
    )
    # RoleC has 11 rights (9 shared with RoleA -> 9/11 = 81.82% -> NOT clone with RoleA;
    # 9 shared with RoleB -> 9/12 = 75.00% -> NOT clone with RoleB)
    _write_role(
        roles_dir,
        "РольВ",
        f"<setForNewObjects>false</setForNewObjects>\n{shared_objects}\n"
        "<object><name>Catalog.Доп2</name><right><name>Read</name><value>true</value></right></object>\n"
        "<object><name>Catalog.Доп3</name><right><name>Read</name><value>true</value></right></object>",
    )

    report, findings, errors = auditor.audit_roles(roles_dir)
    assert not errors
    rls006 = [f for f in findings if f.rule_id == "RLS006"]
    assert len(rls006) == 1
    assert rls006[0].severity == "medium"
    assert "90.00%" in rls006[0].message
    assert Decimal(report["summary"]["max_role_similarity_pct"]) == Decimal("90.00")


def test_clean_pass_exit_zero_even_in_strict_mode(tmp_path: Path) -> None:
    roles_dir = tmp_path / "Roles"
    out_dir = tmp_path / "out"
    _write_role(
        roles_dir,
        "Кассир",
        """
        <setForNewObjects>false</setForNewObjects>
        <object>
            <name>Catalog.ФизическиеЛица</name>
            <right>
                <name>Read</name>
                <value>true</value>
                <restrictionByCondition>
                    <condition>ГДЕ Организация В (&amp;ДоступныеОрганизации)</condition>
                </restrictionByCondition>
            </right>
        </object>
        <object>
            <name>Document.ЧекККМ</name>
            <right><name>Read</name><value>true</value></right>
            <right><name>Insert</name><value>true</value></right>
            <right><name>SetDeletionMark</name><value>true</value></right>
        </object>
        """,
    )
    rc = auditor.main(["--target", str(roles_dir), "--out-dir", str(out_dir), "--strict"])
    assert rc == 0
    data = json.loads((out_dir / "onec_roles_rls_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["total_findings"] == 0
    assert data["summary"]["strict_failed"] is False


def test_strict_mode_exit_two_on_critical_or_high(tmp_path: Path) -> None:
    roles_dir = tmp_path / "Roles"
    out_dir = tmp_path / "out"
    _write_role(
        roles_dir,
        "ОбычныйПользователь",
        """
        <setForNewObjects>true</setForNewObjects>
        """,
    )
    rc = auditor.main(["--target", str(roles_dir), "--out-dir", str(out_dir), "--strict"])
    assert rc == 2
    data = json.loads((out_dir / "onec_roles_rls_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["strict_failed"] is True


def test_strict_mode_exit_zero_on_medium_only(tmp_path: Path) -> None:
    roles_dir = tmp_path / "Roles"
    out_dir = tmp_path / "out"
    body = """
    <setForNewObjects>false</setForNewObjects>
    <object>
        <name>Catalog.Номенклатура</name>
        <right><name>Read</name><value>true</value></right>
    </object>
    """
    _write_role(roles_dir, "Клон1", body)
    _write_role(roles_dir, "Клон2", body)
    rc = auditor.main(["--target", str(roles_dir), "--out-dir", str(out_dir), "--strict"])
    assert rc == 0
    data = json.loads((out_dir / "onec_roles_rls_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["by_severity"]["medium"] == 1
    assert data["summary"]["strict_failed"] is False


def test_malformed_xml_returns_exit_one(tmp_path: Path) -> None:
    bad_file = tmp_path / "Rights.xml"
    bad_file.write_text("<Rights><object><name>Broken</Rights>", encoding="utf-8")
    rc = auditor.main(["--target", str(bad_file), "--out-dir", str(tmp_path / "out")])
    assert rc == 1


def test_missing_path_and_empty_dir_return_exit_one(tmp_path: Path) -> None:
    rc_missing = auditor.main(
        ["--target", str(tmp_path / "does_not_exist"), "--out-dir", str(tmp_path / "out")]
    )
    assert rc_missing == 1

    empty_dir = tmp_path / "empty_roles"
    empty_dir.mkdir()
    rc_empty = auditor.main(["--target", str(empty_dir), "--out-dir", str(tmp_path / "out2")])
    assert rc_empty == 1


def test_cp1251_and_utf8_sig_encoding_autodetection(tmp_path: Path) -> None:
    roles_dir = tmp_path / "Roles"
    # CP1251 encoded file
    cp1251_file = roles_dir / "РольCP1251" / "Ext" / "Rights.xml"
    cp1251_file.parent.mkdir(parents=True, exist_ok=True)
    xml_cp1251 = (
        '<?xml version="1.0" encoding="windows-1251"?>\n'
        '<Rights xmlns="http://v8.1c.ru/8.2/roles">\n'
        "<setForNewObjects>false</setForNewObjects>\n"
        "<object><name>Catalog.ФизическиеЛица</name>"
        "<right><name>Read</name><value>true</value></right></object>\n"
        "</Rights>\n"
    )
    cp1251_file.write_bytes(xml_cp1251.encode("cp1251"))

    # UTF-8 with BOM
    _write_role(
        roles_dir,
        "РольBOM",
        "<setForNewObjects>false</setForNewObjects>"
        "<object><name>Catalog.Номенклатура</name>"
        "<right><name>Read</name><value>true</value></right></object>",
        encoding="utf-8-sig",
    )

    report, findings, errors = auditor.audit_roles(roles_dir)
    assert not errors
    assert report["summary"]["roles_scanned"] == 2
    assert any(f.rule_id == "RLS003" and f.role == "РольCP1251" for f in findings)


def test_csv_formula_injection_protection(tmp_path: Path) -> None:
    assert auditor.sanitize_csv_cell("=CMD|' /C calc'!A0") == "'=CMD|' /C calc'!A0"
    assert auditor.sanitize_csv_cell("+SUM(A1:A2)") == "'+SUM(A1:A2)"
    assert auditor.sanitize_csv_cell("-A1+B1") == "'-A1+B1"
    assert auditor.sanitize_csv_cell("@HYPERLINK(1)") == "'@HYPERLINK(1)"
    assert auditor.sanitize_csv_cell("\t=1+1") == "'\t=1+1"
    assert auditor.sanitize_csv_cell("\r=1+1") == "'\r=1+1"
    # Valid negative numbers must remain clean
    assert auditor.sanitize_csv_cell("-42") == "-42"
    assert auditor.sanitize_csv_cell("-123.45") == "-123.45"

    # End-to-end CSV write with formula-like role name
    roles_dir = tmp_path / "Roles"
    out_dir = tmp_path / "out"
    _write_role(
        roles_dir,
        "=HYPERLINK_ROLE",
        "<setForNewObjects>true</setForNewObjects>",
    )
    rc = auditor.main(["--target", str(roles_dir), "--out-dir", str(out_dir)])
    assert rc == 0
    with (out_dir / "onec_roles_rls_audit.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 1
    assert rows[0]["role"].startswith("'=")


def test_examples_directory_end_to_end(tmp_path: Path) -> None:
    examples_roles = PRODUCT_DIR / "examples" / "Roles"
    out_dir = tmp_path / "sample_out"
    rc = auditor.main(["--target", str(examples_roles), "--out-dir", str(out_dir)])
    assert rc == 0
    json_path = out_dir / "onec_roles_rls_audit.json"
    md_path = out_dir / "onec_roles_rls_audit.md"
    csv_path = out_dir / "onec_roles_rls_audit.csv"
    assert json_path.exists()
    assert md_path.exists()
    assert csv_path.exists()

    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["summary"]["roles_scanned"] == 4
    for rule_id in ("RLS001", "RLS002", "RLS003", "RLS004", "RLS005", "RLS006"):
        assert data["summary"]["by_rule"][rule_id] >= 1
    assert len(data["privilege_matrix"]["roles"]) == 4


def test_publish_gitverse_render_manifests() -> None:
    if publish_gitverse is None:
        pytest.skip("publishing/ not present in standalone public export")
    templates_dir = REPO_ROOT / "publishing" / "onec-roles-rls-audit"
    rendered = publish_gitverse.render_manifests(
        templates_dir,
        "Nvd147",
        skill_slug="onec-roles-rls-audit",
    )
    assert set(rendered.keys()) == {"ru", "en"}
    for locale in ("ru", "en"):
        assert rendered[locale]["name"] == "onec-roles-rls-audit"
        assert rendered[locale]["category"] == "Development"
        assert rendered[locale]["author"] == "Nvd147"
        assert rendered[locale]["skill_link"] == "Nvd147/agent-skills/onec-roles-rls-audit"
        assert "<YOUR_GITVERSE_USERNAME>" not in json.dumps(rendered[locale], ensure_ascii=False)


def test_edt_rights_extension_and_skip_unrelated_xml(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    edt_rights = src_dir / "Roles" / "МенеджерEDT" / "Rights.rights"
    edt_rights.parent.mkdir(parents=True, exist_ok=True)
    edt_rights.write_text(
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<Rights xmlns="http://v8.1c.ru/8.2/roles">\n'
        "  <setForNewObjects>false</setForNewObjects>\n"
        "  <object><name>Catalog.ФизическиеЛица</name><right><name>Read</name><value>true</value></right></object>\n"
        "</Rights>\n",
        encoding="utf-8",
    )
    # Unrelated XML and malformed non-Rights XML should be skipped gracefully
    (src_dir / "Configuration.xml").write_text("<MetaDataObject><Configuration/></MetaDataObject>\n", encoding="utf-8")
    (src_dir / "BrokenOther.xml").write_text("<Other><Rights>not closed", encoding="utf-8")

    report, findings, errors = auditor.audit_roles(src_dir)
    assert not errors
    assert report["summary"]["roles_scanned"] == 1
    assert report["privilege_matrix"]["roles"][0]["role"] == "МенеджерEDT"
    assert any(f.rule_id == "RLS003" for f in findings)


def test_rls003_ignores_subobjects_and_view_edit_rights(tmp_path: Path) -> None:
    roles_dir = tmp_path / "Roles"
    _write_role(
        roles_dir,
        "ОператорПДн",
        """
        <setForNewObjects>false</setForNewObjects>
        <object>
            <name>Catalog.ФизическиеЛица</name>
            <right><name>View</name><value>true</value></right>
            <right><name>Edit</name><value>true</value></right>
        </object>
        <object>
            <name>Catalog.ФизическиеЛица.Attribute.ИНН</name>
            <right><name>Read</name><value>true</value></right>
        </object>
        <object>
            <name>Document.НачислениеЗарплаты.Form.ФормаДокумента</name>
            <right><name>Read</name><value>true</value></right>
        </object>
        <object>
            <name>Document.НачислениеЗарплаты.TabularSection.Начисления</name>
            <right><name>Update</name><value>true</value></right>
        </object>
        """,
    )
    _, findings, errors = auditor.audit_roles(roles_dir)
    assert not errors
    assert [f for f in findings if f.rule_id == "RLS003"] == []


def test_rls004_bsp_template_and_value_current_table_exemptions(tmp_path: Path) -> None:
    roles_dir = tmp_path / "Roles"
    _write_role(
        roles_dir,
        "ПользовательБСП",
        """
        <setForNewObjects>false</setForNewObjects>
        <object>
            <name>Document.ЗаказКлиента</name>
            <right>
                <name>Read</name>
                <value>true</value>
                <restrictionByCondition>
                    <condition>ГДЕ ТекущаяТаблица.Организация = &amp;Организация ИЛИ ТекущаяТаблица.ВидОперации = ЗНАЧЕНИЕ(Перечисление.ВидыОпераций.Продажа)</condition>
                </restrictionByCondition>
            </right>
        </object>
        <restrictionTemplate>
            <name>ДляОбъекта</name>
            <condition>ГДЕ Ссылка В (ВЫБРАТЬ ПЕРВЫЕ 1 Т.Значение ИЗ РегистрСведений.ЗначенияГруппДоступа КАК Т)</condition>
        </restrictionTemplate>
        """,
    )
    _, findings, errors = auditor.audit_roles(roles_dir)
    assert not errors
    assert [f for f in findings if f.rule_id == "RLS004"] == []


def test_non_system_admin_roles_not_exempt_and_rls006_distinguishes_rls(tmp_path: Path) -> None:
    roles_dir = tmp_path / "Roles"
    for role_name in ("АдминистраторЗала", "АдминистраторКлиники"):
        _write_role(
            roles_dir,
            role_name,
            """
            <setForNewObjects>true</setForNewObjects>
            <object>
                <name>Catalog.Номенклатура</name>
                <right><name>Read</name><value>true</value></right>
            </object>
            """,
        )
    report, findings, errors = auditor.audit_roles(roles_dir)
    assert not errors
    assert report["summary"]["admin_roles"] == []
    rls001_roles = {f.role for f in findings if f.rule_id == "RLS001"}
    assert rls001_roles == {"АдминистраторЗала", "АдминистраторКлиники"}

    # Roles with identical rights but different RLS conditions must NOT be flagged as clones
    rls_dir = tmp_path / "RlsDiff"
    _write_role(
        rls_dir,
        "МенеджерМосква",
        """
        <setForNewObjects>false</setForNewObjects>
        <object>
            <name>Document.ЗаказКлиента</name>
            <right>
                <name>Read</name><value>true</value>
                <restrictionByCondition><condition>ГДЕ Регион = "Москва"</condition></restrictionByCondition>
            </right>
        </object>
        """,
    )
    _write_role(
        rls_dir,
        "МенеджерСПб",
        """
        <setForNewObjects>false</setForNewObjects>
        <object>
            <name>Document.ЗаказКлиента</name>
            <right>
                <name>Read</name><value>true</value>
                <restrictionByCondition><condition>ГДЕ Регион = "СПб"</condition></restrictionByCondition>
            </right>
        </object>
        """,
    )
    _, diff_findings, diff_errors = auditor.audit_roles(rls_dir)
    assert not diff_errors
    assert [f for f in diff_findings if f.rule_id == "RLS006"] == []

    # standalone="yes" in XML prolog with windows-1251 encoding
    norm = auditor.normalize_xml_prolog('<?xml version="1.0" encoding="windows-1251" standalone="yes"?><Rights/>')
    assert "windows-1251" not in norm
    assert 'standalone="yes"' in norm


def test_infer_role_name_resolves_relative_single_file_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    role_dir = tmp_path / "Roles" / "ПолныеПрава"
    ext_rights = role_dir / "Ext" / "Rights.xml"
    ext_rights.parent.mkdir(parents=True, exist_ok=True)
    ext_rights.write_text(
        '<Rights xmlns="http://v8.1c.ru/8.2/roles"><setForNewObjects>true</setForNewObjects></Rights>\n',
        encoding="utf-8",
    )
    edt_rights = role_dir / "Rights.rights"
    edt_rights.write_text(
        '<Rights xmlns="http://v8.1c.ru/8.2/roles"><setForNewObjects>true</setForNewObjects></Rights>\n',
        encoding="utf-8",
    )

    monkeypatch.chdir(role_dir)
    report_xml, findings_xml, errors_xml = auditor.audit_roles(Path("Ext/Rights.xml"))
    assert not errors_xml
    assert report_xml["privilege_matrix"]["roles"][0]["role"] == "ПолныеПрава"
    assert report_xml["summary"]["admin_roles"] == ["ПолныеПрава"]
    assert findings_xml == []

    report_edt, findings_edt, errors_edt = auditor.audit_roles(Path("Rights.rights"))
    assert not errors_edt
    assert report_edt["privilege_matrix"]["roles"][0]["role"] == "ПолныеПрава"
    assert report_edt["summary"]["admin_roles"] == ["ПолныеПрава"]
    assert findings_edt == []


def test_rls004_bsp31_access_group_tables_exempt_subquery_but_still_flag_like(tmp_path: Path) -> None:
    roles_dir = tmp_path / "Roles"
    _write_role(
        roles_dir,
        "ПользовательБСП31",
        """
        <setForNewObjects>false</setForNewObjects>
        <object>
            <name>Document.РеализацияТоваровУслуг</name>
            <right>
                <name>Read</name>
                <value>true</value>
                <restrictionByCondition>
                    <condition>ГДЕ Ссылка В (ВЫБРАТЬ Т.Объект ИЗ РегистрСведений.КлючиДоступаОбъектов КАК Т)</condition>
                </restrictionByCondition>
            </right>
        </object>
        <restrictionTemplate>
            <name>ШаблонТаблицы</name>
            <condition>ГДЕ Ссылка В (ВЫБРАТЬ Т.Ссылка ИЗ РегистрСведений.ТаблицыГруппДоступа КАК Т ГДЕ Т.Состав В (ВЫБРАТЬ С.Группа ИЗ РегистрСведений.СоставыГруппДоступа КАК С))</condition>
        </restrictionTemplate>
        <restrictionTemplate>
            <name>ШаблонСПодобно</name>
            <condition>ГДЕ Ссылка В (ВЫБРАТЬ Т.Объект ИЗ РегистрСведений.КлючиДоступаОбъектов КАК Т) И Наименование ПОДОБНО "%секрет%"</condition>
        </restrictionTemplate>
        """,
    )
    _, findings, errors = auditor.audit_roles(roles_dir)
    assert not errors
    rls004 = [f for f in findings if f.rule_id == "RLS004"]
    assert len(rls004) == 1
    assert rls004[0].object_name == "RestrictionTemplate.ШаблонСПодобно"
    assert "ПОДОБНО" in rls004[0].message
    assert "вложенный подзапрос" not in rls004[0].message


def test_cli_help_and_bad_flag_exit_codes() -> None:
    assert auditor.main(["--help"]) == 0
    assert auditor.main(["--nonexistent-bad-flag"]) == 1
