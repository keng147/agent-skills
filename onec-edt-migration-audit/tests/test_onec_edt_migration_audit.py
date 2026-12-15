from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

import pytest

SCRIPT_DIR = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPT_DIR))

import audit_edt_migration as audit  # noqa: E402


SAMPLE_DIR = Path(__file__).resolve().parents[1] / "examples" / "sample_config_xml"


def _write_clean_project(root: Path) -> None:
    (root / ".gitattributes").write_text(
        "* text=auto eol=lf\n*.bsl text working-tree-encoding=UTF-8-BOM\n*.bin filter=lfs diff=lfs merge=lfs -text\n",
        encoding="utf-8",
    )
    (root / "Configuration.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses">\n'
        '  <Configuration uuid="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee">\n'
        "    <Properties>\n"
        "      <CompatibilityMode>Version8_3_20</CompatibilityMode>\n"
        "      <ModalityUseMode>DontUse</ModalityUseMode>\n"
        "    </Properties>\n"
        "    <ChildObjects>\n"
        "      <CommonModule>ОбщийМодуль</CommonModule>\n"
        "    </ChildObjects>\n"
        "  </Configuration>\n"
        "</MetaDataObject>\n",
        encoding="utf-8",
    )
    mod = root / "CommonModules" / "ОбщийМодуль" / "Ext" / "Module.bsl"
    mod.parent.mkdir(parents=True, exist_ok=True)
    mod.write_text(
        "&НаСервере\nПроцедура ВыполнитьПроверку() Экспорт\n    // Комментарий\nКонецПроцедуры\n",
        encoding="utf-8-sig",
    )


def test_sample_config_xml_detects_expected_rules(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    rc = audit.main([
        "--target", str(SAMPLE_DIR),
        "--out-dir", str(out_dir),
        "--lfs-threshold-kb", "4",
    ])
    assert rc == 0

    json_path = out_dir / "edt_migration_audit.json"
    md_path = out_dir / "edt_migration_audit.md"
    csv_path = out_dir / "edt_migration_audit.csv"
    assert json_path.is_file()
    assert md_path.is_file()
    assert csv_path.is_file()

    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["project_type"] == "configurator_xml"
    assert data["summary"]["readiness"] == "BLOCKED"
    rules_found = set(data["summary"]["by_rule"].keys())
    assert {"EDT002", "EDT003", "EDT004", "EDT005", "EDT006", "EDT007"}.issubset(rules_found)


def test_clean_project_passes_strict_mode(tmp_path: Path) -> None:
    proj = tmp_path / "clean"
    proj.mkdir()
    _write_clean_project(proj)

    out_dir = tmp_path / "out"
    rc = audit.main(["--target", str(proj), "--out-dir", str(out_dir), "--strict"])
    assert rc == 0
    data = json.loads((out_dir / "edt_migration_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["total_findings"] == 0
    assert data["summary"]["readiness"] == "READY"


def test_edt001_long_relative_path(tmp_path: Path) -> None:
    proj = tmp_path / "longpath"
    proj.mkdir()
    _write_clean_project(proj)
    nested = proj / "Catalogs" / "VeryLongCatalogName" / "Forms" / "VeryLongManagedFormName" / "Ext" / "Form" / "Module.bsl"
    nested.parent.mkdir(parents=True, exist_ok=True)
    nested.write_text("// ok\n", encoding="utf-8")

    report = audit.audit_directory(proj, max_path_limit=60)
    edt001 = [f for f in report["findings"] if f["rule_id"] == "EDT001"]
    assert len(edt001) == 1
    assert edt001[0]["severity"] == "critical"
    assert "VeryLongCatalogName" in edt001[0]["file"]


def test_edt002_cp1251_and_missing_gitattributes(tmp_path: Path) -> None:
    proj = tmp_path / "enc"
    proj.mkdir()
    _write_clean_project(proj)
    (proj / ".gitattributes").unlink()
    cp_mod = proj / "CommonModules" / "Старый" / "Ext" / "Module.bsl"
    cp_mod.parent.mkdir(parents=True, exist_ok=True)
    cp_mod.write_bytes("// Кириллица в CP1251\r\n".encode("cp1251"))

    report = audit.audit_directory(proj)
    edt002 = [f for f in report["findings"] if f["rule_id"] == "EDT002"]
    assert len(edt002) == 2
    assert any(f["file"] == ".gitattributes" for f in edt002)
    assert any("Старый" in f["file"] for f in edt002)


def test_edt003_zero_uuid_and_missing_child_object(tmp_path: Path) -> None:
    proj = tmp_path / "broken_meta"
    proj.mkdir()
    _write_clean_project(proj)
    (proj / "Configuration.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<MetaDataObject>\n"
        '  <Configuration uuid="00000000-0000-0000-0000-000000000000">\n'
        "    <Properties>\n"
        "      <CompatibilityMode>DontUse</CompatibilityMode>\n"
        "      <ModalityUseMode>DontUse</ModalityUseMode>\n"
        "    </Properties>\n"
        "    <ChildObjects>\n"
        "      <Document>ПропавшийДокумент</Document>\n"
        "    </ChildObjects>\n"
        "  </Configuration>\n"
        "</MetaDataObject>\n",
        encoding="utf-8",
    )
    report = audit.audit_directory(proj)
    edt003 = [f for f in report["findings"] if f["rule_id"] == "EDT003"]
    assert len(edt003) == 2
    assert all(f["severity"] == "critical" for f in edt003)


def test_edt004_large_binary_with_and_without_lfs(tmp_path: Path) -> None:
    proj = tmp_path / "bin_test"
    proj.mkdir()
    _write_clean_project(proj)
    # Remove *.bin LFS rule to trigger EDT004 with default 512 KB threshold
    (proj / ".gitattributes").write_text("* text=auto eol=lf\n", encoding="utf-8")
    big_bin = proj / "CommonTemplates" / "BigTemplate" / "Ext" / "Template.bin"
    big_bin.parent.mkdir(parents=True, exist_ok=True)
    big_bin.write_bytes(b"\x00" * (520 * 1024))

    report_no_lfs = audit.audit_directory(proj)
    edt004 = [f for f in report_no_lfs["findings"] if f["rule_id"] == "EDT004"]
    assert len(edt004) == 1
    assert edt004[0]["severity"] == "high"

    # Add LFS rule and confirm finding disappears
    (proj / ".gitattributes").write_text(
        "* text=auto eol=lf\n*.bin filter=lfs diff=lfs merge=lfs -text\n",
        encoding="utf-8",
    )
    report_with_lfs = audit.audit_directory(proj)
    assert not [f for f in report_with_lfs["findings"] if f["rule_id"] == "EDT004"]


def test_edt005_compatibility_and_modality_versions(tmp_path: Path) -> None:
    proj = tmp_path / "compat"
    proj.mkdir()
    _write_clean_project(proj)
    (proj / "Configuration.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<MetaDataObject>\n"
        '  <Configuration uuid="11111111-1111-1111-1111-111111111111">\n'
        "    <Properties>\n"
        "      <CompatibilityMode>Version8_3_17</CompatibilityMode>\n"
        "      <ModalityUseMode>Use</ModalityUseMode>\n"
        "    </Properties>\n"
        "  </Configuration>\n"
        "</MetaDataObject>\n",
        encoding="utf-8",
    )
    report = audit.audit_directory(proj)
    edt005 = [f for f in report["findings"] if f["rule_id"] == "EDT005"]
    assert len(edt005) == 2


def test_edt006_all_modal_calls_and_comment_string_exclusion(tmp_path: Path) -> None:
    proj = tmp_path / "modal"
    proj.mkdir()
    _write_clean_project(proj)
    mod = proj / "CommonModules" / "ОбщийМодуль" / "Ext" / "Module.bsl"
    mod.write_text(
        "&НаКлиенте\n"
        "Процедура Тест()\n"
        '    // Вопрос("комментарий")\n'
        '    Стр = "Предупреждение(в строке)";\n'
        '    Вопрос("1");\n'
        '    Предупреждение("2");\n'
        '    ОткрытьФормуМодально("Форма");\n'
        "    ВвестиСтроку(Стр);\n"
        "    ВвестиЧисло(Числ);\n"
        "    ВвестиДату(Дата);\n"
        "    ВвестиЗначение(Знач);\n"
        "КонецПроцедуры\n",
        encoding="utf-8",
    )
    report = audit.audit_directory(proj)
    edt006 = [f for f in report["findings"] if f["rule_id"] == "EDT006"]
    assert len(edt006) == 7
    assert [f["line"] for f in edt006] == [5, 6, 7, 8, 9, 10, 11]


def test_edt007_ordinary_vs_managed_forms(tmp_path: Path) -> None:
    proj = tmp_path / "forms"
    proj.mkdir()
    _write_clean_project(proj)
    ord_form = proj / "Catalogs" / "Номенклатура" / "Forms" / "СтараяФорма.xml"
    ord_form.parent.mkdir(parents=True, exist_ok=True)
    ord_form.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<MetaDataObject><Form><Properties><FormType>Ordinary</FormType></Properties></Form></MetaDataObject>\n",
        encoding="utf-8",
    )
    mng_form = proj / "Catalogs" / "Номенклатура" / "Forms" / "НоваяФорма.xml"
    mng_form.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<MetaDataObject><Form><Properties><FormType>Managed</FormType></Properties></Form></MetaDataObject>\n",
        encoding="utf-8",
    )
    report = audit.audit_directory(proj)
    edt007 = [f for f in report["findings"] if f["rule_id"] == "EDT007"]
    assert len(edt007) == 1
    assert edt007[0]["severity"] == "medium"
    assert "СтараяФорма.xml" in edt007[0]["file"]


def test_edt008_monolithic_module_over_3000_lines(tmp_path: Path) -> None:
    proj = tmp_path / "mono"
    proj.mkdir()
    _write_clean_project(proj)
    mod = proj / "CommonModules" / "ОбщийМодуль" / "Ext" / "Module.bsl"
    mod.write_text("// строка\n" * 3005, encoding="utf-8")

    report = audit.audit_directory(proj)
    edt008 = [f for f in report["findings"] if f["rule_id"] == "EDT008"]
    assert len(edt008) == 1
    assert edt008[0]["severity"] == "medium"
    assert "3005" in edt008[0]["message"]


def test_edt_mdo_project_detection_and_rules(tmp_path: Path) -> None:
    proj = tmp_path / "edt_proj"
    proj.mkdir()
    (proj / ".gitattributes").write_text("* text=auto eol=lf\n", encoding="utf-8")
    cfg_mdo = proj / "src" / "Configuration" / "Configuration.mdo"
    cfg_mdo.parent.mkdir(parents=True, exist_ok=True)
    cfg_mdo.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<mdclass:Configuration xmlns:mdclass="http://g5.1c.ru/v8/dt/metadata/mdclass">\n'
        "  <compatibilityMode>Version8_3_10</compatibilityMode>\n"
        "  <modalityUseMode>Use</modalityUseMode>\n"
        "</mdclass:Configuration>\n",
        encoding="utf-8",
    )
    report = audit.audit_directory(proj)
    assert report["project_type"] == "edt"
    edt005 = [f for f in report["findings"] if f["rule_id"] == "EDT005"]
    assert len(edt005) == 2


def test_skip_ignored_directories(tmp_path: Path) -> None:
    proj = tmp_path / "skip_test"
    proj.mkdir()
    _write_clean_project(proj)
    for ignored in (".git", "__pycache__", "sample_output"):
        bad = proj / ignored / "Bad.bsl"
        bad.parent.mkdir(parents=True, exist_ok=True)
        bad.write_text('Вопрос("не должно проверяться");\n', encoding="utf-8")

    report = audit.audit_directory(proj)
    assert report["summary"]["total_findings"] == 0


def test_csv_formula_injection_protection(tmp_path: Path) -> None:
    assert audit.csv_safe("=HYPERLINK(\"http://evil\")").startswith("'")
    assert audit.csv_safe("+1+1").startswith("'")
    assert audit.csv_safe("-2+3").startswith("'")
    assert audit.csv_safe("@SUM(A1:A2)").startswith("'")
    assert audit.csv_safe("normal text") == "normal text"

    proj = tmp_path / "csv_inj"
    proj.mkdir()
    _write_clean_project(proj)
    mod = proj / "CommonModules" / "ОбщийМодуль" / "Ext" / "Module.bsl"
    mod.write_text('=Вопрос("инъекция");\n', encoding="utf-8")

    out_dir = tmp_path / "out"
    audit.main(["--target", str(proj), "--out-dir", str(out_dir)])
    with (out_dir / "edt_migration_audit.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert rows
    assert rows[0]["snippet"].startswith("'=")


def test_cli_exit_codes(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"

    # Non-existent path -> 1
    assert audit.main(["--target", str(tmp_path / "missing"), "--out-dir", str(out_dir)]) == 1

    # Empty directory -> 1
    empty = tmp_path / "empty"
    empty.mkdir()
    assert audit.main(["--target", str(empty), "--out-dir", str(out_dir)]) == 1

    # Invalid threshold -> 1
    assert audit.main(["--target", str(SAMPLE_DIR), "--out-dir", str(out_dir), "--max-path-limit", "0"]) == 1

    # --strict with critical/high -> 2
    assert audit.main(["--target", str(SAMPLE_DIR), "--out-dir", str(out_dir), "--strict"]) == 2

    # --strict with only medium finding (EDT008) -> 0
    med_proj = tmp_path / "only_med"
    med_proj.mkdir()
    _write_clean_project(med_proj)
    mod = med_proj / "CommonModules" / "ОбщийМодуль" / "Ext" / "Module.bsl"
    mod.write_text("// ok\n" * 3002, encoding="utf-8")
    assert audit.main(["--target", str(med_proj), "--out-dir", str(out_dir), "--strict"]) == 0


def test_edt003_ignores_zero_uuid_in_value_emptyref_basedon(tmp_path: Path) -> None:
    proj = tmp_path / "zero_uuid_values"
    proj.mkdir()
    _write_clean_project(proj)
    doc = proj / "Documents" / "Заказ.xml"
    doc.parent.mkdir(parents=True, exist_ok=True)
    doc.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" xmlns:xr="http://v8.1c.ru/8.3/xcf/readable">\n'
        '  <Document uuid="11111111-2222-3333-4444-555555555555">\n'
        "    <Properties>\n"
        "      <xr:Value>00000000-0000-0000-0000-000000000000</xr:Value>\n"
        "      <EmptyRef>00000000-0000-0000-0000-000000000000</EmptyRef>\n"
        "      <BasedOn>00000000-0000-0000-0000-000000000000</BasedOn>\n"
        "    </Properties>\n"
        "  </Document>\n"
        "</MetaDataObject>\n",
        encoding="utf-8",
    )
    report = audit.audit_directory(proj)
    edt003 = [f for f in report["findings"] if f["rule_id"] == "EDT003"]
    assert edt003 == []


def test_edt006_multiline_pipe_string_ignored(tmp_path: Path) -> None:
    proj = tmp_path / "multiline_bsl"
    proj.mkdir()
    _write_clean_project(proj)
    mod = proj / "CommonModules" / "ОбщийМодуль" / "Ext" / "Module.bsl"
    mod.write_text(
        "Процедура Тест()\n"
        '    ТекстЗапроса = "ВЫБРАТЬ\n'
        "    |    Вопрос(1) КАК П1,\n"
        "    // комментарий внутри строки\n"
        '    |    Предупреждение(2) КАК П2";\n'
        '    Вопрос("Реальный вызов");\n'
        "КонецПроцедуры\n",
        encoding="utf-8",
    )
    report = audit.audit_directory(proj)
    edt006 = [f for f in report["findings"] if f["rule_id"] == "EDT006"]
    assert len(edt006) == 1
    assert edt006[0]["line"] == 6


def test_gitattributes_parent_walk_to_git_root_and_no_bom_recommendation(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / ".gitattributes").write_text(
        "* text=auto eol=lf\n*.bin filter=lfs diff=lfs merge=lfs -text\n",
        encoding="utf-8",
    )
    sub = repo / "src" / "cf"
    sub.mkdir(parents=True)
    _write_clean_project(sub)
    (sub / ".gitattributes").unlink()

    report = audit.audit_directory(sub)
    assert report["summary"]["has_gitattributes"] is True
    assert not [f for f in report["findings"] if f["rule_id"] == "EDT002"]

    # Without .gitattributes, recommendation must suggest UTF-8 without BOM (never UTF-8-BOM)
    (repo / ".gitattributes").unlink()
    report_missing = audit.audit_directory(sub)
    edt002 = [f for f in report_missing["findings"] if f["rule_id"] == "EDT002"]
    assert len(edt002) == 1
    assert "UTF-8-BOM" not in edt002[0]["recommendation"]
    assert "UTF-8" in edt002[0]["recommendation"]


def test_utf16_bom_and_null_bytes_detection(tmp_path: Path) -> None:
    utf16le = tmp_path / "le.bsl"
    utf16le.write_bytes(b"\xff\xfe" + "// Привет\n".encode("utf-16-le"))
    text_le, enc_le = audit.read_text_auto(utf16le)
    assert enc_le == "utf-16-le"
    assert "Привет" in text_le

    utf16be = tmp_path / "be.bsl"
    utf16be.write_bytes(b"\xfe\xff" + "// Привет\n".encode("utf-16-be"))
    text_be, enc_be = audit.read_text_auto(utf16be)
    assert enc_be == "utf-16-be"
    assert "Привет" in text_be

    nul_file = tmp_path / "nulls.bsl"
    nul_file.write_bytes(b"abc\x00def")
    with pytest.raises(ValueError):
        audit.read_text_auto(nul_file)


def test_single_xml_parse_and_markdown_newline_strip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proj = tmp_path / "parse_once"
    proj.mkdir()
    _write_clean_project(proj)

    orig_fromstring = audit.ET.fromstring
    calls = 0

    def counting_fromstring(text: str):
        nonlocal calls
        calls += 1
        return orig_fromstring(text)

    monkeypatch.setattr(audit.ET, "fromstring", counting_fromstring)
    audit.audit_directory(proj)
    assert calls == 1

    # Verify newlines are stripped in Markdown table cells
    report = audit.audit_directory(proj)
    report["findings"].append(
        {
            "file": "a\nb.xml",
            "line": 1,
            "rule_id": "EDT002",
            "severity": "high",
            "message": "line1\r\nline2",
            "snippet": "",
            "recommendation": "rec1\nrec2",
        }
    )
    out_dir = tmp_path / "md_out"
    audit.write_reports(report, out_dir)
    md = (out_dir / "edt_migration_audit.md").read_text(encoding="utf-8")
    assert "line1 line2" in md
    assert "rec1 rec2" in md
    assert "`a b.xml`" in md


def test_bsl_preprocessor_directives_inside_multiline_pipe_string(tmp_path: Path) -> None:
    proj = tmp_path / "bsl_preproc"
    proj.mkdir()
    _write_clean_project(proj)
    mod = proj / "CommonModules" / "ОбщийМодуль" / "Ext" / "Module.bsl"
    mod.write_text(
        "Процедура ПостроитьЗапрос()\n"
        '    ТекстЗапроса = "ВЫБРАТЬ\n'
        "    |    1 КАК П1,\n"
        "    #Если Сервер Тогда\n"
        "    |    Вопрос(1) КАК П2,\n"
        "    #ИначеЕсли ТолстыйКлиентОбычноеПриложение Тогда\n"
        "    |    Предупреждение(2) КАК П3,\n"
        "    #Иначе\n"
        "    |    ВвестиСтроку(3) КАК П4,\n"
        "    #КонецЕсли\n"
        "    #Область УсловиеЗапроса\n"
        '    |    ОткрытьФормуМодально(4) КАК П5";\n'
        "    #КонецОбласти\n"
        '    Вопрос("Реальный вызов");\n'
        "КонецПроцедуры\n",
        encoding="utf-8",
    )
    report = audit.audit_directory(proj)
    edt006 = [f for f in report["findings"] if f["rule_id"] == "EDT006"]
    assert len(edt006) == 1
    assert edt006[0]["line"] == 14


def test_gitattributes_relative_to_parent_and_ancestor_merging(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    # Root .gitattributes defines path-anchored LFS rule relative to repo root
    (repo / ".gitattributes").write_text(
        "src/cf/CommonTemplates/**/*.bin filter=lfs diff=lfs merge=lfs -text\n",
        encoding="utf-8",
    )
    sub = repo / "src" / "cf"
    sub.mkdir(parents=True)
    _write_clean_project(sub)
    # Local .gitattributes does NOT repeat the LFS rule, only text rules
    (sub / ".gitattributes").write_text("* text=auto eol=lf\n", encoding="utf-8")

    big_bin = sub / "CommonTemplates" / "PrintForm" / "Ext" / "Template.bin"
    big_bin.parent.mkdir(parents=True, exist_ok=True)
    big_bin.write_bytes(b"\x00" * (520 * 1024))

    # Auditing sub-directory must merge ancestor .gitattributes and match relative to repo root
    report = audit.audit_directory(sub)
    assert not [f for f in report["findings"] if f["rule_id"] == "EDT004"]

    # Binary outside the anchored path must still be flagged
    other_bin = sub / "OtherDir" / "Big.bin"
    other_bin.parent.mkdir(parents=True, exist_ok=True)
    other_bin.write_bytes(b"\x00" * (520 * 1024))
    report2 = audit.audit_directory(sub)
    edt004 = [f for f in report2["findings"] if f["rule_id"] == "EDT004"]
    assert len(edt004) == 1
    assert "OtherDir/Big.bin" in edt004[0]["file"]


def test_cli_help_and_bad_flag_exit_codes() -> None:
    assert audit.main(["--help"]) == 0
    assert audit.main(["--nonexistent-bad-flag"]) == 1

