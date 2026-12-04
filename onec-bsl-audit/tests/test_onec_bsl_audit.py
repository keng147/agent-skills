import csv
import json
import sys
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL_DIR / "scripts"))

import audit_bsl as ab  # noqa: E402


def test_examples_end_to_end_detects_all_rules(tmp_path: Path):
    out_dir = tmp_path / "out"
    code = ab.main([
        "--target", str(SKILL_DIR / "examples" / "DocumentModule_BadSample.bsl"),
        "--out-dir", str(out_dir),
        "--strict",
    ])
    assert code == 2

    report = json.loads((out_dir / "bsl_audit.json").read_text(encoding="utf-8"))
    rules = {f["rule_id"] for f in report["findings"]}
    assert {"BSL001", "BSL002", "BSL003", "BSL004", "BSL005", "BSL006", "BSL007"} <= rules

    assert (out_dir / "bsl_audit.md").exists()
    assert (out_dir / "bsl_audit.csv").exists()

    # Secrets must be redacted in snippets
    sec_findings = [f for f in report["findings"] if f["rule_id"] == "BSL007"]
    assert len(sec_findings) == 2
    for sf in sec_findings:
        assert "Demo_Secret_Pass_2026!" not in sf["snippet"]
        assert "***REDACTED***" in sf["snippet"]


def test_clean_bsl_code_passes_strict(tmp_path: Path):
    clean = tmp_path / "GoodModule.bsl"
    clean.write_text(
        "&НаСервере\n"
        "Процедура ПровестиБезопасно()\n"
        "\tНачатьТранзакцию();\n"
        "\tПопытка\n"
        "\t\tЗапрос = Новый Запрос;\n"
        "\t\tЗапрос.Текст = \"\n"
        "\t\t\t|ВЫБРАТЬ Т.Ссылка КАК Ссылка\n"
        "\t\t\t|ПОМЕСТИТЬ ВТ_Ссылки\n"
        "\t\t\t|ИЗ Справочник.Номенклатура КАК Т\n"
        "\t\t\t|ИНДЕКСИРОВАТЬ ПО Ссылка\";\n"
        "\t\tРезультат = Запрос.Выполнить();\n"
        "\t\tЗафиксироватьТранзакцию();\n"
        "\tИсключение\n"
        "\t\tОтменитьТранзакцию();\n"
        "\t\tЗаписьЖурналаРегистрации(\"Ошибка\", УровеньЖурналаРегистрации.Ошибка);\n"
        "\t\tВызватьИсключение;\n"
        "\tКонецПопытки;\n"
        "КонецПроцедуры\n",
        encoding="utf-8-sig",
    )
    out_dir = tmp_path / "out_clean"
    code = ab.main(["--target", str(clean), "--out-dir", str(out_dir), "--strict"])
    assert code == 0
    report = json.loads((out_dir / "bsl_audit.json").read_text(encoding="utf-8"))
    assert report["summary"]["total_findings"] == 0


def test_cp1251_directory_scan_and_comments_ignored(tmp_path: Path):
    sub = tmp_path / "src"
    sub.mkdir()
    bsl = sub / "Legacy.os"
    bsl.write_text(
        "// Пароль = \"CommentedOutSecret\";\n"
        "Процедура Тест()\n"
        "\tПока Истина Цикл\n"
        "\t\t// Запрос.Выполнить();\n"
        "\t\tЗапрос.Выполнить();\n"
        "\tКонецЦикла;\n"
        "КонецПроцедуры\n",
        encoding="cp1251",
    )
    out_dir = tmp_path / "out_dir"
    code = ab.main(["--target", str(sub), "--out-dir", str(out_dir)])
    assert code == 0
    report = json.loads((out_dir / "bsl_audit.json").read_text(encoding="utf-8"))
    assert report["files"][0]["encoding"] == "cp1251"
    rules = [f["rule_id"] for f in report["findings"]]
    assert rules == ["BSL001"]
    assert report["findings"][0]["line"] == 5


def test_csv_formula_injection_neutralization(tmp_path: Path):
    bsl = tmp_path / "Inj.bsl"
    bsl.write_text(
        "Процедура Тест()\n"
        "\tДля А = 1 По 2 Цикл\n"
        "\t\tЗапрос = Новый Запрос; // =CMD|' /C calc'!A0\n"
        "\tКонецЦикла;\n"
        "КонецПроцедуры\n",
        encoding="utf-8",
    )
    # Also verify csv_safe directly on dangerous prefixes
    assert ab.csv_safe("=HYPERLINK(\"http://evil\")").startswith("'")
    assert ab.csv_safe("+1+1").startswith("'")
    assert ab.csv_safe("-2+3").startswith("'")
    assert ab.csv_safe("@SUM(A1)").startswith("'")

    out_dir = tmp_path / "out_csv"
    assert ab.main(["--target", str(bsl), "--out-dir", str(out_dir)]) == 0
    with (out_dir / "bsl_audit.csv").open("r", encoding="utf-8-sig") as fh:
        rows = list(csv.DictReader(fh, delimiter=";"))
    assert len(rows) == 1
    assert rows[0]["rule_id"] == "BSL001"


def test_invalid_target_returns_exit_code_1(tmp_path: Path):
    code = ab.main(["--target", str(tmp_path / "missing.bsl"), "--out-dir", str(tmp_path / "out")])
    assert code == 1

    txt = tmp_path / "notes.txt"
    txt.write_text("hello", encoding="utf-8")
    code2 = ab.main(["--target", str(txt), "--out-dir", str(tmp_path / "out2")])
    assert code2 == 1
