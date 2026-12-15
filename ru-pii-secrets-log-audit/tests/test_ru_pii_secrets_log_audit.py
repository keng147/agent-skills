from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

import pytest

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_ru_pii_secrets as auditor  # noqa: E402

PRODUCT_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_REPO = PRODUCT_ROOT / "examples" / "sample_repo"


def test_snils_pfr_checksum_validation():
    assert auditor.is_valid_snils("112-233-445 95") is True
    assert auditor.is_valid_snils("12345678964") is True
    # Invalid checksum
    assert auditor.is_valid_snils("112-233-445 00") is False
    # All identical digits rejected
    assert auditor.is_valid_snils("000-000-000 00") is False
    assert auditor.is_valid_snils("111-111-111 11") is False


def test_inn_fns_mod11_validation():
    # Valid synthetic 10-digit legal entity INN and 12-digit individual INN
    assert auditor.is_valid_inn("7700123459") is True
    assert auditor.is_valid_inn("770123456703") is True
    # Invalid checksums
    assert auditor.is_valid_inn("7700123450") is False
    assert auditor.is_valid_inn("770123456700") is False
    # Leading 00 rejected
    assert auditor.is_valid_inn("0000123459") is False


def test_luhn_and_card_brands():
    # Valid synthetic MIR card (2200-2204)
    assert auditor.is_valid_luhn("2200123456789019") is True
    assert auditor.detect_card_brand("2200123456789019") == "МИР"
    # Invalid Luhn
    assert auditor.is_valid_luhn("2200123456789010") is False
    # Visa & Mastercard detection
    assert auditor.detect_card_brand("4111111111111111") == "Visa"
    assert auditor.is_valid_luhn("4111111111111111") is True
    assert auditor.detect_card_brand("5500000000000004") == "Mastercard"
    assert auditor.is_valid_luhn("5500000000000004") is True


def test_rupii001_002_003_004_in_logs(tmp_path: Path):
    log_file = tmp_path / "service.jsonl"
    log_file.write_text(
        "\n".join(
            [
                '{"event":"kyc","snils":"12345678964","inn":"770123456703"}',
                '{"event":"doc","passport":"серия 4512 номер 654321"}',
                '{"event":"pay","card":"2200 1234 5678 9019"}',
                '{"event":"contact","phone":"89991234567","email":"petr.test@example.ru"}',
                '{"event":"noise","snils":"112-233-445 00","inn":"7700123450","card":"2200 1234 5678 9010"}',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    findings = auditor.scan_file(log_file, "log", "service.jsonl", llm_audit=False)
    rules = [f.rule_id for f in findings]
    assert "RUPII001" in rules
    assert "RUPII002" in rules
    assert rules.count("RUPII003") == 2
    assert rules.count("RUPII004") == 2
    # Ensure invalid noise line produced 0 findings
    assert all(f.line != 5 for f in findings)


def test_rupii004_not_triggered_in_source_code(tmp_path: Path):
    code_file = tmp_path / "contacts.py"
    code_file.write_text(
        'SUPPORT_PHONE = "+7 (999) 123-45-67"\nSUPPORT_EMAIL = "support@example.ru"\n',
        encoding="utf-8",
    )
    findings = auditor.scan_file(code_file, "code", "contacts.py", llm_audit=False)
    assert all(f.rule_id != "RUPII004" for f in findings)


def test_rupii005_ru_services_and_private_key(tmp_path: Path):
    env_file = tmp_path / ".env.prod"
    env_file.write_text(
        "\n".join(
            [
                "B24=https://org.bitrix24.ru/rest/7/z9y8x7w6v5u4t3s2/",
                "TG=987654321:AAFakeTelegramBotTokenForTesting99999",
                "YC=AQVNfakeYandexCloudSecretKeyValue12345678",
                "YK=test_FakeYooKassaSecretKeyForAudit12345",
                "GIGACHAT_URL=https://ngw.devices.sberbank.ru:9443/api/v2/oauth",
                'Authorization: Bearer FakeSberGigaChatBearerToken1234567890',
                'WB_API_KEY="fake_wb_marketplace_token_1234567890abcdef"',
                "-----BEGIN RSA PRIVATE KEY-----",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    findings = auditor.scan_file(env_file, "config", ".env.prod", llm_audit=False)
    rupii005 = [f for f in findings if f.rule_id == "RUPII005"]
    assert len(rupii005) == 7


def test_rupii006_full_request_logging(tmp_path: Path):
    js_file = tmp_path / "api.ts"
    js_file.write_text(
        "console.log(req.body);\nlogger.info(JSON.stringify(formData));\n",
        encoding="utf-8",
    )
    bsl_file = tmp_path / "module.bsl"
    bsl_file.write_text(
        'ЗаписьЖурналаРегистрации("Отладка", , , , ТелоЗапроса);\n',
        encoding="utf-8",
    )
    f_js = auditor.scan_file(js_file, "code", "api.ts")
    f_bsl = auditor.scan_file(bsl_file, "code", "module.bsl")
    assert len([f for f in f_js if f.rule_id == "RUPII006"]) == 2
    assert len([f for f in f_bsl if f.rule_id == "RUPII006"]) == 1


def test_rupii007_foreign_llm_with_and_without_anonymizer(tmp_path: Path):
    unsafe_py = tmp_path / "unsafe_llm.py"
    unsafe_py.write_text(
        'from anthropic import Anthropic\n'
        'def ask(client_fio, passport):\n'
        '    cli = Anthropic()\n'
        '    return cli.messages.create(model="claude", messages=[{"role": "user", "content": passport}])\n',
        encoding="utf-8",
    )
    safe_py = tmp_path / "safe_llm.py"
    safe_py.write_text(
        'from openai import OpenAI\n'
        'def ask(passport, snils):\n'
        '    clean = mask_pii(passport + snils)\n'
        '    return OpenAI().responses.create(model="gpt", input=clean)\n',
        encoding="utf-8",
    )
    dump_jsonl = tmp_path / "llm_prompts.jsonl"
    dump_jsonl.write_text(
        '{"url":"https://api.openai.com/v1/chat/completions","fields":["fio","snils","phone"]}\n',
        encoding="utf-8",
    )

    f_unsafe = auditor.scan_file(unsafe_py, "code", "unsafe_llm.py", llm_audit=False)
    f_safe = auditor.scan_file(safe_py, "code", "safe_llm.py", llm_audit=False)
    f_dump_off = auditor.scan_file(dump_jsonl, "log", "llm_prompts.jsonl", llm_audit=False)
    f_dump_on = auditor.scan_file(dump_jsonl, "log", "llm_prompts.jsonl", llm_audit=True)

    assert any(f.rule_id == "RUPII007" for f in f_unsafe)
    assert not any(f.rule_id == "RUPII007" for f in f_safe)
    assert not any(f.rule_id == "RUPII007" for f in f_dump_off)
    assert any(f.rule_id == "RUPII007" for f in f_dump_on)


def test_rupii008_mcp_config_only_with_llm_audit(tmp_path: Path):
    mcp = tmp_path / ".mcp.json"
    mcp.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "db": {
                        "env": {
                            "DATABASE_URL": "postgres://admin:SecretPass123@10.0.0.5:5432/prod",
                            "ANTHROPIC_API_KEY": "sk-ant-fake-demo-secret-1234567890",
                        }
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    f_off = auditor.scan_file(mcp, "config", ".mcp.json", llm_audit=False)
    f_on = auditor.scan_file(mcp, "config", ".mcp.json", llm_audit=True)
    assert not any(f.rule_id == "RUPII008" for f in f_off)
    assert len([f for f in f_on if f.rule_id == "RUPII008"]) == 2


def test_strict_masking_no_raw_pii_or_secrets_in_reports(tmp_path: Path):
    out_dir = tmp_path / "reports"
    rc = auditor.main(
        [
            "--target",
            str(SAMPLE_REPO),
            "--out-dir",
            str(out_dir),
            "--llm-audit",
        ]
    )
    assert rc == 0

    raw_sensitive_values = [
        "112-233-445 95",
        "770123456703",
        "7700123459",
        "4512 номер 654321",
        "654321",
        "2200 1234 5678 9019",
        "1234 5678",
        "(999) 123-45-67",
        "ivan.testov@example.ru",
        "Тестов Иван Тестович",
        "a1b2c3d4e5f6g7h8",
        "AAFakeDemoTokenForUnitTests123456789",
        "AQVNfakeDemoYandexCloudApiKey1234567890",
        "live_FakeYooKassaKeyForAuditTesting987654",
        "RmFrZURlbW9HaWdhQ2hhdENyZWRlbnRpYWxzMTIz",
        "fake_dadata_api_key_0123456789abcdef",
        "Sup3rFakePass99",
        "sk-fake-demo-mcp-key-1234567890abcdef",
    ]

    for fname in ("ru_pii_audit.json", "ru_pii_audit.md", "ru_pii_audit.csv"):
        content = (out_dir / fname).read_text(encoding="utf-8")
        assert "\u2014" not in content, f"Em-dash found in {fname}"
        assert ("keng" + "147") not in content, f"Promo URL leaked into {fname}"
        assert ("03-step" + "-recorder") not in content, f"Internal slug leaked into {fname}"
        assert ("C:" + "\\Users") not in content, f"Absolute path leaked into {fname}"
        assert ("C:" + "\\\\Users") not in content, f"Absolute path leaked into {fname}"
        for raw_val in raw_sensitive_values:
            assert raw_val not in content, f"Unmasked value {raw_val!r} leaked into {fname}"

    data = json.loads((out_dir / "ru_pii_audit.json").read_text(encoding="utf-8"))
    found_rules = set(data["summary"]["rule_counts"].keys())
    assert found_rules == {
        "RUPII001",
        "RUPII002",
        "RUPII003",
        "RUPII004",
        "RUPII005",
        "RUPII006",
        "RUPII007",
        "RUPII008",
    }
    assert any("Т*** И*** Т***" in f["snippet"] for f in data["findings"])
    assert not any("Тестов " in f["snippet"] for f in data["findings"])


def test_cp1251_and_utf8_sig_encoding_support(tmp_path: Path):
    cp_log = tmp_path / "legacy_cp1251.log"
    cp_log.write_bytes(
        "Клиент: паспорт серия 4512 номер 654321, СНИЛС 112-233-445 95\n".encode("cp1251")
    )
    bom_log = tmp_path / "bom_utf8.log"
    bom_log.write_bytes(
        "Контрагент ИНН 7700123459\n".encode("utf-8-sig")
    )

    f_cp = auditor.scan_file(cp_log, "log", "legacy_cp1251.log")
    f_bom = auditor.scan_file(bom_log, "log", "bom_utf8.log")
    assert {f.rule_id for f in f_cp} == {"RUPII001", "RUPII003"}
    assert {f.rule_id for f in f_bom} == {"RUPII002"}


def test_csv_formula_injection_protection(tmp_path: Path):
    assert auditor.csv_safe_cell("=CMD|' /C calc'!A0") == "'=CMD|' /C calc'!A0"
    assert auditor.csv_safe_cell("+7 (***) ***-45-67") == "'+7 (***) ***-45-67"
    assert auditor.csv_safe_cell("-1+1") == "'-1+1"
    assert auditor.csv_safe_cell("@SUM(A1:A2)") == "'@SUM(A1:A2)"

    # Verify phone starting with '+' is escaped in actual CSV output
    log_file = tmp_path / "phones.log"
    log_file.write_text("user phone=+79991234567\n", encoding="utf-8")
    out_dir = tmp_path / "out"
    rc = auditor.main(["--target", str(log_file), "--out-dir", str(out_dir)])
    assert rc == 0
    with (out_dir / "ru_pii_audit.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 1
    assert rows[0]["matched_masked"].startswith("'+7")


def test_cli_exit_codes(tmp_path: Path):
    # 1: nonexistent path
    rc_missing = auditor.main(["--target", str(tmp_path / "nope"), "--out-dir", str(tmp_path / "o1")])
    assert rc_missing == 1

    # 2: --strict with critical/high findings
    rc_strict_fail = auditor.main(
        ["--target", str(SAMPLE_REPO), "--out-dir", str(tmp_path / "o2"), "--strict"]
    )
    assert rc_strict_fail == 2

    # 0: --strict with clean file
    clean_file = tmp_path / "clean.py"
    clean_file.write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    rc_strict_ok = auditor.main(
        ["--target", str(clean_file), "--out-dir", str(tmp_path / "o3"), "--strict"]
    )
    assert rc_strict_ok == 0

    # 1: argparse error returns 1 (not 2)
    rc_bad_args = auditor.main(["--unknown-flag"])
    assert rc_bad_args == 1


def test_utf8_64kb_boundary_split_cyrillic_stays_utf8(tmp_path: Path):
    # 65535 ASCII bytes + 2-byte UTF-8 Cyrillic 'Я' (0xD0 0xAF) splits across 65536 boundary
    big_log = tmp_path / "boundary.log"
    payload = (b"a" * 65535) + "Я СНИЛС 112-233-445 95\n".encode("utf-8")
    big_log.write_bytes(payload)
    assert auditor.detect_encoding(big_log) == "utf-8"
    findings = auditor.scan_file(big_log, "log", "boundary.log")
    assert any(f.rule_id == "RUPII001" for f in findings)


def test_yookassa_ignores_python_test_functions(tmp_path: Path):
    py_file = tmp_path / "test_payments.py"
    py_file.write_text(
        "def test_rupii005_ru_services_and_private_key():\n"
        "    res = test_some_long_helper_function_name(123)\n"
        "    return res\n",
        encoding="utf-8",
    )
    findings = auditor.scan_file(py_file, "code", "test_payments.py")
    assert not any(f.rule_id == "RUPII005" for f in findings)


def test_rupii007_client_variable_not_false_positive(tmp_path: Path):
    py_file = tmp_path / "openai_clean.py"
    py_file.write_text(
        "from openai import OpenAI\n"
        "client = OpenAI()\n"
        "resp = client.responses.create(model='gpt-4.1-mini', input='hello')\n",
        encoding="utf-8",
    )
    findings = auditor.scan_file(py_file, "code", "openai_clean.py")
    assert not any(f.rule_id == "RUPII007" for f in findings)


def test_gigachat_ctx_scoped_to_5_line_window(tmp_path: Path):
    cfg = tmp_path / "api.yml"
    cfg.write_text(
        "\n".join(
            [
                "provider: gigachat",
                "line2: a",
                "line3: b",
                "line4: c",
                "line5: d",
                "line6: e",
                "line7: f",
                "Authorization: Bearer FarAwayBearerToken1234567890",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    findings = auditor.scan_file(cfg, "config", "api.yml")
    assert not any(f.rule_id == "RUPII005" for f in findings)


def test_rupii008_and_rupii006_mask_all_tokens_before_snippet(tmp_path: Path):
    mcp = tmp_path / ".mcp.json"
    mcp.write_text(
        '{"mcpServers":{"db":{"env":{"DATABASE_URL":"postgres://u:TopSecretPass99@host/db","API_KEY":"sk-super-secret-value-123456"}}}}\n',
        encoding="utf-8",
    )
    findings = auditor.scan_file(mcp, "config", ".mcp.json", llm_audit=True)
    assert len(findings) == 2
    for f in findings:
        assert "TopSecretPass99" not in f.snippet
        assert "sk-super-secret-value-123456" not in f.snippet

    js_file = tmp_path / "leak.js"
    js_file.write_text(
        'console.log(req.body, "AQVNfakeYandexCloudSecretKeyValue12345678");\n',
        encoding="utf-8",
    )
    f_js = auditor.scan_file(js_file, "code", "leak.js")
    for f in f_js:
        assert "AQVNfakeYandexCloudSecretKeyValue12345678" not in f.snippet
        assert "AQVNfakeYandexCloudSecretKeyValue12345678" not in f.matched_masked


def test_csv_safe_cell_lstrip_and_newline():
    assert auditor.csv_safe_cell("  =1+1") == "'  =1+1"
    assert auditor.csv_safe_cell("\n=1+1") == "'\n=1+1"
    assert auditor.csv_safe_cell("safe") == "safe"


FORBIDDEN_OUTPUT_TOKENS = (
    "keng" + "147",
    "ru-office" + "-extensions",
    "03-step" + "-recorder",
    "b24-growth" + "-suite",
    "skills" + "-pilot",
    "C:" + "\\Users",
    "C:" + "\\\\Users",
    "\u2014",
)


def test_cli_help_exit_0_and_missing_required_exit_1(capsys: pytest.CaptureFixture[str]):
    assert auditor.main(["--help"]) == 0
    assert auditor.main([]) == 1
    assert auditor.main(["--target"]) == 1
    capsys.readouterr()


def test_csv_keeps_valid_phones_and_negative_numbers():
    assert auditor.csv_safe_cell("+79001234567") == "+79001234567"
    assert auditor.csv_safe_cell("-42") == "-42"
    assert auditor.csv_safe_cell("-3.14") == "-3.14"
    assert auditor.csv_safe_cell("-3,14") == "-3,14"
    assert auditor.csv_safe_cell("+7 (***) ***-45-67") == "'+7 (***) ***-45-67"
    assert auditor.csv_safe_cell("-2+3") == "'-2+3"


def test_detect_encoding_uses_incremental_utf8_decoder_on_sample(tmp_path: Path):
    # 3-byte UTF-8 char (U+20AC) split across the 64 KB sample boundary
    euro_log = tmp_path / "euro_boundary.log"
    euro_log.write_bytes((b"b" * 65534) + "\u20ac и ещё текст\n".encode("utf-8"))
    assert auditor.detect_encoding(euro_log) == "utf-8"
    # Genuine cp1251 content still detected as legacy encoding
    cp_log = tmp_path / "cp.log"
    cp_log.write_bytes("Привет, мир\n".encode("cp1251"))
    assert auditor.detect_encoding(cp_log) == "cp1251"


def test_yookassa_requires_assignment_or_quote_context(tmp_path: Path):
    py_file = tmp_path / "test_shop.py"
    py_file.write_text(
        "def test_some_long_function_name():\n"
        "    pass\n"
        "YOOKASSA_SECRET = \"live_RealLookingYooKassaSecret1234567\"\n",
        encoding="utf-8",
    )
    findings = [f for f in auditor.scan_file(py_file, "code", "test_shop.py") if f.rule_id == "RUPII005"]
    assert [f.line for f in findings] == [3]
    assert "live_RealLookingYooKassaSecret1234567" not in findings[0].snippet


def test_rupii007_client_word_not_pii_marker_but_klient_is(tmp_path: Path):
    assert not auditor.RE_PII_FIELD_MARKER.search("client = OpenAI()")
    py_file = tmp_path / "llm_pii.py"
    py_file.write_text(
        "from openai import OpenAI\n"
        "client = OpenAI()\n"
        "payload = {'passport': row['passport']}\n",
        encoding="utf-8",
    )
    findings = auditor.scan_file(py_file, "code", "llm_pii.py")
    assert any(f.rule_id == "RUPII007" for f in findings)


def test_gigachat_ctx_within_5_lines_still_detected(tmp_path: Path):
    cfg = tmp_path / "near.yml"
    cfg.write_text(
        "provider: gigachat\n"
        "a: 1\n"
        "Authorization: Bearer NearbyBearerToken1234567890\n",
        encoding="utf-8",
    )
    findings = [f for f in auditor.scan_file(cfg, "config", "near.yml") if f.rule_id == "RUPII005"]
    assert len(findings) == 1
    assert "NearbyBearerToken1234567890" not in findings[0].snippet


def test_fio_fully_masked_in_snippet(tmp_path: Path):
    log = tmp_path / "fio.log"
    log.write_text("Клиент Петров Пётр Петрович, СНИЛС 112-233-445 95\n", encoding="utf-8")
    findings = auditor.scan_file(log, "log", "fio.log")
    assert findings
    for f in findings:
        assert "Петров" not in f.snippet
        assert "П*** П*** П***" in f.snippet


def test_sample_output_hygiene():
    if not (Path(__file__).resolve().parents[1] / "examples" / "sample_output").is_dir():
        pytest.skip("examples/sample_output omitted in public export")
    sample_out = PRODUCT_ROOT / "examples" / "sample_output"
    files = [p for p in sample_out.iterdir() if p.is_file()]
    assert files
    for path in files:
        text = path.read_text(encoding="utf-8-sig")
        for token in FORBIDDEN_OUTPUT_TOKENS:
            assert token not in text, f"{token!r} found in {path.name}"
    data = json.loads((sample_out / "ru_pii_audit.json").read_text(encoding="utf-8"))
    assert not Path(data["summary"]["target"]).is_absolute()
    script_text = (SCRIPTS_DIR / "audit_ru_pii_secrets.py").read_text(encoding="utf-8")
    for token in FORBIDDEN_OUTPUT_TOKENS[:5]:
        assert token not in script_text


def test_build_safe_snippet_scrubs_phone_email_and_inline_secrets_all_categories(tmp_path: Path):
    code_file = tmp_path / "handler.py"
    code_file.write_text(
        'print(request.json, "+7 (999) 555-44-33", "secret.user@corp.ru", password="MyRawPassword99", api_key="RawApiKeyValue12345")\n',
        encoding="utf-8",
    )
    findings = auditor.scan_file(code_file, "code", "handler.py")
    assert findings
    for f in findings:
        assert "555-44-33" not in f.snippet
        assert "secret.user@corp.ru" not in f.snippet
        assert "MyRawPassword99" not in f.snippet
        assert "RawApiKeyValue12345" not in f.snippet

    env_snip = auditor.build_safe_snippet("SERVICE_TOKEN=PlainEnvSecret987654 phone=+79161234567 email=a.b@corp.ru", [])
    assert "PlainEnvSecret987654" not in env_snip
    assert "9161234567" not in env_snip
    assert "a.b@corp.ru" not in env_snip


def test_hyphenated_double_surname_fio_masked_in_snippet(tmp_path: Path):
    log = tmp_path / "double_fio.log"
    log.write_text("Клиент Иванова-Петрова Анна Сергеевна, СНИЛС 112-233-445 95\n", encoding="utf-8")
    findings = auditor.scan_file(log, "log", "double_fio.log")
    assert findings
    for f in findings:
        assert "Иванова" not in f.snippet
        assert "Петрова" not in f.snippet
        assert "И***-П*** А*** С***" in f.snippet


def test_yookassa_rejects_snake_case_english_words_and_hyphen_lookahead(tmp_path: Path):
    py_file = tmp_path / "auth_tests.py"
    py_file.write_text(
        'CASE_NAME = "test_user_authentication_flow"\n'
        'CASE_NAME_2 = "test_user_authentication_flow_v2"\n'
        'SLUG = "live_abcdefghijklmnopqrstuvwxyz01234567890123456789012345678901234567-extra"\n'
        'REAL_KEY = "live_A1b2C3d4E5f6G7h8I9j0"\n',
        encoding="utf-8",
    )
    findings = [f for f in auditor.scan_file(py_file, "code", "auth_tests.py") if f.rule_id == "RUPII005"]
    assert [f.line for f in findings] == [4]
    assert "live_A1b2C3d4E5f6G7h8I9j0" not in findings[0].snippet


def test_rupii007_ignores_pii_words_inside_code_comments(tmp_path: Path):
    py_file = tmp_path / "http_client.py"
    py_file.write_text(
        "# HTTP клиент для OpenAI\n"
        "from openai import OpenAI\n"
        "client = OpenAI()  # клиент без ПДн\n"
        "resp = client.responses.create(model='gpt-4.1-mini', input='hello')\n",
        encoding="utf-8",
    )
    js_file = tmp_path / "http_client.ts"
    js_file.write_text(
        "// HTTP клиент для OpenAI\n"
        "import OpenAI from 'openai';\n"
        "const client = new OpenAI();\n",
        encoding="utf-8",
    )
    assert not any(f.rule_id == "RUPII007" for f in auditor.scan_file(py_file, "code", "http_client.py"))
    assert not any(f.rule_id == "RUPII007" for f in auditor.scan_file(js_file, "code", "http_client.ts"))
