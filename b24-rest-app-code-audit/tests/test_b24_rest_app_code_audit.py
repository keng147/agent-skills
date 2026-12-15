"""Tests for b24-rest-app-code-audit static analyzer."""
from __future__ import annotations

import csv
import importlib.util
import json
import sys
from pathlib import Path

import pytest

PRODUCT_DIR = Path(__file__).resolve().parents[1]
SCRIPT_PATH = PRODUCT_DIR / "scripts" / "audit_b24_code.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("audit_b24_code", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


AUDIT = _load_module()


def _rules(findings: list[dict]) -> set[str]:
    return {f["rule_id"] for f in findings}


def test_b24code001_webhook_and_secret_masked_in_all_outputs(tmp_path: Path) -> None:
    raw_token = "s3cr3tT0k3n998877"
    raw_secret = "MyRealClientSecret42"
    src = tmp_path / "config.php"
    src.write_text(
        f"<?php\n"
        f"define('C_REST_WEB_HOOK_URL', 'https://acme.bitrix24.ru/rest/1/{raw_token}/');\n"
        f"define('C_REST_CLIENT_SECRET', '{raw_secret}');\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = AUDIT.main(["--target", str(src), "--out-dir", str(out_dir)])
    assert rc == 0

    for fname in ("b24_code_audit.json", "b24_code_audit.md", "b24_code_audit.csv"):
        content = (out_dir / fname).read_text(encoding="utf-8")
        assert raw_token not in content, f"Raw webhook token leaked in {fname}"
        assert raw_secret not in content, f"Raw client_secret leaked in {fname}"

    report = json.loads((out_dir / "b24_code_audit.json").read_text(encoding="utf-8"))
    assert _rules(report["findings"]) == {"B24CODE001"}
    assert len(report["findings"]) == 2
    assert all(f["severity"] == "critical" for f in report["findings"])


def test_b24code002_loop_without_batch_vs_with_batch(tmp_path: Path) -> None:
    bad = tmp_path / "bad_loop.php"
    bad.write_text(
        "<?php\n"
        "foreach ($ids as $id) {\n"
        "    CRest::call('crm.deal.update', ['id' => $id]);\n"
        "}\n",
        encoding="utf-8",
    )
    good = tmp_path / "good_loop.php"
    good.write_text(
        "<?php\n"
        "foreach (array_chunk($cmds, 50, true) as $chunk) {\n"
        "    CRest::callBatch($chunk);\n"
        "}\n",
        encoding="utf-8",
    )
    bad_report = AUDIT.audit_target(bad)
    good_report = AUDIT.audit_target(good)

    assert "B24CODE002" in _rules(bad_report["findings"])
    assert "B24CODE002" not in _rules(good_report["findings"])


def test_b24code003_event_handler_application_token(tmp_path: Path) -> None:
    bad = tmp_path / "event_bad.php"
    bad.write_text(
        "<?php\n"
        "if ($_REQUEST['event'] === 'ONCRMDEALUPDATE') {\n"
        "    $id = $_REQUEST['data']['FIELDS']['ID'];\n"
        "}\n",
        encoding="utf-8",
    )
    good = tmp_path / "event_good.php"
    good.write_text(
        "<?php\n"
        "if (!hash_equals($expected, $_REQUEST['auth']['application_token'] ?? '')) { http_response_code(403); exit; }\n"
        "if ($_REQUEST['event'] === 'ONCRMDEALUPDATE') {\n"
        "    $id = $_REQUEST['data']['FIELDS']['ID'];\n"
        "}\n",
        encoding="utf-8",
    )
    assert "B24CODE003" in _rules(AUDIT.audit_target(bad)["findings"])
    assert "B24CODE003" not in _rules(AUDIT.audit_target(good)["findings"])


def test_b24code004_start_minus_one_and_unpaginated_list(tmp_path: Path) -> None:
    bad_trap = tmp_path / "trap.py"
    bad_trap.write_text(
        "from fast_bitrix24 import Bitrix\n"
        "def load(b24):\n"
        "    return b24.call('crm.deal.list', {'start': -1, 'select': ['ID']})\n",
        encoding="utf-8",
    )
    good_keyset = tmp_path / "keyset.py"
    good_keyset.write_text(
        "def load(b24):\n"
        "    last_id = 0\n"
        "    while True:\n"
        "        res = b24.call('crm.deal.list', {'start': -1, 'order': {'ID': 'ASC'}, 'filter': {'>ID': last_id}})\n"
        "        if not res:\n"
        "            break\n",
        encoding="utf-8",
    )
    assert "B24CODE004" in _rules(AUDIT.audit_target(bad_trap)["findings"])
    assert "B24CODE004" not in _rules(AUDIT.audit_target(good_keyset)["findings"])


def test_b24code005_direct_http_throttling_and_limit_handling(tmp_path: Path) -> None:
    bad = tmp_path / "http_bad.py"
    bad.write_text(
        "import os, requests\n"
        "URL = os.environ['B24_WEBHOOK_URL']\n"
        "def get_deal(deal_id):\n"
        "    return requests.post(URL + '/rest/crm.deal.get', json={'id': deal_id}).json()\n",
        encoding="utf-8",
    )
    good = tmp_path / "http_good.py"
    good.write_text(
        "import os, time, requests\n"
        "URL = os.environ['B24_WEBHOOK_URL']\n"
        "def get_deal(deal_id):\n"
        "    time.sleep(0.5)\n"
        "    resp = requests.post(URL + '/rest/crm.deal.get', json={'id': deal_id})\n"
        "    data = resp.json()\n"
        "    if data.get('error') in ('QUERY_LIMIT_EXCEEDED', 'OPERATING_LIMIT_EXCEEDED'):\n"
        "        time.sleep(1.0)\n"
        "    return data\n",
        encoding="utf-8",
    )
    assert "B24CODE005" in _rules(AUDIT.audit_target(bad)["findings"])
    assert "B24CODE005" not in _rules(AUDIT.audit_target(good)["findings"])


def test_b24code006_oauth_without_refresh_and_bx24_without_init(tmp_path: Path) -> None:
    bad_oauth = tmp_path / "oauth_bad.php"
    bad_oauth.write_text(
        "<?php\n"
        "file_put_contents('token.json', json_encode(['access_token' => $_POST['AUTH_ID']]));\n",
        encoding="utf-8",
    )
    good_oauth = tmp_path / "oauth_good.php"
    good_oauth.write_text(
        "<?php\n"
        "file_put_contents('token.json', json_encode([\n"
        "    'access_token' => $_POST['AUTH_ID'],\n"
        "    'refresh_token' => $_POST['REFRESH_ID'],\n"
        "]));\n",
        encoding="utf-8",
    )
    bad_bx24 = tmp_path / "app_bad.js"
    bad_bx24.write_text(
        "BX24.callMethod('crm.deal.get', { id: 1 }, console.log);\n",
        encoding="utf-8",
    )
    good_bx24 = tmp_path / "app_good.js"
    good_bx24.write_text(
        "BX24.init(() => {\n"
        "  BX24.callMethod('crm.deal.get', { id: 1 }, console.log);\n"
        "});\n",
        encoding="utf-8",
    )
    assert "B24CODE006" in _rules(AUDIT.audit_target(bad_oauth)["findings"])
    assert "B24CODE006" not in _rules(AUDIT.audit_target(good_oauth)["findings"])
    assert "B24CODE006" in _rules(AUDIT.audit_target(bad_bx24)["findings"])
    assert "B24CODE006" not in _rules(AUDIT.audit_target(good_bx24)["findings"])


def test_b24code007_lead_add_without_duplicate_check(tmp_path: Path) -> None:
    bad = tmp_path / "lead_bad.php"
    bad.write_text(
        "<?php\n"
        "CRest::call('crm.lead.add', ['fields' => ['TITLE' => 'Заявка']]);\n",
        encoding="utf-8",
    )
    good = tmp_path / "lead_good.php"
    good.write_text(
        "<?php\n"
        "$dup = CRest::call('crm.duplicate.findbycomm', ['type' => 'PHONE', 'values' => ['+79990001122']]);\n"
        "if (empty($dup['result']['LEAD'])) {\n"
        "    CRest::call('crm.lead.add', ['fields' => ['TITLE' => 'Заявка']]);\n"
        "}\n",
        encoding="utf-8",
    )
    bad_findings = AUDIT.audit_target(bad)["findings"]
    assert "B24CODE007" in _rules(bad_findings)
    assert all(f["severity"] == "medium" for f in bad_findings if f["rule_id"] == "B24CODE007")
    assert "B24CODE007" not in _rules(AUDIT.audit_target(good)["findings"])


def test_b24code008_ssl_verification_disabled_across_stacks(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("import requests\nu = 'https://acme.bitrix24.ru/rest/crm.deal.get'\nrequests.get(u, verify=False)\n", encoding="utf-8")
    (tmp_path / "b.php").write_text("<?php\n$url = C_REST_WEB_HOOK_URL;\ncurl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);\n", encoding="utf-8")
    (tmp_path / "c.ts").write_text("const b24Url = process.env.B24_WEBHOOK_URL;\nconst agent = { rejectUnauthorized: false };\n", encoding="utf-8")
    (tmp_path / ".env.prod").write_text("B24_WEBHOOK_URL=https://acme.bitrix24.ru/rest/1/your_token/\nNODE_TLS_REJECT_UNAUTHORIZED=0\n", encoding="utf-8")

    report = AUDIT.audit_target(tmp_path)
    ssl_findings = [f for f in report["findings"] if f["rule_id"] == "B24CODE008"]
    assert len(ssl_findings) == 4
    assert {f["file"] for f in ssl_findings} == {"a.py", "b.php", "c.ts", ".env.prod"}


def test_encoding_autodetection_cp1251_and_utf8_sig(tmp_path: Path) -> None:
    cp_file = tmp_path / "legacy_cp1251.php"
    cp_file.write_bytes(
        "<?php\n// Комментарий в CP1251\nCRest::call('crm.contact.add', ['fields' => ['NAME' => 'Иван']]);\n".encode("cp1251")
    )
    bom_file = tmp_path / "bom_utf8.py"
    bom_file.write_bytes(
        "# Кириллица с BOM\nimport requests\nu = 'https://acme.bitrix24.ru/rest/crm.deal.get'\nrequests.post(u, verify=False)\n".encode("utf-8-sig")
    )
    report = AUDIT.audit_target(tmp_path)
    enc_map = {item["file"]: item["encoding"] for item in report["files"]}
    assert enc_map["legacy_cp1251.php"] == "cp1251"
    assert enc_map["bom_utf8.py"] == "utf-8-sig"
    assert {"B24CODE007", "B24CODE008"}.issubset(_rules(report["findings"]))


def test_csv_formula_injection_protection(tmp_path: Path) -> None:
    assert AUDIT.sanitize_csv_cell("=HYPERLINK(\"http://evil\")") == "'=HYPERLINK(\"http://evil\")"
    assert AUDIT.sanitize_csv_cell("+1+2") == "'+1+2"
    assert AUDIT.sanitize_csv_cell("-cmd") == "'-cmd"
    assert AUDIT.sanitize_csv_cell("@SUM(A1:A2)") == "'@SUM(A1:A2)"

    src = tmp_path / "formula.js"
    src.write_text("=BX24.callMethod('crm.lead.add', { fields: { TITLE: 'x' } });\n", encoding="utf-8")
    out_dir = tmp_path / "out"
    AUDIT.main(["--target", str(src), "--out-dir", str(out_dir)])

    with (out_dir / "b24_code_audit.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert rows
    for row in rows:
        assert row["snippet"].startswith("'=")


def test_cli_exit_codes_0_1_2(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"

    # Exit code 1: non-existent path
    assert AUDIT.main(["--target", str(tmp_path / "missing"), "--out-dir", str(out_dir)]) == 1

    # Exit code 1: directory without supported files
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    (empty_dir / "notes.txt").write_text("hello", encoding="utf-8")
    assert AUDIT.main(["--target", str(empty_dir), "--out-dir", str(out_dir)]) == 1

    # Exit code 0 with --strict when only medium findings exist
    med_only = tmp_path / "med.php"
    med_only.write_text("<?php\nCRest::call('crm.lead.add', ['fields' => []]);\n", encoding="utf-8")
    assert AUDIT.main(["--target", str(med_only), "--out-dir", str(out_dir), "--strict"]) == 0

    # Exit code 2 with --strict when critical/high findings exist
    high_file = tmp_path / "high.py"
    high_file.write_text("import requests\nu = 'https://acme.bitrix24.ru/rest/crm.deal.get'\nrequests.get(u, verify=False)\n", encoding="utf-8")
    assert AUDIT.main(["--target", str(high_file), "--out-dir", str(out_dir), "--strict"]) == 2
    # Exit code 0 without --strict
    assert AUDIT.main(["--target", str(high_file), "--out-dir", str(out_dir)]) == 0


def test_sample_integration_end_to_end_clean_outputs(tmp_path: Path) -> None:
    sample_dir = PRODUCT_DIR / "examples" / "sample_b24_integration"
    out_dir = tmp_path / "sample_out"

    rc = AUDIT.main(["--target", str(sample_dir), "--out-dir", str(out_dir), "--strict"])
    assert rc == 2

    report = json.loads((out_dir / "b24_code_audit.json").read_text(encoding="utf-8"))
    found_rules = _rules(report["findings"])
    expected_rules = {f"B24CODE00{i}" for i in range(1, 9)}
    assert expected_rules.issubset(found_rules)
    assert "C:\\Users" not in report["target"]

    md_text = (out_dir / "b24_code_audit.md").read_text(encoding="utf-8")
    assert "b24-growth-suite" not in md_text
    assert "keng147.github.io" not in md_text
    assert "C:\\Users" not in md_text


def test_ignored_dirs_uses_relative_path(tmp_path: Path) -> None:
    # Parent directory named "build" should not prevent scanning files inside it
    target_dir = tmp_path / "build" / "my_b24_app"
    target_dir.mkdir(parents=True)
    (target_dir / "app.php").write_text("<?php\nCRest::call('crm.lead.add', ['fields' => []]);\n", encoding="utf-8")
    (target_dir / "vendor").mkdir()
    (target_dir / "vendor" / "lib.php").write_text("<?php\nCRest::call('crm.lead.add', ['fields' => []]);\n", encoding="utf-8")

    report = AUDIT.audit_target(target_dir)
    scanned = [f["file"] for f in report["files"]]
    assert scanned == ["app.php"]


def test_b24code002_exempts_batch_builder_loops_and_multiline_pagination(tmp_path: Path) -> None:
    batch_builder = tmp_path / "batch_builder.php"
    batch_builder.write_text(
        "<?php\n"
        "$batch = [];\n"
        "foreach ($ids as $id) {\n"
        "    $batch['d_' . $id] = ['method' => 'crm.deal.update', 'params' => ['id' => $id]];\n"
        "}\n"
        "CRest::callBatch($batch);\n",
        encoding="utf-8",
    )
    assert "B24CODE002" not in _rules(AUDIT.audit_target(batch_builder)["findings"])

    multiline_page = tmp_path / "multiline_page.py"
    multiline_page.write_text(
        "def fetch_all(b24):\n"
        "    start = 0\n"
        "    while True:\n"
        "        res = b24.call(\n"
        "            'crm.deal.list',\n"
        "            {'start': start, 'select': ['ID']},\n"
        "        )\n"
        "        if 'next' not in res:\n"
        "            break\n"
        "        start = res['next']\n",
        encoding="utf-8",
    )
    assert "B24CODE002" not in _rules(AUDIT.audit_target(multiline_page)["findings"])


def test_b24code003_camelcase_token_and_multiline_event_bind(tmp_path: Path) -> None:
    sdk_php = tmp_path / "b24phpsdk_event.php"
    sdk_php.write_text(
        "<?php\n"
        "if (!$event->isApplicationTokenValid($storedToken)) { exit; }\n"
        "if ($event->getEventCode() === 'ONCRMDEALUPDATE') { handle(); }\n",
        encoding="utf-8",
    )
    assert "B24CODE003" not in _rules(AUDIT.audit_target(sdk_php)["findings"])

    multiline_bind = tmp_path / "bind_event.php"
    multiline_bind.write_text(
        "<?php\n"
        "CRest::call(\n"
        "    'event.bind',\n"
        "    [\n"
        "        'event' => 'ONCRMDEALUPDATE',\n"
        "        'handler' => 'https://example.ru/hook.php',\n"
        "    ]\n"
        ");\n",
        encoding="utf-8",
    )
    assert "B24CODE003" not in _rules(AUDIT.audit_target(multiline_bind)["findings"])


def test_b24code004_express_next_does_not_disable_pagination_and_dedups(tmp_path: Path) -> None:
    express_js = tmp_path / "route.js"
    express_js.write_text(
        "async function getDeals(req, res, next) {\n"
        "  const data = await client.call('crm.deal.list', { select: ['ID'] });\n"
        "  res.json(data);\n"
        "}\n",
        encoding="utf-8",
    )
    assert "B24CODE004" in _rules(AUDIT.audit_target(express_js)["findings"])

    multiline_trap = tmp_path / "multiline_trap.py"
    multiline_trap.write_text(
        "def load(b24):\n"
        "    return b24.call(\n"
        "        'crm.deal.list',\n"
        "        {'start': -1, 'select': ['ID']},\n"
        "    )\n",
        encoding="utf-8",
    )
    b4 = [f for f in AUDIT.audit_target(multiline_trap)["findings"] if f["rule_id"] == "B24CODE004"]
    assert len(b4) == 1


def test_b24code005_and_b24code008_gated_on_b24_markers(tmp_path: Path) -> None:
    generic = tmp_path / "stripe_client.py"
    generic.write_text(
        "import requests\n"
        "def charge():\n"
        "    return requests.post('https://api.stripe.com/v1/charges', verify=False)\n",
        encoding="utf-8",
    )
    findings = AUDIT.audit_target(generic)["findings"]
    assert "B24CODE005" not in _rules(findings)
    assert "B24CODE008" not in _rules(findings)


def test_b24code002_multiline_batch_window_and_url_strings(tmp_path: Path) -> None:
    py_batch = tmp_path / "batch_http.py"
    py_batch.write_text(
        "import time, requests\n"
        "def push(url, chunks):\n"
        "    for chunk in chunks:\n"
        "        time.sleep(0.5)\n"
        "        resp = requests.post(\n"
        "            url + '/batch.json',\n"
        "            json={'cmd': chunk},\n"
        "        )\n"
        "        if 'QUERY_LIMIT_EXCEEDED' in resp.text:\n"
        "            time.sleep(1)\n",
        encoding="utf-8",
    )
    php_batch = tmp_path / "batch_crest.php"
    php_batch.write_text(
        "<?php\n"
        "foreach ($chunks as $chunk) {\n"
        "    CRest::call(\n"
        "        'batch',\n"
        "        ['cmd' => $chunk]\n"
        "    );\n"
        "}\n",
        encoding="utf-8",
    )
    js_batch = tmp_path / "batch_bx24.js"
    js_batch.write_text(
        "BX24.init(() => {\n"
        "  for (const chunk of chunks) {\n"
        "    bx24.callBatch(chunk, () => {});\n"
        "  }\n"
        "});\n",
        encoding="utf-8",
    )
    assert "B24CODE002" not in _rules(AUDIT.audit_target(py_batch)["findings"])
    assert "B24CODE002" not in _rules(AUDIT.audit_target(php_batch)["findings"])
    assert "B24CODE002" not in _rules(AUDIT.audit_target(js_batch)["findings"])


def test_b24code002_no_file_wide_pagination_blanket_suppression(tmp_path: Path) -> None:
    mixed = tmp_path / "mixed_sync.py"
    mixed.write_text(
        "def sync(b24, contact_ids, company_ids):\n"
        "    start = 0\n"
        "    while True:\n"
        "        res = b24.call('crm.deal.list', {'start': start})\n"
        "        if 'next' not in res:\n"
        "            break\n"
        "        start = res['next']\n"
        "    for cid in contact_ids:\n"
        "        b24.call('crm.contact.get', {'id': cid})\n"
        "    for comp_id in company_ids:\n"
        "        b24.call('crm.deal.list', {'filter': {'COMPANY_ID': comp_id}})\n",
        encoding="utf-8",
    )
    b2 = [f for f in AUDIT.audit_target(mixed)["findings"] if f["rule_id"] == "B24CODE002"]
    flagged_lines = {f["line"] for f in b2}
    # Line 4 is the paginated while-loop list call (must NOT trigger)
    assert 4 not in flagged_lines
    # Line 9 (crm.contact.get) and Line 11 (unpaginated crm.deal.list in for-loop) MUST trigger
    assert 9 in flagged_lines
    assert 11 in flagged_lines

    php_do_while = tmp_path / "do_while_page.php"
    php_do_while.write_text(
        "<?php\n"
        "$start = 0;\n"
        "do {\n"
        "    $res = CRest::call('crm.deal.list', ['start' => $start]);\n"
        "    $start = $res['next'] ?? null;\n"
        "} while ($start);\n",
        encoding="utf-8",
    )
    assert "B24CODE002" not in _rules(AUDIT.audit_target(php_do_while)["findings"])


def test_bomless_utf8_reports_utf8_and_cli_contract(tmp_path: Path) -> None:
    plain_utf8 = tmp_path / "plain.py"
    plain_utf8.write_bytes("# Кириллица без BOM\nx = 1\n".encode("utf-8"))
    report = AUDIT.audit_target(plain_utf8)
    assert report["files"][0]["encoding"] == "utf-8"

    assert AUDIT.main(["--help"]) == 0
    assert AUDIT.main(["--nonexistent-bad-flag"]) == 1
