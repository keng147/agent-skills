"""Comprehensive tests for ru-sbp-yukassa-tbank-webhook-audit (RUPAY001..RUPAY008)."""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

import pytest

SKILL_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = SKILL_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_ru_payments as mod  # noqa: E402


def test_rupay001_yookassa_fake_signature_and_missing_checks(tmp_path: Path) -> None:
    f = tmp_path / "yk_bad.py"
    f.write_text(
        'def hook(headers, body):\n'
        '    sig = headers.get("X-Yookassa-Signature")\n'
        '    if body["event"] == "payment.succeeded":\n'
        '        return "ok"\n',
        encoding="utf-8",
    )
    _, findings = mod.audit_target(f)
    rupay001 = [x for x in findings if x.rule_id == "RUPAY001"]
    assert len(rupay001) == 2
    assert all(x.severity == "critical" for x in rupay001)


def test_rupay001_yookassa_clean_webhook_passes(tmp_path: Path) -> None:
    f = tmp_path / "yk_clean.py"
    f.write_text(
        'YOOKASSA_NETS = [\n'
        '    "185.71.76.0/27", "185.71.77.0/27",\n'
        '    "77.75.153.0/25", "77.75.154.128/25",\n'
        '    "77.75.156.11", "77.75.156.35",\n'
        '    "2a02:5180::/32",\n'
        ']\n'
        'def hook(client_ip, body, db):\n'
        '    if not is_ip_trusted(client_ip, YOOKASSA_NETS):\n'
        '        return "403"\n'
        '    if body["event"] == "payment.succeeded":\n'
        '        pid = body["object"]["id"]\n'
        '        if db.is_processed(pid):\n'
        '            return "ok"\n'
        '        payment = Payment.find_one(pid)\n'
        '        if payment.status == "succeeded":\n'
        '            db.mark_processed(pid)\n'
        '    return "ok"\n',
        encoding="utf-8",
    )
    _, findings = mod.audit_target(f)
    assert findings == []


def test_rupay001_yookassa_requires_all_7_subnets_and_rejects_empty_list(tmp_path: Path) -> None:
    # Missing 7th subnet 2a02:5180::/32
    f6 = tmp_path / "yk_6_nets.py"
    f6.write_text(
        'YOOKASSA_NETS = [\n'
        '    "185.71.76.0/27", "185.71.77.0/27",\n'
        '    "77.75.153.0/25", "77.75.154.128/25",\n'
        '    "77.75.156.11", "77.75.156.35",\n'
        ']\n'
        'def hook(client_ip, body, db):\n'
        '    if not is_ip_trusted(client_ip, YOOKASSA_NETS):\n'
        '        return "403"\n'
        '    if body["event"] == "payment.succeeded":\n'
        '        pid = body["object"]["id"]\n'
        '        if db.is_processed(pid):\n'
        '            return "ok"\n'
        '        payment = Payment.find_one(pid)\n'
        '    return "ok"\n',
        encoding="utf-8",
    )
    _, f6_findings = mod.audit_target(f6)
    assert any(x.rule_id == "RUPAY001" for x in f6_findings)

    # Empty YOOKASSA_IPS = []
    f_empty = tmp_path / "yk_empty_ips.py"
    f_empty.write_text(
        'YOOKASSA_IPS = []\n'
        'def hook(client_ip, body, db):\n'
        '    if body["event"] == "payment.succeeded":\n'
        '        if db.is_processed(body["object"]["id"]):\n'
        '            return "ok"\n'
        '        Payment.find_one(body["object"]["id"])\n'
        '    return "ok"\n',
        encoding="utf-8",
    )
    _, f_empty_findings = mod.audit_target(f_empty)
    assert any(x.rule_id == "RUPAY001" for x in f_empty_findings)


def test_rupay002_tkassa_missing_token_and_nested_object_bug(tmp_path: Path) -> None:
    bad_no_token = tmp_path / "tk_no_token.py"
    bad_no_token.write_text(
        'def hook(payload):\n'
        '    if payload["TerminalKey"] and payload["Status"] == "CONFIRMED":\n'
        '        return "OK"\n',
        encoding="utf-8",
    )
    _, f1 = mod.audit_target(bad_no_token)
    assert any(x.rule_id == "RUPAY002" and x.severity == "critical" for x in f1)

    bad_nested = tmp_path / "tk_nested.py"
    bad_nested.write_text(
        'import hashlib\n'
        'def verify(payload, password):\n'
        '    data = dict(payload)\n'
        '    data["Password"] = password\n'
        '    data.pop("Token", None)\n'
        '    raw = "".join(str(v) for _, v in sorted(data.items()))\n'
        '    return hashlib.sha256(raw.encode()).hexdigest() == payload["Token"]\n'
        'def hook(payload):\n'
        '    if payload["TerminalKey"] and payload["Status"] == "CONFIRMED":\n'
        '        return "OK"\n',
        encoding="utf-8",
    )
    _, f2 = mod.audit_target(bad_nested)
    assert any(x.rule_id == "RUPAY002" for x in f2)

    clean_tk = tmp_path / "tk_clean.py"
    clean_tk.write_text(
        'import hashlib, hmac\n'
        'def _serialize(v):\n'
        '    if isinstance(v, bool):\n'
        '        return "true" if v else "false"\n'
        '    return str(v)\n'
        'def verify(payload, password):\n'
        '    flat = {k: v for k, v in payload.items() if k not in ("Token", "Receipt", "DATA") and not isinstance(v, (dict, list))}\n'
        '    flat["Password"] = password\n'
        '    raw = "".join(_serialize(flat[k]) for k in sorted(flat))\n'
        '    return hmac.compare_digest(hashlib.sha256(raw.encode()).hexdigest(), payload["Token"])\n'
        'def hook(payload, db):\n'
        '    if verify(payload, "sec") and payload["TerminalKey"] and payload["Status"] == "CONFIRMED":\n'
        '        if not db.already_processed(payload["OrderId"]):\n'
        '            db.save(payload["OrderId"])\n'
        '    return "OK"\n',
        encoding="utf-8",
    )
    _, f3 = mod.audit_target(clean_tk)
    assert f3 == []

    # Missing key sorting must be flagged even without sorted()/ksort()
    unsorted_tk = tmp_path / "tk_unsorted.py"
    unsorted_tk.write_text(
        'import hashlib, hmac\n'
        'def verify(payload, password):\n'
        '    flat = {k: v for k, v in payload.items() if k not in ("Token", "Receipt", "DATA") and not isinstance(v, (dict, list))}\n'
        '    flat["Password"] = password\n'
        '    raw = "".join(str(v) for v in flat.values())\n'
        '    return hmac.compare_digest(hashlib.sha256(raw.encode()).hexdigest(), payload["Token"])\n'
        'def hook(payload, db):\n'
        '    if verify(payload, "sec") and payload["TerminalKey"] and payload["Status"] == "CONFIRMED":\n'
        '        if not db.already_processed(payload["OrderId"]):\n'
        '            db.save(payload["OrderId"])\n'
        '    return "OK"\n',
        encoding="utf-8",
    )
    _, f4 = mod.audit_target(unsorted_tk)
    assert any(x.rule_id == "RUPAY002" for x in f4)


def test_rupay003_robokassa_success_url_fulfillment_and_missing_sig(tmp_path: Path) -> None:
    f = tmp_path / "robo.js"
    f.write_text(
        'function robokassaSuccessURL(req, res) {\n'
        '  const { OutSum, InvId } = req.query;\n'
        '  fulfill_order(InvId);\n'
        '  res.send("ok");\n'
        '}\n'
        'function robokassaResultURL(req, res) {\n'
        '  const { OutSum, InvId } = req.body;\n'
        '  res.send("OK" + InvId);\n'
        '}\n',
        encoding="utf-8",
    )
    _, findings = mod.audit_target(f)
    r3 = [x for x in findings if x.rule_id == "RUPAY003"]
    assert len(r3) == 2
    assert all(x.severity == "critical" for x in r3)


def test_rupay004_float_in_code_and_decimal_mismatch_in_json(tmp_path: Path) -> None:
    code = tmp_path / "calc.py"
    code.write_text(
        'def calc_order(raw_price, qty):\n'
        '    total_amount = float(raw_price) * qty\n'
        '    return total_amount\n',
        encoding="utf-8",
    )
    _, fc = mod.audit_target(code)
    assert any(x.rule_id == "RUPAY004" and x.severity == "high" for x in fc)

    # Classic float trap: 0.1 + 0.2 = 0.30, mismatch if total is 0.31
    receipt_bad = tmp_path / "receipt_mismatch.json"
    receipt_bad.write_text(
        json.dumps({
            "amount": {"value": "100.01", "currency": "RUB"},
            "receipt": {
                "tax_system_code": 2,
                "customer": {"email": "buyer@example.ru"},
                "items": [
                    {
                        "description": "Подписка Pro",
                        "quantity": "3",
                        "amount": {"value": "33.33", "currency": "RUB"},
                        "vat_code": 7,
                        "payment_mode": "full_payment",
                        "payment_subject": "service",
                    }
                ],
            },
        }),
        encoding="utf-8",
    )
    _, fj = mod.audit_target(receipt_bad)
    r4 = [x for x in fj if x.rule_id == "RUPAY004"]
    assert len(r4) == 1
    assert "99.99" in r4[0].message and "100.01" in r4[0].message


def test_rupay005_missing_idempotence_key(tmp_path: Path) -> None:
    f = tmp_path / "create_pay.py"
    f.write_text(
        'def pay(order_id):\n'
        '    payload = {"amount": {"value": "100.00"}, "receipt": {"customer": {"email": "a@b.ru"}}}\n'
        '    return Payment.create(payload)\n',
        encoding="utf-8",
    )
    _, findings = mod.audit_target(f)
    assert any(x.rule_id == "RUPAY005" and x.severity == "high" for x in findings)


def test_rupay006_54fz_missing_fields(tmp_path: Path) -> None:
    f = tmp_path / "no_receipt.json"
    f.write_text(
        json.dumps({"amount": {"value": "500.00", "currency": "RUB"}, "capture": True}),
        encoding="utf-8",
    )
    _, findings = mod.audit_target(f)
    assert any(x.rule_id == "RUPAY006" and x.severity == "critical" for x in findings)


def test_rupay007_vat_codes_usn_5_7_and_osno_22_valid_vs_18_invalid(tmp_path: Path) -> None:
    valid_receipt = tmp_path / "valid_vat.json"
    valid_receipt.write_text(
        json.dumps({
            "TerminalKey": "TinkoffBankTest",
            "Amount": 30000,
            "OrderId": "ORD-1",
            "Receipt": {
                "Email": "client@example.ru",
                "Taxation": "usn_income",
                "Items": [
                    {
                        "Name": "Консультация УСН 5%",
                        "Price": 10000,
                        "Quantity": 1,
                        "Amount": 10000,
                        "Tax": "vat5",
                        "PaymentMethod": "full_payment",
                        "PaymentObject": "service",
                    },
                    {
                        "Name": "Консультация УСН 7%",
                        "Price": 10000,
                        "Quantity": 1,
                        "Amount": 10000,
                        "Tax": "vat7",
                        "PaymentMethod": "full_payment",
                        "PaymentObject": "service",
                    },
                    {
                        "Name": "Лицензия ОСНО 22%",
                        "Price": 10000,
                        "Quantity": 1,
                        "Amount": 10000,
                        "Tax": "vat22",
                        "PaymentMethod": "full_payment",
                        "PaymentObject": "service",
                    },
                ],
            },
        }),
        encoding="utf-8",
    )
    _, fv = mod.audit_target(valid_receipt)
    assert fv == []

    invalid_receipt = tmp_path / "invalid_vat.json"
    invalid_receipt.write_text(
        json.dumps({
            "TerminalKey": "TinkoffBankTest",
            "Amount": 10000,
            "OrderId": "ORD-2",
            "Receipt": {
                "Email": "client@example.ru",
                "Taxation": "envd",
                "Items": [
                    {
                        "Name": "Услуга",
                        "Price": 10000,
                        "Quantity": 1,
                        "Amount": 10000,
                        "Tax": "vat18",
                        "PaymentMethod": "full_payment",
                        "PaymentObject": "service",
                    }
                ],
            },
        }),
        encoding="utf-8",
    )
    _, fi = mod.audit_target(invalid_receipt)
    r7 = [x for x in fi if x.rule_id == "RUPAY007"]
    assert len(r7) == 2


def test_rupay008_chestny_znak_marked_goods(tmp_path: Path) -> None:
    missing_mark = tmp_path / "marked_bad.json"
    missing_mark.write_text(
        json.dumps({
            "amount": {"value": "2500.00", "currency": "RUB"},
            "receipt": {
                "tax_system_code": 1,
                "customer": {"phone": "+79990001122"},
                "items": [
                    {
                        "description": "Кроссовки спортивные белые",
                        "quantity": "1",
                        "amount": {"value": "2500.00", "currency": "RUB"},
                        "vat_code": 4,
                        "payment_mode": "full_payment",
                        "payment_subject": "marked",
                    }
                ],
            },
        }),
        encoding="utf-8",
    )
    _, fb = mod.audit_target(missing_mark)
    assert any(x.rule_id == "RUPAY008" and x.severity == "high" for x in fb)

    with_mark = tmp_path / "marked_ok.json"
    with_mark.write_text(
        json.dumps({
            "amount": {"value": "2500.00", "currency": "RUB"},
            "receipt": {
                "tax_system_code": 1,
                "customer": {"phone": "+79990001122"},
                "items": [
                    {
                        "description": "Кроссовки спортивные белые",
                        "quantity": "1",
                        "amount": {"value": "2500.00", "currency": "RUB"},
                        "vat_code": 11,
                        "payment_mode": "full_payment",
                        "payment_subject": "marked",
                        "mark_code_info": {"gs_1m": "0104600000000000215abcde93xxxx"},
                    }
                ],
            },
        }),
        encoding="utf-8",
    )
    _, fg = mod.audit_target(with_mark)
    assert fg == []


def test_encoding_cp1251_and_csv_formula_injection(tmp_path: Path) -> None:
    cp_file = tmp_path / "cp1251_receipt.json"
    content = json.dumps(
        {
            "amount": {"value": "1000.00", "currency": "RUB"},
            "receipt": {
                "tax_system_code": 2,
                "customer": {"email": "test@example.ru"},
                "items": [
                    {
                        "description": "=CMD|'/C calc'!A0 Духи женские",
                        "quantity": "1",
                        "amount": {"value": "1000.00", "currency": "RUB"},
                        "vat_code": 7,
                        "payment_mode": "full_payment",
                        "payment_subject": "marked",
                    }
                ],
            },
        },
        ensure_ascii=False,
    )
    cp_file.write_bytes(content.encode("cp1251"))

    out_dir = tmp_path / "out"
    rc = mod.main(["--target", str(cp_file), "--out-dir", str(out_dir)])
    assert rc == 0

    csv_path = out_dir / "ru_payments_audit.csv"
    assert csv_path.exists()
    with csv_path.open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert rows
    assert mod.sanitize_csv_cell("=SUM(A1:A2)") == "'=SUM(A1:A2)"
    assert mod.sanitize_csv_cell("+1+1") == "'+1+1"
    assert mod.sanitize_csv_cell("-cmd") == "'-cmd"
    assert mod.sanitize_csv_cell("@evil") == "'@evil"


def test_cli_exit_codes_and_sample_payments(tmp_path: Path) -> None:
    # Exit code 1: nonexistent path
    rc_missing = mod.main(["--target", str(tmp_path / "nope"), "--out-dir", str(tmp_path / "o1")])
    assert rc_missing == 1

    # Exit code 1: empty dir with no supported files
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    (empty_dir / "notes.txt").write_text("hello", encoding="utf-8")
    rc_empty = mod.main(["--target", str(empty_dir), "--out-dir", str(tmp_path / "o2")])
    assert rc_empty == 1

    # Exit code 0 without --strict, exit code 2 with --strict on sample_payments
    sample_dir = SKILL_ROOT / "examples" / "sample_payments"
    out_dir = tmp_path / "sample_out"
    rc_normal = mod.main(["--target", str(sample_dir), "--out-dir", str(out_dir)])
    assert rc_normal == 0
    rc_strict = mod.main(["--target", str(sample_dir), "--out-dir", str(out_dir), "--strict"])
    assert rc_strict == 2

    report = json.loads((out_dir / "ru_payments_audit.json").read_text(encoding="utf-8"))
    found_rules = set(report["summary"]["by_rule"].keys())
    expected_rules = {f"RUPAY00{i}" for i in range(1, 9)}
    assert expected_rules.issubset(found_rules)
    assert "C:\\Users" not in report["target"]
    md_text = (out_dir / "ru_payments_audit.md").read_text(encoding="utf-8")
    assert "C:\\Users" not in md_text
    assert (out_dir / "ru_payments_audit.csv").exists()

    # Invalid CLI flag exits 1 (not argparse default 2)
    rc_bad_flag = mod.main(["--unknown-flag"])
    assert rc_bad_flag == 1


def test_rupay008_exempts_prepayment_and_service_descriptions(tmp_path: Path) -> None:
    f = tmp_path / "prepay_and_services.json"
    f.write_text(
        json.dumps({
            "amount": {"value": "4500.00", "currency": "RUB"},
            "receipt": {
                "tax_system_code": 2,
                "customer": {"email": "buyer@example.ru"},
                "items": [
                    {
                        "description": "Кроссовки кожаные",
                        "quantity": "1",
                        "amount": {"value": "2500.00", "currency": "RUB"},
                        "vat_code": 7,
                        "payment_mode": "full_prepayment",
                        "payment_subject": "marked",
                    },
                    {
                        "description": "Ремонт обуви",
                        "quantity": "1",
                        "amount": {"value": "1000.00", "currency": "RUB"},
                        "vat_code": 7,
                        "payment_mode": "full_payment",
                        "payment_subject": "service",
                    },
                    {
                        "description": "Химчистка куртки и доставка молока",
                        "quantity": "1",
                        "amount": {"value": "1000.00", "currency": "RUB"},
                        "vat_code": 7,
                        "payment_mode": "full_payment",
                        "payment_subject": "commodity",
                    },
                ],
            },
        }),
        encoding="utf-8",
    )
    _, findings = mod.audit_target(f)
    assert findings == []


def test_rupay004_weighted_goods_quantization(tmp_path: Path) -> None:
    # YooKassa RUB weighted goods: 0.333 kg * 99.99 = 33.29667 -> 33.30
    yk_weighted = tmp_path / "yk_weighted.json"
    yk_weighted.write_text(
        json.dumps({
            "amount": {"value": "33.30", "currency": "RUB"},
            "receipt": {
                "tax_system_code": 2,
                "customer": {"email": "buyer@example.ru"},
                "items": [
                    {
                        "description": "Яблоки весовые",
                        "quantity": "0.333",
                        "amount": {"value": "99.99", "currency": "RUB"},
                        "vat_code": 7,
                        "payment_mode": "full_payment",
                        "payment_subject": "commodity",
                    }
                ],
            },
        }),
        encoding="utf-8",
    )
    _, f_yk = mod.audit_target(yk_weighted)
    assert f_yk == []

    # T-Kassa kopecks weighted goods: 0.333 kg * 999 kop = 332.667 -> 333 kop
    tk_weighted = tmp_path / "tk_weighted.json"
    tk_weighted.write_text(
        json.dumps({
            "TerminalKey": "TinkoffBankTest",
            "Amount": 333,
            "OrderId": "ORD-W1",
            "Receipt": {
                "Email": "buyer@example.ru",
                "Taxation": "usn_income",
                "Items": [
                    {
                        "Name": "Орехи весовые",
                        "Price": 999,
                        "Quantity": 0.333,
                        "Amount": 333,
                        "Tax": "vat5",
                        "PaymentMethod": "full_payment",
                        "PaymentObject": "commodity",
                    }
                ],
            },
        }),
        encoding="utf-8",
    )
    _, f_tk = mod.audit_target(tk_weighted)
    assert f_tk == []


def test_project_wide_modular_context(tmp_path: Path) -> None:
    # Separate Nginx config with all 7 YooKassa subnets + receipt builder module + handler
    (tmp_path / "nginx_yookassa.conf").write_text(
        "allow 185.71.76.0/27;\n"
        "allow 185.71.77.0/27;\n"
        "allow 77.75.153.0/25;\n"
        "allow 77.75.154.128/25;\n"
        "allow 77.75.156.11;\n"
        "allow 77.75.156.35;\n"
        "allow 2a02:5180::/32;\n"
        "deny all;\n",
        encoding="utf-8",
    )
    (tmp_path / "receipt_builder.py").write_text(
        'def build_payload(order_id, value):\n'
        '    return {"amount": {"value": value}, "receipt": {"customer": {"email": "a@b.ru"}}}\n',
        encoding="utf-8",
    )
    (tmp_path / "yookassa_service.py").write_text(
        'from receipt_builder import build_payload\n'
        'def create_payment(order_id, value, idempotence_key):\n'
        '    payload = build_payload(order_id, value)\n'
        '    return Payment.create(payload, idempotence_key)\n'
        'def webhook(body, db):\n'
        '    if body["event"] == "payment.succeeded":\n'
        '        pid = body["object"]["id"]\n'
        '        if db.already_processed(pid):\n'
        '            return "ok"\n'
        '        Payment.find_one(pid)\n'
        '    return "ok"\n',
        encoding="utf-8",
    )
    _, findings = mod.audit_target(tmp_path)
    assert findings == []


def test_no_cross_handler_silencing_across_sibling_files(tmp_path: Path) -> None:
    # Clean YooKassa + T-Kassa handlers in same repo MUST NOT silence vulnerable sibling handlers
    (tmp_path / "yookassa_good.py").write_text(
        'YOOKASSA_NETS = [\n'
        '    "185.71.76.0/27", "185.71.77.0/27",\n'
        '    "77.75.153.0/25", "77.75.154.128/25",\n'
        '    "77.75.156.11", "77.75.156.35",\n'
        '    "2a02:5180::/32",\n'
        ']\n'
        'def create_payment(order_id, idempotence_key):\n'
        '    payload = {"amount": {"value": "100.00"}, "receipt": {"customer": {"email": "a@b.ru"}}}\n'
        '    return Payment.create(payload, idempotence_key)\n'
        'def hook(client_ip, body, db):\n'
        '    if body["event"] == "payment.succeeded":\n'
        '        pid = body["object"]["id"]\n'
        '        if db.is_processed(pid):\n'
        '            return "ok"\n'
        '        Payment.find_one(pid)\n'
        '    return "ok"\n',
        encoding="utf-8",
    )
    (tmp_path / "yookassa_bad.py").write_text(
        'def create_payment(order_id):\n'
        '    return Payment.create({"amount": {"value": "100.00"}})\n'
        'def hook(body):\n'
        '    if body["event"] == "payment.succeeded":\n'
        '        return "ok"\n',
        encoding="utf-8",
    )
    (tmp_path / "tkassa_good.py").write_text(
        'import hashlib, hmac\n'
        'def _ser(v):\n'
        '    if isinstance(v, bool):\n'
        '        return "true" if v else "false"\n'
        '    return str(v)\n'
        'def verify(payload, password):\n'
        '    flat = {k: v for k, v in payload.items() if k not in ("Token", "Receipt", "DATA") and not isinstance(v, (dict, list))}\n'
        '    flat["Password"] = password\n'
        '    raw = "".join(_ser(flat[k]) for k in sorted(flat))\n'
        '    return hmac.compare_digest(hashlib.sha256(raw.encode()).hexdigest(), payload["Token"])\n'
        'def hook(payload, db):\n'
        '    if verify(payload, "sec") and payload["TerminalKey"] and payload["Status"] == "CONFIRMED":\n'
        '        if not db.already_processed(payload["PaymentId"]):\n'
        '            db.save(payload["PaymentId"])\n'
        '    return "OK"\n',
        encoding="utf-8",
    )
    (tmp_path / "tkassa_bad.py").write_text(
        'def hook(payload):\n'
        '    if payload["TerminalKey"] and payload["Status"] == "CONFIRMED":\n'
        '        return "OK"\n',
        encoding="utf-8",
    )
    _, findings = mod.audit_target(tmp_path)
    by_file: dict[str, set[str]] = {}
    for f in findings:
        by_file.setdefault(f.file, set()).add(f.rule_id)
    assert "yookassa_good.py" not in by_file
    assert "tkassa_good.py" not in by_file
    assert {"RUPAY001", "RUPAY005", "RUPAY006"}.issubset(by_file.get("yookassa_bad.py", set()))
    assert {"RUPAY002", "RUPAY005"}.issubset(by_file.get("tkassa_bad.py", set()))


def test_outbound_idempotence_key_and_token_receipt_exclusion_do_not_silence_rupay005_006(tmp_path: Path) -> None:
    f = tmp_path / "mixed_bad.py"
    f.write_text(
        'import hashlib, hmac\n'
        'def create_payment(order_id):\n'
        '    headers = {"Idempotence-Key": order_id}\n'
        '    return requests.post("https://api.yookassa.ru/v3/payments", json={"amount": {"value": "10.00"}}, headers=headers)\n'
        'def _ser(v):\n'
        '    return ("true" if v else "false") if isinstance(v, bool) else str(v)\n'
        'def verify(payload, password):\n'
        '    flat = {k: v for k, v in payload.items() if k not in ("Token", "Receipt", "DATA") and not isinstance(v, (dict, list))}\n'
        '    flat["Password"] = password\n'
        '    raw = "".join(_ser(flat[k]) for k in sorted(flat))\n'
        '    return hmac.compare_digest(hashlib.sha256(raw.encode()).hexdigest(), payload["Token"])\n'
        'def hook(payload):\n'
        '    if verify(payload, "sec") and payload["TerminalKey"] and payload["Status"] == "CONFIRMED":\n'
        '        return "OK"\n',
        encoding="utf-8",
    )
    _, findings = mod.audit_target(f)
    rules = {x.rule_id for x in findings}
    # Outbound Idempotence-Key must NOT silence RUPAY005 on incoming webhook
    assert "RUPAY005" in rules
    # "Receipt" inside Token exclusion tuple must NOT silence RUPAY006 on payment creation
    assert "RUPAY006" in rules


def test_tkassa_python_bool_coercion_bug_detected(tmp_path: Path) -> None:
    bad_str = tmp_path / "tk_bool_str.py"
    bad_str.write_text(
        'import hashlib, hmac\n'
        'def verify(payload, password):\n'
        '    flat = {k: v for k, v in payload.items() if k not in ("Token", "Receipt", "DATA") and not isinstance(v, (dict, list))}\n'
        '    flat["Password"] = password\n'
        '    raw = "".join(str(flat[k]) for k in sorted(flat))\n'
        '    return hmac.compare_digest(hashlib.sha256(raw.encode()).hexdigest(), payload["Token"])\n'
        'def hook(payload, db):\n'
        '    if verify(payload, "sec") and payload["TerminalKey"] and payload["Status"] == "CONFIRMED":\n'
        '        if not db.already_processed(payload["PaymentId"]):\n'
        '            db.save(payload["PaymentId"])\n'
        '    return "OK"\n',
        encoding="utf-8",
    )
    _, findings = mod.audit_target(bad_str)
    assert any(x.rule_id == "RUPAY002" and "bool" in x.message.lower() for x in findings)


def test_commented_out_yookassa_ips_do_not_pass_rupay001(tmp_path: Path) -> None:
    f = tmp_path / "yk_commented_ip.py"
    f.write_text(
        'YOOKASSA_NETS = [\n'
        '    "185.71.76.0/27", "185.71.77.0/27",\n'
        '    "77.75.153.0/25", "77.75.154.128/25",\n'
        '    "77.75.156.11", "77.75.156.35",\n'
        '    # "2a02:5180::/32",\n'
        ']\n'
        'def hook(client_ip, body, db):\n'
        '    if body["event"] == "payment.succeeded":\n'
        '        pid = body["object"]["id"]\n'
        '        if db.is_processed(pid):\n'
        '            return "ok"\n'
        '        Payment.find_one(pid)\n'
        '    return "ok"\n',
        encoding="utf-8",
    )
    _, findings = mod.audit_target(f)
    assert any(x.rule_id == "RUPAY001" for x in findings)


def test_numeric_ffd12_payment_mode_and_anchored_service_desc(tmp_path: Path) -> None:
    # Numeric payment_mode "1" (full_prepayment) exempts marked goods from RUPAY008
    prepay_num = tmp_path / "prepay_numeric.json"
    prepay_num.write_text(
        json.dumps({
            "amount": {"value": "2500.00", "currency": "RUB"},
            "receipt": {
                "tax_system_code": 2,
                "customer": {"email": "buyer@example.ru"},
                "items": [
                    {
                        "description": "Кроссовки кожаные",
                        "quantity": "1",
                        "amount": {"value": "2500.00", "currency": "RUB"},
                        "vat_code": 7,
                        "payment_mode": "1",
                        "payment_subject": "marked",
                    }
                ],
            },
        }),
        encoding="utf-8",
    )
    _, f_pre = mod.audit_target(prepay_num)
    assert f_pre == []

    # Anchored SERVICE_DESC_RE: "Доставка пиццы" is service, "Оплата товара с доставкой: кроссовки" is goods -> RUPAY008
    goods_with_delivery = tmp_path / "goods_delivery.json"
    goods_with_delivery.write_text(
        json.dumps({
            "amount": {"value": "3000.00", "currency": "RUB"},
            "receipt": {
                "tax_system_code": 2,
                "customer": {"email": "buyer@example.ru"},
                "items": [
                    {
                        "description": "Доставка пиццы",
                        "quantity": "1",
                        "amount": {"value": "500.00", "currency": "RUB"},
                        "vat_code": 7,
                        "payment_mode": "full_payment",
                        "payment_subject": "commodity",
                    },
                    {
                        "description": "Оплата товара с доставкой: кроссовки",
                        "quantity": "1",
                        "amount": {"value": "2500.00", "currency": "RUB"},
                        "vat_code": 7,
                        "payment_mode": "full_payment",
                        "payment_subject": "commodity",
                    },
                ],
            },
        }),
        encoding="utf-8",
    )
    _, f_del = mod.audit_target(goods_with_delivery)
    r8 = [x for x in f_del if x.rule_id == "RUPAY008"]
    assert len(r8) == 1
    assert "кроссовки" in r8[0].message.lower()


def test_cli_help_returns_zero() -> None:
    assert mod.main(["--help"]) == 0
    assert mod.main(["--nonexistent-bad-flag"]) == 1
