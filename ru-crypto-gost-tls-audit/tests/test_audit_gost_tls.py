from __future__ import annotations

import csv
import datetime as dt
import json
import sys
from pathlib import Path

import pytest

SKILL_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPTS_DIR = SKILL_DIR / "scripts"
PUBLISHING_DIR = REPO_ROOT / "publishing"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
if str(PUBLISHING_DIR) not in sys.path:
    sys.path.insert(0, str(PUBLISHING_DIR))

import audit_gost_tls as mod  # noqa: E402
try:
    import publish_gitverse  # noqa: E402
except ImportError:
    publish_gitverse = None  # type: ignore[assignment]

AS_OF = dt.date(2026, 12, 11)


def _utc(year: int, month: int, day: int) -> dt.datetime:
    return dt.datetime(year, month, day, 12, 0, 0, tzinfo=dt.timezone.utc)


def test_asn1_parse_gost2012_and_mintsyfry_ca() -> None:
    der = mod.build_synthetic_x509_der(
        subject_cn="api.gos.example.ru",
        subject_o="ООО Тест",
        issuer_cn="Russian Trusted Sub CA",
        issuer_o="Минцифры России",
        not_before=_utc(2026, 1, 1),
        not_after=_utc(2027, 12, 31),
        signature_oid="1.2.643.7.1.1.3.2",
        pubkey_oid="1.2.643.7.1.1.1.1",
    )
    info = mod.parse_x509_der(der, "gost.pem", 1, AS_OF)
    assert info.subject_cn == "api.gos.example.ru"
    assert info.issuer_cn == "Russian Trusted Sub CA"
    assert info.is_gost_2012 is True
    assert info.is_gost_2001 is False
    assert info.is_mintsyfry_ca is True
    assert info.rsa_bits is None
    assert info.days_left == 385


def test_asn1_parse_gost2001_triggers_gtls002(tmp_path: Path) -> None:
    pem = mod.build_synthetic_x509_pem(
        subject_cn="old.example.ru",
        issuer_cn="Old CA",
        not_before=_utc(2025, 1, 1),
        not_after=_utc(2028, 1, 1),
        signature_oid="1.2.643.2.2.3",
        pubkey_oid="1.2.643.2.2.19",
    )
    ca_pem = mod.build_synthetic_x509_pem(
        subject_cn="Old CA",
        issuer_cn="Old CA",
        not_before=_utc(2020, 1, 1),
        not_after=_utc(2030, 1, 1),
        signature_oid="1.2.643.7.1.1.3.2",
        pubkey_oid="1.2.643.7.1.1.1.1",
    )
    (tmp_path / "legacy_gost.pem").write_text(pem + ca_pem, encoding="utf-8")
    code, summary, certs, findings = mod.run_audit(tmp_path, tmp_path / "out", as_of=AS_OF)
    assert code == 0
    assert summary["gost_2001_certificates"] == 1
    assert certs[0].is_gost_2001 is True
    assert any(f.rule_id == "GTLS002" and f.severity == "critical" for f in findings)


def test_rsa_1024_vs_rsa_2048_and_sha1_signature(tmp_path: Path) -> None:
    weak_rsa = mod.build_synthetic_x509_der(
        subject_cn="weak-rsa.example.ru",
        issuer_cn="weak-rsa.example.ru",
        not_before=_utc(2026, 1, 1),
        not_after=_utc(2028, 1, 1),
        signature_oid="1.2.840.113549.1.1.5",  # sha1WithRSAEncryption
        pubkey_oid="1.2.840.113549.1.1.1",
        rsa_bits=1024,
    )
    strong_rsa = mod.build_synthetic_x509_der(
        subject_cn="strong-rsa.example.ru",
        issuer_cn="strong-rsa.example.ru",
        not_before=_utc(2026, 1, 1),
        not_after=_utc(2028, 1, 1),
        signature_oid="1.2.840.113549.1.1.11",  # sha256WithRSAEncryption
        pubkey_oid="1.2.840.113549.1.1.1",
        rsa_bits=2048,
    )
    (tmp_path / "weak.cer").write_bytes(weak_rsa)
    (tmp_path / "strong.cer").write_bytes(strong_rsa)

    _, _, certs, findings = mod.run_audit(tmp_path, tmp_path / "out", as_of=AS_OF)
    by_cn = {c.subject_cn: c for c in certs}
    assert by_cn["weak-rsa.example.ru"].rsa_bits == 1024
    assert by_cn["strong-rsa.example.ru"].rsa_bits == 2048

    weak_findings = [f for f in findings if f.file == "weak.cer" and f.rule_id == "GTLS002"]
    strong_findings = [f for f in findings if f.file == "strong.cer"]
    assert len(weak_findings) == 2  # SHA-1 signature + RSA 1024 < 2048
    assert strong_findings == []


def test_gtls001_expiry_severity_bands(tmp_path: Path) -> None:
    cases = [
        ("expired.cer", _utc(2025, 1, 1), _utc(2026, 12, 1), "critical"),
        ("future.cer", _utc(2027, 1, 1), _utc(2028, 1, 1), "critical"),
        ("soon5.cer", _utc(2026, 1, 1), _utc(2026, 12, 16), "critical"),
        ("warn20.cer", _utc(2026, 1, 1), _utc(2026, 12, 31), "high"),
        ("ok90.cer", _utc(2026, 1, 1), _utc(2027, 3, 20), None),
    ]
    for fname, nb, na, _ in cases:
        der = mod.build_synthetic_x509_der(
            subject_cn=fname,
            issuer_cn=fname,
            not_before=nb,
            not_after=na,
        )
        (tmp_path / fname).write_bytes(der)

    _, _, _, findings = mod.run_audit(tmp_path, tmp_path / "out", warn_days=30, as_of=AS_OF)
    gtls1 = {f.file: f.severity for f in findings if f.rule_id == "GTLS001"}
    assert gtls1["expired.cer"] == "critical"
    assert gtls1["future.cer"] == "critical"
    assert gtls1["soon5.cer"] == "critical"
    assert gtls1["warn20.cer"] == "high"
    assert "ok90.cer" not in gtls1


def test_gtls003_weak_protocols_and_ciphers_and_negations(tmp_path: Path) -> None:
    bad_conf = """
server {
    listen 80;
    return 301 https://$host$request_uri;
}
server {
    listen 443 ssl;
    ssl_protocols SSLv3 TLSv1 TLSv1.1 TLSv1.2;
    ssl_ciphers HIGH:RC4-SHA:DES-CBC3-SHA:NULL-MD5:!aNULL;
    ssl_session_tickets off;
    add_header Strict-Transport-Security "max-age=31536000" always;
}
"""
    good_apache = """
<VirtualHost *:80>
    Redirect permanent / https://safe.example.ru/
</VirtualHost>
<VirtualHost *:443>
    SSLEngine on
    SSLProtocol all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1
    SSLCipherSuite ECDHE-ECDSA-AES256-GCM-SHA384:!aNULL:!eNULL:!MD5:!RC4:!3DES:!DES:!EXPORT
    SSLSessionTickets off
    Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
</VirtualHost>
"""
    (tmp_path / "bad_nginx.conf").write_text(bad_conf, encoding="utf-8")
    (tmp_path / "good_apache.conf").write_text(good_apache, encoding="utf-8")

    _, _, _, findings = mod.run_audit(tmp_path, tmp_path / "out", as_of=AS_OF)
    bad_f = [f for f in findings if f.file == "bad_nginx.conf" and f.rule_id == "GTLS003"]
    good_f = [f for f in findings if f.file == "good_apache.conf"]
    assert len(bad_f) == 2
    assert good_f == []


def test_gtls004_committed_private_key(tmp_path: Path) -> None:
    pem = (
        "-----BEGIN PRIVATE KEY-----\n"
        "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEAtestsecretpayload\n"
        "-----END PRIVATE KEY-----\n"
    )
    (tmp_path / "leaked.pem").write_text(pem, encoding="utf-8")
    _, _, _, findings = mod.run_audit(tmp_path, tmp_path / "out", as_of=AS_OF)
    gtls4 = [f for f in findings if f.rule_id == "GTLS004"]
    assert len(gtls4) == 1
    assert gtls4[0].severity == "critical"
    assert "testsecretpayload" not in gtls4[0].evidence


def test_gtls005_incomplete_pem_chain(tmp_path: Path) -> None:
    leaf_only = mod.build_synthetic_x509_pem(
        subject_cn="site.example.ru",
        issuer_cn="Russian Trusted Sub CA",
        not_before=_utc(2026, 1, 1),
        not_after=_utc(2028, 1, 1),
    )
    (tmp_path / "leaf_only.pem").write_text(leaf_only, encoding="utf-8")
    _, _, _, findings = mod.run_audit(tmp_path, tmp_path / "out", as_of=AS_OF)
    assert any(f.rule_id == "GTLS005" and f.severity == "high" for f in findings)


def test_gtls005_nginx_gost_cert_cipher_mismatch(tmp_path: Path) -> None:
    leaf = mod.build_synthetic_x509_pem(
        subject_cn="gost.example.ru",
        issuer_cn="Russian Trusted Sub CA",
        not_before=_utc(2026, 1, 1),
        not_after=_utc(2028, 1, 1),
        signature_oid="1.2.643.7.1.1.3.2",
        pubkey_oid="1.2.643.7.1.1.1.1",
    )
    ca = mod.build_synthetic_x509_pem(
        subject_cn="Russian Trusted Sub CA",
        issuer_cn="Russian Trusted Root CA",
        not_before=_utc(2022, 1, 1),
        not_after=_utc(2032, 1, 1),
        signature_oid="1.2.643.7.1.1.3.3",
        pubkey_oid="1.2.643.7.1.1.1.2",
    )
    (tmp_path / "gost_bundle.pem").write_text(leaf + ca, encoding="utf-8")
    nginx_conf = """
server {
    listen 80;
    return 301 https://$host$request_uri;
}
server {
    listen 443 ssl;
    ssl_certificate /etc/nginx/certs/gost_bundle.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:!aNULL:!MD5;
    ssl_session_tickets off;
    add_header Strict-Transport-Security "max-age=31536000" always;
}
"""
    (tmp_path / "nginx.conf").write_text(nginx_conf, encoding="utf-8")
    _, _, _, findings = mod.run_audit(tmp_path, tmp_path / "out", as_of=AS_OF)
    assert any(
        f.rule_id == "GTLS005" and f.file == "nginx.conf" and f.severity == "high"
        for f in findings
    )


def test_gtls006_hsts_tickets_redirect_nginx_and_haproxy(tmp_path: Path) -> None:
    nginx_conf = """
server {
    listen 443 ssl;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:!aNULL:!MD5;
    ssl_session_tickets on;
}
"""
    haproxy_cfg = """
frontend https_front
    bind *:443 ssl crt /etc/haproxy/certs/site.pem ssl-min-ver TLSv1.2
    default_backend app_back
"""
    (tmp_path / "nginx.conf").write_text(nginx_conf, encoding="utf-8")
    (tmp_path / "haproxy.cfg").write_text(haproxy_cfg, encoding="utf-8")

    _, _, _, findings = mod.run_audit(tmp_path, tmp_path / "out", as_of=AS_OF)
    nginx_f = [f for f in findings if f.file == "nginx.conf" and f.rule_id == "GTLS006"]
    haproxy_f = [f for f in findings if f.file == "haproxy.cfg" and f.rule_id == "GTLS006"]
    assert len(nginx_f) == 3  # missing HSTS, session_tickets on, missing redirect
    assert len(haproxy_f) == 2  # missing HSTS, missing redirect


def test_clean_pass_exit_0_and_100_score(tmp_path: Path) -> None:
    leaf = mod.build_synthetic_x509_pem(
        subject_cn="clean.example.ru",
        issuer_cn="Russian Trusted Sub CA",
        not_before=_utc(2026, 1, 1),
        not_after=_utc(2028, 1, 1),
        signature_oid="1.2.643.7.1.1.3.2",
        pubkey_oid="1.2.643.7.1.1.1.1",
    )
    sub = mod.build_synthetic_x509_pem(
        subject_cn="Russian Trusted Sub CA",
        subject_o="Russian Trusted Sub CA",
        issuer_cn="Russian Trusted Root CA",
        issuer_o="Russian Trusted Root CA",
        not_before=_utc(2022, 1, 1),
        not_after=_utc(2032, 1, 1),
        signature_oid="1.2.643.7.1.1.3.3",
        pubkey_oid="1.2.643.7.1.1.1.2",
    )
    (tmp_path / "gost_fullchain.pem").write_text(leaf + sub, encoding="utf-8")
    nginx_conf = """
server {
    listen 80;
    return 301 https://$host$request_uri;
}
server {
    listen 443 ssl;
    ssl_certificate /etc/nginx/certs/gost_fullchain.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers GOST2012-MAGMA-MAGMAOMAC:ECDHE-RSA-AES256-GCM-SHA384:!aNULL:!MD5;
    ssl_session_tickets off;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
}
"""
    (tmp_path / "clean.conf").write_text(nginx_conf, encoding="utf-8")

    out_dir = tmp_path / "out"
    code = mod.main(
        ["--target", str(tmp_path), "--as-of", "2026-12-11", "--strict", "--out-dir", str(out_dir)]
    )
    assert code == 0
    report = json.loads((out_dir / "gost_tls_audit.json").read_text(encoding="utf-8"))
    assert report["summary"]["findings_total"] == 0
    assert report["summary"]["compliance_score_pct"] == "100.00"
    assert report["summary"]["gost_2012_share_pct"] == "100.00"
    assert len(report["certificates"]) == 2


def test_strict_mode_exit_2_on_critical_or_high(tmp_path: Path) -> None:
    leaf = mod.build_synthetic_x509_pem(
        subject_cn="exp.example.ru",
        issuer_cn="exp.example.ru",
        not_before=_utc(2025, 1, 1),
        not_after=_utc(2026, 12, 1),
    )
    (tmp_path / "exp.pem").write_text(leaf, encoding="utf-8")
    code = mod.main(
        ["--target", str(tmp_path), "--as-of", "2026-12-11", "--strict", "--out-dir", str(tmp_path / "out")]
    )
    assert code == 2


def test_invalid_path_and_empty_dir_exit_1(tmp_path: Path) -> None:
    missing_code = mod.main(["--target", str(tmp_path / "does_not_exist"), "--out-dir", str(tmp_path / "out1")])
    assert missing_code == 1

    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    (empty_dir / "readme.txt").write_text("not a cert or config", encoding="utf-8")
    empty_code = mod.main(["--target", str(empty_dir), "--out-dir", str(tmp_path / "out2")])
    assert empty_code == 1


def test_csv_formula_injection_protection(tmp_path: Path) -> None:
    assert mod.sanitize_csv_cell("=CMD|' /C calc'!A0") == "'=CMD|' /C calc'!A0"
    assert mod.sanitize_csv_cell("+SUM(A1:A2)") == "'+SUM(A1:A2)"
    assert mod.sanitize_csv_cell("-1+1") == "'-1+1"
    assert mod.sanitize_csv_cell("@HYPERLINK") == "'@HYPERLINK"
    assert mod.sanitize_csv_cell("\t=1+1") == "'\t=1+1"
    assert mod.sanitize_csv_cell("normal text") == "normal text"

    # End-to-end check with formula-like Subject CN in certificate
    der = mod.build_synthetic_x509_der(
        subject_cn="=HYPERLINK(\"http://evil\")",
        issuer_cn="=HYPERLINK(\"http://evil\")",
        not_before=_utc(2025, 1, 1),
        not_after=_utc(2026, 11, 1),
    )
    (tmp_path / "formula.cer").write_bytes(der)
    out_dir = tmp_path / "out"
    mod.run_audit(tmp_path, out_dir, as_of=AS_OF)
    csv_file = out_dir / "gost_tls_audit.csv"
    assert csv_file.read_bytes().startswith(b"\xef\xbb\xbf")
    with csv_file.open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.reader(fh))
    assert len(rows) >= 2
    for row in rows[1:]:
        for cell in row:
            assert not cell.startswith(("=", "+", "-", "@"))


def test_sample_tls_directory_end_to_end(tmp_path: Path) -> None:
    sample_dir = SKILL_DIR / "examples" / "sample_tls"
    code = mod.main(
        ["--target", str(sample_dir), "--as-of", "2026-12-11", "--out-dir", str(tmp_path)]
    )
    assert code == 0
    assert (tmp_path / "gost_tls_audit.json").exists()
    assert (tmp_path / "gost_tls_audit.md").exists()
    assert (tmp_path / "gost_tls_audit.csv").exists()
    data = json.loads((tmp_path / "gost_tls_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["total_certificates"] == 3
    assert data["summary"]["gost_2012_certificates"] == 2
    assert data["summary"]["mintsyfry_ca_certificates"] == 2


def test_publish_gitverse_render_manifests() -> None:
    if publish_gitverse is None:
        pytest.skip("publishing/ not present in standalone public export")
    pub_root = PUBLISHING_DIR / "ru-crypto-gost-tls-audit"
    rendered = publish_gitverse.render_manifests(
        pub_root, "Nvd147", skill_slug="ru-crypto-gost-tls-audit"
    )
    assert set(rendered.keys()) == {"ru", "en"}
    for lang in ("ru", "en"):
        assert rendered[lang]["name"] == "ru-crypto-gost-tls-audit"
        assert rendered[lang]["category"] == "DevOps"
        assert rendered[lang]["author"] == "Nvd147"
        assert "<YOUR_GITVERSE_USERNAME>" not in json.dumps(rendered[lang], ensure_ascii=False)
        rendered_file = pub_root / "rendered" / lang / "ru-crypto-gost-tls-audit.json"
        assert rendered_file.exists()


def test_gost2012_rfc7091_spki_parameters_and_octet_string() -> None:
    der = mod.build_synthetic_x509_der(
        subject_cn="rfc7091.example.ru",
        issuer_cn="Russian Trusted Sub CA",
        not_before=_utc(2026, 1, 1),
        not_after=_utc(2028, 1, 1),
        signature_oid="1.2.643.7.1.1.3.2",
        pubkey_oid="1.2.643.7.1.1.1.1",
    )
    root, _ = mod._read_tlv(der, 0)
    tbs = root.children[0]
    spki = tbs.children[6]  # version[0], serial, sigAlg, issuer, validity, subject, spki
    alg_seq = spki.children[0]
    pub_bits = spki.children[1]
    assert mod.decode_oid(alg_seq.children[0].value) == "1.2.643.7.1.1.1.1"
    params_seq = alg_seq.children[1]
    assert params_seq.tag == 0x30
    assert mod.decode_oid(params_seq.children[0].value) == "1.2.643.7.1.2.1.1.1"
    assert mod.decode_oid(params_seq.children[1].value) == "1.2.643.7.1.1.2.2"
    # BIT STRING payload: 0x00 unused bits + OCTET STRING (0x04 0x40 <64B>)
    assert pub_bits.value[0] == 0x00
    assert pub_bits.value[1:3] == b"\x04\x40"
    assert len(pub_bits.value[3:]) == 64


def test_key_file_collected_and_triggers_gtls004(tmp_path: Path) -> None:
    (tmp_path / "portal.key").write_text(
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj\n-----END PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    files = mod.collect_target_files(tmp_path)
    assert any(p.name == "portal.key" for p in files)
    _, _, _, findings = mod.run_audit(tmp_path, tmp_path / "out", as_of=AS_OF)
    assert any(f.rule_id == "GTLS004" and f.file == "portal.key" and f.severity == "critical" for f in findings)


def test_parse_name_keeps_last_cn_and_decodes_63fz_oids() -> None:
    rdns = [
        mod._der_tlv(0x31, mod._der_tlv(0x30, mod._der_oid("2.5.4.3") + mod._der_tlv(0x0C, b"Outer CN"))),
        mod._der_tlv(0x31, mod._der_tlv(0x30, mod._der_oid("2.5.4.3") + mod._der_tlv(0x0C, b"leaf.example.ru"))),
        mod._der_tlv(0x31, mod._der_tlv(0x30, mod._der_oid("1.2.643.100.1") + mod._der_tlv(0x12, b"1027700132195"))),
        mod._der_tlv(0x31, mod._der_tlv(0x30, mod._der_oid("1.2.643.100.3") + mod._der_tlv(0x12, b"11223344595"))),
        mod._der_tlv(0x31, mod._der_tlv(0x30, mod._der_oid("1.2.643.100.4") + mod._der_tlv(0x12, b"7707083893"))),
        mod._der_tlv(0x31, mod._der_tlv(0x30, mod._der_oid("1.2.643.3.131.1.1") + mod._der_tlv(0x12, b"007707083893"))),
    ]
    name_node, _ = mod._read_tlv(mod._der_tlv(0x30, b"".join(rdns)), 0)
    parsed = mod._parse_name(name_node)
    assert parsed["CN"] == "leaf.example.ru"
    assert parsed["OGRN"] == "1027700132195"
    assert parsed["SNILS"] == "11223344595"
    assert parsed["INNLE"] == "7707083893"
    assert parsed["INN"] == "007707083893"


def test_mintsyfry_ca_checked_strictly_on_issuer_not_subject() -> None:
    spoofed = mod.build_synthetic_x509_der(
        subject_cn="Russian Trusted Sub CA",
        subject_o="Минцифры России",
        issuer_cn="Fake Untrusted CA",
        issuer_o="Evil Org",
        not_before=_utc(2026, 1, 1),
        not_after=_utc(2028, 1, 1),
    )
    info = mod.parse_x509_der(spoofed, "spoof.pem", 1, AS_OF)
    assert info.is_mintsyfry_ca is False


def test_multicert_chain_linkage_mismatch_triggers_gtls005(tmp_path: Path) -> None:
    leaf = mod.build_synthetic_x509_pem(
        subject_cn="app.example.ru",
        subject_o="AO App",
        issuer_cn="CA Alpha",
        issuer_o="Alpha Org",
        not_before=_utc(2026, 1, 1),
        not_after=_utc(2028, 1, 1),
    )
    wrong_ca = mod.build_synthetic_x509_pem(
        subject_cn="CA Beta",
        subject_o="Beta Org",
        issuer_cn="Root Beta",
        issuer_o="Beta Org",
        not_before=_utc(2022, 1, 1),
        not_after=_utc(2032, 1, 1),
    )
    (tmp_path / "broken_chain.pem").write_text(leaf + wrong_ca, encoding="utf-8")
    _, _, _, findings = mod.run_audit(tmp_path, tmp_path / "out", as_of=AS_OF)
    assert any(f.rule_id == "GTLS005" and "issuer != cert[1].subject" in f.evidence for f in findings)


def test_nginx_external_cert_path_and_http_inherited_no_false_gtls005(tmp_path: Path) -> None:
    nginx_conf = """
http {
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers GOST2012-MAGMA-MAGMAOMAC:ECDHE-RSA-AES256-GCM-SHA384:!aNULL:!MD5;
    add_header Strict-Transport-Security "max-age=31536000" always;
    server {
        listen 80;
        return 301 https://$host$request_uri;
    }
    server {
        listen 443 ssl;
        ssl_certificate /etc/nginx/certs/portal.pem;
        ssl_session_tickets off;
    }
}
"""
    (tmp_path / "inherited.conf").write_text(nginx_conf, encoding="utf-8")
    _, _, _, findings = mod.run_audit(tmp_path, tmp_path / "out", as_of=AS_OF)
    assert findings == []


def test_gost_private_key_header_caught_and_public_key_file_skipped(tmp_path: Path) -> None:
    (tmp_path / "gost_priv.pem").write_text(
        "-----BEGIN GOST R 34.10-2012 256 BIT PRIVATE KEY-----\n"
        "MIIBTESTKEYPAYLOAD\n"
        "-----END GOST R 34.10-2012 256 BIT PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    (tmp_path / "public_only.key").write_text(
        "-----BEGIN GOST R 34.10-2012 256 BIT PUBLIC KEY-----\n"
        "MFkwEwYHKoUDAgIkAAYIKoUDBwEBAgIDQgAE\n"
        "-----END GOST R 34.10-2012 256 BIT PUBLIC KEY-----\n",
        encoding="utf-8",
    )
    _, _, _, findings = mod.run_audit(tmp_path, tmp_path / "out", as_of=AS_OF)
    gtls4_files = [f.file for f in findings if f.rule_id == "GTLS004"]
    assert gtls4_files == ["gost_priv.pem"]


def test_multi_root_ca_trust_bundle_no_false_gtls005(tmp_path: Path) -> None:
    root1 = mod.build_synthetic_x509_pem(
        subject_cn="Russian Trusted Root CA",
        subject_o="Ministry of Digital Development",
        issuer_cn="Russian Trusted Root CA",
        issuer_o="Ministry of Digital Development",
        not_before=_utc(2022, 1, 1),
        not_after=_utc(2032, 1, 1),
        is_ca=True,
    )
    root2 = mod.build_synthetic_x509_pem(
        subject_cn="Russian Trusted Sub CA",
        subject_o="Ministry of Digital Development",
        issuer_cn="Russian Trusted Root CA 2",
        issuer_o="Ministry of Digital Development",
        not_before=_utc(2022, 1, 1),
        not_after=_utc(2032, 1, 1),
        is_ca=True,
    )
    (tmp_path / "ca_bundle.pem").write_text(root1 + root2, encoding="utf-8")
    _, _, certs, findings = mod.run_audit(tmp_path, tmp_path / "out", as_of=AS_OF)
    assert len(certs) == 2
    assert all(c.is_ca for c in certs)
    assert not any(f.rule_id == "GTLS005" for f in findings)


def test_cert_indexed_by_relative_path_with_duplicate_basenames(tmp_path: Path) -> None:
    (tmp_path / "site_a").mkdir()
    (tmp_path / "site_b").mkdir()
    # site_a/server.pem is GOST, site_b/server.pem is RSA 2048
    gost_leaf = mod.build_synthetic_x509_pem(
        subject_cn="a.example.ru",
        issuer_cn="a.example.ru",
        not_before=_utc(2026, 1, 1),
        not_after=_utc(2028, 1, 1),
        signature_oid="1.2.643.7.1.1.3.2",
        pubkey_oid="1.2.643.7.1.1.1.1",
    )
    rsa_leaf = mod.build_synthetic_x509_pem(
        subject_cn="b.example.ru",
        issuer_cn="b.example.ru",
        not_before=_utc(2026, 1, 1),
        not_after=_utc(2028, 1, 1),
        signature_oid="1.2.840.113549.1.1.11",
        pubkey_oid="1.2.840.113549.1.1.1",
        rsa_bits=2048,
    )
    (tmp_path / "site_a" / "server.pem").write_text(gost_leaf, encoding="utf-8")
    (tmp_path / "site_b" / "server.pem").write_text(rsa_leaf, encoding="utf-8")
    # Nginx config referencing site_a/server.pem with RSA-only ciphers MUST flag GTLS005
    (tmp_path / "nginx.conf").write_text(
        "server { listen 80; return 301 https://$host$request_uri; }\n"
        "server {\n"
        "    listen 443 ssl;\n"
        "    ssl_certificate site_a/server.pem;\n"
        "    ssl_protocols TLSv1.2 TLSv1.3;\n"
        "    ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:!aNULL:!MD5;\n"
        "    ssl_session_tickets off;\n"
        '    add_header Strict-Transport-Security "max-age=31536000" always;\n'
        "}\n",
        encoding="utf-8",
    )
    _, _, _, findings = mod.run_audit(tmp_path, tmp_path / "out", as_of=AS_OF)
    assert any(f.rule_id == "GTLS005" and f.file == "nginx.conf" for f in findings)


def test_synthetic_x509_gost512_sig_size_and_gost2001_params_sequence() -> None:
    der512 = mod.build_synthetic_x509_der(
        subject_cn="gost512.example.ru",
        issuer_cn="gost512.example.ru",
        not_before=_utc(2026, 1, 1),
        not_after=_utc(2028, 1, 1),
        signature_oid="1.2.643.7.1.1.3.3",
        pubkey_oid="1.2.643.7.1.1.1.2",
    )
    root512, _ = mod._read_tlv(der512, 0)
    sig_bits = root512.children[2]
    assert sig_bits.tag == 0x03
    assert sig_bits.value[0] == 0x00
    assert len(sig_bits.value[1:]) == 128

    der2001 = mod.build_synthetic_x509_der(
        subject_cn="gost2001.example.ru",
        issuer_cn="gost2001.example.ru",
        not_before=_utc(2026, 1, 1),
        not_after=_utc(2028, 1, 1),
        signature_oid="1.2.643.2.2.3",
        pubkey_oid="1.2.643.2.2.19",
    )
    root2001, _ = mod._read_tlv(der2001, 0)
    spki2001 = root2001.children[0].children[6]
    alg_seq = spki2001.children[0]
    assert mod.decode_oid(alg_seq.children[0].value) == "1.2.643.2.2.19"
    assert alg_seq.children[1].tag == 0x30
    assert mod.decode_oid(alg_seq.children[1].children[0].value) == "1.2.643.2.2.35.1"
    assert mod.decode_oid(alg_seq.children[1].children[1].value) == "1.2.643.2.2.30.1"


def test_cli_help_and_bad_flag_exit_codes() -> None:
    assert mod.main(["--help"]) == 0
    assert mod.main(["--nonexistent-bad-flag"]) == 1
