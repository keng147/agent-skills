"""Comprehensive tests for rkn-152fz-site-audit skill."""
from __future__ import annotations

import csv
import json
import subprocess
import sys
from pathlib import Path

import pytest

PRODUCT_DIR = Path(__file__).resolve().parents[1]
SCRIPT_PATH = PRODUCT_DIR / "scripts" / "audit_site_152fz.py"
SAMPLE_SITE = PRODUCT_DIR / "examples" / "sample_site"
PUBLISHING_DIR = PRODUCT_DIR.parents[1] / "publishing" / "rkn-152fz-site-audit"

sys.path.insert(0, str(PRODUCT_DIR / "scripts"))
import audit_site_152fz as auditor  # noqa: E402


def _run_cli(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT_PATH), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def test_sample_site_triggers_all_rules_and_strict_exit_2(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    proc = _run_cli(["--target", str(SAMPLE_SITE), "--out-dir", str(out_dir), "--strict"])
    assert proc.returncode == 2

    json_path = out_dir / "rkn_152fz_audit.json"
    md_path = out_dir / "rkn_152fz_audit.md"
    csv_path = out_dir / "rkn_152fz_audit.csv"
    assert json_path.exists()
    assert md_path.exists()
    assert csv_path.exists()

    data = json.loads(json_path.read_text(encoding="utf-8"))
    found_rules = set(data["summary"]["by_rule"].keys())
    expected_rules = {f"RKN00{i}" for i in range(1, 9)}
    assert found_rules == expected_rules

    md_text = md_path.read_text(encoding="utf-8")
    assert ("keng" + "147") not in md_text
    assert ("C:" + "\\Users") not in md_text
    assert "\u2014" not in md_text


def test_clean_compliant_site_exit_0_with_strict(tmp_path: Path) -> None:
    site = tmp_path / "clean_site"
    site.mkdir()
    (site / "index.html").write_text(
        """<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="UTF-8">
  <title>Чистый сайт</title>
  <link rel="stylesheet" href="/assets/fonts/inter.css">
</head>
<body>
  <form action="/lead" method="post">
    <input type="text" name="fio" placeholder="ФИО">
    <input type="tel" name="phone" placeholder="Телефон">
    <label>
      <input type="checkbox" name="consent" required>
      Даю согласие на обработку персональных данных в соответствии с
      <a href="/privacy">Политикой обработки персональных данных</a> (152-ФЗ).
    </label>
    <button type="submit">Отправить</button>
  </form>
  <div class="cookie-banner">Мы используем файлы cookie.</div>
  <script src="https://mc.yandex.ru/metrika/tag.js"></script>
  <footer><a href="/privacy">Политика конфиденциальности</a></footer>
</body>
</html>
""",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    proc = _run_cli(["--target", str(site), "--out-dir", str(out_dir), "--strict"])
    assert proc.returncode == 0
    data = json.loads((out_dir / "rkn_152fz_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["total"] == 0


def test_medium_only_strict_exit_0(tmp_path: Path) -> None:
    site = tmp_path / "medium_site"
    site.mkdir()
    (site / "index.html").write_text(
        """<!DOCTYPE html>
<html>
<head>
  <script src="https://unpkg.com/htmx.org@1.9.10"></script>
</head>
<body>
  <a href="/privacy">Политика конфиденциальности</a>
</body>
</html>
""",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    proc = _run_cli(["--target", str(site), "--out-dir", str(out_dir), "--strict"])
    assert proc.returncode == 0
    data = json.loads((out_dir / "rkn_152fz_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["medium"] == 1
    assert data["summary"]["critical"] == 0
    assert data["summary"]["high"] == 0
    assert data["findings"][0]["rule_id"] == "RKN004"


def test_rkn001_all_foreign_analytics_markers(tmp_path: Path) -> None:
    js_file = tmp_path / "trackers.js"
    js_file.write_text(
        "\n".join(
            [
                'const a = "https://www.google-analytics.com/analytics.js";',
                'const b = "https://www.googletagmanager.com/gtm.js";',
                'gtag("event", "lead");',
                'const c = "https://connect.facebook.net/en_US/fbevents.js";',
                'const d = "https://analytics.tiktok.com/i18n/pixel/events.js";',
                'window.hj = window.hotjar || {};',
                'amplitude.getInstance().logEvent("view");',
                'mixpanel.track("signup");',
                'window.intercomSettings = {};',
                '// privacy policy link present: /privacy',
            ]
        ),
        encoding="utf-8",
    )
    report = auditor.audit_target(js_file)
    rkn001 = [f for f in report["findings"] if f["rule_id"] == "RKN001"]
    assert len(rkn001) == 9
    assert [f["line"] for f in rkn001] == [1, 2, 3, 4, 5, 6, 7, 8, 9]


def test_rkn002_and_rkn003_widgets_and_captchas(tmp_path: Path) -> None:
    html_file = tmp_path / "page.html"
    html_file.write_text(
        """<link href="https://use.typekit.net/abc.css" rel="stylesheet">
<iframe src="https://player.vimeo.com/video/12345"></iframe>
<script src="https://js.hcaptcha.com/1/api.js"></script>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>
<script src="https://www.gstatic.com/recaptcha/releases/v1/recaptcha.js"></script>
<a href="/privacy">Политика обработки персональных данных</a>
""",
        encoding="utf-8",
    )
    report = auditor.audit_target(html_file)
    by_rule = report["summary"]["by_rule"]
    assert by_rule["RKN002"] == 2
    assert by_rule["RKN003"] == 3


def test_rkn005_search_form_not_flagged_and_pdn_form_flagged(tmp_path: Path) -> None:
    html_file = tmp_path / "forms.html"
    html_file.write_text(
        """<form action="/search">
  <input type="search" name="q" placeholder="Поиск по сайту">
  <button type="submit">Найти</button>
</form>
<form action="/passport">
  <input type="text" name="doc" placeholder="Паспорт и ИНН">
  <button type="submit">Отправить</button>
</form>
<a href="/privacy">Политика</a>
""",
        encoding="utf-8",
    )
    report = auditor.audit_target(html_file)
    rkn005 = [f for f in report["findings"] if f["rule_id"] == "RKN005"]
    assert len(rkn005) == 1
    assert rkn005[0]["line"] == 5


def test_rkn006_unchecked_and_false_not_flagged(tmp_path: Path) -> None:
    jsx_file = tmp_path / "Consent.jsx"
    jsx_file.write_text(
        """export function Consent() {
  return (
    <form>
      <input type="email" name="email" />
      <label>
        <input type="checkbox" name="consent_ok" defaultChecked={false} />
        Согласие на обработку персональных данных и Политика конфиденциальности
      </label>
      <label>
        <input type="checkbox" name="consent_bad" defaultChecked={true} />
        Согласие на обработку персональных данных
      </label>
    </form>
  );
}
""",
        encoding="utf-8",
    )
    report = auditor.audit_target(jsx_file)
    rkn006 = [f for f in report["findings"] if f["rule_id"] == "RKN006"]
    assert len(rkn006) == 1
    assert rkn006[0]["line"] == 10


def test_rkn007_mail_ru_metric_without_cookie_banner(tmp_path: Path) -> None:
    html_file = tmp_path / "mail.html"
    html_file.write_text(
        """<script src="https://top-fwz1.mail.ru/js/code.js"></script>
<a href="/policy">Политика конфиденциальности</a>
""",
        encoding="utf-8",
    )
    report = auditor.audit_target(html_file)
    rkn007 = [f for f in report["findings"] if f["rule_id"] == "RKN007"]
    assert len(rkn007) == 1
    assert rkn007[0]["file_line"] == "mail.html:1"


def test_nonexistent_path_and_empty_dir_exit_1(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    proc_missing = _run_cli(
        ["--target", str(tmp_path / "does_not_exist"), "--out-dir", str(out_dir)]
    )
    assert proc_missing.returncode == 1

    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    (empty_dir / "readme.txt").write_text("not a web file", encoding="utf-8")
    proc_empty = _run_cli(["--target", str(empty_dir), "--out-dir", str(out_dir)])
    assert proc_empty.returncode == 1


def test_skipped_directories_are_ignored(tmp_path: Path) -> None:
    site = tmp_path / "site"
    site.mkdir()
    (site / "index.html").write_text(
        '<a href="/privacy">Политика конфиденциальности</a>', encoding="utf-8"
    )
    for ignored in (
        "node_modules",
        ".git",
        "vendor",
        "__pycache__",
        "sample_output",
        "dist",
        "build",
        ".next",
        ".nuxt",
        ".output",
        ".astro",
        "coverage",
    ):
        d = site / ignored
        d.mkdir()
        (d / "bad.js").write_text('gtag("config", "G-IGNORED");', encoding="utf-8")

    report = auditor.audit_target(site)
    assert report["files_scanned"] == 1
    assert report["summary"]["total"] == 0


def test_cp1251_and_cp866_encodings(tmp_path: Path) -> None:
    site = tmp_path / "legacy_site"
    site.mkdir()
    html_cp1251 = (
        '<form action="/send">\n'
        '  <input type="text" name="u" placeholder="Телефон">\n'
        '  <label><input type="checkbox" checked> Согласие на обработку данных</label>\n'
        "</form>\n"
    )
    (site / "form_1251.html").write_bytes(html_cp1251.encode("cp1251"))

    html_cp866 = '<a href="/policy">Политика обработки персональных данных</a>\n'
    (site / "footer_866.html").write_bytes(html_cp866.encode("cp866"))

    report = auditor.audit_target(site)
    rules = set(report["summary"]["by_rule"].keys())
    assert "RKN005" in rules
    assert "RKN006" in rules
    assert "RKN008" not in rules


def test_csv_formula_injection_protection(tmp_path: Path) -> None:
    assert auditor.sanitize_csv_cell("=SUM(A1:A2)") == "'=SUM(A1:A2)"
    assert auditor.sanitize_csv_cell("  +1+1") == "'  +1+1"
    assert auditor.sanitize_csv_cell("-2+3") == "'-2+3"
    assert auditor.sanitize_csv_cell("@cmd") == "'@cmd"
    assert auditor.sanitize_csv_cell("\t=1+1") == "'\t=1+1"
    assert auditor.sanitize_csv_cell("\r=1+1") == "'\r=1+1"
    assert auditor.sanitize_csv_cell("\n=1+1") == "'\n=1+1"
    assert auditor.sanitize_csv_cell("safe value") == "safe value"

    # End-to-end CSV test with a snippet starting with '='
    js_file = tmp_path / "inject.js"
    js_file.write_text(
        '=gtag("event", "x");\nconst policyUrl = "/privacy";\n',
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    proc = _run_cli(["--target", str(js_file), "--out-dir", str(out_dir)])
    assert proc.returncode == 0
    with (out_dir / "rkn_152fz_audit.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 1
    assert rows[0]["snippet"].startswith("'=")


def test_comments_are_stripped_preserving_line_numbers(tmp_path: Path) -> None:
    site = tmp_path / "commented"
    site.mkdir()
    (site / "index.html").write_text(
        """<!DOCTYPE html>
<!--
  <script src="https://www.googletagmanager.com/gtag/js"></script>
-->
<a href="/privacy">Политика</a>
<script>
// gtag("event", "ignored");
/* mixpanel.track("ignored"); */
gtag("event", "real");
</script>
""",
        encoding="utf-8",
    )
    (site / "app.css").write_text(
        """/* @import url("https://fonts.googleapis.com/css2?family=Inter"); */
body { color: #000; }
""",
        encoding="utf-8",
    )
    report = auditor.audit_target(site)
    rkn001 = [f for f in report["findings"] if f["rule_id"] == "RKN001"]
    assert len(rkn001) == 1
    assert rkn001[0]["line"] == 9
    assert not any(f["rule_id"] == "RKN002" for f in report["findings"])


def test_rkn001_no_false_positives_and_new_trackers(tmp_path: Path) -> None:
    site = tmp_path / "trackers"
    site.mkdir()
    (site / "safe.css").write_text(
        """--wave-amplitude: 12px;
.nav-link { content: "/catalog/intercom"; }
""",
        encoding="utf-8",
    )
    (site / "real.js").write_text(
        "\n".join(
            [
                'const p = "/privacy";',
                'const a = "https://www.clarity.ms/tag/abc";',
                'const b = "https://maps.googleapis.com/maps/api/js";',
                'const c = "https://www.google.com/maps/embed?pb=123";',
                'ttq.track("Lead");',
                'hj("stateChange", "/");',
                'const d = "https://cdn.amplitude.com/libs/amplitude.js";',
                'const e = "https://cdn.mxpnl.com/libs/mixpanel.js";',
                'Intercom("boot", { app_id: "x" });',
            ]
        ),
        encoding="utf-8",
    )
    report = auditor.audit_target(site)
    rkn001 = [f for f in report["findings"] if f["rule_id"] == "RKN001"]
    assert all(f["file"] == "real.js" for f in rkn001)
    assert [f["line"] for f in rkn001] == [2, 3, 4, 5, 6, 7, 8, 9]


def test_rkn006_jsx_arrow_function_inside_input(tmp_path: Path) -> None:
    jsx_file = tmp_path / "ArrowConsent.jsx"
    jsx_file.write_text(
        """export function ArrowConsent() {
  return (
    <form>
      <input type="email" name="email" />
      <label>
        <input
          type="checkbox"
          onChange={(e) => setAgree(e.target.checked)}
          defaultChecked={true}
        />
        Согласие на обработку персональных данных и <a href="/privacy">Политика</a>
      </label>
    </form>
  );
}
""",
        encoding="utf-8",
    )
    report = auditor.audit_target(jsx_file)
    rkn006 = [f for f in report["findings"] if f["rule_id"] == "RKN006"]
    assert len(rkn006) == 1
    assert rkn006[0]["line"] == 6


def test_rkn005_react_vue_checkbox_component_and_grammar(tmp_path: Path) -> None:
    jsx_file = tmp_path / "UiForm.jsx"
    jsx_file.write_text(
        """export function UiForm() {
  return (
    <>
      <form>
        <input type="email" name="email" />
        <Checkbox name="agree">Согласие на обработку ПДн и <a href="/privacy">Политика</a></Checkbox>
      </form>
      <form>
        <input type="tel" name="phone" />
        <button type="submit">Send</button>
      </form>
    </>
  );
}
""",
        encoding="utf-8",
    )
    report = auditor.audit_target(jsx_file)
    rkn005 = [f for f in report["findings"] if f["rule_id"] == "RKN005"]
    assert len(rkn005) == 1
    assert "В форме отсутствует: чекбокс согласия на обработку ПДн и ссылка на политику обработки ПДн." in rkn005[0]["recommendation"]


def test_rkn008_ignores_http_security_policy_headers(tmp_path: Path) -> None:
    html_file = tmp_path / "headers.html"
    html_file.write_text(
        """<!DOCTYPE html>
<html>
<head>
  <meta http-equiv="Content-Security-Policy" content="default-src 'self'">
  <meta name="referrer-policy" content="no-referrer">
  <meta name="cross-origin-opener-policy" content="same-origin">
  <meta name="cross-origin-resource-policy" content="same-origin">
</head>
<body><p>Hello</p></body>
</html>
""",
        encoding="utf-8",
    )
    report = auditor.audit_target(html_file)
    rkn008 = [f for f in report["findings"] if f["rule_id"] == "RKN008"]
    assert len(rkn008) == 1


def test_zero_em_dashes_in_all_created_files() -> None:
    roots = [PRODUCT_DIR]
    if PUBLISHING_DIR.exists():
        roots.append(PUBLISHING_DIR)

    offenders: list[str] = []
    for root in roots:
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            if "__pycache__" in path.parts or ".pytest_cache" in path.parts:
                continue
            if path.suffix.lower() in {".pyc", ".pyo"}:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            if "\u2014" in text:
                offenders.append(str(path))
    assert offenders == [], f"Found forbidden em-dash (U+2014) in: {offenders}"


def test_cli_help_exit_0_and_bad_args_exit_1(tmp_path: Path) -> None:
    assert _run_cli(["--help"]).returncode == 0
    assert _run_cli(["--unknown-flag"]).returncode == 1
    assert _run_cli([]).returncode == 1
    assert auditor.main(["--target"]) == 1


def test_csv_keeps_valid_phones_and_negative_numbers() -> None:
    assert auditor.sanitize_csv_cell("+79001234567") == "+79001234567"
    assert auditor.sanitize_csv_cell("-42") == "-42"
    assert auditor.sanitize_csv_cell("-12.5") == "-12.5"
    assert auditor.sanitize_csv_cell("-12,5") == "-12,5"
    assert auditor.sanitize_csv_cell("+7 (900) 123-45-67") == "'+7 (900) 123-45-67"
    assert auditor.sanitize_csv_cell("-2+3") == "'-2+3"
    assert auditor.sanitize_csv_cell("=1+1") == "'=1+1"


def test_rkn001_widget_hosts_and_jsx_comments(tmp_path: Path) -> None:
    jsx_file = tmp_path / "Widgets.jsx"
    jsx_file.write_text(
        "\n".join(
            [
                'const policy = "/privacy";',
                '// <script src="https://widget.intercom.io/widget/abc"></script>',
                '/* ttq.track("ignored"); */',
                'const w = "https://widget.intercom.io/widget/abc";',
                'const h = "https://static.hotjar.com/c/hotjar-1.js";',
                'const style = { "--wave-amplitude": "4px" };',
                'const link = "/catalog/intercom";',
            ]
        ),
        encoding="utf-8",
    )
    report = auditor.audit_target(jsx_file)
    rkn001 = [f for f in report["findings"] if f["rule_id"] == "RKN001"]
    assert [f["line"] for f in rkn001] == [4, 5]


def test_rkn008_security_policy_alone_is_not_privacy_policy(tmp_path: Path) -> None:
    html_file = tmp_path / "csp.html"
    html_file.write_text(
        '<meta name="security-policy" content="x">\n'
        '<meta name="referrer-policy" content="no-referrer">\n'
        '<meta name="cross-origin-opener-policy" content="same-origin">\n'
        '<meta name="cross-origin-resource-policy" content="same-origin">\n'
        '<iframe referrerpolicy="no-referrer" src="/local"></iframe>\n',
        encoding="utf-8",
    )
    report = auditor.audit_target(html_file)
    assert report["project_checks"]["has_privacy_policy"] is False
    assert report["summary"]["by_rule"].get("RKN008") == 1


def test_sample_output_hygiene() -> None:
    if not (Path(__file__).resolve().parents[1] / "examples" / "sample_output").is_dir():
        pytest.skip("examples/sample_output omitted in public export")
    sample_out = PRODUCT_DIR / "examples" / "sample_output"
    forbidden = (
        "keng" + "147",
        "ru-office" + "-extensions",
        "03-step" + "-recorder",
        "b24-growth" + "-suite",
        "skills" + "-pilot",
        "C:" + "\\Users",
        "C:" + "\\\\Users",
        "\u2014",
    )
    files = [p for p in sample_out.iterdir() if p.is_file()]
    assert files
    for path in files:
        text = path.read_text(encoding="utf-8-sig")
        for token in forbidden:
            assert token not in text, f"{token!r} found in {path.name}"
    data = json.loads((sample_out / "rkn_152fz_audit.json").read_text(encoding="utf-8"))
    assert not Path(data["target"]).is_absolute()
    script_text = SCRIPT_PATH.read_text(encoding="utf-8")
    for token in forbidden[:5]:
        assert token not in script_text


def test_rkn005_name_and_full_name_attributes_trigger(tmp_path: Path) -> None:
    html_file = tmp_path / "name_forms.html"
    html_file.write_text(
        """<form action="/a">
  <input type="text" name="name">
  <button type="submit">Go</button>
</form>
<form action="/b">
  <input type="text" name="full_name">
  <button type="submit">Go</button>
</form>
<form action="/c">
  <input type="text" name="filename">
  <button type="submit">Upload</button>
</form>
<a href="/privacy">Политика</a>
""",
        encoding="utf-8",
    )
    report = auditor.audit_target(html_file)
    rkn005 = [f for f in report["findings"] if f["rule_id"] == "RKN005"]
    assert len(rkn005) == 2
    assert [f["line"] for f in rkn005] == [1, 5]


def test_scss_protocol_relative_url_not_stripped(tmp_path: Path) -> None:
    scss_file = tmp_path / "theme.scss"
    scss_file.write_text(
        """// @import url(//fonts.googleapis.com/css2?family=Ignored);
@import url(//fonts.googleapis.com/css2?family=Inter);
// privacy policy: /privacy
body { font-family: Inter; }
""",
        encoding="utf-8",
    )
    report = auditor.audit_target(scss_file)
    rkn002 = [f for f in report["findings"] if f["rule_id"] == "RKN002"]
    assert len(rkn002) == 1
    assert rkn002[0]["line"] == 2


def test_jsx_apostrophe_prose_does_not_desync_comment_stripping(tmp_path: Path) -> None:
    jsx_file = tmp_path / "Prose.jsx"
    jsx_file.write_text(
        """export function Prose() {
  const policy = '/privacy';
  return (
    <div>
      <p>Don't worry</p> {/* gtag("event", "ignored") */} <p>It's safe</p>
      <p>We don't track // mixpanel.track("ignored")</p>
      <button onClick={() => gtag('event', 'real')}>Click</button>
    </div>
  );
}
""",
        encoding="utf-8",
    )
    report = auditor.audit_target(jsx_file)
    rkn001 = [f for f in report["findings"] if f["rule_id"] == "RKN001"]
    assert len(rkn001) == 1
    assert rkn001[0]["line"] == 7
