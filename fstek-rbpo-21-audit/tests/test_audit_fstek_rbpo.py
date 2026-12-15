"""Pytest suite for fstek-rbpo-21-audit (GOST R 56939-2024 RBPO & FSTEC Order No. 21)."""
from __future__ import annotations

import csv
import importlib.util
import json
import sys
from pathlib import Path

import pytest

PRODUCT_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = PRODUCT_DIR.parents[1]
SCRIPT_PATH = PRODUCT_DIR / "scripts" / "audit_fstek_rbpo.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("audit_fstek_rbpo", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


AUDIT = _load_module()


def _create_compliant_repo(root: Path) -> None:
    wf = root / ".gitverse" / "workflows" / "ci.yml"
    wf.parent.mkdir(parents=True, exist_ok=True)
    wf.write_text(
        "name: Security CI\non: [push]\njobs:\n  sec:\n    runs-on: ubuntu-latest\n    steps:\n      - run: bandit -r src\n      - run: trivy fs .\n",
        encoding="utf-8",
    )
    (root / "package.json").write_text('{"name": "ok-app", "version": "1.0.0"}\n', encoding="utf-8")
    (root / "package-lock.json").write_text('{"lockfileVersion": 3}\n', encoding="utf-8")
    (root / "SECURITY.md").write_text("# Security Policy\nReport to security@example.ru\n", encoding="utf-8")
    tests_dir = root / "tests"
    tests_dir.mkdir(parents=True, exist_ok=True)
    (tests_dir / "test_health.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    src_dir = root / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    (src_dir / "service.py").write_text(
        "import logging\nimport os\nimport yaml\n\n"
        "logger = logging.getLogger('audit')\n"
        "JWT_SECRET = os.getenv('JWT_SECRET', '')\n\n"
        "def load_cfg(raw: str):\n"
        "    logger.info('config loaded')\n"
        "    return yaml.load(raw, Loader=yaml.SafeLoader)\n",
        encoding="utf-8",
    )


def _rule_ids(report: dict) -> set[str]:
    return {f["rule_id"] for f in report["findings"]}


def test_rbpo001_missing_ci_workflow(tmp_path: Path) -> None:
    _create_compliant_repo(tmp_path)
    (tmp_path / ".gitverse" / "workflows" / "ci.yml").unlink()

    report = AUDIT.audit_target(tmp_path, uz_level=3)
    rbpo001 = [f for f in report["findings"] if f["rule_id"] == "RBPO001"]
    assert len(rbpo001) == 1
    assert rbpo001[0]["severity"] == "critical"
    assert report["summary"]["ci_workflows_found"] == 0


def test_rbpo001_ci_without_sast_or_sca(tmp_path: Path) -> None:
    _create_compliant_repo(tmp_path)
    (tmp_path / ".gitverse" / "workflows" / "ci.yml").write_text(
        "name: Build\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo build\n",
        encoding="utf-8",
    )

    report = AUDIT.audit_target(tmp_path, uz_level=3)
    rbpo001 = [f for f in report["findings"] if f["rule_id"] == "RBPO001"]
    assert len(rbpo001) == 1
    assert rbpo001[0]["severity"] == "critical"
    assert rbpo001[0]["file"] == ".gitverse/workflows/ci.yml"


def test_rbpo002_missing_lockfiles_for_manifests(tmp_path: Path) -> None:
    _create_compliant_repo(tmp_path)
    (tmp_path / "package-lock.json").unlink()
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["fastapi>=0.111"]\n',
        encoding="utf-8",
    )
    (tmp_path / "Cargo.toml").write_text('[package]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")

    report = AUDIT.audit_target(tmp_path, uz_level=3)
    rbpo002 = [f for f in report["findings"] if f["rule_id"] == "RBPO002"]
    flagged_files = {f["file"] for f in rbpo002}
    assert flagged_files == {"package.json", "pyproject.toml", "Cargo.toml"}
    assert all(f["severity"] == "critical" for f in rbpo002)


def test_rbpo003_crypto_tls_secrets_and_debug(tmp_path: Path) -> None:
    _create_compliant_repo(tmp_path)
    (tmp_path / "src" / "auth.py").write_text(
        "import hashlib\nimport logging\n\n"
        "logger = logging.getLogger('auth')\n"
        "DEBUG = True\n"
        "JWT_SECRET = 'hardcoded-jwt-secret-12345'\n\n"
        "def hash_password(password: str) -> str:\n"
        "    return hashlib.sha1(password.encode()).hexdigest()\n\n"
        "def call_api(client):\n"
        "    return client.get('https://api.example.ru', verify=False)\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "client.go").write_text(
        "package main\n"
        "var cfg = tlsConfig{InsecureSkipVerify: true}\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "node_cfg.js").write_text(
        "process.env.NODE_TLS_REJECT_UNAUTHORIZED=0;\n"
        "const APP_DEBUG=true;\n",
        encoding="utf-8",
    )

    report = AUDIT.audit_target(tmp_path, uz_level=3)
    rbpo003 = [f for f in report["findings"] if f["rule_id"] == "RBPO003"]
    assert len(rbpo003) >= 6
    assert all(f["severity"] == "critical" for f in rbpo003)


def test_rbpo004_dangerous_sinks_and_safe_yaml_excluded(tmp_path: Path) -> None:
    _create_compliant_repo(tmp_path)
    (tmp_path / "src" / "sinks.py").write_text(
        "import logging\nimport pickle\nimport subprocess\nimport yaml\n\n"
        "logger = logging.getLogger('sinks')\n\n"
        "def bad(x, blob, raw, uid):\n"
        "    eval(x)\n"
        "    exec(x)\n"
        "    pickle.loads(blob)\n"
        "    yaml.load(raw)\n"
        "    yaml.load(raw, Loader=yaml.SafeLoader)\n"
        "    subprocess.run(f'ls {x}', shell=True)\n"
        "    q = f\"SELECT * FROM users WHERE id = '{uid}'\"\n"
        "    return q\n",
        encoding="utf-8",
    )

    report = AUDIT.audit_target(tmp_path, uz_level=3)
    rbpo004 = [f for f in report["findings"] if f["rule_id"] == "RBPO004"]
    assert len(rbpo004) == 6
    assert all(f["severity"] == "high" for f in rbpo004)
    # SafeLoader line (line 13) must not be flagged
    assert 13 not in {f["line"] for f in rbpo004}


def test_rbpo005_sensitive_logging_leak(tmp_path: Path) -> None:
    _create_compliant_repo(tmp_path)
    (tmp_path / "src" / "login.py").write_text(
        "import logging\n\n"
        "logger = logging.getLogger('login')\n\n"
        "def login(user, password, token):\n"
        "    logger.info('login user=%s password=%s token=%s', user, password, token)\n",
        encoding="utf-8",
    )

    report = AUDIT.audit_target(tmp_path, uz_level=3)
    rbpo005 = [f for f in report["findings"] if f["rule_id"] == "RBPO005"]
    assert len(rbpo005) == 1
    assert rbpo005[0]["severity"] == "high"
    assert rbpo005[0]["file"] == "src/login.py"


def test_rbpo005_missing_logging_across_backend(tmp_path: Path) -> None:
    _create_compliant_repo(tmp_path)
    (tmp_path / "src" / "service.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n",
        encoding="utf-8",
    )

    report = AUDIT.audit_target(tmp_path, uz_level=3)
    rbpo005 = [f for f in report["findings"] if f["rule_id"] == "RBPO005"]
    assert len(rbpo005) == 1
    assert rbpo005[0]["severity"] == "high"
    assert report["summary"]["logging_detected"] is False


def test_rbpo006_uz_level_1_and_2_escalate_severity_to_high(tmp_path: Path) -> None:
    _create_compliant_repo(tmp_path)
    (tmp_path / "SECURITY.md").unlink()
    (tmp_path / "tests" / "test_health.py").unlink()
    (tmp_path / "tests").rmdir()

    report_uz3 = AUDIT.audit_target(tmp_path, uz_level=3)
    rbpo006_uz3 = [f for f in report_uz3["findings"] if f["rule_id"] == "RBPO006"]
    assert len(rbpo006_uz3) == 2
    assert all(f["severity"] == "medium" for f in rbpo006_uz3)

    report_uz1 = AUDIT.audit_target(tmp_path, uz_level=1)
    rbpo006_uz1 = [f for f in report_uz1["findings"] if f["rule_id"] == "RBPO006"]
    assert len(rbpo006_uz1) == 2
    assert all(f["severity"] == "high" for f in rbpo006_uz1)

    report_uz2 = AUDIT.audit_target(tmp_path, uz_level=2)
    rbpo006_uz2 = [f for f in report_uz2["findings"] if f["rule_id"] == "RBPO006"]
    assert len(rbpo006_uz2) == 2
    assert all(f["severity"] == "high" for f in rbpo006_uz2)


def test_rbpo006_recognizes_go_and_ts_test_files(tmp_path: Path) -> None:
    _create_compliant_repo(tmp_path)
    (tmp_path / "tests" / "test_health.py").unlink()
    (tmp_path / "tests").rmdir()
    (tmp_path / "src" / "handler_test.go").write_text("package main\n", encoding="utf-8")

    report = AUDIT.audit_target(tmp_path, uz_level=1)
    assert "RBPO006" not in _rule_ids(report)
    assert report["summary"]["has_automated_tests"] is True


def test_decimal_rbpo_readiness_pct_round_half_up(tmp_path: Path) -> None:
    _create_compliant_repo(tmp_path)
    # Fail 1 control (RBPO006): 5 / 6 * 100 = 83.333... -> "83.33"
    (tmp_path / "SECURITY.md").unlink()
    report_5_of_6 = AUDIT.audit_target(tmp_path, uz_level=3)
    assert report_5_of_6["summary"]["rbpo_readiness_pct"] == "83.33"

    # Fail 2 controls (RBPO006 + RBPO002): 4 / 6 * 100 = 66.666... -> "66.67"
    (tmp_path / "package-lock.json").unlink()
    report_4_of_6 = AUDIT.audit_target(tmp_path, uz_level=3)
    assert report_4_of_6["summary"]["rbpo_readiness_pct"] == "66.67"


def test_clean_compliant_repo_exit_0_with_strict(tmp_path: Path) -> None:
    repo = tmp_path / "clean_repo"
    out_dir = tmp_path / "out"
    repo.mkdir()
    _create_compliant_repo(repo)

    rc = AUDIT.main(["--target", str(repo), "--uz-level", "1", "--out-dir", str(out_dir), "--strict"])
    assert rc == 0

    data = json.loads((out_dir / "fstek_rbpo_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["verdict"] == "COMPLIANT"
    assert data["summary"]["rbpo_readiness_pct"] == "100.00"
    assert data["summary"]["total_findings"] == 0
    assert (out_dir / "fstek_rbpo_audit.md").is_file()
    assert (out_dir / "fstek_rbpo_audit.csv").is_file()


def test_strict_mode_returns_exit_2_on_high_or_critical(tmp_path: Path) -> None:
    repo = tmp_path / "uz1_repo"
    out_dir = tmp_path / "out"
    repo.mkdir()
    _create_compliant_repo(repo)
    (repo / "SECURITY.md").unlink()

    # At UZ-3, RBPO006 is medium -> --strict returns 0
    rc_uz3 = AUDIT.main(["--target", str(repo), "--uz-level", "3", "--out-dir", str(out_dir), "--strict"])
    assert rc_uz3 == 0

    # At UZ-1, RBPO006 is escalated to high -> --strict returns 2
    rc_uz1 = AUDIT.main(["--target", str(repo), "--uz-level", "1", "--out-dir", str(out_dir), "--strict"])
    assert rc_uz1 == 2


def test_invalid_target_and_uz_level_return_exit_1(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist"
    assert AUDIT.main(["--target", str(missing), "--out-dir", str(tmp_path / "out")]) == 1

    repo = tmp_path / "valid_repo"
    repo.mkdir()
    assert AUDIT.main(["--target", str(repo), "--uz-level", "5", "--out-dir", str(tmp_path / "out")]) == 1
    assert AUDIT.main(["--target", str(repo), "--uz-level", "abc", "--out-dir", str(tmp_path / "out")]) == 1


def test_csv_formula_injection_protection(tmp_path: Path) -> None:
    assert AUDIT.sanitize_csv_cell("=cmd|' /C calc'!A0").startswith("'")
    assert AUDIT.sanitize_csv_cell("+1+1").startswith("'")
    assert AUDIT.sanitize_csv_cell("-2+3").startswith("'")
    assert AUDIT.sanitize_csv_cell("@SUM(A1:A2)").startswith("'")
    assert AUDIT.sanitize_csv_cell("  =HYPERLINK('http://evil')").startswith("'")
    assert AUDIT.sanitize_csv_cell("safe text") == "safe text"

    report = {
        "target": str(tmp_path),
        "uz_level": 3,
        "uz_description": "UZ-3",
        "summary": {
            "verdict": "NON_COMPLIANT",
            "rbpo_readiness_pct": "83.33",
            "controls_passed": 5,
            "controls_total": 6,
            "total_findings": 1,
            "severity_counts": {"critical": 1, "high": 0, "medium": 0, "low": 0},
            "files_scanned": 1,
            "manifests_checked": 0,
            "ci_workflows_found": 0,
        },
        "controls": [],
        "findings": [
            {
                "rule_id": "RBPO003",
                "severity": "critical",
                "standard_ref": "FSTEC 21",
                "file": "=evil.py",
                "line": 1,
                "message": "+msg",
                "evidence": "=HYPERLINK(\"http://x\")",
                "remediation": "@fix",
            }
        ],
    }
    out_paths = AUDIT.write_reports(report, tmp_path / "csv_out")
    with out_paths["csv"].open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 1
    assert rows[0]["file"].startswith("'")
    assert rows[0]["message"].startswith("'")
    assert rows[0]["evidence"].startswith("'")
    assert rows[0]["remediation"].startswith("'")


def test_sample_repo_triggers_all_six_rules() -> None:
    sample_repo = PRODUCT_DIR / "examples" / "sample_repo"
    report = AUDIT.audit_target(sample_repo, uz_level=3)
    assert _rule_ids(report) == {"RBPO001", "RBPO002", "RBPO003", "RBPO004", "RBPO005", "RBPO006"}
    assert report["summary"]["rbpo_readiness_pct"] == "0.00"


def test_publish_gitverse_render_manifests() -> None:
    pub_dir = REPO_ROOT / "publishing"
    sys.path.insert(0, str(pub_dir))
    try:
        import publish_gitverse
    except ImportError:
        pytest.skip("publishing/ not present in standalone public export")

    rendered = publish_gitverse.render_manifests(
        pub_dir / "fstek-rbpo-21-audit",
        "Nvd147",
        skill_slug="fstek-rbpo-21-audit",
    )
    assert set(rendered.keys()) == {"ru", "en"}
    for locale in ("ru", "en"):
        data = rendered[locale]
        assert data["name"] == "fstek-rbpo-21-audit"
        assert data["category"] == "Development"
        assert data["author"] == "Nvd147"
        assert data["skill_link"] == "Nvd147/agent-skills/fstek-rbpo-21-audit"
        assert "<YOUR_GITVERSE_USERNAME>" not in json.dumps(data, ensure_ascii=False)


def test_relative_target_and_deterministic_as_of(tmp_path: Path) -> None:
    repo = tmp_path / "det_repo"
    out_dir = tmp_path / "out"
    repo.mkdir()
    _create_compliant_repo(repo)
    rc = AUDIT.main(["--target", str(repo), "--as-of", "2026-12-11", "--out-dir", str(out_dir)])
    assert rc == 0
    data = json.loads((out_dir / "fstek_rbpo_audit.json").read_text(encoding="utf-8"))
    assert data["generated_at"] == "2026-12-11T00:00:00Z"
    assert not Path(data["target"]).is_absolute()
    assert ":" not in data["target"]


def test_rbpo001_rejects_style_formatters_only_ci(tmp_path: Path) -> None:
    _create_compliant_repo(tmp_path)
    (tmp_path / ".gitverse" / "workflows" / "ci.yml").write_text(
        "name: Lint\non: [push]\njobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - run: flake8 src\n      - run: ruff format --check .\n",
        encoding="utf-8",
    )
    report = AUDIT.audit_target(tmp_path, uz_level=3)
    assert any(f["rule_id"] == "RBPO001" for f in report["findings"])


def test_rbpo002_python_locks_tool_only_pyproject_and_go_sum(tmp_path: Path) -> None:
    _create_compliant_repo(tmp_path)
    # Tool-only pyproject.toml without dependency sections must be skipped
    (tmp_path / "pyproject.toml").write_text('[tool.ruff]\nline-length = 100\n', encoding="utf-8")
    assert "RBPO002" not in _rule_ids(AUDIT.audit_target(tmp_path))

    # pyproject.toml WITH dependencies + pinned requirements.txt -> PASS
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "app"\ndependencies = ["httpx>=0.27"]\n', encoding="utf-8"
    )
    (tmp_path / "requirements.txt").write_text("httpx==0.27.0\n", encoding="utf-8")
    assert "RBPO002" not in _rule_ids(AUDIT.audit_target(tmp_path))
    (tmp_path / "requirements.txt").unlink()

    # pdm.lock / Pipfile.lock also accepted
    (tmp_path / "pdm.lock").write_text("# pdm lock\n", encoding="utf-8")
    assert "RBPO002" not in _rule_ids(AUDIT.audit_target(tmp_path))
    (tmp_path / "pdm.lock").unlink()
    (tmp_path / "Pipfile.lock").write_text("{}\n", encoding="utf-8")
    assert "RBPO002" not in _rule_ids(AUDIT.audit_target(tmp_path))

    # go.mod without go.sum -> FAIL; with go.sum -> PASS
    (tmp_path / "go.mod").write_text("module example.ru/app\ngo 1.22\n", encoding="utf-8")
    rep_no_sum = AUDIT.audit_target(tmp_path)
    assert any(f["rule_id"] == "RBPO002" and f["file"] == "go.mod" for f in rep_no_sum["findings"])
    (tmp_path / "go.sum").write_text("example.ru/x v1.0.0 h1:abc=\n", encoding="utf-8")
    assert "RBPO002" not in _rule_ids(AUDIT.audit_target(tmp_path))


def test_rbpo004_ignores_def_eval_exec_and_catches_os_system_builtins_child_process(tmp_path: Path) -> None:
    _create_compliant_repo(tmp_path)
    (tmp_path / "src" / "exec_cases.py").write_text(
        "import builtins\nimport logging\nimport os\n\n"
        "logger = logging.getLogger('x')\n\n"
        "class Engine:\n"
        "    def eval(self, expr):\n"
        "        return expr\n"
        "    def exec(self, cmd):\n"
        "        return cmd\n\n"
        "def bad(x):\n"
        "    os.system(x)\n"
        "    builtins.eval(x)\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "runner.ts").write_text(
        "import child_process from 'child_process';\n"
        "export function run(cmd: string) { child_process.exec(cmd); }\n",
        encoding="utf-8",
    )
    report = AUDIT.audit_target(tmp_path, uz_level=3)
    rbpo004 = [f for f in report["findings"] if f["rule_id"] == "RBPO004"]
    assert len(rbpo004) == 3
    lines_py = {f["line"] for f in rbpo004 if f["file"] == "src/exec_cases.py"}
    assert lines_py == {14, 15}


def test_rbpo005_static_audit_msg_allowed_and_structlog_and_frontend_only(tmp_path: Path) -> None:
    _create_compliant_repo(tmp_path)
    (tmp_path / "src" / "service.py").write_text(
        "import structlog\n"
        "log = structlog.get_logger()\n\n"
        "def check_auth(uid, password):\n"
        "    log.warning('Failed password check for user=%s', uid)\n"
        "    return bool(password)\n",
        encoding="utf-8",
    )
    report = AUDIT.audit_target(tmp_path, uz_level=3)
    assert "RBPO005" not in _rule_ids(report)
    assert report["summary"]["logging_detected"] is True

    # Pure frontend-only repo (.tsx) must skip missing-backend-logging RBPO005
    fe_repo = tmp_path / "fe_only"
    fe_repo.mkdir()
    _create_compliant_repo(fe_repo)
    (fe_repo / "src" / "service.py").unlink()
    (fe_repo / "src" / "App.tsx").write_text(
        "export function App() { return <div>Hello</div>; }\n", encoding="utf-8"
    )
    fe_report = AUDIT.audit_target(fe_repo, uz_level=3)
    assert "RBPO005" not in _rule_ids(fe_report)


def test_source_extensions_and_python_docstrings_skipped(tmp_path: Path) -> None:
    _create_compliant_repo(tmp_path)
    (tmp_path / "src" / "documented.py").write_text(
        '"""Module docstring mentioning eval(x) and DEBUG = True as examples."""\n'
        "import logging\n"
        "logger = logging.getLogger('doc')\n\n"
        "def safe():\n"
        '    """Do not call eval(x) or os.system(y) in production."""\n'
        "    logger.info('ok')\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "ui.tsx").write_text("export const x = 1;\n", encoding="utf-8")
    (tmp_path / "src" / "core.rs").write_text("fn main() {}\n", encoding="utf-8")
    report = AUDIT.audit_target(tmp_path, uz_level=3)
    assert report["findings"] == []
    assert report["summary"]["files_scanned"] >= 4


def test_r2_null_bytes_utf16_bom_and_templated_python_docstring_fallback(tmp_path: Path) -> None:
    _create_compliant_repo(tmp_path)
    # Null bytes inside a .py file must never crash ast.parse / CLI
    (tmp_path / "src" / "null_bytes.py").write_bytes(
        b'"""Docstring with eval(x) ignored"""\x00\nimport logging\nlogger = logging.getLogger("x")\nlogger.info("ok")\n'
    )
    # UTF-16 BOM .py file
    (tmp_path / "src" / "utf16_mod.py").write_bytes(
        'import logging\nlogger = logging.getLogger("u16")\nlogger.info("ok")\n'.encode("utf-16")
    )
    # Templated / Python2 snippet where ast.parse raises SyntaxError -> docstring regex fallback
    (tmp_path / "src" / "py2_tpl.py").write_text(
        '"""\nExample doc mentioning eval(x) and DEBUG = True\n"""\n'
        "print 'hello {{ name }}'\n",
        encoding="utf-8",
    )
    report = AUDIT.audit_target(tmp_path, uz_level=3)
    assert report["findings"] == []


def test_r2_secret_snake_camel_boundaries_and_exclusions(tmp_path: Path) -> None:
    _create_compliant_repo(tmp_path)
    (tmp_path / "src" / "secrets.py").write_text(
        "import logging\nimport os\n"
        "logger = logging.getLogger('sec')\n"
        'user_password = "RealProdSecret99!"\n'
        'accessToken = "eyJhbGciOiJIUzI1NiJ9.payload.sig"\n'
        'db_passwd = "changeme"\n'
        'client_secret = os.getenv("CLIENT_SECRET", "fallback-ok")\n'
        'logger.info("auth failed", user_password)\n'
        'logger.info(f"tok={accessToken}")\n',
        encoding="utf-8",
    )
    report = AUDIT.audit_target(tmp_path, uz_level=3)
    rbpo003_lines = {f["line"] for f in report["findings"] if f["rule_id"] == "RBPO003"}
    rbpo005_lines = {f["line"] for f in report["findings"] if f["rule_id"] == "RBPO005"}
    # Lines 4 and 5 are real secrets; lines 6 (changeme) and 7 (os.getenv) are excluded
    assert rbpo003_lines == {4, 5}
    # Lines 8 and 9 are sensitive log leaks (snake_case & camelCase)
    assert rbpo005_lines == {8, 9}


def test_r2_rbpo001_yaml_comments_and_ruff_security_variants(tmp_path: Path) -> None:
    _create_compliant_repo(tmp_path)
    wf = tmp_path / ".gitverse" / "workflows" / "ci.yml"
    # Commented-out bandit must NOT satisfy RBPO001
    wf.write_text(
        "name: CI\non: [push]\njobs:\n  build:\n    steps:\n      # - run: bandit -r src\n      - run: echo ok\n",
        encoding="utf-8",
    )
    assert "RBPO001" in _rule_ids(AUDIT.audit_target(tmp_path))

    # ruff check --extend-select S101 -> PASS
    wf.write_text("steps:\n  - run: ruff check --extend-select S101 src\n", encoding="utf-8")
    assert "RBPO001" not in _rule_ids(AUDIT.audit_target(tmp_path))

    # ruff check --select ALL -> PASS
    wf.write_text("steps:\n  - run: ruff check --select ALL .\n", encoding="utf-8")
    assert "RBPO001" not in _rule_ids(AUDIT.audit_target(tmp_path))

    # Bare ruff check + select = ["S"] in pyproject.toml -> PASS
    wf.write_text("steps:\n  - run: ruff check .\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text(
        '[tool.ruff.lint]\nselect = ["E", "F", "S"]\n',
        encoding="utf-8",
    )
    assert "RBPO001" not in _rule_ids(AUDIT.audit_target(tmp_path))


def test_r2_rbpo002_empty_pyproject_deps_and_requirements_env_marker(tmp_path: Path) -> None:
    _create_compliant_repo(tmp_path)
    # Explicitly empty dependencies = [] must NOT trigger RBPO002
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "empty-deps"\ndependencies = []\n',
        encoding="utf-8",
    )
    assert "RBPO002" not in _rule_ids(AUDIT.audit_target(tmp_path))

    # Unpinned requirements.txt with == only in env marker after ';' MUST trigger RBPO002
    (tmp_path / "requirements.txt").write_text(
        "requests>=2.31; python_version == '3.11'\n",
        encoding="utf-8",
    )
    rep_unpinned = AUDIT.audit_target(tmp_path)
    assert any(f["rule_id"] == "RBPO002" and f["file"] == "requirements.txt" for f in rep_unpinned["findings"])

    # Standalone pinned requirements.txt (no pyproject.toml) -> PASS
    (tmp_path / "pyproject.toml").unlink()
    (tmp_path / "requirements.txt").write_text(
        "requests==2.32.3; python_version >= '3.10'\n",
        encoding="utf-8",
    )
    assert "RBPO002" not in _rule_ids(AUDIT.audit_target(tmp_path))


def test_r2_rbpo004_go_rust_java_decls_single_line_body_and_trailing_comments(tmp_path: Path) -> None:
    _create_compliant_repo(tmp_path)
    (tmp_path / "src" / "handlers.go").write_text(
        "package main\nfunc (s *Svc) exec(cmd string) error { return nil }\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "engine.rs").write_text(
        "pub async fn eval(expr: &str) -> bool { true }\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "Runner.java").write_text(
        "public class Runner { public void exec(String cmd) {} }\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "inline.py").write_text(
        "import logging\nimport os\nimport yaml\n"
        "logger = logging.getLogger('inl')\n"
        "def run(cmd): os.system(cmd)\n"
        "def bad_yaml(raw):\n"
        "    return yaml.load(raw)  # TODO: switch to SafeLoader\n",
        encoding="utf-8",
    )
    report = AUDIT.audit_target(tmp_path, uz_level=3)
    rbpo004 = [f for f in report["findings"] if f["rule_id"] == "RBPO004"]
    assert {(f["file"], f["line"]) for f in rbpo004} == {("src/inline.py", 5), ("src/inline.py", 7)}


def test_r2_cli_help_and_invalid_flag() -> None:
    with pytest.raises(SystemExit) as exc_help:
        AUDIT.main(["--help"])
    assert exc_help.value.code == 0

    with pytest.raises(SystemExit) as exc_bad:
        AUDIT.main(["--nonexistent-bad-flag"])
    assert exc_bad.value.code == 1
