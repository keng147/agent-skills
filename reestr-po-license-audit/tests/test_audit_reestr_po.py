"""Tests for reestr-po-license-audit static license, dependency, and CycloneDX 1.5 SBOM auditor."""
from __future__ import annotations

import csv
import importlib.util
import json
import sys
from pathlib import Path

import pytest

PRODUCT_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = PRODUCT_DIR.parents[1]
SCRIPT_PATH = PRODUCT_DIR / "scripts" / "audit_reestr_po.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("audit_reestr_po", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


AUDIT = _load_module()


def _rules(findings: list[dict]) -> set[str]:
    return {f["rule_id"] for f in findings}


def test_rpo001_strong_copyleft_and_source_available_in_package_lock(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text("MIT License\nCopyright (c) 2026 Test\n", encoding="utf-8")
    lock_data = {
        "name": "demo-app",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "demo-app", "license": "MIT"},
            "node_modules/agpl-pkg": {"version": "1.0.0", "license": "AGPL-3.0-only"},
            "node_modules/gpl-pkg": {"version": "2.0.0", "license": "GPL-3.0-or-later"},
            "node_modules/sspl-pkg": {"version": "1.1.0", "license": "SSPL-1.0"},
            "node_modules/busl-pkg": {"version": "1.2.0", "license": "BUSL-1.1"},
            "node_modules/cc-pkg": {"version": "1.3.0", "license": "Apache-2.0 WITH Commons Clause"},
            "node_modules/eupl-pkg": {"version": "1.4.0", "license": "EUPL-1.2"},
            "node_modules/dual-ok": {"version": "1.5.0", "license": "(MIT OR GPL-2.0-only)"},
        },
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(lock_data), encoding="utf-8")

    report = AUDIT.audit_target(tmp_path)
    rpo001 = [f for f in report["findings"] if f["rule_id"] == "RPO001"]
    flagged_pkgs = {f["package"] for f in rpo001}
    assert flagged_pkgs == {"agpl-pkg", "gpl-pkg", "sspl-pkg", "busl-pkg", "cc-pkg", "eupl-pkg"}
    assert "dual-ok" not in flagged_pkgs
    assert all(f["severity"] == "critical" for f in rpo001)
    assert report["summary"]["verdict"] == "BLOCKED"


def test_rpo002_foreign_proprietary_sdks_critical_and_aws_high(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text("Proprietary\nAll Rights Reserved\n", encoding="utf-8")
    reqs = "\n".join(
        [
            "oracledb==2.1.0",
            "cx_Oracle==8.3.0",
            "firebase-admin==6.5.0",
            "auth0-python==4.7.0",
            "okta==2.9.6",
            "datadog==0.49.1",
            "newrelic==9.10.0",
            "stripe==9.5.0",
            "twilio==9.1.0",
            "sendgrid==6.11.0",
            "boto3==1.34.100",
        ]
    )
    (tmp_path / "requirements.txt").write_text(reqs + "\n", encoding="utf-8")
    lock_data = {
        "name": "cloud-app",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "cloud-app", "license": "UNLICENSED"},
            "node_modules/@aws-sdk/client-s3": {"version": "3.580.0", "license": "Apache-2.0"},
        },
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(lock_data), encoding="utf-8")

    report = AUDIT.audit_target(tmp_path)
    rpo002 = [f for f in report["findings"] if f["rule_id"] == "RPO002"]
    crit_pkgs = {f["package"] for f in rpo002 if f["severity"] == "critical"}
    high_pkgs = {f["package"] for f in rpo002 if f["severity"] == "high"}

    assert crit_pkgs == {
        "oracledb",
        "cx_Oracle",
        "firebase-admin",
        "auth0-python",
        "okta",
        "datadog",
        "newrelic",
        "stripe",
        "twilio",
        "sendgrid",
    }
    assert high_pkgs == {"boto3", "@aws-sdk/client-s3"}


def test_rpo003_weak_copyleft_flagged_as_high(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text("Apache License\nVersion 2.0\n", encoding="utf-8")
    lock_data = {
        "name": "weak-app",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "weak-app", "license": "Apache-2.0"},
            "node_modules/lgpl-lib": {"version": "1.0.0", "license": "LGPL-2.1-only"},
            "node_modules/mpl-lib": {"version": "2.0.0", "license": "MPL-2.0"},
            "node_modules/epl-lib": {"version": "3.0.0", "license": "EPL-2.0"},
            "node_modules/cddl-lib": {"version": "4.0.0", "license": "CDDL-1.1"},
        },
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(lock_data), encoding="utf-8")

    report = AUDIT.audit_target(tmp_path)
    rpo003 = [f for f in report["findings"] if f["rule_id"] == "RPO003"]
    assert {f["package"] for f in rpo003} == {"lgpl-lib", "mpl-lib", "epl-lib", "cddl-lib"}
    assert all(f["severity"] == "high" for f in rpo003)
    assert "RPO001" not in _rules(report["findings"])


def test_rpo004_unknown_license_and_direct_vcs_urls(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    lock_data = {
        "name": "vcs-app",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "vcs-app", "license": "MIT"},
            "node_modules/no-lic": {"version": "1.0.0"},
            "node_modules/unk-lic": {"version": "1.0.1", "license": "UNKNOWN"},
        },
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(lock_data), encoding="utf-8")
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "vcs-app",
                "license": "MIT",
                "dependencies": {"gh-lib": "github:org/repo"},
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text(
        "custom-pkg @ git+https://github.com/org/custom-pkg.git\n",
        encoding="utf-8",
    )

    report = AUDIT.audit_target(tmp_path)
    rpo004 = [f for f in report["findings"] if f["rule_id"] == "RPO004"]
    assert {"no-lic", "unk-lic", "gh-lib", "custom-pkg"}.issubset({f["package"] for f in rpo004})
    assert all(f["severity"] == "high" for f in rpo004)


def test_rpo005_root_license_copyleft_and_missing_license(tmp_path: Path) -> None:
    dir_missing = tmp_path / "no_license_repo"
    dir_missing.mkdir()
    (dir_missing / "requirements.txt").write_text("fastapi==0.111.0\n", encoding="utf-8")
    rep_missing = AUDIT.audit_target(dir_missing)
    assert "RPO005" in _rules(rep_missing["findings"])
    assert rep_missing["root_license"] == "MISSING"

    dir_gpl = tmp_path / "gpl_repo"
    dir_gpl.mkdir()
    (dir_gpl / "LICENSE").write_text("GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3\n", encoding="utf-8")
    (dir_gpl / "requirements.txt").write_text("fastapi==0.111.0\n", encoding="utf-8")
    rep_gpl = AUDIT.audit_target(dir_gpl)
    assert "RPO005" in _rules(rep_gpl["findings"])
    assert rep_gpl["root_license"] == "AGPL"


def test_rpo006_unpinned_requirements_and_floating_versions(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text(
        "fastapi==0.111.0\nrequests>=2.31.0\nflask\n",
        encoding="utf-8",
    )
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "float-app",
                "license": "MIT",
                "dependencies": {"lodash": "latest", "axios": "*"},
            }
        ),
        encoding="utf-8",
    )

    report = AUDIT.audit_target(tmp_path)
    rpo006 = [f for f in report["findings"] if f["rule_id"] == "RPO006"]
    assert {f["package"] for f in rpo006} == {"requests", "flask", "lodash", "axios"}
    assert all(f["severity"] == "medium" for f in rpo006)


def test_go_mod_parsing(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text("Apache License\nVersion 2.0\n", encoding="utf-8")
    (tmp_path / "go.mod").write_text(
        "module gitverse.ru/demo/service\n\n"
        "go 1.22\n\n"
        "require (\n"
        "\tgithub.com/gin-gonic/gin v1.10.0\n"
        "\tgithub.com/stripe/stripe-go/v78 v78.8.0\n"
        "\tgithub.com/aws/aws-sdk-go-v2 v1.27.0\n"
        ")\n",
        encoding="utf-8",
    )
    report = AUDIT.audit_target(tmp_path)
    assert report["summary"]["total_components"] == 3
    rpo002 = [f for f in report["findings"] if f["rule_id"] == "RPO002"]
    assert {f["package"] for f in rpo002} == {"github.com/stripe/stripe-go/v78", "github.com/aws/aws-sdk-go-v2"}


def test_pom_xml_parsing(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    (tmp_path / "pom.xml").write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>ru.example</groupId>
  <artifactId>billing-core</artifactId>
  <version>1.0.0</version>
  <licenses>
    <license>
      <name>GPL-3.0-only</name>
    </license>
  </licenses>
  <dependencies>
    <dependency>
      <groupId>com.oracle.database.jdbc</groupId>
      <artifactId>ojdbc11</artifactId>
      <version>23.4.0.24.05</version>
    </dependency>
    <dependency>
      <groupId>org.slf4j</groupId>
      <artifactId>slf4j-api</artifactId>
      <version>LATEST</version>
    </dependency>
  </dependencies>
</project>
""",
        encoding="utf-8",
    )
    report = AUDIT.audit_target(tmp_path)
    rules = _rules(report["findings"])
    assert {"RPO001", "RPO002", "RPO006"}.issubset(rules)


def test_cargo_toml_parsing(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    (tmp_path / "Cargo.toml").write_text(
        '[package]\n'
        'name = "ru-agent"\n'
        'version = "0.1.0"\n'
        'license = "MIT"\n\n'
        '[dependencies]\n'
        'serde = "1.0.203"\n'
        'floating-crate = "*"\n'
        'custom-git = { git = "https://github.com/example/custom-git.git" }\n',
        encoding="utf-8",
    )
    report = AUDIT.audit_target(tmp_path)
    rules = _rules(report["findings"])
    assert "RPO004" in rules
    assert "RPO006" in rules
    assert report["summary"]["total_components"] == 3


def test_sbom_cyclonedx_15_generation_and_validation(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    rc = AUDIT.main(
        [
            "--target",
            str(PRODUCT_DIR / "examples" / "sample_repo"),
            "--out-dir",
            str(out_dir),
            "--sbom",
        ]
    )
    assert rc == 0
    sbom_path = out_dir / "sbom_cyclonedx.json"
    assert sbom_path.exists()
    sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    assert sbom["serialNumber"].startswith("urn:uuid:")
    assert isinstance(sbom["components"], list)
    assert len(sbom["components"]) >= 10
    purls = {c["purl"] for c in sbom["components"]}
    assert "pkg:npm/express@4.19.2" in purls
    assert "pkg:pypi/fastapi@0.111.0" in purls


def test_clean_repo_passes_strict_with_exit_0(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text("MIT License\nCopyright (c) 2026 Clean Corp\n", encoding="utf-8")
    lock_data = {
        "name": "clean-app",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "clean-app", "license": "MIT"},
            "node_modules/express": {"version": "4.19.2", "license": "MIT"},
            "node_modules/pg": {"version": "8.11.5", "license": "MIT"},
        },
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(lock_data), encoding="utf-8")
    (tmp_path / "requirements.txt").write_text(
        "fastapi==0.111.0  # license: MIT\npsycopg==3.1.19  # license: LGPL-3.0-only OR MIT\n",
        encoding="utf-8",
    )

    out_dir = tmp_path / "out"
    rc = AUDIT.main(["--target", str(tmp_path), "--out-dir", str(out_dir), "--strict"])
    assert rc == 0
    report = json.loads((out_dir / "reestr_po_audit.json").read_text(encoding="utf-8"))
    assert report["summary"]["verdict"] == "READY"
    assert report["summary"]["reestr_readiness_score_pct"] == "100.00"
    assert report["summary"]["risk_metrics_pct"]["license_risk_share_pct"] == "0.00"
    assert report["findings"] == []


def test_strict_returns_exit_2_on_critical_or_high(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    rc = AUDIT.main(
        [
            "--target",
            str(PRODUCT_DIR / "examples" / "sample_repo"),
            "--out-dir",
            str(out_dir),
            "--strict",
        ]
    )
    assert rc == 2


def test_invalid_or_empty_target_returns_exit_1(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    rc_missing = AUDIT.main(["--target", str(tmp_path / "does_not_exist"), "--out-dir", str(out_dir)])
    assert rc_missing == 1

    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    (empty_dir / "notes.txt").write_text("hello", encoding="utf-8")
    rc_empty = AUDIT.main(["--target", str(empty_dir), "--out-dir", str(out_dir)])
    assert rc_empty == 1


def test_csv_formula_injection_protection(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    lock_data = {
        "name": "csv-test",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "csv-test", "license": "MIT"},
            "node_modules/=cmd|' /C calc'!A0": {"version": "1.0.0", "license": "AGPL-3.0-only"},
            "node_modules/+2+3": {"version": "1.0.0", "license": "UNKNOWN"},
            "node_modules/@SUM(A1:A2)": {"version": "1.0.0", "license": "GPL-3.0-only"},
        },
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(lock_data), encoding="utf-8")
    out_dir = tmp_path / "out"
    rc = AUDIT.main(["--target", str(tmp_path), "--out-dir", str(out_dir)])
    assert rc == 0

    with (out_dir / "reestr_po_audit.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 3
    for row in rows:
        for val in row.values():
            stripped = val.lstrip(" \t\r\n")
            if stripped:
                assert stripped[0] not in ("=", "+", "-", "@"), f"Unescaped formula cell: {val!r}"


def test_publish_gitverse_render_manifests() -> None:
    sys.path.insert(0, str(REPO_ROOT / "publishing"))
    try:
        import publish_gitverse
    except ImportError:
        pytest.skip("publishing/ not present in standalone public export")

    pub_dir = REPO_ROOT / "publishing" / "reestr-po-license-audit"
    rendered = publish_gitverse.render_manifests(
        pub_dir,
        "Nvd147",
        skill_slug="reestr-po-license-audit",
    )
    assert set(rendered.keys()) == {"ru", "en"}
    for locale in ("ru", "en"):
        data = rendered[locale]
        assert data["name"] == "reestr-po-license-audit"
        assert data["category"] == "Development"
        assert data["author"] == "Nvd147"
        assert "Nvd147/agent-skills/reestr-po-license-audit" == data["skill_link"]
        rendered_file = pub_dir / "rendered" / locale / "reestr-po-license-audit.json"
        assert rendered_file.exists()
        assert json.loads(rendered_file.read_text(encoding="utf-8")) == data


def test_known_copyleft_dictionary_and_unverified_rpo004_never_ready_100(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text(
        "PyQt5==5.15.10\nmysqlclient==2.2.4\nchardet==5.2.0\npsycopg2==2.9.9\nfastapi==0.111.0\n",
        encoding="utf-8",
    )
    report = AUDIT.audit_target(tmp_path)
    rpo001 = {f["package"] for f in report["findings"] if f["rule_id"] == "RPO001"}
    rpo003 = {f["package"] for f in report["findings"] if f["rule_id"] == "RPO003"}
    rpo004 = {f["package"] for f in report["findings"] if f["rule_id"] == "RPO004"}
    assert {"PyQt5", "mysqlclient"}.issubset(rpo001)
    assert {"chardet", "psycopg2"}.issubset(rpo003)
    assert "fastapi" in rpo004

    # Repo with only unverified requirements.txt MUST get NEEDS_VERIFICATION, NEVER READY 100%
    unverified_dir = tmp_path / "unverified"
    unverified_dir.mkdir()
    (unverified_dir / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    (unverified_dir / "requirements.txt").write_text("fastapi==0.111.0\nhttpx==0.27.0\n", encoding="utf-8")
    rep_unv = AUDIT.audit_target(unverified_dir)
    assert rep_unv["summary"]["verdict"] == "NEEDS_VERIFICATION"
    assert rep_unv["summary"]["reestr_readiness_score_pct"] != "100.00"
    assert {f["package"] for f in rep_unv["findings"] if f["rule_id"] == "RPO004"} == {"fastapi", "httpx"}


def test_requirements_backslash_hash_continuations_and_floating_ranges(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text(
        "requests==2.32.3 \\  # license: Apache-2.0\n"
        "    --hash=sha256:70761cfe03c773ceb22aa2f671b4757976145175cdfca038c02654d061d6dcc6 \\\n"
        "    --hash=sha256:a4e0a4e0a4e0a4e0a4e0a4e0a4e0a4e0a4e0a4e0a4e0a4e0a4e0a4e0a4e0a4e0\n",
        encoding="utf-8",
    )
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "ranges-app",
                "license": "MIT",
                "dependencies": {"express": "^4.19.0", "lodash": "~4.17.21"},
            }
        ),
        encoding="utf-8",
    )
    report = AUDIT.audit_target(tmp_path)
    rpo006 = {f["package"] for f in report["findings"] if f["rule_id"] == "RPO006"}
    assert "requests" not in rpo006
    assert {"express", "lodash"}.issubset(rpo006)


def test_manifest_lockfile_deduplication_same_dir(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "dedup-app",
                "license": "MIT",
                "dependencies": {"express": "^4.19.0"},
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "dedup-app",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "dedup-app", "license": "MIT"},
                    "node_modules/express": {"version": "4.19.2", "license": "MIT"},
                },
            }
        ),
        encoding="utf-8",
    )
    report = AUDIT.audit_target(tmp_path)
    assert report["summary"]["total_components"] == 1
    assert report["findings"] == []
    assert report["summary"]["verdict"] == "READY"


def test_spdx_and_strictest_operand_and_npm_unlicensed(tmp_path: Path) -> None:
    assert AUDIT.classify_license("(MIT OR Apache-2.0) AND AGPL-3.0-only") == "strong_copyleft"
    assert AUDIT.classify_license("MIT AND LGPL-2.1-only") == "weak_copyleft"
    assert AUDIT.classify_license("UNLICENSED") == "proprietary"

    (tmp_path / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "spdx-app",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "spdx-app", "license": "MIT"},
                    "node_modules/viral-combo": {
                        "version": "1.0.0",
                        "license": "(MIT OR Apache-2.0) AND AGPL-3.0-only",
                    },
                    "node_modules/prop-dep": {"version": "1.0.0", "license": "UNLICENSED"},
                },
            }
        ),
        encoding="utf-8",
    )
    report = AUDIT.audit_target(tmp_path)
    assert any(f["rule_id"] == "RPO001" and f["package"] == "viral-combo" for f in report["findings"])
    assert any(f["rule_id"] == "RPO004" and f["package"] == "prop-dep" for f in report["findings"])


def test_root_license_full_text_sspl_and_pep621_license_file(tmp_path: Path) -> None:
    padding = "\n".join(f"Line {i}" for i in range(40))
    (tmp_path / "LICENSE").write_text(f"{padding}\nServer Side Public License (SSPL) v1\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "sspl-proj"\nversion = "1.0.0"\nlicense = {file = "LICENSE"}\n',
        encoding="utf-8",
    )
    report = AUDIT.audit_target(tmp_path)
    assert report["root_license"] == "SSPL-1.0"
    assert any(f["rule_id"] == "RPO005" for f in report["findings"])
    assert any(f["rule_id"] == "RPO001" and f["package"] == "sspl-proj" for f in report["findings"])


def test_oracle_regex_tightened_and_mssql_gcp_azure_checks(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "cloud-sdk-app",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "cloud-sdk-app", "license": "MIT"},
                    "node_modules/eth-price-oracle": {"version": "1.0.0", "license": "MIT"},
                    "node_modules/@google-cloud/storage": {"version": "7.0.0", "license": "Apache-2.0"},
                    "node_modules/@azure/identity": {"version": "4.0.0", "license": "MIT"},
                },
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "App.csproj").write_text(
        '<Project><ItemGroup><PackageReference Include="Microsoft.Data.SqlClient" Version="5.2.0" /></ItemGroup></Project>\n',
        encoding="utf-8",
    )
    report = AUDIT.audit_target(tmp_path)
    rpo002_pkgs = {f["package"] for f in report["findings"] if f["rule_id"] == "RPO002"}
    assert "eth-price-oracle" not in rpo002_pkgs
    assert {"@google-cloud/storage", "@azure/identity", "Microsoft.Data.SqlClient"}.issubset(rpo002_pkgs)


def test_sbom_vendor_and_relative_target_path(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    rc = AUDIT.main(
        [
            "--target",
            str(PRODUCT_DIR / "examples" / "sample_repo"),
            "--out-dir",
            str(out_dir),
            "--sbom",
        ]
    )
    assert rc == 0
    report = json.loads((out_dir / "reestr_po_audit.json").read_text(encoding="utf-8"))
    sbom = json.loads((out_dir / "sbom_cyclonedx.json").read_text(encoding="utf-8"))
    assert not Path(report["target"]).is_absolute()
    assert ":" not in report["target"]
    assert sbom["metadata"]["tools"][0]["vendor"] == "reestr-po-license-audit"


def test_r2_other_license_rank_and_noncommercial_and_case_insensitive_spdx(tmp_path: Path) -> None:
    assert AUDIT._LICENSE_CLASS_RANK["other"] == 3
    assert AUDIT.classify_license("LGPL-2.1-only OR Custom-Internal-1.0") == "weak_copyleft"
    assert AUDIT.classify_license("mit or gpl-3.0-only") == "permissive"
    assert AUDIT.classify_license("mit and agpl-3.0-only") == "strong_copyleft"
    assert AUDIT.classify_license("CC-BY-NC-4.0") == "strong_copyleft"
    assert AUDIT.classify_license("PolyForm-Noncommercial-1.0.0") == "strong_copyleft"
    assert AUDIT.classify_license("Elastic-2.0") == "strong_copyleft"

    # Repo with only "other" custom license must get RPO004 high + NEEDS_VERIFICATION
    other_dir = tmp_path / "other_only"
    other_dir.mkdir()
    (other_dir / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    (other_dir / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "other-app",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "other-app", "license": "MIT"},
                    "node_modules/custom-pkg": {"version": "1.0.0", "license": "SEE LICENSE IN EULA.txt"},
                },
            }
        ),
        encoding="utf-8",
    )
    rep_other = AUDIT.audit_target(other_dir)
    assert rep_other["summary"]["verdict"] == "NEEDS_VERIFICATION"
    assert any(
        f["rule_id"] == "RPO004" and f["severity"] == "high" and f["package"] == "custom-pkg"
        for f in rep_other["findings"]
    )

    # Non-commercial licenses -> RPO001 critical
    nc_dir = tmp_path / "nc_repo"
    nc_dir.mkdir()
    (nc_dir / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    (nc_dir / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "nc-app",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "nc-app", "license": "MIT"},
                    "node_modules/cc-nc": {"version": "1.0.0", "license": "CC-BY-NC-4.0"},
                    "node_modules/polyform-nc": {"version": "1.0.0", "license": "PolyForm-Noncommercial-1.0.0"},
                    "node_modules/elastic-pkg": {"version": "1.0.0", "license": "Elastic-2.0"},
                    "node_modules/cc-clause": {"version": "1.0.0", "license": "Apache-2.0 WITH Commons Clause"},
                },
            }
        ),
        encoding="utf-8",
    )
    rep_nc = AUDIT.audit_target(nc_dir)
    rpo001_pkgs = {f["package"] for f in rep_nc["findings"] if f["rule_id"] == "RPO001" and f["severity"] == "critical"}
    assert rpo001_pkgs == {"cc-nc", "polyform-nc", "elastic-pkg", "cc-clause"}


def test_r2_cyclonedx_expression_for_with_parens_and_lowercase_ops(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "cdx-expr",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "cdx-expr", "license": "MIT"},
                    "node_modules/with-pkg": {"version": "1.0.0", "license": "Apache-2.0 WITH LLVM-exception"},
                    "node_modules/paren-pkg": {"version": "1.0.0", "license": "(MIT)"},
                    "node_modules/lower-or": {"version": "1.0.0", "license": "MIT or Apache-2.0"},
                    "node_modules/simple-mit": {"version": "1.0.0", "license": "MIT"},
                },
            }
        ),
        encoding="utf-8",
    )
    report = AUDIT.audit_target(tmp_path)
    sbom = AUDIT.build_cyclonedx_sbom(report)
    by_name = {c["name"]: c["licenses"][0] for c in sbom["components"]}
    assert "expression" in by_name["with-pkg"]
    assert "expression" in by_name["paren-pkg"]
    assert "expression" in by_name["lower-or"]
    assert by_name["simple-mit"] == {"license": {"id": "MIT"}}


def test_r2_classify_license_text_and_path_traversal_containment(tmp_path: Path) -> None:
    assert AUDIT._classify_license_text("Mozilla Public License Version 2.0") == ("MPL-2.0", "weak_copyleft")
    assert AUDIT._classify_license_text("Eclipse Public License - v 2.0") == ("EPL-2.0", "weak_copyleft")
    assert AUDIT._classify_license_text("Common Development and Distribution License") == ("CDDL-1.0", "weak_copyleft")
    assert AUDIT._classify_license_text("Server Side Public License v1") == ("SSPL-1.0", "strong_copyleft")

    # Outside file must NOT be read via {file = "../secret_mit.txt"}
    (tmp_path / "secret_mit.txt").write_text("MIT License\n", encoding="utf-8")
    proj_dir = tmp_path / "subproj"
    proj_dir.mkdir()
    (proj_dir / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    (proj_dir / "pyproject.toml").write_text(
        '[project]\nname = "trav-proj"\nversion = "1.0.0"\nlicense = {file = "../secret_mit.txt"}\n',
        encoding="utf-8",
    )
    report = AUDIT.audit_target(proj_dir)
    assert any(f["rule_id"] == "RPO004" and f["package"] == "trav-proj" for f in report["findings"])


def test_r2_ecosystem_scoped_known_licenses_and_dedup(tmp_path: Path) -> None:
    # npm mongodb and npm chardet must NOT be flagged as SSPL-1.0 / LGPL-2.1
    npm_dir = tmp_path / "npm_repo"
    npm_dir.mkdir()
    (npm_dir / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    (npm_dir / "package.json").write_text(
        json.dumps(
            {
                "name": "npm-eco",
                "license": "MIT",
                "dependencies": {
                    "mongodb": "6.5.0",
                    "chardet": "2.0.0",
                    "my-vcs": "github:org/my-vcs",
                },
            }
        ),
        encoding="utf-8",
    )
    (npm_dir / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "npm-eco",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "npm-eco", "license": "MIT"},
                    "node_modules/mongodb": {"version": "6.5.0", "license": "Apache-2.0"},
                    "node_modules/chardet": {"version": "2.0.0", "license": "MIT"},
                    "node_modules/my-vcs": {"version": "1.0.0", "license": "MIT"},
                },
            }
        ),
        encoding="utf-8",
    )
    rep_npm = AUDIT.audit_target(npm_dir)
    assert "RPO001" not in _rules(rep_npm["findings"])
    assert "RPO003" not in _rules(rep_npm["findings"])
    # VCS dep present in both package.json and package-lock.json must emit exactly 1 RPO004 finding
    vcs_findings = [f for f in rep_npm["findings"] if f["package"] == "my-vcs" and f["rule_id"] == "RPO004"]
    assert len(vcs_findings) == 1
    assert rep_npm["summary"]["total_components"] == 3

    # pyproject.toml + requirements.txt in same dir must deduplicate fastapi
    py_dir = tmp_path / "py_dedup"
    py_dir.mkdir()
    (py_dir / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    (py_dir / "pyproject.toml").write_text(
        '[project]\nname = "py-app"\nversion = "1.0.0"\nlicense = "MIT"\ndependencies = ["fastapi>=0.110.0"]\n',
        encoding="utf-8",
    )
    (py_dir / "requirements.txt").write_text("fastapi==0.111.0  # license: MIT\n", encoding="utf-8")
    rep_py = AUDIT.audit_target(py_dir)
    assert rep_py["summary"]["total_components"] == 1
    assert rep_py["findings"] == []


def test_r2_cli_help_and_invalid_flag() -> None:
    with pytest.raises(SystemExit) as exc_help:
        AUDIT.main(["--help"])
    assert exc_help.value.code == 0

    with pytest.raises(SystemExit) as exc_bad:
        AUDIT.main(["--nonexistent-bad-flag"])
    assert exc_bad.value.code == 1
