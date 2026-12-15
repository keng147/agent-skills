from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

import pytest

PRODUCT_DIR = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = PRODUCT_DIR / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_ru_terraform as auditor  # noqa: E402


def _rule_ids(report: dict) -> set[str]:
    return {item["rule_id"] for item in report["findings"]}


def test_sample_infra_detects_all_rules_and_masks_secrets(tmp_path: Path) -> None:
    sample_dir = PRODUCT_DIR / "examples" / "sample_infra"
    out_dir = tmp_path / "out"
    rc = auditor.main(["--target", str(sample_dir), "--out-dir", str(out_dir)])
    assert rc == 0

    json_path = out_dir / "ru_terraform_audit.json"
    md_path = out_dir / "ru_terraform_audit.md"
    csv_path = out_dir / "ru_terraform_audit.csv"
    assert json_path.exists()
    assert md_path.exists()
    assert csv_path.exists()

    report = json.loads(json_path.read_text(encoding="utf-8"))
    found_rules = _rule_ids(report)
    expected = {f"RUTF00{i}" for i in range(1, 9)}
    assert expected.issubset(found_rules)

    # Ensure raw secrets NEVER leak into any report format
    raw_secrets = [
        "y0_AgAAAAB_SYNTHETIC_FAKE_TOKEN_DEMO_1234567890",
        "t1.9euelZq_SYNTHETIC_IAM_TOKEN_DEMO_VALUE_987654321",
        "YCAJE_SYNTHETIC_ACCESS_KEY_DEMO",
        "YCM_SYNTHETIC_SECRET_KEY_DEMO_999999",
    ]
    for report_file in (json_path, md_path, csv_path):
        content = report_file.read_text(encoding="utf-8-sig")
        for secret in raw_secrets:
            assert secret not in content, f"Raw secret leaked into {report_file.name}"
        assert "***REDACTED***" in content


def test_rutf001_russian_network_mirror_passes(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        """
terraform {
  required_providers {
    yandex = {
      source  = "yandex-cloud/yandex"
      version = "~> 0.129.0"
    }
  }
  backend "s3" {
    bucket = "tf-state-bucket"
    key    = "prod/terraform.tfstate"
  }
}
""",
        encoding="utf-8",
    )
    (tmp_path / ".terraformrc").write_text(
        """
provider_installation {
  network_mirror {
    url = "https://terraform-mirror.yandexcloud.net/"
    include = ["registry.terraform.io/*/*"]
  }
}
""",
        encoding="utf-8",
    )
    report, _ = auditor.analyze_target(tmp_path)
    assert "RUTF001" not in _rule_ids(report)
    assert "RUTF008" not in _rule_ids(report)


def test_rutf001_cloudru_mirror_passes(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        """
terraform {
  required_providers {
    sbercloud = {
      source  = "sbercloud-terraform/sbercloud"
      version = "= 1.12.0"
    }
  }
  backend "s3" {
    bucket = "obs-tf-state"
  }
}
""",
        encoding="utf-8",
    )
    (tmp_path / "terraform.rc").write_text(
        """
provider_installation {
  network_mirror {
    url = "https://terraform-mirror.cloud.ru/"
  }
}
""",
        encoding="utf-8",
    )
    report, _ = auditor.analyze_target(tmp_path)
    assert "RUTF001" not in _rule_ids(report)


def test_rutf002_inline_pem_key_and_safe_var_ref(tmp_path: Path) -> None:
    pem_file = tmp_path / "creds.tf"
    pem_file.write_text(
        """
provider "yandex" {
  token = var.yc_token
}

locals {
  sa_pem = <<EOF
-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC0FAKEKEYDATA
-----END PRIVATE KEY-----
EOF
}
""",
        encoding="utf-8",
    )
    report, findings = auditor.analyze_target(pem_file)
    r2 = [f for f in findings if f.rule_id == "RUTF002"]
    assert len(r2) == 1
    assert "BEGIN PRIVATE KEY" not in r2[0].snippet
    assert "***REDACTED_PRIVATE_KEY***" in r2[0].snippet


def test_rutf003_security_group_dangerous_vs_safe(tmp_path: Path) -> None:
    tf = tmp_path / "sg.tf"
    tf.write_text(
        """
resource "yandex_vpc_security_group" "web_sg" {
  name       = "web-sg"
  network_id = "enp123"

  ingress {
    protocol       = "TCP"
    port           = 443
    v4_cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    protocol       = "TCP"
    port           = 22
    v4_cidr_blocks = ["10.10.0.0/16"]
  }

  ingress {
    protocol       = "TCP"
    from_port      = 6000
    to_port        = 6500
    v4_cidr_blocks = ["0.0.0.0/0"]
  }
}
""",
        encoding="utf-8",
    )
    _, findings = auditor.analyze_target(tf)
    r3 = [f for f in findings if f.rule_id == "RUTF003"]
    # Only the 6000..6500 range covers dangerous ports (6379, 6432)
    assert len(r3) == 1
    assert "6379" in r3[0].message and "6432" in r3[0].message


def test_rutf004_public_and_private_buckets(tmp_path: Path) -> None:
    tf = tmp_path / "buckets.tf"
    tf.write_text(
        """
resource "yandex_storage_bucket" "private_ok" {
  bucket = "private-ok"
  acl    = "private"
  labels = { env = "prod" }
}

resource "yandex_storage_bucket" "anon_bad" {
  bucket = "anon-bad"
  acl    = "private"
  anonymous_access_flags {
    read = true
    list = false
  }
  labels = { env = "prod" }
}
""",
        encoding="utf-8",
    )
    _, findings = auditor.analyze_target(tf)
    r4 = [f for f in findings if f.rule_id == "RUTF004"]
    assert len(r4) == 1
    assert r4[0].resource == "yandex_storage_bucket.anon_bad"


def test_rutf005_and_rutf006_mdb_and_k8s(tmp_path: Path) -> None:
    tf = tmp_path / "db_k8s.tf"
    tf.write_text(
        """
resource "yandex_mdb_clickhouse_cluster" "ch_bad" {
  name                = "ch-prod"
  deletion_protection = false
  host {
    assign_public_ip = true
  }
  labels = { env = "prod" }
}

resource "yandex_mdb_mysql_cluster" "mysql_ok" {
  name                = "mysql-prod"
  deletion_protection = true
  host {
    assign_public_ip = false
  }
  labels = { env = "prod" }
}

resource "yandex_kubernetes_cluster" "k8s_restricted" {
  name = "k8s-ok"
  master {
    public_ip          = true
    security_group_ids = ["sg-corp-vpn"]
  }
  labels = { env = "prod" }
}
""",
        encoding="utf-8",
    )
    _, findings = auditor.analyze_target(tf)
    r5 = [f for f in findings if f.rule_id == "RUTF005"]
    r6 = [f for f in findings if f.rule_id == "RUTF006"]
    assert len(r5) == 1 and r5[0].resource == "yandex_mdb_clickhouse_cluster.ch_bad"
    assert len(r6) == 1 and r6[0].resource == "yandex_mdb_clickhouse_cluster.ch_bad"


def test_rutf007_preemptible_dev_allowed_prod_flagged(tmp_path: Path) -> None:
    tf = tmp_path / "compute.tf"
    tf.write_text(
        """
resource "yandex_compute_instance" "dev_worker" {
  name = "dev-worker-01"
  scheduling_policy {
    preemptible = true
  }
  network_interface {
    subnet_id = "sub-1"
    nat       = false
  }
  labels = { env = "dev" }
}

resource "yandex_compute_instance" "prod_api" {
  name = "prod-api-01"
  scheduling_policy {
    preemptible = true
  }
  network_interface {
    subnet_id = "sub-1"
    nat       = false
  }
  labels = { env = "prod" }
}
""",
        encoding="utf-8",
    )
    _, findings = auditor.analyze_target(tf)
    r7 = [f for f in findings if f.rule_id == "RUTF007"]
    assert len(r7) == 1
    assert r7[0].resource == "yandex_compute_instance.prod_api"


def test_terraform_show_json_plan_audit(tmp_path: Path) -> None:
    plan = {
        "format_version": "1.2",
        "terraform_version": "1.7.5",
        "variables": {
            "yc_token": {"value": "y0_SYNTHETIC_PLAN_SECRET_TOKEN_1234567890"}
        },
        "configuration": {
            "provider_config": {
                "yandex": {
                    "name": "yandex",
                    "version_constraint": ">= 0.90",
                }
            }
        },
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "yandex_vpc_security_group.plan_sg",
                        "type": "yandex_vpc_security_group",
                        "name": "plan_sg",
                        "values": {
                            "ingress": [
                                {
                                    "protocol": "TCP",
                                    "port": 27017,
                                    "v4_cidr_blocks": ["0.0.0.0/0"],
                                }
                            ]
                        },
                    },
                    {
                        "address": "sbercloud_obs_bucket.plan_bucket",
                        "type": "sbercloud_obs_bucket",
                        "name": "plan_bucket",
                        "values": {
                            "acl": "public-read",
                            "tags": None,
                        },
                    },
                    {
                        "address": "yandex_mdb_postgresql_cluster.plan_pg",
                        "type": "yandex_mdb_postgresql_cluster",
                        "name": "plan_pg",
                        "values": {
                            "deletion_protection": False,
                            "host": [{"assign_public_ip": True}],
                            "labels": {"env": "prod"},
                        },
                    },
                ]
            }
        },
    }
    plan_path = tmp_path / "tfplan.json"
    plan_path.write_text(json.dumps(plan, ensure_ascii=False), encoding="utf-8")
    out_dir = tmp_path / "out"
    rc = auditor.main(["--target", str(plan_path), "--out-dir", str(out_dir), "--strict"])
    assert rc == 2

    report = json.loads((out_dir / "ru_terraform_audit.json").read_text(encoding="utf-8"))
    found = _rule_ids(report)
    assert {"RUTF001", "RUTF002", "RUTF003", "RUTF004", "RUTF005", "RUTF006", "RUTF007", "RUTF008"}.issubset(found)
    assert "y0_SYNTHETIC_PLAN_SECRET_TOKEN_1234567890" not in (out_dir / "ru_terraform_audit.json").read_text(encoding="utf-8")


def test_csv_formula_injection_protection(tmp_path: Path) -> None:
    assert auditor.sanitize_csv_cell("=HYPERLINK(\"http://evil\")").startswith("'")
    assert auditor.sanitize_csv_cell("+cmd|' /C calc'!A0").startswith("'")
    assert auditor.sanitize_csv_cell("-2+3").startswith("'")
    assert auditor.sanitize_csv_cell("@SUM(A1:A2)").startswith("'")
    assert auditor.sanitize_csv_cell("normal text") == "normal text"

    tf = tmp_path / "formula.tf"
    tf.write_text(
        """
resource "yandex_storage_bucket" "b1" {
  bucket = "=1+1"
  acl    = "public-read"
}
""",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    auditor.main(["--target", str(tf), "--out-dir", str(out_dir)])
    rows = list(csv.DictReader((out_dir / "ru_terraform_audit.csv").open("r", encoding="utf-8-sig")))
    assert len(rows) >= 1
    for row in rows:
        for val in row.values():
            if val:
                assert val[0] not in ("=", "+", "-", "@")


def test_cp1251_and_utf8_sig_encoding_autodetect(tmp_path: Path) -> None:
    cp1251_file = tmp_path / "cp1251_infra.tf"
    cp1251_content = (
        "# Комментарий в кодировке Windows-1251\n"
        'resource "yandex_storage_bucket" "legacy_bucket" {\n'
        '  bucket = "legacy-public"\n'
        '  acl    = "public-read"\n'
        "}\n"
    )
    cp1251_file.write_bytes(cp1251_content.encode("cp1251"))

    bom_file = tmp_path / "bom_infra.tfvars"
    bom_content = '# Комментарий UTF-8 BOM\nyc_token = "y0_SYNTHETIC_BOM_TOKEN_DEMO_12345"\n'
    bom_file.write_bytes(bom_content.encode("utf-8-sig"))

    report, _ = auditor.analyze_target(tmp_path)
    found = _rule_ids(report)
    assert "RUTF004" in found
    assert "RUTF002" in found


def test_cli_exit_codes_0_1_2(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"

    # Exit 1: non-existent target
    assert auditor.main(["--target", str(tmp_path / "missing"), "--out-dir", str(out_dir)]) == 1

    # Exit 1: empty directory with no supported files
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    (empty_dir / "notes.txt").write_text("not terraform", encoding="utf-8")
    assert auditor.main(["--target", str(empty_dir), "--out-dir", str(out_dir)]) == 1

    # Exit 2: --strict with critical/high findings
    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / "bad.tf").write_text(
        'resource "yandex_storage_bucket" "b" {\n  acl = "public-read"\n}\n',
        encoding="utf-8",
    )
    assert auditor.main(["--target", str(bad_dir), "--out-dir", str(out_dir), "--strict"]) == 2
    assert auditor.main(["--target", str(bad_dir), "--out-dir", str(out_dir)]) == 0

    # Exit 0: --strict with clean compliant infra
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / ".terraformrc").write_text(
        'provider_installation {\n  network_mirror {\n    url = "https://terraform-mirror.yandexcloud.net/"\n  }\n}\n',
        encoding="utf-8",
    )
    (clean_dir / "main.tf").write_text(
        """
terraform {
  required_providers {
    yandex = {
      source  = "yandex-cloud/yandex"
      version = "~> 0.129.0"
    }
  }
  backend "s3" {
    bucket = "tf-state-clean"
  }
}

resource "yandex_storage_bucket" "clean_bucket" {
  bucket = "clean-private"
  acl    = "private"
  labels = {
    env   = "prod"
    owner = "platform"
  }
}
""",
        encoding="utf-8",
    )
    assert auditor.main(["--target", str(clean_dir), "--out-dir", str(out_dir), "--strict"]) == 0
    clean_report = json.loads((out_dir / "ru_terraform_audit.json").read_text(encoding="utf-8"))
    assert clean_report["summary"]["total_findings"] == 0


def test_rutf003_multiline_cidr_list_and_dynamic_ingress(tmp_path: Path) -> None:
    tf = tmp_path / "sg_fmt.tf"
    tf.write_text(
        """
resource "yandex_vpc_security_group" "formatted_sg" {
  name       = "fmt-sg"
  network_id = "enp123"

  ingress {
    protocol = "TCP"
    port     = 22
    v4_cidr_blocks = [
      "10.0.0.0/8",
      "0.0.0.0/0",
    ]
  }

  dynamic "ingress" {
    for_each = var.extra_rules
    content {
      protocol = "TCP"
      port     = 5432
      v4_cidr_blocks = [
        "0.0.0.0/0",
      ]
    }
  }
}
""",
        encoding="utf-8",
    )
    _, findings = auditor.analyze_target(tf)
    r3 = [f for f in findings if f.rule_id == "RUTF003"]
    assert len(r3) == 2
    msgs = " ".join(f.message for f in r3)
    assert "22" in msgs and "5432" in msgs


def test_rutf001_env_and_appdata_terraformrc_and_real_mirror_hosts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "main.tf").write_text(
        """
terraform {
  required_providers {
    yandex = {
      source  = "yandex-cloud/yandex"
      version = "~> 0.129.0"
    }
  }
  backend "http" {
    address = "https://gitverse.ru/api/v1/terraform/state/prod"
  }
}
""",
        encoding="utf-8",
    )

    # Bare cloud.ru or evil-cloud.ru must NOT bypass RUTF001
    bad_rc = tmp_path / "bad.terraformrc"
    bad_rc.write_text(
        'provider_installation {\n  network_mirror {\n    url = "https://cloud.ru/"\n  }\n}\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("TF_CLI_CONFIG_FILE", str(bad_rc))
    monkeypatch.delenv("APPDATA", raising=False)
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "empty_home")
    report_bad, _ = auditor.analyze_target(proj)
    assert "RUTF001" in _rule_ids(report_bad)
    # backend "http" must be accepted without RUTF008
    assert "RUTF008" not in _rule_ids(report_bad)

    # Real Cloud.ru & Yandex hosts via TF_CLI_CONFIG_FILE must pass RUTF001
    for url in (
        "https://terraform.cloud.ru/",
        "https://evo-tf-provider-generic.ar.cloud.ru/",
        "https://mirror.yandexcloud.net/",
    ):
        good_rc = tmp_path / "good.terraformrc"
        good_rc.write_text(
            f'provider_installation {{\n  network_mirror {{\n    url = "{url}"\n  }}\n}}\n',
            encoding="utf-8",
        )
        monkeypatch.setenv("TF_CLI_CONFIG_FILE", str(good_rc))
        report_ok, _ = auditor.analyze_target(proj)
        assert "RUTF001" not in _rule_ids(report_ok), f"Expected {url} to pass RUTF001"

    # %APPDATA%/terraform.rc must also be discovered
    monkeypatch.delenv("TF_CLI_CONFIG_FILE", raising=False)
    appdata_dir = tmp_path / "appdata"
    appdata_dir.mkdir()
    (appdata_dir / "terraform.rc").write_text(
        'provider_installation {\n  network_mirror {\n    url = "https://terraform.cloud.ru/"\n  }\n}\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("APPDATA", str(appdata_dir))
    report_appdata, _ = auditor.analyze_target(proj)
    assert "RUTF001" not in _rule_ids(report_appdata)


def test_reusable_child_module_skips_rutf001_and_rutf008(tmp_path: Path) -> None:
    mod_dir = tmp_path / "modules" / "bucket"
    mod_dir.mkdir(parents=True)
    (mod_dir / "main.tf").write_text(
        """
variable "bucket_name" {
  type = string
}

resource "yandex_storage_bucket" "this" {
  bucket = var.bucket_name
  acl    = "private"
  labels = {
    env = "prod"
  }
}
""",
        encoding="utf-8",
    )
    report, _ = auditor.analyze_target(mod_dir)
    assert "RUTF001" not in _rule_ids(report)
    assert "RUTF008" not in _rule_ids(report)
    assert report["summary"]["total_findings"] == 0


def test_strip_hcl_comments_nested_interp_inline_map_secret_and_short_redaction(tmp_path: Path) -> None:
    hcl = (
        'locals {\n'
        '  url = "${var.env == "prod" ? "https://api.example.ru" : "http://dev.local"}" # trailing comment\n'
        '  creds = { secret_key = "short10chr" }\n'
        '}\n'
    )
    stripped = auditor.strip_hcl_comments(hcl)
    assert "https://api.example.ru" in stripped
    assert "trailing comment" not in stripped

    # <12-char secret must be fully redacted without exposing prefix/suffix
    assert auditor.mask_secret_value("short10chr") == "***REDACTED***"
    assert auditor.mask_secret_value("12345678901") == "***REDACTED***"
    assert auditor.mask_secret_value("123456789012") == "123***REDACTED***12"

    tf = tmp_path / "inline.tf"
    tf.write_text(hcl, encoding="utf-8")
    _, findings = auditor.analyze_target(tf)
    r2 = [f for f in findings if f.rule_id == "RUTF002"]
    assert len(r2) == 1
    assert "short10chr" not in r2[0].snippet
    assert "sho***" not in r2[0].snippet
    assert "***REDACTED***" in r2[0].snippet


def test_selective_json_plan_discovery_and_argparse_exit_code_1(tmp_path: Path) -> None:
    # Unrelated JSON file should NOT be treated as a Terraform plan
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "app", "format_version": "1", "configuration": {"a": 1}}),
        encoding="utf-8",
    )
    assert auditor.discover_files(tmp_path) == []

    # Invalid CLI arguments must return exit code 1 (not 2)
    assert auditor.main(["--unknown-flag"]) == 1
    assert auditor.main([]) == 1
    assert auditor.main(["--help"]) == 0


def test_rutf002_escaped_quotes_quoted_keys_colon_maps_and_variable_default(tmp_path: Path) -> None:
    tf = tmp_path / "secrets_edge.tf"
    tf.write_text(
        "\n".join(
            [
                "locals {",
                '  a = { secret_key = "partA\\"partB_secret99" }',
                '  b = { "access_key" = "quotedKey\\"tail88" }',
                '  c = { token: "colonVal\\"tail77" }',
                "}",
                "",
                'variable "secret_key" {',
                "  type    = string",
                '  default = "varDefault\\"tail66"',
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = auditor.main(["--target", str(tf), "--out-dir", str(out_dir), "--strict"])
    assert rc == 2
    data = json.loads((out_dir / "ru_terraform_audit.json").read_text(encoding="utf-8"))
    r2 = [f for f in data["findings"] if f["rule_id"] == "RUTF002"]
    assert len(r2) == 4
    for fname in ("ru_terraform_audit.json", "ru_terraform_audit.md", "ru_terraform_audit.csv"):
        text = (out_dir / fname).read_text(encoding="utf-8")
        for leaked in ("partB_secret99", "tail88", "tail77", "tail66"):
            assert leaked not in text, f"Leaked {leaked!r} in {fname}"


def test_hcl_nested_interpolation_braces_do_not_truncate_blocks(tmp_path: Path) -> None:
    tf = tmp_path / "interp.tf"
    tf.write_text(
        """
resource "yandex_storage_bucket" "tricky" {
  bucket = "${jsonencode({ env = "prod", nested = { a = 1 } })}"
  acl    = "public-read"
}
""",
        encoding="utf-8",
    )
    _, findings = auditor.analyze_target(tf)
    r4 = [f for f in findings if f.rule_id == "RUTF004"]
    assert len(r4) == 1
    assert r4[0].resource == "yandex_storage_bucket.tricky"


def test_rutf003_dynamic_ports_ipv6_standalone_rule_and_tf_json(tmp_path: Path) -> None:
    (tmp_path / "sg.tf").write_text(
        """
resource "yandex_vpc_security_group" "dyn_sg" {
  name       = "dyn-sg"
  network_id = "enp123"

  dynamic "ingress" {
    for_each = toset([80, 443])
    content {
      protocol       = "TCP"
      port           = ingress.value
      v4_cidr_blocks = ["0.0.0.0/0"]
    }
  }

  dynamic "ingress" {
    for_each = toset([22, 3389])
    content {
      protocol       = "TCP"
      port           = ingress.value
      v4_cidr_blocks = ["0.0.0.0/0"]
    }
  }

  dynamic "ingress" {
    for_each = var.custom_ports
    content {
      protocol       = "TCP"
      port           = ingress.value
      v4_cidr_blocks = ["0.0.0.0/0"]
    }
  }
}

resource "yandex_vpc_security_group_rule" "ipv6_ssh" {
  security_group_binding = "sg-1"
  direction              = "ingress"
  protocol               = "TCP"
  port                   = 22
  v6_cidr_blocks         = ["::/0"]
}
""",
        encoding="utf-8",
    )
    (tmp_path / "extra.tf.json").write_text(
        json.dumps(
            {
                "resource": {
                    "yandex_vpc_security_group": {
                        "json_sg": {
                            "ingress": [
                                {
                                    "protocol": "TCP",
                                    "port": 5432,
                                    "v4_cidr_blocks": ["0.0.0.0/0"],
                                }
                            ]
                        }
                    },
                    "yandex_storage_bucket": {
                        "json_bucket": {
                            "bucket": "b-json",
                            "acl": "private",
                            "anonymous_access_flags": {"read": True},
                            "labels": {"env": "prod"},
                        }
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    _, findings = auditor.analyze_target(tmp_path)
    r3 = [f for f in findings if f.rule_id == "RUTF003"]
    # Expected RUTF003:
    # 1) dynamic [22, 3389] -> critical
    # 2) dynamic var.custom_ports -> medium (manual review)
    # 3) standalone rule ::/0 port 22 -> critical
    # 4) .tf.json sg port 5432 -> critical
    # Note: dynamic [80, 443] must NOT trigger RUTF003!
    assert len(r3) == 4
    crit = [f for f in r3 if f.severity == "critical"]
    med = [f for f in r3 if f.severity == "medium"]
    assert len(crit) == 3
    assert len(med) == 1
    assert "ingress.value" in med[0].message

    r4 = [f for f in findings if f.rule_id == "RUTF004"]
    assert len(r4) == 1
    assert r4[0].resource == "yandex_storage_bucket.json_bucket"


def test_rutf008_child_module_versions_vs_root_stack_and_corp_ru_mirrors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Reusable child module with versions.tf + variables.tf + main.tf (no provider/backend) -> 0 findings
    child = tmp_path / "child_mod"
    child.mkdir()
    (child / "versions.tf").write_text(
        'terraform {\n  required_providers {\n    yandex = {\n      source = "yandex-cloud/yandex"\n      version = "~> 0.129.0"\n    }\n  }\n}\n',
        encoding="utf-8",
    )
    (child / "variables.tf").write_text('variable "name" { type = string }\n', encoding="utf-8")
    (child / "main.tf").write_text(
        'resource "yandex_storage_bucket" "b" {\n  bucket = var.name\n  acl = "private"\n  labels = { env = "prod" }\n}\n',
        encoding="utf-8",
    )
    rep_child, _ = auditor.analyze_target(child)
    assert rep_child["summary"]["total_findings"] == 0

    # 2. Root stack missing required_providers, while modules/net/versions.tf has required_providers:
    #    child module must NOT mask missing root required_providers!
    root = tmp_path / "root_stack"
    (root / "modules" / "net").mkdir(parents=True)
    (root / "main.tf").write_text(
        'terraform {\n  backend "s3" {\n    bucket = "tf-state"\n  }\n}\nprovider "yandex" {}\n',
        encoding="utf-8",
    )
    (root / "modules" / "net" / "versions.tf").write_text(
        'terraform {\n  required_providers {\n    yandex = {\n      source = "yandex-cloud/yandex"\n      version = "~> 0.129.0"\n    }\n  }\n}\n',
        encoding="utf-8",
    )
    _, root_findings = auditor.analyze_target(root)
    r8 = [f for f in root_findings if f.rule_id == "RUTF008"]
    assert any(f.resource == "terraform.required_providers" for f in r8)

    # 3. Corporate *.ar.cloud.ru and *.ru Terraform mirrors pass RUTF001
    corp = tmp_path / "corp_mirror"
    corp.mkdir()
    (corp / "main.tf").write_text(
        'terraform {\n  required_providers {\n    yandex = {\n      source = "yandex-cloud/yandex"\n      version = "~> 0.129.0"\n    }\n  }\n  backend "s3" {\n    bucket = "state"\n  }\n}\n',
        encoding="utf-8",
    )
    monkeypatch.delenv("TF_CLI_CONFIG_FILE", raising=False)
    monkeypatch.delenv("APPDATA", raising=False)
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "empty_home")
    for mirror_url in ("https://custom-tenant.ar.cloud.ru/", "https://terraform-mirror.bank.ru/"):
        (corp / ".terraformrc").write_text(
            f'provider_installation {{\n  network_mirror {{\n    url = "{mirror_url}"\n  }}\n}}\n',
            encoding="utf-8",
        )
        rep_m, _ = auditor.analyze_target(corp)
        assert "RUTF001" not in _rule_ids(rep_m), f"Expected {mirror_url} to pass RUTF001"


