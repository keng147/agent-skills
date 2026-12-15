from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

import pytest

SKILL_DIR = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = SKILL_DIR / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_ru_containers as auditor  # noqa: E402


def test_clean_ru_compliant_project_zero_findings(tmp_path: Path) -> None:
    proj = tmp_path / "clean_proj"
    proj.mkdir()
    (proj / "Dockerfile").write_text(
        "\n".join(
            [
                "FROM registry.astralinux.ru/library/astra:1.7.5 AS builder",
                "RUN apt-get update && apt-get install -y gcc",
                "FROM registry.astralinux.ru/library/astra@sha256:" + ("a" * 64),
                "COPY --from=builder /app /app",
                "ENV APP_SECRET=${APP_SECRET}",
                "USER 10001:10001",
                'CMD ["/app/server"]',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (proj / "docker-compose.yml").write_text(
        "\n".join(
            [
                "services:",
                "  app:",
                "    image: harbor.corp.ru/apps/billing:2.4.1",
                "    user: '10001:10001'",
                "    environment:",
                "      - DB_PASSWORD=${DB_PASSWORD}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (proj / "pip.conf").write_text(
        "[global]\nindex-url = https://nexus.corp.ru/repository/pypi-group/simple\n",
        encoding="utf-8",
    )

    out_dir = tmp_path / "out"
    rc = auditor.main(["--target", str(proj), "--out-dir", str(out_dir), "--strict"])
    assert rc == 0
    data = json.loads((out_dir / "ru_containers_audit.json").read_text(encoding="utf-8"))
    assert data["summary"]["files_scanned"] == 3
    assert data["summary"]["total_findings"] == 0


def test_rudock001_foreign_and_allowed_registries_and_stage_alias(tmp_path: Path) -> None:
    df = tmp_path / "Dockerfile"
    df.write_text(
        "\n".join(
            [
                "FROM python:3.11.8 AS pybase",
                "FROM ghcr.io/org/tool:1.2.3 AS tool",
                "FROM mcr.microsoft.com/dotnet/runtime:8.0 AS dotnet",
                "FROM cr.yandex/crp123/service:1.0.0 AS yandex_ok",
                "FROM gitverse.ru/team/app:1.0.0 AS gv_ok",
                "FROM registry.company.ru/base/runtime:1.0.0 AS corp_ok",
                "FROM nexus.internal/base/runtime:1.0.0 AS nexus_ok",
                "FROM pybase",
                "USER 1000",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report = auditor.audit_target(df)
    r001 = [f for f in report["findings"] if f["rule_id"] == "RUDOCK001"]
    flagged_lines = [f["line"] for f in r001]
    assert flagged_lines == [1, 2, 3]
    assert all(f["severity"] == "critical" for f in r001)


def test_rudock002_sanction_risky_and_unmirrored_distros(tmp_path: Path) -> None:
    df = tmp_path / "Dockerfile"
    df.write_text(
        "\n".join(
            [
                "FROM registry.access.redhat.com/redhat/ubi9:9.3 AS s1",
                "FROM harbor.corp.ru/mirror/centos:7.9 AS s2",
                "FROM ubuntu:22.04 AS s3",
                "FROM harbor.corp.ru/mirror/alpine:3.19 AS s4",
                "FROM hub.red-soft.ru/redos/redos:7.3.4",
                "USER 1000",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report = auditor.audit_target(df)
    r002 = [f for f in report["findings"] if f["rule_id"] == "RUDOCK002"]
    assert [f["line"] for f in r002] == [1, 2, 3]
    for finding in r002:
        assert "Astra Linux" in finding["recommendation"]
        assert "РЕД ОС" in finding["recommendation"]
        assert "ALT Linux" in finding["recommendation"]


def test_rudock003_floating_latest_missing_tag_and_registry_port(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "\n".join(
            [
                "services:",
                "  a:",
                "    image: registry.corp.ru:5000/team/api",
                "  b:",
                "    image: registry.corp.ru:5000/team/web:latest",
                "  c:",
                "    image: registry.corp.ru:5000/team/worker:1.4.2",
                "  d:",
                "    image: registry.corp.ru:5000/team/cron@sha256:" + ("b" * 64),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report = auditor.audit_target(compose)
    r003 = [f for f in report["findings"] if f["rule_id"] == "RUDOCK003"]
    assert [f["line"] for f in r003] == [3, 5]


def test_rudock004_foreign_pkg_repos_and_s3(tmp_path: Path) -> None:
    proj = tmp_path / "pkg_proj"
    proj.mkdir()
    (proj / ".npmrc").write_text("registry=https://registry.npmjs.org/\n", encoding="utf-8")
    (proj / ".gitlab-ci.yml").write_text(
        "\n".join(
            [
                "build:",
                "  image: harbor.corp.ru/ci/go:1.22",
                "  script:",
                "    - export GOPROXY=https://proxy.golang.org,direct",
                "    - curl -O https://my-bucket.s3.amazonaws.com/art.tar.gz",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (proj / "Dockerfile").write_text(
        "\n".join(
            [
                "FROM registry.astralinux.ru/library/astra:1.7.5",
                "RUN echo 'deb http://deb.debian.org/debian bookworm main' > /etc/apt/sources.list",
                "RUN echo 'http://dl-cdn.alpinelinux.org/alpine/v3.19/main' >> /tmp/test",
                "USER 1000",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report = auditor.audit_target(proj)
    r004 = [f for f in report["findings"] if f["rule_id"] == "RUDOCK004"]
    assert len(r004) == 5
    joined = " ".join(f["message"] for f in r004)
    for domain in ("registry.npmjs.org", "proxy.golang.org", "s3.amazonaws.com", "deb.debian.org", "dl-cdn.alpinelinux.org"):
        assert domain in joined


def test_rudock005_package_manager_conflicts_ru_os(tmp_path: Path) -> None:
    df = tmp_path / "Dockerfile"
    df.write_text(
        "\n".join(
            [
                "FROM hub.red-soft.ru/redos/redos:7.3.4 AS s_redos",
                "RUN dnf install -y curl",
                "RUN apt-get update && apt-get install -y jq",
                "RUN apk add --no-cache git",
                "FROM registry.astralinux.ru/library/astra:1.7.5 AS s_astra",
                "RUN apt-get update && apt-get install -y curl",
                "RUN yum install -y vim",
                "RUN dnf install -y nano",
                "USER 1000",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report = auditor.audit_target(df)
    r005 = [f for f in report["findings"] if f["rule_id"] == "RUDOCK005"]
    assert [f["line"] for f in r005] == [3, 4, 7, 8]


def test_rudock006_root_execution_and_k8s_helm(tmp_path: Path) -> None:
    proj = tmp_path / "k8s_proj"
    (proj / "k8s").mkdir(parents=True)
    (proj / "Dockerfile").write_text(
        "FROM registry.astralinux.ru/library/astra:1.7.5\nUSER 1000\nUSER root\n",
        encoding="utf-8",
    )
    (proj / "k8s" / "deploy.yaml").write_text(
        "\n".join(
            [
                "spec:",
                "  containers:",
                "    - name: app",
                "      image: harbor.corp.ru/app/svc:1.0.0",
                "      securityContext:",
                "        runAsUser: 0",
                "        privileged: true",
                "      volumeMounts:",
                "        - mountPath: /var/run/docker.sock",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report = auditor.audit_target(proj)
    r006 = [f for f in report["findings"] if f["rule_id"] == "RUDOCK006"]
    assert len(r006) == 4
    assert all(f["severity"] == "critical" for f in r006)


def test_rudock007_secret_masking_in_all_outputs(tmp_path: Path) -> None:
    secret_a = "UltraSecretEnvPass_918273"
    secret_b = "ArgSecretToken_445566"
    secret_c = "NpmAuthSecret_778899"
    secret_d = "K8sDbSecret_112233"

    proj = tmp_path / "sec_proj"
    (proj / "helm" / "templates").mkdir(parents=True)
    (proj / "Dockerfile").write_text(
        "\n".join(
            [
                "FROM registry.astralinux.ru/library/astra:1.7.5",
                f"ARG GITVERSE_TOKEN={secret_b}",
                f"ENV DB_PASSWORD={secret_a}",
                "ENV SAFE_TOKEN=${CI_TOKEN}",
                "USER 1000",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (proj / ".npmrc").write_text(
        f"//nexus.corp.ru/repository/npm/:_authToken={secret_c}\n",
        encoding="utf-8",
    )
    (proj / "helm" / "templates" / "app.yaml").write_text(
        "\n".join(
            [
                "env:",
                "  - name: CLIENT_SECRET",
                f"    value: {secret_d}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    out_dir = tmp_path / "out"
    rc = auditor.main(["--target", str(proj), "--out-dir", str(out_dir), "--strict"])
    assert rc == 2

    json_text = (out_dir / "ru_containers_audit.json").read_text(encoding="utf-8")
    md_text = (out_dir / "ru_containers_audit.md").read_text(encoding="utf-8")
    csv_text = (out_dir / "ru_containers_audit.csv").read_text(encoding="utf-8-sig")

    for raw_secret in (secret_a, secret_b, secret_c, secret_d):
        assert raw_secret not in json_text
        assert raw_secret not in md_text
        assert raw_secret not in csv_text

    assert "***MASKED***" in json_text
    assert "***MASKED***" in md_text
    assert "***MASKED***" in csv_text

    data = json.loads(json_text)
    r007 = [f for f in data["findings"] if f["rule_id"] == "RUDOCK007"]
    assert len(r007) == 4


def test_rudock008_curl_pipe_sh_vs_sha256sum(tmp_path: Path) -> None:
    df = tmp_path / "Containerfile"
    df.write_text(
        "\n".join(
            [
                "FROM registry.astralinux.ru/library/astra:1.7.5",
                "RUN curl -fsSL https://internal.corp.ru/install.sh | sh",
                "RUN wget -qO- https://internal.corp.ru/setup.sh | sudo /bin/bash",
                "RUN curl -fsSL https://internal.corp.ru/tool.sh -o tool.sh && echo 'abc tool.sh' | sha256sum -c - && sh tool.sh",
                "USER 1000",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report = auditor.audit_target(df)
    r008 = [f for f in report["findings"] if f["rule_id"] == "RUDOCK008"]
    assert [f["line"] for f in r008] == [2, 3]
    assert all(f["severity"] == "medium" for f in r008)


def test_skip_ignored_dirs_and_gitverse_workflow(tmp_path: Path) -> None:
    proj = tmp_path / "repo"
    (proj / ".git").mkdir(parents=True)
    (proj / "node_modules" / "pkg").mkdir(parents=True)
    (proj / "sample_output").mkdir(parents=True)
    (proj / ".gitverse" / "workflows").mkdir(parents=True)

    (proj / ".git" / "Dockerfile").write_text("FROM python:latest\n", encoding="utf-8")
    (proj / "node_modules" / "pkg" / "Dockerfile").write_text("FROM python:latest\n", encoding="utf-8")
    (proj / "sample_output" / "Dockerfile").write_text("FROM python:latest\n", encoding="utf-8")
    (proj / ".gitverse" / "workflows" / "ci.yml").write_text(
        "jobs:\n  build:\n    image: docker.io/library/alpine:3.19\n",
        encoding="utf-8",
    )

    report = auditor.audit_target(proj)
    assert report["summary"]["files_scanned"] == 1
    assert report["scanned_files"][0]["file"] == ".gitverse/workflows/ci.yml"
    assert report["scanned_files"][0]["type"] == "gitverse_ci"


def test_cp1251_encoding_and_csv_formula_injection_protection(tmp_path: Path) -> None:
    df = tmp_path / "Dockerfile"
    content = "# Комментарий в CP1251\nFROM registry.astralinux.ru/library/astra:1.7.5\n"
    df.write_bytes(content.encode("cp1251"))

    report = auditor.audit_target(df)
    assert report["scanned_files"][0]["encoding"] == "cp1251"
    assert any(f["rule_id"] == "RUDOCK006" for f in report["findings"])

    # Verify csv_safe neutralizes formula prefixes
    assert auditor.csv_safe("=HYPERLINK(\"http://evil\")").startswith("'")
    assert auditor.csv_safe("+cmd|' /C calc'!A0").startswith("'")
    assert auditor.csv_safe("-1+1").startswith("'")
    assert auditor.csv_safe("@SUM(1,2)").startswith("'")
    assert auditor.csv_safe("normal text") == "normal text"

    out_dir = tmp_path / "out"
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n  app:\n    image: harbor.corp.ru/app:1.0\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n",
        encoding="utf-8",
    )
    auditor.main(["--target", str(compose), "--out-dir", str(out_dir)])
    with (out_dir / "ru_containers_audit.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert rows
    # Snippet starts with '- /var/run/docker.sock...' so csv_safe must prefix it with '
    assert rows[0]["snippet"].startswith("'- ")


def test_cli_exit_codes_error_and_strict(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    # Nonexistent target -> exit 1
    assert auditor.main(["--target", str(tmp_path / "missing"), "--out-dir", str(out_dir)]) == 1

    # Unsupported file -> exit 1
    txt = tmp_path / "notes.txt"
    txt.write_text("hello\n", encoding="utf-8")
    assert auditor.main(["--target", str(txt), "--out-dir", str(out_dir)]) == 1

    # Medium-only finding with --strict -> exit 0
    df_med = tmp_path / "Dockerfile"
    df_med.write_text(
        "FROM registry.astralinux.ru/library/astra:1.7.5\n"
        "RUN curl -fsSL https://corp.ru/a.sh | sh\n"
        "USER 1000\n",
        encoding="utf-8",
    )
    assert auditor.main(["--target", str(df_med), "--out-dir", str(out_dir), "--strict"]) == 0


def test_sample_project_triggers_all_eight_rules(tmp_path: Path) -> None:
    sample_dir = SKILL_DIR / "examples" / "sample_project"
    out_dir = tmp_path / "sample_out"
    rc = auditor.main(["--target", str(sample_dir), "--out-dir", str(out_dir), "--strict"])
    assert rc == 2

    data = json.loads((out_dir / "ru_containers_audit.json").read_text(encoding="utf-8"))
    rules_hit = set(data["summary"]["by_rule"].keys())
    expected = {f"RUDOCK00{i}" for i in range(1, 9)}
    assert expected == rules_hit

    for fname in ("ru_containers_audit.json", "ru_containers_audit.md", "ru_containers_audit.csv"):
        text = (out_dir / fname).read_text(encoding="utf-8")
        assert "SuperSecretProdPass987" not in text
        assert "gv_live_token_99887766" not in text
        assert "\u2014" not in text


def test_single_file_cli_classification_paths_and_yaml_content(tmp_path: Path) -> None:
    # Single-file mode for k8s/deploy.yaml, charts/values.yaml, .gitverse/workflows/ci.yml,
    # manifests/, deploy/, kubernetes/, kustomize/, .github/workflows/, and standalone YAML by content
    for rel, content, expected_type in [
        ("k8s/deploy.yaml", "spec:\n  containers:\n    - image: docker.io/nginx:latest\n", "k8s"),
        ("charts/values.yaml", "image: docker.io/nginx:latest\n", "helm"),
        (".gitverse/workflows/ci.yml", "jobs:\n  build:\n    image: docker.io/alpine:3.19\n", "gitverse_ci"),
        (".github/workflows/build.yml", "jobs:\n  build:\n    image: docker.io/alpine:3.19\n", "github_ci"),
        ("manifests/app.yaml", "spec:\n  containers:\n    - image: docker.io/alpine:3.19\n", "k8s"),
        ("deploy/service.yaml", "spec:\n  containers:\n    - image: docker.io/alpine:3.19\n", "k8s"),
        ("kubernetes/pod.yaml", "spec:\n  containers:\n    - image: docker.io/alpine:3.19\n", "k8s"),
        ("kustomize/patch.yaml", "spec:\n  containers:\n    - image: docker.io/alpine:3.19\n", "k8s"),
        ("standalone_k8s.yaml", "apiVersion: apps/v1\nkind: Deployment\nspec:\n  image: docker.io/alpine:3.19\n", "k8s"),
        ("standalone_ci.yml", "jobs:\n  test:\n    image: docker.io/alpine:3.19\n", "ci"),
    ]:
        fpath = tmp_path / rel
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_text(content, encoding="utf-8")
        report = auditor.audit_target(fpath)
        assert report["scanned_files"][0]["type"] == expected_type, f"Failed for {rel}"
        assert any(f["rule_id"] == "RUDOCK001" for f in report["findings"])


def test_env_secret_hash_handling_and_short_secret_no_global_scrub(tmp_path: Path) -> None:
    df = tmp_path / "Dockerfile"
    df.write_text(
        "\n".join(
            [
                "FROM docker.io/library/app:1.0.0",
                "ENV DB_PASSWORD=my#secret#pass99",
                'ENV API_KEY="quoted#hash#secret"',
                "ENV SHORT_TOKEN=app",
                "USER 10001",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report = auditor.audit_target(df)
    r007 = [f for f in report["findings"] if f["rule_id"] == "RUDOCK007"]
    assert len(r007) == 3
    joined = json.dumps(report, ensure_ascii=False)
    assert "my#secret#pass99" not in joined
    assert "#secret#pass99" not in joined
    assert "quoted#hash#secret" not in joined
    # Short 3-char secret 'app' must NOT corrupt unrelated image name 'docker.io/library/app:1.0.0'
    r001 = [f for f in report["findings"] if f["rule_id"] == "RUDOCK001"]
    assert len(r001) == 1
    assert "docker.io/library/app:1.0.0" in r001[0]["snippet"]


def test_yaml_sequence_aligned_env_inline_comment_and_quoted_hash_secrets(tmp_path: Path) -> None:
    k8s_file = tmp_path / "k8s" / "deploy.yaml"
    k8s_file.parent.mkdir(parents=True)
    k8s_file.write_text(
        "\n".join(
            [
                "apiVersion: apps/v1",
                "kind: Deployment",
                "spec:",
                "  containers:",
                "    - name: api",
                "      image: cr.cloud.ru/team/api:1.2.0",
                "      env:",
                "      - name: DB_PASSWORD",
                '        value: "pass#with#hash99" # prod secret',
                "      - name: JWT_SECRET",
                "        value: unquoted#secret88 # inline comment",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "\n".join(
            [
                "services:",
                "  web:",
                "    image: cr.cloud.ru/team/web:1.0.0",
                "    environment: # prod",
                '      API_KEY: "map#secret#77"',
                '      - CLIENT_SECRET="list#secret#66"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report = auditor.audit_target(tmp_path)
    r007 = [f for f in report["findings"] if f["rule_id"] == "RUDOCK007"]
    assert len(r007) == 4
    joined = json.dumps(report, ensure_ascii=False)
    for raw in ("pass#with#hash99", "unquoted#secret88", "map#secret#77", "list#secret#66"):
        assert raw not in joined


def test_unresolved_registry_vars_allowed_ru_and_blocked_foreign_harbor(tmp_path: Path) -> None:
    df = tmp_path / "Dockerfile"
    df.write_text(
        "\n".join(
            [
                "ARG REGISTRY",
                "ARG BASE_REGISTRY",
                "FROM ${REGISTRY}/team/app:1.0.0 AS s1",
                "FROM $BASE_REGISTRY/team/lib:2.0.0 AS s2",
                "FROM cr.cloud.ru/org/svc:1.0.0 AS s3",
                "FROM my-evo.ar.cloud.ru/org/svc:1.0.0 AS s4",
                "FROM artifactory.bank.ru/org/svc:1.0.0 AS s5",
                "FROM 10.20.30.40:5000/org/svc:1.0.0 AS s6",
                "FROM 192.168.1.50:5000/org/svc:1.0.0 AS s7",
                "FROM 172.16.0.10/org/svc:1.0.0 AS s8",
                "FROM harbor.foreign.com/org/svc:1.0.0 AS s9",
                "USER 10001",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report = auditor.audit_target(df)
    r001 = [f for f in report["findings"] if f["rule_id"] == "RUDOCK001"]
    assert [f["line"] for f in r001] == [11]
    assert "harbor.foreign.com" in r001[0]["message"]


def test_multistage_ru_os_and_user_propagation_and_scratch_exemption(tmp_path: Path) -> None:
    # Propagate ru_os and non-root USER across FROM <stage_alias>
    df1 = tmp_path / "Dockerfile.inherit"
    df1.write_text(
        "\n".join(
            [
                "FROM hub.red-soft.ru/redos/redos:7.3.4 AS base",
                "USER 10001:10001",
                "FROM base AS final",
                "RUN apt-get update && apt-get install -y curl",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report1 = auditor.audit_target(df1)
    assert any(f["rule_id"] == "RUDOCK005" for f in report1["findings"])
    assert not any(f["rule_id"] == "RUDOCK006" for f in report1["findings"])

    # Exempt FROM scratch from RUDOCK006
    df2 = tmp_path / "Dockerfile.scratch"
    df2.write_text(
        "\n".join(
            [
                "FROM registry.astralinux.ru/library/astra:1.7.5 AS builder",
                "RUN apt-get update",
                "FROM scratch",
                "COPY --from=builder /app/bin /bin/app",
                'ENTRYPOINT ["/bin/app"]',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report2 = auditor.audit_target(df2)
    assert not any(f["rule_id"] == "RUDOCK006" for f in report2["findings"])


def test_escaped_and_multispace_secrets_zero_leakage(tmp_path: Path) -> None:
    proj = tmp_path / "escaped_secrets"
    (proj / "k8s").mkdir(parents=True)
    (proj / "Dockerfile").write_text(
        "\n".join(
            [
                "FROM registry.astralinux.ru/library/astra:1.7.5",
                'ARG API_KEY="alpha\\"beta\\"gamma"',
                'ENV DB_PASSWORD="esc\\"quote\\"secret99" OTHER=ok',
                r"ENV JWT_SECRET=hash\#partMid\#tok88",
                "ENV SECRET_KEY    my   multiGap   secret77",
                "USER 10001",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (proj / "k8s" / "deploy.yaml").write_text(
        "\n".join(
            [
                "apiVersion: apps/v1",
                "kind: Deployment",
                "spec:",
                "  containers:",
                "    - name: api",
                "      image: cr.cloud.ru/team/api:1.0.0",
                "      env:",
                "        - name: CLIENT_SECRET",
                "          value: 'yaml''single''quote66'",
                "        - name: AUTH_TOKEN",
                '          value: "yaml\\"double\\"quote55"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = auditor.main(["--target", str(proj), "--out-dir", str(out_dir), "--strict"])
    assert rc == 2

    for fname in ("ru_containers_audit.json", "ru_containers_audit.md", "ru_containers_audit.csv"):
        text = (out_dir / fname).read_text(encoding="utf-8")
        for leaked in (
            "alpha",
            "beta",
            "gamma",
            "quote",
            "secret99",
            "partMid",
            "tok88",
            "multiGap",
            "secret77",
            "single",
            "quote66",
            "double",
            "quote55",
        ):
            assert leaked not in text, f"Leaked {leaked!r} in {fname}"

    data = json.loads((out_dir / "ru_containers_audit.json").read_text(encoding="utf-8"))
    r007 = [f for f in data["findings"] if f["rule_id"] == "RUDOCK007"]
    assert len(r007) == 6


def test_k8s_env_state_machine_resets_value_before_name_and_flow_maps(tmp_path: Path) -> None:
    k8s = tmp_path / "k8s" / "deploy.yaml"
    k8s.parent.mkdir(parents=True)
    k8s.write_text(
        "\n".join(
            [
                "apiVersion: apps/v1",
                "kind: Deployment",
                "spec:",
                "  containers:",
                "    - name: svc",
                "      image: cr.cloud.ru/team/svc:1.0.0",
                "      env:",
                "        - name: DB_PASSWORD",
                "          valueFrom:",
                "            secretKeyRef:",
                "              name: db-creds",
                "              key: password",
                "        - name: SAFE_MODE",
                "          value: production",
                "        - value: \"reverse_secret_12345\"",
                "          name: API_KEY",
                '        - {name: JWT_SECRET, value: "flow\\"secret_67890"}',
                "        - {name: TOKEN_REF, valueFrom: {secretKeyRef: {name: s, key: k}}}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report = auditor.audit_target(k8s)
    r007 = [f for f in report["findings"] if f["rule_id"] == "RUDOCK007"]
    assert len(r007) == 2
    msgs = " ".join(f["message"] for f in r007)
    assert "API_KEY" in msgs
    assert "JWT_SECRET" in msgs
    assert "DB_PASSWORD" not in msgs
    assert "SAFE_MODE" not in msgs
    joined = json.dumps(report, ensure_ascii=False)
    assert "reverse_secret_12345" not in joined
    assert "secret_67890" not in joined


def test_shell_default_parameter_expansion_in_from_and_yaml_image(tmp_path: Path) -> None:
    df = tmp_path / "Dockerfile"
    df.write_text(
        "\n".join(
            [
                "FROM ${REG:-docker.io}/nginx:${TAG:-latest} AS bad_stage",
                "FROM ${REG:-cr.cloud.ru/app}:${TAG:-1.2.3} AS good_stage",
                "USER 10001",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report_df = auditor.audit_target(df)
    r001_df = [f for f in report_df["findings"] if f["rule_id"] == "RUDOCK001"]
    r003_df = [f for f in report_df["findings"] if f["rule_id"] == "RUDOCK003"]
    assert [f["line"] for f in r001_df] == [1]
    assert [f["line"] for f in r003_df] == [1]

    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "\n".join(
            [
                "services:",
                "  bad:",
                "    image: ${REG:-docker.io}/nginx:${TAG:-latest}",
                "  good:",
                "    image: ${REG:-cr.cloud.ru/app}:${TAG:-1.2.3}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report_c = auditor.audit_target(compose)
    assert [f["line"] for f in report_c["findings"] if f["rule_id"] == "RUDOCK001"] == [3]
    assert [f["line"] for f in report_c["findings"] if f["rule_id"] == "RUDOCK003"] == [3]


def test_classify_single_file_helm_precedence_quoted_hash_and_internal_tlds(tmp_path: Path) -> None:
    # Innermost helm/charts wins over outer deploy/
    chart_val = tmp_path / "deploy" / "helm" / "values.yaml"
    chart_val.parent.mkdir(parents=True)
    chart_val.write_text("image: registry.myorg.local/app:1.0.0\n", encoding="utf-8")
    report_h = auditor.audit_target(chart_val)
    assert report_h["scanned_files"][0]["type"] == "helm"
    assert report_h["summary"]["total_findings"] == 0

    # *.local, *.internal, *.corp registries allowed; '#' inside quotes does not hide pypi.org
    df = tmp_path / "Dockerfile"
    df.write_text(
        "\n".join(
            [
                "FROM registry.corp.local/base/app:1.0.0 AS s1",
                "FROM artifactory.bank.internal/base/app:1.0.0 AS s2",
                "FROM docker.company.corp/base/app:1.0.0 AS s3",
                'RUN echo "tag # inside quotes" && pip install -i https://pypi.org/simple requests',
                "USER 10001",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report = auditor.audit_target(df)
    assert not any(f["rule_id"] == "RUDOCK001" for f in report["findings"])
    r004 = [f for f in report["findings"] if f["rule_id"] == "RUDOCK004"]
    assert [f["line"] for f in r004] == [4]


def test_cli_help_and_bad_flag_exit_codes() -> None:
    assert auditor.main(["--help"]) == 0
    assert auditor.main(["--nonexistent-bad-flag"]) == 1


