#!/usr/bin/env python3
"""Deterministic static auditor for Russian container import substitution and security."""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
import shlex
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

ENCODINGS = ("utf-8-sig", "utf-8", "cp1251", "cp866")
SKIP_DIRS = {".git", "node_modules", "__pycache__", "sample_output", ".pytest_cache", ".venv", "venv"}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

FOREIGN_REGISTRIES = {
    "docker.io",
    "index.docker.io",
    "registry-1.docker.io",
    "ghcr.io",
    "gcr.io",
    "k8s.gcr.io",
    "registry.k8s.io",
    "quay.io",
    "mcr.microsoft.com",
    "public.ecr.aws",
    "registry.access.redhat.com",
    "registry.redhat.io",
}

ALLOWED_RU_REGISTRY_SUFFIXES = (
    "registry.astralinux.ru",
    "astralinux.ru",
    "hub.red-soft.ru",
    "red-soft.ru",
    "cr.yandex",
    "cr.cloud.ru",
    "ar.cloud.ru",
    "gitverse.ru",
    "basealt.ru",
    "altlinux.ru",
    "sbercloud.ru",
    "vkcs.ru",
    "selectel.ru",
)

INTERNAL_TLDS = (
    ".ru",
    ".su",
    ".rf",
    ".xn--p1ai",
    ".local",
    ".internal",
    ".lan",
    ".corp",
    ".intranet",
    ".home",
)

RE_CORP_RU_REGISTRY = re.compile(
    r"^(?:[a-z0-9-]+\.)*registry\.[a-z0-9.-]+\.ru$|"
    r"^(?:harbor|nexus)(?:\.[a-z0-9-]+)*\.(?:ru|su|rf|xn--p1ai|local|internal|lan|corp|intranet|home)$|"
    r"^(?:harbor|nexus|localhost)$",
    re.IGNORECASE,
)

RFC1918_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
)

RE_UNRESOLVED_VAR_SEGMENT = re.compile(
    r"^\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)$"
)

SANCTION_RISKY_DISTROS = {
    "centos",
    "rhel",
    "redhat/ubi",
    "ubi7",
    "ubi8",
    "ubi9",
    "ubi8-minimal",
    "ubi9-minimal",
    "rockylinux",
    "almalinux",
    "fedora",
}

MIRROR_REQUIRED_DISTROS = {
    "alpine",
    "ubuntu",
    "debian",
}

RE_FOREIGN_PKG_DOMAIN = re.compile(
    r"(?<![a-z0-9.-])("
    r"pypi\.org|"
    r"files\.pythonhosted\.org|"
    r"registry\.npmjs\.org|"
    r"proxy\.golang\.org|"
    r"deb\.debian\.org|"
    r"archive\.ubuntu\.com|"
    r"security\.ubuntu\.com|"
    r"dl-cdn\.alpinelinux\.org|"
    r"(?:[a-z0-9-]+\.)*s3(?:\.[a-z0-9-]+)?\.amazonaws\.com"
    r")(?![a-z0-9.-])",
    re.IGNORECASE,
)

RE_DOCKER_INSTRUCTION = re.compile(r"^\s*([A-Za-z]+)\s+(.*)$")
RE_FROM_PARSE = re.compile(
    r"^(?:--platform=\S+\s+)*(\S+)(?:\s+AS\s+([A-Za-z0-9._-]+))?",
    re.IGNORECASE,
)
RE_SHA256_DIGEST = re.compile(r"^sha256:[0-9a-fA-F]{64}$")

RE_YAML_IMAGE = re.compile(r"""^\s*(?:-\s*)?image\s*:\s*["']?([^"'\s#]+)["']?""", re.IGNORECASE)
RE_YAML_PRIVILEGED = re.compile(r"^\s*(?:-\s*)?privileged\s*:\s*true\b", re.IGNORECASE)
RE_YAML_RUN_AS_USER_ZERO = re.compile(r"^\s*(?:-\s*)?runAsUser\s*:\s*0\b", re.IGNORECASE)
RE_YAML_USER_ROOT = re.compile(
    r"""^\s*(?:-\s*)?user\s*:\s*["']?(?:0(?::0)?|root(?::root)?)["']?\s*(?:#.*)?$""",
    re.IGNORECASE,
)
RE_DOCKER_SOCK = re.compile(r"/var/run/docker\.sock", re.IGNORECASE)

RE_REDOS_CONFLICT_PM = re.compile(
    r"(?:^|[;&|]\s*|\s)(?:apt-get|apt\s+(?:install|update|upgrade|remove|purge)|apk\s+(?:add|update|upgrade|del))\b",
    re.IGNORECASE,
)
RE_ASTRA_CONFLICT_PM = re.compile(
    r"(?:^|[;&|]\s*|\s)(?:yum|dnf|apk)\s+(?:install|update|upgrade|remove|add|makecache|clean|del|-y)\b",
    re.IGNORECASE,
)

RE_PIPE_TO_SHELL = re.compile(
    r"\b(?:curl|wget)\b[^#\n]*\|\s*(?:sudo\s+)?(?:(?:/usr)?/bin/)?(?:sh|bash|ash|dash|zsh)\b",
    re.IGNORECASE,
)
RE_SHA256_CHECK = re.compile(r"\b(?:sha256sum|shasum\s+-a\s+256)\b", re.IGNORECASE)

RE_SECRET_KEY = re.compile(
    r"(?:^|_)(?:PASS|PASSWORD|PASSWD|PWD|SECRET|SECRET_KEY|API_KEY|APIKEY|TOKEN|ACCESS_TOKEN|"
    r"AUTH_TOKEN|PRIVATE_KEY|CLIENT_SECRET|JWT_SECRET|DB_PASS|DB_PASSWORD|REGISTRY_PASSWORD|"
    r"HARBOR_PASSWORD|NEXUS_PASSWORD|GITVERSE_TOKEN|AWS_SECRET_ACCESS_KEY|AUTHTOKEN)(?:$|_)",
    re.IGNORECASE,
)

RE_URL_CREDS = re.compile(r"(https?://[^:\s/@]+:)([^@\s/]+)(@)", re.IGNORECASE)
RE_NPMRC_AUTH = re.compile(r"^([^#;\n]*?(?:_authToken|_password)\s*=\s*)(\S+)", re.IGNORECASE)

PLACEHOLDER_SECRETS = {
    "",
    "password",
    "passwd",
    "pass",
    "secret",
    "token",
    "apikey",
    "api_key",
    "changeme",
    "change_me",
    "replace_me",
    "your_token",
    "your_token_here",
    "your_password",
    "your_secret",
    "example",
    "placeholder",
    "dummy",
    "test",
    "xxx",
    "***",
    "***masked***",
    "<password>",
    "<token>",
    "<secret>",
    "null",
    "none",
    "true",
    "false",
}


@dataclass
class Finding:
    file: str
    line: int
    rule_id: str
    severity: str
    context: str
    message: str
    snippet: str
    recommendation: str


def csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
        return "'" + text
    return text


def read_text_auto(path: Path) -> tuple[str, str]:
    raw = path.read_bytes()
    for enc in ENCODINGS:
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue
    raise ValueError(f"Не удалось определить кодировку файла: {path}")


def _classify_yaml_by_content(path: Path) -> str | None:
    if not path.is_file():
        return None
    try:
        text, _ = read_text_auto(path)
    except (OSError, ValueError):
        return None
    if re.search(r"^\s*apiVersion\s*:", text, re.MULTILINE) and re.search(r"^\s*kind\s*:", text, re.MULTILINE):
        return "k8s"
    if re.search(r"^\s*jobs\s*:", text, re.MULTILINE):
        return "ci"
    return None


def classify_file(path: Path, root: Path) -> str | None:
    name_lower = path.name.lower()
    try:
        rel_parts = [p.lower() for p in path.relative_to(root).parts]
    except ValueError:
        rel_parts = [p.lower() for p in path.parts]

    # For single-file mode (e.g. --target k8s/deploy.yaml), rel_parts has only the filename;
    # inspect only the nearest parent directories so local dirs like k8s/, charts/, .gitverse/workflows/
    # are recognized without leaking unrelated ancestor directories from the host path.
    if len(rel_parts) <= 1:
        dir_parts = [p.lower() for p in path.parts[:-1]]
        if not dir_parts:
            dir_parts = [p.lower() for p in path.resolve().parts[:-1]]
        parts_for_check = dir_parts[-3:] + [name_lower]
    else:
        parts_for_check = rel_parts

    if name_lower.startswith("dockerfile") or name_lower.startswith("containerfile"):
        return "dockerfile"
    if (name_lower.startswith("docker-compose") or name_lower in ("compose.yml", "compose.yaml")) and path.suffix.lower() in (".yml", ".yaml"):
        return "compose"
    if name_lower in (".gitlab-ci.yml", ".gitlab-ci.yaml"):
        return "gitlab_ci"
    if name_lower == "pip.conf":
        return "pip_conf"
    if name_lower == ".npmrc":
        return "npmrc"
    if path.suffix.lower() in (".yml", ".yaml"):
        parents = parts_for_check[:-1]
        for idx in range(len(parents) - 1):
            if parents[idx] == ".gitverse" and parents[idx + 1] == "workflows":
                return "gitverse_ci"
            if parents[idx] == ".github" and parents[idx + 1] == "workflows":
                return "github_ci"
        # Resolve from innermost parent outward so e.g. deploy/helm/values.yaml -> helm
        for parent in reversed(parents):
            if parent in ("helm", "charts"):
                return "helm"
            if parent in ("k8s", "manifests", "deploy", "kubernetes", "kustomize"):
                return "k8s"
        return _classify_yaml_by_content(path)
    return None


def collect_target_files(target: Path) -> list[tuple[Path, str]]:
    if not target.exists():
        raise FileNotFoundError(f"Путь не найден: {target}")
    if target.is_file():
        ftype = classify_file(target, target.parent)
        if ftype is None:
            raise ValueError(f"Неподдерживаемый файл для аудита контейнеров: {target.name}")
        return [(target, ftype)]

    matched: list[tuple[Path, str]] = []
    for path in sorted(target.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = set(path.relative_to(target).parts[:-1])
        if rel_parts & SKIP_DIRS:
            continue
        ftype = classify_file(path, target)
        if ftype is not None:
            matched.append((path, ftype))

    if not matched:
        raise ValueError(f"В каталоге {target} не найдено поддерживаемых контейнерных/CI-файлов")
    return matched


def is_foreign_registry(host: str) -> bool:
    h = host.lower().split(":")[0]
    if h in FOREIGN_REGISTRIES:
        return True
    if h.endswith(".gcr.io") or h.endswith(".azurecr.io") or h.endswith(".amazonaws.com"):
        return True
    return False


def is_rfc1918_or_loopback_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        return any(ip in net for net in RFC1918_NETWORKS)
    return ip.is_loopback


def is_allowed_ru_or_corp_registry(host: str) -> bool:
    h = host.lower().split(":")[0]
    if is_foreign_registry(h):
        return False
    for suffix in ALLOWED_RU_REGISTRY_SUFFIXES:
        if h == suffix or h.endswith("." + suffix):
            return True
    if h.endswith((".ru", ".local", ".internal", ".corp")):
        return True
    if is_rfc1918_or_loopback_ip(h):
        return True
    if RE_CORP_RU_REGISTRY.match(h):
        return True
    return False


RE_SHELL_DEFAULT_VAR = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*:?-(?P<default>[^}]+)\}")


def expand_shell_defaults(ref: str) -> str:
    """Replace unresolved ${VAR:-default} / ${VAR-default} with their fallback default."""
    return RE_SHELL_DEFAULT_VAR.sub(lambda m: m.group("default"), ref)


def strip_unquoted_comment(line: str, comment_char: str = "#") -> str:
    """Strip inline comment only when outside single/double quotes and preceded by whitespace or BOL."""
    in_single = False
    in_double = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and line[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == comment_char and (i == 0 or line[i - 1].isspace()):
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def parse_image_ref(raw_ref: str) -> dict[str, Any]:
    ref = raw_ref.strip().strip('"').strip("'")
    digest: str | None = None
    if "@" in ref:
        ref_no_digest, digest = ref.split("@", 1)
    else:
        ref_no_digest = ref

    parts = ref_no_digest.split("/")
    registry: str | None = None
    if len(parts) >= 2 and ("." in parts[0] or ":" in parts[0] or parts[0].lower() == "localhost"):
        registry = parts[0]
        repo_and_tag = "/".join(parts[1:])
    else:
        repo_and_tag = ref_no_digest

    if ":" in repo_and_tag:
        repo, tag = repo_and_tag.rsplit(":", 1)
    else:
        repo, tag = repo_and_tag, None

    return {
        "raw": ref,
        "registry": registry,
        "repo": repo,
        "tag": tag,
        "digest": digest,
    }


def is_placeholder_or_var(value: str) -> bool:
    v = value.strip().strip('"').strip("'").strip()
    if not v:
        return True
    if v.lower() in PLACEHOLDER_SECRETS:
        return True
    if v.startswith("$") or ("${" in v and "}" in v) or ("{{" in v and "}}" in v):
        return True
    if v.startswith("<") and v.endswith(">"):
        return True
    return False


def mask_value_in_text(text: str, secret_value: str) -> str:
    if not secret_value:
        return text
    return text.replace(secret_value, "***MASKED***")


def check_image_reference(
    *,
    rel_file: str,
    line_no: int,
    raw_ref: str,
    context: str,
    snippet: str,
    findings: list[Finding],
    stage_aliases: set[str] | None = None,
) -> dict[str, Any]:
    ref_clean = expand_shell_defaults(raw_ref.strip().strip('"').strip("'"))
    parsed = parse_image_ref(ref_clean)
    if not ref_clean or ref_clean.lower() == "scratch":
        return parsed
    if stage_aliases and ref_clean.lower() in stage_aliases:
        return parsed
    if ref_clean.startswith("$") and "/" not in ref_clean and ":" not in ref_clean:
        return parsed

    first_segment = ref_clean.split("/", 1)[0]
    has_unresolved_registry_var = bool(
        "/" in ref_clean and RE_UNRESOLVED_VAR_SEGMENT.match(first_segment)
    )

    registry = parsed["registry"]
    repo = parsed["repo"]
    tag = parsed["tag"]
    digest = parsed["digest"]

    is_ru_mirrored = False
    # RUDOCK001: foreign/rate-limited registries or implicit Docker Hub
    if has_unresolved_registry_var:
        # Unresolved build-arg like ${REGISTRY}/team/app:1.0.0 - do not emit false Docker Hub critical
        is_ru_mirrored = False
    elif registry is None:
        if "{{" not in ref_clean:
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="RUDOCK001",
                    severity="critical",
                    context=context,
                    message=f"Неявный Docker Hub без домена российского/корпоративного реестра: {ref_clean}",
                    snippet=snippet,
                    recommendation=(
                        "Укажите явный российский или корпоративный реестр "
                        "(registry.astralinux.ru, hub.red-soft.ru, cr.yandex, cr.cloud.ru, *.ar.cloud.ru, "
                        "gitverse.ru, registry.<company>.ru, harbor.*.ru или nexus.*.ru)."
                    ),
                )
            )
    else:
        if is_foreign_registry(registry) or not is_allowed_ru_or_corp_registry(registry):
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="RUDOCK001",
                    severity="critical",
                    context=context,
                    message=f"Используется зарубежный или лимитируемый реестр контейнеров ({registry}): {ref_clean}",
                    snippet=snippet,
                    recommendation=(
                        "Перенесите образ в доверенный российский или корпоративный реестр "
                        "(registry.astralinux.ru, hub.red-soft.ru, cr.yandex, cr.cloud.ru, *.ar.cloud.ru, "
                        "gitverse.ru, *.ru, harbor.*.ru, nexus.*.ru)."
                    ),
                )
            )
        else:
            is_ru_mirrored = True

    # RUDOCK002: non-registry / sanctions-risky base OS distros
    repo_lower = repo.lower()
    repo_segments = [seg for seg in repo_lower.split("/") if seg]
    tag_lower = (tag or "").lower()

    sanction_hit: str | None = None
    for distro in SANCTION_RISKY_DISTROS:
        if "/" in distro:
            if distro in repo_lower:
                sanction_hit = distro
                break
        elif distro in repo_segments:
            sanction_hit = distro
            break

    mirror_hit: str | None = None
    if not sanction_hit and not is_ru_mirrored:
        for distro in MIRROR_REQUIRED_DISTROS:
            if distro in repo_segments or f"-{distro}" in tag_lower or tag_lower == distro:
                mirror_hit = distro
                break

    if sanction_hit or mirror_hit:
        hit_name = sanction_hit or mirror_hit
        reason = (
            f"санкционно-рискованный базовый дистрибутив ({hit_name})"
            if sanction_hit
            else f"зарубежный базовый дистрибутив ({hit_name}) без российского зеркала"
        )
        findings.append(
            Finding(
                file=rel_file,
                line=line_no,
                rule_id="RUDOCK002",
                severity="high",
                context=context,
                message=f"Обнаружен {reason}: {ref_clean}",
                snippet=snippet,
                recommendation=(
                    "Переведите базовый образ на отечественную ОС из реестра ПО РФ "
                    "(Astra Linux, РЕД ОС, ALT Linux) или используйте утверждённое корпоративное зеркало РФ."
                ),
            )
        )

    # RUDOCK003: floating :latest tag or missing tag/sha256 digest
    has_valid_digest = bool(digest and RE_SHA256_DIGEST.match(digest))
    if not has_valid_digest and "{{" not in ref_clean:
        if tag is None or tag == "":
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="RUDOCK003",
                    severity="high",
                    context=context,
                    message=f"Образ указан без фиксированного тега или sha256-дайджеста: {ref_clean}",
                    snippet=snippet,
                    recommendation="Зафиксируйте точную версию тега (например, :1.7.5) или @sha256:<64-hex> дайджест.",
                )
            )
        elif tag.lower() == "latest":
            findings.append(
                Finding(
                    file=rel_file,
                    line=line_no,
                    rule_id="RUDOCK003",
                    severity="high",
                    context=context,
                    message=f"Используется плавающий тег :latest: {ref_clean}",
                    snippet=snippet,
                    recommendation="Замените :latest на неизменяемую версию тега и/или @sha256-дайджест.",
                )
            )

    return parsed


def check_foreign_pkg_domains(
    rel_file: str,
    lines: list[str],
    context: str,
    findings: list[Finding],
    comment_prefix: str = "#",
) -> None:
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(comment_prefix):
            continue
        code_part = strip_unquoted_comment(line, comment_prefix) if comment_prefix == "#" else line
        matches = sorted({m.group(1).lower() for m in RE_FOREIGN_PKG_DOMAIN.finditer(code_part)})
        if matches:
            domains_str = ", ".join(matches)
            safe_snippet = RE_URL_CREDS.sub(r"\1***MASKED***\3", stripped)
            findings.append(
                Finding(
                    file=rel_file,
                    line=idx,
                    rule_id="RUDOCK004",
                    severity="high",
                    context=context,
                    message=f"Прямое обращение к зарубежному пакетному репозиторию/S3 без зеркала РФ: {domains_str}",
                    snippet=safe_snippet,
                    recommendation=(
                        "Настройте корпоративное российское зеркало/прокси (Nexus, Harbor, GitVerse Packages, "
                        "внутренний APT/DNF/PyPI/npm/Go proxy или российское S3-хранилище)."
                    ),
                )
            )


def parse_dockerfile_logical_lines(lines: list[str]) -> list[tuple[int, str]]:
    logical: list[tuple[int, str]] = []
    buf: list[str] = []
    start_line = 1
    in_continuation = False

    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not in_continuation:
            if not stripped or stripped.startswith("#"):
                continue
            start_line = idx
        else:
            if stripped.startswith("#"):
                continue

        if stripped.endswith("\\"):
            buf.append(stripped[:-1].rstrip())
            in_continuation = True
        else:
            buf.append(stripped)
            logical.append((start_line, " ".join(part for part in buf if part)))
            buf = []
            in_continuation = False

    if buf:
        logical.append((start_line, " ".join(part for part in buf if part)))
    return logical


def detect_ru_os(image_ref: str) -> str | None:
    low = image_ref.lower()
    if "redos" in low or "red-os" in low or "hub.red-soft.ru" in low:
        return "redos"
    if "astralinux" in low or "registry.astralinux.ru" in low or re.search(r"(?:^|/)astra(?::|$|/)", low):
        return "astralinux"
    if "altlinux" in low or "basealt" in low or re.search(r"(?:^|/)alt(?::|$|/)", low):
        return "altlinux"
    return None


def resolve_arg_vars(text: str, args_map: dict[str, str]) -> str:
    def _repl(match: re.Match[str]) -> str:
        if match.group(1) is not None:
            name = match.group(1)
            op = match.group(2)
            default_val = match.group(3)
            if name in args_map:
                val = args_map[name]
                if op == ":-" and val == "" and default_val is not None:
                    return default_val
                return val
            if default_val is not None and default_val != "":
                return default_val
            return match.group(0)
        name = match.group(4)
        return args_map.get(name, match.group(0))

    return re.sub(
        r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:-?)(.*?))?\}|\$([A-Za-z_][A-Za-z0-9_]*)",
        _repl,
        text,
    )


def unquote_value(raw: str) -> str:
    s = raw.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        out: list[str] = []
        i = 1
        end = len(s) - 1
        while i < end:
            if s[i] == "\\" and i + 1 < end:
                out.append(s[i + 1])
                i += 2
            else:
                out.append(s[i])
                i += 1
        return "".join(out)
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1]
    # Unescape backslash-escaped characters in unquoted shell values (e.g. \#, \")
    out = []
    i = 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s):
            out.append(s[i + 1])
            i += 2
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


def parse_yaml_scalar(raw: str) -> str:
    s = raw.strip()
    if not s:
        return ""
    if s[0] == '"':
        out: list[str] = []
        i = 1
        while i < len(s):
            ch = s[i]
            if ch == "\\" and i + 1 < len(s):
                out.append(s[i + 1])
                i += 2
                continue
            if ch == '"':
                return "".join(out)
            out.append(ch)
            i += 1
        return "".join(out)
    if s[0] == "'":
        out = []
        i = 1
        while i < len(s):
            ch = s[i]
            if ch == "'" and i + 1 < len(s) and s[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            if ch == "'":
                return "".join(out)
            out.append(ch)
            i += 1
        return "".join(out)
    # Unquoted YAML scalar: '#' only starts a comment if preceded by whitespace
    return re.sub(r"\s+#.*$", "", s).strip()


def _scan_shell_token(text: str, start: int) -> tuple[str, int]:
    """Scan a shell-style token starting at `start`, returning (unescaped, end_index)."""
    out: list[str] = []
    i = start
    n = len(text)
    in_single = False
    in_double = False
    while i < n:
        ch = text[i]
        if in_single:
            if ch == "'":
                in_single = False
                i += 1
                continue
            out.append(ch)
            i += 1
        elif in_double:
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_double = False
                i += 1
                continue
            out.append(ch)
            i += 1
        else:
            if ch.isspace():
                break
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == "'":
                in_single = True
                i += 1
                continue
            if ch == '"':
                in_double = True
                i += 1
                continue
            out.append(ch)
            i += 1
    return "".join(out), i


def parse_env_pairs_with_spans(body: str) -> list[tuple[str, str, int, int]]:
    """Parse Dockerfile ENV body into (key, unescaped_value, raw_val_start, raw_val_end)."""
    n = len(body)
    i = 0
    while i < n and body[i].isspace():
        i += 1
    if i >= n:
        return []

    # Check if the first token contains an unquoted '='
    first_tok_start = i
    eq_pos = -1
    in_s = False
    in_d = False
    j = i
    while j < n:
        ch = body[j]
        if in_s:
            if ch == "'":
                in_s = False
        elif in_d:
            if ch == "\\" and j + 1 < n:
                j += 2
                continue
            if ch == '"':
                in_d = False
        else:
            if ch.isspace():
                break
            if ch == "\\" and j + 1 < n:
                j += 2
                continue
            if ch == "'":
                in_s = True
            elif ch == '"':
                in_d = True
            elif ch == "=":
                eq_pos = j
                break
        j += 1

    if eq_pos == -1:
        # Legacy form: ENV KEY    VALUE (rest of line)
        key_val, key_end = _scan_shell_token(body, first_tok_start)
        val_start = key_end
        while val_start < n and body[val_start].isspace():
            val_start += 1
        if val_start >= n:
            return []
        val_end = n
        while val_end > val_start and body[val_end - 1].isspace():
            val_end -= 1
        raw_val = body[val_start:val_end]
        unescaped = unquote_value(raw_val)
        return [(key_val, unescaped, val_start, val_end)]

    # Modern form: ENV K1=V1 K2="V\"2" ...
    pairs: list[tuple[str, str, int, int]] = []
    pos = first_tok_start
    while pos < n:
        while pos < n and body[pos].isspace():
            pos += 1
        if pos >= n:
            break
        key_start = pos
        while pos < n and body[pos] != "=" and not body[pos].isspace():
            pos += 1
        if pos >= n or body[pos] != "=":
            # Skip malformed token without '='
            _, pos = _scan_shell_token(body, key_start)
            continue
        key = body[key_start:pos].strip()
        val_start = pos + 1
        unescaped, val_end = _scan_shell_token(body, val_start)
        pairs.append((key, unescaped, val_start, val_end))
        pos = val_end
    return pairs


def parse_env_pairs(body: str) -> list[tuple[str, str]]:
    return [(k, v) for k, v, _, _ in parse_env_pairs_with_spans(body)]


def mask_spans_in_text(text: str, spans: list[tuple[int, int]]) -> str:
    if not spans:
        return text
    result = text
    for start, end in sorted(spans, key=lambda s: s[0], reverse=True):
        result = result[:start] + "***MASKED***" + result[end:]
    return result


def parse_yaml_flow_map(text: str) -> list[tuple[str, str, int, int]] | None:
    """Parse a single-line YAML flow mapping '{k: v, ...}' into (key, unescaped_val, val_start, val_end)."""
    open_idx = text.find("{")
    close_idx = text.rfind("}")
    if open_idx == -1 or close_idx == -1 or close_idx <= open_idx:
        return None
    entries: list[tuple[str, str, int, int]] = []
    i = open_idx + 1
    while i < close_idx:
        while i < close_idx and text[i] in " \t,":
            i += 1
        if i >= close_idx:
            break
        # Read key (quoted or unquoted) up to ':'
        key_start = i
        if text[i] in ('"', "'"):
            q = text[i]
            i += 1
            while i < close_idx:
                if q == '"' and text[i] == "\\" and i + 1 < close_idx:
                    i += 2
                    continue
                if q == "'" and text[i] == "'" and i + 1 < close_idx and text[i + 1] == "'":
                    i += 2
                    continue
                if text[i] == q:
                    i += 1
                    break
                i += 1
            key = parse_yaml_scalar(text[key_start:i])
            while i < close_idx and text[i].isspace():
                i += 1
            if i >= close_idx or text[i] != ":":
                return None
        else:
            while i < close_idx and text[i] != ":":
                i += 1
            if i >= close_idx or text[i] != ":":
                return None
            key = text[key_start:i].strip()
        i += 1  # skip ':'
        while i < close_idx and text[i].isspace():
            i += 1
        val_start = i
        if i < close_idx and text[i] in ('"', "'"):
            q = text[i]
            i += 1
            while i < close_idx:
                if q == '"' and text[i] == "\\" and i + 1 < close_idx:
                    i += 2
                    continue
                if q == "'" and text[i] == "'" and i + 1 < close_idx and text[i + 1] == "'":
                    i += 2
                    continue
                if text[i] == q:
                    i += 1
                    break
                i += 1
            val_end = i
        elif i < close_idx and text[i] == "{":
            depth = 0
            while i < close_idx:
                if text[i] == "{":
                    depth += 1
                elif text[i] == "}":
                    depth -= 1
                    if depth == 0:
                        i += 1
                        break
                i += 1
            val_end = i
        else:
            while i < close_idx and text[i] != ",":
                i += 1
            val_end = i
            while val_end > val_start and text[val_end - 1].isspace():
                val_end -= 1
        raw_val = text[val_start:val_end]
        entries.append((key, parse_yaml_scalar(raw_val), val_start, val_end))
        while i < close_idx and text[i].isspace():
            i += 1
        if i < close_idx and text[i] == ",":
            i += 1
    return entries


def mask_yaml_value_line(stripped: str, key: str | None = None, sep: str = ":") -> str:
    """Mask the raw value on a YAML key: value or - KEY=VALUE line without relying on unescaped string matching."""
    if sep == "=" and key is not None:
        return re.sub(
            r'^(\s*-\s*["\']?\s*' + re.escape(key) + r'\s*=\s*).*$',
            r"\1***MASKED***",
            stripped,
        )
    if key is not None:
        return re.sub(
            r'^(\s*(?:-\s*)?["\']?' + re.escape(key) + r'["\']?\s*:\s*).*$',
            r"\1***MASKED***",
            stripped,
        )
    return re.sub(r"^(\s*(?:-\s*)?value\s*:\s*).*$", r"\1***MASKED***", stripped)


def analyze_dockerfile(
    rel_file: str,
    lines: list[str],
    findings: list[Finding],
    discovered_secrets: list[str],
) -> None:
    check_foreign_pkg_domains(rel_file, lines, "Dockerfile", findings)
    logical_lines = parse_dockerfile_logical_lines(lines)

    args_map: dict[str, str] = {}
    stage_aliases: set[str] = set()
    stage_by_alias: dict[str, dict[str, Any]] = {}
    stages: list[dict[str, Any]] = []
    current_stage: dict[str, Any] | None = None

    for line_no, stmt in logical_lines:
        m_inst = RE_DOCKER_INSTRUCTION.match(stmt)
        if not m_inst:
            continue
        inst = m_inst.group(1).upper()
        body = m_inst.group(2).strip()

        if inst == "ARG":
            if "=" in body:
                k, v = body.split("=", 1)
                k = k.strip()
                raw_v = v.strip()
                v_clean = unquote_value(raw_v)
                args_map[k] = v_clean
                if RE_SECRET_KEY.search(k) and not is_placeholder_or_var(v_clean):
                    discovered_secrets.append(v_clean)
                    raw_unquoted = raw_v.strip('"').strip("'")
                    if raw_unquoted and raw_unquoted != v_clean:
                        discovered_secrets.append(raw_unquoted)
                    masked_snippet = re.sub(
                        r"^(\s*ARG\s+" + re.escape(k) + r"\s*=\s*).*$",
                        r"\1***MASKED***",
                        stmt,
                        flags=re.IGNORECASE,
                    )
                    findings.append(
                        Finding(
                            file=rel_file,
                            line=line_no,
                            rule_id="RUDOCK007",
                            severity="critical",
                            context="Dockerfile/ARG",
                            message=f"Захардкоженный секрет в инструкции ARG ({k})",
                            snippet=masked_snippet,
                            recommendation=(
                                "Удалите значение секрета из Dockerfile ARG и передавайте его через "
                                "BuildKit --mount=type=secret или секреты CI/CD."
                            ),
                        )
                    )

        elif inst == "FROM":
            m_from = RE_FROM_PARSE.match(body)
            if not m_from:
                continue
            raw_img = resolve_arg_vars(m_from.group(1), args_map)
            alias = m_from.group(2)
            stage_ctx = f"Dockerfile/FROM({alias})" if alias else "Dockerfile/FROM"
            check_image_reference(
                rel_file=rel_file,
                line_no=line_no,
                raw_ref=raw_img,
                context=stage_ctx,
                snippet=stmt,
                findings=findings,
                stage_aliases=stage_aliases,
            )
            parent_stage = stage_by_alias.get(raw_img.lower())
            if parent_stage is not None:
                inherited_ru_os = parent_stage["ru_os"]
                inherited_users = list(parent_stage["users"])
                is_scratch = parent_stage["is_scratch"]
            else:
                inherited_ru_os = detect_ru_os(raw_img)
                inherited_users = []
                is_scratch = raw_img.strip().lower() == "scratch"

            current_stage = {
                "line": line_no,
                "image": raw_img,
                "alias": alias or "",
                "ru_os": inherited_ru_os,
                "users": inherited_users,
                "is_scratch": is_scratch,
            }
            if alias:
                stage_aliases.add(alias.lower())
                stage_by_alias[alias.lower()] = current_stage
            stages.append(current_stage)

        elif inst == "ENV":
            env_spans = parse_env_pairs_with_spans(body)
            secret_entries: list[tuple[str, str, int, int]] = []
            for k, v, val_start, val_end in env_spans:
                if RE_SECRET_KEY.search(k) and not is_placeholder_or_var(v):
                    secret_entries.append((k, v, val_start, val_end))
                    discovered_secrets.append(v)
                    raw_slice = body[val_start:val_end].strip('"').strip("'")
                    if raw_slice and raw_slice != v:
                        discovered_secrets.append(raw_slice)
            if secret_entries:
                body_offset = m_inst.start(2) + (len(m_inst.group(2)) - len(m_inst.group(2).lstrip()))
                abs_spans = [(body_offset + vs, body_offset + ve) for _, _, vs, ve in secret_entries]
                masked_snippet = mask_spans_in_text(stmt, abs_spans)
                for k, _, _, _ in secret_entries:
                    findings.append(
                        Finding(
                            file=rel_file,
                            line=line_no,
                            rule_id="RUDOCK007",
                            severity="critical",
                            context="Dockerfile/ENV",
                            message=f"Захардкоженный секрет в инструкции ENV ({k})",
                            snippet=masked_snippet,
                            recommendation=(
                                "Не храните пароли, токены и ключи в Dockerfile ENV. "
                                "Передавайте секреты в runtime через Vault, Kubernetes Secrets или CI/CD secrets."
                            ),
                        )
                    )

        elif inst == "USER":
            if current_stage is not None:
                user_val = body.split()[0] if body else ""
                current_stage["users"].append((line_no, user_val, stmt))

        elif inst == "RUN":
            # RUDOCK005: package manager conflict with Russian OS
            if current_stage is not None and current_stage["ru_os"] == "redos":
                if RE_REDOS_CONFLICT_PM.search(body):
                    findings.append(
                        Finding(
                            file=rel_file,
                            line=line_no,
                            rule_id="RUDOCK005",
                            severity="high",
                            context="Dockerfile/RUN",
                            message="Конфликт пакетного менеджера: apt-get/apt/apk поверх РЕД ОС (RPM/dnf)",
                            snippet=stmt,
                            recommendation="Для РЕД ОС используйте dnf или yum вместо apt-get/apk.",
                        )
                    )
            elif current_stage is not None and current_stage["ru_os"] == "astralinux":
                if RE_ASTRA_CONFLICT_PM.search(body):
                    findings.append(
                        Finding(
                            file=rel_file,
                            line=line_no,
                            rule_id="RUDOCK005",
                            severity="high",
                            context="Dockerfile/RUN",
                            message="Конфликт пакетного менеджера: yum/dnf/apk поверх Astra Linux (DEB/apt-get)",
                            snippet=stmt,
                            recommendation="Для Astra Linux используйте apt-get/apt вместо yum/dnf/apk.",
                        )
                    )

            # RUDOCK008: curl|sh or wget|bash without sha256sum
            if RE_PIPE_TO_SHELL.search(body) and not RE_SHA256_CHECK.search(body):
                findings.append(
                    Finding(
                        file=rel_file,
                        line=line_no,
                        rule_id="RUDOCK008",
                        severity="medium",
                        context="Dockerfile/RUN",
                        message="Выполнение удалённого скрипта через curl/wget | sh/bash без проверки sha256sum",
                        snippet=stmt,
                        recommendation=(
                            "Скачивайте установочный артефакт в файл, проверяйте контрольную сумму через "
                            "sha256sum -c или используйте пакет из доверенного внутреннего репозитория РФ."
                        ),
                    )
                )

    # RUDOCK006: check final stage for non-root USER
    if stages:
        final_stage = stages[-1]
        users = final_stage["users"]
        if not users:
            if not final_stage.get("is_scratch", False):
                findings.append(
                    Finding(
                        file=rel_file,
                        line=final_stage["line"],
                        rule_id="RUDOCK006",
                        severity="critical",
                        context="Dockerfile/final-stage",
                        message="Отсутствует непривилегированная инструкция USER в финальной стадии Dockerfile (запуск от root)",
                        snippet=f"FROM {final_stage['image']}",
                        recommendation="Создайте системного пользователя и добавьте USER <non-root-uid> в финальной стадии.",
                    )
                )
        else:
            last_user_line, last_user_val, last_user_stmt = users[-1]
            u_norm = last_user_val.strip().strip('"').strip("'").lower()
            if u_norm in ("root", "0", "0:0", "root:root") or u_norm.startswith(("root:", "0:")):
                findings.append(
                    Finding(
                        file=rel_file,
                        line=last_user_line,
                        rule_id="RUDOCK006",
                        severity="critical",
                        context="Dockerfile/USER",
                        message=f"Финальная стадия Dockerfile завершается с привилегированным пользователем USER {last_user_val}",
                        snippet=last_user_stmt,
                        recommendation="Переключите контейнер на непривилегированного пользователя (например, USER 10001:10001).",
                    )
                )


def analyze_yaml_file(
    rel_file: str,
    ftype: str,
    lines: list[str],
    findings: list[Finding],
    discovered_secrets: list[str],
) -> None:
    check_foreign_pkg_domains(rel_file, lines, ftype, findings)

    in_env_block = False
    env_indent = -1
    pending_k8s_env_name: str | None = None
    pending_k8s_env_value: str | None = None
    pending_k8s_env_val_line = -1
    pending_k8s_env_val_raw = ""
    pending_k8s_env_indent = -1

    def _reset_k8s_pending() -> None:
        nonlocal pending_k8s_env_name, pending_k8s_env_value
        nonlocal pending_k8s_env_val_line, pending_k8s_env_val_raw, pending_k8s_env_indent
        pending_k8s_env_name = None
        pending_k8s_env_value = None
        pending_k8s_env_val_line = -1
        pending_k8s_env_val_raw = ""
        pending_k8s_env_indent = -1

    def _record_secret(raw_val: str, parsed_val: str) -> None:
        discovered_secrets.append(parsed_val)
        raw_clean = raw_val.strip().strip('"').strip("'")
        if raw_clean and raw_clean != parsed_val:
            discovered_secrets.append(raw_clean)

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        code_part = strip_unquoted_comment(line, "#")

        if in_env_block:
            if indent < env_indent:
                in_env_block = False
                env_indent = -1
                _reset_k8s_pending()
            elif indent == env_indent and not stripped.startswith("-"):
                in_env_block = False
                env_indent = -1
                _reset_k8s_pending()
        if (pending_k8s_env_name is not None or pending_k8s_env_value is not None) and indent < pending_k8s_env_indent:
            _reset_k8s_pending()

        # Track environment / env / variables blocks (including inline comments like 'environment: # prod')
        if re.match(r"^(?:environment|env|variables)\s*:\s*(?:#.*)?$", stripped, re.IGNORECASE):
            in_env_block = True
            env_indent = indent
            _reset_k8s_pending()

        # RUDOCK001, RUDOCK002, RUDOCK003 on image:
        m_img = RE_YAML_IMAGE.match(code_part)
        if m_img:
            img_ref = m_img.group(1)
            check_image_reference(
                rel_file=rel_file,
                line_no=idx,
                raw_ref=img_ref,
                context=f"{ftype}/image",
                snippet=stripped,
                findings=findings,
            )

        # RUDOCK006: privileged: true, runAsUser: 0, user: root/0, docker.sock
        if RE_YAML_PRIVILEGED.match(code_part):
            findings.append(
                Finding(
                    file=rel_file,
                    line=idx,
                    rule_id="RUDOCK006",
                    severity="critical",
                    context=f"{ftype}/security",
                    message="Обнаружен запуск контейнера в привилегированном режиме (privileged: true)",
                    snippet=stripped,
                    recommendation="Удалите privileged: true и выдавайте только минимально необходимые Linux capabilities.",
                )
            )
        if RE_YAML_RUN_AS_USER_ZERO.match(code_part):
            findings.append(
                Finding(
                    file=rel_file,
                    line=idx,
                    rule_id="RUDOCK006",
                    severity="critical",
                    context=f"{ftype}/security",
                    message="Обнаружен запуск контейнера от root (runAsUser: 0)",
                    snippet=stripped,
                    recommendation="Установите runAsNonRoot: true и непривилегированный UID (например, runAsUser: 10001).",
                )
            )
        if RE_YAML_USER_ROOT.match(code_part):
            findings.append(
                Finding(
                    file=rel_file,
                    line=idx,
                    rule_id="RUDOCK006",
                    severity="critical",
                    context=f"{ftype}/security",
                    message="Обнаружен явный запуск сервиса от root (user: root / 0)",
                    snippet=stripped,
                    recommendation="Укажите непривилегированного пользователя (например, user: '10001:10001').",
                )
            )
        if RE_DOCKER_SOCK.search(code_part):
            findings.append(
                Finding(
                    file=rel_file,
                    line=idx,
                    rule_id="RUDOCK006",
                    severity="critical",
                    context=f"{ftype}/volumes",
                    message="Проброс /var/run/docker.sock даёт контейнеру root-доступ к хосту",
                    snippet=stripped,
                    recommendation="Удалите монтирование /var/run/docker.sock или используйте rootless-сборку (kaniko/buildah).",
                )
            )

        # RUDOCK007: hardcoded secrets in environment/env/variables
        if in_env_block:
            # New list item at or above pending item indent resets any prior pending K8s env state
            is_list_item = bool(re.match(r"^-\s+", stripped))
            if is_list_item and (pending_k8s_env_name is not None or pending_k8s_env_value is not None):
                if indent <= pending_k8s_env_indent:
                    _reset_k8s_pending()

            # Reset on valueFrom:
            if re.match(r"^(?:-\s*)?valueFrom\s*:", stripped):
                _reset_k8s_pending()
                continue

            # Inline YAML flow map: - {name: DB_PASSWORD, value: "secret"}
            if re.match(r"^-\s*\{.*\}\s*(?:#.*)?$", stripped):
                _reset_k8s_pending()
                flow_entries = parse_yaml_flow_map(stripped)
                if flow_entries is not None:
                    flow_by_key = {k.lower(): (v, vs, ve) for k, v, vs, ve in flow_entries}
                    if "name" in flow_by_key and "value" in flow_by_key and "valuefrom" not in flow_by_key:
                        k = flow_by_key["name"][0]
                        v, vs, ve = flow_by_key["value"]
                        if RE_SECRET_KEY.search(k) and not is_placeholder_or_var(v):
                            _record_secret(stripped[vs:ve], v)
                            findings.append(
                                Finding(
                                    file=rel_file,
                                    line=idx,
                                    rule_id="RUDOCK007",
                                    severity="critical",
                                    context=f"{ftype}/env",
                                    message=f"Захардкоженный секрет в переменной окружения ({k})",
                                    snippet=mask_spans_in_text(stripped, [(vs, ve)]),
                                    recommendation="Перенесите секрет в Kubernetes Secret (valueFrom.secretKeyRef) или внешний Vault.",
                                )
                            )
                continue

            # Form 3 (k8s): - name: KEY / value: VALUE (and value-before-name: - value: VALUE / name: KEY)
            m_k8s_name = re.match(
                r"""^(?:-\s*)?name\s*:\s*["']?([A-Za-z_][A-Za-z0-9_]*)["']?\s*(?:#.*)?$""",
                stripped,
            )
            m_k8s_val = re.match(r"""^(?:-\s*)?value\s*:\s*(.+)$""", stripped)
            # Form 1: - KEY=VALUE or - "KEY=VALUE"
            m_list_item = re.match(r"""^-\s+(.+)$""", stripped)
            # Form 2: KEY: VALUE
            m_map_kv = re.match(r"""^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.+)$""", stripped)

            if m_k8s_name:
                k = m_k8s_name.group(1)
                if not is_list_item and pending_k8s_env_value is not None:
                    v = pending_k8s_env_value
                    val_line = pending_k8s_env_val_line
                    val_raw = pending_k8s_env_val_raw
                    _reset_k8s_pending()
                    if RE_SECRET_KEY.search(k) and not is_placeholder_or_var(v):
                        raw_v_part = re.sub(r"^(?:-\s*)?value\s*:\s*", "", val_raw)
                        _record_secret(raw_v_part, v)
                        findings.append(
                            Finding(
                                file=rel_file,
                                line=val_line,
                                rule_id="RUDOCK007",
                                severity="critical",
                                context=f"{ftype}/env",
                                message=f"Захардкоженный секрет в переменной окружения ({k})",
                                snippet=mask_yaml_value_line(val_raw),
                                recommendation="Перенесите секрет в Kubernetes Secret (valueFrom.secretKeyRef) или внешний Vault.",
                            )
                        )
                else:
                    _reset_k8s_pending()
                    pending_k8s_env_name = k
                    pending_k8s_env_indent = indent
            elif m_k8s_val:
                raw_v_part = m_k8s_val.group(1)
                v = parse_yaml_scalar(raw_v_part)
                if not is_list_item and pending_k8s_env_name is not None:
                    k = pending_k8s_env_name
                    _reset_k8s_pending()
                    if RE_SECRET_KEY.search(k) and not is_placeholder_or_var(v):
                        _record_secret(raw_v_part, v)
                        findings.append(
                            Finding(
                                file=rel_file,
                                line=idx,
                                rule_id="RUDOCK007",
                                severity="critical",
                                context=f"{ftype}/env",
                                message=f"Захардкоженный секрет в переменной окружения ({k})",
                                snippet=mask_yaml_value_line(stripped),
                                recommendation="Перенесите секрет в Kubernetes Secret (valueFrom.secretKeyRef) или внешний Vault.",
                            )
                        )
                elif is_list_item:
                    _reset_k8s_pending()
                    pending_k8s_env_value = v
                    pending_k8s_env_val_line = idx
                    pending_k8s_env_val_raw = stripped
                    pending_k8s_env_indent = indent
            elif m_list_item and "=" in m_list_item.group(1):
                item_body = m_list_item.group(1).strip()
                if item_body and item_body[0] in ('"', "'"):
                    kv_text = parse_yaml_scalar(item_body)
                    k_raw, v_raw = kv_text.split("=", 1)
                    k = k_raw.strip()
                    v = v_raw.strip()
                else:
                    k_raw, v_raw = item_body.split("=", 1)
                    k = k_raw.strip()
                    v = parse_yaml_scalar(v_raw)
                if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", k) and RE_SECRET_KEY.search(k) and not is_placeholder_or_var(v):
                    _record_secret(v_raw, v)
                    findings.append(
                        Finding(
                            file=rel_file,
                            line=idx,
                            rule_id="RUDOCK007",
                            severity="critical",
                            context=f"{ftype}/environment",
                            message=f"Захардкоженный секрет в environment ({k})",
                            snippet=mask_yaml_value_line(stripped, key=k, sep="="),
                            recommendation="Замените литерал на ссылку вида ${VAR} из защищённого хранилища секретов.",
                        )
                    )
            elif m_map_kv and m_map_kv.group(1).lower() not in ("name", "value", "valuefrom"):
                k = m_map_kv.group(1)
                raw_v_part = m_map_kv.group(2)
                v = parse_yaml_scalar(raw_v_part)
                if RE_SECRET_KEY.search(k) and not is_placeholder_or_var(v):
                    _record_secret(raw_v_part, v)
                    findings.append(
                        Finding(
                            file=rel_file,
                            line=idx,
                            rule_id="RUDOCK007",
                            severity="critical",
                            context=f"{ftype}/environment",
                            message=f"Захардкоженный секрет в environment ({k})",
                            snippet=mask_yaml_value_line(stripped, key=k, sep=":"),
                            recommendation="Замените литерал на переменную окружения из защищённого хранилища секретов.",
                        )
                    )

        # RUDOCK008: curl|sh or wget|bash without sha256sum
        if RE_PIPE_TO_SHELL.search(code_part) and not RE_SHA256_CHECK.search(code_part):
            findings.append(
                Finding(
                    file=rel_file,
                    line=idx,
                    rule_id="RUDOCK008",
                    severity="medium",
                    context=f"{ftype}/script",
                    message="Выполнение удалённого скрипта через curl/wget | sh/bash без проверки sha256sum",
                    snippet=stripped,
                    recommendation=(
                        "Скачивайте скрипт в файл, проверяйте контрольную сумму через sha256sum -c "
                        "или используйте пакет из внутреннего доверенного репозитория РФ."
                    ),
                )
            )


def analyze_pkg_config(
    rel_file: str,
    ftype: str,
    lines: list[str],
    findings: list[Finding],
    discovered_secrets: list[str],
) -> None:
    check_foreign_pkg_domains(rel_file, lines, ftype, findings)

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue

        # Check embedded credentials in URLs (pip.conf / .npmrc)
        m_url = RE_URL_CREDS.search(stripped)
        if m_url:
            secret_val = m_url.group(2)
            if not is_placeholder_or_var(secret_val):
                discovered_secrets.append(secret_val)
                findings.append(
                    Finding(
                        file=rel_file,
                        line=idx,
                        rule_id="RUDOCK007",
                        severity="critical",
                        context=ftype,
                        message="Захардкоженные учётные данные в URL конфигурации пакетного менеджера",
                        snippet=RE_URL_CREDS.sub(r"\1***MASKED***\3", stripped),
                        recommendation="Удалите пароль/токен из URL и используйте переменные окружения или keyring/CI secrets.",
                    )
                )

        # Check .npmrc _authToken / _password
        m_npm = RE_NPMRC_AUTH.match(stripped)
        if m_npm:
            secret_val = m_npm.group(2).strip().strip('"').strip("'")
            if not is_placeholder_or_var(secret_val):
                discovered_secrets.append(secret_val)
                findings.append(
                    Finding(
                        file=rel_file,
                        line=idx,
                        rule_id="RUDOCK007",
                        severity="critical",
                        context=ftype,
                        message="Захардкоженный токен или пароль в .npmrc",
                        snippet=RE_NPMRC_AUTH.sub(r"\1***MASKED***", stripped),
                        recommendation="Замените значение на переменную окружения (например, ${_AUTH_TOKEN}).",
                    )
                )


def scrub_all_secrets(findings: list[Finding], secrets: list[str]) -> None:
    valid_secrets = sorted({s for s in secrets if s and len(s) >= 6}, key=len, reverse=True)
    for finding in findings:
        for secret in valid_secrets:
            finding.snippet = finding.snippet.replace(secret, "***MASKED***")
            finding.message = finding.message.replace(secret, "***MASKED***")
        finding.snippet = RE_URL_CREDS.sub(r"\1***MASKED***\3", finding.snippet)


def audit_target(target: Path) -> dict[str, Any]:
    files = collect_target_files(target)
    base_dir = target if target.is_dir() else target.parent
    findings: list[Finding] = []
    discovered_secrets: list[str] = []
    scanned_files: list[dict[str, str]] = []

    for path, ftype in files:
        text, encoding = read_text_auto(path)
        rel_file = path.relative_to(base_dir).as_posix() if path != base_dir else path.name
        scanned_files.append({"file": rel_file, "type": ftype, "encoding": encoding})
        lines = text.splitlines()

        if ftype == "dockerfile":
            analyze_dockerfile(rel_file, lines, findings, discovered_secrets)
        elif ftype in ("compose", "gitverse_ci", "github_ci", "gitlab_ci", "ci", "k8s", "helm"):
            analyze_yaml_file(rel_file, ftype, lines, findings, discovered_secrets)
        elif ftype in ("pip_conf", "npmrc"):
            analyze_pkg_config(rel_file, ftype, lines, findings, discovered_secrets)

    scrub_all_secrets(findings, discovered_secrets)
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.file, f.line, f.rule_id))

    counts_by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    counts_by_rule: dict[str, int] = {}
    for f in findings:
        counts_by_severity[f.severity] = counts_by_severity.get(f.severity, 0) + 1
        counts_by_rule[f.rule_id] = counts_by_rule.get(f.rule_id, 0) + 1

    return {
        "target": target.as_posix(),
        "summary": {
            "files_scanned": len(scanned_files),
            "total_findings": len(findings),
            "by_severity": counts_by_severity,
            "by_rule": dict(sorted(counts_by_rule.items())),
        },
        "scanned_files": scanned_files,
        "findings": [asdict(f) for f in findings],
    }


def render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    sev = s["by_severity"]
    lines = [
        "# Отчёт аудита контейнеров и CI/CD на импортозамещение в РФ",
        "",
        "## Сводка",
        f"- Проверено файлов: **{s['files_scanned']}**",
        f"- Всего замечаний: **{s['total_findings']}**",
        f"- Critical: **{sev.get('critical', 0)}** | High: **{sev.get('high', 0)}** | Medium: **{sev.get('medium', 0)}** | Low: **{sev.get('low', 0)}**",
        "",
    ]

    if s["by_rule"]:
        lines.append("## Распределение по правилам")
        lines.append("| Правило | Количество |")
        lines.append("| --- | ---: |")
        for rule_id, count in s["by_rule"].items():
            lines.append(f"| `{rule_id}` | {count} |")
        lines.append("")

    lines.append("## Найденные замечания")
    if not report["findings"]:
        lines.append("Нарушений не обнаружено.")
    else:
        lines.append("| Критичность | Правило | Файл:строка | Контекст | Описание | Фрагмент | Рекомендация |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for item in report["findings"]:
            loc = f"`{item['file']}:{item['line']}`"
            snippet = item["snippet"].replace("|", "\\|")
            msg = item["message"].replace("|", "\\|")
            rec = item["recommendation"].replace("|", "\\|")
            lines.append(
                f"| `{item['severity']}` | `{item['rule_id']}` | {loc} | `{item['context']}` | "
                f"{msg} | `{snippet}` | {rec} |"
            )

    lines.append("")
    return "\n".join(lines)


def write_reports(report: dict[str, Any], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / "ru_containers_audit.json"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    md_path = out_dir / "ru_containers_audit.md"
    md_path.write_text(render_markdown(report), encoding="utf-8")

    csv_path = out_dir / "ru_containers_audit.csv"
    fieldnames = ["severity", "rule_id", "file", "line", "context", "message", "snippet", "recommendation"]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for item in report["findings"]:
            writer.writerow({k: csv_safe(item.get(k, "")) for k in fieldnames})


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Статический аудитор Docker/Compose/CI/K8s/Helm/pip.conf/.npmrc на импортозамещение в РФ."
    )
    parser.add_argument("--target", required=True, help="Путь к файлу конфигурации или каталогу проекта")
    parser.add_argument("--out-dir", required=True, help="Каталог для сохранения отчётов JSON, Markdown и CSV")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Вернуть код выхода 2, если найдены замечания уровня critical или high",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 1

    target = Path(args.target)
    out_dir = Path(args.out_dir)

    try:
        report = audit_target(target)
        write_reports(report, out_dir)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1

    sev = report["summary"]["by_severity"]
    if args.strict and (sev.get("critical", 0) > 0 or sev.get("high", 0) > 0):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
