#!/usr/bin/env python3
"""Deterministic Chestny ZNAK (GS1 DataMatrix KIZ) validator and FNS XML UPD reconciler."""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from zipfile import BadZipFile

try:
    import openpyxl  # type: ignore
    from openpyxl.utils.exceptions import InvalidFileException  # type: ignore
except ImportError:  # pragma: no cover - optional dependency
    openpyxl = None
    InvalidFileException = ValueError  # type: ignore


GS = "\x1d"
ENCODINGS = ("utf-8-sig", "utf-8", "cp1251", "cp866")

KIZ_COLUMN_ALIASES = (
    "киз", "код маркировки", "км", "код", "datamatrix", "data_matrix",
    "kiz", "cis", "marking_code", "scan", "штрихкод", "номсредиденттов",
)

# GS1 printable ASCII subset (0x21..0x7E)
GS1_SERIAL_RE = re.compile(r"^[\x21-\x7E]{1,20}$")


@dataclass
class KizValidation:
    row_num: int
    raw_code: str
    normalized_code: str
    gtin: str = ""
    serial: str = ""
    canonical_ki: str = ""
    crypto_type: str = ""
    gtin_valid: bool = False
    serial_valid: bool = False
    crypto_valid: bool = False
    is_duplicate: bool = False
    errors: list[str] = field(default_factory=list)

    @property
    def is_valid(self) -> bool:
        return not self.errors


def csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
        return "'" + text
    return text


def normalize_header(header: Any) -> str:
    return re.sub(r"\s+", " ", str(header or "").strip().casefold())


def gs1_gtin14_check_digit(first_13: str) -> int:
    """Compute official GS1 mod-10 check digit for a 14-digit GTIN from its first 13 digits."""
    total = 0
    for idx, ch in enumerate(first_13):
        digit = int(ch)
        weight = 3 if idx % 2 == 0 else 1
        total += digit * weight
    return (10 - (total % 10)) % 10


def verify_gtin14(gtin: str) -> bool:
    if len(gtin) != 14 or not gtin.isdigit():
        return False
    expected = gs1_gtin14_check_digit(gtin[:13])
    return int(gtin[13]) == expected


def normalize_kiz_text(raw: str) -> str:
    text = raw.strip()
    # Replace common escaped GS representations with actual ASCII 0x1D
    text = text.replace("<GS>", GS).replace("\\x1d", GS).replace("\\u001d", GS)
    # Handle human-readable parenthesized GS1 AIs like (01)...(21)...(91)...(92)...
    if text.startswith("(01)"):
        text = re.sub(r"^\(01\)(\d{14})\(21\)", r"01\g<1>21", text)
        text = re.sub(r"\((91|92|93)\)", GS + r"\1", text)
    return text


def validate_kiz_code(raw: str, row_num: int, require_crypto: bool = True) -> KizValidation:
    norm = normalize_kiz_text(raw)
    res = KizValidation(row_num=row_num, raw_code=raw.strip(), normalized_code=norm)

    if not norm:
        res.errors.append("empty_code")
        return res

    # Split by GS separator
    parts = [p for p in norm.split(GS) if p != ""]
    head = parts[0] if parts else ""
    tail_parts = parts[1:] if len(parts) > 1 else []

    # Check AI 01 + 14-digit GTIN
    if not head.startswith("01") or len(head) < 16:
        res.errors.append("missing_ai01_gtin")
        return res

    gtin = head[2:16]
    res.gtin = gtin
    if not gtin.isdigit():
        res.errors.append("invalid_gtin_format")
    elif not verify_gtin14(gtin):
        res.errors.append("invalid_gtin_checksum")
    else:
        res.gtin_valid = True

    # Check AI 21 + serial
    rest = head[16:]
    if not rest.startswith("21") or len(rest) < 3:
        res.errors.append("missing_ai21_serial")
    else:
        serial = rest[2:]
        res.serial = serial
        if len(serial) > 20:
            res.errors.append("serial_too_long")
        elif not GS1_SERIAL_RE.match(serial):
            res.errors.append("invalid_serial_charset")
        else:
            res.serial_valid = True
        res.canonical_ki = f"01{gtin}21{serial}"

    # Check crypto-tail: 91 + 92 OR 93
    has_91 = False
    has_92 = False
    has_93 = False
    for tp in tail_parts:
        if tp.startswith("91") and len(tp) >= 6:
            has_91 = True
        elif tp.startswith("92") and len(tp) >= 10:
            has_92 = True
        elif tp.startswith("93") and len(tp) >= 6:
            has_93 = True

    if has_91 and has_92:
        res.crypto_type = "91+92"
        res.crypto_valid = True
    elif has_93:
        res.crypto_type = "93"
        res.crypto_valid = True
    else:
        if has_91 or has_92:
            res.crypto_type = "incomplete_91_92"
            if require_crypto:
                res.errors.append("incomplete_crypto_tail")
        else:
            res.crypto_type = "none"
            if require_crypto:
                res.errors.append("missing_crypto_tail")

    return res


def decode_bytes(raw_bytes: bytes, path: Path) -> tuple[str, str]:
    for enc in ENCODINGS:
        try:
            return raw_bytes.decode(enc), enc
        except UnicodeDecodeError:
            continue
    raise ValueError(f"Не удалось декодировать файл {path}")


def read_kiz_list(path: Path) -> tuple[list[tuple[int, str]], str]:
    if not path.exists():
        raise FileNotFoundError(f"Файл не найден: {path}")

    suffix = path.suffix.lower()
    if suffix in (".xlsx", ".xlsm"):
        if openpyxl is None:
            raise RuntimeError("Для чтения .xlsx установите openpyxl: pip install openpyxl")
        try:
            wb = openpyxl.load_workbook(path, data_only=True, read_only=True)
        except (BadZipFile, InvalidFileException, KeyError, ET.ParseError, OSError) as exc:
            raise ValueError(f"Не удалось прочитать XLSX-файл {path}: {exc}") from exc
        try:
            ws = wb.active
            if ws is None:
                raise ValueError(f"XLSX-файл не содержит активного листа: {path}")
            rows_iter = ws.iter_rows(values_only=True)
            raw_headers = next(rows_iter, None)
            if not raw_headers:
                raise ValueError(f"Пустой XLSX-файл: {path}")
            headers = [str(h or "").strip() for h in raw_headers]
            col_idx = 0
            for i, h in enumerate(headers):
                if normalize_header(h) in KIZ_COLUMN_ALIASES:
                    col_idx = i
                    break
            items: list[tuple[int, str]] = []
            for r_idx, row in enumerate(rows_iter, start=2):
                if not row or col_idx >= len(row) or row[col_idx] is None:
                    continue
                val = str(row[col_idx]).strip()
                if val:
                    items.append((r_idx, val))
            return items, "xlsx"
        except (BadZipFile, InvalidFileException, KeyError, ET.ParseError, OSError) as exc:
            raise ValueError(f"Ошибка чтения XLSX-файла {path}: {exc}") from exc
        finally:
            wb.close()

    text, enc = decode_bytes(path.read_bytes(), path)
    # Split strictly on CR/LF so ASCII GS (\x1d) is never treated as a line break
    raw_lines = re.split(r"\r?\n", text)
    lines = [ln for ln in raw_lines if ln.strip()]
    if not lines:
        raise ValueError(f"Пустой файл: {path}")

    if suffix == ".txt":
        return [(i, ln.strip()) for i, ln in enumerate(lines, start=1)], f"txt:{enc}"

    # CSV
    sample = "\n".join(lines[:10])
    delimiter = ";" if sample.count(";") >= sample.count(",") else ","
    if sample.count("\t") > max(sample.count(";"), sample.count(",")):
        delimiter = "\t"

    reader = csv.reader(raw_lines, delimiter=delimiter)
    first_row = next(reader, None)
    if not first_row:
        raise ValueError(f"Пустой CSV-файл: {path}")

    norm_first = [normalize_header(c) for c in first_row]
    col_idx = -1
    for i, h in enumerate(norm_first):
        if h in KIZ_COLUMN_ALIASES:
            col_idx = i
            break

    items = []
    if col_idx == -1:
        # Check if first row itself looks like a KIZ (no header)
        if first_row[0].strip().startswith(("01", "(01)")):
            col_idx = 0
            items.append((1, first_row[0].strip()))
            start_row = 2
        else:
            col_idx = 0
            start_row = 2
    else:
        start_row = 2

    for r_idx, row in enumerate(reader, start=start_row):
        if not row or col_idx >= len(row):
            continue
        val = row[col_idx].strip()
        if val:
            items.append((r_idx, val))
    return items, f"csv:{enc}:{delimiter}"


def local_tag_name(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def read_upd_codes(path: Path) -> tuple[list[str], str]:
    if not path.exists():
        raise FileNotFoundError(f"Файл УПД не найден: {path}")

    suffix = path.suffix.lower()
    if suffix == ".xml":
        raw_bytes = path.read_bytes()
        try:
            root = ET.fromstring(raw_bytes)
        except ET.ParseError:
            text, _ = decode_bytes(raw_bytes, path)
            text_clean = re.sub(r'encoding=["\'][^"\']+["\']', 'encoding="utf-8"', text, count=1)
            root = ET.fromstring(text_clean.encode("utf-8"))

        codes: list[str] = []
        for elem in root.iter():
            tag = local_tag_name(elem.tag)
            if tag in ("КИЗ", "НомСредИдентТов"):
                if elem.text and elem.text.strip():
                    codes.append(elem.text.strip())
                # Also check child <КИЗ> inside <НомСредИдентТов> (handled naturally by iter())
        return codes, "xml"

    items, fmt = read_kiz_list(path)
    return [code for _, code in items], fmt


def canonical_from_code(raw: str) -> str:
    v = validate_kiz_code(raw, row_num=0, require_crypto=False)
    if v.canonical_ki:
        return v.canonical_ki
    return normalize_kiz_text(raw).split(GS, 1)[0]


def write_csv_report(out_path: Path, validations: list[KizValidation]) -> None:
    fieldnames = [
        "row_num", "raw_code", "gtin", "serial", "canonical_ki",
        "crypto_type", "gtin_valid", "serial_valid", "crypto_valid",
        "is_duplicate", "status", "errors",
    ]
    with out_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, delimiter=";")
        writer.writeheader()
        for v in validations:
            writer.writerow({
                "row_num": v.row_num,
                "raw_code": csv_safe(v.raw_code),
                "gtin": csv_safe(v.gtin),
                "serial": csv_safe(v.serial),
                "canonical_ki": csv_safe(v.canonical_ki),
                "crypto_type": csv_safe(v.crypto_type),
                "gtin_valid": str(v.gtin_valid),
                "serial_valid": str(v.serial_valid),
                "crypto_valid": str(v.crypto_valid),
                "is_duplicate": str(v.is_duplicate),
                "status": "OK" if v.is_valid else "ERROR",
                "errors": csv_safe(", ".join(v.errors)),
            })


def render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# Аудит кодов маркировки «Честный ЗНАК» (КИЗ)",
        "",
        "## Сводка по сканам ТСД",
        f"- **Всего сканов:** {s['total_scanned']}",
        f"- **Валидных КИЗ:** {s['valid_count']}",
        f"- **С ошибками:** {s['invalid_count']}",
        f"- **Дубликатов (строк):** {s['duplicate_rows']}",
        f"- **Ошибки GTIN (GS1 mod-10 / формат):** {s['invalid_gtin_count']}",
        f"- **Отсутствует / неполный криптохвост (91/92 или 93):** {s['missing_crypto_count']}",
        "",
    ]

    if report.get("upd_reconciliation"):
        r = report["upd_reconciliation"]
        lines.extend([
            "## Сверка с УПД",
            f"- **Кодов в УПД (уникальных):** {r['upd_unique_count']}",
            f"- **Уникальных КИ в ТСД:** {r['tsd_unique_count']}",
            f"- **Совпало:** {r['matched_count']}",
            f"- **Недостача (есть в УПД, нет в ТСД):** {len(r['missing_in_tsd'])}",
            f"- **Излишек / пересорт (есть в ТСД, нет в УПД):** {len(r['extra_in_tsd'])}",
            "",
        ])
        if r["missing_in_tsd"]:
            lines.append("### Недостающие в ТСД КИ (из УПД)")
            for c in r["missing_in_tsd"]:
                lines.append(f"- `{c}`")
            lines.append("")
        if r["extra_in_tsd"]:
            lines.append("### Лишние в ТСД КИ (отсутствуют в УПД)")
            for c in r["extra_in_tsd"]:
                lines.append(f"- `{c}`")
            lines.append("")

    bad = [x for x in report["items"] if x["errors"]]
    lines.append(f"## Проблемные сканы ({len(bad)})")
    if not bad:
        lines.append("- Ошибок валидации КИЗ не обнаружено.")
    else:
        lines.append("| Строка | GTIN | Серийный номер | Криптохвост | Ошибки |")
        lines.append("|---:|---|---|---|---|")
        for item in bad:
            lines.append(
                f"| {item['row_num']} | `{item['gtin']}` | `{item['serial']}` | "
                f"{item['crypto_type']} | {', '.join(item['errors'])} |"
            )
    lines.append("")
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Валидация КИЗ «Честный ЗНАК» (GS1 DataMatrix) и сверка с ФНС XML УПД."
    )
    parser.add_argument("--kiz", required=True, help="Путь к файлу сканов ТСД (.csv, .txt, .xlsx)")
    parser.add_argument("--upd", help="Путь к файлу УПД (.xml или .csv)")
    parser.add_argument("--out-dir", default=".", help="Папка для сохранения отчётов")
    parser.add_argument("--strict", action="store_true", help="Вернуть код выхода 2 при ошибках или расхождениях")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code in (0, None) else 1

    try:
        kiz_path = Path(args.kiz)
        raw_items, kiz_fmt = read_kiz_list(kiz_path)

        validations: list[KizValidation] = []
        seen_keys: Counter[str] = Counter()

        for row_num, raw_code in raw_items:
            v = validate_kiz_code(raw_code, row_num=row_num, require_crypto=True)
            key = v.canonical_ki or v.normalized_code
            seen_keys[key] += 1
            if seen_keys[key] > 1:
                v.is_duplicate = True
                v.errors.append("duplicate_kiz")
            validations.append(v)

        upd_reconciliation: dict[str, Any] | None = None
        upd_fmt: str | None = None
        has_upd_mismatch = False

        if args.upd:
            upd_path = Path(args.upd)
            upd_raw_codes, upd_fmt = read_upd_codes(upd_path)
            upd_canonical_list = [canonical_from_code(c) for c in upd_raw_codes]
            upd_set = set(upd_canonical_list)
            tsd_set = {v.canonical_ki for v in validations if v.canonical_ki}

            matched = sorted(upd_set & tsd_set)
            missing_in_tsd = sorted(upd_set - tsd_set)
            extra_in_tsd = sorted(tsd_set - upd_set)
            has_upd_mismatch = bool(missing_in_tsd or extra_in_tsd)

            upd_reconciliation = {
                "upd_total_tags": len(upd_raw_codes),
                "upd_unique_count": len(upd_set),
                "tsd_unique_count": len(tsd_set),
                "matched_count": len(matched),
                "missing_in_tsd": missing_in_tsd,
                "extra_in_tsd": extra_in_tsd,
            }

        valid_count = sum(1 for v in validations if v.is_valid)
        invalid_count = len(validations) - valid_count
        duplicate_rows = sum(1 for v in validations if v.is_duplicate)
        invalid_gtin_count = sum(
            1 for v in validations
            if "invalid_gtin_checksum" in v.errors or "invalid_gtin_format" in v.errors or "missing_ai01_gtin" in v.errors
        )
        missing_crypto_count = sum(
            1 for v in validations
            if "missing_crypto_tail" in v.errors or "incomplete_crypto_tail" in v.errors
        )

        report: dict[str, Any] = {
            "meta": {
                "kiz_file": str(kiz_path),
                "kiz_format": kiz_fmt,
                "upd_file": str(args.upd) if args.upd else None,
                "upd_format": upd_fmt,
            },
            "summary": {
                "total_scanned": len(validations),
                "valid_count": valid_count,
                "invalid_count": invalid_count,
                "duplicate_rows": duplicate_rows,
                "invalid_gtin_count": invalid_gtin_count,
                "missing_crypto_count": missing_crypto_count,
            },
            "upd_reconciliation": upd_reconciliation,
            "items": [
                {
                    "row_num": v.row_num,
                    "raw_code": v.raw_code,
                    "gtin": v.gtin,
                    "serial": v.serial,
                    "canonical_ki": v.canonical_ki,
                    "crypto_type": v.crypto_type,
                    "gtin_valid": v.gtin_valid,
                    "serial_valid": v.serial_valid,
                    "crypto_valid": v.crypto_valid,
                    "is_duplicate": v.is_duplicate,
                    "is_valid": v.is_valid,
                    "errors": v.errors,
                }
                for v in validations
            ],
        }

        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)

        (out_dir / "kiz_audit.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        (out_dir / "kiz_audit.md").write_text(render_markdown(report), encoding="utf-8")
        write_csv_report(out_dir / "kiz_audit.csv", validations)

        if args.strict and (invalid_count > 0 or has_upd_mismatch):
            return 2
        return 0
    except Exception as exc:
        print(f"Ошибка проверки КИЗ: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
