#!/usr/bin/env python3
"""Deterministic static auditor for Russian GOST TLS configs and X.509 certificates.

Pure Python 3.10+ standard library implementation:
- Built-in ASN.1 DER/PEM TLV X.509 parser (no openssl CLI or cryptography package).
- Detects GOST R 34.10-2012, obsolete GOST R 34.10-2001, RSA key sizes, MD5/SHA-1,
  and Mintsyfry (Russian Trusted CA) certificates.
- Audits Nginx, Apache, and HAProxy TLS server configurations.
- Generates JSON, Markdown, and CSV reports (with CSV Formula Injection protection).
"""

from __future__ import annotations

import argparse
import base64
import csv
import datetime as dt
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from typing import Any

# Supported file extensions
CERT_EXTENSIONS = {".pem", ".crt", ".cer"}
KEY_EXTENSIONS = {".key"}
CONFIG_EXTENSIONS = {".conf", ".cfg"}
SUPPORTED_EXTENSIONS = CERT_EXTENSIONS | KEY_EXTENSIONS | CONFIG_EXTENSIONS
SKIP_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "sample_output",
    ".pytest_cache",
}

# Known X.509 OIDs
OID_NAMES: dict[str, str] = {
    # GOST R 34.10-2012 (current Russian standard)
    "1.2.643.7.1.1.1.1": "GOST R 34.10-2012 (256-bit) Public Key",
    "1.2.643.7.1.1.1.2": "GOST R 34.10-2012 (512-bit) Public Key",
    "1.2.643.7.1.1.3.2": "GOST R 34.10-2012 (256-bit) with Streebog-256",
    "1.2.643.7.1.1.3.3": "GOST R 34.10-2012 (512-bit) with Streebog-512",
    # GOST R 34.10-2001 (obsolete)
    "1.2.643.2.2.19": "GOST R 34.10-2001 Public Key",
    "1.2.643.2.2.3": "GOST R 34.11-94 with GOST R 34.10-2001",
    # RSA / ECDSA / EdDSA
    "1.2.840.113549.1.1.1": "rsaEncryption",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.2.1": "ecPublicKey",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.3.101.112": "Ed25519",
}

GOST_2012_OIDS = {
    "1.2.643.7.1.1.1.1",
    "1.2.643.7.1.1.1.2",
    "1.2.643.7.1.1.3.2",
    "1.2.643.7.1.1.3.3",
}

GOST_2001_OIDS = {
    "1.2.643.2.2.19",
    "1.2.643.2.2.3",
}

WEAK_SIGNATURE_OIDS = {
    "1.2.840.113549.1.1.4",  # md5WithRSAEncryption
    "1.2.840.113549.1.1.5",  # sha1WithRSAEncryption
    "1.2.840.10045.4.1",     # ecdsa-with-SHA1
}

RSA_PUBKEY_OID = "1.2.840.113549.1.1.1"

RDN_OIDS: dict[str, str] = {
    "2.5.4.3": "CN",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "1.2.840.113549.1.9.1": "E",
    # Russian 63-FZ qualified signature OIDs
    "1.2.643.100.1": "OGRN",
    "1.2.643.100.3": "SNILS",
    "1.2.643.100.4": "INNLE",
    "1.2.643.3.131.1.1": "INN",
}

MINTSYFRY_MARKERS = ("russian trusted", "минцифры")

PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN\s+(?:[A-Z0-9 .-]+\s+)?PRIVATE KEY-----",
    re.IGNORECASE,
)

PUBLIC_KEY_RE = re.compile(
    r"-----BEGIN\s+(?:[A-Z0-9 .-]+\s+)?PUBLIC KEY-----",
    re.IGNORECASE,
)

PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----",
    re.MULTILINE,
)

WEAK_PROTOCOL_TOKENS = {
    "sslv2",
    "sslv3",
    "tlsv1",
    "tlsv1.0",
    "tlsv1.1",
    "tlsv10",
    "tlsv11",
}

WEAK_CIPHER_RE = re.compile(
    r"(?:^|[^A-Za-z0-9])(RC4|3DES|DES|NULL|EXPORT|EXP|MD5|ANULL|ENULL)(?:$|[^A-Za-z0-9])",
    re.IGNORECASE,
)

SEVERITY_WEIGHTS = {
    "critical": Decimal("25"),
    "high": Decimal("12"),
    "medium": Decimal("5"),
}


@dataclass
class Asn1Node:
    tag: int
    value: bytes
    children: list[Asn1Node] = field(default_factory=list)


@dataclass
class CertificateInfo:
    file: str
    cert_index: int
    subject_cn: str
    subject_o: str
    subject_dn: str
    issuer_cn: str
    issuer_o: str
    issuer_dn: str
    not_before: str
    not_after: str
    days_left: int
    signature_oid: str
    signature_algorithm: str
    pubkey_oid: str
    pubkey_algorithm: str
    rsa_bits: int | None
    is_gost_2012: bool
    is_gost_2001: bool
    is_mintsyfry_ca: bool
    is_self_signed: bool
    is_ca: bool = False


@dataclass
class Finding:
    rule_id: str
    severity: str
    file: str
    line: int
    title: str
    details: str
    recommendation: str
    evidence: str = ""


# ---------------------------------------------------------------------------
# Pure-stdlib ASN.1 DER TLV decoder
# ---------------------------------------------------------------------------


def _read_tlv(data: bytes, offset: int) -> tuple[Asn1Node, int]:
    """Read a single ASN.1 DER TLV element starting at offset."""
    if offset >= len(data):
        raise ValueError("Unexpected end of ASN.1 DER data")

    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("Truncated ASN.1 length")

    first_len = data[offset]
    offset += 1

    if first_len < 0x80:
        length = first_len
    elif first_len == 0x80:
        raise ValueError("Indefinite ASN.1 length is not supported in DER")
    else:
        num_len_bytes = first_len & 0x7F
        if offset + num_len_bytes > len(data):
            raise ValueError("Truncated multi-byte ASN.1 length")
        length = int.from_bytes(data[offset : offset + num_len_bytes], "big")
        offset += num_len_bytes

    end = offset + length
    if end > len(data):
        raise ValueError("ASN.1 value exceeds buffer length")

    raw_value = data[offset:end]
    is_constructed = bool(tag & 0x20)
    children: list[Asn1Node] = []
    if is_constructed:
        pos = 0
        while pos < len(raw_value):
            child, pos = _read_tlv(raw_value, pos)
            children.append(child)

    return Asn1Node(tag=tag, value=raw_value, children=children), end


def decode_oid(raw: bytes) -> str:
    """Decode ASN.1 OBJECT IDENTIFIER value bytes into dotted string."""
    if not raw:
        raise ValueError("Empty OID bytes")

    # Decode first subidentifier (base-128)
    idx = 0
    first_subid = 0
    while idx < len(raw):
        b = raw[idx]
        idx += 1
        first_subid = (first_subid << 7) | (b & 0x7F)
        if not (b & 0x80):
            break

    if first_subid < 40:
        arcs = [0, first_subid]
    elif first_subid < 80:
        arcs = [1, first_subid - 40]
    else:
        arcs = [2, first_subid - 80]

    val = 0
    in_arc = False
    while idx < len(raw):
        b = raw[idx]
        idx += 1
        val = (val << 7) | (b & 0x7F)
        in_arc = True
        if not (b & 0x80):
            arcs.append(val)
            val = 0
            in_arc = False

    if in_arc:
        raise ValueError("Truncated OID arc")

    return ".".join(str(a) for a in arcs)


def decode_asn1_string(node: Asn1Node) -> str:
    """Decode common X.509 ASN.1 string types."""
    tag = node.tag
    if tag == 0x0C:  # UTF8String
        return node.value.decode("utf-8", errors="replace")
    if tag in (0x13, 0x16, 0x12):  # PrintableString, IA5String, NumericString
        return node.value.decode("ascii", errors="replace")
    if tag == 0x14:  # TeletexString / T61String
        return node.value.decode("latin-1", errors="replace")
    if tag == 0x1E:  # BMPString
        return node.value.decode("utf-16-be", errors="replace")
    if tag == 0x1C:  # UniversalString
        return node.value.decode("utf-32-be", errors="replace")
    return node.value.decode("utf-8", errors="replace")


def decode_asn1_time(node: Asn1Node) -> dt.datetime:
    """Decode UTCTime (0x17) or GeneralizedTime (0x18) into aware UTC datetime."""
    text = node.value.decode("ascii").strip()
    if text.endswith("Z"):
        text = text[:-1]
    # Strip optional fractional seconds if present
    if "." in text:
        text = text.split(".", 1)[0]

    if node.tag == 0x17:  # UTCTime: YYMMDDHHMMSS
        if len(text) == 10:
            text += "00"
        yy = int(text[0:2])
        year = 1900 + yy if yy >= 50 else 2000 + yy
        month = int(text[2:4])
        day = int(text[4:6])
        hour = int(text[6:8])
        minute = int(text[8:10])
        second = int(text[10:12])
        return dt.datetime(year, month, day, hour, minute, second, tzinfo=dt.timezone.utc)

    if node.tag == 0x18:  # GeneralizedTime: YYYYMMDDHHMMSS
        if len(text) == 12:
            text += "00"
        year = int(text[0:4])
        month = int(text[4:6])
        day = int(text[6:8])
        hour = int(text[8:10])
        minute = int(text[10:12])
        second = int(text[12:14])
        return dt.datetime(year, month, day, hour, minute, second, tzinfo=dt.timezone.utc)

    raise ValueError(f"Unsupported ASN.1 time tag: 0x{node.tag:02x}")


def _parse_name(name_node: Asn1Node) -> dict[str, str]:
    """Extract RDN attributes (CN, O, OU, C, ...) and formatted DN."""
    attrs: dict[str, str] = {}
    parts: list[str] = []
    for rdn_set in name_node.children:
        if rdn_set.tag != 0x31:
            continue
        for atv in rdn_set.children:
            if atv.tag != 0x30 or len(atv.children) < 2:
                continue
            oid_node, val_node = atv.children[0], atv.children[1]
            if oid_node.tag != 0x06:
                continue
            oid = decode_oid(oid_node.value)
            key = RDN_OIDS.get(oid, oid)
            val = decode_asn1_string(val_node)
            # Keep the leaf (last) occurrence of repeated RDNs such as CN
            attrs[key] = val
            parts.append(f"{key}={val}")
    attrs["dn"] = ", ".join(parts)
    return attrs


def _extract_rsa_modulus_bits(bit_string_node: Asn1Node) -> int | None:
    """Extract RSA modulus bit length from SubjectPublicKeyInfo BIT STRING."""
    if bit_string_node.tag != 0x03 or len(bit_string_node.value) < 2:
        return None
    unused_bits = bit_string_node.value[0]
    if unused_bits != 0:
        return None
    key_der = bit_string_node.value[1:]
    try:
        rsa_seq, _ = _read_tlv(key_der, 0)
    except ValueError:
        return None
    if rsa_seq.tag != 0x30 or not rsa_seq.children:
        return None
    modulus_node = rsa_seq.children[0]
    if modulus_node.tag != 0x02 or not modulus_node.value:
        return None
    mod_bytes = modulus_node.value.lstrip(b"\x00")
    if not mod_bytes:
        return None
    return int.from_bytes(mod_bytes, "big").bit_length()


def _extract_is_ca(tbs: Asn1Node, start_idx: int) -> bool:
    """Parse X.509 v3 BasicConstraints (OID 2.5.29.19) to detect cA=TRUE."""
    for child in tbs.children[start_idx:]:
        if child.tag != 0xA3 or not child.children:
            continue
        ext_seq = child.children[0]
        if ext_seq.tag != 0x30:
            continue
        for ext in ext_seq.children:
            if ext.tag != 0x30 or len(ext.children) < 2:
                continue
            if ext.children[0].tag != 0x06:
                continue
            if decode_oid(ext.children[0].value) != "2.5.29.19":
                continue
            extn_val = ext.children[-1]
            if extn_val.tag != 0x04 or not extn_val.value:
                continue
            try:
                bc_seq, _ = _read_tlv(extn_val.value, 0)
            except ValueError:
                continue
            if bc_seq.tag == 0x30 and bc_seq.children:
                first = bc_seq.children[0]
                if first.tag == 0x01 and first.value and first.value != b"\x00":
                    return True
    return False


def parse_x509_der(
    der_bytes: bytes,
    file_label: str,
    cert_index: int,
    as_of_date: dt.date,
) -> CertificateInfo:
    """Parse X.509 certificate DER bytes using pure-stdlib ASN.1 TLV decoder."""
    root, _ = _read_tlv(der_bytes, 0)
    if root.tag != 0x30 or len(root.children) < 3:
        raise ValueError("Invalid X.509 Certificate SEQUENCE")

    tbs = root.children[0]
    outer_sig_alg = root.children[1]
    if tbs.tag != 0x30 or len(tbs.children) < 6:
        raise ValueError("Invalid TBSCertificate SEQUENCE")

    idx = 0
    if tbs.children[idx].tag == 0xA0:  # optional explicit version [0]
        idx += 1

    # serialNumber = tbs.children[idx]
    idx += 1
    tbs_sig_alg = tbs.children[idx]
    idx += 1
    issuer_node = tbs.children[idx]
    idx += 1
    validity_node = tbs.children[idx]
    idx += 1
    subject_node = tbs.children[idx]
    idx += 1
    spki_node = tbs.children[idx]

    # Signature OID (prefer outer signatureAlgorithm, fallback to tbs signature)
    sig_oid = ""
    for alg_node in (outer_sig_alg, tbs_sig_alg):
        if alg_node.tag == 0x30 and alg_node.children and alg_node.children[0].tag == 0x06:
            sig_oid = decode_oid(alg_node.children[0].value)
            break

    # Validity
    if validity_node.tag != 0x30 or len(validity_node.children) < 2:
        raise ValueError("Invalid Validity SEQUENCE")
    not_before_dt = decode_asn1_time(validity_node.children[0])
    not_after_dt = decode_asn1_time(validity_node.children[1])
    days_left = (not_after_dt.date() - as_of_date).days

    # Issuer & Subject
    issuer = _parse_name(issuer_node)
    subject = _parse_name(subject_node)

    # SubjectPublicKeyInfo
    pubkey_oid = ""
    rsa_bits: int | None = None
    if spki_node.tag == 0x30 and len(spki_node.children) >= 2:
        alg_seq = spki_node.children[0]
        pub_bits = spki_node.children[1]
        if alg_seq.tag == 0x30 and alg_seq.children and alg_seq.children[0].tag == 0x06:
            pubkey_oid = decode_oid(alg_seq.children[0].value)
        if pubkey_oid == RSA_PUBKEY_OID:
            rsa_bits = _extract_rsa_modulus_bits(pub_bits)

    is_gost_2012 = (sig_oid in GOST_2012_OIDS) or (pubkey_oid in GOST_2012_OIDS)
    is_gost_2001 = (sig_oid in GOST_2001_OIDS) or (pubkey_oid in GOST_2001_OIDS)

    issuer_names = " ".join(
        [
            issuer.get("CN", ""),
            issuer.get("O", ""),
            issuer.get("dn", ""),
        ]
    ).lower()
    is_mintsyfry_ca = any(marker in issuer_names for marker in MINTSYFRY_MARKERS)

    is_self_signed = bool(issuer.get("dn")) and (issuer.get("dn") == subject.get("dn"))
    is_ca = _extract_is_ca(tbs, idx + 1)

    return CertificateInfo(
        file=file_label,
        cert_index=cert_index,
        subject_cn=subject.get("CN", ""),
        subject_o=subject.get("O", ""),
        subject_dn=subject.get("dn", ""),
        issuer_cn=issuer.get("CN", ""),
        issuer_o=issuer.get("O", ""),
        issuer_dn=issuer.get("dn", ""),
        not_before=not_before_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        not_after=not_after_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        days_left=days_left,
        signature_oid=sig_oid,
        signature_algorithm=OID_NAMES.get(sig_oid, sig_oid or "unknown"),
        pubkey_oid=pubkey_oid,
        pubkey_algorithm=OID_NAMES.get(pubkey_oid, pubkey_oid or "unknown"),
        rsa_bits=rsa_bits,
        is_gost_2012=is_gost_2012,
        is_gost_2001=is_gost_2001,
        is_mintsyfry_ca=is_mintsyfry_ca,
        is_self_signed=is_self_signed,
        is_ca=is_ca,
    )


# ---------------------------------------------------------------------------
# Pure-stdlib ASN.1 DER/PEM synthetic X.509 builder (for examples & tests)
# ---------------------------------------------------------------------------


def _der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    len_bytes = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(len_bytes)]) + len_bytes


def _der_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(value)) + value


def _der_int(value: int) -> bytes:
    if value == 0:
        raw = b"\x00"
    else:
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
    return _der_tlv(0x02, raw)


def _der_oid(oid_str: str) -> bytes:
    parts = [int(p) for p in oid_str.split(".")]
    if len(parts) < 2:
        raise ValueError(f"Invalid OID: {oid_str}")

    def _enc_base128(n: int) -> bytes:
        if n == 0:
            return b"\x00"
        out = [n & 0x7F]
        n >>= 7
        while n:
            out.append((n & 0x7F) | 0x80)
            n >>= 7
        return bytes(reversed(out))

    body = bytearray(_enc_base128(parts[0] * 40 + parts[1]))
    for arc in parts[2:]:
        body.extend(_enc_base128(arc))
    return _der_tlv(0x06, bytes(body))


def _der_name(cn: str, org: str = "", country: str = "RU") -> bytes:
    rdns: list[bytes] = []
    if country:
        atv = _der_tlv(0x30, _der_oid("2.5.4.6") + _der_tlv(0x13, country.encode("ascii")))
        rdns.append(_der_tlv(0x31, atv))
    if org:
        atv = _der_tlv(0x30, _der_oid("2.5.4.10") + _der_tlv(0x0C, org.encode("utf-8")))
        rdns.append(_der_tlv(0x31, atv))
    if cn:
        atv = _der_tlv(0x30, _der_oid("2.5.4.3") + _der_tlv(0x0C, cn.encode("utf-8")))
        rdns.append(_der_tlv(0x31, atv))
    return _der_tlv(0x30, b"".join(rdns))


def _der_time(d: dt.datetime) -> bytes:
    utc = d.astimezone(dt.timezone.utc)
    if 1950 <= utc.year <= 2049:
        return _der_tlv(0x17, utc.strftime("%y%m%d%H%M%SZ").encode("ascii"))
    return _der_tlv(0x18, utc.strftime("%Y%m%d%H%M%SZ").encode("ascii"))


def build_synthetic_x509_der(
    *,
    subject_cn: str,
    subject_o: str = "Example RU Org",
    issuer_cn: str,
    issuer_o: str = "Russian Trusted Sub CA",
    not_before: dt.datetime,
    not_after: dt.datetime,
    signature_oid: str = "1.2.643.7.1.1.3.2",
    pubkey_oid: str = "1.2.643.7.1.1.1.1",
    rsa_bits: int | None = None,
    serial: int = 1001,
    is_ca: bool = False,
) -> bytes:
    """Build a syntactically valid ASN.1 DER X.509 v3 certificate for tests/examples."""
    version = _der_tlv(0xA0, _der_int(2))  # v3
    serial_der = _der_int(serial)
    if signature_oid in GOST_2012_OIDS or signature_oid in GOST_2001_OIDS:
        sig_alg = _der_tlv(0x30, _der_oid(signature_oid))
    else:
        sig_alg = _der_tlv(0x30, _der_oid(signature_oid) + _der_tlv(0x05, b""))
    issuer_der = _der_name(issuer_cn, issuer_o)
    validity_der = _der_tlv(0x30, _der_time(not_before) + _der_time(not_after))
    subject_der = _der_name(subject_cn, subject_o)

    if pubkey_oid == RSA_PUBKEY_OID:
        pub_alg = _der_tlv(0x30, _der_oid(pubkey_oid) + _der_tlv(0x05, b""))
        bits = rsa_bits or 2048
        # Build synthetic modulus with exact requested bit length
        modulus = (1 << (bits - 1)) | 1
        rsa_pub_seq = _der_tlv(0x30, _der_int(modulus) + _der_int(65537))
        pub_bit_string = _der_tlv(0x03, b"\x00" + rsa_pub_seq)
    elif pubkey_oid == "1.2.643.7.1.1.1.1":
        # RFC 7091 GostR3410-2012-PublicKeyParameters (256-bit: paramSetA + Streebog-256)
        gost_params = _der_tlv(0x30, _der_oid("1.2.643.7.1.2.1.1.1") + _der_oid("1.2.643.7.1.1.2.2"))
        pub_alg = _der_tlv(0x30, _der_oid(pubkey_oid) + gost_params)
        pub_octet = _der_tlv(0x04, b"\xAB" * 64)
        pub_bit_string = _der_tlv(0x03, b"\x00" + pub_octet)
    elif pubkey_oid == "1.2.643.7.1.1.1.2":
        # RFC 7091 GostR3410-2012-PublicKeyParameters (512-bit: paramSetA + Streebog-512)
        gost_params = _der_tlv(0x30, _der_oid("1.2.643.7.1.2.1.2.1") + _der_oid("1.2.643.7.1.1.2.3"))
        pub_alg = _der_tlv(0x30, _der_oid(pubkey_oid) + gost_params)
        pub_octet = _der_tlv(0x04, b"\xAB" * 128)
        pub_bit_string = _der_tlv(0x03, b"\x00" + pub_octet)
    elif pubkey_oid == "1.2.643.2.2.19":
        # RFC 4491 GostR3410-2001-PublicKeyParameters SEQUENCE (CryptoPro-A + GOST R 34.11-94)
        gost2001_params = _der_tlv(0x30, _der_oid("1.2.643.2.2.35.1") + _der_oid("1.2.643.2.2.30.1"))
        pub_alg = _der_tlv(0x30, _der_oid(pubkey_oid) + gost2001_params)
        pub_bit_string = _der_tlv(0x03, b"\x00" + _der_tlv(0x04, b"\xAB" * 64))
    else:
        pub_alg = _der_tlv(0x30, _der_oid(pubkey_oid) + _der_tlv(0x05, b""))
        # 64-byte synthetic EC public key payload
        pub_bit_string = _der_tlv(0x03, b"\x00" + _der_tlv(0x04, b"\xAB" * 64))

    spki = _der_tlv(0x30, pub_alg + pub_bit_string)
    ext_block = b""
    if is_ca:
        bc_val = _der_tlv(0x30, _der_tlv(0x01, b"\xFF"))
        bc_ext = _der_tlv(0x30, _der_oid("2.5.29.19") + _der_tlv(0x01, b"\xFF") + _der_tlv(0x04, bc_val))
        ext_block = _der_tlv(0xA3, _der_tlv(0x30, bc_ext))

    tbs = _der_tlv(
        0x30,
        version + serial_der + sig_alg + issuer_der + validity_der + subject_der + spki + ext_block,
    )
    sig_len = 128 if signature_oid == "1.2.643.7.1.1.3.3" else 64
    sig_value = _der_tlv(0x03, b"\x00" + (b"\xCD" * sig_len))
    return _der_tlv(0x30, tbs + sig_alg + sig_value)


def build_synthetic_x509_pem(**kwargs: Any) -> str:
    """Build a syntactically valid PEM-encoded X.509 certificate."""
    der = build_synthetic_x509_der(**kwargs)
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n"


# ---------------------------------------------------------------------------
# Helpers: encoding, CSV sanitization, Decimal math
# ---------------------------------------------------------------------------


def sanitize_csv_cell(value: object) -> str:
    """Prevent CSV Formula Injection (Excel / LibreOffice Calc)."""
    text = "" if value is None else str(value)
    stripped = text.lstrip(" ")
    if stripped and stripped[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    if text and text[0] in ("\t", "\r"):
        return "'" + text
    return text


def quantize_pct(value: Decimal) -> Decimal:
    return value.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def read_text_with_fallback(path: Path) -> str:
    raw = path.read_bytes()
    for enc in ("utf-8-sig", "utf-8", "cp1251", "cp866"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def collect_target_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix.lower() in SUPPORTED_EXTENSIONS else []

    files: list[Path] = []
    for path in sorted(target.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() in SUPPORTED_EXTENSIONS:
            files.append(path)
    return files


# ---------------------------------------------------------------------------
# Auditing logic: Certificates (GTLS001, GTLS002, GTLS004, GTLS005)
# ---------------------------------------------------------------------------


def audit_certificate_file(
    path: Path,
    rel_label: str,
    as_of_date: dt.date,
    warn_days: int,
    certificates: list[CertificateInfo],
    findings: list[Finding],
) -> list[CertificateInfo]:
    """Parse and audit a .pem / .crt / .cer file."""
    raw_bytes = path.read_bytes()
    parsed_in_file: list[CertificateInfo] = []

    # Check if text PEM or binary DER
    is_pem_text = b"-----BEGIN " in raw_bytes
    if is_pem_text:
        text = read_text_with_fallback(path)
        # GTLS004: committed private key
        for line_no, line in enumerate(text.splitlines(), start=1):
            if PRIVATE_KEY_RE.search(line):
                findings.append(
                    Finding(
                        rule_id="GTLS004",
                        severity="critical",
                        file=rel_label,
                        line=line_no,
                        title="Обнаружен приватный ключ в репозитории",
                        details="Файл содержит блок приватного ключа (-----BEGIN *PRIVATE KEY-----). Приватные ключи нельзя хранить в git или публичных артефактах.",
                        recommendation="Удалите приватный ключ из файла и истории git, перевыпустите сертификат и перенесите ключ в Vault / защищённое хранилище (или HSM/Рутокен).",
                        evidence=line.strip()[:80],
                    )
                )

        # Parse all PEM certificates in bundle
        for idx, match in enumerate(PEM_CERT_RE.finditer(text), start=1):
            line_no = text[: match.start()].count("\n") + 1
            b64_body = re.sub(r"\s+", "", match.group(1))
            try:
                der_bytes = base64.b64decode(b64_body, validate=False)
                cert = parse_x509_der(der_bytes, rel_label, idx, as_of_date)
                parsed_in_file.append(cert)
                certificates.append(cert)
                _evaluate_cert_rules(cert, line_no, as_of_date, warn_days, findings)
            except Exception as exc:
                findings.append(
                    Finding(
                        rule_id="GTLS002",
                        severity="critical",
                        file=rel_label,
                        line=line_no,
                        title="Некорректная ASN.1 DER структура X.509 сертификата",
                        details=f"Не удалось разобрать сертификат #{idx}: {exc}",
                        recommendation="Проверьте целостность PEM/DER сертификата и переэкспортируйте его.",
                        evidence=f"cert #{idx}",
                    )
                )
    elif raw_bytes.startswith(b"\x30"):
        # Raw DER certificate (.cer / .crt)
        try:
            cert = parse_x509_der(raw_bytes, rel_label, 1, as_of_date)
            parsed_in_file.append(cert)
            certificates.append(cert)
            _evaluate_cert_rules(cert, 1, as_of_date, warn_days, findings)
        except Exception as exc:
            findings.append(
                Finding(
                    rule_id="GTLS002",
                    severity="critical",
                    file=rel_label,
                    line=1,
                    title="Некорректный бинарный DER сертификат",
                    details=f"Не удалось разобрать DER сертификат: {exc}",
                    recommendation="Проверьте формат файла (.cer/.crt) и переэкспортируйте сертификат.",
                    evidence="binary DER",
                )
            )

    # GTLS005: Incomplete PEM chain or broken chain linkage in .pem / .crt bundle
    if path.suffix.lower() in {".pem", ".crt"}:
        if len(parsed_in_file) == 1:
            leaf = parsed_in_file[0]
            if not leaf.is_self_signed and leaf.issuer_dn and leaf.subject_dn:
                findings.append(
                    Finding(
                        rule_id="GTLS005",
                        severity="high",
                        file=rel_label,
                        line=1,
                        title="Неполная цепочка сертификатов (отсутствует промежуточный УЦ)",
                        details=(
                            f"Файл {rel_label} содержит только конечный сертификат "
                            f"(Subject: {leaf.subject_cn or leaf.subject_dn}, Issuer: {leaf.issuer_cn or leaf.issuer_dn}) "
                            f"без промежуточного сертификата УЦ в цепочке (fullchain)."
                        ),
                        recommendation="Объедините конечный сертификат и сертификат промежуточного УЦ (например, Russian Trusted Sub CA) в один PEM-файл (leaf + intermediate).",
                        evidence=f"certs_in_file=1, issuer={leaf.issuer_cn or leaf.issuer_dn}",
                    )
                )
        elif len(parsed_in_file) >= 2:
            # Multi-root CA trust bundle: all certificates are CA certs (self-signed or BasicConstraints cA=TRUE)
            is_ca_trust_bundle = all(c.is_self_signed or c.is_ca for c in parsed_in_file)
            if not is_ca_trust_bundle:
                for i in range(len(parsed_in_file) - 1):
                    child_cert = parsed_in_file[i]
                    parent_cert = parsed_in_file[i + 1]
                    if child_cert.issuer_dn != parent_cert.subject_dn:
                        findings.append(
                            Finding(
                                rule_id="GTLS005",
                                severity="high",
                                file=rel_label,
                                line=1,
                                title="Нарушена связность цепочки сертификатов в PEM-файле",
                                details=(
                                    f"Сертификат #{child_cert.cert_index} (Issuer: '{child_cert.issuer_dn}') "
                                    f"не соответствует Subject следующего сертификата #{parent_cert.cert_index} ('{parent_cert.subject_dn}')."
                                ),
                                recommendation="Проверьте порядок и состав цепочки в PEM-файле: каждый следующий сертификат должен быть издателем предыдущего (leaf -> intermediate -> root).",
                                evidence=f"cert[{i}].issuer != cert[{i + 1}].subject",
                            )
                        )

    return parsed_in_file


def audit_key_file(
    path: Path,
    rel_label: str,
    findings: list[Finding],
) -> None:
    """Audit a .key file for committed private keys (GTLS004)."""
    text = read_text_with_fallback(path)
    matched = False
    for line_no, line in enumerate(text.splitlines(), start=1):
        if PRIVATE_KEY_RE.search(line):
            matched = True
            findings.append(
                Finding(
                    rule_id="GTLS004",
                    severity="critical",
                    file=rel_label,
                    line=line_no,
                    title="Обнаружен приватный ключ в репозитории",
                    details="Файл .key содержит блок приватного ключа (-----BEGIN *PRIVATE KEY-----). Приватные ключи нельзя хранить в git или публичных артефактах.",
                    recommendation="Удалите файл приватного ключа из репозитория и истории git, перевыпустите сертификат и перенесите ключ в Vault / защищённое хранилище (или HSM/Рутокен).",
                    evidence=line.strip()[:80],
                )
            )
    if not matched and text.strip():
        if PUBLIC_KEY_RE.search(text):
            return
        findings.append(
            Finding(
                rule_id="GTLS004",
                severity="critical",
                file=rel_label,
                line=1,
                title="Обнаружен файл приватного ключа (.key) в репозитории",
                details=f"В проверяемом каталоге найден файл с расширением .key ({rel_label}). Приватные ключи не должны храниться в репозитории.",
                recommendation="Удалите файл .key из репозитория и истории git, перевыпустите сертификат и перенесите ключ в защищённое хранилище.",
                evidence=f"key file: {rel_label}",
            )
        )


def _evaluate_cert_rules(
    cert: CertificateInfo,
    line_no: int,
    as_of_date: dt.date,
    warn_days: int,
    findings: list[Finding],
) -> None:
    not_before_date = dt.date.fromisoformat(cert.not_before[:10])

    # GTLS001: validity & expiry
    if not_before_date > as_of_date:
        findings.append(
            Finding(
                rule_id="GTLS001",
                severity="critical",
                file=cert.file,
                line=line_no,
                title="Сертификат ещё не вступил в силу",
                details=(
                    f"Сертификат '{cert.subject_cn or cert.subject_dn}' действителен с "
                    f"{cert.not_before} (дата проверки: {as_of_date.isoformat()})."
                ),
                recommendation="Проверьте системное время сервера и дату начала действия сертификата.",
                evidence=f"not_before={cert.not_before}",
            )
        )
    elif cert.days_left < 0:
        findings.append(
            Finding(
                rule_id="GTLS001",
                severity="critical",
                file=cert.file,
                line=line_no,
                title="Срок действия сертификата истёк",
                details=(
                    f"Сертификат '{cert.subject_cn or cert.subject_dn}' истёк "
                    f"{cert.not_after} ({abs(cert.days_left)} дн. назад на дату {as_of_date.isoformat()})."
                ),
                recommendation="Немедленно перевыпустите и установите актуальный сертификат (для РФ: ГОСТ Р 34.10-2012 / УЦ Минцифры).",
                evidence=f"not_after={cert.not_after}, days_left={cert.days_left}",
            )
        )
    elif cert.days_left <= 7:
        findings.append(
            Finding(
                rule_id="GTLS001",
                severity="critical",
                file=cert.file,
                line=line_no,
                title="Критически малый остаток срока действия сертификата (<= 7 дней)",
                details=(
                    f"Сертификат '{cert.subject_cn or cert.subject_dn}' истекает "
                    f"{cert.not_after} (осталось {cert.days_left} дн.)."
                ),
                recommendation="Срочно выполните ротацию сертификата во избежание простоя TLS.",
                evidence=f"not_after={cert.not_after}, days_left={cert.days_left}",
            )
        )
    elif 8 <= cert.days_left <= warn_days:
        findings.append(
            Finding(
                rule_id="GTLS001",
                severity="high",
                file=cert.file,
                line=line_no,
                title=f"Скоро истекает срок действия сертификата (<= {warn_days} дней)",
                details=(
                    f"Сертификат '{cert.subject_cn or cert.subject_dn}' истекает "
                    f"{cert.not_after} (осталось {cert.days_left} дн.)."
                ),
                recommendation="Запланируйте плановый перевыпуск сертификата заранее.",
                evidence=f"not_after={cert.not_after}, days_left={cert.days_left}",
            )
        )

    # GTLS002: obsolete / weak X.509 cryptography
    if cert.is_gost_2001:
        findings.append(
            Finding(
                rule_id="GTLS002",
                severity="critical",
                file=cert.file,
                line=line_no,
                title="Устаревший алгоритм ГОСТ Р 34.10-2001",
                details=(
                    f"Сертификат '{cert.subject_cn or cert.subject_dn}' использует устаревший "
                    f"ГОСТ Р 34.10-2001 (sig={cert.signature_oid}, pubkey={cert.pubkey_oid})."
                ),
                recommendation="Перейдите на ГОСТ Р 34.10-2012 (256/512 бит, OID 1.2.643.7.1.1.1.1 / 1.2.643.7.1.1.3.2).",
                evidence=f"sig={cert.signature_oid}, pubkey={cert.pubkey_oid}",
            )
        )

    if cert.signature_oid in WEAK_SIGNATURE_OIDS:
        findings.append(
            Finding(
                rule_id="GTLS002",
                severity="critical",
                file=cert.file,
                line=line_no,
                title="Слабый алгоритм подписи сертификата (MD5/SHA-1)",
                details=(
                    f"Сертификат '{cert.subject_cn or cert.subject_dn}' подписан слабым "
                    f"алгоритмом {cert.signature_algorithm} ({cert.signature_oid})."
                ),
                recommendation="Перевыпустите сертификат с подписью ГОСТ Р 34.10-2012 (Streebog) или SHA-256/SHA-384.",
                evidence=f"signature_oid={cert.signature_oid}",
            )
        )

    if cert.rsa_bits is not None and cert.rsa_bits < 2048:
        findings.append(
            Finding(
                rule_id="GTLS002",
                severity="critical",
                file=cert.file,
                line=line_no,
                title=f"Недостаточная длина ключа RSA ({cert.rsa_bits} бит < 2048)",
                details=(
                    f"Сертификат '{cert.subject_cn or cert.subject_dn}' использует RSA ключ длиной "
                    f"{cert.rsa_bits} бит, что ниже минимально допустимых 2048 бит."
                ),
                recommendation="Перевыпустите сертификат с RSA >= 2048 бит (или перейдите на ГОСТ Р 34.10-2012 / ECDSA P-256).",
                evidence=f"rsa_bits={cert.rsa_bits}",
            )
        )


# ---------------------------------------------------------------------------
# Auditing logic: Server TLS configs (GTLS003, GTLS004, GTLS005, GTLS006)
# ---------------------------------------------------------------------------


def _strip_comment(line: str) -> str:
    """Strip # comments outside quotes."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:idx]
    return line


def _check_weak_protocols_and_ciphers(
    rel_label: str,
    lines: list[str],
    findings: list[Finding],
) -> None:
    """Detect GTLS003 across Nginx, Apache, and HAProxy config lines."""
    for line_no, raw_line in enumerate(lines, start=1):
        # GTLS004: private key pasted into config
        if PRIVATE_KEY_RE.search(raw_line):
            findings.append(
                Finding(
                    rule_id="GTLS004",
                    severity="critical",
                    file=rel_label,
                    line=line_no,
                    title="Обнаружен приватный ключ внутри файла конфигурации",
                    details="В конфигурации найден блок приватного ключа (-----BEGIN *PRIVATE KEY-----).",
                    recommendation="Вынесите приватный ключ в защищённое хранилище с правами 0600 вне git и перевыпустите сертификат.",
                    evidence=raw_line.strip()[:80],
                )
            )

        line = _strip_comment(raw_line).strip()
        if not line:
            continue

        # 1) Protocol directives: Nginx ssl_protocols, Apache SSLProtocol, HAProxy ssl-default-bind-options / bind ... ssl
        proto_match = re.match(
            r"^(ssl_protocols|SSLProtocol)\s+(.+?);?$",
            line,
            re.IGNORECASE,
        )
        if proto_match:
            proto_val = proto_match.group(2)
            weak_found: list[str] = []
            for tok in re.split(r"[\s,;]+", proto_val):
                t = tok.strip().strip("\"'")
                if not t or t.startswith("-") or t.lower().startswith("no-"):
                    continue
                t_clean = t.lstrip("+").lower()
                if t_clean in WEAK_PROTOCOL_TOKENS:
                    weak_found.append(t)
            if weak_found:
                findings.append(
                    Finding(
                        rule_id="GTLS003",
                        severity="critical",
                        file=rel_label,
                        line=line_no,
                        title="Включены устаревшие протоколы SSL/TLS",
                        details=f"Обнаружены небезопасные протоколы: {', '.join(weak_found)}.",
                        recommendation="Оставьте только TLSv1.2 и TLSv1.3 (например: ssl_protocols TLSv1.2 TLSv1.3;).",
                        evidence=line[:120],
                    )
                )

        # HAProxy ssl-min-ver SSLv3 / TLSv1.0 / TLSv1.1 or force-sslv3 / force-tlsv10 / force-tlsv11
        if re.search(r"\b(force-sslv3|force-tlsv10|force-tlsv11)\b", line, re.IGNORECASE) or re.search(
            r"\bssl-min-ver\s+(SSLv3|TLSv1\.0|TLSv1\.1)\b", line, re.IGNORECASE
        ):
            findings.append(
                Finding(
                    rule_id="GTLS003",
                    severity="critical",
                    file=rel_label,
                    line=line_no,
                    title="Включён устаревший протокол TLS в HAProxy",
                    details="Директива HAProxy разрешает SSLv3/TLSv1.0/TLSv1.1.",
                    recommendation="Установите ssl-min-ver TLSv1.2 и удалите force-sslv3/force-tlsv10/force-tlsv11.",
                    evidence=line[:120],
                )
            )

        # 2) Cipher directives: Nginx ssl_ciphers, Apache SSLCipherSuite, HAProxy ssl-default-bind-ciphers / ciphers
        cipher_match = re.match(
            r"^(ssl_ciphers|SSLCipherSuite|ssl-default-bind-ciphers|ssl-default-server-ciphers)\s+(.+?);?$",
            line,
            re.IGNORECASE,
        )
        if not cipher_match and re.search(r"\bciphers\s+\S+", line, re.IGNORECASE) and re.match(
            r"^\s*bind\b", line, re.IGNORECASE
        ):
            m_bind = re.search(r"\bciphers\s+([^\s;]+)", line, re.IGNORECASE)
            cipher_val = m_bind.group(1) if m_bind else ""
        elif cipher_match:
            cipher_val = cipher_match.group(2)
        else:
            cipher_val = ""

        if cipher_val:
            cleaned = cipher_val.strip().strip("\"'")
            weak_ciphers: list[str] = []
            for tok in re.split(r"[:,\s;]+", cleaned):
                t = tok.strip().strip("\"'")
                if not t or t.startswith("!") or t.startswith("-"):
                    continue
                if WEAK_CIPHER_RE.search(t):
                    weak_ciphers.append(t)
            if weak_ciphers:
                findings.append(
                    Finding(
                        rule_id="GTLS003",
                        severity="critical",
                        file=rel_label,
                        line=line_no,
                        title="Обнаружены слабые шифры TLS",
                        details=f"В списке шифров разрешены небезопасные наборы: {', '.join(weak_ciphers)}.",
                        recommendation="Исключите RC4, 3DES, DES, NULL, EXPORT, MD5, aNULL, eNULL и используйте современные шифры ГОСТ (GOST2012-MAGMA-MAGMAOMAC / GOST2012-KUZNYECHIK-KUZNYECHIKOMAC) или ECDHE+AESGCM.",
                        evidence=line[:120],
                    )
                )


def _extract_nginx_server_blocks(lines: list[str]) -> list[tuple[int, list[tuple[int, str]]]]:
    """Extract top-level Nginx `server { ... }` blocks with line numbers."""
    blocks: list[tuple[int, list[tuple[int, str]]]] = []
    in_server = False
    brace_depth = 0
    start_line = 0
    current: list[tuple[int, str]] = []

    for line_no, raw_line in enumerate(lines, start=1):
        clean = _strip_comment(raw_line)
        if not in_server:
            if re.search(r"\bserver\s*\{", clean):
                in_server = True
                start_line = line_no
                brace_depth = clean.count("{") - clean.count("}")
                current = [(line_no, clean)]
                if brace_depth <= 0:
                    blocks.append((start_line, current))
                    in_server = False
                    current = []
        else:
            brace_depth += clean.count("{") - clean.count("}")
            current.append((line_no, clean))
            if brace_depth <= 0:
                blocks.append((start_line, current))
                in_server = False
                current = []
    return blocks


def _extract_nginx_http_inherited(lines: list[str]) -> dict[str, Any]:
    """Extract TLS directives declared in outer http {} scope (outside server {} blocks)."""
    cipher_lines: list[tuple[int, str]] = []
    has_hsts = False
    session_tickets_off = False

    in_server = False
    server_depth = 0
    for line_no, raw_line in enumerate(lines, start=1):
        clean = _strip_comment(raw_line)
        if not in_server:
            if re.search(r"\bserver\s*\{", clean):
                in_server = True
                server_depth = clean.count("{") - clean.count("}")
                if server_depth <= 0:
                    in_server = False
                continue
            m_ciph = re.search(r"\bssl_ciphers\s+(.+?);", clean)
            if m_ciph:
                cipher_lines.append((line_no, m_ciph.group(1)))
            if re.search(r"Strict-Transport-Security", clean, re.IGNORECASE):
                has_hsts = True
            if re.search(r"\bssl_session_tickets\s+off\b", clean, re.IGNORECASE):
                session_tickets_off = True
        else:
            server_depth += clean.count("{") - clean.count("}")
            if server_depth <= 0:
                in_server = False

    return {
        "cipher_lines": cipher_lines,
        "has_hsts": has_hsts,
        "session_tickets_off": session_tickets_off,
    }


def _resolve_cert_for_nginx_path(
    cpath: str,
    rel_label: str,
    cert_by_rel: dict[str, CertificateInfo],
    certs_by_base: dict[str, list[CertificateInfo]],
) -> CertificateInfo | None:
    """Resolve Nginx ssl_certificate path by relative path first, falling back to unique basename."""
    norm = cpath.replace("\\", "/").lstrip("./").lower()
    if norm in cert_by_rel:
        return cert_by_rel[norm]
    cfg_parent = Path(rel_label).parent.as_posix()
    if cfg_parent and cfg_parent != ".":
        rel_from_cfg = f"{cfg_parent}/{norm}".lower()
        if rel_from_cfg in cert_by_rel:
            return cert_by_rel[rel_from_cfg]
    suffix_matches = [
        cert for rel_key, cert in cert_by_rel.items() if norm.endswith("/" + rel_key)
    ]
    if len(suffix_matches) == 1:
        return suffix_matches[0]
    base = Path(cpath).name.lower()
    base_matches = certs_by_base.get(base, [])
    if len(base_matches) == 1:
        return base_matches[0]
    return None


def _audit_nginx_config(
    rel_label: str,
    lines: list[str],
    cert_by_rel: dict[str, CertificateInfo],
    certs_by_base: dict[str, list[CertificateInfo]],
    findings: list[Finding],
) -> None:
    blocks = _extract_nginx_server_blocks(lines)
    if not blocks:
        return

    inherited = _extract_nginx_http_inherited(lines)
    has_http_redirect = False
    tls_blocks: list[tuple[int, list[tuple[int, str]]]] = []

    for start_line, block_lines in blocks:
        joined = "\n".join(text for _, text in block_lines)
        is_tls = bool(
            re.search(r"\blisten\b[^\n;]*\bssl\b", joined, re.IGNORECASE)
            or re.search(r"\bssl_certificate\b", joined, re.IGNORECASE)
        )
        is_http_80 = bool(
            re.search(r"\blisten\b[^\n;]*\b80\b", joined, re.IGNORECASE)
            and not re.search(r"\blisten\b[^\n;]*\b80\b[^\n;]*\bssl\b", joined, re.IGNORECASE)
        )
        if is_http_80 and re.search(
            r"\b(return\s+30[1278]\s+https://|rewrite\b[^\n;]*https://)",
            joined,
            re.IGNORECASE,
        ):
            has_http_redirect = True

        if is_tls:
            tls_blocks.append((start_line, block_lines))

    for start_line, block_lines in tls_blocks:
        joined = "\n".join(text for _, text in block_lines)

        # GTLS005: GOST cert/cipher mismatch in Nginx config (including inherited http {} ssl_ciphers)
        cert_paths: list[tuple[int, str]] = []
        cipher_lines: list[tuple[int, str]] = []
        for lno, text in block_lines:
            m_cert = re.search(r"\bssl_certificate\s+([^;\s]+)", text)
            if m_cert:
                cert_paths.append((lno, m_cert.group(1).strip("\"'")))
            m_ciph = re.search(r"\bssl_ciphers\s+(.+?);", text)
            if m_ciph:
                cipher_lines.append((lno, m_ciph.group(1)))

        effective_ciphers = cipher_lines or inherited["cipher_lines"]

        if cert_paths and effective_ciphers:
            ciphers_combined = " ".join(c for _, c in effective_ciphers).upper()
            has_gost_cipher = any(
                kw in ciphers_combined for kw in ("GOST", "MAGMA", "KUZNYECHIK")
            )
            has_gost_cert = False
            has_known_non_gost_cert = False
            has_unresolved_cert = False
            for _, cpath in cert_paths:
                base = Path(cpath).name.lower()
                cert_obj = _resolve_cert_for_nginx_path(cpath, rel_label, cert_by_rel, certs_by_base)
                if cert_obj is not None:
                    if cert_obj.is_gost_2012 or cert_obj.is_gost_2001:
                        has_gost_cert = True
                    else:
                        has_known_non_gost_cert = True
                elif "gost" in base or "гост" in base:
                    has_gost_cert = True
                else:
                    # External cert path (e.g. /etc/nginx/certs/...) or ambiguous basename not resolved
                    has_unresolved_cert = True

            if has_gost_cert and not has_gost_cipher:
                findings.append(
                    Finding(
                        rule_id="GTLS005",
                        severity="high",
                        file=rel_label,
                        line=effective_ciphers[0][0],
                        title="Несоответствие ГОСТ-сертификата и набора шифров ssl_ciphers в Nginx",
                        details="В блоке server подключён ГОСТ-сертификат, но в ssl_ciphers отсутствуют ГОСТ-шифры (GOST2012 / MAGMA / KUZNYECHIK).",
                        recommendation="Добавьте ГОСТ-шифры в ssl_ciphers (например, GOST2012-MAGMA-MAGMAOMAC:GOST2012-KUZNYECHIK-KUZNYECHIKOMAC:HIGH:!aNULL:!MD5) с OpenSSL/CryptoPro/Nginx-GOST.",
                        evidence=effective_ciphers[0][1].strip()[:100],
                    )
                )
            elif has_gost_cipher and has_known_non_gost_cert and not has_gost_cert and not has_unresolved_cert:
                findings.append(
                    Finding(
                        rule_id="GTLS005",
                        severity="high",
                        file=rel_label,
                        line=cert_paths[0][0],
                        title="Несоответствие ГОСТ-шифров и сертификата в Nginx",
                        details="В ssl_ciphers указаны ГОСТ-шифры, но подключённый ssl_certificate не является ГОСТ-сертификатом.",
                        recommendation="Укажите ГОСТ-сертификат (ssl_certificate) для ГОСТ-шифров или настройте dual-cert (RSA + GOST).",
                        evidence=cert_paths[0][1][:100],
                    )
                )

        # GTLS006: Missing HSTS (respect inherited http {} add_header Strict-Transport-Security)
        if not re.search(r"Strict-Transport-Security", joined, re.IGNORECASE) and not inherited["has_hsts"]:
            findings.append(
                Finding(
                    rule_id="GTLS006",
                    severity="medium",
                    file=rel_label,
                    line=start_line,
                    title="Отсутствует заголовок HSTS (Strict-Transport-Security)",
                    details="В TLS-блоке server не настроен заголовок Strict-Transport-Security.",
                    recommendation='Добавьте директиву: add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
                    evidence="server { ... } without HSTS",
                )
            )

        # GTLS006: ssl_session_tickets on
        for lno, text in block_lines:
            if re.search(r"\bssl_session_tickets\s+on\b", text, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id="GTLS006",
                        severity="medium",
                        file=rel_label,
                        line=lno,
                        title="Включены TLS session tickets (ssl_session_tickets on)",
                        details="Включённые session tickets без регулярной ротации ключей ослабляют Forward Secrecy.",
                        recommendation="Отключите session tickets: ssl_session_tickets off;",
                        evidence=text.strip()[:100],
                    )
                )

    # GTLS006: Missing HTTP -> HTTPS redirect
    if tls_blocks and not has_http_redirect:
        findings.append(
            Finding(
                rule_id="GTLS006",
                severity="medium",
                file=rel_label,
                line=tls_blocks[0][0],
                title="Отсутствует перенаправление HTTP -> HTTPS",
                details="В конфигурации есть TLS-блок server, но отсутствует блок listen 80 с перенаправлением (return 301 https://...).",
                recommendation="Добавьте блок server { listen 80; return 301 https://$host$request_uri; }.",
                evidence="no HTTP->HTTPS redirect block",
            )
        )


def _audit_apache_config(
    rel_label: str,
    lines: list[str],
    findings: list[Finding],
) -> None:
    text = "\n".join(_strip_comment(l) for l in lines)
    if "<VirtualHost" not in text and "SSLEngine" not in text:
        return

    vhosts = list(
        re.finditer(r"<VirtualHost\s+([^>]+)>(.*?)</VirtualHost>", text, re.IGNORECASE | re.DOTALL)
    )
    if not vhosts:
        return

    has_http_redirect = False
    tls_vhosts: list[tuple[int, str]] = []

    for match in vhosts:
        header = match.group(1)
        body = match.group(2)
        start_line = text[: match.start()].count("\n") + 1
        if ":80" in header and re.search(
            r"(Redirect\s+(permanent|301)\s+/\s+https://|RewriteRule\b[^\n]*https://)",
            body,
            re.IGNORECASE,
        ):
            has_http_redirect = True
        if re.search(r"\bSSLEngine\s+on\b", body, re.IGNORECASE):
            tls_vhosts.append((start_line, body))

    for start_line, body in tls_vhosts:
        if not re.search(r"Strict-Transport-Security", body, re.IGNORECASE):
            findings.append(
                Finding(
                    rule_id="GTLS006",
                    severity="medium",
                    file=rel_label,
                    line=start_line,
                    title="Отсутствует заголовок HSTS в Apache VirtualHost",
                    details="В TLS VirtualHost не задан Header always set Strict-Transport-Security.",
                    recommendation='Добавьте: Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"',
                    evidence="VirtualHost without HSTS",
                )
            )
        if re.search(r"\bSSLSessionTickets\s+on\b", body, re.IGNORECASE):
            findings.append(
                Finding(
                    rule_id="GTLS006",
                    severity="medium",
                    file=rel_label,
                    line=start_line,
                    title="Включены SSLSessionTickets в Apache",
                    details="SSLSessionTickets on ослабляет Forward Secrecy без ротации ключей.",
                    recommendation="Установите SSLSessionTickets off.",
                    evidence="SSLSessionTickets on",
                )
            )

    if tls_vhosts and not has_http_redirect:
        findings.append(
            Finding(
                rule_id="GTLS006",
                severity="medium",
                file=rel_label,
                line=tls_vhosts[0][0],
                title="Отсутствует перенаправление HTTP -> HTTPS в Apache",
                details="Настроен TLS VirtualHost, но отсутствует VirtualHost *:80 с редиректом на HTTPS.",
                recommendation="Добавьте <VirtualHost *:80> с Redirect permanent / https://example.ru/.",
                evidence="no HTTP->HTTPS redirect VirtualHost",
            )
        )


def _audit_haproxy_config(
    rel_label: str,
    lines: list[str],
    findings: list[Finding],
) -> None:
    cleaned_lines = [(idx, _strip_comment(l)) for idx, l in enumerate(lines, start=1)]
    full_text = "\n".join(l for _, l in cleaned_lines)
    if not re.search(r"^\s*frontend\b", full_text, re.IGNORECASE | re.MULTILINE):
        return

    tls_bind_line: int | None = None
    for lno, line in cleaned_lines:
        if re.search(r"^\s*bind\b[^\n]*\bssl\b", line, re.IGNORECASE):
            tls_bind_line = lno
            break

    if tls_bind_line is None:
        return

    if not re.search(r"Strict-Transport-Security", full_text, re.IGNORECASE):
        findings.append(
            Finding(
                rule_id="GTLS006",
                severity="medium",
                file=rel_label,
                line=tls_bind_line,
                title="Отсутствует заголовок HSTS в HAProxy",
                details="В конфигурации HAProxy с TLS bind не задан заголовок Strict-Transport-Security.",
                recommendation="Добавьте: http-response set-header Strict-Transport-Security max-age=31536000;\\ includeSubDomains",
                evidence="HAProxy frontend without HSTS",
            )
        )

    if not re.search(r"http-request\s+redirect\s+scheme\s+https", full_text, re.IGNORECASE):
        findings.append(
            Finding(
                rule_id="GTLS006",
                severity="medium",
                file=rel_label,
                line=tls_bind_line,
                title="Отсутствует перенаправление HTTP -> HTTPS в HAProxy",
                details="В HAProxy настроен TLS bind, но отсутствует http-request redirect scheme https.",
                recommendation="Добавьте: http-request redirect scheme https code 301 unless { ssl_fc }",
                evidence="HAProxy without HTTP->HTTPS redirect",
            )
        )


def audit_config_file(
    path: Path,
    rel_label: str,
    cert_by_rel: dict[str, CertificateInfo],
    certs_by_base: dict[str, list[CertificateInfo]],
    findings: list[Finding],
) -> None:
    text = read_text_with_fallback(path)
    lines = text.splitlines()
    _check_weak_protocols_and_ciphers(rel_label, lines, findings)
    _audit_nginx_config(rel_label, lines, cert_by_rel, certs_by_base, findings)
    _audit_apache_config(rel_label, lines, findings)
    _audit_haproxy_config(rel_label, lines, findings)


# ---------------------------------------------------------------------------
# Summary & Report Generation
# ---------------------------------------------------------------------------


def build_summary(
    files_scanned: int,
    certificates: list[CertificateInfo],
    findings: list[Finding],
    as_of_date: dt.date,
    warn_days: int,
) -> dict[str, Any]:
    total_certs = len(certificates)
    gost_2012_count = sum(1 for c in certificates if c.is_gost_2012)
    gost_2001_count = sum(1 for c in certificates if c.is_gost_2001)
    mintsyfry_count = sum(1 for c in certificates if c.is_mintsyfry_ca)

    if total_certs > 0:
        gost_2012_share = quantize_pct(
            (Decimal(gost_2012_count) * Decimal("100")) / Decimal(total_certs)
        )
    else:
        gost_2012_share = Decimal("0.00")

    critical_count = sum(1 for f in findings if f.severity == "critical")
    high_count = sum(1 for f in findings if f.severity == "high")
    medium_count = sum(1 for f in findings if f.severity == "medium")

    deduction = (
        Decimal(critical_count) * SEVERITY_WEIGHTS["critical"]
        + Decimal(high_count) * SEVERITY_WEIGHTS["high"]
        + Decimal(medium_count) * SEVERITY_WEIGHTS["medium"]
    )
    score = max(Decimal("0.00"), quantize_pct(Decimal("100.00") - deduction))

    return {
        "as_of": as_of_date.isoformat(),
        "warn_days": warn_days,
        "total_files_scanned": files_scanned,
        "total_certificates": total_certs,
        "gost_2012_certificates": gost_2012_count,
        "gost_2001_certificates": gost_2001_count,
        "mintsyfry_ca_certificates": mintsyfry_count,
        "gost_2012_share_pct": str(gost_2012_share),
        "compliance_score_pct": str(score),
        "findings_total": len(findings),
        "critical_count": critical_count,
        "high_count": high_count,
        "medium_count": medium_count,
    }


def write_reports(
    out_dir: Path,
    summary: dict[str, Any],
    certificates: list[CertificateInfo],
    findings: list[Finding],
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. JSON report
    json_payload = {
        "summary": summary,
        "certificates": [asdict(c) for c in certificates],
        "findings": [asdict(f) for f in findings],
    }
    (out_dir / "gost_tls_audit.json").write_text(
        json.dumps(json_payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    # 2. CSV report (UTF-8 with BOM for Excel, with CSV Formula Injection protection)
    csv_path = out_dir / "gost_tls_audit.csv"
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            [
                "rule_id",
                "severity",
                "file",
                "line",
                "title",
                "details",
                "recommendation",
                "evidence",
            ]
        )
        for f in findings:
            writer.writerow(
                [
                    sanitize_csv_cell(f.rule_id),
                    sanitize_csv_cell(f.severity),
                    sanitize_csv_cell(f.file),
                    sanitize_csv_cell(f.line),
                    sanitize_csv_cell(f.title),
                    sanitize_csv_cell(f.details),
                    sanitize_csv_cell(f.recommendation),
                    sanitize_csv_cell(f.evidence),
                ]
            )

    # 3. Markdown report
    md_lines: list[str] = [
        "# Отчёт аудита ГОСТ TLS и X.509 сертификатов",
        "",
        "## Сводка",
        f"- Дата проверки (`--as-of`): `{summary['as_of']}`",
        f"- Порог предупреждения (`--warn-days`): `{summary['warn_days']}` дн.",
        f"- Проверено файлов: `{summary['total_files_scanned']}`",
        f"- Проанализировано сертификатов: `{summary['total_certificates']}`",
        f"- Сертификатов ГОСТ Р 34.10-2012: `{summary['gost_2012_certificates']}` ({summary['gost_2012_share_pct']}%)",
        f"- Устаревших сертификатов ГОСТ Р 34.10-2001: `{summary['gost_2001_certificates']}`",
        f"- Сертификатов УЦ Минцифры (Russian Trusted CA): `{summary['mintsyfry_ca_certificates']}`",
        f"- Индекс соответствия: `{summary['compliance_score_pct']}%`",
        f"- Найдено замечаний: `{summary['findings_total']}` "
        f"(critical: `{summary['critical_count']}`, high: `{summary['high_count']}`, medium: `{summary['medium_count']}`)",
        "",
    ]

    if certificates:
        md_lines.extend(
            [
                "## Инвентарь сертификатов X.509",
                "| Файл | # | Subject CN | Issuer CN | Истекает | Дней | Подпись | Ключ | ГОСТ 2012 | Минцифры |",
                "|---|---:|---|---|---|---:|---|---|---|---|",
            ]
        )
        for c in certificates:
            key_desc = (
                f"RSA-{c.rsa_bits}" if c.rsa_bits is not None else c.pubkey_algorithm
            )
            md_lines.append(
                f"| `{c.file}` | {c.cert_index} | {c.subject_cn or c.subject_dn} | "
                f"{c.issuer_cn or c.issuer_dn} | `{c.not_after}` | {c.days_left} | "
                f"{c.signature_algorithm} | {key_desc} | "
                f"{'yes' if c.is_gost_2012 else 'no'} | {'yes' if c.is_mintsyfry_ca else 'no'} |"
            )
        md_lines.append("")

    md_lines.append("## Выявленные замечания")
    if not findings:
        md_lines.append("")
        md_lines.append("Нарушений не обнаружено.")
    else:
        for sev in ("critical", "high", "medium"):
            group = [f for f in findings if f.severity == sev]
            if not group:
                continue
            md_lines.append("")
            md_lines.append(f"### Уровень: `{sev}` ({len(group)})")
            for f in group:
                md_lines.append(
                    f"- **[{f.rule_id}]** `{f.file}:{f.line}` - {f.title}. "
                    f"{f.details} Рекомендация: {f.recommendation}"
                )

    (out_dir / "gost_tls_audit.md").write_text(
        "\n".join(md_lines) + "\n", encoding="utf-8"
    )


def run_audit(
    target: Path,
    out_dir: Path,
    warn_days: int = 30,
    as_of: dt.date | None = None,
    strict: bool = False,
) -> tuple[int, dict[str, Any], list[CertificateInfo], list[Finding]]:
    """Run full audit on target file or directory."""
    if not target.exists():
        return 1, {}, [], []

    files = collect_target_files(target)
    if not files:
        return 1, {}, [], []

    as_of_date = as_of or dt.datetime.now(dt.timezone.utc).date()
    base_dir = target if target.is_dir() else target.parent

    certificates: list[CertificateInfo] = []
    findings: list[Finding] = []
    cert_by_rel: dict[str, CertificateInfo] = {}
    certs_by_base: dict[str, list[CertificateInfo]] = {}

    cert_files = [p for p in files if p.suffix.lower() in CERT_EXTENSIONS]
    key_files = [p for p in files if p.suffix.lower() in KEY_EXTENSIONS]
    config_files = [p for p in files if p.suffix.lower() in CONFIG_EXTENSIONS]

    for path in cert_files:
        rel_label = path.relative_to(base_dir).as_posix()
        parsed = audit_certificate_file(
            path, rel_label, as_of_date, warn_days, certificates, findings
        )
        if parsed:
            cert_by_rel[rel_label.lower()] = parsed[0]
            certs_by_base.setdefault(path.name.lower(), []).append(parsed[0])

    for path in key_files:
        rel_label = path.relative_to(base_dir).as_posix()
        audit_key_file(path, rel_label, findings)

    for path in config_files:
        rel_label = path.relative_to(base_dir).as_posix()
        audit_config_file(path, rel_label, cert_by_rel, certs_by_base, findings)

    # Deterministic sort of findings
    sev_order = {"critical": 0, "high": 1, "medium": 2}
    findings.sort(key=lambda f: (sev_order.get(f.severity, 9), f.file, f.line, f.rule_id))

    summary = build_summary(len(files), certificates, findings, as_of_date, warn_days)
    write_reports(out_dir, summary, certificates, findings)

    exit_code = 0
    if strict and (summary["critical_count"] > 0 or summary["high_count"] > 0):
        exit_code = 2
    return exit_code, summary, certificates, findings


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Deterministic GOST TLS and X.509 certificate auditor (pure Python stdlib)."
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Path to certificate/config file or directory to scan.",
    )
    parser.add_argument(
        "--warn-days",
        type=int,
        default=30,
        help="Warning threshold in days before certificate expiration (default: 30).",
    )
    parser.add_argument(
        "--as-of",
        default=None,
        help="Deterministic reference date in YYYY-MM-DD format (default: today UTC).",
    )
    parser.add_argument(
        "--out-dir",
        default="gost_tls_audit_output",
        help="Output directory for JSON, Markdown, and CSV reports.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Return exit code 2 if critical or high findings are present.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        return 0 if code == 0 else 1
    if args.warn_days < 0:
        print("Error: --warn-days must be >= 0", file=sys.stderr)
        return 1

    as_of_date: dt.date | None = None
    if args.as_of:
        try:
            as_of_date = dt.date.fromisoformat(args.as_of)
        except ValueError:
            print(f"Error: invalid --as-of date '{args.as_of}', expected YYYY-MM-DD", file=sys.stderr)
            return 1

    target = Path(args.target)
    out_dir = Path(args.out_dir)

    exit_code, summary, _, _ = run_audit(
        target=target,
        out_dir=out_dir,
        warn_days=args.warn_days,
        as_of=as_of_date,
        strict=args.strict,
    )
    if exit_code == 1:
        print(
            f"Error: target path '{target}' does not exist or contains no supported files ({', '.join(sorted(SUPPORTED_EXTENSIONS))}).",
            file=sys.stderr,
        )
        return 1

    print(
        f"GOST TLS audit completed: files={summary['total_files_scanned']}, "
        f"certs={summary['total_certificates']}, findings={summary['findings_total']} "
        f"(critical={summary['critical_count']}, high={summary['high_count']}, medium={summary['medium_count']}). "
        f"Reports written to {out_dir}"
    )
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
