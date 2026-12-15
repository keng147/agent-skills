# ru-crypto-gost-tls-audit: Аудит ГОСТ TLS и X.509 сертификатов (РФ)

Детерминированный навык (Agent Skill) и Python CLI (только стандартная библиотека Python 3.10+, без `openssl` CLI и без `cryptography`) для статического аудита X.509 сертификатов (ГОСТ Р 34.10-2012, УЦ Минцифры `Russian Trusted CA`, RSA/ECDSA) и TLS-конфигураций Nginx, Apache и HAProxy.

## Что умеет
- Встроенный pure-stdlib ASN.1 DER/PEM TLV парсер X.509 разбирает `.pem`, `.crt` и бинарные `.cer` файлы и извлекает `subject` (CN/O), `issuer` (CN/O), `not_before`, `not_after`, `days_left`, OID подписи и публичного ключа, длину модуля RSA, флаги `is_gost_2012`, `is_gost_2001` и `is_mintsyfry_ca`.
- Поддерживаемые OID:
  - ГОСТ Р 34.10-2012: `1.2.643.7.1.1.1.1`, `1.2.643.7.1.1.1.2`, `1.2.643.7.1.1.3.2`, `1.2.643.7.1.1.3.3`
  - Устаревший ГОСТ Р 34.10-2001: `1.2.643.2.2.19`, `1.2.643.2.2.3`
  - RSA / ECDSA / Ed25519 и слабые подписи MD5/SHA-1: `1.2.840.113549.1.1.1`, `1.2.840.113549.1.1.4`, `1.2.840.113549.1.1.5`, `1.2.840.113549.1.1.11`..`.13`, `1.2.840.10045.2.1`, `1.2.840.10045.4.3.2`..`.3`, `1.3.101.112`
- Анализирует TLS-блоки конфигураций Nginx (`.conf`), Apache (`.conf`) и HAProxy (`.cfg`/`.conf`).
- Проверяет 6 правил (`GTLS001`..`GTLS006`):
  - `GTLS001` (`critical` / `high`): проверка срока действия сертификата относительно `--as-of` и порога `--warn-days`.
  - `GTLS002` (`critical`): устаревшая/слабая криптография X.509 (ГОСТ Р 34.10-2001, MD5/SHA-1, RSA `< 2048` бит).
  - `GTLS003` (`critical`): слабые протоколы (`SSLv2`, `SSLv3`, `TLSv1`, `TLSv1.1`) и шифры (`RC4`, `3DES`, `DES`, `NULL`, `EXPORT`, `MD5`, `aNULL`, `eNULL`).
  - `GTLS004` (`critical`): закоммиченные приватные ключи (`-----BEGIN *PRIVATE KEY-----`).
  - `GTLS005` (`high`): неполная PEM-цепочка без промежуточного УЦ (`issuer != subject`) и несоответствие ГОСТ-сертификата и `ssl_ciphers` в Nginx.
  - `GTLS006` (`medium`): отсутствие HSTS (`Strict-Transport-Security`), `ssl_session_tickets on` и отсутствие редиректа HTTP->HTTPS.
- Генерирует отчёты `gost_tls_audit.json` (включая полный инвентарь `certificates`), `gost_tls_audit.md` и `gost_tls_audit.csv` (с защитой от CSV Formula Injection и расчётом сводных метрик через `decimal.Decimal` с `ROUND_HALF_UP`).

## Быстрый старт

```bash
python scripts/audit_gost_tls.py \
  --target examples/sample_tls \
  --as-of 2026-12-11 \
  --out-dir examples/sample_output
```

В каталоге `examples/sample_output/` появятся `gost_tls_audit.json`, `gost_tls_audit.md` и `gost_tls_audit.csv`.

Для запуска в режиме CI quality gate (код выхода `2` при наличии `critical` или `high`):

```bash
python scripts/audit_gost_tls.py --target examples/sample_tls --as-of 2026-12-11 --strict --out-dir examples/sample_output
```

## Совместимость и ограничения
- **Протестировано:** локальный запуск Python 3.10+ и `pytest` на Windows с синтетическими ASN.1 DER/PEM сертификатами и TLS-конфигами (`examples/sample_tls/`).
- **Статус в живых агентных средах (`not_tested`):** запуск внутри рантаймов GigaCowork / GigaCode / Claude Code / Codex отдельно не проверялся; проверены YAML-метаданные `SKILL.md` и работа CLI.
- **Ограничения:** выполняется статический разбор файлов и ASN.1 DER/PEM без сетевых проверок (live TLS handshake, OCSP/CRL) и без математической верификации криптографических подписей цепочки доверия.

## Лицензия
MIT: см. [LICENSE](./LICENSE).
