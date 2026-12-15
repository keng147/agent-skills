# reestr-po-license-audit: Аудит лицензий, зависимостей и SBOM для Реестра российского ПО

Детерминированный навык (Agent Skill) и Python CLI для предпроверки репозиториев и манифестов зависимостей перед подачей в Единый реестр российского ПО Минцифры (ПП РФ № 1236) и оценкой соответствия ГОСТ Р 56939-2024 (разработка безопасного ПО, РБПО, SBOM CycloneDX 1.5).

## Что умеет
- Рекурсивно находит и разбирает манифесты и lock-файлы (пропуская `node_modules`, `.git`, `vendor`, `__pycache__`, `sample_output`):
  - JavaScript / TypeScript: `package.json`, `package-lock.json`
  - Python: `pyproject.toml`, `poetry.lock`, `requirements*.txt`
  - Go: `go.mod`
  - Java / Maven: `pom.xml`
  - Rust: `Cargo.toml`, `Cargo.lock`
  - .NET / C#: `*.csproj`
  - Лицензия правообладателя: корневой `LICENSE*`
- Проверяет 6 детерминированных правил ПП РФ № 1236 и ГОСТ Р 56939-2024:
  - `RPO001` (`critical`): вирусные / сильные copyleft и некоммерческие source-available лицензии (`AGPL-*`, `GPL-*`, `SSPL-*`, `BUSL-*`, `Commons Clause`, `EUPL-*`);
  - `RPO002` (`critical` / `high`): привязка к зарубежным проприетарным СУБД и SaaS/облачным SDK (`oracledb`, `cx_Oracle`, `oracle`, `firebase*`, `auth0*`, `okta*`, `datadog*`, `newrelic*`, `stripe`, `twilio`, `sendgrid` как `critical`; `@aws-sdk/*`, `boto3` и AWS SDK как `high` для проверки S3-совместимого endpoint в РФ);
  - `RPO003` (`high`): слабый copyleft (`LGPL-*`, `MPL-2.0`, `EPL-*`, `CDDL-*`), требующий проверки динамической линковки и юридической границы;
  - `RPO004` (`high`): отсутствующие или `UNKNOWN` метаданные лицензии в lock-файлах/манифестах либо прямые VCS-зависимости (`git+https://...`, `github:...`) без фиксации версии и лицензии;
  - `RPO005` (`high`): корневой `LICENSE` под copyleft (`GPL`/`AGPL`) или отсутствие декларации лицензии правообладателя в корне репозитория;
  - `RPO006` (`medium`): плавающие версии (`*`, `latest`, `LATEST`, `RELEASE`) или `requirements*.txt` без фиксации `==`, нарушающие воспроизводимую сборку ГОСТ Р 56939-2024.
- Рассчитывает доли лицензионных рисков и индекс готовности с использованием `decimal.Decimal` (`ROUND_HALF_UP`).
- Генерирует отчёты `reestr_po_audit.json`, `reestr_po_audit.md`, `reestr_po_audit.csv` (с защитой от CSV Formula Injection) и при передаче `--sbom` формирует валидный CycloneDX 1.5 SBOM (`sbom_cyclonedx.json`).
- Поддерживает флаг `--strict` (код выхода `2` при наличии `critical` или `high` замечаний) для встраивания в CI/CD.

## Быстрый старт

Запуск аудита с генерацией CycloneDX 1.5 SBOM:

```bash
python scripts/audit_reestr_po.py --target examples/sample_repo --out-dir examples/sample_output --sbom
```

Запуск в строгом режиме для CI/CD:

```bash
python scripts/audit_reestr_po.py --target examples/sample_repo --out-dir examples/sample_output --sbom --strict
```

После выполнения в каталоге `examples/sample_output/` появятся:
- `reestr_po_audit.json` - структурированный отчёт с метриками и перечнем находок;
- `reestr_po_audit.md` - читаемая сводка для команды разработки и юристов;
- `reestr_po_audit.csv` - таблица замечаний для импорта в Excel/трекеры (с защитой от CSV Formula Injection);
- `sbom_cyclonedx.json` - SBOM в формате CycloneDX 1.5 (при флаге `--sbom`).

## Совместимость и ограничения
- **Протестировано:** локальный запуск Python 3.10+ (только стандартная библиотека, без сторонних pip-пакетов) и `pytest` на Windows с многоманифестным примером (`examples/sample_repo/`).
- **Ограничения:** анализатор работает полностью офлайн по локальным манифестам и lock-файлам, не обращается к внешним API реестров пакетов (npm, PyPI, crates.io, Maven Central) и не проверяет транзитивные лицензии, отсутствующие в lock-файлах (например, в `requirements.txt` или `go.mod`). Для полного аудита рекомендуется использовать lock-файлы с метаданными лицензий и дополнять проверку юридической экспертизой.

## Лицензия
MIT: см. [LICENSE](./LICENSE).
