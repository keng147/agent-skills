# ru-cloud-terraform-audit: аудит Terraform для Yandex Cloud и Cloud.ru

Детерминированный навык (Agent Skill) и Python CLI для статического аудита конфигураций Terraform (`.tf`, `.tfvars`, `.terraformrc`, `terraform.rc`) и JSON-планов (`terraform show -json`) под российские облака **Yandex Cloud (`yandex_*`)** и **Cloud.ru (`cloudru_*` / `sbercloud_*`)**.

## Что умеет
- Рекурсивно сканирует одиночный файл или каталог проекта (`.tf`, `.tfvars`, `.terraformrc`, `terraform.rc`, JSON-планы `terraform show -json`) с автоопределением кодировок `UTF-8-sig`, `UTF-8`, `CP1251`.
- Проверяет 8 правил безопасности, надёжности, суверенной доступности провайдеров и FinOps:
  - `RUTF001` (`high`): наличие `required_providers` без российского `network_mirror` (`terraform-mirror.yandexcloud.net` или зеркала Cloud.ru);
  - `RUTF002` (`critical`): захардкоженные `token`, `yc_token`, `access_key`, `secret_key`, inline приватные ключи SA (автоматически маскируются во всех отчётах);
  - `RUTF003` (`critical`): открытый ingress `0.0.0.0/0` на опасные порты (`22`, `3389`, `5432`, `6432`, `8123`, `9000`, `6379`, `27017`) или все порты (`-1` / `0..65535`);
  - `RUTF004` (`critical`): публичный S3/OBS-бакет (`acl = "public-read"` или `"public-read-write"`);
  - `RUTF005` (`high`): публичный доступ к Managed DB (`assign_public_ip = true`) или публичный мастер `yandex_kubernetes_cluster` без ограничения CIDR;
  - `RUTF006` (`high`): отсутствие `deletion_protection = true` на кластерах PostgreSQL, ClickHouse и MySQL;
  - `RUTF007` (`medium`): `preemptible = true` на prod-ресурсах, лишний `nat = true`, отсутствие `labels`/`tags` учёта затрат;
  - `RUTF008` (`medium`): незафиксированная `version` провайдера в `required_providers` или отсутствие удалённого `backend "s3"`.
- Генерирует отчёты `ru_terraform_audit.json`, `ru_terraform_audit.md` и `ru_terraform_audit.csv` (с защитой от CSV Formula Injection и маскированием секретов).
- Поддерживает флаг `--strict` (код выхода `2` при наличии замечаний `critical` или `high`) для CI/CD.

## Быстрый старт

```bash
python scripts/audit_ru_terraform.py \
  --target examples/sample_infra \
  --out-dir examples/sample_output
```

На выходе в `examples/sample_output/` появятся `ru_terraform_audit.json`, `ru_terraform_audit.md` и `ru_terraform_audit.csv`.

## Тестирование

```bash
python -m pytest -q tests
```

## Совместимость и ограничения
- **Требования:** Python 3.10+, только стандартная библиотека Python.
- **Ограничения:** использует детерминированный разбор HCL2 и JSON-планов без вызова `terraform init/plan` и без сетевых обращений к облачным API; рекомендуется применять совместно с `terraform validate` и политиками IAM.

## Лицензия
MIT: см. [LICENSE](./LICENSE).
