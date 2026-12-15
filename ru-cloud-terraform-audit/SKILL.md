---
name: "ru-cloud-terraform-audit"
description: "Детерминированный статический анализатор Terraform и JSON-планов для Yandex Cloud и Cloud.ru (SberCloud): проверяет зеркало провайдеров РФ, утечки токенов и ключей SA, открытые security groups 0.0.0.0/0, публичные S3/OBS-бакеты, публичные БД и k8s-мастер, deletion_protection, FinOps-метки и backend s3."
version: "1.0.0"
license: "MIT"
compatibility: "Python 3.10+ (только стандартная библиотека Python, без внешних зависимостей)"
---

# Статический аудит Terraform для Yandex Cloud и Cloud.ru

## Когда использовать
- Пользователь просит проверить Terraform-инфраструктуру (`.tf`, `.tfvars`, `.terraformrc`, `terraform.rc`) или план `terraform show -json` для Yandex Cloud (`yandex_*`) и Cloud.ru (`cloudru_*`, `sbercloud_*`) перед `terraform apply` или релизом.
- Нужно детерминированно выявить риски безопасности (утечки секретов, открытые порты `0.0.0.0/0`, публичные S3/OBS-бакеты, публичный доступ к Managed DB и Kubernetes master), проблемы доступности в РФ (отсутствие российского `network_mirror`), риски удаления БД (`deletion_protection`), ошибки FinOps и нефиксированные версии провайдеров.
- Файлы конфигурации могут быть в кодировке `UTF-8-sig`, `UTF-8` или `CP1251`.

## Когда НЕ использовать
- Не пытайтесь вручную выискивать порты, CIDR и секреты в длинных `.tf` или JSON-планах "на глаз": всегда запускайте `scripts/audit_ru_terraform.py`.
- Навык работает локально и не подключается к API Yandex Cloud / Cloud.ru и не выполняет `terraform plan` или `terraform apply`.

## Проверяемые правила
- `RUTF001` (`high`): наличие `required_providers` без настройки российского `network_mirror` (`terraform-mirror.yandexcloud.net` или зеркала Cloud.ru) в `.terraformrc` / `terraform.rc`.
- `RUTF002` (`critical`): захардкоженные `token`, `yc_token`, `access_key`, `secret_key` и inline приватные ключи SA в `.tf` / `.tfvars` / JSON-плане (в отчётах значения маскируются).
- `RUTF003` (`critical`): открытый ingress `0.0.0.0/0` в `yandex_vpc_security_group` / `sbercloud_networking_secgroup_rule` на опасные порты (`22`, `3389`, `5432`, `6432`, `8123`, `9000`, `6379`, `27017`) или все порты (`port = -1`, `0..65535`).
- `RUTF004` (`critical`): публичный S3/OBS-бакет (`yandex_storage_bucket` / `sbercloud_obs_bucket` с `acl = "public-read"` или `"public-read-write"`).
- `RUTF005` (`high`): публичный доступ к БД (`assign_public_ip = true` в `yandex_mdb_*`) или публичный мастер `yandex_kubernetes_cluster` без ограничения CIDR.
- `RUTF006` (`high`): отсутствие `deletion_protection = true` на кластерах БД (`yandex_mdb_postgresql_cluster`, `yandex_mdb_clickhouse_cluster`, `yandex_mdb_mysql_cluster`).
- `RUTF007` (`medium`): FinOps и надёжность: `preemptible = true` на prod-ресурсах, лишний `nat = true`, отсутствие `labels`/`tags` учёта затрат.
- `RUTF008` (`medium`): незафиксированная `version` провайдера в `required_providers` или отсутствие удалённого `backend "s3"`.

## Инструкция для агента
1. Получите путь к файлу `.tf`, `.tfvars`, JSON-плану (`terraform show -json`) или каталогу проекта (`--target`).
2. Запустите статический анализатор:
   ```bash
   python scripts/audit_ru_terraform.py --target "<файл_или_каталог>" --out-dir "<папка_отчёта>"
   ```
   Дополнительные флаги:
   - `--strict`: вернуть код выхода `2`, если найдены проблемы уровня `critical` или `high` (для CI/CD).
3. Прочитайте `ru_terraform_audit.md` и `ru_terraform_audit.json` и опирайтесь **строго** на найденные скриптом файлы, номера строк, ресурсы и коды правил:
   - сгруппируйте замечания по критичности (`critical`, `high`, `medium`);
   - укажите точные `файл:строка`, имя ресурса и `rule_id`;
   - никогда не раскрывайте исходные значения секретов (используйте маскированные фрагменты из отчёта);
   - предложите конкретные исправления для Yandex Cloud / Cloud.ru (настройка `.terraformrc` с `network_mirror`, перенос секретов в Lockbox / переменные окружения, ограничение CIDR, `deletion_protection = true`, `backend "s3"`, FinOps-метки `labels`/`tags`).

## Коды выхода CLI
- `0`: анализ завершён успешно (без `--strict`, либо не найдено проблем уровня `critical`/`high`).
- `1`: ошибка аргументов, несуществующий путь или отсутствие поддерживаемых Terraform-файлов.
- `2`: при `--strict` обнаружены проблемы уровня `critical` или `high`.
