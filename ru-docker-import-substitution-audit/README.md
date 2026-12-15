# ru-docker-import-substitution-audit: Аудит контейнеров и CI/CD на импортозамещение в РФ

Детерминированный навык (Agent Skill) и Python CLI (только стандартная библиотека) для аудита контейнерной инфраструктуры и сборочных пайплайнов на готовность к импортозамещению в РФ и базовую безопасность.

## Что умеет
- Рекурсивно сканирует одиночный файл или каталог проекта (`Dockerfile*`, `Containerfile*`, `docker-compose*.yml`/`.yaml`, `.gitverse/workflows/*.yml`, `.gitlab-ci.yml`, `k8s/*.yaml`, `helm/**/*.yaml`, `pip.conf`, `.npmrc`), пропуская `.git`, `node_modules`, `__pycache__` и `sample_output`.
- Автоматически определяет кодировки `UTF-8-sig`, `UTF-8`, `CP1251`, `CP866`.
- Проверяет 8 правил (`RUDOCK001`..`RUDOCK008`):
  - `RUDOCK001` (`critical`): зарубежные/лимитируемые реестры контейнеров (`docker.io`, `index.docker.io`, `ghcr.io`, `gcr.io`, `k8s.gcr.io`, `registry.k8s.io`, `quay.io`, `mcr.microsoft.com`, неявный Docker Hub без домена РФ/корпоративного реестра);
  - `RUDOCK002` (`high`): нереестровые/санкционно-рискованные базовые ОС (`centos`, `rhel`, `redhat/ubi`, `rockylinux`, `almalinux`, `fedora`, `alpine`/`ubuntu`/`debian` без зеркала РФ) с рекомендацией `Astra Linux`, `РЕД ОС`, `ALT Linux`;
  - `RUDOCK003` (`high`): плавающий тег `:latest` или отсутствие тега/`sha256`-дайджеста в `FROM` и `image:`;
  - `RUDOCK004` (`high`): прямое обращение к зарубежным пакетным репозиториям и S3 (`pypi.org`, `files.pythonhosted.org`, `registry.npmjs.org`, `proxy.golang.org`, `deb.debian.org`, `archive.ubuntu.com`, `dl-cdn.alpinelinux.org`, `s3.amazonaws.com`);
  - `RUDOCK005` (`high`): конфликт пакетного менеджера с отечественной ОС (`apt-get`/`apk` поверх `redos`, `yum`/`dnf` поверх `astralinux`);
  - `RUDOCK006` (`critical`): запуск от `root` (отсутствие непривилегированного `USER` в финальной стадии `Dockerfile`, `privileged: true`, `runAsUser: 0`, проброс `/var/run/docker.sock`);
  - `RUDOCK007` (`critical`): захардкоженные пароли, токены и ключи в `ENV`/`ARG`/`environment:` с обязательным маскированием значений в отчётах;
  - `RUDOCK008` (`medium`): `curl ... | sh` / `wget ... | bash` без проверки `sha256sum`.
- Генерирует отчёты `ru_containers_audit.json`, `ru_containers_audit.md` и `ru_containers_audit.csv` (с защитой от CSV Formula Injection и маскированием секретов).
- Поддерживает `--strict` (код выхода `2` при наличии `critical`/`high`) для CI/CD.

## Быстрый старт

```bash
python scripts/audit_ru_containers.py ^
  --target examples/sample_project ^
  --out-dir examples/sample_output
```

В каталоге `examples/sample_output/` появятся `ru_containers_audit.json`, `ru_containers_audit.md` и `ru_containers_audit.csv`.

## Совместимость и ограничения
- **Протестировано:** локальный запуск Python 3.10+ и `pytest` на Windows с синтетическим проектом (`examples/sample_project/`).
- **Статус в живых агентных средах (`not_tested`):** запуск внутри рантаймов GigaCowork / GigaCode / Claude Code / Codex отдельно не проверялся; проверены YAML-метаданные `SKILL.md` и работа CLI.
- **Ограничения:** использует детерминированный текстово-структурный разбор без запуска Docker Engine, Helm-рендеринга Go-шаблонов и сетевых проверок доступности реестров; рекомендуется использовать совместно со сканерами образов (Trivy/Grype) и корпоративными политиками admission-контроля.

## Лицензия
MIT: см. [LICENSE](./LICENSE).
