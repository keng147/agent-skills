# onec-edt-migration-audit: Аудит готовности 1С к миграции на 1C:EDT и Git

Детерминированный навык (Agent Skill) и Python CLI для предмиграционного аудита XML-выгрузок Конфигуратора 1С и проектов `1C:EDT` перед переходом на Git и 1C:Enterprise Development Tools.

## Что умеет
- Рекурсивно сканирует каталог XML-выгрузки Конфигуратора 1С (`Configuration.xml`, каталоги метаданных, `.bsl`, `.bin`) или проекта `1C:EDT` (`src/`, `.mdo`), автоматически пропуская `.git`, `__pycache__`, `sample_output`, `.pytest_cache`.
- Автоматически определяет кодировки текстовых файлов (`UTF-8-sig`, `UTF-8`, `CP1251`, `CP866`).
- Проверяет 8 практических правил (`EDT001`..`EDT008`):
  - `EDT001` (`critical`): длина относительного пути превышает `--max-path-limit` (по умолчанию `240` символов, риск `MAX_PATH=260` в Windows/Git/EDT);
  - `EDT002` (`high`): файлы `.bsl`/`.xml`/`.mdo` в `CP1251`/`CP866` вместо UTF-8 или отсутствие `.gitattributes` в корне проекта;
  - `EDT003` (`critical`): нулевые UUID `00000000-0000-0000-0000-000000000000` в XML/MDO метаданных или отсутствующие на диске объекты из `ChildObjects` в `Configuration.xml`;
  - `EDT004` (`high`): тяжёлые бинарные файлы (`.bin`, `.epf`, `.erf`, `.zip`, `.pdf`, `.xlsx`, `.docx` свыше `--lfs-threshold-kb`) без правил `filter=lfs` в `.gitattributes`;
  - `EDT005` (`high`): устаревший `CompatibilityMode` (ниже `Version8_3_18`) или `ModalityUseMode` = `Use`;
  - `EDT006` (`high`): синхронные модальные вызовы в `.bsl` (`Вопрос(`, `Предупреждение(`, `ОткрытьФормуМодально(`, `ВвестиСтроку(`, `ВвестиЧисло(`, `ВвестиДату(`, `ВвестиЗначение(`);
  - `EDT007` (`medium`): наличие обычных неуправляемых форм (`FormType` = `Ordinary`);
  - `EDT008` (`medium`): монолитные модули `.bsl` свыше `--max-module-lines` (по умолчанию `3000` строк).
- Формирует отчёты `edt_migration_audit.json`, `edt_migration_audit.md` и `edt_migration_audit.csv` (с защитой от CSV Formula Injection).
- Поддерживает флаг `--strict` (код выхода `2` при наличии `critical`/`high`) для CI/CD-пайплайнов.

## Быстрый старт

В каталоге `examples/sample_config_xml/` лежит компактная синтетическая XML-выгрузка 1С с намеренными дефектами (бинарный макет `Template.bin` сделан компактным ~6 КБ, чтобы не раздувать репозиторий; для демонстрации `EDT004` используется порог `--lfs-threshold-kb 4`):

```bash
python scripts/audit_edt_migration.py ^
  --target examples/sample_config_xml ^
  --out-dir examples/sample_output ^
  --lfs-threshold-kb 4
```

На выходе в `examples/sample_output/` появятся `edt_migration_audit.json`, `edt_migration_audit.md` и `edt_migration_audit.csv`.

## Совместимость и ограничения
- **Протестировано:** локальный запуск Python 3.10+ и `pytest` на Windows с синтетической XML-выгрузкой (`examples/sample_config_xml/`) и тестовыми сценариями в `tests/test_onec_edt_migration_audit.py`.
- **Статус в живых агентных средах (`not_tested`):** запуск внутри рантаймов GigaCowork / GigaCode / Claude Code / Codex отдельно не проверялся; проверены YAML-метаданные `SKILL.md` и работа CLI.
- **Ограничения:** использует детерминированный разбор XML и строковый анализ `.bsl` без подключения к информационной базе 1С; рекомендуется сочетать со штатной проверкой конфигурации в Конфигураторе и `1C:EDT`.

## Лицензия
MIT: см. [LICENSE](./LICENSE).
