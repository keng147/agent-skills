---
name: "clickhouse-schema-query-audit"
description: "Детерминированный аудит DDL-схем ClickHouse (MergeTree), выгрузок system.query_log и system.parts: выявляет тяжёлые OLTP-мутации, отсутствие ORDER BY, переразбиение PARTITION BY (TOO_MANY_PARTS), ошибки порядка ключей и типов (Nullable в ORDER BY, Float для денег, отсутствие LowCardinality и TTL), full-scan запросы с высокой read amplification и раздувание активных партов."
version: "1.0.0"
license: "MIT"
compatibility: "Python 3.10+ (только стандартная библиотека Python, без внешних зависимостей)"
---

# Аудит схем, запросов и партов ClickHouse

## Когда использовать
- Пользователь прислал SQL-миграции или DDL таблиц ClickHouse (`CREATE TABLE ... ENGINE = *MergeTree`) и просит проверить схему перед выкаткой в продакшн.
- Нужно разобрать выгрузку `system.query_log` (`.jsonl` / `JSONEachRow`, `.tsv`, `.csv`) для поиска запросов с высокой read amplification, `SELECT *` без фильтров и перерасходом памяти (`memory_usage >= 2 GiB`).
- Нужно проверить выгрузку `system.parts` на риск `TOO_MANY_PARTS` (более 300 активных партов на таблицу или более 50 на партицию).
- Требуется детерминированный гейт в CI/CD с кодом выхода `2` при наличии критических или высоких рисков (`--strict`).

## Когда НЕ использовать
- Не оценивайте read amplification, объёмы сканирования в ГБ и счётчики активных партов «на глаз»: всегда запускайте `scripts/audit_clickhouse.py`.
- Навык работает строго локально с выгруженными файлами DDL, `system.query_log` и `system.parts` и не подключается к живому кластеру ClickHouse.

## Проверяемые правила
- `CH001` (`critical`, `--ddl`): тяжёлые OLTP-мутации (`ALTER TABLE [IF EXISTS] ... UPDATE` / `DELETE`, включая многооперационный и скобочный синтаксис и `ON CLUSTER`) в SQL/миграциях или таблица семейства `MergeTree` без `ORDER BY` / `PRIMARY KEY` либо с пустым ключом (`ORDER BY tuple()`, `ORDER BY ()`, `PRIMARY KEY ()`).
- `CH002` (`high`, `--ddl`): избыточно гранулярный `PARTITION BY` (`toDate(`, `toStartOfHour(`, `toYYYYMMDD(` или высококардинальные колонки `id`/`uuid`/`user_id`), ведущий к `TOO_MANY_PARTS`.
- `CH003` (`high`, `--ddl`): антипаттерны `ORDER BY` и типов колонок: `Nullable(...)` (или модификатор `NULL`) в `ORDER BY`, высококардинальная колонка (`uuid`, `id`, `event_time`, `timestamp`) перед низкокардинальными колонками фильтрации (`tenant_id`, `status`, `event_type`, `country`), либо `Float32`/`Float64` для денежных колонок (`amount`, `price`, `sum`, `cost`, `revenue`, `rub`) вместо `Decimal`.
- `CH004` (`medium`, `--ddl`): отсутствие `LowCardinality(String)` у словарных/перечислимых строковых колонок (`status`, `event_type`, `country`, `currency`, `channel`, `platform`, `source`, включая `String NOT NULL`) или отсутствие `TTL` у таблиц сырых событий и логов.
- `CH005` (`critical`, `--query-log`): тяжёлые full-scan запросы (`type = 'QueryFinish'` или числовой `2`), сгруппированные по `normalized_query_hash`: `read_rows / max(result_rows, 1) > 10000` при `read_bytes >= 100 MiB` (`>= 1 GiB` для `GROUP BY`), либо `SELECT *` без `WHERE`/`PREWHERE`/`LIMIT` при `read_bytes >= 10 MiB`, либо `memory_usage >= 2 GiB`.
- `CH006` (`high`, `--parts`): раздувание партов в `system.parts`: `> 300` активных партов в таблице или `> 50` активных партов в одной партиции.

## Инструкция для агента
1. Получите от пользователя хотя бы один входной источник: `--ddl` (SQL-файл или директория с `.sql`), `--query-log` (`.jsonl`/`.tsv`/`.csv`) или `--parts` (`.csv`/`.tsv`/`.jsonl`).
2. Запустите локальный скрипт аудита:
   ```bash
   python scripts/audit_clickhouse.py --ddl "<migrations.sql_или_папка>" --query-log "<query_log.jsonl>" --parts "<system_parts.csv>" --out-dir "<папка_отчёта>"
   ```
   При необходимости добавьте `--strict` для возврата кода `2` при наличии нарушений уровня `critical` или `high`.
3. Прочитайте сгенерированные `clickhouse_audit.md` и `clickhouse_audit.json` и сформулируйте ответ строго по рассчитанным метрикам (`Decimal`):
   - укажите точные таблицы, партиции, `normalized_query_hash`, коэффициенты `read_amplification`, объёмы в GiB и число активных партов;
   - предложите конкретные исправления схемы (переход на `toYYYYMM(...)`, перестановка ключей `ORDER BY`, замена `Float64` на `Decimal(18, 2)`, добавление `LowCardinality(String)` и `TTL`, переход с `ALTER TABLE ... UPDATE/DELETE` на `ReplacingMergeTree` или `DROP PARTITION`).

## Коды выхода CLI
- `0`: аудит завершён успешно (без `--strict`, либо нет замечаний уровня `critical`/`high`).
- `1`: не передан ни один из флагов `--ddl`, `--query-log`, `--parts`, либо файл/директория не найдены или не читаются.
- `2`: включён `--strict` и обнаружены замечания уровня `critical` или `high`.
