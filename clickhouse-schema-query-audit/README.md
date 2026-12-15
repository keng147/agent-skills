# clickhouse-schema-query-audit

Детерминированный инструмент аудита DDL-схем ClickHouse (`MergeTree`), выгрузок `system.query_log` и состояния партов `system.parts`. Работает локально на стандартной библиотеке Python 3.10+ без внешних зависимостей и использует `decimal.Decimal` (`ROUND_HALF_UP`) для всех расчётов read amplification, объёмов в GiB и длительностей.

## Быстрый старт

```bash
python scripts/audit_clickhouse.py \
  --ddl examples/migrations.sql \
  --query-log examples/query_log.jsonl \
  --parts examples/system_parts.csv \
  --out-dir examples/sample_output
```

В режиме CI/CD-гейта (вернёт код выхода `2` при наличии нарушений `critical` или `high`):

```bash
python scripts/audit_clickhouse.py \
  --ddl examples/migrations.sql \
  --strict \
  --out-dir examples/sample_output
```

После запуска в `--out-dir` создаются три отчёта:
- `clickhouse_audit.json`: машиночитаемый отчёт с метриками, группами запросов и списком замечаний.
- `clickhouse_audit.md`: сводный отчёт в Markdown на русском языке с рекомендациями.
- `clickhouse_audit.csv`: таблица замечаний с защитой от CSV Formula Injection.

## Правила аудита

| Правило | Уровень | Источник | Что проверяет |
| :--- | :--- | :--- | :--- |
| `CH001` | `critical` | `--ddl` | Тяжёлые OLTP-мутации (`ALTER TABLE [ON CLUSTER ...] ... UPDATE` / `DELETE`, включая multi-action) или таблица `MergeTree` без `ORDER BY` / `PRIMARY KEY` (в том числе `ORDER BY tuple()`). |
| `CH002` | `high` | `--ddl` | Переразбиение `PARTITION BY` (`toDate(`, `toStartOfHour(`, `toYYYYMMDD(` или высококардинальные `id`/`uuid`/`user_id`), риск `TOO_MANY_PARTS`. |
| `CH003` | `high` | `--ddl` | `Nullable(...)` в `ORDER BY`, высококардинальная колонка (`uuid`, `id`, `event_time`, `timestamp`) перед низкокардинальной (`tenant_id`, `status`, `event_type`, `country`), либо `Float32`/`Float64` для денежных колонок (`amount`, `price`, `sum`, `cost`, `revenue`, `rub`). |
| `CH004` | `medium` | `--ddl` | Отсутствие `LowCardinality(String)` у словарных колонок (`status`, `event_type`, `country`, `currency`, `channel`, `platform`, `source`) или отсутствие `TTL` у raw/event/log таблиц. |
| `CH005` | `critical` | `--query-log` | Агрегация по `normalized_query_hash` (только `type = 'QueryFinish'`): `read_rows / max(result_rows, 1) > 10000` при `read_bytes >= 100 MiB` (или `>= 1 GiB` для `GROUP BY`), либо `SELECT *` / `SELECT t.*` без `WHERE`/`PREWHERE`/`LIMIT` при `read_bytes >= 10 MiB`, либо `memory_usage >= 2 GiB`. |
| `CH006` | `high` | `--parts` | Раздувание активных партов в `system.parts`: `> 300` активных партов в таблице или `> 50` в одной партиции. |

## Выгрузка данных из ClickHouse (copy-paste)

Выгрузка `system.query_log` за последние 24 часа в формате `JSONEachRow`:

```bash
clickhouse-client --query "
SELECT
    type,
    normalized_query_hash,
    query,
    read_rows,
    result_rows,
    read_bytes,
    memory_usage,
    query_duration_ms
FROM system.query_log
WHERE event_time >= now() - INTERVAL 24 HOUR
  AND type = 'QueryFinish'
FORMAT JSONEachRow
" > query_log.jsonl
```

Выгрузка активных партов `system.parts` в формате `CSVWithNames`:

```bash
clickhouse-client --query "
SELECT
    database,
    table,
    partition,
    active,
    rows,
    bytes_on_disk
FROM system.parts
WHERE active = 1
  AND database NOT IN ('system', 'INFORMATION_SCHEMA', 'information_schema')
FORMAT CSVWithNames
" > system_parts.csv
```

Выгрузка DDL-схем всех пользовательских таблиц:

```bash
clickhouse-client --query "
SELECT create_table_query || ';'
FROM system.tables
WHERE database NOT IN ('system', 'INFORMATION_SCHEMA', 'information_schema')
FORMAT RawBLOB
" > schema.sql
```

## Коды выхода CLI

- `0`: анализ выполнен успешно (либо при `--strict` нет замечаний уровня `critical`/`high`).
- `1`: ошибка аргументов (не передан ни один источник), отсутствующий файл/директория или ошибка формата входных данных.
- `2`: при `--strict` найдены проблемы уровня `critical` или `high`.

## Совместимость и ограничения

- Требуется Python 3.10+ (только stdlib, без `pip install`).
- Поддерживаемые форматы: `.sql` (файл или директория) для `--ddl`; `.jsonl` (`JSONEachRow`), `.tsv` и `.csv` для `--query-log` и `--parts`.
- Инструмент не подключается к живому серверу ClickHouse и анализирует только переданные локальные выгрузки и DDL-файлы.
- При выгрузке `system.query_log` строки с `type = 'QueryStart'` автоматически пропускаются во избежание двойного учёта.

## Тестирование

```bash
python -m pytest -q tests
```

## Лицензия

Распространяется под лицензией MIT. Подробнее см. [LICENSE](./LICENSE).
