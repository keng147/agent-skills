# pg-1c-tuning-audit

Детерминированный локальный аудитор конфигурации PostgreSQL, статистики `pg_stat_statements` и логов блокировок для серверов 1С:Предприятие.

Написан на Python 3.10+ (только стандартная библиотека, без внешних зависимостей). Все расчёты памяти, долей RAM, cache hit ratio и задержек выполняются через `decimal.Decimal` (`ROUND_HALF_UP`).

## Быстрый старт

```bash
python scripts/audit_pg_1c.py \
  --conf examples/postgresql.conf \
  --auto-conf examples/postgresql.auto.conf \
  --ram-gb 32 \
  --cpu-cores 8 \
  --stats-csv examples/pg_stat_statements.csv \
  --lock-log examples/pg_locks.log \
  --out-dir examples/sample_output
```

В папке `--out-dir` будут созданы три файла:
- `pg_1c_audit.json`: машиночитаемый отчёт со сводкой, метриками и списком замечаний.
- `pg_1c_audit.md`: отчёт в Markdown с таблицей нарушений и готовым блоком `postgresql_1c_recommended.conf`.
- `pg_1c_audit.csv`: табличный экспорт замечаний с защитой от CSV Formula Injection.

## Флаги CLI

| Флаг | Описание |
|---|---|
| `--conf <path>` | Путь к `postgresql.conf` |
| `--auto-conf <path>` | Путь к `postgresql.auto.conf` (переопределяет параметры из `--conf`) |
| `--ram-gb <Decimal>` | Объём ОЗУ сервера БД в ГБ (включает проверки `PG1C004` и точный расчёт `postgresql_1c_recommended.conf`) |
| `--cpu-cores <int>` | Количество ядер CPU сервера БД (учитывается в `PG1C006` и расчёте `autovacuum_max_workers`) |
| `--stats-csv <path>` | Путь к CSV-выгрузке `pg_stat_statements` (включает `PG1C007`) |
| `--lock-log <path>` | Путь к журналу PostgreSQL с записями `deadlock detected` / `still waiting for ...` (включает `PG1C008`) |
| `--out-dir <dir>` | Папка для сохранения отчётов (по умолчанию `pg_1c_audit_output`) |
| `--strict` | Вернуть код выхода `2`, если найдены замечания уровня `critical` или `high` |

Необходимо указать хотя бы один из источников: `--conf`, `--stats-csv` или `--lock-log`.

## Проверяемые правила

| Код | Уровень | Что проверяет |
|---|---|---|
| `PG1C001` | `critical` | Базовое экранирование строк 1С (`standard_conforming_strings = off`, `escape_string_warning = off`, `backslash_quote != off`) |
| `PG1C002` | `critical` | `max_locks_per_transaction >= 256` (защита от `out of shared memory` в 1С) |
| `PG1C003` | `high` | Расширения планировщика `online_analyze` и `plantuner` в `shared_preload_libraries`, `plantuner.fix_empty_table = on` |
| `PG1C004` | `high` | Сайзинг памяти и риск Linux OOM при `--ram-gb` (`shared_buffers` в `20%-30%` RAM и `>= 1GB`, `work_mem * max_connections <= 50%` RAM, `temp_buffers >= 32MB`) |
| `PG1C005` | `high` | `jit = off` (отключение JIT в PostgreSQL 12+ для многотабличных запросов 1С) |
| `PG1C006` | `medium` | Autovacuum, WAL и I/O (`autovacuum = on`, `autovacuum_max_workers >= 4` при `>= 8` CPU, `autovacuum_naptime <= 20s`, `max_wal_size >= 4GB`, `checkpoint_completion_target >= 0.8`, `random_page_cost <= 1.5`) |
| `PG1C007` | `high` | Тяжёлые запросы в `pg_stat_statements`: `temp_blks_written > 0`, cache hit ratio `< 95%`, подсветка таблиц 1С (`_AccumRg`, `_InfoRg`, `_Document`, `_Reference`, `pg_temp`) |
| `PG1C008` | `critical` | Взаимоблокировки (`deadlock detected`) и длительные ожидания `ShareLock`/`ExclusiveLock` с агрегацией по таблицам/объектам и PID |

## Коды выхода

- `0`: проверка завершена успешно (без `--strict`, либо без нарушений `critical`/`high`).
- `1`: неверные аргументы командной строки или отсутствующий входной файл.
- `2`: при `--strict` обнаружены нарушения `critical` или `high`.

## Совместимость и ограничения

- Требуется Python 3.10+. Внешние пакеты не требуются.
- Автоопределение кодировки входных файлов: `utf-8-sig`, `utf-8`, `cp1251`, `cp866`.
- Поддерживаются стандартные единицы памяти (`B`, `kB`, `MB`, `GB`, `TB`) и времени (`us`, `ms`, `s`, `min`, `h`, `d`) PostgreSQL.
- Аудитор работает офлайн по переданным файлам и не подключается к серверу PostgreSQL напрямую.

## Лицензия

Распространяется под лицензией [MIT](./LICENSE).
