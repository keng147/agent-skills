---
name: "pg-1c-tuning-audit"
description: "Детерминированный аудит настройки PostgreSQL, статистики pg_stat_statements и логов блокировок для 1С:Предприятие: проверяет базовые параметры экранирования 1С, max_locks_per_transaction, online_analyze/plantuner, риски OOM (shared_buffers/work_mem/temp_buffers), JIT, autovacuum/WAL/I/O, тяжёлые запросы с temp_blks_written и низким cache hit ratio, а также deadlock и длительные ожидания блокировок."
version: "1.0.0"
license: "MIT"
compatibility: "Python 3.10+ (только стандартная библиотека Python, без внешних зависимостей)"
---

# Аудит PostgreSQL для 1С:Предприятие

## Когда использовать
- Администратор БД или архитектор 1С прислал `postgresql.conf` (и опционально `postgresql.auto.conf`) и просит проверить совместимость с 1С и найти узкие места производительности.
- Требуется рассчитать риски Linux OOM Killer и оптимальное распределение памяти PostgreSQL под заданный объём RAM (`--ram-gb`) и число ядер CPU (`--cpu-cores`).
- Нужно разобрать выгрузку `pg_stat_statements` в CSV (`--stats-csv`) на сбросы временных таблиц на диск (`temp_blks_written > 0`) и низкий cache hit ratio (`< 95%`) с выделением таблиц 1С (`_AccumRg`, `_InfoRg`, `_Document`, `_Reference`, `pg_temp`).
- Нужно агрегировать `deadlock detected` и длительные ожидания `ShareLock`/`ExclusiveLock` из журнала PostgreSQL (`--lock-log`).
- Требуется детерминированная проверка в CI/CD с кодом выхода `2` при наличии критичных или высокоприоритетных нарушений (`--strict`).

## Когда НЕ использовать
- Не оценивайте проценты RAM (`shared_buffers`, `work_mem * max_connections`), cache hit ratio и агрегацию блокировок «в уме» по сырым файлам: всегда запускайте `scripts/audit_pg_1c.py`.
- Навык работает локально с экспортированными конфигами, CSV и логами и не подключается напрямую к живому экземпляру PostgreSQL.

## Проверяемые правила
- `PG1C001` (`critical`): Нарушены базовые параметры экранирования строк для 1С (`standard_conforming_strings != off`, `escape_string_warning != off` или `backslash_quote == off`).
- `PG1C002` (`critical`): `max_locks_per_transaction < 256` (риск исчерпания таблицы блокировок 1С и ошибки `out of shared memory`).
- `PG1C003` (`high`): Отсутствуют расширения планировщика для 1С (`online_analyze`, `plantuner`) в `shared_preload_libraries` или отключён `plantuner.fix_empty_table` (`off`).
- `PG1C004` (`high`): Риски OOM или неоптимальный сайзинг памяти при указании `--ram-gb` (`shared_buffers` вне диапазона `20%-30%` RAM или `< 1GB`, `work_mem * max_connections > 50%` RAM, либо `temp_buffers < 32MB`).
- `PG1C005` (`high`): Включён `jit = on` (в PostgreSQL 12+ JIT резко замедляет многотабличные запросы 1С; требуется `jit = off`).
- `PG1C006` (`medium`): Узкие места Autovacuum, WAL и I/O (`autovacuum = off`, `autovacuum_max_workers < 4` при `--cpu-cores >= 8`, `autovacuum_naptime > 20s`, `max_wal_size < 4GB`, `checkpoint_completion_target < 0.8`, `random_page_cost > 1.5`).
- `PG1C007` (`high`, `--stats-csv`): Тяжёлые запросы в `pg_stat_statements` (`temp_blks_written > 0`, cache hit ratio `< 95%` по `Decimal`) с выделением таблиц 1С (`_AccumRg`, `_InfoRg`, `_Document`, `_Reference`, `pg_temp`).
- `PG1C008` (`critical`, `--lock-log`): Взаимоблокировки (`deadlock detected`) и длительные ожидания блокировок (`still waiting for ShareLock/ExclusiveLock`), агрегированные по объектам и PID.

## Инструкция для агента
1. Получите от пользователя один или несколько входных файлов: `postgresql.conf` (`--conf`), опционально `postgresql.auto.conf` (`--auto-conf`), CSV-выгрузку `pg_stat_statements` (`--stats-csv`) и/или лог PostgreSQL (`--lock-log`), а также параметры сервера (`--ram-gb`, `--cpu-cores`).
2. Запустите детерминированный аудитор:
   ```bash
   python scripts/audit_pg_1c.py --conf "<postgresql.conf>" --auto-conf "<postgresql.auto.conf>" --ram-gb 32 --cpu-cores 8 --stats-csv "<pg_stat_statements.csv>" --lock-log "<pg_locks.log>" --out-dir "<папка_отчёта>"
   ```
   При проверке в CI/CD добавьте флаг `--strict`.
3. Прочитайте сформированные отчёты `pg_1c_audit.md`, `pg_1c_audit.json` и `pg_1c_audit.csv` и опирайтесь **строго** на рассчитанные метрики:
   - перечислите найденные нарушения по уровню критичности (`critical`, `high`, `medium`);
   - укажите точные рассчитанные значения памяти, долей RAM, cache hit ratio, числа `temp_blks_written`, deadlock и длительности ожиданий;
   - приложите готовый фрагмент `postgresql_1c_recommended.conf` из отчёта `pg_1c_audit.md`.

## Коды выхода CLI
- `0`: анализ завершён успешно (без `--strict`, либо отсутствуют замечания уровня `critical` и `high`).
- `1`: ошибка аргументов (не передан ни один из `--conf`, `--stats-csv`, `--lock-log`, либо некорректные `--ram-gb`/`--cpu-cores`) или указанный файл не найден.
- `2`: включён `--strict` и обнаружены замечания уровня `critical` или `high`.
