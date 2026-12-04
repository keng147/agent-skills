# sql-query-plan-audit — Аудит планов выполнения PostgreSQL и SQL-запросов

Детерминированный навык (Agent Skill) и Python CLI для анализа планов выполнения PostgreSQL (`EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)` или текстового `EXPLAIN ANALYZE`) и статического аудита SQL-запросов.

## Что умеет
- Разбирает планы PostgreSQL в формате JSON (`FORMAT JSON`) и в текстовом формате (`EXPLAIN ANALYZE`).
- Поддерживает файлы в кодировках `UTF-8-sig`, `UTF-8`, `CP1251`, `CP866`.
- Находит ключевые причины деградации запросов:

  - `PLAN001` (`high`): `Seq Scan` на больших объёмах строк (`>= 1000` по умолчанию);
  
  - `PLAN002` (`high`): ошибки оценки кардинальности (`Actual Rows / Plan Rows >= 10` или `<= 0.1`);
  
  - `PLAN003` (`critical`): сбросы на диск (`external merge Disk`, `Temp Written Blocks > 0`);
  
  - `PLAN004` (`critical`): раздувание `Nested Loop` (высокие `Actual Loops` / `Actual Rows`);
  
  - `SQL001` (`medium`): `SELECT *`;
  
  - `SQL002` (`high`): `NOT IN (SELECT ...)`;
  
  - `SQL003` (`high`): ведущий wildcard `LIKE '%...'` / `ILIKE '%...'`;
  
  - `SQL004` (`high`): функции, оборачивающие фильтруемую колонку в `WHERE`/`ON`.
  
- Генерирует `sql_audit.json`, `sql_audit.md` и `sql_audit.csv` (с защитой от инъекции формул в CSV).

- Поддерживает `--strict` (код выхода `2` при наличии `critical`/`high` замечаний).



## Быстрый старт



```bash

python scripts/audit_sql_plan.py ^

  --plan examples/pg_explain_sample.json ^
  
  --sql examples/slow_queries.sql ^
  
  --out-dir examples/sample_output
  
```



На выходе в `examples/sample_output/` формируются `sql_audit.json`, `sql_audit.md` и `sql_audit.csv`.



## Совместимость и ограничения

- **Протестировано:** локальный запуск Python 3.10+ и `pytest` на Windows с синтетическими планами и SQL-запросами (`examples/`).

- **Статус в живых агентных средах (`not_tested`):** запуск внутри рантаймов GigaCowork / GigaCode / Claude Code / Codex отдельно не проверялся; проверены YAML-метаданные `SKILL.md` и работа CLI.

- **Ограничения:** работает офлайн с выгруженными планами и SQL-файлами, не подключается к СУБД PostgreSQL и не проверяет наличие существующих индексов в схеме БД.



## Лицензия

