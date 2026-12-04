# nginx-incident-log-audit — Разбор инцидентов по access-логам Nginx

Детерминированный навык (Agent Skill) и потоковый Python CLI для быстрого расследования инцидентов по access-логам Nginx (форматы combined/extended с `rt=`/хвостовой задержкой и JSON Lines).

## Что умеет
- Потоково (построчно) читает большие access-логи в кодировках `UTF-8-sig`, `UTF-8`, `CP1251`.
- Считает точное распределение статусов: `2xx`, `3xx`, `4xx`, отдельно выделяя `499` (клиент закрыл соединение) и `429` (rate limit), а также `5xx`.
- Находит поминутные всплески ошибок `5xx` и `4xx`/`429`.
- Вычисляет точные перцентили задержки `p50`, `p95`, `p99` (в миллисекундах и секундах).
- Определяет топ самых медленных маршрутов с нормализацией числовых/UUID идентификаторов (`/api/orders/123` → `/api/orders/{id}`).
- Выявляет подозрительные IP сканеров и брутфорса (пробы `.env`, `/wp-admin`, `/phpmyadmin`, `/.git`, `/etc/passwd`, `../`, а также всплески `4xx`/`429`).
- Формирует `nginx_audit.json`, `nginx_audit.md` и `nginx_audit.csv` (с защитой от инъекции формул в CSV).
- Поддерживает `--strict` (код выхода `2` при наличии всплесков `5xx` или алертов по сканерам).

## Быстрый старт

```bash
python scripts/audit_nginx_logs.py ^
  --log examples/nginx_access_sample.log ^
  --out-dir examples/sample_output
```

На выходе в `examples/sample_output/` формируются `nginx_audit.json`, `nginx_audit.md` и `nginx_audit.csv`.

## Совместимость и ограничения
- **Протестировано:** локальный запуск Python 3.10+ и `pytest` на Windows на синтетических логах (`examples/nginx_access_sample.log` и JSON-логах).
- **Статус в живых агентных средах (`not_tested`):** запуск внутри рантаймов GigaCowork / GigaCode / Claude Code / Codex отдельно не проверялся; проверены YAML-метаданные `SKILL.md` и работа CLI.
- **Ограничения:** работает локально с файлами логов, не подключается к удалённым серверам и не меняет конфигурацию Nginx/WAF.

## Лицензия
MIT — см. [LICENSE](./LICENSE).