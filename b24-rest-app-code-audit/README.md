# b24-rest-app-code-audit: Статический аудит кода интеграций Битрикс24

Детерминированный навык (Agent Skill) и Python CLI для статического аудита исходников интеграций Битрикс24 (`.php`, `.py`, `.js`, `.ts`, `.mjs`, `.vue`, `.env*`) под `CRest`, `fast_bitrix24`, `b24phpsdk`, `BX24` и прямые HTTP-запросы `/rest/`.

## Что умеет
- Рекурсивно сканирует одиночный файл или каталог исходников с автоопределением кодировки (`UTF-8-sig`, `UTF-8`, `CP1251`).
- Выявляет 8 типовых критичных дефектов интеграций Битрикс24 с точными номерами строк и рекомендациями:
  - `B24CODE001` (`critical`): захардкоженный URL входящего вебхука `/rest/<user_id>/<token>/` или `client_secret` (токен и секрет маскируются в отчёте);
  - `B24CODE002` (`critical`): вызовы `crm.*` / `CRest::call` / `BX24.callMethod` / HTTP `/rest/` внутри цикла `for`/`foreach`/`while` без `batch` (`callBatch` <= 50 команд / `fast_bitrix24.get_all`);
  - `B24CODE003` (`critical`): обработчик событий Битрикс24 (`ONCRM*`) без проверки `application_token` в `auth`;
  - `B24CODE004` (`high`): ловушка пагинации `start: -1` без keyset-фильтра `>ID` либо вызов `*.list` без пагинации;
  - `B24CODE005` (`high`): прямые HTTP-запросы к REST Битрикс24 без троттлинга `2 req/sec` и обработки `QUERY_LIMIT_EXCEEDED` / `OPERATING_LIMIT_EXCEEDED`;
  - `B24CODE006` (`high`): сохранение `AUTH_ID` / `access_token` без обновления по `REFRESH_ID` / `refresh_token`, либо вызов `BX24.*` без `BX24.init`;
  - `B24CODE007` (`medium`): вызов `crm.lead.add` / `crm.contact.add` без предварительной проверки дублей через `crm.duplicate.findbycomm`;
  - `B24CODE008` (`high`): отключение проверки SSL (`verify=False`, `CURLOPT_SSL_VERIFYPEER => false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`).
- Генерирует отчёты `b24_code_audit.json`, `b24_code_audit.md` и `b24_code_audit.csv` (с маскированием токенов и защитой от CSV Formula Injection).
- Поддерживает флаг `--strict` (код выхода `2` при наличии `critical` или `high` дефектов) для встраивания в CI/CD.

## Быстрый старт

```bash
python scripts/audit_b24_code.py --target examples/sample_b24_integration --out-dir examples/sample_output
```

Для запуска в режиме строгого контроля CI/CD:

```bash
python scripts/audit_b24_code.py --target examples/sample_b24_integration --out-dir examples/sample_output --strict
```

На выходе в `examples/sample_output/` появятся `b24_code_audit.json`, `b24_code_audit.md` и `b24_code_audit.csv`.

## Готовое решение для Битрикс24
Если вместо поддержки самописных скриптов нужна готовая интеграция для Битрикс24 с антидублем лидов, сквозной аналитикой и сверкой каналов (Яндекс Директ, Авито, hh.ru -> Битрикс24), используйте этот аудитор как первый шаг для ревизии текущих вебхуков и миграции на поддерживаемую архитектуру.

## Совместимость и ограничения
- **Протестировано:** локальный запуск Python 3.10+ (только stdlib) и `pytest` на Windows с синтетическими примерами PHP, Python и JS (`examples/sample_b24_integration/`).
- **Ограничения:** использует детерминированный лексико-строчный анализ без полноценного AST-парсера каждого языка и не подключается к живому порталу Битрикс24.

## Лицензия
MIT: см. [LICENSE](./LICENSE).
