# ru-sbp-yukassa-tbank-webhook-audit : Аудит вебхуков и чеков 54-ФЗ (ЮKassa, Т-Касса, Робокасса, СБП)

Детерминированный навык (Agent Skill) и Python CLI для аудита платёжных обработчиков (`.py`, `.js`, `.ts`, `.php`, `.go`) и фискальных чеков 54-ФЗ ФФД 1.2 (`.json`) под **ЮKassa**, **Т-Кассу (Tinkoff)**, **Робокассу** и **СБП НСПК**.

## Что умеет
- Рекурсивно сканирует одиночный файл или каталог в кодировках `UTF-8-sig`, `UTF-8`, `CP1251`.
- Выполняет все денежные расчёты и сверки позиций чека строго через `decimal.Decimal` (без ошибок округления `float`).
- Проверяет 8 критичных правил (`RUPAY001`..`RUPAY008`):
  - `RUPAY001` (`critical`): вебхук ЮKassa без проверки официального IP allowlist и/или перепроверки `GET /v3/payments/{id}`, либо с выдуманным заголовком `X-Yookassa-Signature`;
  - `RUPAY002` (`critical`): вебхук Т-Кассы без проверки SHA-256 `Token` с `Password`, либо с ошибочным включением вложенных объектов `Receipt`/`DATA` в расчёт токена;
  - `RUPAY003` (`critical`): выдача заказа/подписки на клиентском `SuccessURL` Робокассы/СБП вместо серверного `ResultURL` с проверкой `SignatureValue`;
  - `RUPAY004` (`high`): `float` для денежных сумм в платёжном коде или расхождение `sum(quantity * price) != total` в JSON-чеке;
  - `RUPAY005` (`high`): создание платежа без `Idempotence-Key` или обработка вебхука без защиты от повторной доставки;
  - `RUPAY006` (`critical`): нарушения 54-ФЗ ФФД 1.2 (нет `receipt`/`Receipt`, контакта покупателя `email`/`phone`, `payment_mode`/`PaymentMethod` или `payment_subject`/`PaymentObject`);
  - `RUPAY007` (`high`): устаревший/невалидный код НДС (`vat_code`/`Tax`, поддержка актуальных УСН `5%`/`7%` и ОСНО `20%`/`22%`) или отсутствие `tax_system_code`/`Taxation`;
  - `RUPAY008` (`high`): признаки маркированного товара («Честный ЗНАК») без тега `mark_code_info`/`MarkCode` для ФФД 1.2.
- Генерирует отчёты `ru_payments_audit.json`, `ru_payments_audit.md` и `ru_payments_audit.csv` (с защитой от CSV Formula Injection).
- Поддерживает флаг `--strict` (код выхода `2` при наличии `critical`/`high`) для CI/CD.

## Быстрый старт

```bash
python scripts/audit_ru_payments.py ^
  --target examples/sample_payments ^
  --out-dir examples/sample_output
```

На выходе в `examples/sample_output/` появятся `ru_payments_audit.json`, `ru_payments_audit.md` и `ru_payments_audit.csv`.

## Совместимость и ограничения
- **Протестировано:** локальный запуск Python 3.10+ (только stdlib) и `pytest` на Windows на наборе синтетических платёжных обработчиков и фискальных чеков.
- **Ограничения:** использует детерминированный статический разбор исходников и JSON-схем без сетевых обращений к API эквайринга и ОФД; рекомендуется дополнять интеграционными тестами в песочницах провайдеров.

## Лицензия
MIT - см. [LICENSE](./LICENSE).
