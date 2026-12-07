# Agent Skills (МСБ РФ и инженерные инструменты)

> **Не хотите ставить Python и разбираться в коде?**
> Запустите готовые калькуляторы **прямо в браузере в 1 клик** (100% локально, файлы Excel/CSV/XML никуда не отправляются):
>
> **[Открыть онлайн-калькулятор 6-в-1 (WB/Ozon, Директ, УСН 2026, Авито, ИНН, УПД)](https://keng147.github.io/agent-skills/)**
>
> Быстрый переход к нужному расчету:
> [Прибыль WB / Ozon](https://keng147.github.io/agent-skills/?tool=wb) · [Слив Яндекс Директ](https://keng147.github.io/agent-skills/?tool=direct) · [УСН + НДС 2026](https://keng147.github.io/agent-skills/?tool=usn) · [Автозагрузка Авито](https://keng147.github.io/agent-skills/?tool=avito) · [Проверка ИНН/БИК/Р/С](https://keng147.github.io/agent-skills/?tool=rekvizity) · [Сверка УПД и банка](https://keng147.github.io/agent-skills/?tool=upd)
>
> **Готовые расширения для Chrome / Яндекс Браузера / Edge (152-ФЗ, офлайн):**
> - [PDF 152-ФЗ: объединить и сжать PDF локально (Chrome Web Store)](https://chromewebstore.google.com/detail/djmjdcjcjkmnijmpipjmikdkobcbbpde)
> - [OCR 152-ФЗ: сканы и счета в Word / Excel / 1С локально (Chrome Web Store)](https://chromewebstore.google.com/detail/kmhdbepplopgipmngepmofpfaijooohf)
> - [CRM-помощник для Битрикс24](https://keng147.github.io/b24-crm-helper/)

---

Набор прикладных детерминированных навыков для ИИ-агентов (GitVerse / GigaCowork / GigaCode / Claude Code / Codex). Все финансовые, налоговые и валидационные расчёты выполняются локально Python-скриптами (`Decimal`), без галлюцинаций LLM.

## Навыки в репозитории (17)

### Финансы, налоги и бухгалтерия РФ
- [`upd-bank-reconcile`](./upd-bank-reconcile/SKILL.md): сверка реестра УПД, счетов и актов с банковской выпиской (1С / Клиент-Банк).
- [`usn-nds-2026-optimizer`](./usn-nds-2026-optimizer/SKILL.md): калькулятор-аудитор УСН + НДС (5%/7%/20%) и порогов 20 / 272,5 / 490,5 млн ₽ по КУДиР.
- [`fns-ens-reconcile`](./fns-ens-reconcile/SKILL.md): сверка сальдо ЕНС со справкой ФНС и начислениями 1С по КБК и срокам.
- [`ru-payroll-ndfl-audit`](./ru-payroll-ndfl-audit/SKILL.md): аудит расчётных ведомостей, 5-ступенчатого НДФЛ (13-22%) и взносов МСП.
- [`ru-counterparty-rekvizity-audit`](./ru-counterparty-rekvizity-audit/SKILL.md): пакетная математическая проверка ИНН, ОГРН/ОГРНИП, КПП, БИК, р/с и к/с по алгоритмам ФНС и ЦБ РФ.

### Маркетплейсы, реклама и закупки РФ
- [`china-batch-landed-cost`](./china-batch-landed-cost/SKILL.md): расчёт партионной себестоимости товаров из Китая (курс юаня на дату оплаты, комиссия перевода, карго, таможня, брак) и выгрузка свежего `sku_cogs.csv`.
- [`wb-ozon-unit-profit`](./wb-ozon-unit-profit/SKILL.md): расчёт реальной чистой прибыли и юнит-экономики селлера Wildberries и Ozon (с контролем неполного COGS).
- [`wb-ozon-sku-rescue`](./wb-ozon-sku-rescue/SKILL.md): симулятор спасения убыточных SKU WB/Ozon (структурный убыток при ДРР 0%, цена безубыточности, порог выкупа, потолок ДРР).
- [`yandex-direct-waste-audit`](./yandex-direct-waste-audit/SKILL.md): аудит слива бюджета, поисковых запросов, CPA, UTM и минус-слов Яндекс Директ.
- [`avito-autoload-feed-audit`](./avito-autoload-feed-audit/SKILL.md): валидатор XML/CSV/XLSX-фидов Авито Автозагрузки до публикации.
- [`fz44-bid-margin-audit`](./fz44-bid-margin-audit/SKILL.md): расчёт маржи заявки поставщика по 44-ФЗ/223-ФЗ, стоимости гарантий и порога антидемпинга (ст. 37).
- [`hh-recruitment-audit`](./hh-recruitment-audit/SKILL.md): детерминированный прескрининг откликов hh.ru и Авито Работы до открытия платных контактов, расчёт честного стажа без наложений, антидубль с CRM и CPH по каналам.

### Строительство и маркировка
- [`smeta-lsr-audit`](./smeta-lsr-audit/SKILL.md): аудит строительных смет ЛСР и сверка План vs КС-2 (арифметика, НР/СП, дубли ФЕР/ТЕР/ГЭСН).
- [`chestny-znak-kiz-audit`](./chestny-znak-kiz-audit/SKILL.md): валидатор кодов маркировки DataMatrix (КИЗ) GS1 GTIN и сверка ТСД с XML УПД «Честный ЗНАК».

### 1С, базы данных и DevOps
- [`onec-bsl-audit`](./onec-bsl-audit/SKILL.md): статический аудит кода 1С (BSL) перед релизом (запросы в циклах, `ВЫБРАТЬ *`, транзакции, секреты).
- [`sql-query-plan-audit`](./sql-query-plan-audit/SKILL.md): линтер SQL и разбор планов `EXPLAIN ANALYZE` PostgreSQL (Seq Scan, disk spills, misestimates).
- [`nginx-incident-log-audit`](./nginx-incident-log-audit/SKILL.md): разбор access-логов Nginx: всплески 5xx/499/429, latency p50/p95/p99 и сканеры/боты.

## Стандарты и безопасность

- [Политика безопасности](./SECURITY.md)
- [Кодекс поведения](./CODE_OF_CONDUCT.md)
- [Правила участия](./CONTRIBUTING.md)
- [Лицензия MIT](./LICENSE)
