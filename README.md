# Agent Skills (МСБ РФ и инженерные инструменты)

> **Не хотите ставить Python и разбираться в коде?**
> Запустите готовые калькуляторы **прямо в браузере в 1 клик** (100% локально, файлы Excel/CSV/XML никуда не отправляются):
>
> **[Открыть онлайн-калькулятор 10-в-1 (WB/Ozon, Директ, УСН/АУСН 2027, Авито, ИНН, УПД, 115-ФЗ, звонки, hh.ru, НПД)](https://keng147.github.io/agent-skills/)**
>
> Быстрый переход к нужному расчёту:
> [Прибыль WB / Ozon](https://keng147.github.io/agent-skills/?tool=wb) · [Слив Яндекс Директ](https://keng147.github.io/agent-skills/?tool=direct) · [УСН + НДС и АУСН 2027](https://keng147.github.io/agent-skills/?tool=usn) · [Автозагрузка Авито](https://keng147.github.io/agent-skills/?tool=avito) · [Проверка ИНН/БИК/Р/С](https://keng147.github.io/agent-skills/?tool=rekvizity) · [Сверка УПД и банка](https://keng147.github.io/agent-skills/?tool=upd) · [Риски 115-ФЗ](https://keng147.github.io/agent-skills/?tool=115fz) · [Пропущенные звонки](https://keng147.github.io/agent-skills/?tool=calls) · [Отклики hh.ru](https://keng147.github.io/agent-skills/?tool=hh) · [Самозанятые (НПД)](https://keng147.github.io/agent-skills/?tool=npd)
>
> **Готовые витрины, комплекты и расширения (152-ФЗ, офлайн):**
> - [УСН 20 млн + НДС 22% vs АУСН 60 млн к 31 декабря: проверка КУДиР, Excel и 5 шаблонов DOCX](https://keng147.github.io/usn-ausn-2027/)
> - [Витрина всех локальных расширений PDF, OCR и инструкций по 152-ФЗ](https://keng147.github.io/office-extensions/)
> - [PDF 152-ФЗ: объединить и сжать PDF локально (Chrome Web Store)](https://chromewebstore.google.com/detail/djmjdcjcjkmnijmpipjmikdkobcbbpde)
> - [OCR 152-ФЗ: сканы и счета в Word / Excel / 1С локально (Chrome Web Store)](https://chromewebstore.google.com/detail/kmhdbepplopgipmngepmofpfaijooohf)
> - [CRM-помощник для Битрикс24](https://keng147.github.io/b24-crm-helper/)

---

Набор прикладных детерминированных навыков для ИИ-агентов (GitVerse / GigaCowork / GigaCode / Claude Code / Codex). Все финансовые, налоговые и валидационные расчёты выполняются локально Python-скриптами (`Decimal`), без галлюцинаций LLM.

## Навыки в репозитории (47)

### Продажи, реклама, найм и Битрикс24
- [`yandex-direct-waste-audit`](./yandex-direct-waste-audit/SKILL.md): аудит слива бюджета, поисковых запросов, CPA, UTM и минус-слов Яндекс Директ.
- [`yandex-direct-rsya-placements-audit`](./yandex-direct-rsya-placements-audit/SKILL.md): аудит мусорных площадок РСЯ (DSP, игровые приложения, аномальный CTR/отказы) и генерация готового блок-листа `rsya_blocklist_top1000.txt`.
- [`avito-autoload-feed-audit`](./avito-autoload-feed-audit/SKILL.md): валидатор XML/CSV/XLSX-фидов Авито Автозагрузки до публикации.
- [`avito-pro-ads-cpl-audit`](./avito-pro-ads-cpl-audit/SKILL.md): аудит эффективности объявлений Авито Pro (CPL, стоимость контакта, слив платных услуг продвижения).
- [`erir-ord-erid-ad-audit`](./erir-ord-erid-ad-audit/SKILL.md): аудит маркировки интернет-рекламы ЕРИР/ОРД (`erid`), разаллокаций актов, 30-дневных сроков подачи и расчёт 3% квартального сбора (ст. 18.2 38-ФЗ).
- [`hh-recruitment-audit`](./hh-recruitment-audit/SKILL.md): детерминированный прескрининг откликов hh.ru и Авито Работы до открытия платных контактов, расчёт честного стажа без наложений, антидубль с CRM и CPH по каналам.
- [`b24-rest-app-code-audit`](./b24-rest-app-code-audit/SKILL.md): аудит кода REST-приложений и вебхуков Битрикс24 (лимит 2 req/sec, циклы без batch, утечки `auth`/секретов, пагинация >50).
- [`b24-amo-crm-export-audit`](./b24-amo-crm-export-audit/SKILL.md): аудит и очистка сырых CSV/XLSX-выгрузок сделок и лидов Битрикс24 и amoCRM (экспоненциальные телефоны `7.99E+10`, транзитивные дубли, зависшие сделки, UTM и чистый CSV на реимпорт).
- [`b24-telephony-missed-calls-audit`](./b24-telephony-missed-calls-audit/SKILL.md): аудит пропущенных звонков из выгрузок АТС (Mango/Sipuni/МегаФон/Битрикс24), SLA перезвона с учётом графика работы, фейковых коротких перезвонов и потерь выручки.

### ИБ, 152-ФЗ, ФСТЭК, ГОСТ TLS и Реестр ПО
- [`rkn-152fz-site-audit`](./rkn-152fz-site-audit/SKILL.md): статический аудит сайтов и фронтенда на нарушения 152-ФЗ и ст. 13.11 КоАП (Google Fonts/Analytics/reCAPTCHA, зарубежные CDN, формы ПДн без чекбокса согласия).
- [`152fz-mobile-sdk-privacy-audit`](./152fz-mobile-sdk-privacy-audit/SKILL.md): аудит мобильных приложений Android/iOS/Flutter перед публикацией в RuStore (зарубежные SDK аналитики, GMS без RuStore fallback, опасные permissions, cleartext HTTP).
- [`ru-pii-secrets-log-audit`](./ru-pii-secrets-log-audit/SKILL.md): детерминированный сканер утечек российских ПДн (ИНН, СНИЛС, паспорта, карты МИР, телефоны) и секретов РФ в коде, логах и перед отправкой в LLM.
- [`ru-csv-152fz-anonymizer`](./ru-csv-152fz-anonymizer/SKILL.md): табличное обезличивание ПДн (`CSV/TSV/XLSX/JSON/JSONL`) с сохранением ссылочной целостности, валидными контрольными суммами и изолированной таблицей соответствия по Приказу РКН № 140.
- [`reestr-po-license-audit`](./reestr-po-license-audit/SKILL.md): аудит лицензий зависимостей (GPL/AGPL/SSPL), зарубежных SDK и генерация SBOM CycloneDX 1.5 под Реестр отечественного ПО Минцифры (ПП 1236) и ГОСТ Р 56939-2024.
- [`fstek-rbpo-21-audit`](./fstek-rbpo-21-audit/SKILL.md): статический аудит репозитория на соответствие практикам безопасной разработки ГОСТ Р 56939-2024 (РБПО) и техническим мерам Приказа ФСТЭК № 21 (УЗ-1..УЗ-4).
- [`ru-crypto-gost-tls-audit`](./ru-crypto-gost-tls-audit/SKILL.md): аудит TLS-конфигов (Nginx/Apache/HAProxy) и X.509 сертификатов ГОСТ Р 34.10-2012 / НУЦ Минцифры (встроенный ASN.1-парсер без OpenSSL, сроки, цепочки, слабые шифры, утечки ключей).

### Финансы, налоги, кадры и бухгалтерия РФ
- [`upd-bank-reconcile`](./upd-bank-reconcile/SKILL.md): сверка реестра УПД, счетов и актов с банковской выпиской (1С / Клиент-Банк).
- [`usn-nds-2026-optimizer`](./usn-nds-2026-optimizer/SKILL.md): калькулятор-аудитор УСН + НДС (5%/7%/22%) и порогов 20 / 272,5 / 490,5 млн ₽ по КУДиР.
- [`fns-ens-reconcile`](./fns-ens-reconcile/SKILL.md): сверка сальдо ЕНС со справкой ФНС и начислениями 1С по КБК и срокам.
- [`1c-osv-60-62-debt-audit`](./1c-osv-60-62-debt-audit/SKILL.md): аудит ОСВ 60, 62 и 76.АВ из 1С (незачтённые авансы по ИНН, краснота, сверка НДС с авансов и 3-летний срок давности).
- [`ru-payroll-ndfl-audit`](./ru-payroll-ndfl-audit/SKILL.md): аудит расчётных ведомостей, 5-ступенчатого НДФЛ (13-22%) и взносов МСП.
- [`hr-tabel-t13-overtime-audit`](./hr-tabel-t13-overtime-audit/SKILL.md): кадровый аудит табелей Т-13 и СКУД (лимиты сверхурочных ст. 99 ТК РФ 4ч/2д и 120ч/год, коллизии с Б/ОТ, расчёт доплат 1.5x/2.0x/ночные).
- [`ru-counterparty-rekvizity-audit`](./ru-counterparty-rekvizity-audit/SKILL.md): пакетная математическая проверка ИНН, ОГРН/ОГРНИП, КПП, БИК, р/с и к/с по алгоритмам ФНС и ЦБ РФ.
- [`self-employed-npd-risk-audit`](./self-employed-npd-risk-audit/SKILL.md): аудит выплат самозанятым (НПД) из CSV/XLSX и выписок `1CClientBankExchange` на риски переквалификации ФНС (лимит 2,4 млн ₽, регулярность, доначисление НДФЛ 13% и взносов 30%).
- [`clientbank-115fz-risk-audit`](./clientbank-115fz-risk-audit/SKILL.md): мультибанковский самоаудит выписок `1CClientBankExchange` (`kl_to_1c.txt`) и CSV/XLSX по критериям 115-ФЗ, 18-МР и ЗСК ЦБ РФ (налоговая нагрузка <0,9%, транзит, НДС-разрывы, дробление <600 тыс. ₽).
- [`ru-lease-lizing-schedule-audit`](./ru-lease-lizing-schedule-audit/SKILL.md): расчёт реальной эффективной ставки `XIRR` графика лизинга, налогового щита (НДС 20%/22% + налог на прибыль 25% vs УСН 15%/6%), перекоса графика и рисков выкупного платежа.

### Маркетплейсы, логистика, склад и закупки РФ
- [`china-batch-landed-cost`](./china-batch-landed-cost/SKILL.md): расчёт партионной себестоимости товаров из Китая (курс юаня на дату оплаты, комиссия перевода, карго, таможня, брак) и выгрузка свежего `sku_cogs.csv`.
- [`wb-ozon-unit-profit`](./wb-ozon-unit-profit/SKILL.md): расчёт реальной чистой прибыли и юнит-экономики селлера Wildberries и Ozon (с контролем неполного COGS).
- [`wb-ozon-sku-rescue`](./wb-ozon-sku-rescue/SKILL.md): симулятор спасения убыточных SKU WB/Ozon (структурный убыток при ДРР 0%, цена безубыточности, порог выкупа, потолок ДРР).
- [`wb-ozon-ovh-acceptance-audit`](./wb-ozon-ovh-acceptance-audit/SKILL.md): аудит штрафов габаритов ОВХ (литраж, коэффициенты x5-x10) и актов расхождений приёмки Wildberries и Ozon с контролем сроков спора 7/14/30 дней.
- [`moysklad-1c-stock-reconcile`](./moysklad-1c-stock-reconcile/SKILL.md): сверка складских остатков и ОСВ 41 МойСклад и 1С (отрицательные остатки, парный пересорт `-N/+N`, кратность `шт`/`уп`, дубли артикулов).
- [`courier-route-delivery-cost-audit`](./courier-route-delivery-cost-audit/SKILL.md): сверка реестров наложенного платежа СДЭК, Boxberry и Почты РФ с заказами CRM (контрольная сумма 14-значных ШПИ, недоплаты НП, убытки на невыкупах).
- [`fz44-bid-margin-audit`](./fz44-bid-margin-audit/SKILL.md): расчёт маржи заявки поставщика по 44-ФЗ/223-ФЗ, стоимости гарантий и порога антидемпинга (ст. 37).

### Строительство, автопарк и маркировка
- [`smeta-lsr-audit`](./smeta-lsr-audit/SKILL.md): аудит строительных смет ЛСР и сверка План vs КС-2 (арифметика, НР/СП, дубли ФЕР/ТЕР/ГЭСН).
- [`ru-fuel-cards-waybill-audit`](./ru-fuel-cards-waybill-audit/SKILL.md): аудит транзакций топливных карт (ОПТИ-24/ЛУКОЙЛ/Роснефть) и путевых листов (превышение бака, неверный вид топлива, перерасход норм Минтранса, ночные сливы).
- [`chestny-znak-kiz-audit`](./chestny-znak-kiz-audit/SKILL.md): валидатор кодов маркировки DataMatrix (КИЗ) GS1 GTIN и сверка ТСД с XML УПД «Честный ЗНАК».

### 1С, платежи, базы данных, облака и DevOps РФ
- [`ru-sbp-yukassa-tbank-webhook-audit`](./ru-sbp-yukassa-tbank-webhook-audit/SKILL.md): аудит вебхуков и интеграций ЮKassa, Т-Банк (Т-Касса), СБП и чеков 54-ФЗ (подписи/HMAC, идемпотентность, ставки НДС, округление).
- [`onec-bsl-audit`](./onec-bsl-audit/SKILL.md): статический аудит кода 1С (BSL) перед релизом (запросы в циклах, `ВЫБРАТЬ *`, транзакции, секреты).
- [`onec-edt-migration-audit`](./onec-edt-migration-audit/SKILL.md): предмиграционный аудит проектов 1С:EDT и XML-выгрузок конфигураций (кодировки, имена файлов, неразрешённые ссылки, устаревшие вызовы).
- [`onec-exchange-plan-xml-audit`](./onec-exchange-plan-xml-audit/SKILL.md): потоковый аудит XML-пакетов обмена 1С `EnterpriseData` и правил КД2 (`ПравилаОбмена.xml`): нулевые GUID, НДС 5%/7%/20%/22%, эхо-циклы и зацикливание ПКО.
- [`onec-roles-rls-audit`](./onec-roles-rls-audit/SKILL.md): аудит прав ролей (`Rights.xml`) и RLS-ограничений конфигураций 1С (избыточные права, интерактивное удаление, ПДн без RLS, тяжёлые подзапросы и роли-клоны).
- [`pg-1c-tuning-audit`](./pg-1c-tuning-audit/SKILL.md): аудит настроек PostgreSQL / Postgres Pro под 1С (`postgresql.conf`/`auto.conf`, OOM `work_mem`, `max_locks_per_transaction`, `jit`, `pg_stat_statements` и deadlock-логи).
- [`clickhouse-schema-query-audit`](./clickhouse-schema-query-audit/SKILL.md): аудит DDL-схем `MergeTree`, партиций `system.parts` и тяжёлых запросов `system.query_log` ClickHouse.
- [`ru-docker-import-substitution-audit`](./ru-docker-import-substitution-audit/SKILL.md): аудит Dockerfile, docker-compose и Helm под импортозамещение и российские реестры (Docker Hub / gcr.io / quay.io, теги `:latest`, Astra Linux / РЕД ОС).
- [`ru-cloud-terraform-audit`](./ru-cloud-terraform-audit/SKILL.md): аудит Terraform (`.tf`) для Yandex Cloud, VK Cloud и Cloud.ru (открытые `0.0.0.0/0` порты, публичные бакеты Object Storage, хардкод ключей, провайдеры и state).
- [`sql-query-plan-audit`](./sql-query-plan-audit/SKILL.md): линтер SQL и разбор планов `EXPLAIN ANALYZE` PostgreSQL (Seq Scan, disk spills, misestimates).
- [`nginx-incident-log-audit`](./nginx-incident-log-audit/SKILL.md): разбор access-логов Nginx: всплески 5xx/499/429, latency p50/p95/p99 и сканеры/боты.

## Стандарты и безопасность

- [Политика безопасности](./SECURITY.md)
- [Кодекс поведения](./CODE_OF_CONDUCT.md)
- [Правила участия](./CONTRIBUTING.md)
- [Лицензия MIT](./LICENSE)
