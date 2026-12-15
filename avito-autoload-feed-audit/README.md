# avito-autoload-feed-audit - Аудит фидов Автозагрузки Авито

Детерминированный навык (Agent Skill) и Python CLI для авитологов и менеджеров товарных фидов. Проверяет XML-фиды Автозагрузки Авито (`<Ads formatVersion="3">`) и табличные выгрузки (`CSV`, `XLSX`) на ошибки валидации и риски отклонения модерацией до отправки на площадку.

## Что умеет
- Читает XML-фиды Автозагрузки Авито (`.xml`, с защитой от XXE/DOCTYPE), а также `.csv` (`UTF-8-sig`, `UTF-8`, `CP1251`, `CP866`; разделители `;`, `,`, `\t`) и `.xlsx` (при установленном `openpyxl`).
- Проверяет обязательные поля:
  - `Id` не пустой;
  - `Category` не пустой;
  - `Title` не пустой и не длиннее `50` символов (настраивается `--max-title-len`);
  - `Description` не пустой;
  - `Price` - корректное положительное число (`Decimal > 0`).
- Находит критические риски модерации:
  - дубли `Id` (`duplicate_id`);
  - дубли пары `Title + Address` (`duplicate_title_address`, риск блокировки за дублирование/спам);
  - запрещённые номера телефонов (`+7`, `8 (9xx)`, `89xxxxxxxxx`) внутри `Description` (`prohibited_phone_in_description`);
  - запрещённые внешние ссылки (`http://`, `https://`, `t.me/`, `wa.me/`, `vk.com/`, `www.`) внутри `Description` (`prohibited_url_in_description`);
  - отсутствие изображений `<Images><Image url="..."/></Images>` (`missing_images`).
- Формирует `avito_feed_audit.json`, `avito_feed_audit.md` и `avito_feed_audit.csv` с защитой от инъекции формул (`csv_safe`).

## Быстрый старт

```bash
python scripts/audit_avito_feed.py \
  --feed examples/avito_autoload_sample.xml \
  --out-dir out_example
```

## Совместимость и ограничения
- **Протестировано:** локальный запуск Python 3.10+ и `pytest` на Windows с синтетическими фидами (`examples/`).
- **Статус в живых агентных средах (`not_tested`):** запуск внутри рантаймов GigaCowork / GigaCode / Claude Code / Codex отдельно не проверялся; проверены YAML-метаданные `SKILL.md` и CLI.
- **Ограничения:** локальный статический аудит структуры и текста объявлений (не проверяет доступность URL картинок по сети и не загружает фид через API Авито).

## Работа с заявками Авито в Битрикс24
Если обращения с Авито попадают в Битрикс24 и нужно контролировать обработку лидов и повторные касания в CRM, подробнее о решениях для Битрикс24: [https://keng147.github.io/b24-crm-helper/](https://keng147.github.io/b24-crm-helper/).

## Лицензия
MIT - см. [LICENSE](./LICENSE).
