# onec-roles-rls-audit

Детерминированный статический аудитор XML-выгрузок ролей **1С:Предприятие** (`Rights.xml` и 1C:EDT `*.rights`) и ограничений доступа на уровне записей (**RLS**).

Работает исключительно на стандартной библиотеке Python 3.10+ (`xml.etree.ElementTree`, `decimal.Decimal` с округлением `ROUND_HALF_UP`). Автоматически определяет кодировку (`UTF-8-sig`, `UTF-8`, `CP1251`), очищает XML-пространства имен 1С и подходит для встраивания в CI/CD.

## Проверяемые правила

| Код | Уровень | Описание |
| --- | --- | --- |
| `RLS001` | `critical` | Опасные административные права у неадминистративных ролей (точное имя роли не входит в `ПолныеПрава`, `Администратор`, `АдминистраторСистемы`, `FullAccess`, `SystemAdministrator`): `setForNewObjects=true`, `Administration`, `DataAdministration`, `UpdateDataBaseConfiguration`, `ExclusiveMode`, `InteractiveOpenExtDataProcessors`, `InteractiveOpenExtReports`. |
| `RLS002` | `critical` | Прямое интерактивное удаление (`InteractiveDelete`, `InteractiveDeleteMarked`, `InteractiveDeletePredefinedData`, `InteractiveClearDeletionMarkPredefinedData`) на `Document.*`, `Catalog.*`, `ChartOfAccounts.*`, `AccumulationRegister.*` для операционных ролей. |
| `RLS003` | `high` | Права `Read`/`Update`/`Insert`/`Delete` на чувствительные объекты ПДн, зарплаты и финансов (`ФизическиеЛица`, `Сотрудники`, `НачислениеЗарплаты`, `БанковскиеСчета`, `РасчетныеСчета`, `ПаспортныеДанные`, `Пользователи`) без активного блока `<restrictionByCondition>`. |
| `RLS004` | `high` | Тяжелые для СУБД паттерны внутри `<condition>`: вложенные подзапросы `ВЫБРАТЬ ... ИЗ ...` внутри `ГДЕ` (кроме типовых таблиц групп доступа БСП 3.1 `ЗначенияГруппДоступа`, `КлючиДоступа*`, `ТаблицыГруппДоступа`, `СоставыГруппДоступа`), цепочки `ИЛИ` (`OR`) по разыменованным полям через точку или предикаты `ПОДОБНО` (`LIKE`). |
| `RLS005` | `high` | Битый синтаксис RLS (несбалансированные скобки/кавычки), захардкоженные GUID вместо параметров сеанса (`&ТекущийПользователь`, `&ДоступныеОрганизации`) или пустой `<condition>` при объявленном `<restrictionByCondition>`. |
| `RLS006` | `medium` | Избыточные роли-клоны с индексом Жаккара `>= 90.00%` по множеству троек `(объект, право, RLS-условие)` (вычисление через `Decimal`). |

## Быстрый старт

Аудит каталога ролей конфигурации (пример из репозитория):

```bash
python scripts/audit_onec_roles_rls.py \
  --target examples/Roles \
  --out-dir examples/sample_output
```

Запуск в строгом режиме CI/CD (код выхода `2` при наличии `critical` или `high`):

```bash
python scripts/audit_onec_roles_rls.py \
  --target examples/Roles \
  --out-dir examples/sample_output \
  --strict
```

Проверка одного файла `Rights.xml`:

```bash
python scripts/audit_onec_roles_rls.py \
  --target examples/Roles/БухгалтерЗарплата/Ext/Rights.xml \
  --out-dir examples/sample_output_single
```

## Формируемые отчеты

В директории `--out-dir` создаются три файла:
- `onec_roles_rls_audit.json` - структурированный отчет с кросс-ролевой матрицей привилегий (`privilege_matrix`), таблицей схожести ролей и списком замечаний.
- `onec_roles_rls_audit.md` - читаемая сводка в Markdown для разработчиков 1С и специалистов ИБ.
- `onec_roles_rls_audit.csv` - таблица замечаний с защитой от CSV Formula Injection (экранирование ведущих `=`, `+`, `-`, `@`, `\t`, `\r` в текстовых ячейках).

## Коды выхода CLI

- `0` - аудит завершен успешно (без `--strict` или без замечаний уровня `critical`/`high`).
- `1` - отсутствует `--target`, ошибка парсинга XML или не найдено ни одного файла ролей.
- `2` - включен `--strict` и найдены замечания уровня `critical` или `high`.

## Совместимость и ограничения

- Требуется Python 3.10+, внешние пакеты не нужны.
- Поддерживается структура выгрузки Конфигуратора (`Roles/<ИмяРоли>/Ext/Rights.xml`), формат 1C:EDT (`Roles/<ИмяРоли>/Rights.rights` / `*.rights`) и отдельные XML-файлы с узлом `<Rights>`.
- Роли с точным именем из списка `ПолныеПрава`, `Администратор`, `АдминистраторСистемы`, `FullAccess`, `SystemAdministrator` освобождаются от правил `RLS001`, `RLS002` и `RLS003`.
- Аудит выполняется локально по XML-файлам без подключения к базе 1С и без изменения исходных файлов.

## Тестирование

```bash
python -m pytest -q tests
```

## Лицензия

Распространяется под лицензией [MIT](./LICENSE).
