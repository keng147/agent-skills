# rkn-152fz-site-audit: Статический аудит сайта по 152-ФЗ (Роскомнадзор)

Детерминированный навык (Agent Skill) и Python CLI для статической проверки исходников сайтов, шаблонов и фронтенд-проектов на типовые нарушения требований 152-ФЗ и Роскомнадзора.

## Что умеет
- Рекурсивно сканирует одиночный файл или каталог проекта (`.html`, `.htm`, `.jsx`, `.tsx`, `.vue`, `.astro`, `.php`, `.twig`, `.css`, `.scss`, `.js`, `.ts`) в кодировках `UTF-8-sig`, `UTF-8`, `CP1251` и `CP866`.
- Автоматически пропускает служебные каталоги (`node_modules`, `.git`, `vendor`, `__pycache__`, `sample_output`).
- Выявляет 8 ключевых рисков 152-ФЗ с точным указанием `file:line`, `rule_id`, критичности, фрагмента кода и рекомендации:
  - `RKN001` (`critical`): зарубежная веб-аналитика и пиксели (`google-analytics.com`, `googletagmanager.com`, `gtag(`, `connect.facebook.net`, `fbevents.js`, `tiktok`, `hotjar`, `amplitude`, `mixpanel`, `intercom`);
  - `RKN002` (`high`): зарубежные шрифты и медиа-виджеты (`fonts.googleapis.com`, `fonts.gstatic.com`, `use.typekit.net`, `youtube.com/embed`, `player.vimeo.com`);
  - `RKN003` (`high`): зарубежные капчи (`google.com/recaptcha`, `gstatic.com/recaptcha`, `hcaptcha.com`, `challenges.cloudflare.com/turnstile`);
  - `RKN004` (`medium`): зарубежные публичные CDN (`cdnjs.cloudflare.com`, `cdn.jsdelivr.net`, `unpkg.com`, `ajax.googleapis.com`, `code.jquery.com`);
  - `RKN005` (`critical`): `<form>` с полями ПДн (`email`, `tel`, `phone`, `name`, `fio`, `фио`, `телефон`, `почта`, `паспорт`, `инн`) без чекбокса согласия ПДн и ссылки/упоминания политики;
  - `RKN006` (`critical`): предустановленная галочка согласия (`checked` / `defaultChecked` у `type="checkbox"` в контексте согласия ПДн);
  - `RKN007` (`high`): наличие счётчиков метрики (`mc.yandex.ru`, `ym(`, `top-fwz1.mail.ru`) при отсутствии в проекте признаков cookie-баннера/уведомления о cookies;
  - `RKN008` (`high`): отсутствие во всём проекте ссылки на Политику обработки ПДн/конфиденциальности (`privacy`, `policy`, `политик`, `персональных данных`, `152-фз`).
- Формирует три структурированных отчёта: `rkn_152fz_audit.json`, `rkn_152fz_audit.md` и `rkn_152fz_audit.csv` (с защитой от CSV Formula Injection).
- Поддерживает флаг `--strict` (код выхода `2` при наличии `critical`/`high`) для встраивания в CI/CD.

## Быстрый старт

```bash
python scripts/audit_site_152fz.py ^
  --target examples/sample_site ^
  --out-dir examples/sample_output
```

На выходе в `examples/sample_output/` появятся `rkn_152fz_audit.json`, `rkn_152fz_audit.md` и `rkn_152fz_audit.csv`.

## Локальная работа с документами клиентов по 152-ФЗ
Если помимо сайта компания обрабатывает анкеты, договоры и таблицы с персональными данными клиентов, важно не загружать такие файлы в сторонние облачные сервисы. Для локальной обработки документов прямо на рабочем месте без передачи ПДн в облако см. [Office Extensions](https://keng147.github.io/office-extensions/).

## Совместимость и ограничения
- **Протестировано:** локальный запуск Python 3.10+ и `pytest` на Windows с синтетическим сайтом (`examples/sample_site/`).
- **Статус в живых агентных средах (`not_tested`):** запуск внутри рантаймов GigaCowork / GigaCode / Claude Code / Codex отдельно не проверялся; проверены YAML-метаданные `SKILL.md` и работа CLI.
- **Ограничения:** выполняется статический анализ исходных файлов без исполнения JavaScript и без сетевых запросов; не заменяет юридический аудит и регистрацию в реестре операторов ПДн РКН.

## Лицензия
MIT: см. [LICENSE](./LICENSE).
