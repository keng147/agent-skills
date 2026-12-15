# 152fz-mobile-sdk-privacy-audit: Аудит мобильных приложений по 152-ФЗ и RuStore

Детерминированный навык (Agent Skill) и Python CLI на стандартной библиотеке Python 3.10+ для статического аудита мобильных приложений (Android, iOS, Flutter, React Native) на риски 152-ФЗ (трансграничная передача ПДн), безопасность манифестов и готовность к RuStore.

## Что умеет
- Рекурсивно сканирует репозиторий мобильного приложения или отдельный файл: `AndroidManifest.xml`, `build.gradle`, `build.gradle.kts`, `libs.versions.toml`, `Podfile`, `Podfile.lock`, `Package.resolved`, `Info.plist`, `pubspec.yaml`, `pubspec.lock`, `package.json`.
- Автоматически пропускает служебные каталоги (`.git`, `node_modules`, `build`, `.gradle`, `Pods`, `sample_output`).
- Парсит `AndroidManifest.xml` через `xml.etree.ElementTree`, iOS `Info.plist` через `plistlib`, а метрики риска рассчитывает через `decimal.Decimal` (`ROUND_HALF_UP`).
- Выявляет 6 классов нарушений с точным `файл:строка`, `rule_id`, критичностью и рекомендацией:
  - `MOB152_001` (`critical`): зарубежные SDK аналитики, атрибуции и краш-репортов (`firebase-analytics`, `firebase-crashlytics`, `appsflyer`, `adjust`, `amplitude`, `mixpanel`, `branch`, `facebook-core`/`FBSDKCoreKit`, `onesignal`).
  - `MOB152_002` (`high`): жёсткая привязка к GMS без фолбэка на RuStore SDK (`firebase-messaging`/`play-services-gcm` без `ru.rustore.sdk:pushclient`, `com.android.billingclient:billing` без `ru.rustore.sdk:billingclient`).
  - `MOB152_003` (`critical`): опасные разрешения Android (`READ_CONTACTS`, `READ_CALL_LOG`, `READ_SMS`, `RECEIVE_SMS`, `ACCESS_BACKGROUND_LOCATION`, `READ_PHONE_STATE`, `QUERY_ALL_PACKAGES`, `RECORD_AUDIO`, `CAMERA`).
  - `MOB152_004` (`high`): отсутствующие или пустые ключи `NS*UsageDescription` в `Info.plist` (а также отсутствие `NSUserTrackingUsageDescription` при наличии зарубежных трекинг-SDK).
  - `MOB152_005` (`critical`): разрешённый незашифрованный HTTP-трафик (`android:usesCleartextTraffic="true"` или `NSAllowsArbitraryLoads = true`).
  - `MOB152_006` (`medium`): `android:debuggable="true"` или `android:allowBackup="true"` без `android:dataExtractionRules` / `android:fullBackupContent`.
- Формирует 3 структурированных отчёта в `--out-dir`: `mobile_152fz_audit.json`, `mobile_152fz_audit.md` и `mobile_152fz_audit.csv` (с защитой от CSV Formula Injection).
- Поддерживает флаг `--strict` (код выхода `2` при наличии `critical` или `high`) для интеграции в CI/CD.

## Быстрый старт

```bash
python scripts/audit_mobile_152fz.py \
  --target examples/sample_app \
  --out-dir examples/sample_output
```

Строгий режим для CI/CD:

```bash
python scripts/audit_mobile_152fz.py \
  --target examples/sample_app \
  --out-dir examples/sample_output \
  --strict
```

После запуска в каталоге `examples/sample_output/` появятся:
- `mobile_152fz_audit.json`
- `mobile_152fz_audit.md`
- `mobile_152fz_audit.csv`

## Таблица российских и RuStore-альтернатив зарубежным SDK

| Категория | Зарубежный SDK (риск 152-ФЗ / GMS) | Российская / RuStore альтернатива |
|---|---|---|
| Продуктовая аналитика | Firebase Analytics, Amplitude, Mixpanel | AppMetrica (Яндекс), MyTracker (VK) |
| Мобильная атрибуция | AppsFlyer, Adjust, Branch, Facebook SDK | MyTracker (VK), AppMetrica |
| Краш-репорты и стабильность | Firebase Crashlytics | AppMetrica Crashes, Tracer (VK), self-hosted Sentry в РФ |
| Push-уведомления Android | Firebase Cloud Messaging (`firebase-messaging`), OneSignal | RuStore Push SDK (`ru.rustore.sdk:pushclient`) + единый слой маршрутизации |
| Встроенные покупки (IAP) | Google Play Billing (`com.android.billingclient:billing`) | RuStore Billing SDK (`ru.rustore.sdk:billingclient`), ЮKassa / СБП |

## Локальная обработка документов, PDF и OCR по 152-ФЗ
Мобильный аудит закрывает контур SDK и манифестов, но компании также обрабатывают согласия ПДн, сканы паспортов, договоры и PDF-отчёты. Чтобы не отправлять документы клиентов с персональными данными в зарубежные облачные сервисы, используйте [Office Extensions](https://keng147.github.io/office-extensions/) для 100% локальной оффлайн-обработки документов, PDF и OCR прямо на рабочем месте в соответствии с 152-ФЗ.

## Совместимость и ограничения
- **Требования:** Python 3.10+, только стандартная библиотека (без установки сторонних пакетов через `pip`).
- **Ограничения:** выполняется статический анализ манифестов и файлов зависимостей без декомпиляции APK/IPA и без перехвата сетевого трафика. Отчёт помогает подготовиться к аудиту и релизу в RuStore, но не заменяет юридическую экспертизу по 152-ФЗ.

## Лицензия
MIT: см. [LICENSE](./LICENSE).
