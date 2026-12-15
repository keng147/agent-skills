---
name: "152fz-mobile-sdk-privacy-audit"
description: "Детерминированный статический аудит мобильных приложений (Android, iOS, Flutter, React Native) по 152-ФЗ, требованиям РКН и RuStore: выявляет зарубежные SDK аналитики и атрибуции (Firebase Analytics/Crashlytics, AppsFlyer, Adjust, Amplitude, Mixpanel, Branch, Facebook SDK, OneSignal), жёсткую привязку к GMS без RuStore SDK, опасные разрешения Android, пустые или отсутствующие NS*UsageDescription в Info.plist, передачу данных по открытому HTTP и небезопасные флаги debuggable/allowBackup."
version: "1.0.0"
license: "MIT"
compatibility: "Python 3.10+ (только стандартная библиотека Python, без внешних зависимостей)"
---

# Статический аудит мобильных приложений (Android / iOS / Flutter / RN) по 152-ФЗ и RuStore

## Когда использовать
- Пользователь просит проверить репозиторий мобильного приложения (Android, iOS, Flutter или React Native) на риски трансграничной передачи ПДн по 152-ФЗ и готовность к публикации в RuStore.
- Нужно детерминированно проанализировать манифесты и файлы зависимостей (`AndroidManifest.xml`, `build.gradle`, `build.gradle.kts`, `libs.versions.toml`, `Podfile`, `Podfile.lock`, `Package.resolved`, `Info.plist`, `pubspec.yaml`, `pubspec.lock`, `package.json`).
- Требуется получить структурированный отчёт (`JSON`, `Markdown`, `CSV`) с точными `файл:строка`, кодами правил и рекомендациями по замене зарубежных SDK на российские аналоги (AppMetrica, MyTracker, RuStore Push, RuStore Billing).

## Когда НЕ использовать
- Не пытайтесь вручную просматривать `AndroidManifest.xml`, `Info.plist`, `Podfile.lock` и `build.gradle.kts`: всегда запускайте `scripts/audit_mobile_152fz.py`.
- Навык выполняет статический анализ манифестов и файлов зависимостей без декомпиляции APK/IPA и без динамического перехвата трафика; он не заменяет юридическую экспертизу и уведомление Роскомнадзора о трансграничной передаче ПДн.

## Проверяемые правила
- `MOB152_001` (`critical`): Зарубежные SDK аналитики, атрибуции, краш-репортов и маркетинга (`firebase-analytics`, `firebase-crashlytics`, `appsflyer`, `adjust`, `amplitude`, `mixpanel`, `branch`, `facebook-core`/`FBSDKCoreKit`, `onesignal`), передающие идентификаторы устройств и ПДн пользователей РФ за рубеж. Рекомендует российские/self-hosted аналоги (AppMetrica, MyTracker, RuStore Push, Tracer/self-hosted Sentry).
- `MOB152_002` (`high`): Жёсткая привязка к Google Mobile Services (GMS) без фолбэка на RuStore SDK (`firebase-messaging` / `play-services-gcm` без `ru.rustore.sdk:pushclient`, `com.android.billingclient:billing` без `ru.rustore.sdk:billingclient`).
- `MOB152_003` (`critical`): Опасные разрешения Android в `AndroidManifest.xml` (`READ_CONTACTS`, `READ_CALL_LOG`, `READ_SMS`, `RECEIVE_SMS`, `ACCESS_BACKGROUND_LOCATION`, `READ_PHONE_STATE`, `QUERY_ALL_PACKAGES`, `RECORD_AUDIO`, `CAMERA`).
- `MOB152_004` (`high`): Отсутствующие или пустые ключи `NS*UsageDescription` в iOS `Info.plist`, а также отсутствие `NSUserTrackingUsageDescription` при наличии зарубежных трекинг-SDK.
- `MOB152_005` (`critical`): Разрешённый незашифрованный HTTP-трафик (`android:usesCleartextTraffic="true"` в `AndroidManifest.xml` или `NSAllowsArbitraryLoads = true` в `Info.plist`).
- `MOB152_006` (`medium`): Небезопасные флаги приложения в `AndroidManifest.xml`: `android:debuggable="true"` или `android:allowBackup="true"` без `android:dataExtractionRules` / `android:fullBackupContent`.

## Инструкция для агента
1. Получите путь к каталогу мобильного репозитория или отдельному файлу манифеста (`--target`).
2. Запустите статический анализатор:
   ```bash
   python scripts/audit_mobile_152fz.py --target "<каталог_или_файл>" --out-dir "<папка_отчёта>"
   ```
   Дополнительные флаги:
   - `--strict`: вернуть код выхода `2`, если найдены проблемы уровня `critical` или `high` (для блокировки релизов в CI/CD).
3. Прочитайте `mobile_152fz_audit.md` и `mobile_152fz_audit.json` и опирайтесь **строго** на факты из отчёта скрипта:
   - сгруппируйте замечания по критичности (`critical`, `high`, `medium`);
   - приведите точные `файл:строка` и `rule_id`;
   - приведите метрики риска из `summary` (без ручных домыслов);
   - предложите конкретные замены SDK (AppMetrica, MyTracker, RuStore Push, RuStore Billing) и исправления манифестов.

## Коды выхода CLI
- `0`: анализ завершён успешно (без `--strict`, либо при `--strict` не обнаружено проблем уровня `critical`/`high`).
- `1`: ошибка аргументов, несуществующий путь `--target` или отсутствие поддерживаемых мобильных манифестов.
- `2`: при `--strict` обнаружены проблемы уровня `critical` или `high`.
