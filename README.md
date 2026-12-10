# Xray Lite Gateway

Домашний LAN-шлюз для Android ARM64 с Magisk. Pixel принимает TCP/UDP, которые LAN-клиент или роутер уже направили через него как через следующий узел, и передаёт их отдельному Xray Core через TPROXY. Собственные соединения Pixel используют обычную маршрутизацию Android.

APK содержит Kotlin/Compose UI, Go Controller и отдельный ARM64 Xray. В приложении можно установить компоненты, импортировать и выбрать именованный VLESS-профиль, настроить LAN и Low Latency, запускать, останавливать и проверять шлюз. Переключение профиля применяется при следующем Start после остановки или при Restart. После закрытия UI процесс Controller остаётся отдельным root-процессом. Автозапуск через Magisk после перезагрузки запланирован. [Архитектура и границы защиты](docs/architecture.md)

## Локальная сборка

```sh
scripts/test-core.sh
scripts/build-core.sh
ANDROID_HOME=/path/to/sdk GRADLE=/path/to/gradle \
  XRAY_ARCHIVE=/path/to/Xray-android-arm64-v8a.zip scripts/build-apk.sh --offline
```

Для Go нужен Go 1.26. Для APK нужны JDK 17, Gradle 9.3.1 или 9.5.x, Android SDK Platform 36 и Build Tools 36.0.0. На чистом окружении Gradle должен получить зависимости из Google Maven, Maven Central и Gradle Plugin Portal перед офлайн-сборкой. Архив Xray v26.11.9 проверяется по SHA-256 релиза. Для сборки с другой официальной ARM64 версией укажите архив и опубликованный для него `XRAY_SHA256`. Пересборка Xray не требуется. APK содержит лицензию из выбранного релиза. [Релиз Xray Core](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)

Результаты сборки находятся в `build/xray-lite` и `android/app/build/outputs/apk/debug/app-debug.apk`. Для проверки на конкретном устройстве используются `scripts/deploy-apk.sh ADB_SERIAL` и `scripts/deploy-core.sh ADB_SERIAL`. CI запускается через `workflow_dispatch`. [План аппаратной проверки](docs/hil.md)

## CLI

На Android CLI запускается через Magisk от root из `/data/adb/xray-lite/product/bin/xray-lite`. Добавьте `--json` для ответа схемы 1. В ответ входят состояние Controller и Xray, версии, имена профилей, состояние защиты и локальные сетевые проверки.

| Команды | Действие |
| --- | --- |
| `version`, `status` | Версия бинарника и фактическое состояние шлюза |
| `preflight`, `check` | Проверка исходных условий и локальной готовности работающего шлюза |
| `start`, `stop`, `restart` | Управление Xray и перехватом с сохранением Kill Switch при остановке |
| `configure`, `import`, `select` | Настройки LAN, импорт и выбор VPN-профиля с JSON по stdin |
| `cleanup` | Явное освобождение LAN-правил после удаления клиентского маршрута через Pixel |
| `shutdown` | Stop и завершение Controller для обновления бинарника |
| `crash-xray` | Принудительное завершение собственного дочернего Xray для HIL |

[Shell PoC](prototype/README.md) сохранён с примерами, первоначальной инструкцией для Pixel, импортом VLESS и офлайн-тестами. [Аппаратные результаты shell PoC](docs/prototype-results.md)
