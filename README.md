# Xray Lite Gateway

Домашний LAN-шлюз для Android ARM64 с Magisk. Pixel принимает TCP/UDP, уже направленные через него LAN-клиентом или роутером, и передаёт их Xray через TPROXY. Собственные соединения Pixel используют маршрутизацию Android.

Один подписанный APK содержит UI на Kotlin/Compose, постоянный Go Controller и проверенную ARM64-сборку Xray v26.11.9. При первом открытии разрешите root в Magisk. Приложение установит компоненты, запустит Controller и подключится к нему. Импортируйте VLESS TLS/REALITY ссылкой или QR-кодом и нажмите Start. Закрытие приложения не останавливает шлюз.

В **Profiles** можно выбрать отдельный VPN-профиль или собрать именованную цепочку и задать порядок резервов. При смене профиля или цепочки шлюз проверяет новый VPN, сохраняя действующий маршрут и Kill Switch. **Home** показывает профиль для новых соединений, а **Diagnostics** показывает события переключения. [Выбор цепочки и диагностика](docs/operations.md#цепочки-vpn-профилей)

Для новых установок Wi-Fi Low Latency включён по умолчанию. На тестовом Pixel 6a режим существенно сократил задержки HTTPS. Он может увеличить энергопотребление Wi-Fi. Переключатель доступен в LAN settings, а обновление сохраняет текущее значение. [Замеры и результаты HIL](docs/hil.md)

- [Установка, миграция, автономная работа и обновление](docs/operations.md)
- [Локальный HTTP API и CLI](docs/local-api.md)
- [Архитектура и границы Kill Switch](docs/architecture.md)
- [Сценарии проверки на Pixel 6a](docs/hil.md)

## Локальная подписанная сборка

Нужны Go 1.26, JDK 17, Gradle 9.3.1 или 9.5.x, Android SDK Platform 36 и Build Tools 36.0.0. Для офлайн-сборки заранее заполните кэш Gradle и положите официальный архив Xray в `build/Xray-android-arm64-v8a.zip` или задайте `XRAY_ARCHIVE`. Сборка проверяет SHA-256 закреплённого релиза. При намеренной смене закреплённого артефакта укажите его `XRAY_SHA256` и `XRAY_VERSION`. [Релиз Xray Core](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)

```sh
scripts/test-core.sh
ANDROID_HOME=/path/to/sdk GRADLE=/path/to/gradle scripts/build-apk.sh --offline
ANDROID_HOME=/path/to/sdk scripts/sign-apk.sh
```

Подписанный APK находится в `build/xray-lite-gateway.apk`. Подписывающий скрипт использует постоянный `~/.config/xray-lite-gateway/signing.jks`, alias `xray-lite-gateway` и пароль из macOS Keychain `xray-lite-gateway-signing`. Workflow `.github/workflows/build-apk.yml` запускается вручную и использует уже настроенные `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_PASSWORD` и `ANDROID_KEY_ALIAS`.

Для отдельной установки используйте `scripts/deploy-apk.sh ADB_SERIAL`. Команда `scripts/build-and-deploy.sh ADB_SERIAL` собирает, подписывает и устанавливает APK на устройство. `app-debug.apk` предназначен для входа в скрипт подписи.

[Архив Shell PoC](prototype/README.md) · [Результаты аппаратной проверки PoC](docs/prototype-results.md)
