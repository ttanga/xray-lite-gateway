# Xray Lite Gateway

Домашний LAN-шлюз для Android ARM64 с Magisk. Pixel принимает TCP/UDP, которые LAN-клиент или роутер уже направляет через него как через следующий узел, и передаёт их отдельному Xray Core через TPROXY. Собственные соединения Pixel используют обычную маршрутизацию Android.

Целевой формат — один APK с Kotlin/Compose UI, Go Controller, отдельным Xray и компонентами установки. Go владеет процессом Xray, LAN-правилами и приватными JSON-настройками. UI управляет ими через версионированный CLI. [Архитектура](docs/architecture.md)

[Shell PoC](prototype/README.md) сохранён с примерами, первоначальной инструкцией для Pixel, импортом VLESS и офлайн-тестами. [Результаты его аппаратной проверки](docs/prototype-results.md)
