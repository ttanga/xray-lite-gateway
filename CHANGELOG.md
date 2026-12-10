# Changelog

## В разработке

- Зафиксирован переход к Go Controller, Kotlin/Compose и отдельному Xray Core в Android APK.
- Shell PoC сохранён в prototype вместе с импортом VLESS, ALPN, fingerprint, исправлением разбора таблицы и историей испытаний.

## P0.1 — Manual LAN Gateway PoC

- Добавлены Android shell CLI, LAN ingress для одного IPv4-источника, TCP/UDP TPROXY и отдельный запрет IPv4/IPv6-транзита с выбранного интерфейса.
- Добавлены ручной выбор профиля, проверка и управление внешним Xray Core ARM64, примеры VLESS TLS и REALITY и журнал операций.
- Добавлены офлайн-тесты с подменой Android-команд, проверка примеров нативным Xray на хосте и план аппаратной проверки MacBook и Pixel 6a.
