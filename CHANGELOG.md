# Changelog

## В разработке

- Зафиксирован переход к Go Controller, Kotlin/Compose и отдельному Xray Core в Android APK.
- Shell PoC сохранён в prototype вместе с импортом VLESS, ALPN, fingerprint, исправлением разбора таблицы и историей испытаний.
- Реализованы Go Controller и CLI/JSON, приватное хранение и ручной выбор VLESS TLS/REALITY профилей, управление дочерним Xray через Wait и защита при смерти Controller.
- Перенесены LAN TCP/UDP TPROXY, отдельная policy routing table, IPv4/IPv6 Kill Switch и проверка сетевых конфликтов. Добавлена опциональная проверяемая настройка Wi-Fi Low Latency.
- Добавлены приложение Kotlin/Compose, упаковка и первичная установка двух ARM64-компонентов, отдельные сборки и dev-обновление Go Core, офлайн-тесты и ручной сценарий HIL.

## P0.1 — Manual LAN Gateway PoC

- Добавлены Android shell CLI, LAN ingress для одного IPv4-источника, TCP/UDP TPROXY и отдельный запрет IPv4/IPv6-транзита с выбранного интерфейса.
- Добавлены ручной выбор профиля, проверка и управление внешним Xray Core ARM64, примеры VLESS TLS и REALITY и журнал операций.
- Добавлены офлайн-тесты с подменой Android-команд, проверка примеров нативным Xray на хосте и план аппаратной проверки MacBook и Pixel 6a.
