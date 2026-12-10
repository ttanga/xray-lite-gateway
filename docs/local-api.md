# Локальный API и CLI

Android UI обращается к `http://127.0.0.1:18739/v1/`. Это IPv4 loopback. Порт TPROXY по умолчанию остаётся 15080, а 18739 зарезервирован для API.

## Авторизация

Controller генерирует 32 случайных байта через Go `crypto/rand` при первом запуске и хранит их в `api-token.json` 0600. При первичной установке или явном связывании Magisk возвращает токен через приватный pipe процесса; UI сохраняет его в каталоге Android `noBackupFilesDir`. При обычных обновлениях используются те же файлы. Токен не входит в аргументы запуска, логи, диагностику или резервную копию Android.

APK сначала открывает соединение и запрашивает `GET /v1/identity` со свежим 32-байтным nonce в hex в заголовке `X-XLG-Nonce`. Bearer для этого запроса — hex HMAC-SHA256 от `client:<nonce>` с исходным 32-байтным ключом. Ответ содержит `proof` — hex HMAC-SHA256 от `server:<nonce>`. Только после проверки ответа APK отправляет основной Bearer и данные на том же TCP-соединении. Это защищает их от приложения, занявшего порт при отсутствующем Controller. Остальные операции используют заголовок `Authorization: Bearer <token>`, с постоянным по времени сравнением. CORS отключён. Размер JSON ограничен 128 КиБ, время чтения заголовков — 3 секундами. При потере данных приложения выполните **Link through Magisk**.

## Операции HTTP v1

| Метод | Путь | Тело |
| --- | --- | --- |
| GET | `/v1/status`, `/v1/version`, `/v1/profiles`, `/v1/settings` | Снимок состояния со схемой CLI 1 |
| POST | `/v1/start`, `/v1/stop`, `/v1/restart`, `/v1/check` | Пустое |
| POST | `/v1/import` | JSON `{"name":"home","link":"<VLESS URL>"}` |
| POST | `/v1/select` | JSON `{"name":"home"}` |
| POST | `/v1/select` | JSON `{"name":"home","chain":true}` для выбора цепочки |
| POST | `/v1/chains` | JSON `{"name":"home","profiles":["primary","backup"]}` для создания или обновления порядка |
| POST | `/v1/settings` | Объект `settings` из ответа статуса с изменёнными полями. `autostart` управляет Magisk |

Результат команды возвращается с HTTP 200, `ok` и `message`. HTTP 401 означает ошибку авторизации, 404 — неизвестный путь, 405 — неверный метод, 413 — превышение лимита, 503 — Controller занят или завершает работу. `desired_running`, `controller`, `api_listening`, `xray_pid`, `waiting_network`, `recovering` и `last_error` различают намерение, текущую готовность и восстановление. `gateway_version`, `xray_version` и `api_version` показывают установленные версии. Профиль, который сейчас использует Xray, указан в `running_profile`.

Имена цепочек используют те же символы, что имена профилей. Цепочка содержит упорядоченный непустой список существующих уникальных профилей. Можно сохранить до 32 цепочек. Снимок возвращает `chains` как объект «имя цепочки → список профилей». `active_chain` и `active_profile` обозначают сохранённый выбор. `running_chain` обозначает применённую цепочку, в том числе во время поиска рабочего профиля. `selection_pending` показывает, что изменения ждут Restart.

Start и Restart для цепочки могут вернуть `ok: true` и `state: "waiting_vpn"`, пока Xray проверяет профили при заблокированном транзите. В этом состоянии `xray_pid` может быть ненулевым, а `running_profile` остаётся пустым. При активном перехвате `running_profile` показывает профиль для новых LAN-соединений. `failover_events` содержит до 24 записей от старых к новым. Поля каждой записи — `time` (UTC, RFC 3339), `chain`, `profile` при наличии и `reason`. Возможные причины — `started`, `profile_failed`, `failover`, `failback`, `exhausted` и `restored`.

## Root CLI

`/data/adb/xray-lite/product/bin/xray-lite <command> --json` принимает `version`, `status`, `preflight`, `start`, `stop`, `restart`, `check`, `cleanup`, `configure`, `import`, `select`, `chains`, `shutdown` и `crash-xray`. `configure`, `import`, `select` и `chains` принимают тот же JSON по stdin. CLI сохраняет приватный Unix socket и схему 1. `version` можно вызвать без запуска daemon. `status` и большинство других CLI-команд запускают отсутствующий Controller, если исполняемый файл доступен и обслуживание завершено. После аварии сначала фиксируйте процессы, firewall и трафик напрямую через ADB. `shutdown` при уже отсутствующем daemon ставит паузу на текущую загрузку без запуска Controller.

ADB или SSH предоставляют доступ к CLI. Для ручной диагностики допустим временный `adb forward` до 18739. Авторизация сохраняется, а HTTP `Host` должен соответствовать `127.0.0.1:18739` или `localhost:18739`. APK и CLI сами не создают forward. [Команды HIL](hil.md)
