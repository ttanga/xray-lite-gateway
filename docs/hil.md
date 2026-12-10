# Предстоящая проверка на Pixel 6a

Эти шаги выполняет владелец при отдельном HIL-сеансе. Сверьте интерфейсы, адреса, процессы и правила непосредственно перед проверкой. Описанные ниже сценарии автономной версии ещё не подтверждены на устройстве.

## Подготовка

```sh
export PIXEL_SERIAL=27081JEGR16707 CLIENT_IFACE=en0
# Выполнять только во время согласованного HIL
scripts/deploy-apk.sh "$PIXEL_SERIAL"
px() { adb -s "$PIXEL_SERIAL" shell -T "$@"; }
xl() { px "su -c '/data/adb/xray-lite/product/bin/xray-lite $1 --json'"; }
xl version
```

Используйте подписанный APK. Для чистой установки нужен отдельный согласованный тестовый профиль устройства или подготовленный снимок без root-компонентов Xray Lite. Удаление APK не удаляет root-компоненты. Если порт или правила заняты старым PoC или другим шлюзом, сначала проверьте их владельца и отдельно согласуйте снятие конфликтующих ресурсов. Импортируйте VLESS ссылкой или QR в UI. Для ограниченного теста задайте явный тестовый источник и назначение CIDR /32. [Установка и операции](operations.md)

## Маршруты macOS и baseline

Пример ниже использует тестовый IPv4 1.1.1.1 и Cloudflare trace. Подставьте актуальный IPv4 Pixel, подтверждённый VPN egress и актуальный ожидаемый DNS A-ответ. До изменения маршрута отдельно снимите direct baseline. Сохраните вывод `route -n get` и DNS-ответ.

```sh
export TEST_IP=1.1.1.1 TEST_HOST=1.1.1.1 TEST_PATH=/cdn-cgi/trace
export UDP_QUERY=example.com
# Задайте PIXEL_IP, EXPECTED_EGRESS и UDP_ANSWER для текущего стенда.
route -n get -inet "$TEST_IP"
sudo route -n add -inet -host "$TEST_IP" "$PIXEL_IP"
route -n get -inet "$TEST_IP"
# gateway должен совпасть с PIXEL_IP, interface с CLIENT_IFACE.
CYCLES=1 scripts/hil-lan.sh
```

Для IPv6 используйте текущий link-local Pixel с зоной MacBook и отдельный host route к тестовому адресу.

```sh
TEST_IP6=2606:4700:4700::1111
# Задайте PIXEL_IP6 без зоны.
route -n get -inet6 "$TEST_IP6"
sudo route -n add -inet6 -host "$TEST_IP6" "$PIXEL_IP6%$CLIENT_IFACE"
route -n get -inet6 "$TEST_IP6"
```

Проверяйте фактические `gateway` и `interface` перед каждой сетевой пробой и снова перед оценкой результата после аварии, изменения сети или восстановления. Адрес IPv6 должен совпасть вместе с зоной. Если маршрут ушёл через основной роутер или другой интерфейс, запишите **INVALID** и исправьте маршрут до повторения. Для проверки scoped-клона используйте `route -n get -inet -ifscope "$CLIENT_IFACE" "$TEST_IP"` или вариант `-inet6` с `TEST_IP6`. Сопоставьте с `netstat -rn -f inet` или `netstat -rn -f inet6`. Удалять можно только проверенный scoped host-клон конкретного тестового адреса и старого next-hop. Проверьте точный host, флаги HOST и IFSCOPE и происхождение клона. При сомнении остановите тест.

```sh
# Только для подтверждённого кешированного host-клона. OLD_HOP — из его записи.
sudo route -n delete -inet -host -ifscope "$CLIENT_IFACE" "$TEST_IP" "$OLD_HOP"
# Для IPv6 подставьте -inet6, TEST_IP6 и старый next-hop с зоной.
route -n get -inet "$TEST_IP"
```

TCP baseline требует успешного HTTPS и ожидаемого VPN egress. UDP baseline требует проверенного A-ответа через `dig +notcp +ignore`. Exit 0 при пустом или неожиданном DNS-ответе не проходит baseline. Stop проверяется только после успешного baseline, с фактическим next-hop, обоими FORWARD-guards и классификацией ошибки TCP/UDP. Сбой TLS, DNS или неверный маршрут — **INVALID**. Любой фактический HTTP или UDP DNS-ответ при ожидаемой блокировке требует расследования. Сравните счётчики firewall до и после пробы.

## Сценарии автономной версии

| Сценарий | Что зафиксировать |
| --- | --- |
| Первый запуск подписанного APK | Приложение один раз запрашивает Magisk, автоматически ставит компоненты, запускает Controller и открывает статус. Проверьте владельца и режим каталогов, исполняемых файлов и токена через `stat`, не читая содержимое токена. Импортируйте QR и запустите шлюз. |
| Миграция предыдущего Controller | Установите поверх старого APK. Профили и настройки сохраняются, UI предлагает обновление. При работающем ядре сравните PID и правила до подтверждения. После подтверждения проверьте возобновление VPN. |
| HTTP и авторизация | Проверьте listener через `px "su -c 'ss -lnt'"`. Должен быть только `127.0.0.1:18739`. С LAN и по адресу Pixel подключение к этому порту не проходит. Локальные запросы без Bearer и с неверным значением дают 401. Запросы с действительным токеном проверяйте через UI. |
| Polling и Activity | Сравните события Magisk и процессы за несколько интервалов. Автообновление не должно вызывать su или сдвигать UI. Закройте UI, выполните `px "am force-stop org.xraylite.gateway"`, проверьте egress и PID Xray. Повторно откройте приложение и сравните состояние. |
| Обычное обновление APK | Сравните Controller PID, Xray PID, egress, настройки и имена профилей до установки, после установки и после первого открытия. Повторное связывание не требуется. |
| Low Latency | На исходной системе сравните вывод и exit `cmd wifi help`, вывод `dumpsys wifi` и UI. Проверьте 0 → 4 по запросу, Release после Stop, внешнее включение до Start и потерю владения после аварии Controller. Все изменения режима согласуйте для HIL отдельно. |
| Watchdog Xray и Stop | До аварии снимите PID и baseline. Вызовите `xl crash-xray`, дождитесь нового PID и повторите TCP/UDP. Отдельно вызовите Stop во время повторных попыток и дождитесь более 30 секунд. Xray должен остаться остановленным, guards — активными. Проверьте Restart и смену профиля в период ожидания. |
| Авария Controller | Перед аварией подтвердите PID по полному пути и установите ожидаемый режим Autostart. После SIGKILL сначала смотрите процессы, firewall и трафик напрямую, без `xl status`. С выключенным Autostart проверьте сохранение guards и восстановление через UI. С включённым Autostart учитывайте короткое окно до смены PID Controller и Xray. |
| Потеря и возврат Wi-Fi | При сохранённом Start отключите Wi-Fi только на согласованном стенде. Проверьте ожидание LAN и видимые guards. Восстановите Wi-Fi, проверьте новый next-hop, правила и egress. Если Xray остался пригоден, его PID не меняется. |
| Смена LAN IP, subnet, upstream | Используйте контролируемый DHCP или тестовую точку. Сверьте `ip`, запись `lan` и MAC next-hop. Для явного несовместимого source CIDR проверьте безопасное ожидание и сохранение источника. Проверьте исчезновение отдельного собственного route или hook на тестовом стенде, без затрагивания чужих ресурсов. |
| Reboot и административная пауза | С включённым Autostart проверьте сохранённый Start и затем сохранённый Stop в отдельных загрузках. Фиксируйте порядок появления guards, Xray и TPROXY. После `xl shutdown` и до явного запуска проверьте отсутствие рестарта прямыми наблюдениями. Отдельно проверьте boot с отключённым Autostart. |
| IPv6 guard и трафик Pixel | С выключенным IPv6 forwarding блокировка транзита не доказывает работу ip6tables. Изолированный тест с согласованным IPv6 forwarding должен подтвердить рост счётчика DROP на реальном routed пакете. Проверьте собственный ICMP IPv4/IPv6 и HTTPS Pixel в браузере при running и Stop. |
| Недоступный VPN endpoint | Согласованно прервите upstream для тестового профиля. Проверяйте egress и TCP/UDP, PID Xray должен сохраниться. После восстановления VPN снова измерьте egress. |
| Управляемое обновление | Подтвердите замену при активном автономном режиме. Проверьте guards в перерыве, сохранность профилей, версии, восстановление egress и старого намерения. На отдельном тестовом состоянии проверьте ошибку установки, понятный этап, exit code и повторное обновление. |
| Локальный API недоступен | При выключенном Autostart остановите daemon штатным Shutdown и откройте UI. Должна быть отдельная ошибка Controller без повторного su на каждом polling. Через явное Recover проверьте возвращение статуса. |
| Отзыв Magisk-разрешения | Отзовите разрешение при живом Controller и отдельно при необходимости его запустить. Зафиксируйте, продолжает ли работать уже запущенный root-процесс и доступны ли HTTP и root-восстановление. После повторной выдачи разрешения выполните Recover или Link по необходимости. |

Прямые команды диагностики до любого CLI-вызова, способного восстановить daemon:

```sh
px "su -c 'ps -A -o PID,PPID,NAME,ARGS; ss -lnt'"
px "su -c 'iptables -t filter -S FORWARD; ip6tables -t filter -S FORWARD'"
px "su -c 'iptables -t filter -nvL XLG2_FORWARD; ip6tables -t filter -nvL XLG2_FORWARD'"
px "su -c 'iptables -t mangle -S; ip -4 rule show; ip -4 route show table all'"
```

Проверка HTTP без просмотра токена. `forward tcp:0` выбирает временный порт MacBook.

```sh
HIL_API_PORT=$(adb -s "$PIXEL_SERIAL" forward tcp:0 tcp:18739)
curl --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' \
  -H 'Host: 127.0.0.1:18739' "http://127.0.0.1:$HIL_API_PORT/v1/status"
curl --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' \
  -H 'Host: 127.0.0.1:18739' -H 'Authorization: Bearer invalid' \
  "http://127.0.0.1:$HIL_API_PORT/v1/status"
adb -s "$PIXEL_SERIAL" forward --remove "tcp:$HIL_API_PORT"
```

## Снятие тестовых маршрутов

Сначала убедитесь, что тестовые host routes всё ещё указывают на заданный Pixel next-hop. Удалите только маршруты, успешно созданные этой проверкой. Повторите `route -n get` для обоих адресов. При неверном совпадении разберитесь с конкретной host-записью. Default route и маршруты других целей не меняйте.

```sh
sudo route -n delete -inet -host "$TEST_IP" "$PIXEL_IP"
sudo route -n delete -inet6 -host "$TEST_IP6" "$PIXEL_IP6%$CLIENT_IFACE"
route -n get -inet "$TEST_IP"
route -n get -inet6 "$TEST_IP6"
xl stop
xl cleanup
```

## Офлайн-проверки итерации

На macOS выполнены `go test ./...`, `go test -race ./...`, `go vet ./...`, `sh -n` для shell-скриптов, сборка Controller для Android ARM64 и офлайн-сборка Gradle APK. Go-тесты покрывают HTTP Bearer и проверку подлинности listener, общий обработчик CLI/HTTP, отмену Watchdog, миграцию LAN-плана, сохранение намерения и откат при штатном сбое замены Controller. Временный shell-стенд отдельно проверил ошибки архива, блокировку при конкурирующей установке, отказ повторной первичной установки и классификацию неверного next-hop. Тот же стенд подтвердил совместимость со старым файлом shell-блокировки. В локальном Linux-контейнере без сети прошли тесты Controller, включая завершение дочернего процесса после смерти родителя через `Pdeathsig`. Android lifecycle, Magisk, SELinux и реальный трафик проверяются сценариями выше.

## Автоматическая регрессия macOS

```sh
python3 scripts/hil-regression.py full --egress 187.7.203.205
```

Требуются USB ADB, настроенный профиль Gateway и тестовый CIDR. `--serial`, `--egress` и `--dns` задают параметры стенда. `quick` проверяет baseline и API, `full` выбирает все сценарии. Runner запоминает `desired_running` и `autostart`, временно отключает Autostart и при необходимости запускает Gateway для сетевого baseline. После успеха, ошибки, Ctrl+C или SIGTERM он восстанавливает оба значения на доступном устройстве и проверяет их чтением. Ошибка восстановления приводит к ненулевому коду выхода. При первой ошибке Runner прекращает запуск сценариев и удаляет только созданный им host route. При смене IP Runner перестраивает собственный маршрут. Для Wi-Fi и перезагрузки требуется явный флаг `--disruptive` и USB ADB.

`reboot_running` проверяет автономную загрузку с Desired Start, готовность правил и слушателей, TCP egress и UDP DNS. `reboot_stopped` проверяет автономную загрузку Controller с Desired Stop, обе цепочки `XLG2_FORWARD` и их хуки, отсутствие Xray, TPROXY и policy routing, а также таймауты TCP и UDP через Pixel. После этого сценарий проверяет возобновление трафика через VPN по Start. IPv6 проверяется по правилам. Независимая проверка счётчика IPv6 DROP при включённом forwarding остаётся ручной.

## Модульный Runner

`python3 scripts/hil-regression.py --list` не требует устройства. Для отдельной проверки загрузки используйте `--only reboot_running --disruptive` или `--only reboot_stopped --disruptive`. Доступны также `--group recovery`, `--all` и `--exclude reboot_running,reboot_stopped`. Настройки вне Git хранятся в `~/.config/xray-lite-gateway/hil.json` (`serial`, `expected_egress`, `dns`). CLI имеет приоритет. Каждый модуль `scripts/hil/tests/*.py` объявляет NAME, GROUPS, ORDER, DISRUPTIVE, NEEDS_ROUTE и run_test(ctx). Общий Context обнаруживает окружение один раз, обновляет адрес после сетевых переходов и владеет маршрутами. Перед выбранным сетевым сценарием выполняется baseline. Поддерживается macOS. Low Latency и визуальный UI остаются ручными.
