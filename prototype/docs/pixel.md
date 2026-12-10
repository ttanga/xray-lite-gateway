# Первый ручной запуск на Pixel 6a

План предназначен для будущего прогона владельцем на MacBook и Pixel 6a в одной LAN. Используйте независимый USB-доступ и контрольный сервер, который записывает адрес источника и принимает HTTPS и UDP на известном IPv4. Для UDP удобен тестовый DNS-сервис с уникальным именем запроса. До запуска через Pixel отсутствуют маршруты клиентов, а предыдущий Pixel Gateway остановлен и освободил свои сетевые ресурсы штатными средствами.

## Подготовка

На Mac из каталога `prototype/` подготовьте Android ARM64-бинарник Xray. Для совместимой с офлайн-проверкой версии возьмите `Xray-android-arm64-v8a.zip` версии `v26.11.9`, сверьте SHA-256 архива с опубликованным и извлеките `xray`. Укажите путь в `XRAY_ARM64`. [Официальный релиз Xray Core](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)

```sh
PIXEL=27081JEGR16707
STAGE=$(mktemp -d)
tar -cf "$STAGE/xray-lite.tar" bin lib
adb -s "$PIXEL" push "$STAGE/xray-lite.tar" /data/local/tmp/xray-lite.tar
adb -s "$PIXEL" push "$XRAY_ARM64" /data/local/tmp/xray-lite-core
adb -s "$PIXEL" shell 'su -c "umask 077; mkdir -p /data/adb/xray-lite/core /data/adb/xray-lite/profiles && cd /data/adb/xray-lite && tar -xf /data/local/tmp/xray-lite.tar && cp /data/local/tmp/xray-lite-core core/xray && chmod 700 . core/xray bin/xray-lite"'
```

Посмотрите IPv4-адрес и имя интерфейса Pixel. Возьмите `LAN_CLIENT` из адреса MacBook и `LAN_SUBNET` из общей Wi-Fi сети. Сохраните у себя `LAN_CONFIG` на основе примера, указав `DESTINATION` равным IPv4 контрольного сервера с `/32`. Сохраните заполненный `VPN_PROFILE` на основе подходящего шаблона в приватном локальном каталоге, отдельном от репозитория. Передача по stdin записывает профиль сразу в приватный каталог Pixel. [Примеры LAN и VPN](../config/examples)

```sh
adb -s "$PIXEL" shell 'su -c "ip -4 -o addr show; ip -4 rule show; cat /proc/sys/net/ipv4/ip_forward"'
adb -s "$PIXEL" shell -T 'su -c "umask 077; cat > /data/adb/xray-lite/lan.conf"' < "$LAN_CONFIG"
adb -s "$PIXEL" shell -T 'su -c "umask 077; cat > /data/adb/xray-lite/profiles/primary.conf && chmod 600 /data/adb/xray-lite/profiles/primary.conf"' < "$VPN_PROFILE"
```

Откройте второй USB-сеанс для диагностики и оставьте его доступным на протяжении теста. Команда `xl` запускается на Mac.

```sh
xl() { adb -s "$PIXEL" shell "su -c '/data/adb/xray-lite/bin/xray-lite $*'"; }
xl preflight
xl plan
xl start
xl check
xl logs
```

Параметры `xl` в примерах фиксированные. Для профилей с другими именами используйте имена из латиницы, цифр, `_` и `-`. Если preflight сообщает конфликт ресурсов, устраните его штатными средствами соответствующего сервиса и повторите проверку. При включённом IPv4 forwarding отложите первый запуск до отдельного выбора безопасной конфигурации Pixel.

## Проверка MacBook → Pixel

Перед добавлением маршрута проверьте доступность HTTPS и UDP на контрольном сервере обычным способом и запишите исходный внешний IP MacBook. Затем укажите действительные `TEST_IP`, `TEST_HOST`, `TEST_NAME` и `PIXEL_IP`. Подставьте путь контрольного HTTPS-сервиса вместо `/ip`, если он отличается.

```sh
sudo route -n add -host "$TEST_IP" "$PIXEL_IP"
route -n get "$TEST_IP"
curl --noproxy '*' --connect-timeout 5 --resolve "$TEST_HOST:443:$TEST_IP" "https://$TEST_HOST/ip"
dig @"$TEST_IP" "$TEST_NAME" TXT +notcp +ignore +time=2 +tries=1
```

1. Сопоставьте HTTPS и UDP-запросы с журналом контрольного сервера. Зафиксируйте VPN egress, исходное назначение и совпадение тестового запроса. Проверьте обычный интернет и доступ к локальным сервисам на самом Pixel.
2. Выполните `xl stop`. Оставьте маршрут на MacBook и повторите оба запроса. На сервере не должно быть новых запросов с прямого адреса. Проверьте, что `xl status` показывает активную защиту `forward4` и `forward6`. Выполните `xl start` и повторите успешный тест.
3. Для отдельного теста потери перехвата или policy routing держите контрольные запросы изолированными и используйте USB. Сначала убедитесь, что фильтры `FORWARD` установлены, затем временно отведите только один из перехватывающих ресурсов. На сервере ожидается отсутствие прямого egress, а `xl check` должен сообщить о проблеме. Повторный `xl start` восстанавливает отсутствующие собственные правила. Замену системных настроек Android для этого теста не требуется.
4. Для сравнения при разных состояниях Tethering BPF повторите тот же тест в отдельном аппаратном эксперименте владельца. Снимите только диагностический вывод `dumpsys tethering` и по желанию `tc filter show dev <LAN_IF> ingress`. Наблюдайте реальный путь пакетов в обоих состояниях. При смене Wi-Fi дополнительно проверьте `xl check`, повторный запуск и сохранение собственного доступа Pixel.

## Завершение и ручное восстановление

Снимите тестовый маршрут на MacBook до удаления защитных правил. `status` после `stop` должен показывать сохранённые запреты. После `cleanup` режим `network=unconfigured` означает отсутствие сохранённого сетевого плана.

```sh
sudo route -n delete -host "$TEST_IP" "$PIXEL_IP"
xl stop
xl status
xl cleanup
xl status
```

При ошибке оставьте тестовый маршрут снятым и сохраните независимый USB-доступ. Для диагностики соберите `xl status`, `xl logs`, `ip -4 rule show`, `ip -4 route show table all`, `iptables -t mangle -S`, `iptables -S FORWARD` и `ip6tables -S FORWARD`. Если операция прервалась, её можно повторить. При неизвестном содержимом цепочки или сомнительном PID CLI запросит ручную проверку. Сравните только цепочки `XLG_*`, точные подключения и таблицу `27222` с планом и частным снимком `run/lan.conf`. Сохраните защиту до снятия всех клиентских маршрутов и не очищайте системные таблицы Android целиком.
