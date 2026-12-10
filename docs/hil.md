# Проверка Go Controller на Pixel 6a

Эти команды предназначены для отдельного запуска владельцем. Сначала закончите параллельный эксперимент, удалите маршруты клиентов через Pixel и используйте штатные команды Stop/Cleanup того шлюза, который занял LAN-правила. Для PoC команды приведены в его инструкции. [Проверка и откат shell PoC](../prototype/docs/pixel.md)

## Подготовка

```sh
export PIXEL_SERIAL=27081JEGR16707
scripts/deploy-apk.sh "$PIXEL_SERIAL"
# На Pixel откройте приложение, разрешите root в Magisk и нажмите Install components.
# Импортируйте приватную VLESS-ссылку. В LAN settings можно ограничить источник и назначение CIDR /32.

xl() {
  adb -s "$PIXEL_SERIAL" shell -T "su -c '/data/adb/xray-lite/product/bin/xray-lite $1 --json'"
}
xl version
xl preflight
xl start
xl check
```

Укажите на тестовом клиенте маршрут к одному внешнему IPv4 через обнаруженный LAN-адрес Pixel. В качестве тестовой цели используйте свой HTTPS endpoint, который на `/ip` возвращает адрес клиента, и свой UDP DNS endpoint на том же IPv4. Проверьте маршрут до адреса. Пример для macOS с параметрами из вашего стенда:

```sh
sudo route -n add -host "$TEST_IP" "$PIXEL_IP"
route -n get "$TEST_IP"
```

Для запуска HIL экспортируйте `TEST_IP`, `TEST_HOST`, `EXPECTED_EGRESS`, `UDP_QUERY` и `UDP_ANSWER`. Затем выполните:

```sh
CYCLES=1 scripts/hil-lan.sh
CYCLES=100 scripts/hil-lan.sh
```

Скрипт проверяет TCP и ожидаемый внешний IP, UDP без перехода на TCP, остановку и запуск, аварийное завершение принадлежащего Controller Xray и восстановление. При остановленном Xray должны сохраняться обе блокировки FORWARD, HTTPS не должен возвращать ответ и DNS не должен отвечать по UDP. Сценарий 100 циклов включает до трёх попыток UDP на восстановление. Скрипт оставляет Go-шлюз запущенным и не меняет маршруты клиента, BPF или настройки Wi-Fi.

## Проверка недоступности VPN

При работающем шлюзе и маршруте к тестовой цели временно отключите тестового VPN-пользователя штатными средствами вашего сервера. Повторите HTTPS и DNS-проверки по тестовому маршруту. Убедитесь, что доступ отсутствует, а интернет самого Pixel работает. После повторного включения пользователя повторите TCP/UDP-проверки и проверьте ожидаемый внешний IP. Проводите экранный тест Low Latency отдельно и сопоставляйте UDP-повторы с полем `low_latency` и показаниями `dumpsys wifi`. IPv6 FORWARD, дополнительного клиента, Padavan и BPF проверяйте отдельными HIL-сценариями.

## Откат стенда

Сначала удалите тестовый next-hop маршрут и проверьте таблицу клиента. Для macOS:

```sh
sudo route -n delete -host "$TEST_IP" "$PIXEL_IP"
route -n get "$TEST_IP"
xl stop
xl cleanup
xl status
```

Для обновления только Go Core выполните `scripts/build-core.sh` и `scripts/deploy-core.sh "$PIXEL_SERIAL"`. Скрипт останавливает Go-версию, меняет только её бинарник и показывает фактическую версию. Возобновите работу через Start и Check.
