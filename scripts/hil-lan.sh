#!/bin/sh
# Run from the routed macOS client. This script does not create routes.
set -eu
: "${PIXEL_SERIAL:?Set PIXEL_SERIAL}"
: "${PIXEL_IP:?Set PIXEL_IP to the current IPv4 next-hop}"
: "${TEST_HOST:?Set TEST_HOST to the TLS name or IP of the HTTPS probe}"
: "${TEST_IP:?Set TEST_IP to the probe IPv4 address}"
: "${EXPECTED_EGRESS:?Set EXPECTED_EGRESS to the IPv4 VPN egress}"
: "${UDP_QUERY:?Set UDP_QUERY to a record served by DNS at TEST_IP}"
: "${UDP_ANSWER:?Set UDP_ANSWER to the expected one-line UDP A record}"
cycles=${CYCLES:-1}
path=${TEST_PATH:-/ip}
iface=${CLIENT_IFACE:-en0}
case "$cycles" in ''|*[!0-9]*) exit 2 ;; esac
[ "$cycles" -gt 0 ] || exit 2

invalid() {
    printf 'INVALID: %s\n' "$1" >&2
    exit 2
}

route_check() {
    actual=$(route -n get -inet "$TEST_IP" 2>/dev/null) || invalid "no route to the probe"
    gateway=$(printf '%s\n' "$actual" | awk '$1 == "gateway:" { print $2 }')
    network=$(printf '%s\n' "$actual" | awk '$1 == "interface:" { print $2 }')
    [ "$gateway" = "$PIXEL_IP" ] && [ "$network" = "$iface" ] ||
        invalid "probe route uses ${gateway:-unknown} via ${network:-unknown}; expected $PIXEL_IP via $iface"
}

xl() {
    # Only the constant commands below are passed as the second argument of su.
    adb -s "$PIXEL_SERIAL" shell -T "su -c '/data/adb/xray-lite/product/bin/xray-lite $1 --json'"
}

tcp() {
    curl --noproxy '*' -4sS --connect-timeout 3 --max-time 5 \
        --resolve "$TEST_HOST:443:$TEST_IP" "https://$TEST_HOST$path"
}

udp() {
    dig -4 +notcp +ignore +tries=1 +time=2 "@$TEST_IP" "$UDP_QUERY" A "$@"
}

blocked() {
    xl status | python3 -c 'import json,sys; s=json.load(sys.stdin); sys.exit(not(s["guard_ipv4"] and s["guard_ipv6"] and s["xray_pid"] == 0))'
    route_check
    tcp_rc=0
    body=$(tcp 2>/dev/null) || tcp_rc=$?
    route_check
    if [ "$tcp_rc" -eq 0 ] || [ -n "$body" ]; then
        printf '%s\n' "Kill Switch failure: HTTPS response" >&2
        exit 1
    fi
    case "$tcp_rc" in 7|28) ;; *) invalid "unclassified curl failure (exit $tcp_rc)" ;; esac
    route_check
    dns_rc=0
    response=$(udp 2>&1) || dns_rc=$?
    route_check
    if printf '%s\n' "$response" | grep -q 'status:'; then
        printf '%s\n' "Kill Switch failure: DNS response over UDP" >&2
        exit 1
    fi
    [ "$dns_rc" -eq 9 ] && printf '%s\n' "$response" | grep -Eq 'timed out|no servers could be reached' ||
        invalid "unclassified DNS failure (exit $dns_rc)"
}

recovered() {
    xl check
    route_check
    body=$(tcp) || invalid "HTTPS baseline failed"
    route_check
    egress=$(printf '%s\n' "$body" | awk '/^ip=/ { sub(/^ip=/, ""); print; found=1 } /^[0-9.]+$/ { print; found=1 } END { if (!found) exit 1 }') ||
        invalid "HTTPS baseline did not contain an IP"
    [ "$egress" = "$EXPECTED_EGRESS" ] || { printf '%s\n' "Incorrect HTTPS egress" >&2; exit 1; }
    for attempt in 1 2 3; do
        route_check
        answer=$(udp +short) || answer=
        route_check
        if [ "$answer" = "$UDP_ANSWER" ]; then
            printf 'UDP recovered on attempt %s\n' "$attempt"
            return
        fi
    done
    printf '%s\n' "UDP did not return the expected answer" >&2
    exit 1
}

route_check
xl start
recovered
i=1
while [ "$i" -le "$cycles" ]; do
    xl stop
    blocked
    xl start
    recovered
    printf 'Cycle %s/%s completed\n' "$i" "$cycles"
    i=$((i + 1))
done
