#!/bin/sh
# Run from the routed test client, with adb explicitly targeting the Pixel.
set -eu
: "${PIXEL_SERIAL:?Set PIXEL_SERIAL}"
: "${TEST_HOST:?Set TEST_HOST to the TLS name of your HTTP egress probe}"
: "${TEST_IP:?Set TEST_IP to the probe IPv4 address}"
: "${EXPECTED_EGRESS:?Set EXPECTED_EGRESS to the IPv4 VPN egress}"
: "${UDP_QUERY:?Set UDP_QUERY to a record served by DNS at TEST_IP}"
: "${UDP_ANSWER:?Set UDP_ANSWER to the expected one-line UDP A record}"
cycles=${CYCLES:-1}
case "$cycles" in ''|*[!0-9]*) exit 2 ;; esac
[ "$cycles" -gt 0 ] || exit 2

xl() {
    # Only the constant commands below are passed as the second argument of su.
    adb -s "$PIXEL_SERIAL" shell -T "su -c '/data/adb/xray-lite/product/bin/xray-lite $1 --json'"
}

tcp() {
    curl --noproxy '*' -4fsS --connect-timeout 3 --max-time 5 \
        --resolve "$TEST_HOST:443:$TEST_IP" "https://$TEST_HOST/ip"
}

udp() {
    dig -4 +notcp +ignore +tries=1 +time=2 "@$TEST_IP" "$UDP_QUERY" A "$@"
}

blocked() {
    xl status | python3 -c 'import json,sys; s=json.load(sys.stdin); sys.exit(not(s["guard_ipv4"] and s["guard_ipv6"] and s["xray_pid"] == 0))'
    if body=$(tcp 2>/dev/null) || [ -n "$body" ]; then
        printf '%s\n' "Kill Switch failure: HTTPS response" >&2
        exit 1
    fi
    response=$(udp 2>/dev/null || true)
    if printf '%s\n' "$response" | grep -q 'status:'; then
        printf '%s\n' "Kill Switch failure: DNS response over UDP" >&2
        exit 1
    fi
}

recovered() {
    xl check
    [ "$(tcp)" = "$EXPECTED_EGRESS" ] || { printf '%s\n' "Incorrect HTTPS egress" >&2; exit 1; }
    for attempt in 1 2 3; do
        if [ "$(udp +short)" = "$UDP_ANSWER" ]; then
            printf 'UDP recovered on attempt %s\n' "$attempt"
            return
        fi
    done
    printf '%s\n' "UDP did not recover" >&2
    exit 1
}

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
xl crash-xray
blocked
xl start
recovered
