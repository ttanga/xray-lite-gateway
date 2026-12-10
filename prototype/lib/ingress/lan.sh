# LAN configuration is data. Never source a settings file as shell code.
read_settings() {
    settings_file=$1
    settings_handler=$2
    [ -f "$settings_file" ] || die "Settings file is missing: $settings_file"
    while IFS= read -r setting || [ -n "$setting" ]; do
        case "$setting" in
            ''|'#'*) continue ;;
            *=*) "$settings_handler" "${setting%%=*}" "${setting#*=}" ;;
            *) die "Expected KEY=VALUE in $settings_file" ;;
        esac
    done < "$settings_file"
}

lan_setting() {
    case "$1" in
        LAN_IF) lan_if=$2 ;;
        LAN_CLIENT) lan_client=$2 ;;
        LAN_SUBNET) lan_subnet=$2 ;;
        DESTINATION) destination=$2 ;;
        PROXY_PORT) proxy_port=$2 ;;
        LOCAL_ADDRESSES) [ "$saved_network" = yes ] || die 'LOCAL_ADDRESSES is reserved'; local_addresses=$2 ;;
        *) die 'Unknown LAN setting' ;;
    esac
}

# Accept canonical IPv4 notation. When an address is supplied, check membership.
ipv4_prefix() {
    case "$1" in *[!0-9./]*) return 1 ;; esac
    case "${2:-}" in *[!0-9.]*) return 1 ;; esac
    awk -v prefix="$1" -v member="${2:-}" '
        function ipv4(s, octets, i, n) {
            if (split(s, octets, /\./) != 4) return -1
            for (i = 1; i <= 4; i++) {
                if (octets[i] !~ /^(0|[1-9][0-9]*)$/ || octets[i] > 255) return -1
                n = 256 * n + octets[i]
            }
            return n
        }
        BEGIN {
            if (split(prefix, p, "/") != 2 || p[2] !~ /^(0|[1-9][0-9]?)$/ || p[2] > 32) exit 1
            base = ipv4(p[1]); size = 2 ^ (32 - p[2]); host = ipv4(member)
            if (base < 0 || int(base / size) * size != base) exit 1
            if (member != "" && (host < 0 || int(host / size) * size != base)) exit 1
        }' </dev/null
}

valid_port() {
    case "$1" in ''|0*|*[!0-9]*) return 1 ;; esac
    [ "${#1}" -le 5 ] && [ "$1" -le 65535 ]
}

load_lan() {
    saved_network=$2
    lan_if= lan_client= lan_subnet= local_addresses=
    destination=0.0.0.0/0 proxy_port=15080
    read_settings "$1" lan_setting
    case "$lan_if" in ''|-*|lo|*[!A-Za-z0-9_.-]*) die 'Invalid LAN_IF' ;; esac
    [ "${#lan_if}" -le 15 ] || die 'Invalid LAN_IF length'
    ipv4_prefix "$lan_client/32" && ipv4_prefix "$lan_subnet" "$lan_client" ||
        die 'LAN_CLIENT must be an IPv4 address inside canonical LAN_SUBNET'
    case "$lan_client" in 0.*|127.*|169.254.*|22[4-9].*|23[0-9].*|24[0-9].*|25[0-5].*) die 'LAN_CLIENT must be a LAN unicast address' ;; esac
    ipv4_prefix "$destination" || die 'DESTINATION must be a canonical IPv4 CIDR'
    valid_port "$proxy_port" && [ "$proxy_port" -ge 1024 ] || die 'PROXY_PORT must be in 1024..65535'
    if [ "$saved_network" = yes ]; then
        [ -n "$local_addresses" ] || die 'Saved network has no local address snapshot'
        for address in $local_addresses; do ipv4_prefix "$address/32" || die 'Invalid saved local address'; done
    fi
}

observe_lan() {
    link=$(ip -o link show dev "$lan_if") || die "LAN interface unavailable: $lan_if"
    printf '%s\n' "$link" | grep -Eq '[<,]UP[,>]' || die "LAN interface is down: $lan_if"
    addresses=$(ip -4 -o addr show) || die 'Cannot read Pixel IPv4 addresses'
    on_lan=$(printf '%s\n' "$addresses" | awk -v iface="$lan_if" '$2 == iface && $3 == "inet" {print $4}')
    found_lan=no
    for address in $on_lan; do
        if [ "${address#*/}" = "${lan_subnet#*/}" ] && ipv4_prefix "$lan_subnet" "${address%/*}"; then found_lan=yes; fi
    done
    [ "$found_lan" = yes ] || die "LAN_SUBNET has no local address on $lan_if"
    local_addresses=$(printf '%s\n' "$addresses" | awk '$3 == "inet" {
        split($4, a, "/"); print a[1]
        for (i = 5; i < NF; i++) if ($i == "brd") print $(i+1)
    }' | sort -u | awk '{printf "%s%s", sep, $0; sep=" "}')
    case " $local_addresses " in *" $lan_client "*) die 'LAN_CLIENT matches a Pixel IPv4 address or local broadcast' ;; esac
    reply_route=$(ip -4 route get "$lan_client") || die 'No IPv4 return route to LAN_CLIENT'
    printf '%s\n' "$reply_route" | awk -v iface="$lan_if" '
        NR == 1 {
            for (i = 1; i < NF; i++) {
                if ($i == "via") exit 1
                if ($i == "dev" && $(i+1) == iface) found = 1
            }
        }
        END {if (!found) exit 1}' || die "LAN_CLIENT needs an on-link return route via $lan_if"
}

check_forwarding() {
    forwarding=$(cat "$SYSNET/ipv4/ip_forward") || die 'Cannot read IPv4 forwarding'
    lan_forwarding=$(cat "$SYSNET/ipv4/conf/$lan_if/forwarding") || die 'Cannot read LAN IPv4 forwarding'
    [ "$forwarding/$lan_forwarding" = 0/0 ] || die 'P0.1 requires IPv4 forwarding disabled on the Pixel and LAN ingress'
}

network_settings() {
    printf 'LAN_IF=%s\nLAN_CLIENT=%s\nLAN_SUBNET=%s\nDESTINATION=%s\nPROXY_PORT=%s\nLOCAL_ADDRESSES=%s\n' \
        "$lan_if" "$lan_client" "$lan_subnet" "$destination" "$proxy_port" "$local_addresses"
}
