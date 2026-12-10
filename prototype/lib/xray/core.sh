profile_setting() {
    case "$1" in
        SERVER) server=$2 ;;
        SERVER_PORT) server_port=$2 ;;
        SERVER_NAME) server_name=$2 ;;
        UUID) uuid=$2 ;;
        SECURITY) security=$2 ;;
        FLOW) flow=$2 ;;
        REALITY_PASSWORD) reality_password=$2 ;;
        SHORT_ID) short_id=$2 ;;
        ALPN) alpn=$2 ;;
        FINGERPRINT) fingerprint=$2 ;;
        *) die 'Unknown VPN profile setting' ;;
    esac
}

valid_host() {
    case "$1" in ''|*[!a-zA-Z0-9.-]*|[.-]*|*[.-]) return 1 ;; esac
    [ "${#1}" -le 253 ]
}

load_profile() {
    profile=$1
    case "$profile" in ''|[!A-Za-z0-9]*|*[!A-Za-z0-9_-]*) die 'Invalid VPN profile name' ;; esac
    [ "${#profile}" -le 64 ] || die 'VPN profile name is too long'
    profile_file=$DATA/profiles/$profile.conf
    require_private "$profile_file" '600:0|400:0'
    server= server_port=443 server_name= uuid= security= flow= reality_password= short_id= alpn= fingerprint=
    read_settings "$profile_file" profile_setting
    valid_host "$server" && valid_host "$server_name" || die "Invalid server or TLS name in profile $profile"
    valid_port "$server_port" || die "Invalid server port in profile $profile"
    printf '%s\n' "$uuid" | grep -Eq '^[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}$' || die "Invalid UUID in profile $profile"
    case "$flow" in ''|xtls-rprx-vision) ;; *) die "Unsupported VLESS flow in profile $profile" ;; esac
    case "$fingerprint" in
        ''|chrome) ;;
        *) die 'Unsupported fingerprint' ;;
    esac
    case "$alpn" in
        ''|h2|http/1.1|h2,http/1.1|http/1.1,h2) ;;
        *) die 'Unsupported ALPN' ;;
    esac
    [ "$security" = tls ] || [ -z "$alpn" ] ||
        die 'ALPN is supported only for TLS profiles'
    case "$security" in
        tls)
            [ -z "$reality_password$short_id" ] || die "Unexpected REALITY settings in TLS profile $profile"
            ;;
        reality)
            case "$reality_password" in *[!A-Za-z0-9_-]*) die "Invalid REALITY server key in profile $profile" ;; esac
            [ "${#reality_password}" -eq 43 ] || die "Invalid REALITY server key in profile $profile"
            case "$short_id" in *[!a-fA-F0-9]*) die "Invalid REALITY short ID in profile $profile" ;; esac
            [ "${#short_id}" -le 16 ] && [ "$(( ${#short_id} % 2 ))" -eq 0 ] || die "Invalid REALITY short ID in profile $profile"
            ;;
        *) die "SECURITY must be tls or reality in profile $profile" ;;
    esac
}

render_xray() {
    case "$security" in
        tls)
            stream="\"tlsSettings\": {\"serverName\": \"$server_name\""
            if [ -n "$fingerprint" ]; then
                stream="$stream, \"fingerprint\": \"$fingerprint\""
            fi
            if [ -n "$alpn" ]; then
                alpn_json=$(printf '%s' "$alpn" | sed 's/,/","/g')
                stream="$stream, \"alpn\": [\"$alpn_json\"]"
            fi
            stream="$stream}"
            ;;
        reality) stream="\"realitySettings\": {\"serverName\": \"$server_name\", \"fingerprint\": \"chrome\", \"password\": \"$reality_password\", \"shortId\": \"$short_id\"}" ;;
    esac
    cat <<EOF
{
  "log": {"access": "none", "error": "none", "loglevel": "none"},
  "inbounds": [{
    "tag": "lan", "listen": "127.0.0.1", "port": $proxy_port,
    "protocol": "dokodemo-door", "settings": {"network": "tcp,udp", "followRedirect": true},
    "streamSettings": {"sockopt": {"tproxy": "tproxy"}}
  }],
  "outbounds": [{
    "tag": "vpn", "protocol": "vless", "settings": {"vnext": [{
      "address": "$server", "port": $server_port,
      "users": [{"id": "$uuid", "encryption": "none", "flow": "$flow"}]
    }]},
    "streamSettings": {"network": "tcp", "security": "$security", $stream}
  }]
}
EOF
}

find_xray() {
    [ -f "$XRAY" ] && [ -x "$XRAY" ] || die "Install the Android ARM64 Xray executable at $XRAY"
    xray_version=$("$XRAY" version 2>/dev/null) || die 'Cannot execute Xray version. Check the ARM64 binary and permissions'
    xray_version=${xray_version%%
*}
}

test_xray_config() {
    render_xray | "$XRAY" run -test -config stdin: >/dev/null 2>&1 ||
        die "Xray rejected the generated configuration for profile $profile"
}

proc_ticks() {
    awk '{sub(/^.*\) /, ""); if ($1 != "Z" && $1 != "X" && $20 ~ /^[0-9]+$/) print $20}' "$PROC/$1/stat" 2>/dev/null
}

inspect_process() {
    process=stopped active_profile= pid= ticks=
    [ -f "$PIDFILE" ] || return 0
    if ! IFS=' ' read -r pid ticks active_profile extra < "$PIDFILE"; then process=foreign; return; fi
    case "$pid" in ''|0|1|*[!0-9]*) process=foreign; return ;; esac
    case "$ticks" in ''|*[!0-9]*) process=foreign; return ;; esac
    case "$active_profile" in ''|*[!A-Za-z0-9_-]*) process=foreign; return ;; esac
    if [ -n "$extra" ]; then process=foreign; return; fi
    observed_ticks=$(proc_ticks "$pid") || observed_ticks=
    if [ -z "$observed_ticks" ] && kill -0 "$pid" 2>/dev/null; then
        # An exited child can be a zombie until its parent reaps it.
        if ! awk '{sub(/^.*\) /, ""); exit !($1 == "Z" || $1 == "X")}' "$PROC/$pid/stat" 2>/dev/null; then
            process=foreign
        fi
        return
    fi
    [ "$observed_ticks" = "$ticks" ] || return 0
    exe=$(readlink "$PROC/$pid/exe" 2>/dev/null) || exe=
    expected_exe=$(readlink -f "$XRAY" 2>/dev/null) || expected_exe=
    argv=$(tr '\000' '\n' < "$PROC/$pid/cmdline" 2>/dev/null) || argv=
    if [ -n "$exe" ] && [ "$exe" = "$expected_exe" ] && [ "$argv" = "$XRAY
run
-config
$XRAY_CONFIG" ]; then
        process=running
    else
        process=foreign
    fi
}

port_available() {
    sockets=$(ss -lntu) || die 'Cannot inspect TCP/UDP listeners'
    printf '%s\n' "$sockets" | awk -v port=":$proxy_port" '
        $1 == "tcp" || $1 == "udp" { if ($5 ~ (port "$")) busy = 1 }
        END {exit busy}' || die "TCP/UDP listener port $proxy_port is already occupied"
}

listeners_ready() {
    sockets=$(ss -lntu) || return 1
    printf '%s\n' "$sockets" | awk -v listen="127.0.0.1:$proxy_port" '
        $5 == listen {found[$1] = 1}
        END {exit !(found["tcp"] && found["udp"])}'
}

start_xray() {
    # The initial child writes its PID and start time before exec. The detached
    # process keeps neither the CLI lock descriptor nor the ADB streams open.
    printf '%s\n' 'Starting Xray (core output disabled to keep credentials out of logs)' >&2
    setsid sh -c '
        set -eu
        umask 077
        ticks=$(awk '\''{sub(/^.*\) /, ""); print $20}'\'' "$1/$$/stat")
        [ -n "$ticks" ]
        printf "%s %s %s\n" "$$" "$ticks" "$5" > "$2.tmp"
        mv -f "$2.tmp" "$2"
        exec "$3" run -config "$4"
    ' sh "$PROC" "$PIDFILE" "$XRAY" "$XRAY_CONFIG" "$profile" </dev/null >/dev/null 2>&1 9>&- &
    attempt=0
    while [ "$attempt" -lt 5 ]; do
        sleep 1
        inspect_process
        if [ "$process" = running ] && listeners_ready; then
            event "Xray started with profile $profile"
            return
        fi
        attempt=$((attempt + 1))
    done
    event "Xray did not become ready for profile $profile"
    stop_xray
    die "Xray TCP/UDP listener did not start for profile $profile. Transit remains blocked"
}

stop_xray() {
    inspect_process
    case "$process" in
        foreign) die 'Xray process ownership is uncertain. Inspect the private PID record manually' ;;
        running)
            stopping_pid=$pid
            kill -TERM "$stopping_pid" 2>/dev/null || :
            attempt=0
            while [ "$attempt" -lt 5 ]; do
                inspect_process
                [ "$process" = running ] || break
                sleep 1
                attempt=$((attempt + 1))
            done
            [ "$process" = stopped ] || die 'Xray did not stop safely. Inspect the private PID record manually'
            event 'Xray stopped'
            ;;
    esac
    rm -f "$PIDFILE" "$XRAY_CONFIG" || die 'Cannot clear Xray runtime files'
}
