MARK=0x20000000
TABLE=27222
PREFERENCE=8020

firewall_spec() {
    area=$1
    family=iptables table=filter
    case "$area" in
        forward4|forward6)
            [ "$area" != forward6 ] || family=ip6tables
            chain=XLG_FORWARD parent=FORWARD
            hook="-A FORWARD -i $lan_if -j $chain"
            body="-A $chain -j DROP"
            ;;
        listener)
            table=mangle chain=XLG_INPUT parent=INPUT
            hook="-A INPUT -j $chain"
            body="-A $chain -m mark --mark $MARK/$MARK -j RETURN
-A $chain ! -i lo -p tcp -m tcp --dport $proxy_port -j DROP
-A $chain ! -i lo -p udp -m udp --dport $proxy_port -j DROP"
            ;;
        capture)
            table=mangle chain=XLG_CAPTURE parent=PREROUTING
            hook="-A PREROUTING -s $lan_client/32"
            [ "$destination" = 0.0.0.0/0 ] || hook="$hook -d $destination"
            hook="$hook -i $lan_if -j $chain"
            body=$(
                for subnet in "$lan_subnet" 0.0.0.0/8 127.0.0.0/8 169.254.0.0/16 224.0.0.0/4 240.0.0.0/4; do
                    printf '%s\n' "-A $chain -d $subnet -j RETURN"
                done
                for address in $local_addresses; do
                    printf '%s\n' "-A $chain -d $address/32 -j RETURN"
                done
                printf '%s\n' "-A $chain -p udp -m udp --sport 68 --dport 67 -j RETURN"
                for protocol in tcp udp; do
                    printf '%s\n' "-A $chain -p $protocol -j TPROXY --on-port $proxy_port --on-ip 127.0.0.1 --tproxy-mark $MARK/$MARK"
                done
            )
            ;;
    esac
}

# Apply only exact rules from the saved plan. Unknown contents or references
# prevent editing the chain. Each update is a single no-flush table commit.
firewall_edits() {
    XLG_RULE_BODY="$body" awk -v chain="$chain" -v parent="$parent" -v hook="$hook" \
        -v action="$1" -v owned="$owned_network" '
        BEGIN {
            body = ENVIRON["XLG_RULE_BODY"]
            wanted_n = split(body, wanted, "\n")
            for (i = 1; i <= wanted_n; i++) known[wanted[i]] = 1
        }
        {
            sub(/[ \t]+$/, "")
            if ($1 == "-N" && $2 == chain) exists = 1
            if ($1 != "-A") next
            if ($2 == chain) {
                if (!($0 in known)) conflict = 1
                current[++count] = $0
            }
            if ($2 == parent) position++
            for (i = 3; i < NF; i++) {
                if (($i == "-j" || $i == "-g") && $(i+1) == chain) {
                    if ($0 != hook) conflict = 1
                    if ($0 == hook) {hooks++; hook_position = position}
                }
            }
        }
        END {
            if (conflict || (owned != "yes" && (exists || hooks || count))) exit 1
            if (action == "remove") {
                if (!exists) exit
                for (i = 1; i <= hooks; i++) print "-D" substr(hook, 3)
                for (i = 1; i <= count; i++) print "-D" substr(current[i], 3)
                print "-X " chain
                exit
            }
            if (!exists) print "-N " chain
            same = (count == wanted_n)
            for (i = 1; i <= count; i++) if (current[i] != wanted[i]) same = 0
            if (!same) {
                for (i = 1; i <= count; i++) print "-D" substr(current[i], 3)
                print body
            }
            if (hooks != 1 || hook_position != 1) {
                for (i = 1; i <= hooks; i++) print "-D" substr(hook, 3)
                print "-I " parent " 1" substr(hook, length(parent) + 4)
            }
        }'
}

firewall() (
    firewall_spec "$1"
    operation=$2
    desired=install
    case "$operation" in remove|absent) desired=remove ;; esac
    if [ "$operation" = plan ]; then
        owned_network=no
        edits=$(firewall_edits install </dev/null) || die 'Cannot render firewall plan'
        printf '%s\n' "$family-restore ($table)" "$edits"
        exit 0
    fi
    listed=$("$family" -w 5 -t "$table" -S) || die "Cannot read $family $table"
    edits=$(printf '%s\n' "$listed" | firewall_edits "$desired") || die "Conflicting $family chain or reference: $chain"
    case "$operation" in
        present|absent) [ -z "$edits" ]; exit $? ;;
        inspect) exit 0 ;;
    esac
    [ -n "$edits" ] || exit 0
    if [ "$operation" = test ]; then
        printf '*%s\n%s\nCOMMIT\n' "$table" "$edits" | "${family}-restore" --noflush --wait=5 --test ||
            die "Kernel rejected firewall plan: $chain"
        exit 0
    fi
    printf '*%s\n%s\nCOMMIT\n' "$table" "$edits" | "${family}-restore" --noflush --wait=5 || die "Cannot $operation $chain"
    listed=$("$family" -w 5 -t "$table" -S) || die "Cannot verify $chain"
    edits=$(printf '%s\n' "$listed" | firewall_edits "$desired") && [ -z "$edits" ] || die "Firewall readback differs: $chain"
)

inspect_routes() {
    route_present=no rule_present=no
    rules=$(ip -4 rule show) || die 'Cannot read IPv4 policy rules'
    routes=$(ip -4 route show table all) || die 'Cannot read IPv4 routing tables'
    own_rule="$PREFERENCE: from all fwmark $MARK/$MARK iif $lan_if lookup $TABLE"
    rule_rows=$(printf '%s\n' "$rules" | awk '{$1=$1; print}')
    while IFS= read -r rule; do
        [ -n "$rule" ] || continue
        if [ "$rule" = "$own_rule" ] && [ "$owned_network/$rule_present" = yes/no ]; then
            rule_present=yes
            continue
        fi
        case "$rule " in "$PREFERENCE: "*|*" lookup $TABLE "*) die "Conflicting IPv4 rule at priority $PREFERENCE or table $TABLE" ;; esac
        case "$rule" in
            *' fwmark '*)
                fwmark_part=${rule#* fwmark }
                fwmark_part=${fwmark_part%% *}
                mask=0xffffffff
                case "$fwmark_part" in */*) mask=${fwmark_part#*/} ;; esac
                case "$mask" in 0x?*) ;; *) die 'Cannot interpret an existing IPv4 fwmark mask' ;; esac
                case "${mask#0x}" in *[!0-9a-fA-F]*) die 'Invalid IPv4 fwmark mask' ;; esac
                [ "$((mask & MARK))" = 0 ] || die "IPv4 fwmark $MARK overlaps an existing rule"
                ;;
        esac
    done <<EOF
$rule_rows
EOF
    table_rows=$(printf '%s\n' "$routes" | awk -v table="$TABLE" '{$1=$1; for(i=1;i<NF;i++) if ($i=="table" && $(i+1)==table) print}')
    if [ -n "$table_rows" ]; then
        [ "$owned_network" = yes ] && [ "$table_rows" = "local default dev lo table $TABLE scope host" ] ||
            die "Conflicting contents of IPv4 table $TABLE"
        route_present=yes
    fi
}

install_routes() {
    inspect_routes
    if [ "$route_present" = no ]; then
        ip -4 route add local 0.0.0.0/0 dev lo table "$TABLE" || die 'Cannot install the local TPROXY route'
    fi
    if [ "$rule_present" = no ]; then
        ip -4 rule add pref "$PREFERENCE" iif "$lan_if" fwmark "$MARK/$MARK" lookup "$TABLE" || die 'Cannot install the TPROXY rule'
    fi
    inspect_routes
    [ "$route_present/$rule_present" = yes/yes ] || die 'Policy routing readback failed'
}

remove_routes() {
    inspect_routes
    if [ "$rule_present" = yes ]; then
        ip -4 rule del pref "$PREFERENCE" iif "$lan_if" fwmark "$MARK/$MARK" lookup "$TABLE" || die 'Cannot remove the TPROXY rule'
    fi
    if [ "$route_present" = yes ]; then
        ip -4 route del local 0.0.0.0/0 dev lo table "$TABLE" || die 'Cannot remove the local TPROXY route'
    fi
    inspect_routes
    [ "$route_present/$rule_present" = no/no ] || die 'Policy routing cleanup readback failed'
}

verify_local_route() {
    probe=${destination%/*}
    [ "$destination" != 0.0.0.0/0 ] || probe=198.51.100.20
    resolved=$(ip -4 route get "$probe" from "$lan_client" iif "$lan_if" mark "$MARK") || die 'Cannot resolve the marked LAN route'
    case "$resolved " in
        "local $probe "*" dev lo table $TABLE "*) ;;
        *) die 'Marked LAN traffic does not resolve to the local TPROXY table' ;;
    esac
}

verify_legacy() {
    for xtables in iptables ip6tables; do
        xtables_version=$("$xtables" -V) || die "Cannot query $xtables version"
        case "$xtables_version" in *nf_tables*) die "$xtables must use the legacy backend" ;; esac
    done
}

detect_other_gateway() {
    if pidof gatewayd >/dev/null 2>&1; then die 'Another gatewayd is running. Use the existing gateway controls to stop it'; fi
    processes=$(ps -A -o ARGS) || die 'Cannot inspect gateway processes'
    if printf '%s\n' "$processes" | grep -Eq '(/pixel6a-gateway/|/p6a-mc-test/).*(watchdog|boot-gateway|gatewayd-supervise|gatewayd)'; then
        die 'Pixel Gateway controller is active'
    fi
    for xtspec in iptables:filter iptables:mangle iptables:nat ip6tables:filter; do
        live_rules=$("${xtspec%:*}" -w 5 -t "${xtspec#*:}" -S) || die "Cannot inspect $xtspec"
        if printf '%s\n' "$live_rules" | grep -Eq '(^|[[:space:]])P6A_[A-Z0-9_]+'; then
            die 'Pixel Gateway firewall resources are present'
        fi
    done
}
