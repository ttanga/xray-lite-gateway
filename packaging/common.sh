# Shared preamble for Magisk installers. The remaining script owns cleanup.
set -eu
umask 077
root=/data/adb/xray-lite
product=$root/product
bin=$product/bin
# Older installers can leave a regular flock file at .product-install.lock.
lock=$root/.product-install.lock.d
step=root
stage=
locked=0

finish() {
    result=$?
    if [ -n "$stage" ]; then
        rm -f "$stage/bin/xray-lite" "$stage/bin/xray" 2>/dev/null || true
        rmdir "$stage/bin" "$stage" 2>/dev/null || true
    fi
    if [ "$locked" = 1 ]; then
        if ! rm -f "$lock/pid" "$lock/boot" || ! rmdir "$lock"; then
            printf "XLG_ERROR release_lock 74\n" >&2
            if [ "$result" -eq 0 ]; then
                exit 74
            fi
        fi
    fi
    if [ "$result" -ne 0 ]; then
        printf "XLG_ERROR %s %s\n" "$step" "$result" >&2
    fi
}
trap finish EXIT
trap "exit 130" INT
trap "exit 143" TERM

private_dir() {
    [ -d "$1" ] && [ ! -L "$1" ] && [ "$(stat -c "%u:%g:%a" "$1")" = "0:0:700" ]
}

private_exe() {
    [ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -c "%u:%g:%a" "$1")" = "0:0:700" ]
}

lock_install() {
    step=install_lock
    mkdir -m 700 "$lock" 2>/dev/null || exit 73
    locked=1
    chown 0:0 "$lock"
    private_dir "$lock"
    cat /proc/sys/kernel/random/boot_id > "$lock/boot"
    printf "%s\n" "$$" > "$lock/pid"
    chown 0:0 "$lock/boot" "$lock/pid"
    [ "$(stat -c "%u:%g:%a" "$lock/boot")" = "0:0:600" ]
    [ "$(stat -c "%u:%g:%a" "$lock/pid")" = "0:0:600" ]
}

make_stage() {
    step=staging
    stage=$(mktemp -d "$root/.product.XXXXXX")
    mkdir -m 700 "$stage/bin"
    chown 0:0 "$stage" "$stage/bin"
    private_dir "$stage"
    private_dir "$stage/bin"
}

verify_component() {
    step="verify_$2"
    { [ -f "$1" ] && [ ! -L "$1" ]; } || exit 65
    chown 0:0 "$1"
    chmod 700 "$1"
    private_exe "$1"
    "$1" version >/dev/null 2>&1
}

[ "$(id -u)" = 0 ] || exit 77
step=product_path
if [ ! -e "$root" ] && [ ! -L "$root" ]; then
    if mkdir -m 700 "$root" 2>/dev/null; then
        chown 0:0 "$root"
    fi
fi
private_dir "$root"
