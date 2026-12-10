# Magisk root shell. stdin is the APK's bundled components.tar.
set -eu
umask 077
[ "$(id -u)" = 0 ]
root=/data/adb/xray-lite
product=$root/product
if [ ! -d "$root" ]; then
    mkdir -m 700 "$root"
fi
[ ! -L "$root" ] && [ "$(stat -c "%u:%a" "$root")" = "0:700" ] || exit 1
exec 9>"$root/.product-install.lock"
flock -w 5 -x 9
[ ! -e "$product" ] && [ ! -L "$product" ] || exit 1
stage=$(mktemp -d "$root/.product.XXXXXX")
trap 'rm -f "$stage/bin/xray-lite" "$stage/bin/xray"; rmdir "$stage/bin" "$stage" 2>/dev/null || true' EXIT
mkdir -m 700 "$stage/bin"
tar -xf - -C "$stage/bin" xray-lite xray
for component in "$stage/bin/xray-lite" "$stage/bin/xray"; do
    [ -f "$component" ] && [ ! -L "$component" ] || exit 1
    chmod 700 "$component"
done
"$stage/bin/xray-lite" version >/dev/null 2>&1
"$stage/bin/xray" version >/dev/null 2>&1
mv "$stage" "$product"
trap - EXIT
