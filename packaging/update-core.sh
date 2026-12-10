# Magisk root shell. stdin is the new executable.
# Keep this script free of apostrophes for adb shell command quoting.
set -eu
umask 077
[ "$(id -u)" = 0 ]
root=/data/adb/xray-lite
product=$root/product
bin=$product/bin
for dir in "$root" "$product" "$bin"; do
    [ -d "$dir" ] && [ ! -L "$dir" ] && [ "$(stat -c "%u:%a" "$dir")" = "0:700" ] || exit 1
done
exec 9>"$root/.product-install.lock"
flock -w 5 -x 9
tmp=$(mktemp "$bin/.xray-lite.XXXXXX")
trap "rm -f \"$tmp\"" EXIT
cat > "$tmp"
chmod 700 "$tmp"
"$tmp" version
"$bin/xray-lite" shutdown
mv -f "$tmp" "$bin/xray-lite"
"$bin/xray-lite" version
