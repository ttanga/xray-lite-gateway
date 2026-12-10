#!/bin/sh
set -eu
if [ "$#" != 1 ] || [ -z "$1" ]; then
    printf '%s\n' "Usage: scripts/deploy-apk.sh ADB_SERIAL" >&2
    exit 2
fi
cd "$(dirname "$0")/.."
apk=build/xray-lite-gateway.apk
test -s "$apk" || { printf '%s\n' "Run scripts/build-apk.sh and scripts/sign-apk.sh first." >&2; exit 1; }
adb -s "$1" install -r "$apk"
