#!/bin/sh
set -eu
if [ "$#" != 1 ] || [ -z "$1" ]; then
    printf '%s\n' "Usage: scripts/deploy-core.sh ADB_SERIAL (requires installed product)" >&2
    exit 2
fi
cd "$(dirname "$0")/.."
test -s build/xray-lite || { printf '%s\n' "Run scripts/build-core.sh first." >&2; exit 1; }
adb -s "$1" shell -T "su -c '$(cat packaging/common.sh packaging/update-core.sh)'" < build/xray-lite
