#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

SERIAL="${1:-27081JEGR16707}"

echo "=== BUILD APK ==="
scripts/build-apk.sh

echo "=== SIGN APK ==="
scripts/sign-apk.sh

echo "=== DEPLOY APK ==="
adb -s "$SERIAL" install -r build/xray-lite-gateway.apk

echo "=== DEPLOY COMPLETE ==="
