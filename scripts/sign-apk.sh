#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}}"
SIGNER="$SDK/build-tools/36.0.0/apksigner"

export ANDROID_KEYSTORE="${ANDROID_KEYSTORE:-$HOME/.config/xray-lite-gateway/signing.jks}"
export ANDROID_KEY_ALIAS="${ANDROID_KEY_ALIAS:-xray-lite-gateway}"

if [ -z "${ANDROID_KEYSTORE_PASSWORD:-}" ]; then
    export ANDROID_KEYSTORE_PASSWORD="$(security find-generic-password \
        -a "$USER" \
        -s xray-lite-gateway-signing -w)"
fi

export ANDROID_KEY_PASSWORD="${ANDROID_KEY_PASSWORD:-$ANDROID_KEYSTORE_PASSWORD}"

case "${APK_BUILD_TYPE:-debug}" in
    debug) INPUT="android/app/build/outputs/apk/debug/app-debug.apk" ;;
    release) INPUT="android/app/build/outputs/apk/release/app-release-unsigned.apk" ;;
    *) echo "Unsupported APK_BUILD_TYPE" >&2; exit 1 ;;
esac
OUTPUT="build/xray-lite-gateway.apk"

test -f "$ANDROID_KEYSTORE"
test -f "$INPUT"
test -x "$SIGNER"

mkdir -p build

"$SIGNER" sign \
    --ks "$ANDROID_KEYSTORE" \
    --ks-key-alias "$ANDROID_KEY_ALIAS" \
    --ks-pass env:ANDROID_KEYSTORE_PASSWORD \
    --key-pass env:ANDROID_KEY_PASSWORD \
    --out "$OUTPUT" \
    "$INPUT"

"$SIGNER" verify --verbose --print-certs "$OUTPUT"

echo "Signed APK: $OUTPUT"
