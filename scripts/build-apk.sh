#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
archive=${XRAY_ARCHIVE:-build/Xray-android-arm64-v8a.zip}
sha=${XRAY_SHA256:-edcefc25b9b3195b11e18624c8269a969d6aabc39c6298a9a5ab29de15d46f3b}
if [ ! -f "$archive" ]; then
    mkdir -p "$(dirname "$archive")"
    echo "Downloading Xray v26.11.9..."
    curl -fL --retry 3 \
        https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-android-arm64-v8a.zip \
        -o "$archive.tmp"
    mv "$archive.tmp" "$archive"
fi
if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum < "$archive")
else
    actual=$(shasum -a 256 < "$archive")
fi
if [ "${actual%% *}" != "$sha" ]; then
    printf '%s\n' "Xray ZIP SHA-256 does not match the verified release." >&2
    exit 1
fi
scripts/build-core.sh
mkdir -p build/apk-input build/apk-assets
unzip -p "$archive" xray > build/apk-input/xray
case "$(file -b build/apk-input/xray)" in
    "ELF 64-bit"*"ARM aarch64"*) ;;
    *) printf '%s\n' "Xray archive does not contain a Linux/Android ARM64 ELF executable." >&2; exit 1 ;;
esac
cp build/xray-lite build/apk-input/xray-lite
COPYFILE_DISABLE=1 tar --format=ustar -cf build/apk-assets/components.tar -C build/apk-input xray-lite xray
unzip -p "$archive" LICENSE > build/apk-assets/xray-LICENSE
cat packaging/common.sh packaging/install.sh > build/apk-assets/install.sh
cp build/controller-version build/apk-assets/controller-version
printf '%s\n' "${XRAY_VERSION:-26.11.9}" > build/apk-assets/xray-version
if [ -z "${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}" ] &&
   [ -d "$HOME/Library/Android/sdk" ]; then
    export ANDROID_HOME="$HOME/Library/Android/sdk"
fi

if [ -z "${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}" ]; then
    printf '%s\n' "Set ANDROID_HOME to the Android SDK directory (platform 36 and build-tools 36.0.0)." >&2
    exit 1
fi
gradle=${GRADLE:-gradle}
if ! command -v "$gradle" >/dev/null 2>&1; then
    printf '%s\n' "Set GRADLE to a Gradle 9.3.1 or 9.5.x executable." >&2
    exit 1
fi
case "${APK_BUILD_TYPE:-debug}" in
    debug) task=assembleDebug; apk=android/app/build/outputs/apk/debug/app-debug.apk ;;
    release) task=assembleRelease; apk=android/app/build/outputs/apk/release/app-release-unsigned.apk ;;
    *) echo "Unsupported APK_BUILD_TYPE" >&2; exit 1 ;;
esac
"$gradle" --project-dir android --no-daemon "$@" ":app:$task"
test -s "$apk"
printf '%s\n' "$apk"
