#!/usr/bin/env bash
set -euo pipefail
valid_sdk() {
    [ -x "$1/build-tools/36.0.0/aapt2" ] &&
    [ -f "$1/platforms/android-36/android.jar" ]
}
SDK=""
for candidate in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "$HOME/Library/Android/sdk" /Applications/Unity/Hub/Editor/*/PlaybackEngines/AndroidPlayer/SDK; do
    if [ -n "$candidate" ] && valid_sdk "$candidate"; then
        SDK="$candidate"
        break
    fi
done
if [ -z "$SDK" ]; then
    echo "Android SDK with platform 36 and build-tools 36.0.0 not found. Set ANDROID_HOME." >&2
    exit 1
fi
echo "Android SDK: $SDK"
TOOLS="$SDK/build-tools/36.0.0"
JAR="$SDK/platforms/android-36/android.jar"
OUT="${1:-$PWD/pixel-gateway-bpf-rro.zip}"
case "$OUT" in /*) ;; *) OUT="$PWD/$OUT";; esac
[ ! -e "$OUT" ] || { echo "Output already exists" >&2; exit 1; }
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
mkdir -p "$W/res/values" "$W/module/system/product/overlay"
cat > "$W/AndroidManifest.xml" <<'EOF'
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="org.pixelgateway.bpf.overlay">
    <uses-sdk android:minSdkVersion="29" android:targetSdkVersion="36"/>
    <application android:hasCode="false"/>
    <overlay android:targetPackage="com.google.android.networkstack.tethering"
        android:targetName="TetheringConfig" android:isStatic="true" android:priority="99"/>
</manifest>
EOF
cat > "$W/res/values/bools.xml" <<'EOF'
<resources>
    <bool name="config_tether_enable_bpf_offload">false</bool>
</resources>
EOF
"$TOOLS/aapt2" compile --dir "$W/res" -o "$W/resources.zip"
"$TOOLS/aapt2" link -I "$JAR" --manifest "$W/AndroidManifest.xml" --no-resource-deduping --no-resource-removal --auto-add-overlay -o "$W/unsigned.apk" "$W/resources.zip"
export ANDROID_KEYSTORE="${ANDROID_KEYSTORE:-$HOME/.config/xray-lite-gateway/signing.jks}"
export ANDROID_KEY_ALIAS="${ANDROID_KEY_ALIAS:-xray-lite-gateway}"

if [ -z "${ANDROID_KEYSTORE_PASSWORD:-}" ]; then
    export ANDROID_KEYSTORE_PASSWORD="$(security find-generic-password \
        -a "$USER" \
        -s xray-lite-gateway-signing -w)"
fi

export ANDROID_KEY_PASSWORD="${ANDROID_KEY_PASSWORD:-$ANDROID_KEYSTORE_PASSWORD}"

test -f "$ANDROID_KEYSTORE"
"$TOOLS/zipalign" -f 4 "$W/unsigned.apk" "$W/aligned.apk"
"$TOOLS/apksigner" sign --v4-signing-enabled false --ks "$ANDROID_KEYSTORE" --ks-key-alias "$ANDROID_KEY_ALIAS" --ks-pass env:ANDROID_KEYSTORE_PASSWORD --key-pass env:ANDROID_KEY_PASSWORD --out "$W/module/system/product/overlay/PixelGatewayBpf.apk" "$W/aligned.apk"
"$TOOLS/apksigner" verify "$W/module/system/product/overlay/PixelGatewayBpf.apk"
cat > "$W/module/module.prop" <<'EOF'
id=pixel_gateway_bpf_rro
name=Pixel Gateway BPF resource overlay
version=0.3
versionCode=3
author=Pixel Gateway
description=Experimental product overlay disabling the Tethering BPF default.
EOF
(cd "$W/module" && zip -q -r "$OUT" .)
echo "Built $OUT (not installed)"
