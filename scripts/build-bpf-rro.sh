#!/usr/bin/env bash
set -euo pipefail
SDK="${ANDROID_HOME:?Set ANDROID_HOME}"
TOOLS="$SDK/build-tools/36.0.0"
JAR="$SDK/platforms/${BPF_ANDROID_PLATFORM:-android-36}/android.jar"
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
if [ -z "${ANDROID_KEYSTORE:-}" ]; then
    echo "Set ANDROID_KEYSTORE, ANDROID_KEY_ALIAS, ANDROID_KEYSTORE_PASSWORD and ANDROID_KEY_PASSWORD" >&2
    exit 1
fi
export ANDROID_KEYSTORE_PASSWORD ANDROID_KEY_PASSWORD
"$TOOLS/zipalign" -f 4 "$W/unsigned.apk" "$W/aligned.apk"
"$TOOLS/apksigner" sign --v4-signing-enabled false --ks "$ANDROID_KEYSTORE" --ks-key-alias "$ANDROID_KEY_ALIAS" --ks-pass env:ANDROID_KEYSTORE_PASSWORD --key-pass env:ANDROID_KEY_PASSWORD --out "$W/module/system/product/overlay/PixelGatewayBpf.apk" "$W/aligned.apk"
"$TOOLS/apksigner" verify "$W/module/system/product/overlay/PixelGatewayBpf.apk"
cat > "$W/module/module.prop" <<'EOF'
id=pixel_gateway_bpf_rro
name=Pixel Gateway BPF resource overlay
version=0.2
versionCode=2
author=Pixel Gateway
description=Experimental product overlay disabling the Tethering BPF default.
EOF
(cd "$W/module" && zip -q -r "$OUT" .)
echo "Built $OUT (not installed)"
