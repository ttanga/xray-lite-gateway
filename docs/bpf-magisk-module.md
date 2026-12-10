# Magisk BPF overlay

Ported from ttanga/pixel6a-root develop, scripts/lab/build-bpf-rro.sh.
Module ID: pixel_gateway_bpf_rro, version 0.2. Static product RRO for
com.google.android.networkstack.tethering / TetheringConfig, setting
config_tether_enable_bpf_offload=false. No NetworkStack restart or routing changes.

The release workflow builds and publishes pixel-gateway-bpf-rro-v02.zip and its SHA-256.
The builder uses Android platform 36 by default (override BPF_ANDROID_PLATFORM),
build-tools 36.0.0 and the existing release signing key. The original prototype
used platform android-37.0 and a temporary key; the changed build and upgrade
compatibility must be verified on the target device.

Install manually through Magisk Modules / Install from storage, then reboot.
Do not reinstall a healthy existing module unnecessarily. After reboot verify
in a root shell:

```sh
cmd overlay list --user 0 | grep org.pixelgateway.bpf.overlay
cmd overlay lookup com.google.android.networkstack.tethering com.google.android.networkstack.tethering:bool/config_tether_enable_bpf_offload
dumpsys tethering | grep -E '^[[:space:]]*(enableBpfOffload|mIsBpfEnabled):'
```

Require enabled overlay, effective resource false and runtime false.
DeviceConfig override may be null. Disable/remove the module in Magisk and reboot
to roll back. No automatic installation from the gateway APK.
