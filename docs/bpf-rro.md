# Pixel Gateway BPF Resource Overlay

Ported from ttanga/pixel6a-root, develop, scripts/lab/build-bpf-rro.sh.
Module ID: pixel_gateway_bpf_rro; version 0.3. Target: Google Tethering, TetheringConfig.
The static product RRO sets config_tether_enable_bpf_offload=false.
No runtime scripts or NetworkStack restart.

Build separately from the application:
```sh
export ANDROID_HOME="$HOME/Library/Android/sdk"
./scripts/build-bpf-rro.sh pixel-gateway-bpf-rro-v03.zip
```
Requires Android platform android-36, build-tools 36.0.0 and zip.
Uses the same permanent signing keystore and environment variables as scripts/sign-apk.sh. Version 0.3 changes signing identity relative to the experimental 0.2 builds; migration requires device verification. Keep a known-good ZIP. Do not reinstall a healthy module.

Install the ZIP manually in Magisk, then reboot only when connectivity interruption is acceptable.
Verify in a root shell:
```sh
cat /data/adb/modules/pixel_gateway_bpf_rro/module.prop
cmd overlay list --user 0 | grep org.pixelgateway.bpf.overlay
cmd overlay lookup com.google.android.networkstack.tethering com.google.android.networkstack.tethering:bool/config_tether_enable_bpf_offload
dumpsys tethering | grep -E '^[[:space:]]*(enableBpfOffload|mIsBpfEnabled):'
```
Require enabled overlay and effective resource/runtime false. Disable the module in Magisk and reboot to roll back.
Version 0.2 was tested in the original project on Pixel; this port has not been rebuilt or installed.
