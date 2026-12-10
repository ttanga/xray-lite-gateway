# Append to common.sh and run through Magisk. stdin is the bundled components.tar.
mode=${1:-fresh}
if [ "$mode" = initialize ] && { [ -e "$product" ] || [ -L "$product" ]; }; then
    step=installed_paths
    private_dir "$product"
    private_dir "$bin"
    if ! private_exe "$bin/xray-lite"; then
        printf "repair\n"
        exit 0
    fi
    if [ "$("$bin/xray-lite" _api-version 2>/dev/null || true)" = 1 ]; then
        if private_exe "$bin/xray"; then
            printf "link_required\n"
        else
            printf "repair\n"
        fi
    else
        printf "legacy\n"
    fi
    exit 0
fi

lock_install
step=product_path
case "$mode" in
    fresh|initialize)
        if [ -e "$product" ] || [ -L "$product" ]; then
            exit 65
        fi
        ;;
    update) private_dir "$product"; private_dir "$bin" ;;
    *) exit 2 ;;
esac
make_stage
step=extract
tar -xf - -C "$stage/bin" xray-lite xray >/dev/null 2>&1
verify_component "$stage/bin/xray-lite" controller
verify_component "$stage/bin/xray" xray
if [ "$mode" != update ]; then
    step=publish
    mv "$stage" "$product"
    stage=
    if [ "$mode" = initialize ]; then
        step=launch_and_link
        "$bin/xray-lite" _bootstrap
    fi
else
    step=activate
    "$stage/bin/xray-lite" _replace "$stage/bin" both
    step=launch_and_link
    "$bin/xray-lite" _bootstrap update
fi
