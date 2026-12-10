# Append to common.sh. stdin is the new controller executable.
lock_install
step=installed_paths
private_dir "$product"
private_dir "$bin"
make_stage
step=copy_controller
cat > "$stage/bin/xray-lite"
verify_component "$stage/bin/xray-lite" controller
step=activate
"$stage/bin/xray-lite" _replace "$stage/bin" controller
step=verify_installed_controller
private_exe "$bin/xray-lite"
"$bin/xray-lite" version
