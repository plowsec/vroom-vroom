#!/bin/sh
# Make the virtual camera ([virtual_camera]) show up on every boot of a
# userdebug Cuttlefish Android (vroom's `--os android`), over adb. Once per VM.
#   scripts/android-camera-fix.sh localhost:5555
# Why: Android's V4L2 camera HAL hangs when it finds a camera after
# cameraserver connected to it (it calls cameraserver back under its own
# lock). That race is often lost at boot and on every HAL restart. The fix:
# an init script, /system/etc/init/vroom-camera.rc: whenever the HAL starts
# (once booted), stop cameraserver, restart the HAL, start cameraserver 2 s
# later, once the HAL has its cameras.
# What it does: adb root, adb remount (overlayfs; first time: verity off and
# a reboot), writes the .rc, reboots, checks `dumpsys media.camera`.
# Running it again is harmless.
set -eu

[ $# -eq 1 ] || { echo "usage: $0 SERIAL   (SERIAL: host:port, as adb -s)" >&2; exit 2; }
SER=$1
command -v adb >/dev/null || { echo "adb not found" >&2; exit 2; }

say() { printf 'camera-fix: %s\n' "$*"; }
die() { printf 'camera-fix: error: %s\n' "$*" >&2; exit 1; }
a() { adb -s "$SER" "$@"; }
sh_() { a shell "$@" | tr -d '\r'; }
prop() { sh_ getprop "$1"; }
connect() { case $SER in *:*) adb connect "$SER" >/dev/null 2>&1 || true ;; esac; }

wait_boot() {
  i=0
  while [ $i -lt 150 ]; do
    connect
    [ "$(prop sys.boot_completed 2>/dev/null || true)" = 1 ] && return 0
    sleep 2; i=$((i + 1))
  done
  die "$SER did not finish booting in 300 s"
}

be_root() {
  i=0
  while [ $i -lt 30 ]; do
    connect
    [ "$(sh_ id -u 2>/dev/null || true)" = 0 ] && return 0
    a root >/dev/null 2>&1 || true
    sleep 2; i=$((i + 1))
  done
  die "adb root failed (not a userdebug build?)"
}

reboot_wait() {
  say "rebooting"
  a reboot >/dev/null 2>&1 || true
  sleep 10
  wait_boot
  be_root
}

RC=/system/etc/init/vroom-camera.rc
HAL=com.google.emulated.camera.provider.hal.v4l2

connect
a get-state >/dev/null 2>&1 || die "no device at $SER (adb connect $SER?)"
wait_boot
case $(prop ro.build.fingerprint) in */aosp_cf_*:userdebug/*) ;; *) die "not a userdebug Cuttlefish build" ;; esac
[ "$(prop ro.boot.vendor.apex.com.google.emulated.camera.provider.hal)" = $HAL ] ||
  die "the VM doesn't use the V4L2 camera HAL (a VM made before vroom had [virtual_camera]? see docs/ANDROID.md)"
be_root

if ! a remount 2>&1 | grep -q 'Remount succeeded'; then
  reboot_wait
  a remount 2>&1 | grep -q 'Remount succeeded' || die "adb remount failed"
fi

say "writing $RC"
# init has no sleep: a root shell does the waiting.
sh_ "cat > $RC" <<'EOF'
# vroom virtual camera (scripts/android-camera-fix.sh). Android's V4L2 camera
# HAL hangs for good when it finds a camera after cameraserver connected.
# Whenever the HAL starts (once booted): stop cameraserver, start the HAL
# again, start cameraserver once the HAL has its cameras. The property stops
# the HAL's own restart from setting this off again. No dollar signs: init expands them.
on property:sys.boot_completed=1 && property:init.svc.vendor.camera.provider-virtio-media=running
    exec_background u:r:su:s0 root root -- /system/bin/sh -c "getprop vendor.vroom.camera_restart | grep -qx 1 && setprop vendor.vroom.camera_restart 0 && exit 0; setprop vendor.vroom.camera_restart 1; stop cameraserver; stop vendor.camera.provider-virtio-media; start vendor.camera.provider-virtio-media; sleep 2; start cameraserver"
EOF
sh_ "chmod 0644 $RC; chown root:root $RC; restorecon $RC"
reboot_wait
sleep 5
# dumpsys into a file: a pipe closed early kills the HAL (SIGPIPE).
sh_ "dumpsys media.camera > /data/local/tmp/vroom-camera.txt"
n=$(sh_ cat /data/local/tmp/vroom-camera.txt | sed -n 's/^Number of camera devices: //p')
[ "${n:-0}" -ge 1 ] || die "no camera after the reboot (dumpsys media.camera)"
say "done: $n camera(s)"
