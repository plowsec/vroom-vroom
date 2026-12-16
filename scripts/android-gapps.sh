#!/bin/sh
# Install MindTheGapps (Play services, Play Store) into a running userdebug
# Cuttlefish Android (vroom's `--os android`), over adb. Needs adb, unzip.
#   scripts/android-gapps.sh MindTheGapps-17.0.0-arm64-*.zip localhost:5555
# What it does: adb root, adb remount (overlayfs; first time: verity off and
# a reboot), copies the zip's system/product and system/system_ext trees in
# (root:root, dirs 0755, files 0644, restorecon), removes Provision (Google's
# SetupWizard replaces it, as the zip's installer does), reboots, checks GMS,
# prints the GSF Android ID. Running it again is harmless.
# Skipped from the zip: VelvetTitan (tablet build of Velvet: the installer
# drops it too), addon.d (recovery OTA hook), 32-bit libs (arm64-only device).
set -eu

usage() { echo "usage: $0 GAPPS_ZIP SERIAL   (SERIAL: host:port, as adb -s)" >&2; exit 2; }
[ $# -eq 2 ] || usage
ZIP=$1
SER=$2
[ -f "$ZIP" ] || { echo "no such file: $ZIP" >&2; exit 2; }
for t in adb unzip; do command -v "$t" >/dev/null || { echo "$t not found" >&2; exit 2; }; done

say() { printf 'gapps: %s\n' "$*"; }
die() { printf 'gapps: error: %s\n' "$*" >&2; exit 1; }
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

# --- the device ---------------------------------------------------------
connect
a get-state >/dev/null 2>&1 || die "no device at $SER (adb connect $SER?)"
wait_boot
fp=$(prop ro.build.fingerprint)
case $fp in
  */aosp_cf_*:userdebug/*) ;;
  *) die "not a userdebug Cuttlefish build: $fp" ;;
esac
[ "$(prop ro.debuggable)" = 1 ] || die "ro.debuggable is not 1"
case $(prop ro.product.device) in vsoc_*) ;; *) die "not a Cuttlefish device: $(prop ro.product.device)" ;; esac
sdk=$(prop ro.build.version.sdk)
abi=$(prop ro.product.cpu.abi)
say "device $SER: $fp"

# --- the package --------------------------------------------------------
unzip -tq "$ZIP" >/dev/null || die "corrupt zip: $ZIP"
bp=$(unzip -p "$ZIP" build.prop) || die "no build.prop in $ZIP: not MindTheGapps?"
z_arch=$(printf '%s\n' "$bp" | sed -n 's/^arch=//p')
z_sdk=$(printf '%s\n' "$bp" | sed -n 's/^version=//p')
[ "$z_arch" = arm64 ] && [ "$abi" = arm64-v8a ] || die "package arch $z_arch, device ABI $abi"
[ "$z_sdk" = "$sdk" ] || die "package is for SDK $z_sdk, device is SDK $sdk"

# Files to install: system/{product,system_ext}/..., names checked (no
# spaces, no ..), minus the skipped ones.
LIST=$(unzip -Z1 "$ZIP" | grep -E '^system/(product|system_ext)/' | grep -v '/$' \
  | grep -v '/priv-app/VelvetTitan/' | grep -Ev '/lib/|/lib32/' || true)
[ -n "$LIST" ] || die "no system/product or system/system_ext files in $ZIP"
printf '%s\n' "$LIST" | grep -Eqv '^[A-Za-z0-9._+/-]+$' && die "unexpected file name in $ZIP"
printf '%s\n' "$LIST" | grep -q '\.\.' && die "'..' in a file name in $ZIP"
printf '%s\n' "$LIST" | grep -q '/SetupWizard/' && SUW=1 || SUW=0

# Host temp dir: only the files unzip wrote from $LIST are unlinked, then
# their directories rmdir'ed, deepest first.
TMPD=$(mktemp -d)
case $TMPD in /*/*) [ -d "$TMPD" ] ;; *) die "odd mktemp dir: $TMPD" ;; esac
# Every parent directory of the files in $LIST (relative, "system" included).
parents() {
  for f in $LIST; do
    while :; do
      f=${f%/*}; printf '%s\n' "$f"
      case $f in (*/*) ;; (*) break ;; esac
    done
  done
}
cleanup() {
  [ -n "${TMPD:-}" ] && [ -d "$TMPD" ] || return 0
  for f in $LIST; do [ -f "$TMPD/$f" ] && rm -f "$TMPD/$f"; done
  for d in $(parents | sort -ru); do
    [ -d "$TMPD/$d" ] && rmdir "$TMPD/$d"
  done
  for f in fix.sh sizes.local; do [ -f "$TMPD/$f" ] && rm -f "$TMPD/$f"; done
  rmdir "$TMPD"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

say "unpacking $(printf '%s\n' "$LIST" | wc -l | tr -d ' ') files"
# shellcheck disable=SC2086 # names checked above
unzip -qo "$ZIP" $LIST -d "$TMPD"
need_kb=$(du -sk "$TMPD/system" | cut -f1)

# --- root, overlayfs ----------------------------------------------------
be_root
# rw overlay on /product: adb remount (each boot mounts it read-only). The
# first time it turns verity off and asks for a reboot.
overlay_on() { sh_ mount | grep ' on /product type overlay (rw' >/dev/null; }
say "adb remount (overlayfs on /system, /product, /system_ext ...)"
a remount 2>&1 | sed 's/^/  /' || true
if ! overlay_on; then
  reboot_wait
  a remount 2>&1 | sed 's/^/  /' || true
  overlay_on || die "adb remount: no read-write overlayfs on /product"
fi
free_kb=$(sh_ df -k /product | tail -1 | awk '{print $4}')
say "overlay: ${free_kb} KiB free, package ${need_kb} KiB"
[ "$free_kb" -gt $((need_kb + 65536)) ] || die "not enough room in the overlay"

# --- copy ---------------------------------------------------------------
# Already there with the same sizes: skip the copy.
for f in $LIST; do printf '%s %s\n' "$(wc -c < "$TMPD/$f" | tr -d ' ')" "/${f#system/}"; done > "$TMPD/sizes.local"
missing=$(sh_ "for f in $(printf '%s\n' "$LIST" | sed 's|^system/|/|' | tr '\n' ' '); do if [ -f \$f ]; then echo \$(stat -c %s \$f) \$f; else echo - \$f; fi; done" \
  | diff - "$TMPD/sizes.local" | grep -c '^>' || true)
changed=0
if [ "$missing" -gt 0 ]; then
  say "copying ($missing files new or changed)"
  for part in product system_ext; do
    [ -d "$TMPD/system/$part" ] || continue
    for d in "$TMPD/system/$part"/*; do
      out=$(a push --sync "$d" "/$part/" 2>&1) || die "adb push $d: $out"
      printf '%s\n' "$out" | tail -1 | sed 's/^/  /'
    done
  done
  changed=1
else
  say "files already in place"
fi

# Owners, modes, labels: what the zip's installer sets (root:root, 0755
# dirs, 0644 files), labels from the device's file_contexts.
tops=$(printf '%s\n' "$LIST" | cut -d/ -f2-3 | sort -u | sed 's|^|/|' | tr '\n' ' ')
{
  echo 'set -e'
  for f in $LIST; do echo "chown root:root /${f#system/}; chmod 0644 /${f#system/}"; done
  parents | sed -n 's|^system/\([^/]*/[^/]*/.*\)|/\1|p' | sort -u | sed 's|.*|chown root:root &; chmod 0755 &|'
  echo "restorecon -R $tops 2>&1 | grep -v -e 'Loaded file context' -e '_file_contexts\$' >&2 || true"
} > "$TMPD/fix.sh"
a push "$TMPD/fix.sh" /data/local/tmp/gapps-fix.sh >/dev/null
a shell 'sh /data/local/tmp/gapps-fix.sh && rm /data/local/tmp/gapps-fix.sh' || die "chown/chmod/restorecon failed"
say "owners, modes, SELinux labels set ($tops)"

# Google's SetupWizard replaces AOSP's Provision (the installer removes it).
if [ "$SUW" = 1 ] && [ "$(sh_ '[ -e /system_ext/priv-app/Provision ] && echo y || true')" = y ]; then
  a shell 'rm -r /system_ext/priv-app/Provision' || die "could not remove Provision"
  say "removed /system_ext/priv-app/Provision"
  changed=1
fi

if [ "$changed" = 1 ] || [ -z "$(sh_ pm path com.google.android.gms 2>/dev/null || true)" ]; then
  reboot_wait
fi

# --- check --------------------------------------------------------------
[ "$(sh_ getenforce)" = Enforcing ] || say "warning: SELinux is $(sh_ getenforce)"
ok=1
for p in com.google.android.gms com.google.android.gsf com.android.vending; do
  v=$(sh_ dumpsys package "$p" | sed -n 's/^ *versionName=//p' | head -1)
  if [ -n "$v" ]; then say "$p $v"; else say "missing: $p"; ok=0; fi
done
[ $ok = 1 ] || die "GMS packages missing after reboot (logcat: privapp-permissions, apexd)"

# GSF Android ID: written after the first checkin (needs network). GMS
# keeps Gservices now (gsf's gservices.db is migrated into it).
id=
i=0
while [ $i -lt 60 ]; do
  for db in /data/data/com.google.android.gms/databases/gservices.db /data/data/com.google.android.gsf/databases/gservices.db; do
    id=$(sh_ "sqlite3 $db \"select value from main where name='android_id'\"" 2>/dev/null || true)
    [ -n "$id" ] && break
  done
  [ -n "$id" ] && break
  sleep 3; i=$((i + 1))
done
if [ -n "$id" ]; then
  say "GSF Android ID: $id"
  say "register it (signed in as the Google account): https://www.google.com/android/uncertified/"
else
  say "no GSF Android ID yet (no checkin: network?); run this script again later to print it"
fi
say "done"
