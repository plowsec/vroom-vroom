#!/bin/sh
# Build the Android helper (vroom-android.dex: clipboard bridge, TLS check)
# in a running Debian/Ubuntu VM with the vroom agent; the Mac needs no Java.
# Output: target/guest-tools/android/vroom-android.dex (make-guest-tools.sh
# and app.sh take it from there).
#   scripts/build-android-helper.sh VM
# In the VM, once:
#   apt-get install --no-install-recommends openjdk-17-jdk-headless dalvik-exchange android-sdk-platform-23
# VROOM: the vroom binary (default target/release/vroom).
set -eu
vm=${1:?usage: build-android-helper.sh VM (name or .toml of a running Debian/Ubuntu VM)}
cd "$(dirname "$0")/.." || exit 1
vroom=${VROOM:-target/release/vroom}
src=scripts/guest/android-helper
out=target/guest-tools/android
# In the guest: under /srv (exec has a private /tmp). The sources go in
# through exec (base64), not `guest push`: the agent's own writes are
# confined to its folders.
g=/srv/vroom-android-helper
"$vroom" guest exec "$vm" -- "rm -rf /srv/vroom-android-helper && mkdir -p $g/src/vroom $g/stubs/android/content"
for f in build.sh src/vroom/Clip.java src/vroom/TlsCheck.java stubs/android/content/IOnPrimaryClipChangedListener.java; do
  "$vroom" guest exec "$vm" -- "echo $(base64 < "$src/$f" | tr -d '\n') | base64 -d > $g/$f"
done
"$vroom" guest exec "$vm" -t 300 -- "sh $g/build.sh $g/out"
mkdir -p "$out"
"$vroom" guest pull "$vm" "$g/out/vroom-android.dex" "$out/vroom-android.dex"
shasum -a 256 "$out/vroom-android.dex"
