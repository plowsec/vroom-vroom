#!/bin/sh
# Build vroom-android.dex (Clip: clipboard bridge; TlsCheck: TLS test) on
# Debian/Ubuntu, distribution packages only:
#   apt-get install --no-install-recommends openjdk-17-jdk-headless dalvik-exchange android-sdk-platform-23
#   build.sh OUT_DIR
# vroom looks for it in its guest tools folder: guest-tools/android/vroom-android.dex
# (target/guest-tools/android/ in a source build). See docs/ANDROID.md.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?OUT_DIR}
jar=/usr/lib/android-sdk/platforms/android-23/android.jar
[ -f "$jar" ] || { echo "needs android-sdk-platform-23" >&2; exit 1; }
command -v dalvik-exchange >/dev/null || { echo "needs dalvik-exchange" >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -f "$tmp"/vroom/*.class "$tmp"/android/content/*.class; rmdir "$tmp"/vroom "$tmp"/android/content "$tmp"/android "$tmp" 2>/dev/null || true' EXIT
# The stubs compile against the framework's hidden interface; only
# vroom/*.class goes in the dex.
javac -nowarn --release 8 -cp "$jar" -d "$tmp" "$here"/stubs/android/content/*.java "$here"/src/vroom/*.java
mkdir -p "$out"
(cd "$tmp" && dalvik-exchange --dex --min-sdk-version=26 --output="$out/vroom-android.dex" vroom/*.class)
ls -l "$out/vroom-android.dex"
