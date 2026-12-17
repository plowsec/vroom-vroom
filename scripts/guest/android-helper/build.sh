#!/bin/sh
# Build vroom-android.dex (Clip: clipboard bridge; TlsCheck: TLS test) on
# Debian/Ubuntu, distribution packages only:
#   apt-get install --no-install-recommends openjdk-17-jdk-headless dalvik-exchange android-sdk-platform-23
#   build.sh OUT_DIR
# From the Mac: scripts/build-android-helper.sh VM (runs this in a Linux VM).
# Prints the tool versions and the dex's sha256: same tools and sources,
# same bytes (docs/ANDROID.md lists the expected sum).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?OUT_DIR}
jar=/usr/lib/android-sdk/platforms/android-23/android.jar
[ -f "$jar" ] || { echo "needs android-sdk-platform-23" >&2; exit 1; }
command -v dalvik-exchange >/dev/null || { echo "needs dalvik-exchange" >&2; exit 1; }
command -v javac >/dev/null || { echo "needs openjdk-17-jdk-headless" >&2; exit 1; }
dpkg-query -W -f '${Package} ${Version}\n' openjdk-17-jdk-headless dalvik-exchange android-sdk-platform-23 2>/dev/null || true
tmp=$(mktemp -d)
trap 'rm -f "$tmp"/vroom/*.class "$tmp"/android/content/*.class; rmdir "$tmp"/vroom "$tmp"/android/content "$tmp"/android "$tmp" 2>/dev/null || true' EXIT
# The stubs compile against the framework's hidden interface; only
# vroom/*.class goes in the dex. Sorted inputs: the same dex every time.
javac -nowarn --release 8 -cp "$jar" -d "$tmp" $(ls "$here"/stubs/android/content/*.java | sort) $(ls "$here"/src/vroom/*.java | sort)
mkdir -p "$out"
(cd "$tmp" && dalvik-exchange --dex --min-sdk-version=26 --output="$out/vroom-android.dex" $(ls vroom/*.class | sort))
ls -l "$out/vroom-android.dex"
sha256sum "$out/vroom-android.dex"
