#!/bin/sh
# Build vroom.app (macOS): the app you start from the Dock, Finder or
# Spotlight, complete from a fresh clone: the VMM, GUI and root helper,
# 3D on the Mac (ANGLE, DXMT, virglrenderer) and the guest tools. Long
# builds run only when their inputs changed. Output: target/dist.noindex/vroom.app
# (.noindex: Spotlight lists only the installed copy, not every build).
# Needs: Xcode with the Metal toolchain (xcodebuild -downloadComponent
# MetalToolchain), rustup, cargo-xwin, and brew install meson ninja bison
# pkg-config llvm llvm@15 molten-vk lld uv libusb swtpm.
#
# Usage: scripts/app.sh [--install] [--no-build] [--sign=IDENTITY]
#   --install    also copy it to /Applications, owned by root (sudo): your
#                account can't change it (replaces an older copy)
#   --no-build   package what target/ has
#   CARGO_TARGET_DIR=dir  Rust binaries built there (a VM runs from target/)
#   --sign=ID    a keychain identity (`security find-identity -v -p codesigning`)
#                instead of ad hoc: same signature every build, so macOS keeps
#                camera and microphone permissions
#
# Inside the bundle:
#   Contents/MacOS/vroom-gui     the app
#   Contents/MacOS/vroom         the VMM (the app starts it from here)
#   Contents/MacOS/vroom-netd    the root helper the app installs when asked
#   Contents/Frameworks/*.dylib  3D libraries, if built (see dist.sh); libusb
#   Contents/Helpers/swtpm       swtpm and its libraries (scripts/bundle-swtpm.py)
#   Contents/Resources/vroom.icns
#   Contents/Resources/guest-tools  the guest agent, its installers, drivers
#   Contents/Resources/firmware     EDK2, with and without Secure Boot (scripts/make-firmware.sh)
#
# Ad hoc or Apple Development: fine on your own Macs. To give it to others
# you need a Developer ID, the hardened runtime and notarization; see
# docs/GUIDE.md ("The Mac app").
set -e
cd "$(dirname "$0")/.."
[ "$(uname)" = Darwin ] || { echo "vroom.app is for macOS" >&2; exit 1; }
. scripts/stamp.sh

install=0
build=1
identity=-
for a in "$@"; do
  case "$a" in
    --install) install=1 ;;
    --no-build) build=0 ;;
    --sign=?*) identity=${a#--sign=} ;;
    *) echo "usage: scripts/app.sh [--install] [--no-build] [--sign=IDENTITY]" >&2; exit 2 ;;
  esac
done

if [ $build = 1 ]; then
  scripts/build.sh --release >/dev/null
  # 3D on the Mac: virglrenderer loads ANGLE and DXMT, so they come first.
  if ! fresh target/angle/.inputs scripts/build-angle.sh; then
    scripts/build-angle.sh
    stamp target/angle/.inputs scripts/build-angle.sh
  fi
  if ! fresh target/dxmt/.inputs scripts/build-dxmt.sh; then
    scripts/build-dxmt.sh
    stamp target/dxmt/.inputs scripts/build-dxmt.sh
  fi
  vrend="scripts/build-virglrenderer.sh third_party/virglrenderer third_party/libepoxy target/angle/.inputs target/dxmt/.inputs"
  if ! fresh target/virglrenderer/.inputs $vrend; then
    scripts/build-virglrenderer.sh
    stamp target/virglrenderer/.inputs $vrend
  fi
  scripts/make-guest-tools.sh
  scripts/make-firmware.sh >/dev/null
fi
r=${CARGO_TARGET_DIR:-target}/release
for b in vroom vroom-gui; do
  [ -f "$r/$b" ] || { echo "no $r/$b: run scripts/build.sh --release" >&2; exit 1; }
done

ver=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
app=target/dist.noindex/vroom.app
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$r/vroom-gui" "$r/vroom" "$r/vroom-netd" "$app/Contents/MacOS/"
sed "s/@VERSION@/$ver/g" packaging/macos/Info.plist >"$app/Contents/Info.plist"
printf 'APPL????' >"$app/Contents/PkgInfo"
cp packaging/macos/vroom.icns "$app/Contents/Resources/"
# The guest tools (scripts/make-guest-tools.sh): what the app sends to a
# guest's agent, puts in as a USB stick, and builds ready-made VMs with.
[ -f target/guest-tools/vroom-tools.img ] || { echo "no guest tools: scripts/make-guest-tools.sh" >&2; exit 1; }
cp -R target/guest-tools "$app/Contents/Resources/guest-tools"
# Android's helper dex: built in a Linux VM, not here. Without it Android VMs
# have no clipboard sync and `vroom android pentest` can't check TLS.
[ -f target/guest-tools/android/vroom-android.dex ] ||
  echo "warning: no target/guest-tools/android/vroom-android.dex (Android clipboard, pentest check): scripts/build-android-helper.sh VM" >&2
# UEFI: the VMM looks in Resources/firmware (without Secure Boot: after qemu's).
mkdir -p "$app/Contents/Resources/firmware"
for f in AAVMF_CODE.secboot.fd AAVMF_VARS.ms.fd AAVMF_CODE.no-secboot.fd AAVMF_VARS.fd; do
  [ -f "target/firmware/$f" ] || { echo "no target/firmware/$f: scripts/make-firmware.sh" >&2; exit 1; }
  cp "target/firmware/$f" "$app/Contents/Resources/firmware/"
done

# 3D: virglrenderer and what it loads from its own directory (MoltenVK,
# DXMT, ANGLE). The GPU process looks in Contents/Frameworks.
mkdir -p "$app/Contents/Frameworks" "$app/Contents/Resources/licenses"
for f in target/virglrenderer/lib/libvirglrenderer.1.dylib "$(brew --prefix molten-vk)/lib/libMoltenVK.dylib" \
  target/dxmt/libdxmt-native.dylib target/angle/libEGL.dylib target/angle/libGLESv2.dylib; do
  [ -f "$f" ] || { echo "no $f: scripts/app.sh builds it (without --no-build)" >&2; exit 1; }
  cp "$f" "$app/Contents/Frameworks/"
  chmod u+w "$app/Contents/Frameworks/$(basename "$f")"
done
cp target/dxmt-build/src/COPYING.LIB "$app/Contents/Resources/licenses/dxmt-COPYING.LIB"
# USB passthrough: libusb (system frameworks only), so the Mac running the
# app needs no Homebrew. vroom-netd's setup copies it too.
usb=$(brew --prefix libusb 2>/dev/null)
[ -f "$usb/lib/libusb-1.0.0.dylib" ] || { echo "no libusb: brew install libusb" >&2; exit 1; }
cp "$(realpath "$usb/lib/libusb-1.0.0.dylib")" "$app/Contents/Frameworks/libusb-1.0.0.dylib"
chmod u+w "$app/Contents/Frameworks/libusb-1.0.0.dylib"
cp "$usb/COPYING" "$app/Contents/Resources/licenses/libusb-COPYING"
# TPM (tpm = true): swtpm and its libraries (libtpms, OpenSSL, glib...).
swtpm=$(brew --prefix swtpm 2>/dev/null)/bin/swtpm
[ -x "$swtpm" ] || { echo "no swtpm: brew install swtpm" >&2; exit 1; }
python3 -I scripts/bundle-swtpm.py "$(realpath "$swtpm")" "$app/Contents/Helpers/swtpm" "$app/Contents/Resources/licenses" >/dev/null
cp target/firmware/copyright "$app/Contents/Resources/licenses/edk2-debian-copyright"

# Some sources are read-only (virtio-win). Writable for the owner, or
# xattr -dr com.apple.quarantine fails on them after a copy.
chmod -R u+w "$app"

# Inside out: libraries, the VMM (with the hypervisor entitlement), then
# the bundle, which signs the app's own binary and seals the rest.
sign() {
  out=$(codesign -f -s "$identity" "$@" 2>&1) || { echo "$out" >&2; exit 1; }
}
sign "$app"/Contents/Frameworks/*.dylib
sign -i org.vroom.app.vmm --entitlements scripts/entitlements.plist "$app/Contents/MacOS/vroom"
sign -i org.vroom.app.netd "$app/Contents/MacOS/vroom-netd"
sign "$app"/Contents/Helpers/swtpm/lib/*.dylib
sign -i org.vroom.app.swtpm "$app/Contents/Helpers/swtpm/bin/swtpm"
sign "$app"
codesign --verify --strict "$app"
echo "built: $app ($ver)"

if [ $install = 1 ]; then
  dest=/Applications/vroom.app
  # macOS kills a VM whose binary is replaced under it. Name them: the
  # build has just taken a minute, and "stop them first" without saying
  # which means hunting through ps.
  running=$(pgrep -f "^$dest/Contents/MacOS/vroom run " | while read -r pid; do
    ps -o args= -p "$pid" | sed -n 's|.*/vroom run \(.*\) --ui-fd.*|\1|p; s|.*/vroom run \(.*\)$|\1|p'
  done)
  if [ -n "$running" ]; then
    echo "these VMs are running from $dest: suspend or stop them first" >&2
    echo "$running" | sed 's|^|  |' >&2
    exit 1
  fi
  echo "installing $dest as root (sudo may ask for your password)"
  sudo rm -rf /Applications/vroom.app
  sudo ditto "$app" "$dest"
  sudo chown -R root:wheel "$dest"
  sudo chmod -R go-w "$dest"
  # Tell Finder about the new copy (icon, Open With).
  /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$dest" 2>/dev/null || true
  echo "installed: $dest"
fi
