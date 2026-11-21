#!/bin/sh
# Build everything and sign the VMM with the hypervisor entitlement (macOS).
# Usage: scripts/build.sh [--release]
set -e
cd "$(dirname "$0")/.."
# macOS kills a process whose binary is rewritten: a VM started from
# target/ would die mid-run (or mid-suspend).
# Only this checkout's binaries (other worktrees have their own target/),
# in the target dir this build writes (CARGO_TARGET_DIR: another one).
t=${CARGO_TARGET_DIR:-target}
case $t in /*) abs=$t ;; *) abs=$(pwd)/$t ;; esac
if pgrep -f "^($abs|$t)/(debug|release)/vroom run" >/dev/null 2>&1; then
  echo "a VM is running from target/: stop or suspend it first (or set CARGO_TARGET_DIR)" >&2
  exit 1
fi
cargo build "$@" -p vroom-cli -p vroom-gui -p vroom-netd
dir=$t/debug
case " $* " in *" --release "*) dir=$t/release ;; esac
scripts/sign.sh "$dir/vroom"
echo "built: $dir/vroom $dir/vroom-gui"
