#!/bin/sh
# Homebrew and vroom's build packages, owned by a separate standard user:
# your account (and anything running as it) can run Homebrew's programs
# but not change them. You: an admin; sudo asks for your password.
#
# Usage: scripts/setup-brew.sh [OWNER]      OWNER: default dev (standard user, not admin)
#
# - Homebrew.pkg: newest release >= 7 days old, Developer ID 927JGANW46, notarized
# - /opt/homebrew: owned by OWNER, writable by OWNER only
# - packages installed as OWNER; llvm, llvm@15, lld pinned (lld-link needs a matching libLLVM)
# - ~/.zprofile: brew on PATH, no auto-update, no analytics; ~/.zshrc: `brew` runs as OWNER
# Run again any time: installs what's missing, upgrades nothing.
# Bottle attestations: `gh auth login` as OWNER, then HOMEBREW_VERIFY_ATTESTATIONS=1.
set -eu

owner=${1:-dev}
team=927JGANW46
cooldown_days=7
pkgs="qemu meson ninja bison pkg-config llvm llvm@15 molten-vk lld uv libusb swtpm"
brew=/opt/homebrew/bin/brew

die() { echo "setup-brew: $*" >&2; exit 1; }
[ "$(uname)" = Darwin ] || die "macOS only"
[ "$(id -u)" != 0 ] || die "run as yourself, not root"
id -u "$owner" >/dev/null 2>&1 || die "no user $owner (System Settings > Users & Groups, standard user)"
[ "$owner" != "$(id -un)" ] || die "OWNER must be another user than you"
dseditgroup -o checkmember -m "$owner" admin >/dev/null 2>&1 && die "$owner is an admin: use a standard user"
dseditgroup -o checkmember -m "$(id -un)" admin >/dev/null 2>&1 || die "you need to be an admin (sudo)"

if [ ! -x "$brew" ]; then
  # Newest release past the cooldown: tag, URL, size.
  rel=$(curl -fsSL -A vroom-setup 'https://api.github.com/repos/Homebrew/brew/releases?per_page=20' | python3 -I -c '
import json, sys, datetime as d
cut = d.datetime.now(d.timezone.utc) - d.timedelta(days=int(sys.argv[1]))
for r in json.load(sys.stdin):
    t = d.datetime.fromisoformat(r["published_at"].replace("Z", "+00:00"))
    a = [a for a in r["assets"] if a["name"] == "Homebrew.pkg"]
    if not r["draft"] and not r["prerelease"] and t <= cut and a:
        print(r["tag_name"], a[0]["browser_download_url"], a[0]["size"]); break
' "$cooldown_days")
  [ -n "$rel" ] || die "no Homebrew release older than $cooldown_days days"
  set -- $rel
  tag=$1 url=$2 size=$3
  tmp=$(mktemp -d)
  pkg="$tmp/Homebrew-$tag.pkg"
  echo "setup-brew: Homebrew $tag ($size bytes)"
  curl -fsSL -o "$pkg" "$url"
  [ "$(stat -f %z "$pkg")" = "$size" ] || die "$pkg: not $size bytes"
  sig=$(pkgutil --check-signature "$pkg")
  echo "$sig" | grep -q "Developer ID Installer: .*($team)" || die "$pkg: not signed by Homebrew ($team)"
  echo "$sig" | grep -q "Notarization: trusted" || die "$pkg: not notarized"
  spctl --assess --type install "$pkg" 2>/dev/null || die "$pkg: Gatekeeper refuses it"
  echo "setup-brew: installing (sudo)"
  sudo installer -pkg "$pkg" -target /
  rm -f "$pkg"
  rmdir "$tmp"
fi

echo "setup-brew: /opt/homebrew -> $owner"
sudo chown -R "$owner":staff /opt/homebrew
sudo chmod -R go-w /opt/homebrew

as_owner() {
  (cd / && sudo -u "$owner" -H env HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_ANALYTICS=1 HOMEBREW_NO_ENV_HINTS=1 "$brew" "$@")
}
as_owner analytics off >/dev/null
missing=
for p in $pkgs; do
  as_owner list --formula --versions "$p" >/dev/null 2>&1 || missing="$missing $p"
done
if [ -n "$missing" ]; then
  echo "setup-brew: installing$missing"
  as_owner install $missing
fi
as_owner pin llvm llvm@15 lld

add() {
  grep -q '# vroom setup-brew' "$1" 2>/dev/null && return
  printf '\n# vroom setup-brew\n%s\n' "$2" >>"$1"
  echo "setup-brew: added to $1"
}
add "$HOME/.zprofile" "eval \"\$($brew shellenv)\"
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_ANALYTICS=1"
add "$HOME/.zshrc" "alias brew='sudo -u $owner -H $brew'"
echo "setup-brew: done. New shells: brew on PATH; \`brew install X\` runs as $owner."
