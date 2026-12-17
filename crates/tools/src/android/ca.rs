//! CA certificates in Android's system store, without remounting
//! /system (no `disable-verity`, no overlay scratch image).
//!
//! Android 14+ reads system CAs from the Conscrypt APEX
//! (`/apex/com.android.conscrypt/cacerts`), read-only. vroom keeps its
//! CAs in `/metadata/vroom/cacerts` (`/metadata`: ext4, mounted by
//! first-stage init, kept across reboots) and lays them over the stock
//! dirs with a read-only overlayfs (stock CAs stay), in every mount
//! namespace:
//!
//! ```text
//! now      ca.sh all: init's namespace, then nsenter into each other one
//!          (zygotes, running apps); new apps inherit zygote's
//! at boot  vroom's init script (android::provision): `on zygote-start`
//!          exec ca.sh as u:r:su:s0 (init itself may not mount there):
//!          before zygote starts, so every app has it
//! ```
//! SELinux stays enforcing. Needs a userdebug build (root through su).
//!
//! Only Conscrypt's dir: `/system/etc/security/cacerts` is left stock.
//! Chromium (WebView, browsers) calls a CA found there a "known root"
//! and then wants Certificate Transparency, which a proxy's certificates
//! never have. Conscrypt (Android 16+) wants CT too for CAs of its store:
//! while vroom has CAs, an empty dir (bind mount) hides the CT log list
//! (`/data/misc/keychain/ct`); with no log list CT isn't checked.

use super::adb::{self, quote, Device, Error};
use super::cert::Cert;
use super::provision::{self, Root};

pub const CERTS: &str = "/metadata/vroom/cacerts";
pub const SCRIPT: &str = "/metadata/vroom/ca.sh";
/// The store dirs covered.
pub const STORES: [&str; 1] = ["/apex/com.android.conscrypt/cacerts"];
/// Covered by vroom before: its overlays there are taken down.
const OLD_STORES: [&str; 1] = ["/system/etc/security/cacerts"];
/// The CT log list's dir: hidden while vroom has CAs.
pub const CT_DIR: &str = "/data/misc/keychain/ct";
/// The empty dir laid over [`CT_DIR`] (`/vroom/no-ct` in /metadata's mountinfo).
const NO_CT: &str = "/metadata/vroom/no-ct";
/// The stock store's files' label: apps may read it.
pub(crate) const LABEL: &str = "u:object_r:system_security_cacerts_file:s0";
/// Most CAs vroom keeps.
const MAX_CERTS: usize = 64;

/// Lays CERTS over the stores in this mount namespace; with `all`, also
/// in every other one. Only our own overlays are ever unmounted.
pub fn script() -> String {
    format!(
        r#"# vroom android ca (made by vroom; see docs/ANDROID.md).
# Show {CERTS} over the system CA dirs (read-only overlayfs): in this
# mount namespace; "all": in every process's too.
add={CERTS}
apply() {{
  for d in {stores} {old}; do
    [ -d "$d" ] || continue
    while grep -q "^overlay $d overlay .*lowerdir=$add:" /proc/self/mounts; do umount "$d" || break; done
    case " {stores} " in *" $d "*) ;; *) continue;; esac
    if [ -n "$(ls "$add" 2>/dev/null)" ]; then mount -t overlay -o "ro,lowerdir=$add:$d" overlay "$d" || echo "vroom-ca: $d: mount failed"; fi
  done
  # No CT log list while there are CAs (Conscrypt then skips CT): an empty
  # dir only root may write (the downloader runs as system) over it.
  ct={CT_DIR}; empty={NO_CT}
  if [ -n "$(ls "$add" 2>/dev/null)" ]; then
    if [ -d "$ct" ] && ! grep -q " /vroom/no-ct $ct " /proc/self/mountinfo; then
      mkdir -p "$empty" && chmod 555 "$empty" && chcon u:object_r:keychain_data_file:s0 "$empty" &&
        mount --bind "$empty" "$ct" || echo "vroom-ca: $ct: hiding the CT log list failed"
    fi
  else
    while grep -q " /vroom/no-ct $ct " /proc/self/mountinfo; do umount "$ct" || break; done
  fi
}}
apply
[ "$1" = all ] || exit 0
me=$(readlink /proc/self/ns/mnt); seen=" $me "; n=0
for p in /proc/[0-9]*; do
  ns=$(readlink "$p/ns/mnt" 2>/dev/null) || continue
  case "$seen" in *" $ns "*) continue;; esac
  seen="$seen $ns "
  nsenter -t "${{p#/proc/}}" -m -- sh {SCRIPT} && n=$((n+1))
done
echo "vroom-ca: namespaces=$n"
"#,
        stores = STORES.join(" "),
        old = OLD_STORES.join(" ")
    )
}

/// One of vroom's CAs on the device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// `<hash>.<n>`
    pub file: String,
    pub subject: String,
    pub sha256: [u8; 32],
}

/// What `install` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    pub file: String,
    /// false: it was there already.
    pub added: bool,
    /// Mount namespaces updated besides init's.
    pub namespaces: u32,
    /// Kept across reboots: this boot runs vroom's init script. If not,
    /// from the next boot (the VMM sets the bootconfig key).
    pub at_boot: bool,
}

/// A store file name: 8 hex digits, a dot, a number.
pub fn valid_name(n: &str) -> bool {
    let Some((h, i)) = n.split_once('.') else { return false };
    h.len() == 8 && h.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) && !i.is_empty() && i.len() <= 3 && i.bytes().all(|c| c.is_ascii_digit())
}

/// Root on a device that can take vroom's CAs: debuggable, /metadata.
pub fn check(d: &mut Device) -> adb::Result<Root<'_>> {
    let mut r = Root::new(d)?;
    if r.run("[ -d /metadata ] && echo yes")? != "yes" {
        return Err(Error::Failed("no /metadata partition".into()));
    }
    Ok(r)
}

/// vroom's files (provision), then the script everywhere: the number of
/// namespaces it did, and whether this boot runs vroom's init script.
fn apply(r: &mut Root<'_>) -> adb::Result<(u32, bool)> {
    let p = provision::apply(r.d, false)?;
    let out = r.run(&format!("sh {SCRIPT} all"))?;
    if let Some(l) = out.lines().find(|l| l.contains("mount failed")) {
        return Err(Error::Failed(l.to_string()));
    }
    let n = out.lines().find_map(|l| l.strip_prefix("vroom-ca: namespaces=")).and_then(|n| n.trim().parse().ok()).unwrap_or(0);
    Ok((n, p.active))
}

/// The PEM certificates in `files` (a glob), by file name.
fn read_certs(r: &mut Root<'_>, files: &str) -> adb::Result<Vec<(String, Option<Cert>)>> {
    let out = r.sh(&format!("for f in {files}; do [ -f \"$f\" ] || continue; echo \"=== ${{f##*/}}\"; cat \"$f\"; done"), std::time::Duration::from_secs(60), 8 << 20)?.ok()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut v = Vec::new();
    for part in text.split("=== ").skip(1) {
        let (name, body) = part.split_once('\n').unwrap_or((part, ""));
        v.push((name.trim().to_string(), Cert::parse(body.as_bytes()).ok()));
    }
    Ok(v)
}

/// Add `cert`.
pub fn install(d: &mut Device, cert: &Cert) -> adb::Result<Installed> {
    let mut r = check(d)?;
    let hash = format!("{:08x}", cert.subject_hash_old());
    // Same hash in the store (ours or stock): the same CA, or the next free slot.
    let mut taken = Vec::new();
    for store in [CERTS, STORES[0]] {
        for (name, c) in read_certs(&mut r, &format!("{store}/{hash}.*"))? {
            if c.as_ref().is_some_and(|c| c.der == cert.der) {
                let (ns, at_boot) = apply(&mut r)?;
                return Ok(Installed { file: name, added: false, namespaces: ns, at_boot });
            }
            taken.push(name);
        }
    }
    if r.run(&format!("ls {CERTS} 2>/dev/null | wc -l"))?.trim().parse::<usize>().unwrap_or(0) >= MAX_CERTS {
        return Err(Error::Failed(format!("{MAX_CERTS} CAs already: remove some")));
    }
    let file = (0..100).map(|n| cert.file_name(n)).find(|f| !taken.contains(f)).ok_or_else(|| Error::Failed("no free file name".into()))?;
    r.run(&format!("mkdir -p {CERTS}"))?;
    let path = format!("{CERTS}/{file}");
    r.write(cert.pem().as_bytes(), &path, 0o644)?;
    r.run(&format!("chcon {LABEL} {}", quote(&path)))?;
    let (ns, at_boot) = apply(&mut r)?;
    // Check what apps will see: zygote's view.
    let seen = r.run(&format!("z=$(pidof zygote64 || pidof zygote); [ -n \"$z\" ] && nsenter -t ${{z%% *}} -m -- ls {}/{file} 2>&1 || ls {}/{file}", STORES[0], STORES[0]))?;
    if !seen.ends_with(&file) {
        return Err(Error::Failed(format!("added, but the store doesn't show it: {seen}")));
    }
    Ok(Installed { file, added: true, namespaces: ns, at_boot })
}

/// vroom's CAs on the device.
pub fn list(d: &mut Device) -> adb::Result<Vec<Entry>> {
    let mut r = Root::new(d)?;
    list_root(&mut r)
}

fn list_root(r: &mut Root<'_>) -> adb::Result<Vec<Entry>> {
    Ok(read_certs(r, &format!("{CERTS}/*"))?
        .into_iter()
        .map(|(file, c)| Entry {
            file,
            subject: c.as_ref().map_or_else(|| "(not a certificate)".into(), |c| c.subject_text.clone()),
            sha256: c.map_or([0; 32], |c| c.sha256()),
        })
        .collect())
}

/// Take out `name` (or "all"), everywhere, now. The names removed.
pub fn remove(d: &mut Device, name: &str) -> adb::Result<Vec<String>> {
    let mut r = check(d)?;
    let have: Vec<String> = list_root(&mut r)?.into_iter().map(|e| e.file).collect();
    let gone: Vec<String> = if name == "all" {
        have
    } else if !valid_name(name) {
        return Err(Error::Failed(format!("{name}: not a store file name (like 9a5ba575.0) or \"all\"")));
    } else if have.iter().any(|h| h == name) {
        vec![name.to_string()]
    } else {
        return Err(Error::Failed(format!("{name}: not one of vroom's CAs (`vroom android ca list`)")));
    };
    for f in &gone {
        r.run(&format!("rm -f {}", quote(&format!("{CERTS}/{f}"))))?;
    }
    // Remounted without them (unmounted if none are left). The init
    // script stays: with none it does nothing.
    apply(&mut r)?;
    Ok(gone)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(valid_name("9a5ba575.0") && valid_name("bf51f531.12"));
        for n in ["9a5ba575", "9A5BA575.0", "9a5ba57.0", "../x.0", "9a5ba575.0;rm", "9a5ba575.", "all.0"] {
            assert!(!valid_name(n), "{n}");
        }
    }

    #[test]
    fn scripts() {
        let s = script();
        assert!(s.contains("lowerdir=$add:$d") && s.contains("for d in /apex/com.android.conscrypt/cacerts /system/etc/security/cacerts; do") && s.contains("ct=/data/misc/keychain/ct") && s.contains(" /vroom/no-ct $ct "));
        assert!(s.contains("nsenter -t \"${p#/proc/}\" -m -- sh /metadata/vroom/ca.sh"));
    }
}
