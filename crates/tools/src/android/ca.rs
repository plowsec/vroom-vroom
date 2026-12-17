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
//! at boot  androidboot.init_rc = /metadata/vroom/init.rc (the VM's
//!          bootconfig): the stock init scripts, then `on zygote-start`
//!          exec ca.sh as u:r:su:s0 (init itself may not mount there):
//!          before zygote starts, so every app has it
//! ```
//! SELinux stays enforcing. Needs a userdebug build (adb root, the su
//! domain).

use super::adb::{self, quote, Device, Error};
use super::cert::Cert;

pub const DIR: &str = "/metadata/vroom";
pub const CERTS: &str = "/metadata/vroom/cacerts";
pub const SCRIPT: &str = "/metadata/vroom/ca.sh";
pub const INIT_RC: &str = "/metadata/vroom/init.rc";
/// Bootconfig key that makes init read our script (`ro.boot.init_rc`).
pub const BOOT_KEY: &str = "androidboot.init_rc";
/// The store dirs covered.
pub const STORES: [&str; 2] = ["/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts"];
/// The stock store's files' label: apps may read it.
const LABEL: &str = "u:object_r:system_security_cacerts_file:s0";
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
  for d in {stores}; do
    [ -d "$d" ] || continue
    while grep -q "^overlay $d overlay .*lowerdir=$add:" /proc/self/mounts; do umount "$d" || break; done
    if [ -n "$(ls "$add" 2>/dev/null)" ]; then mount -t overlay -o "ro,lowerdir=$add:$d" overlay "$d" || echo "vroom-ca: $d: mount failed"; fi
  done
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
        stores = STORES.join(" ")
    )
}

/// The root init script while vroom CAs are kept: the stock ones (what
/// init reads without `ro.boot.init_rc`), then ours before zygote.
pub fn init_rc() -> String {
    format!(
        "# vroom android ca (made by vroom; see docs/ANDROID.md). Read instead of\n\
         # /system/etc/init/hw/init.rc while the VM's bootconfig has {BOOT_KEY}.\n\
         import /system/etc/init/hw/init.rc\n\
         import /system/etc/init\n\
         import /system_ext/etc/init\n\
         import /vendor/etc/init\n\
         import /odm/etc/init\n\
         import /product/etc/init\n\
         \n\
         # Before the stock zygote-start (imports come after this file):\n\
         # zygote and every app see the CAs. init may not mount there; su may.\n\
         on zygote-start\n\
         \x20   exec u:r:su:s0 root root -- /system/bin/sh {SCRIPT}\n"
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
}

/// A store file name: 8 hex digits, a dot, a number.
pub fn valid_name(n: &str) -> bool {
    let Some((h, i)) = n.split_once('.') else { return false };
    h.len() == 8 && h.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) && !i.is_empty() && i.len() <= 3 && i.bytes().all(|c| c.is_ascii_digit())
}

fn sh(d: &mut Device, cmd: &str) -> adb::Result<String> {
    Ok(d.shell(cmd, std::time::Duration::from_secs(120), 1 << 20)?.ok()?.stdout_text())
}

/// Checks a device can take it: root, a debuggable build, /metadata.
pub fn check(d: &mut Device) -> adb::Result<()> {
    if !d.is_root()? {
        return Err(Error::Failed("adbd isn't root: `vroom android root VM` first".into()));
    }
    if d.getprop("ro.debuggable")? != "1" {
        return Err(Error::Failed("not a debuggable (userdebug) build: no su domain to mount with".into()));
    }
    if d.stat("/metadata")?.is_none_or(|s| !s.is_dir()) {
        return Err(Error::Failed("no /metadata partition".into()));
    }
    Ok(())
}

/// Write our script and init script, run the script everywhere: the
/// number of namespaces it did.
fn apply(d: &mut Device) -> adb::Result<u32> {
    sh(d, &format!("mkdir -p {CERTS} && chmod 755 {DIR} {CERTS} && chcon {LABEL} {CERTS}"))?;
    d.push_bytes(script().as_bytes(), SCRIPT, 0o644)?;
    d.push_bytes(init_rc().as_bytes(), INIT_RC, 0o644)?;
    let out = sh(d, &format!("sh {SCRIPT} all"))?;
    if let Some(l) = out.lines().find(|l| l.contains("mount failed")) {
        return Err(Error::Failed(l.to_string()));
    }
    Ok(out.lines().find_map(|l| l.strip_prefix("vroom-ca: namespaces=")).and_then(|n| n.trim().parse().ok()).unwrap_or(0))
}

/// The PEM certificates in `dir` matching `glob`, by file name.
fn read_certs(d: &mut Device, files: &str) -> adb::Result<Vec<(String, Option<Cert>)>> {
    let out = d.shell(&format!("for f in {files}; do [ -f \"$f\" ] || continue; echo \"=== ${{f##*/}}\"; cat \"$f\"; done"), std::time::Duration::from_secs(60), 8 << 20)?.ok()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut v = Vec::new();
    for part in text.split("=== ").skip(1) {
        let (name, body) = part.split_once('\n').unwrap_or((part, ""));
        v.push((name.trim().to_string(), Cert::parse(body.as_bytes()).ok()));
    }
    Ok(v)
}

/// Add `cert`. Needs root (`check`).
pub fn install(d: &mut Device, cert: &Cert) -> adb::Result<Installed> {
    check(d)?;
    let hash = format!("{:08x}", cert.subject_hash_old());
    // Same hash in the store (ours or stock): the same CA, or the next free slot.
    let mut taken = Vec::new();
    for store in [CERTS, STORES[0]] {
        for (name, c) in read_certs(d, &format!("{store}/{hash}.*"))? {
            if c.as_ref().is_some_and(|c| c.der == cert.der) {
                let ns = apply(d)?;
                return Ok(Installed { file: name, added: false, namespaces: ns });
            }
            taken.push(name);
        }
    }
    if sh(d, &format!("ls {CERTS} 2>/dev/null | wc -l"))?.trim().parse::<usize>().unwrap_or(0) >= MAX_CERTS {
        return Err(Error::Failed(format!("{MAX_CERTS} CAs already: remove some")));
    }
    let file = (0..100).map(|n| cert.file_name(n)).find(|f| !taken.contains(f)).ok_or_else(|| Error::Failed("no free file name".into()))?;
    sh(d, &format!("mkdir -p {CERTS}"))?;
    let path = format!("{CERTS}/{file}");
    d.push_bytes(cert.pem().as_bytes(), &path, 0o644)?;
    sh(d, &format!("chcon {LABEL} {}", quote(&path)))?;
    let ns = apply(d)?;
    // Check what apps will see: zygote's view.
    let seen = sh(d, &format!("z=$(pidof zygote64 || pidof zygote); [ -n \"$z\" ] && nsenter -t ${{z%% *}} -m -- ls {}/{file} 2>&1 || ls {}/{file}", STORES[0], STORES[0]))?;
    if !seen.ends_with(&file) {
        return Err(Error::Failed(format!("added, but the store doesn't show it: {seen}")));
    }
    Ok(Installed { file, added: true, namespaces: ns })
}

/// vroom's CAs on the device.
pub fn list(d: &mut Device) -> adb::Result<Vec<Entry>> {
    Ok(read_certs(d, &format!("{CERTS}/*"))?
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
    check(d)?;
    let have: Vec<String> = list(d)?.into_iter().map(|e| e.file).collect();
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
        sh(d, &format!("rm -f {}", quote(&format!("{CERTS}/{f}"))))?;
    }
    // Remounted without them (unmounted if none are left). The init
    // script stays: harmless with none, and a running VM's bootconfig
    // may still name it until the VM restarts.
    if d.stat(SCRIPT)?.is_some() {
        apply(d)?;
    }
    Ok(gone)
}

/// Add (`on`) or drop `BOOT_KEY` in a VM's bootconfig file's text.
/// Other lines stay as they are.
pub fn boot_key(text: &str, on: bool) -> String {
    let mut out: String = text.lines().filter(|l| l.split('=').next().map(str::trim) != Some(BOOT_KEY)).map(|l| format!("{l}\n")).collect();
    if on {
        out += &format!("# vroom android ca: init reads {INIT_RC} (stock scripts + the CAs)\n{BOOT_KEY} = {INIT_RC}\n");
    } else {
        out = out.replace(&format!("# vroom android ca: init reads {INIT_RC} (stock scripts + the CAs)\n"), "");
    }
    out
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
    fn bootconfig_key() {
        let t = "androidboot.hardware = cutf_cvm\nandroidboot.slot_suffix = _a\n";
        let on = boot_key(t, true);
        assert!(on.starts_with(t) && on.ends_with("androidboot.init_rc = /metadata/vroom/init.rc\n"));
        assert_eq!(boot_key(&on, true), on, "once");
        assert_eq!(boot_key(&on, false), t);
        // The result is still a bootconfig the tools take.
        assert!(crate::android::bootconfig::parse(&on).unwrap().contains(&(BOOT_KEY.into(), INIT_RC.into())));
    }

    #[test]
    fn scripts() {
        let s = script();
        assert!(s.contains("lowerdir=$add:$d") && s.contains("/apex/com.android.conscrypt/cacerts /system/etc/security/cacerts"));
        assert!(s.contains("nsenter -t \"${p#/proc/}\" -m -- sh /metadata/vroom/ca.sh"));
        let rc = init_rc();
        assert!(rc.find("on zygote-start").unwrap() > rc.find("import /product/etc/init").unwrap());
        assert!(rc.contains("    exec u:r:su:s0 root root -- /system/bin/sh /metadata/vroom/ca.sh\n"));
    }
}
