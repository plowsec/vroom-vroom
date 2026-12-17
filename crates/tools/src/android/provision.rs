//! What vroom keeps on an Android VM, without remounting /system (verity
//! stays on, SELinux enforcing): a few files in `/metadata/vroom`, and
//! one root init script that init reads instead of the stock one while
//! the VM's bootconfig has `androidboot.init_rc` (the VMM adds it once
//! the files are there; see vmm `android::Provisioner`).
//!
//! ```text
//! /metadata/vroom/init.rc    the stock scripts (imports), then the fragments
//! /metadata/vroom/ca.sh      CA overlay (android::ca), on zygote-start
//! /metadata/vroom/cacerts/   the CAs (`vroom android ca install`)
//! /metadata/vroom/camera.sh  camera HAL boot race fix, when the HAL starts
//! /metadata/vroom/version    VERSION: rewritten when vroom's fragments change
//! ```
//!
//! [`apply`] is idempotent: what is already there is left alone. Needs a
//! debuggable (userdebug) build: root through `su 0` (adbd is not
//! restarted) or a root adbd.

use std::time::Duration;

use super::adb::{self, quote, Device, Error, Output};

pub const DIR: &str = "/metadata/vroom";
pub const INIT_RC: &str = "/metadata/vroom/init.rc";
pub const VERSION_FILE: &str = "/metadata/vroom/version";
pub const CAMERA_SH: &str = "/metadata/vroom/camera.sh";
/// Bootconfig key that makes init read [`INIT_RC`] (`ro.boot.init_rc`).
pub const BOOT_KEY: &str = "androidboot.init_rc";
/// Bump when a fragment changes: devices get the new files.
pub const VERSION: u32 = 4;
/// The V4L2 camera HAL's service (its APEX's rc).
pub const CAMERA_HAL: &str = "vendor.camera.provider-virtio-media";
/// Bootconfig key (set by the VMM) with the camera's sensor orientation.
pub const ORIENTATION_KEY: &str = "androidboot.vroom.camera_orientation";
const ORIENTATION_PROP: &str = "vroom.camera_orientation";
/// The HAL's config file's dir, laid over /vendor/etc.
pub const VENDOR_ETC: &str = "/metadata/vroom/vendor-etc";
/// Where the provisioning script goes for a moment (uid shell may write).
const STAGE: &str = "/data/local/tmp/vroom-provision.sh";
/// init's log line when the bootconfig names an init script that isn't
/// there (`/metadata` wiped): init has no actions at all, boot hangs.
pub fn init_rc_missing_line() -> String {
    format!("init: Unable to read config file '{INIT_RC}'")
}

/// The camera fix. The V4L2 HAL hangs for good when it finds its camera
/// after cameraserver connected to it (it calls cameraserver back under
/// its own lock; cameraserver calls in again): often lost at boot and
/// on a HAL restart. Killing cameraserver alone doesn't free a hung HAL.
pub fn camera_sh() -> String {
    format!(
        r#"# vroom: camera HAL boot race fix (made by vroom; see docs/ANDROID.md).
# init runs it whenever the HAL starts (boot, crash); vroom runs it with "now"
# once, on the boot that installed it. Stop cameraserver, restart the HAL,
# start cameraserver once the HAL has its camera. Our own restart of the HAL
# starts this again: skipped once (the property). Not waiting for the boot to
# end: a hung camera stalls system_server's start (BiometricService asks
# cameraserver) until its watchdog kills it, ~3 minutes.
#
# "cfg" (init, post-fs-data): the sensor orientation the VMM names
# (bootconfig {ORIENTATION_KEY}: 90 back, 270 front, as on phones; the VMM
# turns its frames to match) in the HAL's config file, laid over
# /vendor/etc (read-only overlayfs, this mount namespace).
cfg() {{
  o=$(getprop ro.boot.{ORIENTATION_PROP})
  case "$o" in 90|180|270) ;; *) return 0;; esac
  d={VENDOR_ETC}; f=$d/external_camera_config.xml
  mkdir -p $d && chmod 755 $d || return 1
  printf '<?xml version="1.0" encoding="utf-8"?>\n<!-- vroom (camera.sh) -->\n<ExternalCamera>\n  <Provider>\n    <ignore>\n    </ignore>\n  </Provider>\n  <Device>\n    <Orientation degree="%s"/>\n  </Device>\n</ExternalCamera>\n' "$o" > $f.new
  if cmp -s $f.new $f; then rm -f $f.new; else mv -f $f.new $f; fi
  chmod 644 $f; chcon -R u:object_r:vendor_configs_file:s0 $d
  grep -q "^overlay /vendor/etc overlay .*lowerdir=$d:" /proc/self/mounts ||
    {{ mount -t overlay -o ro,lowerdir=$d:/vendor/etc overlay /vendor/etc && echo "vroom-camera: mounted orientation $o"; }}
}}
case "$1" in
  cfg) cfg; exit 0;;
  now) nsenter -t 1 -m -- sh {CAMERA_SH} cfg;;
  *)
    if [ "$(getprop vendor.vroom.camera_restart)" = 1 ]; then setprop vendor.vroom.camera_restart 0; exit 0; fi
    setprop vendor.vroom.camera_restart 1;;
esac
stop cameraserver
stop {CAMERA_HAL}
start {CAMERA_HAL}
sleep 2
start cameraserver
"#
    )
}

/// One piece of [`init_rc`]: what it is for, its init lines.
#[derive(Debug)]
pub struct Fragment {
    pub name: &'static str,
    pub rc: String,
}

pub fn fragments() -> Vec<Fragment> {
    vec![
        Fragment {
            name: "ca",
            // Before the stock zygote-start (imports come after this
            // file): zygote and every app see the CAs. init may not
            // mount there; su may.
            rc: format!("on zygote-start\n    exec u:r:su:s0 root root -- /system/bin/sh {}\n", super::ca::SCRIPT),
        },
        Fragment {
            name: "camera",
            // No dollar signs: init expands them.
            rc: format!(
                "on post-fs-data\n    exec u:r:su:s0 root root -- /system/bin/sh {CAMERA_SH} cfg\n\
                 on property:init.svc.{CAMERA_HAL}=running\n    exec_background u:r:su:s0 root root -- /system/bin/sh {CAMERA_SH}\n"
            ),
        },
    ]
}

/// The root init script: the stock ones (what init reads without
/// `ro.boot.init_rc`), then vroom's fragments.
pub fn init_rc() -> String {
    let mut s = format!(
        "# vroom (made by vroom, version {VERSION}; see docs/ANDROID.md). Read instead of\n\
         # /system/etc/init/hw/init.rc while the VM's bootconfig has {BOOT_KEY}.\n\
         import /system/etc/init/hw/init.rc\n\
         import /system/etc/init\n\
         import /system_ext/etc/init\n\
         import /vendor/etc/init\n\
         import /odm/etc/init\n\
         import /product/etc/init\n"
    );
    for f in fragments() {
        s += &format!("\n# {}\n{}", f.name, f.rc);
    }
    s
}

/// The files, path and text.
pub fn files() -> Vec<(&'static str, String)> {
    vec![(INIT_RC, init_rc()), (super::ca::SCRIPT, super::ca::script()), (CAMERA_SH, camera_sh()), (VERSION_FILE, format!("{VERSION}\n"))]
}

/// The script (run as root) that puts the files there, each only if it
/// differs, and says what it did: `vroom-provision: changed=N active=X`.
pub fn script() -> String {
    let (certs, label) = (super::ca::CERTS, super::ca::LABEL);
    let mut s = format!(
        "# vroom provisioning (made by vroom)\n\
         mkdir -p {certs} || exit 1\n\
         chmod 755 {DIR} {certs}\n\
         chcon {label} {certs}\n\
         n=0\n"
    );
    for (i, (path, text)) in files().iter().enumerate() {
        // A terminator no file has.
        let eof = format!("VROOM_EOF_{i}");
        debug_assert!(!text.lines().any(|l| l == eof));
        s += &format!(
            "cat > {path}.new <<'{eof}'\n{text}{eof}\n\
             if cmp -s {path}.new {path}; then rm -f {path}.new; else mv -f {path}.new {path} && n=$((n+1)); fi\n\
             chmod 644 {path}\n"
        );
    }
    s += "echo \"vroom-provision: changed=$n active=$(getprop ro.boot.init_rc)\"\n";
    s
}

/// What [`apply`] found and did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Files rewritten (0: all as they should be).
    pub changed: u32,
    /// This boot runs our init script (the bootconfig key was set).
    pub active: bool,
    /// The camera was fixed live (first boot with the files).
    pub camera_now: bool,
}

/// Root on the device: adbd's own shell if it is root, else `su 0`
/// (userdebug). adbd isn't restarted (other adb users stay connected).
#[derive(Debug)]
pub struct Root<'a> {
    pub d: &'a mut Device,
    adbd_root: bool,
}

impl<'a> Root<'a> {
    pub fn new(d: &'a mut Device) -> adb::Result<Root<'a>> {
        if d.getprop("ro.debuggable")? != "1" {
            return Err(Error::Failed("not a debuggable (userdebug) build: no root".into()));
        }
        let adbd_root = d.is_root()?;
        let mut r = Root { d, adbd_root };
        if !r.adbd_root && r.sh("id -u", Duration::from_secs(20), 64)?.stdout_text() != "0" {
            return Err(Error::Failed("su 0 doesn't give root".into()));
        }
        Ok(r)
    }

    /// `cmd` (sh) as root.
    pub fn sh(&mut self, cmd: &str, timeout: Duration, max: usize) -> adb::Result<Output> {
        if self.adbd_root {
            self.d.shell(cmd, timeout, max)
        } else {
            self.d.shell(&format!("su 0 sh -c {}", quote(cmd)), timeout, max)
        }
    }

    /// `cmd` as root, its stdout; an error if it failed.
    pub fn run(&mut self, cmd: &str) -> adb::Result<String> {
        Ok(self.sh(cmd, Duration::from_secs(120), 1 << 20)?.ok()?.stdout_text())
    }

    /// Write `data` to `path` (root's), mode `mode`.
    pub fn write(&mut self, data: &[u8], path: &str, mode: u32) -> adb::Result<()> {
        if self.adbd_root {
            self.d.push_bytes(data, path, mode)?;
            return Ok(());
        }
        let tmp = format!("/data/local/tmp/.vroom-{:08x}", crc(path.as_bytes()));
        self.d.push_bytes(data, &tmp, 0o644)?;
        let (t, p) = (quote(&tmp), quote(path));
        self.run(&format!("cp {t} {p} && chmod {mode:o} {p}; s=$?; rm -f {t}; exit $s"))?;
        Ok(())
    }
}

fn crc(b: &[u8]) -> u32 {
    b.iter().fold(0x811c9dc5u32, |h, &c| (h ^ c as u32).wrapping_mul(0x01000193))
}

/// Put vroom's files on the device (those that differ). On a boot that
/// doesn't run our init script yet, also fix the camera now if
/// `camera` (the VM has `[virtual_camera]`) and lay the CAs over the
/// store.
pub fn apply(d: &mut Device, camera: bool) -> adb::Result<Report> {
    let mut r = Root::new(d)?;
    r.d.push_bytes(script().as_bytes(), STAGE, 0o644)?;
    let out = r.sh(&format!("sh {STAGE}; s=$?; rm -f {STAGE}; exit $s"), Duration::from_secs(60), 64 << 10)?.ok()?.stdout_text();
    let line = out.lines().find_map(|l| l.strip_prefix("vroom-provision: ")).ok_or_else(|| Error::Failed(format!("provisioning said: {out}")))?;
    let field = |k: &str| line.split_whitespace().find_map(|w| w.strip_prefix(k)).unwrap_or("");
    let changed = field("changed=").parse().unwrap_or(0);
    let active = field("active=") == INIT_RC;
    let mut camera_now = false;
    // The orientation's config (the init script does it at boot; a boot
    // without it, or one from before it: now, then the HAL restarted).
    let mounted = camera && r.run(&format!("nsenter -t 1 -m -- sh {CAMERA_SH} cfg"))?.contains("vroom-camera: mounted");
    if camera && (!active || mounted) && r.run(&format!("getprop init.svc.{CAMERA_HAL}"))? == "running" {
        // With the init script, its trigger does the restart (two at once
        // can hang the HAL): a HAL restart is enough.
        r.run(&if active { format!("stop {CAMERA_HAL}; start {CAMERA_HAL}") } else { format!("sh {CAMERA_SH} now") })?;
        camera_now = true;
    }
    if !active {
        let certs = super::ca::CERTS;
        r.run(&format!("[ -z \"$(ls {certs} 2>/dev/null)\" ] || sh {} all >/dev/null", super::ca::SCRIPT))?;
    }
    Ok(Report { changed, active, camera_now })
}

/// Whether the files are there at this version (read only).
pub fn current(d: &mut Device) -> adb::Result<bool> {
    let mut r = Root::new(d)?;
    Ok(r.sh(&format!("cat {VERSION_FILE}"), Duration::from_secs(20), 256)?.stdout_text() == VERSION.to_string())
}

/// `text` (a bootconfig) without [`BOOT_KEY`] lines (and the note
/// `vroom android ca` wrote before the VMM took the key over).
pub fn strip_boot_key(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for l in text.split_inclusive(|&b| b == b'\n') {
        let s = String::from_utf8_lossy(l);
        let key = s.split([':', '=']).next().map(str::trim).unwrap_or("");
        if key == BOOT_KEY || s.starts_with("# vroom android ca: init reads") {
            continue;
        }
        out.extend_from_slice(l);
    }
    out
}

/// Whether a bootconfig text sets [`BOOT_KEY`].
pub fn has_boot_key(text: &[u8]) -> bool {
    text.split(|&b| b == b'\n').any(|l| String::from_utf8_lossy(l).split([':', '=']).next().map(str::trim) == Some(BOOT_KEY))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_init_script() {
        let rc = init_rc();
        assert!(rc.starts_with("# vroom"));
        // Ours come after the imports in the file, so before the stock
        // actions of the same trigger (imports are parsed after the file).
        assert!(rc.find("on zygote-start").unwrap() > rc.find("import /product/etc/init").unwrap());
        assert!(rc.contains("    exec u:r:su:s0 root root -- /system/bin/sh /metadata/vroom/ca.sh\n"));
        assert!(rc.contains("on property:init.svc.vendor.camera.provider-virtio-media=running\n"));
        // init expands dollar signs in its own lines.
        assert!(!rc.contains('$'));
    }

    #[test]
    fn the_script_writes_each_file_once() {
        let s = script();
        for (p, _) in files() {
            assert!(s.contains(&format!("cat > {p}.new <<'")), "{p}");
            assert!(s.contains(&format!("if cmp -s {p}.new {p}; then")), "{p}");
        }
        assert!(s.ends_with("echo \"vroom-provision: changed=$n active=$(getprop ro.boot.init_rc)\"\n"));
        let cam = camera_sh();
        assert!(cam.contains("stop cameraserver\nstop vendor.camera.provider-virtio-media\nstart vendor.camera.provider-virtio-media\nsleep 2\nstart cameraserver\n"));
    }

    #[test]
    fn boot_key_lines() {
        let t = b"androidboot.a = 1\n# vroom android ca: init reads /metadata/vroom/init.rc (stock scripts + the CAs)\nandroidboot.init_rc = /metadata/vroom/init.rc\nandroidboot.init_rc_x = 2\n";
        assert!(has_boot_key(t));
        let s = strip_boot_key(t);
        assert_eq!(s, b"androidboot.a = 1\nandroidboot.init_rc_x = 2\n");
        assert!(!has_boot_key(&s));
        assert!(has_boot_key(b"androidboot.init_rc := /x"));
        assert_eq!(strip_boot_key(b"x = 1"), b"x = 1");
    }
}
