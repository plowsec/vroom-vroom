//! Android board profile (`os = "android"`): Cuttlefish's hvc consoles,
//! as its QEMU launcher sets them up, and its bootconfig.
//!
//! The vroom guest agent doesn't exist there: the VM has none (see
//! `machine::build`), nothing waits for one.

use std::fs::File;
use std::path::{Path, PathBuf};

use vroom_virtio::devices::console::{LogFile, PortSpec, Sink, LOG_CAP};

use crate::{Error, Result};

/// hvc ports the Android VM's console device has, all console ports.
pub const HVC_PORTS: usize = 32;

/// What the host does with one hvc port's output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HvcRole {
    /// Appended to `<state dir>/android/<file>`, capped at [`LOG_CAP`].
    Log(&'static str),
    /// Dropped; the guest reads nothing.
    Null,
}

/// hvcN: (Cuttlefish's use of it, what vroom does with it). To serve a
/// port later (keymint, gatekeeper...), give it a role with a pipe.
pub const HVC: [(&str, HvcRole); HVC_PORTS] = [
    ("kernel log", HvcRole::Log("kernel.log")),
    ("serial console", HvcRole::Null),
    ("logcat", HvcRole::Log("logcat.log")),
    ("keymaster", HvcRole::Null),
    ("gatekeeper", HvcRole::Null),
    ("bt", HvcRole::Null),
    ("gnss", HvcRole::Null),
    ("location", HvcRole::Null),
    ("confirmationui", HvcRole::Null),
    ("uwb", HvcRole::Null),
    ("oemlock", HvcRole::Null),
    ("keymint", HvcRole::Null),
    ("nfc", HvcRole::Null),
    ("weaver", HvcRole::Null),
    ("mcu control", HvcRole::Null),
    ("mcu uart", HvcRole::Null),
    ("ti50", HvcRole::Null),
    ("jcardsim", HvcRole::Null),
    ("sensors control", HvcRole::Null),
    ("sensors data", HvcRole::Null),
    ("unused", HvcRole::Null),
    ("unused", HvcRole::Null),
    ("unused", HvcRole::Null),
    ("unused", HvcRole::Null),
    ("unused", HvcRole::Null),
    ("unused", HvcRole::Null),
    ("unused", HvcRole::Null),
    ("unused", HvcRole::Null),
    ("unused", HvcRole::Null),
    ("unused", HvcRole::Null),
    ("unused", HvcRole::Null),
    ("unused", HvcRole::Null),
];

/// Where the log ports' files go: `<state dir>/android`.
pub fn log_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("android")
}

/// The console device's ports, the log files opened (before the sandbox;
/// they are in the state dir, which it lets the VMM write anyway).
pub fn hvc_ports(state_dir: &Path) -> Result<Vec<PortSpec>> {
    let dir = log_dir(state_dir);
    crate::state::hostile::ensure_dir(&dir, 0o700).map_err(|e| Error::Setup(format!("{}: {e}", dir.display())))?;
    HVC.iter()
        .map(|(_, role)| {
            let sink = match role {
                HvcRole::Null => Sink::Null,
                HvcRole::Log(name) => {
                    let p = dir.join(name);
                    let f = open_log(&p).map_err(|e| Error::Setup(format!("{}: {e}", p.display())))?;
                    Sink::File(LogFile::new(f, LOG_CAP).map_err(|e| Error::Setup(format!("{}: {e}", p.display())))?)
                }
            };
            Ok(PortSpec::console(sink))
        })
        .collect()
}

/// A log file in the state dir, for appending. The sandboxed VMM could
/// have put a link or a hard link to another file there: neither is
/// followed or written.
fn open_log(p: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let f = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)?;
    let m = f.metadata()?;
    if !m.is_file() || m.nlink() != 1 {
        return Err(std::io::Error::other("not a plain file"));
    }
    Ok(f)
}

/// The touchscreen's name: Cuttlefish's, whose idc file
/// (`touch.deviceType = touchScreen`) the images carry.
pub const TOUCH_NAME: &str = "Cuttlefish Vhost User Multitouch Touchscreen 0";

/// Most bytes a bootconfig file may have.
pub const BOOTCONFIG_MAX: u64 = vroom_arch::bootconfig::DATA_MAX as u64;

/// `cmdline` with `bootconfig` added if it hasn't it: the kernel reads
/// the initrd's bootconfig only when asked (or built to always).
pub fn cmdline_with_bootconfig(cmdline: &str) -> String {
    if cmdline.split_ascii_whitespace().any(|w| w == "bootconfig" || w.starts_with("bootconfig=")) {
        cmdline.to_string()
    } else if cmdline.trim().is_empty() {
        "bootconfig".into()
    } else {
        format!("{} bootconfig", cmdline.trim_end())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table() {
        assert_eq!(HVC.len(), 32);
        assert_eq!(HVC[0].1, HvcRole::Log("kernel.log"));
        assert_eq!(HVC[2].1, HvcRole::Log("logcat.log"));
        assert_eq!(HVC.iter().filter(|h| h.1 != HvcRole::Null).count(), 2);
    }

    #[test]
    fn ports_and_their_files() {
        let t = tempfile::tempdir().unwrap();
        let ports = hvc_ports(t.path()).unwrap();
        assert_eq!(ports.len(), 32);
        assert!(ports.iter().all(|p| p.console && p.name.is_none()));
        assert!(matches!(ports[0].sink, Sink::File(_)) && matches!(ports[2].sink, Sink::File(_)));
        assert!(matches!(ports[1].sink, Sink::Null) && matches!(ports[31].sink, Sink::Null));
        for f in ["kernel.log", "logcat.log"] {
            assert!(crate::state::hostile::plain_file(&t.path().join("android").join(f)));
        }
        // Again (a restart): the files are kept, appended to.
        std::fs::write(t.path().join("android/kernel.log"), b"before\n").unwrap();
        hvc_ports(t.path()).unwrap();
        assert_eq!(std::fs::read(t.path().join("android/kernel.log")).unwrap(), b"before\n");
    }

    #[test]
    fn planted_links_are_refused() {
        let t = tempfile::tempdir().unwrap();
        let victim = t.path().join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        let dir = t.path().join("android");
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(&victim, dir.join("kernel.log")).unwrap();
        assert!(hvc_ports(t.path()).is_err());
        std::fs::remove_file(dir.join("kernel.log")).unwrap();
        std::fs::hard_link(&victim, dir.join("kernel.log")).unwrap();
        assert!(hvc_ports(t.path()).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        // The dir itself a link elsewhere: refused too.
        let t2 = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(t.path(), t2.path().join("android")).unwrap();
        assert!(hvc_ports(t2.path()).is_err());
    }

    #[test]
    fn bootconfig_on_the_command_line() {
        assert_eq!(cmdline_with_bootconfig(""), "bootconfig");
        assert_eq!(cmdline_with_bootconfig("console=hvc0 "), "console=hvc0 bootconfig");
        assert_eq!(cmdline_with_bootconfig("bootconfig console=hvc0"), "bootconfig console=hvc0");
        assert_eq!(cmdline_with_bootconfig("a nobootconfig"), "a nobootconfig bootconfig");
    }
}
