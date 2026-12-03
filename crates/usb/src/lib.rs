//! USB passthrough, outside the VMM.
//!
//! The VMM's xHCI controller never touches the host's USB stack. Each
//! passed-through device gets a helper process (`vroom usb-host`) that
//! opens that one device with libusb and runs its transfers; the two
//! talk over a socketpair with a small protocol ([`proto`]). The helper
//! runs in its own sandbox and treats the VMM as hostile: it checks every
//! request against the device's descriptors and caps sizes and counts.

#[forbid(unsafe_code)]
pub mod desc;
#[forbid(unsafe_code)]
pub mod fake;
#[forbid(unsafe_code)]
pub mod helper;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub mod libusb;
pub mod list;
#[forbid(unsafe_code)]
pub mod msd;
#[forbid(unsafe_code)]
pub mod proto;
pub mod rawdisk;

use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The libusb vroom.app ships: `X.app/Contents/Frameworks/libusb-1.0.0.dylib`
/// for `exe` in `X.app/Contents/MacOS`. Our own bundle, not a search path.
pub fn bundled_libusb(exe: &Path) -> Option<PathBuf> {
    let exe = exe.canonicalize().ok()?;
    let dir = exe.parent()?;
    let contents = dir.parent()?;
    let app = contents.parent()?;
    let bundle = dir.file_name()? == "MacOS" && contents.file_name()? == "Contents" && app.extension().is_some_and(|e| e == "app");
    let lib = contents.join("Frameworks/libusb-1.0.0.dylib");
    (bundle && lib.is_file()).then_some(lib)
}

/// Which device a helper serves (from the VM's `[[usb]]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selector {
    pub vendor: u16,
    pub product: u16,
    pub serial: Option<String>,
    /// Take what re-enumerates on the device's port under another id
    /// right after it left (a mode switch the guest did).
    pub follow: bool,
}

/// The helper: serve the VMM on `sock` (its stdin) for the device `sel`.
/// `VROOM_USB_FAKE=acm` stands in a pretend serial port for tests,
/// `VROOM_USB_FAKE=audio` a pretend sound card, `VROOM_USB_FAKE=disk` a
/// pretend USB stick (`disk-broken`: one whose transfers all fail)
/// (`VROOM_USB_FAKE_UNPLUG=<secs>`: pull it out once, after that long).
/// `lockdown` runs once the device library is loaded, before the first
/// request is read (Linux: the helper sandboxes itself there).
pub fn helper_main(sock: UnixStream, sel: Selector, lockdown: impl FnOnce() -> std::io::Result<()>) -> std::io::Result<()> {
    let opener: Box<dyn helper::Opener> = match std::env::var("VROOM_USB_FAKE").ok().as_deref() {
        Some(k @ ("acm" | "audio" | "disk" | "disk-broken")) => {
            let unplug = std::env::var("VROOM_USB_FAKE_UNPLUG").ok().and_then(|s| s.parse().ok()).map(Duration::from_secs);
            let (kind, what) = match k {
                "acm" => (fake::FakeKind::Acm, "serial port"),
                "audio" => (fake::FakeKind::Audio, "sound card"),
                "disk" => (fake::FakeKind::Disk { broken: false }, "USB stick"),
                _ => (fake::FakeKind::Disk { broken: true }, "USB stick that fails every transfer"),
            };
            log::warn!("usb: test mode, a pretend {what} as {:04x}:{:04x}", sel.vendor, sel.product);
            Box::new(fake::FakeOpener::new(kind, sel.vendor, sel.product, unplug))
        }
        Some(other) => return Err(std::io::Error::other(format!("VROOM_USB_FAKE={other}: \"acm\", \"audio\", \"disk\" or \"disk-broken\""))),
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        None => Box::new(libusb::LibusbOpener::new(sel).map_err(std::io::Error::other)?),
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        None => return Err(std::io::Error::other("USB passthrough isn't supported on this host")),
    };
    lockdown()?;
    helper::serve(sock, opener)
}

#[cfg(test)]
mod bundle_tests {
    use super::*;

    #[test]
    fn libusb_from_our_own_bundle_only() {
        let t = tempfile::tempdir().unwrap();
        let app = t.path().join("vroom.app/Contents");
        std::fs::create_dir_all(app.join("MacOS")).unwrap();
        std::fs::create_dir_all(app.join("Frameworks")).unwrap();
        let exe = app.join("MacOS/vroom");
        std::fs::write(&exe, b"").unwrap();
        assert_eq!(bundled_libusb(&exe), None, "not shipped");
        std::fs::write(app.join("Frameworks/libusb-1.0.0.dylib"), b"").unwrap();
        assert_eq!(bundled_libusb(&exe), Some(app.join("Frameworks/libusb-1.0.0.dylib").canonicalize().unwrap()));
        // Not a bundle: no Frameworks next door counts.
        let bin = t.path().join("bin");
        std::fs::create_dir_all(t.path().join("Frameworks")).unwrap();
        std::fs::write(t.path().join("Frameworks/libusb-1.0.0.dylib"), b"").unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("vroom"), b"").unwrap();
        assert_eq!(bundled_libusb(&bin.join("vroom")), None);
    }
}
