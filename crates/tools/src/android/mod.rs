//! Android VMs from Google's prebuilt Cuttlefish images
//! (`aosp_cf_arm64_only_phone-userdebug`), booted directly (no u-boot):
//!
//! ```text
//! kernel       raw arm64 Image, from boot.img
//! initrd.img   vendor_boot's ramdisks + init_boot's generic ramdisk, as stored
//! bootconfig   key = value text: the VMM appends it to the initrd (trailer)
//! os.img       raw GPT disk: the partitions first-stage init and fstab use
//! <name>.toml  the VM
//! ```
//! See docs/ANDROID.md.

pub mod adb;
pub mod bootconfig;
pub mod bootimg;
pub mod ca;
pub mod cert;
pub mod clip;
pub mod fetch;
pub mod gpt;
pub mod kernel;
pub mod lz4;
pub mod provision;
pub mod sparse;

use std::path::{Path, PathBuf};

use bootimg::{read_capped, BootImage, VendorBoot};

/// Kernel command line before vendor_boot's own: kernel log on hvc0,
/// early output on the PL011 (vroom and QEMU virt both have it there).
pub const CMDLINE_PREFIX: &str = "console=hvc0 earlycon=pl011,mmio32,0x9000000";

/// Blank partitions Cuttlefish makes itself (first-stage init formats
/// metadata; vold formats userdata: both are `formattable` in the fstab).
const MISC: u64 = 1 << 20;
const METADATA: u64 = 64 << 20;
const FRP: u64 = 1 << 20;

/// Partitions with `_a` and `_b` copies (Cuttlefish puts the same image
/// in both), and the file each comes from.
const AB: &[(&str, &str)] = &[
    ("boot", "boot.img"),
    ("init_boot", "init_boot.img"),
    ("pvmfw", "pvmfw.img"),
    ("vbmeta", "vbmeta.img"),
    ("vbmeta_system", "vbmeta_system.img"),
    ("vbmeta_system_dlkm", "vbmeta_system_dlkm.img"),
    ("vbmeta_vendor_dlkm", "vbmeta_vendor_dlkm.img"),
    ("vendor_boot", "vendor_boot.img"),
];

/// What goes in one partition.
#[derive(Debug, Clone)]
pub enum Content {
    Image(PathBuf),
    Blank(u64),
}

/// The OS disk's partitions, in Cuttlefish's order (by name), with `frp`
/// (Cuttlefish's second disk) at the end.
pub fn partitions(images: &Path, userdata: u64) -> Result<Vec<(String, Content)>, String> {
    let mut v: Vec<(String, Content)> = Vec::new();
    for (name, file) in AB {
        let p = images.join(file);
        if !p.is_file() {
            if *name == "pvmfw" {
                continue;
            }
            return Err(format!("{}: missing", p.display()));
        }
        for slot in ["_a", "_b"] {
            v.push((format!("{name}{slot}"), Content::Image(p.clone())));
        }
    }
    v.push(("metadata".into(), Content::Blank(METADATA)));
    v.push(("misc".into(), Content::Blank(MISC)));
    v.push(("super".into(), Content::Image(images.join("super.img"))));
    v.push(("userdata".into(), Content::Blank(userdata)));
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v.push(("frp".into(), Content::Blank(FRP)));
    Ok(v)
}

/// Write the raw GPT disk at `out` (a new file). Images go in sparsely;
/// the file is sparse on APFS.
pub fn write_os_image(images: &Path, out: &Path, userdata: u64, progress: &mut dyn FnMut(&str)) -> Result<gpt::Layout, String> {
    let type_guid = gpt::guid(gpt::LINUX_FS)?;
    let parts = partitions(images, userdata)?;
    let mut gp = Vec::new();
    for (name, c) in &parts {
        let size = match c {
            Content::Image(p) => sparse::raw_size(p)?,
            Content::Blank(n) => *n,
        };
        gp.push(gpt::Partition { name: name.clone(), type_guid, guid: gpt::random_guid(), size });
    }
    let layout = gpt::Layout::new(gp, gpt::random_guid())?;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(out).map_err(|e| format!("{}: {e}", out.display()))?;
    f.set_len(layout.disk_size).map_err(|e| format!("{}: {e}", out.display()))?;
    for ((name, c), placed) in parts.iter().zip(&layout.parts) {
        if let Content::Image(p) = c {
            if name == "super" {
                progress("Writing the system partitions (super)");
            }
            let n = sparse::copy_image(p, &mut f, placed.offset())?;
            if n > placed.size() {
                return Err(format!("{}: grew while copying", p.display()));
            }
        }
    }
    layout.write(&mut f)?;
    f.sync_all().map_err(|e| format!("{}: {e}", out.display()))?;
    Ok(layout)
}

/// What `write_boot_files` made.
#[derive(Debug, Clone)]
pub struct Boot {
    /// The full kernel command line.
    pub cmdline: String,
    /// The bootconfig text written.
    pub bootconfig: String,
}

/// The initrd: vendor ramdisks for a normal boot, then the generic one,
/// as stored (the kernel unpacks concatenated compressed cpio archives).
pub fn initrd(vendor: &VendorBoot, init_boot: &BootImage) -> Vec<u8> {
    let mut v = Vec::new();
    for r in vendor.ramdisks.iter().filter(|r| r.kind.for_normal_boot()) {
        v.extend_from_slice(&r.data);
    }
    v.extend_from_slice(&init_boot.ramdisk);
    v
}

/// The kernel command line: ours, then vendor_boot's (which turns on
/// `bootconfig`), then boot.img's.
pub fn cmdline(vendor: &VendorBoot, boot: &BootImage) -> String {
    let mut c = CMDLINE_PREFIX.to_string();
    for extra in [vendor.cmdline.trim(), boot.cmdline.trim()] {
        if !extra.is_empty() {
            c.push(' ');
            c += extra;
        }
    }
    if !c.split_whitespace().any(|w| w == "bootconfig") {
        c += " bootconfig";
    }
    c
}

/// Write `kernel`, `initrd.img` and `bootconfig` into `dir`.
pub fn write_boot_files(images: &Path, dir: &Path, knobs: &bootconfig::Knobs) -> Result<Boot, String> {
    let boot = BootImage::parse(&read_capped(&images.join("boot.img"))?).map_err(|e| format!("boot.img: {e}"))?;
    let init_boot = BootImage::parse(&read_capped(&images.join("init_boot.img"))?).map_err(|e| format!("init_boot.img: {e}"))?;
    let vendor = VendorBoot::parse(&read_capped(&images.join("vendor_boot.img"))?).map_err(|e| format!("vendor_boot.img: {e}"))?;
    if init_boot.ramdisk.is_empty() {
        return Err("init_boot.img has no ramdisk".into());
    }
    let kernel = kernel::raw_image(&boot.kernel)?;
    let text = bootconfig::render(&bootconfig::params(&vendor.bootconfig, knobs)?)?;
    let write = |name: &str, data: &[u8]| -> Result<(), String> {
        let p = dir.join(name);
        std::fs::write(&p, data).map_err(|e| format!("{}: {e}", p.display()))
    };
    write("kernel", &kernel)?;
    write("initrd.img", &initrd(&vendor, &init_boot))?;
    write("bootconfig", text.as_bytes())?;
    Ok(Boot { cmdline: cmdline(&vendor, &boot), bootconfig: text })
}

/// Keys `vroom android key` presses (`input keyevent`): name, Android keycode.
pub const KEYS: &[(&str, u32)] = &[("back", 4), ("home", 3), ("recents", 187), ("menu", 82), ("power", 26), ("volup", 24), ("voldown", 25)];

pub fn keycode(name: &str) -> Option<u32> {
    KEYS.iter().find(|k| k.0.eq_ignore_ascii_case(name)).map(|k| k.1)
}

/// One `[[net]]` of the VM, in the order the guest needs them.
#[derive(Debug, Clone)]
pub struct Nic {
    /// What Android does with it (comment in the VM file).
    pub role: &'static str,
    pub adb_port: Option<u16>,
}

/// The NICs a Cuttlefish phone has, in PCI order (eth0, eth1, eth2):
/// eth0 is renamed buried_eth0 (the RIL's; unused without a modem
/// simulator); eth1 is a restricted Ethernet (no default network, no
/// DHCP); eth2 is the internet: DHCP as Ethernet (setup_wifi can't move
/// it under virt_wifi: SELinux denies it RTM_SETLINK on this build), or
/// under wlan0 if it could. adb goes there.
pub fn nics(adb_port: u16) -> Vec<Nic> {
    vec![
        Nic { role: "eth0: renamed buried_eth0, the RIL's (unused)", adb_port: None },
        Nic { role: "eth1: restricted Ethernet (not brought up)", adb_port: None },
        Nic { role: "eth2: DHCP, the internet, adb", adb_port: Some(adb_port) },
    ]
}

/// Burp's and mitmproxy's default listener: in new VM files, off.
pub const DEFAULT_PROXY: &str = "http://127.0.0.1:8080";

/// The VM's settings.
#[derive(Debug, Clone)]
pub struct Spec {
    pub name: String,
    /// The VM's folder (made; must not exist).
    pub dir: PathBuf,
    pub cpus: u32,
    pub memory_mib: u64,
    /// userdata partition, bytes.
    pub userdata: u64,
    pub width: u32,
    pub height: u32,
    /// Host port forwarded to adbd (guest TCP 5555).
    pub adb_port: u16,
    pub knobs: bootconfig::Knobs,
    /// For the comment at the top.
    pub build: String,
}

/// A free host port for adb: 5555 and up, nothing listening.
pub fn adb_port(taken: &[u16]) -> u16 {
    (5555..5700).find(|p| !taken.contains(p) && std::net::TcpListener::bind(("127.0.0.1", *p)).is_ok()).unwrap_or(5555)
}

/// The VM file. `os = "android"` and `[boot] bootconfig` are read by
/// VMMs that know Android guests.
pub fn vm_toml(s: &Spec, cmdline: &str) -> String {
    use vroom_config::template::toml_str;
    let mut t = format!(
        "# Android (Cuttlefish build {}), made by vroom from Google's prebuilt images.\n\
         # Booted without a bootloader: kernel and initrd from boot.img, init_boot.img\n\
         # and vendor_boot.img; bootconfig appended to the initrd at start.\n\
         # adb: adb connect localhost:{}. Reference: docs/ANDROID.md.\n\
         name = {}\nos = \"android\"\ncpus = {}\nmemory_mib = {}\nvirtio_transport = \"pci\"\n\
         \n[boot]\ntype = \"kernel\"\nkernel = \"kernel\"\ninitrd = \"initrd.img\"\nbootconfig = \"bootconfig\"\ncmdline = {}\n\
         \n# GPT: boot/init_boot/vendor_boot/vbmeta*_a/_b, metadata, misc, super, userdata, frp.\n\
         [[disk]]\npath = \"os.img\"\nformat = \"raw\"\n",
        s.build,
        s.adb_port,
        toml_str(&s.name),
        s.cpus,
        s.memory_mib,
        toml_str(cmdline),
    );
    for n in nics(s.adb_port) {
        t += &format!("\n# {}\n[[net]]\nmode = \"nat\"\n", n.role);
        if let Some(p) = n.adb_port {
            t += &format!("port_forwards = [{{ host_port = {p}, guest_port = 5555 }}]\n");
            // Off, but its port is one the sandbox lets the VMM reach: Burp
            // or mitmproxy there turns on without a restart
            // (`vroom android pentest NAME`, `vroom proxy NAME set`).
            t += &format!("# Intercepting proxy (Burp, mitmproxy): `vroom android pentest {}` turns it on.\n", s.name);
            t += &format!("proxy = {{ url = \"{DEFAULT_PROXY}\", enabled = false }}\n");
        }
    }
    t += &format!("\n[display]\ngpu = \"virtio2d\"\nwidth = {}\nheight = {}\n", s.width, s.height);
    // The camera apps see: `vroom android camera NAME image FILE | mac | off`.
    // mac: the Mac's camera may be picked (it is never on otherwise).
    t += "\n[virtual_camera]\nfacing = \"back\"\nmac = true\n";
    t
}

/// Make the VM folder: boot files, OS disk, VM file. Returns the VM
/// file. On failure, what was made is removed.
pub fn create(images: &Path, s: &Spec, progress: &mut dyn FnMut(&str)) -> Result<PathBuf, String> {
    if !vroom_config::valid_name(&s.name) {
        return Err("Use only letters, digits, '.', '_' and '-' in the name.".into());
    }
    fetch::check_images(images)?;
    std::fs::create_dir(&s.dir).map_err(|e| format!("{}: {e}", s.dir.display()))?;
    let made = ["kernel", "initrd.img", "bootconfig", "os.img", &format!("{}.toml", s.name)].map(|f| s.dir.join(f));
    let r = (|| {
        progress("Unpacking the kernel and ramdisks");
        let boot = write_boot_files(images, &s.dir, &s.knobs)?;
        progress("Making the disk");
        write_os_image(images, &s.dir.join("os.img"), s.userdata, progress)?;
        let p = s.dir.join(format!("{}.toml", s.name));
        std::fs::write(&p, vm_toml(s, &boot.cmdline)).map_err(|e| format!("{}: {e}", p.display()))?;
        Ok(p)
    })();
    if r.is_err() {
        for f in &made {
            let _ = std::fs::remove_file(f);
        }
        let _ = std::fs::remove_dir(&s.dir);
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fake image folder: tiny but well-formed images.
    fn images(dir: &Path) {
        let mut k = vec![0u8; 100];
        k[56..60].copy_from_slice(b"ARM\x64");
        let w = |n: &str, b: &[u8]| std::fs::write(dir.join(n), b).unwrap();
        w("boot.img", &bootimg::tests::boot_v4(&k, b""));
        w("init_boot.img", &bootimg::tests::boot_v4(b"", &lz4::tests::legacy(b"GENERIC")));
        w("vendor_boot.img", &bootimg::tests::vendor_v4(&[("", 1, b"VENDOR"), ("rec", 2, b"RECOVERY")], "androidboot.hardware=cutf_cvm\n", "loop.max_part=7 bootconfig"));
        let sp = sparse::tests::image(4096, 300, &[sparse::tests::chunk(0xcac1, 1, &[7u8; 4096]), sparse::tests::chunk(0xcac3, 299, &[])]);
        w("super.img", &sp);
        for v in ["vbmeta.img", "vbmeta_system.img", "vbmeta_system_dlkm.img", "vbmeta_vendor_dlkm.img"] {
            w(v, b"AVB0");
        }
    }

    fn spec(dir: &Path) -> Spec {
        Spec {
            name: "droid".into(),
            dir: dir.join("droid"),
            cpus: 4,
            memory_mib: 4096,
            userdata: 32 << 20,
            width: 720,
            height: 1280,
            adb_port: 5555,
            knobs: bootconfig::Knobs::default(),
            build: "1".into(),
        }
    }

    #[test]
    fn makes_a_vm() {
        let t = tempfile::tempdir().unwrap();
        let img = t.path().join("img");
        std::fs::create_dir(&img).unwrap();
        images(&img);
        let s = spec(t.path());
        let cfg = create(&img, &s, &mut |_| {}).unwrap();
        let d = &s.dir;
        assert!(crate::android::kernel::is_arm64_image(&std::fs::read(d.join("kernel")).unwrap()));
        let initrd = std::fs::read(d.join("initrd.img")).unwrap();
        assert!(initrd.starts_with(b"VENDOR") && !initrd.windows(8).any(|w| w == b"RECOVERY"));
        let bc = std::fs::read_to_string(d.join("bootconfig")).unwrap();
        assert!(bc.starts_with("androidboot.hardware = cutf_cvm\n") && bc.contains("androidboot.slot_suffix = _a\n"));
        let toml = std::fs::read_to_string(&cfg).unwrap();
        assert!(toml.contains("os = \"android\"") && toml.contains("bootconfig = \"bootconfig\""));
        assert!(toml.contains("cmdline = \"console=hvc0 earlycon=pl011,mmio32,0x9000000 loop.max_part=7 bootconfig console=x\""));
        assert_eq!(toml.matches("[[net]]").count(), 3);
        // The proxy: off, on the adapter that carries traffic (the sandbox allows its port).
        let c = vroom_config::VmConfig::from_toml(&toml).unwrap();
        let p = c.nets[2].proxy.as_ref().unwrap();
        assert!(!p.enabled && p.url == DEFAULT_PROXY && c.nets[2].proxy_port() == Some(8080));
        assert!(c.nets[0].proxy.is_none() && c.nets[1].proxy.is_none());
        let disk = std::fs::read(d.join("os.img")).unwrap();
        let parts = gpt::tests::check_disk(&disk);
        let names: Vec<&str> = parts.iter().map(|p| p.0.as_str()).collect();
        assert_eq!(
            names,
            [
                "boot_a", "boot_b", "init_boot_a", "init_boot_b", "metadata", "misc", "super", "userdata", "vbmeta_a", "vbmeta_b", "vbmeta_system_a", "vbmeta_system_b",
                "vbmeta_system_dlkm_a", "vbmeta_system_dlkm_b", "vbmeta_vendor_dlkm_a", "vbmeta_vendor_dlkm_b", "vendor_boot_a", "vendor_boot_b", "frp"
            ]
        );
        let sup = parts.iter().find(|p| p.0 == "super").unwrap();
        assert_eq!(sup.2, 2 << 20, "300 blocks of 4K, rounded to 1 MiB");
        assert_eq!(&disk[sup.1 as usize..sup.1 as usize + 4096], &[7u8; 4096]);
        assert_eq!(parts.iter().find(|p| p.0 == "userdata").unwrap().2, 32 << 20);
        let va = parts.iter().find(|p| p.0 == "vbmeta_b").unwrap();
        assert_eq!(&disk[va.1 as usize..va.1 as usize + 4], b"AVB0");
        // A second time: the folder exists.
        assert!(create(&img, &s, &mut |_| {}).is_err());
    }

    #[test]
    fn failure_leaves_nothing() {
        let t = tempfile::tempdir().unwrap();
        let img = t.path().join("img");
        std::fs::create_dir(&img).unwrap();
        images(&img);
        std::fs::write(img.join("super.img"), sparse::tests::image(3, 1, &[])).unwrap();
        let s = spec(t.path());
        assert!(create(&img, &s, &mut |_| {}).is_err());
        assert!(!s.dir.exists());
    }
}
