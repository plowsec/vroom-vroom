//! Android bootconfig: the `androidboot.*` keys a bootloader passes, as
//! text (`key = value` lines), and the trailer the kernel finds at the
//! end of the initrd (Documentation/admin-guide/bootconfig.rst):
//!
//! ```text
//! initrd | text, NUL, zero padding | size u32 LE | checksum u32 LE | "#BOOTCONFIG\n"
//! ```
//! size counts text + NUL + padding; checksum is the byte sum of those.
//! The kernel reads it when `bootconfig` is on the command line.

pub const MAGIC: &[u8; 12] = b"#BOOTCONFIG\n";
/// The kernel refuses more (XBC_DATA_MAX).
pub const MAX_SIZE: usize = 32767;

/// The PCI host bridge's DT platform device name: `<ECAM base>.pcie`.
/// vroom and QEMU virt (high ECAM off) both have ECAM at 0x3f000000.
pub const BOOT_DEVICES: &str = "3f000000.pcie";

/// What we choose for the guest. Everything else is fixed (see `params`).
#[derive(Debug, Clone)]
pub struct Knobs {
    /// `androidboot.serialno` (adb shows it).
    pub serialno: String,
    /// `androidboot.lcd_density`.
    pub dpi: u32,
    /// `androidboot.ddr_size`.
    pub memory_mib: u64,
    /// `androidboot.boot_devices`.
    pub boot_devices: String,
    /// `androidboot.selinux=permissive` (bring-up only).
    pub selinux_permissive: bool,
    /// A root shell on hvc1 (`androidboot.console=hvc1`).
    pub console: bool,
    pub boot_animation: bool,
    /// Run the setup wizard at first boot.
    pub setup_wizard: bool,
    /// `rgba` or `bgra`: the scanout format the composer uses.
    pub framebuffer_format: String,
    /// Added last; replace keys of the same name.
    pub extra: Vec<(String, String)>,
}

impl Default for Knobs {
    fn default() -> Self {
        Knobs {
            serialno: "VROOMANDROID01".into(),
            dpi: 320,
            memory_mib: 4096,
            boot_devices: BOOT_DEVICES.into(),
            selinux_permissive: false,
            console: false,
            boot_animation: true,
            setup_wizard: false,
            framebuffer_format: "rgba".into(),
            extra: Vec::new(),
        }
    }
}

/// Keys and values from `key=value` lines (vendor_boot's bootconfig
/// section, or a file of ours). `#` comments; values may be quoted.
pub fn parse(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once('=').ok_or_else(|| format!("bootconfig: no '=' in {line:?}"))?;
        let (k, v) = (k.trim(), v.trim());
        let v = v.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(v);
        check(k, v)?;
        out.push((k.to_string(), v.to_string()));
    }
    Ok(out)
}

fn key_ok(k: &str) -> bool {
    !k.is_empty() && k.split('.').all(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
}

fn check(k: &str, v: &str) -> Result<(), String> {
    if !key_ok(k) {
        return Err(format!("bootconfig: bad key {k:?}"));
    }
    if v.bytes().any(|b| b == b'"' || b == b'\n' || b == 0 || b == b'\r') {
        return Err(format!("bootconfig: bad value for {k}"));
    }
    Ok(())
}

/// The keys the guest gets: vendor_boot's own, then what a Cuttlefish
/// launcher and its u-boot add for a QEMU guest without vsock, then
/// `k.extra`. Later ones replace earlier ones; order is kept.
pub fn params(vendor: &str, k: &Knobs) -> Result<Vec<(String, String)>, String> {
    let mut p: Vec<(String, String)> = parse(vendor)?;
    let mut set = |key: &str, val: &str| p.push((key.to_string(), val.to_string()));
    // What u-boot adds on Cuttlefish: slot, normal (not recovery) boot,
    // an unlocked device, where the disks are.
    set("androidboot.slot_suffix", "_a");
    set("androidboot.force_normal_boot", "1");
    set("androidboot.verifiedbootstate", "orange");
    set("androidboot.vbmeta.device_state", "unlocked");
    set("androidboot.boot_devices", &k.boot_devices);
    set("androidboot.hypervisor.vm.supported", "0");
    set("androidboot.hypervisor.protected_vm.supported", "0");
    // assemble_cvd's (bootconfig_args.cpp), QEMU, gpu guest_swiftshader,
    // secure HALs in the guest (no host keymint/gatekeeper over hvc).
    if k.console {
        set("androidboot.console", "hvc1");
        set("androidboot.serialconsole", "1");
    } else {
        set("androidboot.serialconsole", "0");
    }
    set("androidboot.cpuvulkan.version", &((1u32 << 22) | (2 << 12)).to_string());
    set("androidboot.hardware.gralloc", "minigbm");
    set("androidboot.hardware.hwcomposer", "ranchu");
    set("androidboot.hardware.hwcomposer.display_finder_mode", "drm");
    set("androidboot.hardware.hwcomposer.display_framebuffer_format", &k.framebuffer_format);
    set("androidboot.hardware.egl", "angle");
    set("androidboot.hardware.vulkan", "pastel");
    set("androidboot.opengles.version", "196609");
    set("androidboot.serialno", &k.serialno);
    set("androidboot.ddr_size", &format!("{}MB", k.memory_mib));
    set("androidboot.lcd_density", &k.dpi.to_string());
    set("androidboot.setupwizard_mode", if k.setup_wizard { "OPTIONAL" } else { "DISABLED" });
    set("androidboot.enable_bootanimation", if k.boot_animation { "1" } else { "0" });
    if k.selinux_permissive {
        set("androidboot.selinux", "permissive");
    }
    set("androidboot.enable_confirmationui", "0");
    set("androidboot.audio.tinyalsa.ignore_output", "true");
    set("androidboot.audio.tinyalsa.simulate_input", "true");
    set("androidboot.fstab_suffix", "cf.f2fs.hctr2");
    set("androidboot.wifi_mac_prefix", "5554");
    set("androidboot.hw_timeout_multiplier", "3");
    set("androidboot.vendor.apex.com.android.hardware.keymint", "com.android.hardware.keymint.rust_nonsecure");
    set("androidboot.vendor.apex.com.android.hardware.gatekeeper", "com.android.hardware.gatekeeper.nonsecure");
    set("androidboot.vendor.apex.com.android.hardware.secure_element", "com.android.hardware.secure_element");
    set("androidboot.vendor.apex.com.android.hardware.strongbox", "none");
    set("androidboot.vendor.apex.com.android.hardware.weaver", "none");
    set("androidboot.vendor.apex.com.android.hardware.graphics.composer", "com.android.hardware.graphics.composer.ranchu");
    set("androidboot.vendor.apex.com.google.emulated.camera.provider.hal", "com.google.emulated.camera.provider.hal");
    set("androidboot.wifi_impl", "virt_wifi");
    set("androidboot.cuttlefish_service_bluetooth_checker", "false");
    // Without these two, HALs abort in a loop: the lights HAL binds vsock
    // port 0 (EACCES: reserved) and system_server waits for it forever;
    // the Thread network HAL checks node_id > 0. The lights HAL only
    // listens; no vsock device is needed.
    set("androidboot.vsock_lights_port", "6900");
    set("androidboot.vsock_lights_cid", "3");
    set("androidboot.openthread_node_id", "1");
    for (key, val) in &k.extra {
        set(key, val);
    }
    for (key, val) in &p {
        check(key, val)?;
    }
    // Last one wins, at the place of the first.
    let mut out: Vec<(String, String)> = Vec::with_capacity(p.len());
    for (key, val) in p {
        match out.iter_mut().find(|(k2, _)| *k2 == key) {
            Some(e) => e.1 = val,
            None => out.push((key, val)),
        }
    }
    Ok(out)
}

/// `key = value` lines (quoted when the value isn't a plain word).
pub fn render(params: &[(String, String)]) -> Result<String, String> {
    let mut t = String::new();
    for (k, v) in params {
        check(k, v)?;
        let plain = !v.is_empty() && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-+/:@".contains(&b));
        if plain {
            t += &format!("{k} = {v}\n");
        } else {
            t += &format!("{k} = \"{v}\"\n");
        }
    }
    if t.len() + 1 > MAX_SIZE {
        return Err(format!("bootconfig: {} bytes, the kernel takes {MAX_SIZE}", t.len()));
    }
    Ok(t)
}

/// What to append to an initrd of `initrd_len` bytes so the kernel finds
/// `text` as its bootconfig. Pads so the size and checksum words are
/// 4-byte aligned in the result.
pub fn trailer(text: &str, initrd_len: u64) -> Result<Vec<u8>, String> {
    if text.as_bytes().contains(&0) {
        return Err("bootconfig: NUL in the text".into());
    }
    let mut data = text.as_bytes().to_vec();
    data.push(0);
    while !(initrd_len + data.len() as u64).is_multiple_of(4) {
        data.push(0);
    }
    if data.len() > MAX_SIZE {
        return Err(format!("bootconfig: {} bytes, the kernel takes {MAX_SIZE}", data.len()));
    }
    let sum = data.iter().fold(0u32, |s, &b| s.wrapping_add(b as u32));
    let size = data.len() as u32;
    data.extend_from_slice(&size.to_le_bytes());
    data.extend_from_slice(&sum.to_le_bytes());
    data.extend_from_slice(MAGIC);
    Ok(data)
}

/// The bootconfig text at the end of `initrd`, if it has a trailer (the
/// kernel's own lookup: magic at the end, or up to 3 bytes before it).
pub fn find(initrd: &[u8]) -> Option<&[u8]> {
    let n = initrd.len();
    for pad in 0..4 {
        let end = n.checked_sub(pad)?;
        let m = end.checked_sub(MAGIC.len())?;
        if &initrd[m..end] != MAGIC {
            continue;
        }
        let h = m.checked_sub(8)?;
        let size = u32::from_le_bytes(initrd[h..h + 4].try_into().ok()?) as usize;
        let sum = u32::from_le_bytes(initrd[h + 4..h + 8].try_into().ok()?);
        let data = initrd.get(h.checked_sub(size)?..h)?;
        return (data.iter().fold(0u32, |s, &b| s.wrapping_add(b as u32)) == sum).then_some(data);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendor_keys_kept_ours_win() {
        let p = params("androidboot.hardware=cutf_cvm\nandroidboot.serialno = \"old\"\n# c\n", &Knobs::default()).unwrap();
        assert_eq!(p[0], ("androidboot.hardware".into(), "cutf_cvm".into()));
        assert_eq!(p[1], ("androidboot.serialno".into(), "VROOMANDROID01".into()));
        assert_eq!(p.iter().filter(|(k, _)| k == "androidboot.serialno").count(), 1);
        assert!(!p.iter().any(|(k, _)| k == "androidboot.selinux"));
        let k = Knobs { selinux_permissive: true, extra: vec![("androidboot.lcd_density".into(), "160".into())], ..Knobs::default() };
        let p = params("", &k).unwrap();
        assert!(p.contains(&("androidboot.selinux".into(), "permissive".into())));
        assert!(p.contains(&("androidboot.lcd_density".into(), "160".into())));
    }

    #[test]
    fn bad_keys_and_values_are_refused() {
        assert!(parse("noequals\n").is_err());
        assert!(parse("a..b=1\n").is_err());
        assert!(parse("a b=1\n").is_err());
        let k = Knobs { extra: vec![("x".into(), "a\"b".into())], ..Knobs::default() };
        assert!(params("", &k).is_err());
        assert!(render(&[("a".into(), "x\ny".into())]).is_err());
    }

    #[test]
    fn render_quotes_when_needed() {
        let t = render(&[("a.b".into(), "1".into()), ("c".into(), "two words".into()), ("d".into(), "".into())]).unwrap();
        assert_eq!(t, "a.b = 1\nc = \"two words\"\nd = \"\"\n");
        assert_eq!(parse(&t).unwrap()[1].1, "two words");
    }

    #[test]
    fn trailer_round_trips() {
        for initrd_len in 0..8u64 {
            let mut initrd = vec![0x55u8; initrd_len as usize];
            let text = "androidboot.hardware = cutf_cvm\n";
            initrd.extend_from_slice(&trailer(text, initrd_len).unwrap());
            assert_eq!(initrd.len() % 4, 0);
            let data = find(&initrd).unwrap();
            assert!(data.starts_with(text.as_bytes()) && data[text.len()..].iter().all(|&b| b == 0));
            // Kernel layout: magic last, then the checksum and size before it.
            let n = initrd.len();
            assert_eq!(&initrd[n - 12..], MAGIC);
            let size = u32::from_le_bytes(initrd[n - 20..n - 16].try_into().unwrap()) as usize;
            assert_eq!(size, data.len());
        }
        assert!(find(b"no trailer here").is_none());
        assert!(trailer(&"x".repeat(MAX_SIZE), 0).is_err());
        // A known value: "a=1\n" + NUL + pad to 8, sum = 97+61+49+10.
        let t = trailer("a=1\n", 0).unwrap();
        assert_eq!(&t[..8], b"a=1\n\0\0\0\0");
        assert_eq!(&t[8..16], &[8, 0, 0, 0, 217, 0, 0, 0]);
    }
}
