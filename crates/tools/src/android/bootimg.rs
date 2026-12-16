//! Android boot images (header v3/v4): boot.img (the kernel),
//! init_boot.img (the generic ramdisk), vendor_boot.img (vendor ramdisks,
//! kernel command line, bootconfig, DTB). Layouts: AOSP
//! system/tools/mkbootimg/include/bootimg/bootimg.h. Input is untrusted.

/// Biggest image we read (they're 64 MiB in Cuttlefish builds).
pub const MAX_IMAGE: u64 = 256 << 20;

const BOOT_MAGIC: &[u8; 8] = b"ANDROID!";
const VENDOR_MAGIC: &[u8; 8] = b"VNDRBOOT";
/// boot.img v3/v4 sections are 4 KiB aligned.
const BOOT_PAGE: usize = 4096;

fn u32_at(b: &[u8], off: usize) -> Result<u32, String> {
    let s = b.get(off..off + 4).ok_or("boot image: header cut short")?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

fn pages(n: usize, page: usize) -> Result<usize, String> {
    n.checked_add(page - 1).map(|x| x / page * page).ok_or_else(|| "boot image: size overflows".into())
}

fn section(b: &[u8], off: usize, len: usize, what: &str) -> Result<Vec<u8>, String> {
    off.checked_add(len)
        .and_then(|end| b.get(off..end))
        .map(<[u8]>::to_vec)
        .ok_or_else(|| format!("boot image: {what} runs past the end of the file"))
}

/// A boot.img or init_boot.img (header v3 or v4).
#[derive(Debug, Clone)]
pub struct BootImage {
    pub header_version: u32,
    /// As stored (raw arm64 Image, gzip or LZ4): `kernel::raw_image`.
    pub kernel: Vec<u8>,
    /// As stored (usually an LZ4 legacy cpio).
    pub ramdisk: Vec<u8>,
    pub cmdline: String,
}

impl BootImage {
    pub fn parse(b: &[u8]) -> Result<BootImage, String> {
        if !b.starts_with(BOOT_MAGIC) {
            return Err("not an Android boot image (no ANDROID! magic)".into());
        }
        let header_version = u32_at(b, 40)?;
        if !(3..=4).contains(&header_version) {
            return Err(format!("boot image header v{header_version}: only v3 and v4 are supported"));
        }
        let kernel_size = u32_at(b, 8)? as usize;
        let ramdisk_size = u32_at(b, 12)? as usize;
        let header_size = u32_at(b, 20)? as usize;
        if header_size > BOOT_PAGE {
            return Err("boot image: header bigger than a page".into());
        }
        let cmdline = cstr(b.get(44..44 + 1536).ok_or("boot image: header cut short")?);
        let kernel_off = BOOT_PAGE;
        let ramdisk_off = kernel_off.checked_add(pages(kernel_size, BOOT_PAGE)?).ok_or("boot image: size overflows")?;
        Ok(BootImage {
            header_version,
            kernel: section(b, kernel_off, kernel_size, "kernel")?,
            ramdisk: section(b, ramdisk_off, ramdisk_size, "ramdisk")?,
            cmdline,
        })
    }
}

/// vendor_boot ramdisk types (VENDOR_RAMDISK_TYPE_*).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RamdiskKind {
    None,
    Platform,
    Recovery,
    Dlkm,
    Other(u32),
}

impl RamdiskKind {
    fn from_u32(v: u32) -> RamdiskKind {
        match v {
            0 => RamdiskKind::None,
            1 => RamdiskKind::Platform,
            2 => RamdiskKind::Recovery,
            3 => RamdiskKind::Dlkm,
            n => RamdiskKind::Other(n),
        }
    }

    /// What a bootloader loads for a normal boot (recovery ones are for
    /// recovery only).
    pub fn for_normal_boot(self) -> bool {
        matches!(self, RamdiskKind::None | RamdiskKind::Platform | RamdiskKind::Dlkm)
    }
}

#[derive(Debug, Clone)]
pub struct VendorRamdisk {
    pub name: String,
    pub kind: RamdiskKind,
    pub data: Vec<u8>,
}

/// A vendor_boot.img (header v3 or v4).
#[derive(Debug, Clone)]
pub struct VendorBoot {
    pub header_version: u32,
    pub page_size: u32,
    pub cmdline: String,
    /// v4: from the ramdisk table; v3: one, the whole vendor ramdisk.
    pub ramdisks: Vec<VendorRamdisk>,
    pub dtb: Vec<u8>,
    /// v4: the bootconfig section (key=value lines).
    pub bootconfig: String,
}

/// Ramdisk table entries we accept (Cuttlefish has 1).
const MAX_RAMDISKS: usize = 64;

impl VendorBoot {
    pub fn parse(b: &[u8]) -> Result<VendorBoot, String> {
        if !b.starts_with(VENDOR_MAGIC) {
            return Err("not a vendor_boot image (no VNDRBOOT magic)".into());
        }
        let header_version = u32_at(b, 8)?;
        if !(3..=4).contains(&header_version) {
            return Err(format!("vendor_boot header v{header_version}: only v3 and v4 are supported"));
        }
        let page_size = u32_at(b, 12)?;
        if !page_size.is_power_of_two() || !(2048..=65536).contains(&page_size) {
            return Err(format!("vendor_boot: odd page size {page_size}"));
        }
        let page = page_size as usize;
        let ramdisk_size = u32_at(b, 24)? as usize;
        let cmdline = cstr(b.get(28..28 + 2048).ok_or("vendor_boot: header cut short")?);
        // After the command line: tags_addr u32, name[16], header_size u32,
        // dtb_size u32, dtb_addr u64, then (v4) the table and bootconfig.
        let o = 28 + 2048;
        let header_size = u32_at(b, o + 20)? as usize;
        let dtb_size = u32_at(b, o + 24)? as usize;
        let (table_size, entries, entry_size, bootconfig_size) = if header_version >= 4 {
            (u32_at(b, o + 36)? as usize, u32_at(b, o + 40)? as usize, u32_at(b, o + 44)? as usize, u32_at(b, o + 48)? as usize)
        } else {
            (0, 0, 0, 0)
        };
        let ramdisk_off = pages(header_size, page)?;
        let dtb_off = ramdisk_off.checked_add(pages(ramdisk_size, page)?).ok_or("vendor_boot: size overflows")?;
        let table_off = dtb_off.checked_add(pages(dtb_size, page)?).ok_or("vendor_boot: size overflows")?;
        let bootconfig_off = table_off.checked_add(pages(table_size, page)?).ok_or("vendor_boot: size overflows")?;
        let all = section(b, ramdisk_off, ramdisk_size, "vendor ramdisk")?;
        let mut ramdisks = Vec::new();
        if header_version >= 4 {
            if entries > MAX_RAMDISKS || entry_size < 108 || entries.checked_mul(entry_size) != Some(table_size) {
                return Err("vendor_boot: bad ramdisk table".into());
            }
            let table = section(b, table_off, table_size, "ramdisk table")?;
            for e in table.chunks_exact(entry_size) {
                let size = u32_at(e, 0)? as usize;
                let off = u32_at(e, 4)? as usize;
                let kind = RamdiskKind::from_u32(u32_at(e, 8)?);
                let name = cstr(&e[12..44]);
                let data = section(&all, off, size, "a vendor ramdisk")?;
                ramdisks.push(VendorRamdisk { name, kind, data });
            }
        } else {
            ramdisks.push(VendorRamdisk { name: String::new(), kind: RamdiskKind::Platform, data: all });
        }
        let bootconfig = section(b, bootconfig_off, bootconfig_size, "bootconfig")?;
        Ok(VendorBoot {
            header_version,
            page_size,
            cmdline,
            ramdisks,
            dtb: section(b, dtb_off, dtb_size, "DTB")?,
            bootconfig: String::from_utf8(bootconfig).map_err(|_| "vendor_boot: bootconfig isn't text")?,
        })
    }
}

/// Read an image file, refusing anything bigger than `MAX_IMAGE`.
pub fn read_capped(p: &std::path::Path) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let f = std::fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let mut b = Vec::new();
    f.take(MAX_IMAGE + 1).read_to_end(&mut b).map_err(|e| format!("{}: {e}", p.display()))?;
    if b.len() as u64 > MAX_IMAGE {
        return Err(format!("{}: bigger than {} MiB", p.display(), MAX_IMAGE >> 20));
    }
    Ok(b)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn put(b: &mut Vec<u8>, off: usize, v: u32) {
        if b.len() < off + 4 {
            b.resize(off + 4, 0);
        }
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn pad(b: &mut Vec<u8>, page: usize) {
        let n = b.len().div_ceil(page) * page;
        b.resize(n, 0);
    }

    pub(crate) fn boot_v4(kernel: &[u8], ramdisk: &[u8]) -> Vec<u8> {
        let mut b = BOOT_MAGIC.to_vec();
        put(&mut b, 8, kernel.len() as u32);
        put(&mut b, 12, ramdisk.len() as u32);
        put(&mut b, 20, 1584);
        put(&mut b, 40, 4);
        b.resize(44, 0);
        b.extend_from_slice(b"console=x");
        pad(&mut b, BOOT_PAGE);
        b.extend_from_slice(kernel);
        pad(&mut b, BOOT_PAGE);
        b.extend_from_slice(ramdisk);
        pad(&mut b, BOOT_PAGE);
        b
    }

    pub(crate) fn vendor_v4(ramdisks: &[(&str, u32, &[u8])], bootconfig: &str, cmdline: &str) -> Vec<u8> {
        let page = 2048;
        let all: Vec<u8> = ramdisks.iter().flat_map(|r| r.2.iter().copied()).collect();
        let dtb = [0xd0, 0x0d, 0xfe, 0xed, 0, 0, 0, 8];
        let mut b = VENDOR_MAGIC.to_vec();
        put(&mut b, 8, 4);
        put(&mut b, 12, page as u32);
        put(&mut b, 24, all.len() as u32);
        b.resize(28, 0);
        b.extend_from_slice(cmdline.as_bytes());
        let o = 28 + 2048;
        b.resize(o, 0);
        put(&mut b, o + 20, 2128);
        put(&mut b, o + 24, dtb.len() as u32);
        put(&mut b, o + 36, (ramdisks.len() * 108) as u32);
        put(&mut b, o + 40, ramdisks.len() as u32);
        put(&mut b, o + 44, 108);
        put(&mut b, o + 48, bootconfig.len() as u32);
        pad(&mut b, page);
        b.extend_from_slice(&all);
        pad(&mut b, page);
        b.extend_from_slice(&dtb);
        pad(&mut b, page);
        let mut off = 0;
        for (name, kind, data) in ramdisks {
            let mut e = vec![0u8; 108];
            e[0..4].copy_from_slice(&(data.len() as u32).to_le_bytes());
            e[4..8].copy_from_slice(&(off as u32).to_le_bytes());
            e[8..12].copy_from_slice(&kind.to_le_bytes());
            e[12..12 + name.len()].copy_from_slice(name.as_bytes());
            off += data.len();
            b.extend_from_slice(&e);
        }
        pad(&mut b, page);
        b.extend_from_slice(bootconfig.as_bytes());
        pad(&mut b, page);
        b
    }

    #[test]
    fn boot_v4_parses() {
        let img = boot_v4(b"KERNEL", b"RAMDISK!");
        let b = BootImage::parse(&img).unwrap();
        assert_eq!((b.header_version, &b.kernel[..], &b.ramdisk[..], b.cmdline.as_str()), (4, &b"KERNEL"[..], &b"RAMDISK!"[..], "console=x"));
    }

    #[test]
    fn vendor_v4_parses() {
        let img = vendor_v4(&[("", 1, b"plat"), ("dlkm", 3, b"modules"), ("rec", 2, b"r")], "androidboot.hardware=x\n", "a=b bootconfig");
        let v = VendorBoot::parse(&img).unwrap();
        assert_eq!(v.cmdline, "a=b bootconfig");
        assert_eq!(v.bootconfig, "androidboot.hardware=x\n");
        assert_eq!(v.ramdisks.len(), 3);
        assert_eq!((v.ramdisks[1].name.as_str(), v.ramdisks[1].kind, &v.ramdisks[1].data[..]), ("dlkm", RamdiskKind::Dlkm, &b"modules"[..]));
        assert!(!v.ramdisks[2].kind.for_normal_boot());
        assert_eq!(&v.dtb[..4], &[0xd0, 0x0d, 0xfe, 0xed]);
    }

    #[test]
    fn bad_images_are_refused() {
        assert!(BootImage::parse(b"ANDROID!").is_err());
        assert!(BootImage::parse(b"nothing").is_err());
        let mut img = boot_v4(b"K", b"R");
        put(&mut img, 8, 0xffff_ff00);
        assert!(BootImage::parse(&img).is_err(), "kernel past the end");
        let mut img = boot_v4(b"K", b"R");
        put(&mut img, 40, 2);
        assert!(BootImage::parse(&img).is_err(), "v2");
        let img = vendor_v4(&[("", 1, b"plat")], "", "");
        let mut bad = img.clone();
        put(&mut bad, 28 + 2048 + 40, 1000);
        assert!(VendorBoot::parse(&bad).is_err(), "table count");
        let mut bad = img.clone();
        put(&mut bad, 12, 3000);
        assert!(VendorBoot::parse(&bad).is_err(), "page size");
        let mut bad = img;
        bad.truncate(3000);
        assert!(VendorBoot::parse(&bad).is_err(), "cut short");
    }

    #[test]
    fn junk_never_panics() {
        let base = vendor_v4(&[("", 1, b"plat"), ("x", 3, b"y")], "k=v\n", "c");
        let boot = boot_v4(b"KERNEL", b"RD");
        let mut x = 0x9e37_79b9u32;
        for i in 0..4000 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            let mut v = base.clone();
            let at = (x as usize) % v.len().min(2200);
            v[at] = (x >> 8) as u8;
            if i % 3 == 0 {
                v.truncate((x as usize >> 4) % v.len());
            }
            let _ = VendorBoot::parse(&v);
            let mut b = boot.clone();
            let at = (x as usize) % 64;
            b[at] = (x >> 16) as u8;
            let _ = BootImage::parse(&b);
        }
    }
}
