//! Linux bootconfig appended to an initrd (what Android's bootloader
//! does). Layout, from the kernel (`include/linux/bootconfig.h`,
//! `tools/bootconfig/main.c` apply_xbc, `init/main.c`
//! get_boot_config_from_initrd):
//!
//! ```text
//! initrd | text, NUL, NUL padding | size u32 LE | checksum u32 LE | "#BOOTCONFIG\n"
//! ```
//!
//! - padding: the whole (initrd + data + footer) ends 4-byte aligned;
//! - size: text + NUL + padding; checksum: sum of those bytes (u32, wraps);
//! - the kernel finds the magic at the end (or up to 3 bytes before it),
//!   takes at most `XBC_DATA_MAX` (32767) bytes of data, and strips it all
//!   from the initrd before unpacking.

use crate::{Error, Result};

pub const MAGIC: &[u8; 12] = b"#BOOTCONFIG\n";
const ALIGN: usize = 4;
/// XBC_DATA_MAX: `XBC_VALUE - 1`, `XBC_VALUE` = 1 << 15.
pub const DATA_MAX: usize = (1 << 15) - 1;

/// Append `text` to `initrd` as a bootconfig. The text is checked only
/// for what the format needs (no NUL inside, size); the kernel parses it.
pub fn append(initrd: &mut Vec<u8>, text: &[u8]) -> Result<()> {
    // A trailing NUL in the file is the terminator the format wants.
    let text = text.strip_suffix(b"\0").unwrap_or(text);
    if text.contains(&0) {
        return Err(Error::Initrd("bootconfig: a NUL byte inside the text".into()));
    }
    // With its NUL: what the kernel's size check sees (padding excluded).
    if text.len() + 1 > DATA_MAX {
        return Err(Error::Initrd(format!("bootconfig: {} bytes, the kernel takes at most {}", text.len() + 1, DATA_MAX - 1)));
    }
    let mut size = text.len() + 1;
    let total = initrd.len() + size + 8 + MAGIC.len();
    size += total.next_multiple_of(ALIGN) - total;
    let csum = text.iter().fold(0u32, |s, &b| s.wrapping_add(b as u32));
    initrd.reserve(size + 8 + MAGIC.len());
    initrd.extend_from_slice(text);
    initrd.resize(initrd.len() + size - text.len(), 0);
    initrd.extend_from_slice(&(size as u32).to_le_bytes());
    initrd.extend_from_slice(&csum.to_le_bytes());
    initrd.extend_from_slice(MAGIC);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `init/main.c` does with the result: the text back, the initrd
    /// as it was.
    fn kernel_reads(data: &[u8]) -> Option<(usize, Vec<u8>)> {
        // Magic at the end, or up to 3 bytes before (GRUB padding).
        let end = (0..4).map(|k| data.len().checked_sub(k)).find_map(|e| {
            let e = e?;
            (e >= MAGIC.len() && &data[e - MAGIC.len()..e] == MAGIC).then_some(e - MAGIC.len())
        })?;
        let hdr = &data[end - 8..end];
        let size = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
        let csum = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        let start = end - 8 - size;
        let body = &data[start..end - 8];
        // xbc_calc_checksum over the padded size.
        assert_eq!(body.iter().fold(0u32, |s, &b| s.wrapping_add(b as u32)), csum);
        // xbc_exclude_padding: drop NULs past the first, up to 3.
        let mut n = size;
        for _ in 0..ALIGN - 1 {
            if n <= 1 || body[n - 1] != 0 || body[n - 2] != 0 {
                break;
            }
            n -= 1;
        }
        assert!(n <= DATA_MAX);
        Some((start, body[..n].to_vec()))
    }

    #[test]
    fn trailer_bytes() {
        // Worked by hand from the kernel's layout: a 5-byte initrd and
        // "a=1\n" (4 bytes): data 5 + 4 + NUL = 10, footer 20 -> 30, pad 2.
        let mut i = b"INITR".to_vec();
        append(&mut i, b"a=1\n").unwrap();
        let mut want = b"INITR".to_vec();
        want.extend_from_slice(b"a=1\n\0\0\0");
        want.extend_from_slice(&7u32.to_le_bytes());
        want.extend_from_slice(&(b'a' as u32 + b'=' as u32 + b'1' as u32 + b'\n' as u32).to_le_bytes());
        want.extend_from_slice(b"#BOOTCONFIG\n");
        assert_eq!(i, want);
        assert_eq!(i.len() % 4, 0);
        assert_eq!(kernel_reads(&i), Some((5, b"a=1\n\0".to_vec())));
    }

    #[test]
    fn every_alignment_round_trips() {
        let text = b"androidboot.hardware = \"cutf_cvm\"\nandroidboot.serialno = CUTTLEFISHCVD01\n";
        for pre in 0..8 {
            for cut in [text.len() - 3, text.len() - 2, text.len() - 1, text.len()] {
                let mut i = vec![0x55u8; 1000 + pre];
                append(&mut i, &text[..cut]).unwrap();
                assert_eq!(i.len() % 4, 0, "pre {pre} cut {cut}");
                let (start, body) = kernel_reads(&i).unwrap();
                assert_eq!(start, 1000 + pre);
                assert_eq!(&body[..cut], &text[..cut]);
                assert_eq!(body[cut..], [0]);
            }
        }
    }

    #[test]
    fn checks() {
        let mut i = Vec::new();
        // A file ending in NUL: not a second one.
        append(&mut i, b"x=1\0").unwrap();
        assert_eq!(kernel_reads(&i).unwrap().1, b"x=1\0");
        assert!(append(&mut Vec::new(), b"x=1\0y=2").is_err());
        assert!(append(&mut Vec::new(), &vec![b'a'; DATA_MAX - 1]).is_ok());
        assert!(append(&mut Vec::new(), &vec![b'a'; DATA_MAX]).is_err());
        // Checksum wraps rather than overflowing.
        let mut i = Vec::new();
        append(&mut i, &vec![0xff; DATA_MAX - 1]).unwrap();
        assert!(kernel_reads(&i).is_some());
    }
}
