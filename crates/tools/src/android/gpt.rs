//! A GPT disk: protective MBR, primary header and table at the start,
//! backup table and header at the end, CRCs (UEFI spec 2.10, 5.3).
//! 512-byte sectors, 128 entries, partitions 1 MiB aligned.

use std::io::{Seek, SeekFrom, Write};

const SECTOR: u64 = 512;
const ENTRIES: u64 = 128;
const ENTRY_SIZE: u64 = 128;
/// Sectors the 128 entries take.
const TABLE_SECTORS: u64 = ENTRIES * ENTRY_SIZE / SECTOR;
const ALIGN: u64 = 1 << 20;

/// "Linux filesystem data", what Cuttlefish gives every Android partition.
pub const LINUX_FS: &str = "0FC63DAF-8483-4772-8E79-3D69D8477DE4";

/// A GUID in GPT's on-disk byte order, from its text form.
pub fn guid(s: &str) -> Result<[u8; 16], String> {
    let hex: String = s.chars().filter(|&c| c != '-').collect();
    if hex.len() != 32 || s.len() != 36 {
        return Err(format!("bad GUID {s:?}"));
    }
    let mut b = [0u8; 16];
    for (i, byte) in b.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(2 * i..2 * i + 2).ok_or("bad GUID")?, 16).map_err(|_| format!("bad GUID {s:?}"))?;
    }
    // The first three fields are little endian.
    b[0..4].reverse();
    b[4..6].reverse();
    b[6..8].reverse();
    Ok(b)
}

/// A random (version 4) GUID.
pub fn random_guid() -> [u8; 16] {
    let a = vroom_config::template::random8();
    let b = vroom_config::template::random8();
    let mut g = [0u8; 16];
    g[..8].copy_from_slice(&a);
    g[8..].copy_from_slice(&b);
    g[7] = (g[7] & 0x0f) | 0x40;
    g[8] = (g[8] & 0x3f) | 0x80;
    g
}

#[derive(Debug, Clone)]
pub struct Partition {
    /// Up to 36 UTF-16 code units.
    pub name: String,
    pub type_guid: [u8; 16],
    pub guid: [u8; 16],
    /// Bytes (rounded up to 1 MiB).
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct Placed {
    pub part: Partition,
    pub first_lba: u64,
    /// Inclusive.
    pub last_lba: u64,
}

impl Placed {
    pub fn offset(&self) -> u64 {
        self.first_lba * SECTOR
    }
    pub fn size(&self) -> u64 {
        (self.last_lba + 1 - self.first_lba) * SECTOR
    }
}

#[derive(Debug, Clone)]
pub struct Layout {
    pub disk_guid: [u8; 16],
    pub parts: Vec<Placed>,
    /// Bytes.
    pub disk_size: u64,
}

impl Layout {
    /// Place partitions in order, 1 MiB aligned, and size the disk.
    pub fn new(parts: Vec<Partition>, disk_guid: [u8; 16]) -> Result<Layout, String> {
        if parts.len() as u64 > ENTRIES {
            return Err("GPT: more than 128 partitions".into());
        }
        let mut next = ALIGN / SECTOR;
        let mut placed = Vec::new();
        for p in parts {
            if p.name.encode_utf16().count() > 36 {
                return Err(format!("GPT: partition name {:?} too long", p.name));
            }
            if p.size == 0 {
                return Err(format!("GPT: partition {} is empty", p.name));
            }
            let size = p.size.checked_next_multiple_of(ALIGN).ok_or("GPT: partition too big")?;
            let first = next;
            next = first.checked_add(size / SECTOR).ok_or("GPT: disk too big")?;
            placed.push(Placed { part: p, first_lba: first, last_lba: next - 1 });
        }
        // Room for the backup table and header, then round to 1 MiB.
        let end = (next + TABLE_SECTORS + 1).checked_mul(SECTOR).and_then(|b| b.checked_next_multiple_of(ALIGN)).ok_or("GPT: disk too big")?;
        Ok(Layout { disk_guid, parts: placed, disk_size: end })
    }

    fn lbas(&self) -> u64 {
        self.disk_size / SECTOR
    }

    fn table(&self) -> Vec<u8> {
        let mut t = vec![0u8; (ENTRIES * ENTRY_SIZE) as usize];
        for (i, p) in self.parts.iter().enumerate() {
            let e = &mut t[i * ENTRY_SIZE as usize..(i + 1) * ENTRY_SIZE as usize];
            e[0..16].copy_from_slice(&p.part.type_guid);
            e[16..32].copy_from_slice(&p.part.guid);
            e[32..40].copy_from_slice(&p.first_lba.to_le_bytes());
            e[40..48].copy_from_slice(&p.last_lba.to_le_bytes());
            for (j, u) in p.part.name.encode_utf16().take(36).enumerate() {
                e[56 + 2 * j..58 + 2 * j].copy_from_slice(&u.to_le_bytes());
            }
        }
        t
    }

    fn header(&self, me: u64, other: u64, table_lba: u64, table_crc: u32) -> Vec<u8> {
        let mut h = vec![0u8; SECTOR as usize];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&me.to_le_bytes());
        h[32..40].copy_from_slice(&other.to_le_bytes());
        h[40..48].copy_from_slice(&(2 + TABLE_SECTORS).to_le_bytes());
        h[48..56].copy_from_slice(&(self.lbas() - TABLE_SECTORS - 2).to_le_bytes());
        h[56..72].copy_from_slice(&self.disk_guid);
        h[72..80].copy_from_slice(&table_lba.to_le_bytes());
        h[80..84].copy_from_slice(&(ENTRIES as u32).to_le_bytes());
        h[84..88].copy_from_slice(&(ENTRY_SIZE as u32).to_le_bytes());
        h[88..92].copy_from_slice(&table_crc.to_le_bytes());
        let crc = crc32fast::hash(&h[..92]);
        h[16..20].copy_from_slice(&crc.to_le_bytes());
        h
    }

    fn mbr(&self) -> Vec<u8> {
        let mut m = vec![0u8; SECTOR as usize];
        let e = &mut m[446..462];
        e[1..4].copy_from_slice(&[0x00, 0x02, 0x00]);
        e[4] = 0xee;
        e[5..8].copy_from_slice(&[0xff, 0xff, 0xff]);
        e[8..12].copy_from_slice(&1u32.to_le_bytes());
        e[12..16].copy_from_slice(&((self.lbas() - 1).min(0xffff_ffff) as u32).to_le_bytes());
        m[510] = 0x55;
        m[511] = 0xaa;
        m
    }

    /// Write the MBR, both headers and tables. `dst` is `disk_size` long.
    pub fn write<W: Write + Seek>(&self, dst: &mut W) -> Result<(), String> {
        let table = self.table();
        let crc = crc32fast::hash(&table);
        let last = self.lbas() - 1;
        let backup_table = last - TABLE_SECTORS;
        let mut at = |lba: u64, b: &[u8]| -> Result<(), String> {
            dst.seek(SeekFrom::Start(lba * SECTOR)).map_err(|e| e.to_string())?;
            dst.write_all(b).map_err(|e| e.to_string())
        };
        at(0, &self.mbr())?;
        at(1, &self.header(1, last, 2, crc))?;
        at(2, &table)?;
        at(backup_table, &table)?;
        at(last, &self.header(last, 1, backup_table, crc))?;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Cursor;

    fn part(name: &str, size: u64) -> Partition {
        Partition { name: name.into(), type_guid: guid(LINUX_FS).unwrap(), guid: random_guid(), size }
    }

    fn u64_at(b: &[u8], o: usize) -> u64 {
        u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
    }
    fn u32_at(b: &[u8], o: usize) -> u32 {
        u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
    }

    /// Check a disk the way a reader (the kernel's efi.c) does.
    pub(crate) fn check_disk(d: &[u8]) -> Vec<(String, u64, u64)> {
        assert_eq!(&d[510..512], &[0x55, 0xaa]);
        assert_eq!(d[446 + 4], 0xee);
        let lbas = d.len() as u64 / 512;
        let mut names = Vec::new();
        for (hdr_lba, other) in [(1, lbas - 1), (lbas - 1, 1)] {
            let h = &d[(hdr_lba * 512) as usize..(hdr_lba * 512 + 512) as usize];
            assert_eq!(&h[..8], b"EFI PART");
            let mut z = h[..92].to_vec();
            z[16..20].fill(0);
            assert_eq!(crc32fast::hash(&z), u32_at(h, 16), "header CRC");
            assert_eq!(u64_at(h, 24), hdr_lba);
            assert_eq!(u64_at(h, 32), other);
            let t = u64_at(h, 72) as usize * 512;
            let table = &d[t..t + 128 * 128];
            assert_eq!(crc32fast::hash(table), u32_at(h, 88), "table CRC");
            let (first, last) = (u64_at(h, 40), u64_at(h, 48));
            names.clear();
            for e in table.chunks(128).filter(|e| e[..16] != [0; 16]) {
                let (s, l) = (u64_at(e, 32), u64_at(e, 40));
                assert!(s >= first && l <= last && s <= l);
                let n: Vec<u16> = e[56..128].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect();
                names.push((String::from_utf16(&n).unwrap(), s * 512, (l + 1 - s) * 512));
            }
        }
        names
    }

    #[test]
    fn guids_are_mixed_endian() {
        assert_eq!(guid(LINUX_FS).unwrap()[..4], [0xaf, 0x3d, 0xc6, 0x0f]);
        assert_eq!(guid(LINUX_FS).unwrap()[8..], [0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4]);
        assert!(guid("nope").is_err());
        assert!(guid("0FC63DAF-8483-4772-8E79-3D69D8477DEZ").is_err());
        assert_ne!(random_guid(), random_guid());
    }

    #[test]
    fn a_disk_reads_back() {
        let l = Layout::new(vec![part("misc", 1 << 20), part("super", 3 << 20), part("userdata_with_a_long_name", 5000)], random_guid()).unwrap();
        let mut d = Cursor::new(vec![0u8; l.disk_size as usize]);
        l.write(&mut d).unwrap();
        let names = check_disk(&d.into_inner());
        assert_eq!(names[0], ("misc".into(), 1 << 20, 1 << 20));
        assert_eq!(names[1], ("super".into(), 2 << 20, 3 << 20));
        assert_eq!(names[2], ("userdata_with_a_long_name".into(), 5 << 20, 1 << 20));
        assert_eq!(l.parts[2].offset(), 5 << 20);
        assert_eq!(l.disk_size, 7 << 20);
    }

    #[test]
    fn bad_layouts_are_refused() {
        assert!(Layout::new(vec![part(&"x".repeat(37), 1)], [0; 16]).is_err());
        assert!(Layout::new(vec![part("x", 0)], [0; 16]).is_err());
        assert!(Layout::new(vec![part("x", u64::MAX)], [0; 16]).is_err());
        assert!(Layout::new((0..129).map(|i| part(&i.to_string(), 1)).collect(), [0; 16]).is_err());
    }
}
