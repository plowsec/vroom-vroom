//! Android sparse images (super.img, userdata.img) to raw, written
//! sparsely: zero and don't-care chunks, and zero blocks inside raw
//! chunks, are skipped (the destination is assumed zero there, as a
//! fresh file set to its length is). Format: AOSP
//! system/core/libsparse/sparse_format.h. Input is untrusted.

use std::io::{Read, Seek, SeekFrom, Write};

pub const MAGIC: u32 = 0xed26_ff3a;
const RAW: u16 = 0xcac1;
const FILL: u16 = 0xcac2;
const DONT_CARE: u16 = 0xcac3;
const CRC32: u16 = 0xcac4;

/// Biggest raw image we make.
pub const MAX_RAW: u64 = 1 << 40;

/// Whether `head` (the first 4 bytes or more) starts a sparse image.
pub fn is_sparse(head: &[u8]) -> bool {
    head.get(..4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])) == Some(MAGIC)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub block_size: u32,
    pub blocks: u32,
    pub chunks: u32,
    header_size: u16,
    chunk_header_size: u16,
}

impl Header {
    /// Size of the raw image.
    pub fn raw_size(&self) -> u64 {
        self.block_size as u64 * self.blocks as u64
    }
}

fn read_n<const N: usize>(r: &mut impl Read) -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    r.read_exact(&mut b).map_err(|e| format!("sparse image: {e}"))?;
    Ok(b)
}

fn skip(r: &mut impl Read, n: u64) -> Result<(), String> {
    let got = std::io::copy(&mut r.take(n), &mut std::io::sink()).map_err(|e| format!("sparse image: {e}"))?;
    if got != n {
        return Err("sparse image: cut short".into());
    }
    Ok(())
}

pub fn read_header(r: &mut impl Read) -> Result<Header, String> {
    let b: [u8; 28] = read_n(r)?;
    let u16_at = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
    let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    if u32_at(0) != MAGIC {
        return Err("not an Android sparse image".into());
    }
    if u16_at(4) != 1 {
        return Err(format!("sparse image: major version {}", u16_at(4)));
    }
    let h = Header { header_size: u16_at(8), chunk_header_size: u16_at(10), block_size: u32_at(12), blocks: u32_at(16), chunks: u32_at(20) };
    if h.header_size < 28 || h.chunk_header_size < 12 {
        return Err("sparse image: header sizes too small".into());
    }
    if h.block_size == 0 || !h.block_size.is_multiple_of(4) || h.block_size > (64 << 20) {
        return Err(format!("sparse image: block size {}", h.block_size));
    }
    if h.raw_size() > MAX_RAW {
        return Err("sparse image: raw size over 1 TiB".into());
    }
    skip(r, (h.header_size - 28) as u64)?;
    Ok(h)
}

/// Write `data` at `at`, skipping 4 KiB pieces that are all zero (runs
/// of the others go in one write).
fn write_nonzero<W: Write + Seek>(dst: &mut W, at: u64, data: &[u8]) -> Result<(), String> {
    const PIECE: usize = 4096;
    let mut run: Option<usize> = None;
    let flush =|dst: &mut W, from: usize, to: usize| -> Result<(), String> {
        dst.seek(SeekFrom::Start(at + from as u64)).map_err(|e| e.to_string())?;
        dst.write_all(&data[from..to]).map_err(|e| e.to_string())
    };
    let mut off = 0usize;
    while off < data.len() {
        let end = (off + PIECE).min(data.len());
        let zero = data[off..end].iter().all(|&b| b == 0);
        match (zero, run) {
            (false, None) => run = Some(off),
            (true, Some(from)) => {
                flush(dst, from, off)?;
                run = None;
            }
            _ => {}
        }
        off = end;
    }
    if let Some(from) = run {
        flush(dst, from, data.len())?;
    }
    Ok(())
}

/// Expand a sparse image from `src` (positioned at its start) into `dst`
/// at offset `at`. `dst` must read as zeros where nothing is written.
/// Returns the raw size.
pub fn expand<R: Read, W: Write + Seek>(src: &mut R, dst: &mut W, at: u64) -> Result<u64, String> {
    let h = read_header(src)?;
    let bs = h.block_size as u64;
    let mut block: u64 = 0;
    let mut buf = vec![0u8; 1 << 20];
    for _ in 0..h.chunks {
        let c: [u8; 12] = read_n(src)?;
        skip(src, (h.chunk_header_size - 12) as u64)?;
        let kind = u16::from_le_bytes([c[0], c[1]]);
        let n = u32::from_le_bytes([c[4], c[5], c[6], c[7]]) as u64;
        let total = u32::from_le_bytes([c[8], c[9], c[10], c[11]]) as u64;
        let body = total.checked_sub(h.chunk_header_size as u64).ok_or("sparse image: chunk size too small")?;
        if block + n > h.blocks as u64 {
            return Err("sparse image: chunks run past the image size".into());
        }
        let pos = at + block * bs;
        match kind {
            RAW => {
                if body != n * bs {
                    return Err("sparse image: raw chunk size mismatch".into());
                }
                let mut left = body;
                let mut p = pos;
                while left > 0 {
                    let k = left.min(buf.len() as u64) as usize;
                    src.read_exact(&mut buf[..k]).map_err(|e| format!("sparse image: {e}"))?;
                    write_nonzero(dst, p, &buf[..k])?;
                    p += k as u64;
                    left -= k as u64;
                }
            }
            FILL => {
                if body != 4 {
                    return Err("sparse image: fill chunk size mismatch".into());
                }
                let v: [u8; 4] = read_n(src)?;
                if v != [0; 4] {
                    let len = (n * bs).min(buf.len() as u64) as usize;
                    let pattern: Vec<u8> = v.iter().copied().cycle().take(len).collect();
                    let mut left = n * bs;
                    let mut p = pos;
                    while left > 0 {
                        let k = left.min(pattern.len() as u64) as usize;
                        dst.seek(SeekFrom::Start(p)).map_err(|e| e.to_string())?;
                        dst.write_all(&pattern[..k]).map_err(|e| e.to_string())?;
                        p += k as u64;
                        left -= k as u64;
                    }
                }
            }
            DONT_CARE => {
                if body != 0 {
                    return Err("sparse image: don't-care chunk with data".into());
                }
            }
            CRC32 => {
                if body != 4 || n != 0 {
                    return Err("sparse image: bad CRC chunk".into());
                }
                skip(src, 4)?;
            }
            k => return Err(format!("sparse image: unknown chunk type {k:#x}")),
        }
        block += n;
    }
    Ok(h.raw_size())
}

/// Size of an image file once raw (sparse or not).
pub fn raw_size(p: &std::path::Path) -> Result<u64, String> {
    let mut f = std::fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let mut head = [0u8; 4];
    let n = f.read(&mut head).map_err(|e| format!("{}: {e}", p.display()))?;
    if is_sparse(&head[..n]) {
        f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        Ok(read_header(&mut f).map_err(|e| format!("{}: {e}", p.display()))?.raw_size())
    } else {
        f.metadata().map(|m| m.len()).map_err(|e| format!("{}: {e}", p.display()))
    }
}

/// Copy an image file (sparse or raw) into `dst` at `at`, sparsely.
/// Returns its raw size.
pub fn copy_image<W: Write + Seek>(p: &std::path::Path, dst: &mut W, at: u64) -> Result<u64, String> {
    let ctx = |e: String| format!("{}: {e}", p.display());
    let mut f = std::io::BufReader::with_capacity(1 << 20, std::fs::File::open(p).map_err(|e| ctx(e.to_string()))?);
    let mut head = [0u8; 4];
    let n = f.read(&mut head).map_err(|e| ctx(e.to_string()))?;
    f.seek(SeekFrom::Start(0)).map_err(|e| ctx(e.to_string()))?;
    if is_sparse(&head[..n]) {
        return expand(&mut f, dst, at).map_err(ctx);
    }
    let mut buf = vec![0u8; 1 << 20];
    let mut p_at = at;
    loop {
        let mut k = 0;
        while k < buf.len() {
            let r = f.read(&mut buf[k..]).map_err(|e| ctx(e.to_string()))?;
            if r == 0 {
                break;
            }
            k += r;
        }
        if k == 0 {
            break;
        }
        write_nonzero(dst, p_at, &buf[..k]).map_err(ctx)?;
        p_at += k as u64;
    }
    Ok(p_at - at)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Cursor;

    pub(crate) fn chunk(kind: u16, blocks: u32, body: &[u8]) -> Vec<u8> {
        let mut c = Vec::new();
        c.extend_from_slice(&kind.to_le_bytes());
        c.extend_from_slice(&[0, 0]);
        c.extend_from_slice(&blocks.to_le_bytes());
        c.extend_from_slice(&(12 + body.len() as u32).to_le_bytes());
        c.extend_from_slice(body);
        c
    }

    pub(crate) fn image(bs: u32, blocks: u32, chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&MAGIC.to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&28u16.to_le_bytes());
        b.extend_from_slice(&12u16.to_le_bytes());
        b.extend_from_slice(&bs.to_le_bytes());
        b.extend_from_slice(&blocks.to_le_bytes());
        b.extend_from_slice(&(chunks.len() as u32).to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        for c in chunks {
            b.extend_from_slice(c);
        }
        b
    }

    #[test]
    fn expands() {
        let raw: Vec<u8> = (0..8u8).cycle().take(8).collect();
        let img = image(
            4,
            7,
            &[chunk(RAW, 2, &raw), chunk(DONT_CARE, 2, &[]), chunk(FILL, 1, &[0xaa, 0xbb, 0xcc, 0xdd]), chunk(CRC32, 0, &[1, 2, 3, 4]), chunk(FILL, 2, &[0; 4])],
        );
        let mut out = Cursor::new(vec![0u8; 3 + 28]);
        assert_eq!(expand(&mut Cursor::new(&img), &mut out, 3).unwrap(), 28);
        let o = out.into_inner();
        assert_eq!(&o[3..11], &raw[..]);
        assert_eq!(&o[11..19], &[0; 8]);
        assert_eq!(&o[19..23], &[0xaa, 0xbb, 0xcc, 0xdd]);
        assert_eq!(&o[23..31], &[0; 8]);
    }

    #[test]
    fn bad_images_are_refused() {
        let run = |img: Vec<u8>| expand(&mut Cursor::new(img), &mut Cursor::new(Vec::new()), 0);
        assert!(run(image(4, 1, &[chunk(RAW, 2, &[0; 8])])).is_err(), "past the end");
        assert!(run(image(4, 2, &[chunk(RAW, 2, &[0; 4])])).is_err(), "size mismatch");
        assert!(run(image(4, 2, &[chunk(0x1234, 1, &[])])).is_err(), "unknown type");
        assert!(run(image(3, 2, &[])).is_err(), "block size");
        assert!(run(image(4, 2, &[chunk(FILL, 1, &[1, 2])])).is_err(), "short fill");
        let mut cut = image(4, 2, &[chunk(RAW, 2, &[7; 8])]);
        cut.truncate(cut.len() - 3);
        assert!(run(cut).is_err(), "cut short");
        assert!(run(b"not sparse at all, no no no no".to_vec()).is_err());
    }

    /// Takes writes anywhere, keeps nothing.
    struct Discard;
    impl Write for Discard {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl Seek for Discard {
        fn seek(&mut self, _: SeekFrom) -> std::io::Result<u64> {
            Ok(0)
        }
    }

    #[test]
    fn junk_never_panics() {
        let base = image(4, 9, &[chunk(RAW, 2, &[9; 8]), chunk(FILL, 3, &[1, 0, 0, 0]), chunk(DONT_CARE, 4, &[])]);
        let mut x = 0x2545_f491u32;
        for _ in 0..3000 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            let mut v = base.clone();
            let at = 4 + (x as usize) % (v.len() - 4);
            v[at] = (x >> 8) as u8;
            let _ = expand(&mut Cursor::new(&v), &mut Discard, 0);
        }
    }
}
