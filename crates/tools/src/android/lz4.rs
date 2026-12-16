//! LZ4 decoding: the block format, and the legacy frame (`lz4 -l`) that
//! Android ramdisks and some kernels use. Input is untrusted: every
//! length is checked, output is capped.

/// First four bytes of a legacy frame (little endian 0x184C2102).
pub const LEGACY_MAGIC: [u8; 4] = [0x02, 0x21, 0x4c, 0x18];

/// One legacy chunk never decodes to more than this.
const LEGACY_CHUNK: usize = 8 << 20;

/// Decode one LZ4 block, appending to `out`. Matches only reach back into
/// what this block produced. Fails past `max` bytes of output in all.
pub fn decode_block(src: &[u8], out: &mut Vec<u8>, max: usize) -> Result<(), String> {
    let start = out.len();
    let mut i = 0usize;
    let byte = |i: &mut usize| -> Result<u8, String> {
        let b = *src.get(*i).ok_or("lz4: block ends early")?;
        *i += 1;
        Ok(b)
    };
    let length = |i: &mut usize, mut n: usize| -> Result<usize, String> {
        if n == 15 {
            loop {
                let c = byte(i)?;
                n = n.checked_add(c as usize).ok_or("lz4: length overflows")?;
                if c != 255 {
                    break;
                }
            }
        }
        Ok(n)
    };
    while i < src.len() {
        let token = byte(&mut i)?;
        let lit = length(&mut i, (token >> 4) as usize)?;
        let end = i.checked_add(lit).filter(|&e| e <= src.len()).ok_or("lz4: literals run past the block")?;
        if out.len() + lit > max {
            return Err("lz4: output too large".into());
        }
        out.extend_from_slice(&src[i..end]);
        i = end;
        if i == src.len() {
            break;
        }
        let lo = byte(&mut i)? as usize;
        let off = lo | (byte(&mut i)? as usize) << 8;
        let len = length(&mut i, (token & 15) as usize)?.checked_add(4).ok_or("lz4: length overflows")?;
        if off == 0 || off > out.len() - start {
            return Err("lz4: match offset out of range".into());
        }
        if out.len() + len > max {
            return Err("lz4: output too large".into());
        }
        let from = out.len() - off;
        if off >= len {
            out.extend_from_within(from..from + len);
        } else {
            for k in 0..len {
                let b = out[from + k];
                out.push(b);
            }
        }
    }
    Ok(())
}

/// Decode a legacy frame (or several back to back, as Android's
/// concatenated ramdisks are). Stops at the end, or at a zero chunk size
/// (padding). Fails past `max` bytes of output.
pub fn decode_legacy(src: &[u8], max: usize) -> Result<Vec<u8>, String> {
    if !src.starts_with(&LEGACY_MAGIC) {
        return Err("lz4: not a legacy frame".into());
    }
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 4 <= src.len() {
        let w = [src[i], src[i + 1], src[i + 2], src[i + 3]];
        i += 4;
        if w == LEGACY_MAGIC {
            continue;
        }
        let n = u32::from_le_bytes(w) as usize;
        if n == 0 {
            break;
        }
        let end = i.checked_add(n).filter(|&e| e <= src.len()).ok_or("lz4: chunk runs past the end")?;
        // Each chunk is its own block: matches can't reach the previous one.
        let cap = max.min(out.len().saturating_add(LEGACY_CHUNK));
        decode_block(&src[i..end], &mut out, cap)?;
        i = end;
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A valid block: literals only (token, length bytes, data).
    pub(crate) fn literal_block(data: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        if data.len() < 15 {
            b.push((data.len() as u8) << 4);
        } else {
            b.push(0xf0);
            let mut n = data.len() - 15;
            while n >= 255 {
                b.push(255);
                n -= 255;
            }
            b.push(n as u8);
        }
        b.extend_from_slice(data);
        b
    }

    pub(crate) fn legacy(data: &[u8]) -> Vec<u8> {
        let blk = literal_block(data);
        let mut f = LEGACY_MAGIC.to_vec();
        f.extend_from_slice(&(blk.len() as u32).to_le_bytes());
        f.extend_from_slice(&blk);
        f
    }

    #[test]
    fn literals_and_matches() {
        // "abc" then a match of 9 at offset 3 (overlapping), then "z".
        let blk = [0x35, b'a', b'b', b'c', 3, 0, 0x10, b'z'];
        let mut out = Vec::new();
        decode_block(&blk, &mut out, 100).unwrap();
        assert_eq!(out, b"abcabcabcabcz");
    }

    #[test]
    fn long_lengths() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
        let mut out = Vec::new();
        decode_block(&literal_block(&data), &mut out, 2000).unwrap();
        assert_eq!(out, data);
        assert_eq!(decode_legacy(&legacy(&data), 2000).unwrap(), data);
    }

    #[test]
    fn concatenated_frames() {
        let mut f = legacy(b"hello ");
        f.extend_from_slice(&legacy(b"world"));
        f.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        assert_eq!(decode_legacy(&f, 100).unwrap(), b"hello world");
    }

    #[test]
    fn bad_input_is_refused() {
        let mut out = Vec::new();
        assert!(decode_block(&[0x10, b'a', 5, 0], &mut out, 100).is_err(), "offset past the start");
        out.clear();
        assert!(decode_block(&[0x10, b'a', 0, 0], &mut out, 100).is_err(), "zero offset");
        out.clear();
        assert!(decode_block(&[0x50, b'a'], &mut out, 100).is_err(), "short literals");
        out.clear();
        assert!(decode_block(&[0x1f, b'a', 1, 0, 255, 255, 10], &mut out, 100).is_err(), "over the cap");
        out.clear();
        assert!(decode_block(&[0xf0], &mut out, 100).is_err(), "length bytes missing");
        assert!(decode_legacy(b"nope", 10).is_err());
        let mut f = legacy(b"abc");
        f.truncate(f.len() - 1);
        assert!(decode_legacy(&f, 10).is_err(), "truncated chunk");
        assert!(decode_legacy(&legacy(b"abcdef"), 3).is_err(), "over the cap");
    }

    #[test]
    fn junk_never_panics() {
        let mut x = 0x1234_5678u32;
        for n in 0..2000 {
            let mut b = LEGACY_MAGIC.to_vec();
            for _ in 0..(n % 64) {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                b.push(x as u8);
            }
            let _ = decode_legacy(&b, 1 << 16);
            let mut out = Vec::new();
            let _ = decode_block(&b[4..], &mut out, 1 << 16);
        }
    }
}
