//! The kernel from boot.img as a raw arm64 `Image` (what vroom's loader
//! and QEMU's `-kernel` take): stored raw, gzip or LZ4 (legacy frame).

/// Biggest kernel we decompress.
pub const MAX_KERNEL: usize = 256 << 20;

/// arm64 Image header: "ARM\x64" at offset 56.
pub fn is_arm64_image(b: &[u8]) -> bool {
    b.get(56..60) == Some(b"ARM\x64")
}

pub fn raw_image(k: &[u8]) -> Result<Vec<u8>, String> {
    if is_arm64_image(k) {
        return Ok(k.to_vec());
    }
    let out = if k.starts_with(&[0x1f, 0x8b]) {
        use std::io::Read;
        let mut out = Vec::new();
        flate2::read::MultiGzDecoder::new(k)
            .take(MAX_KERNEL as u64 + 1)
            .read_to_end(&mut out)
            .map_err(|e| format!("kernel: gzip: {e}"))?;
        if out.len() > MAX_KERNEL {
            return Err("kernel: too large once decompressed".into());
        }
        out
    } else if k.starts_with(&super::lz4::LEGACY_MAGIC) {
        super::lz4::decode_legacy(k, MAX_KERNEL)?
    } else {
        return Err("kernel: not an arm64 Image, gzip or LZ4".into());
    };
    if !is_arm64_image(&out) {
        return Err("kernel: decompressed, but not an arm64 Image".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image() -> Vec<u8> {
        let mut k = vec![0u8; 200];
        k[56..60].copy_from_slice(b"ARM\x64");
        k
    }

    #[test]
    fn raw_gzip_lz4() {
        use std::io::Write;
        let k = image();
        assert_eq!(raw_image(&k).unwrap(), k);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&k).unwrap();
        assert_eq!(raw_image(&gz.finish().unwrap()).unwrap(), k);
        assert_eq!(raw_image(&crate::android::lz4::tests::legacy(&k)).unwrap(), k);
        assert!(raw_image(&crate::android::lz4::tests::legacy(b"not a kernel")).is_err());
        assert!(raw_image(b"MZ junk").is_err());
        assert!(raw_image(&[0x1f, 0x8b, 1, 2, 3]).is_err());
    }
}
