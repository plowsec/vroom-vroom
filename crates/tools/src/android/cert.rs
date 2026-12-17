//! X.509 certificates for Android's CA store: PEM or DER in, the
//! store's file name out.
//!
//! Android names a CA file `<subject_hash_old>.<n>`: OpenSSL's
//! `X509_NAME_hash_old`, the MD5 of the subject Name's DER encoding,
//! first 4 bytes read little endian, as 8 hex digits (`openssl x509
//! -subject_hash_old`).

use sha2::Digest;

/// Biggest certificate taken.
pub const CERT_MAX: usize = 64 << 10;

/// A certificate, parsed as far as the store needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cert {
    /// The whole certificate, DER.
    pub der: Vec<u8>,
    /// The subject Name, DER (its TLV).
    pub subject: Vec<u8>,
    /// `CN=..., O=...` for people.
    pub subject_text: String,
}

impl Cert {
    /// PEM (the first CERTIFICATE block) or DER.
    pub fn parse(b: &[u8]) -> Result<Cert, String> {
        if b.len() > CERT_MAX {
            return Err(format!("not a certificate: more than {CERT_MAX} bytes"));
        }
        let der = if b.first() == Some(&0x30) { b.to_vec() } else { pem(b)? };
        let subject = subject(&der).ok_or("not an X.509 certificate (PEM or DER)")?;
        let subject_text = name_text(&subject);
        Ok(Cert { der, subject, subject_text })
    }

    /// `X509_NAME_hash_old` of the subject.
    pub fn subject_hash_old(&self) -> u32 {
        let d = md5(&self.subject);
        u32::from_le_bytes([d[0], d[1], d[2], d[3]])
    }

    /// The store's file name for slot `n` (`n` > 0: another CA with the
    /// same hash has `.0`).
    pub fn file_name(&self, n: u32) -> String {
        format!("{:08x}.{n}", self.subject_hash_old())
    }

    pub fn sha256(&self) -> [u8; 32] {
        sha2::Sha256::digest(&self.der).into()
    }

    /// PEM text, what goes in the store.
    pub fn pem(&self) -> String {
        let b64 = base64(&self.der);
        let mut s = String::from("-----BEGIN CERTIFICATE-----\n");
        for line in b64.as_bytes().chunks(64) {
            s.push_str(&String::from_utf8_lossy(line));
            s.push('\n');
        }
        s.push_str("-----END CERTIFICATE-----\n");
        s
    }
}

fn pem(b: &[u8]) -> Result<Vec<u8>, String> {
    let t = std::str::from_utf8(b).map_err(|_| "not a certificate: neither DER nor PEM text")?;
    let begin = "-----BEGIN CERTIFICATE-----";
    let start = t.find(begin).ok_or("no -----BEGIN CERTIFICATE----- in the PEM")? + begin.len();
    let end = t[start..].find("-----END CERTIFICATE-----").ok_or("no -----END CERTIFICATE----- in the PEM")? + start;
    unbase64(&t[start..end]).ok_or_else(|| "bad base64 in the PEM".to_string())
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(b: &[u8]) -> String {
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                s.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

fn unbase64(t: &str) -> Option<Vec<u8>> {
    let mut v = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    let mut pad = false;
    for c in t.bytes().filter(|c| !c.is_ascii_whitespace()) {
        if c == b'=' {
            pad = true;
            continue;
        }
        if pad {
            return None;
        }
        let x = B64.iter().position(|&b| b == c)? as u32;
        acc = acc << 6 | x;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            v.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(v)
}

/// One DER TLV at the front of `b`: (tag, header length, content length).
fn tlv(b: &[u8]) -> Option<(u8, usize, usize)> {
    let tag = *b.first()?;
    if tag & 0x1f == 0x1f {
        return None; // multi-byte tags: not in certificates' outer structure
    }
    let l0 = *b.get(1)? as usize;
    let (hl, len) = if l0 < 0x80 {
        (2, l0)
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = len << 8 | *b.get(2 + i)? as usize;
        }
        (2 + n, len)
    };
    (b.len() >= hl.checked_add(len)?).then_some((tag, hl, len))
}

/// The content of the SEQUENCE at the front of `b`.
fn seq(b: &[u8]) -> Option<&[u8]> {
    let (tag, hl, len) = tlv(b)?;
    (tag == 0x30).then(|| &b[hl..hl + len])
}

/// The TLVs in `b`, in order.
fn items(mut b: &[u8]) -> Option<Vec<&[u8]>> {
    let mut v = Vec::new();
    while !b.is_empty() {
        let (_, hl, len) = tlv(b)?;
        v.push(&b[..hl + len]);
        b = &b[hl + len..];
    }
    Some(v)
}

/// The subject Name's TLV: tbsCertificate's 6th field (5th without the
/// optional [0] version).
fn subject(der: &[u8]) -> Option<Vec<u8>> {
    let (_, hl, len) = tlv(der)?;
    if der.len() != hl + len {
        return None; // trailing junk
    }
    let tbs = seq(seq(der)?)?;
    let f = items(tbs)?;
    let at = if f.first()?.first() == Some(&0xa0) { 5 } else { 4 };
    let s = *f.get(at)?;
    (s.first() == Some(&0x30) && f.get(at + 1).is_some()).then(|| s.to_vec())
}

/// `CN=..., O=...` from a Name (the attributes people look for).
fn name_text(name: &[u8]) -> String {
    let mut parts = Vec::new();
    let Some(rdns) = seq(name).and_then(items) else { return String::new() };
    for rdn in rdns {
        let Some((_, hl, len)) = tlv(rdn) else { continue };
        for atv in items(&rdn[hl..hl + len]).unwrap_or_default() {
            let Some(f) = seq(atv).and_then(items) else { continue };
            let (Some(oid), Some(val)) = (f.first(), f.get(1)) else { continue };
            let key = match &oid[..] {
                [0x06, 0x03, 0x55, 0x04, 0x03] => "CN",
                [0x06, 0x03, 0x55, 0x04, 0x0a] => "O",
                [0x06, 0x03, 0x55, 0x04, 0x0b] => "OU",
                [0x06, 0x03, 0x55, 0x04, 0x06] => "C",
                _ => continue,
            };
            let Some((_, vh, vl)) = tlv(val) else { continue };
            let text: String = String::from_utf8_lossy(&val[vh..vh + vl]).chars().filter(|c| !c.is_control()).take(100).collect();
            parts.push(format!("{key}={text}"));
        }
    }
    parts.join(", ")
}

/// MD5 (RFC 1321): only for the store's file names.
pub fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6,
        10, 15, 21, 6, 10, 15, 21,
    ];
    let k: Vec<u32> = (0..64).map(|i| ((i as f64 + 1.0).sin().abs() * 4294967296.0) as u32).collect();
    let mut h: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64).wrapping_mul(8)).to_le_bytes());
    for block in msg.chunks(64) {
        let m: Vec<u32> = block.chunks(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
        let [mut a, mut b, mut c, mut d] = h;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(k[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 16];
    for (i, w) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn md5_vectors() {
        for (i, o) in [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            ("12345678901234567890123456789012345678901234567890123456789012345678901234567890", "57edf4a22be3c955ac49da2e2107b67a"),
        ] {
            assert_eq!(hex(&md5(i.as_bytes())), o, "{i:?}");
        }
    }

    #[test]
    fn base64_both_ways() {
        for s in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            assert_eq!(unbase64(&base64(s)).unwrap(), s);
        }
        assert_eq!(base64(b"foob"), "Zm9vYg==");
        assert!(unbase64("Zm9v!").is_none());
        assert!(unbase64("Zg==Zg").is_none());
    }

    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        if content.len() < 128 {
            v.push(content.len() as u8);
        } else {
            v.extend([0x82, (content.len() >> 8) as u8, content.len() as u8]);
        }
        v.extend_from_slice(content);
        v
    }

    /// Name: CN=vroom test CA, O=vroom (UTF8String, as `openssl req -subj` makes it).
    fn name() -> Vec<u8> {
        let atv = |oid: u8, v: &str| der(0x31, &der(0x30, &[der(0x06, &[0x55, 0x04, oid]), der(0x0c, v.as_bytes())].concat()));
        der(0x30, &[atv(3, "vroom test CA"), atv(10, "vroom")].concat())
    }

    /// A certificate's shape around `name` (with or without the v3 tag).
    fn cert(v3: bool) -> Vec<u8> {
        let alg = der(0x30, &der(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]));
        let mut tbs = Vec::new();
        if v3 {
            tbs.extend(der(0xa0, &der(0x02, &[2])));
        }
        tbs.extend(der(0x02, &[1, 2, 3]));
        tbs.extend(&alg);
        tbs.extend(name());
        tbs.extend(der(0x30, &[der(0x17, b"261217090000Z"), der(0x17, b"361215090000Z")].concat()));
        tbs.extend(name());
        tbs.extend(der(0x30, &[alg.clone(), der(0x03, &[0, 4, 1, 2])].concat()));
        der(0x30, &[der(0x30, &tbs), alg, der(0x03, &[0, 1, 2, 3])].concat())
    }

    #[test]
    fn subject_hash_matches_openssl() {
        for v3 in [false, true] {
            let c = Cert::parse(&cert(v3)).unwrap();
            assert_eq!(c.subject, name());
            assert_eq!(c.subject_text, "CN=vroom test CA, O=vroom");
            // `openssl x509 -subject_hash_old` on a CA made with
            // -subj "/CN=vroom test CA/O=vroom".
            assert_eq!(c.file_name(0), "f59809d9.0");
            assert_eq!(c.file_name(1), "f59809d9.1");
            // PEM in, the same out.
            assert_eq!(Cert::parse(c.pem().as_bytes()).unwrap(), c);
        }
    }

    #[test]
    fn junk_is_refused() {
        assert!(Cert::parse(b"hello").is_err());
        assert!(Cert::parse(&[0x30, 0x82, 0xff, 0xff, 0]).is_err());
        assert!(Cert::parse(&[0x30, 0x03, 0x30, 0x01, 0x00]).is_err());
        let c = cert(true);
        assert!(Cert::parse(&c[..c.len() - 1]).is_err(), "cut short");
        let mut long = c.clone();
        long.push(0);
        assert!(Cert::parse(&long).is_err(), "trailing junk");
        assert!(Cert::parse(&vec![0x30; CERT_MAX + 1]).is_err());
    }
}
