//! Just enough TLS to proxy and to tell what happened: the server name
//! from a ClientHello, and a record-layer watcher for each direction.
//! Guest bytes are hostile: every length checked, every buffer capped.

/// A TLS record's header.
const HDR: usize = 5;
/// Largest record body we accept (2^14 plus the most expansion allowed).
const RECORD_MAX: usize = (1 << 14) + 2048;

pub const CT_CCS: u8 = 20;
pub const CT_ALERT: u8 = 21;
pub const CT_HANDSHAKE: u8 = 22;
pub const CT_APP: u8 = 23;

/// What the first bytes of a connection are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hello {
    /// Not enough yet.
    More,
    /// Not a TLS handshake.
    NotTls,
    /// A ClientHello; its server name if it has one.
    Tls(Option<String>),
}

fn u16_at(b: &[u8], o: usize) -> Option<usize> {
    Some(u16::from_be_bytes([*b.get(o)?, *b.get(o + 1)?]) as usize)
}

fn u24_at(b: &[u8], o: usize) -> Option<usize> {
    Some(((*b.get(o)? as usize) << 16) | ((*b.get(o + 1)? as usize) << 8) | *b.get(o + 2)? as usize)
}

/// A host name as DNS would have it (lower case), or None.
pub fn host_name(b: &[u8]) -> Option<String> {
    let ok = !b.is_empty()
        && b.len() <= 253
        && b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
        && b[0] != b'.'
        && b[0] != b'-';
    ok.then(|| String::from_utf8_lossy(b).to_ascii_lowercase())
}

/// The handshake bytes of the leading handshake records in `b`, up to
/// `want` of them (a ClientHello may span records). Second value: all
/// records seen were complete and handshake.
fn handshake_bytes(b: &[u8], want: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut o = 0;
    while out.len() < want {
        let Some(h) = b.get(o..o + HDR) else { return (out, true) };
        let len = u16_at(h, 3).unwrap_or(0);
        if h[0] != CT_HANDSHAKE || h[1] != 3 || len == 0 || len > RECORD_MAX {
            return (out, false);
        }
        let body = &b[o + HDR..b.len().min(o + HDR + len)];
        out.extend_from_slice(&body[..body.len().min(want - out.len())]);
        if body.len() < len {
            return (out, true);
        }
        o += HDR + len;
    }
    (out, true)
}

/// Read a ClientHello from the first bytes a client sent.
pub fn client_hello(b: &[u8]) -> Hello {
    if b.is_empty() {
        return Hello::More;
    }
    if b[0] != CT_HANDSHAKE || b.get(1).is_some_and(|v| *v != 3) {
        return Hello::NotTls;
    }
    if b.len() < HDR + 4 {
        return Hello::More;
    }
    let len = u16_at(b, 3).unwrap_or(0);
    if len == 0 || len > RECORD_MAX || b[HDR] != 1 {
        return Hello::NotTls;
    }
    let Some(hs_len) = u24_at(b, HDR + 1) else { return Hello::More };
    if hs_len > 1 << 16 {
        return Hello::NotTls;
    }
    let (hs, clean) = handshake_bytes(b, 4 + hs_len);
    if !clean {
        return Hello::NotTls;
    }
    if hs.len() < 4 + hs_len {
        return Hello::More;
    }
    Hello::Tls(sni(&hs[4..]))
}

/// The server_name extension of a ClientHello body.
fn sni(ch: &[u8]) -> Option<String> {
    // version, random, session id, cipher suites, compression.
    let mut o = 2 + 32;
    o += 1 + *ch.get(o)? as usize;
    o += 2 + u16_at(ch, o)?;
    o += 1 + *ch.get(o)? as usize;
    let ext_len = u16_at(ch, o)?;
    o += 2;
    let end = (o + ext_len).min(ch.len());
    while o + 4 <= end {
        let (ty, len) = (u16_at(ch, o)?, u16_at(ch, o + 2)?);
        o += 4;
        let data = ch.get(o..o + len)?;
        if ty == 0 {
            // server_name_list: (type, name) pairs; host_name is type 0.
            let list = data.get(2..2 + u16_at(data, 0)?)?;
            let mut p = 0;
            while p + 3 <= list.len() {
                let n = u16_at(list, p + 1)?;
                let name = list.get(p + 3..p + 3 + n)?;
                if list[p] == 0 {
                    return host_name(name);
                }
                p += 3 + n;
            }
            return None;
        }
        o += len;
    }
    None
}

/// Whether a ServerHello body chose TLS 1.3 (supported_versions = 0x0304).
/// None: not a ServerHello, or cut short.
pub fn server_hello_13(sh: &[u8]) -> Option<bool> {
    if *sh.first()? != 2 {
        return None;
    }
    let b = sh.get(4..)?;
    let mut o = 2 + 32;
    o += 1 + *b.get(o)? as usize;
    o += 2 + 1;
    let Some(ext_len) = u16_at(b, o) else { return Some(false) };
    o += 2;
    let ext_end = o + ext_len;
    let end = ext_end.min(b.len());
    while o + 4 <= end {
        let (ty, len) = (u16_at(b, o)?, u16_at(b, o + 2)?);
        o += 4;
        if ty == 43 {
            return Some(u16_at(b, o)? == 0x0304);
        }
        o += len;
    }
    // Extensions past what we kept may hold it: only a whole list says no.
    (ext_end <= b.len()).then_some(false)
}

/// Bytes of the first handshake record we keep, for the ServerHello.
const KEEP: usize = 2048;

/// Watches one direction's TLS records: counts by type, the first
/// plaintext alert, the first handshake record's start.
#[derive(Debug, Clone, Default)]
pub struct Records {
    hdr: [u8; HDR],
    hdr_len: usize,
    /// Body bytes left of the current record.
    left: usize,
    ty: u8,
    /// The current record's body, while we keep it (alerts, the first
    /// handshake record).
    keep: Vec<u8>,
    keeping: bool,
    /// Not TLS records (any more): stop looking.
    pub broken: bool,
    pub handshake: u32,
    pub ccs: u32,
    pub app: u32,
    /// Length of the first application data record.
    pub first_app_len: usize,
    /// The first alert in the clear: (level, description).
    pub alert: Option<(u8, u8)>,
    /// From the ServerHello (the server's direction only).
    pub tls13: Option<bool>,
    first_hs_done: bool,
}

impl Records {
    pub fn feed(&mut self, mut b: &[u8]) {
        while !b.is_empty() && !self.broken {
            if self.left == 0 && self.hdr_len < HDR {
                let n = (HDR - self.hdr_len).min(b.len());
                self.hdr[self.hdr_len..self.hdr_len + n].copy_from_slice(&b[..n]);
                self.hdr_len += n;
                b = &b[n..];
                if self.hdr_len < HDR {
                    return;
                }
                let len = u16::from_be_bytes([self.hdr[3], self.hdr[4]]) as usize;
                self.ty = self.hdr[0];
                if !(CT_CCS..=24).contains(&self.ty) || self.hdr[1] != 3 || len > RECORD_MAX {
                    self.broken = true;
                    return;
                }
                match self.ty {
                    CT_CCS => self.ccs += 1,
                    CT_HANDSHAKE => self.handshake += 1,
                    CT_APP => {
                        self.app += 1;
                        if self.app == 1 {
                            self.first_app_len = len;
                        }
                    }
                    _ => {}
                }
                self.keeping = (self.ty == CT_ALERT && self.alert.is_none() && self.app == 0)
                    || (self.ty == CT_HANDSHAKE && !self.first_hs_done);
                self.keep.clear();
                self.left = len;
                if len == 0 {
                    self.end_record();
                }
                continue;
            }
            let n = self.left.min(b.len());
            if self.keeping {
                let room = KEEP.saturating_sub(self.keep.len());
                self.keep.extend_from_slice(&b[..n.min(room)]);
            }
            self.left -= n;
            b = &b[n..];
            if self.left == 0 {
                self.end_record();
            }
        }
    }

    fn end_record(&mut self) {
        if self.keeping {
            match self.ty {
                CT_ALERT if self.keep.len() >= 2 => self.alert = Some((self.keep[0], self.keep[1])),
                CT_HANDSHAKE => {
                    self.first_hs_done = true;
                    if self.keep.first() == Some(&2) {
                        self.tls13 = server_hello_13(&self.keep);
                    }
                }
                _ => {}
            }
        }
        self.keeping = false;
        self.keep.clear();
        self.hdr_len = 0;
        self.left = 0;
    }
}

/// TLS alert names, for the log.
pub fn alert_name(code: u8) -> &'static str {
    match code {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        40 => "handshake_failure",
        42 => "bad_certificate",
        43 => "unsupported_certificate",
        44 => "certificate_revoked",
        45 => "certificate_expired",
        46 => "certificate_unknown",
        47 => "illegal_parameter",
        48 => "unknown_ca",
        49 => "access_denied",
        50 => "decode_error",
        51 => "decrypt_error",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        86 => "inappropriate_fallback",
        90 => "user_canceled",
        109 => "missing_extension",
        110 => "unsupported_extension",
        112 => "unrecognized_name",
        116 => "certificate_required",
        120 => "no_application_protocol",
        _ => "alert",
    }
}

/// Alerts that say "your certificate isn't trusted".
pub fn cert_alert(code: u8) -> bool {
    matches!(code, 42..=46 | 48)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A ClientHello record with these extensions.
    pub fn hello_with(exts: &[u8]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[7; 32]);
        body.push(0); // session id
        body.extend_from_slice(&[0, 2, 0x13, 0x01]); // one suite
        body.extend_from_slice(&[1, 0]); // null compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(exts);
        let mut hs = vec![1];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        let mut r = vec![CT_HANDSHAKE, 3, 1];
        r.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        r.extend_from_slice(&hs);
        r
    }

    pub fn sni_ext(name: &[u8]) -> Vec<u8> {
        let mut e = vec![0, 0];
        let list_len = 3 + name.len();
        e.extend_from_slice(&((list_len + 2) as u16).to_be_bytes());
        e.extend_from_slice(&(list_len as u16).to_be_bytes());
        e.push(0);
        e.extend_from_slice(&(name.len() as u16).to_be_bytes());
        e.extend_from_slice(name);
        e
    }

    pub fn hello(name: &str) -> Vec<u8> {
        let mut exts = vec![0, 10, 0, 4, 0, 2, 0, 29]; // supported_groups first
        exts.extend_from_slice(&sni_ext(name.as_bytes()));
        hello_with(&exts)
    }

    #[test]
    fn sni_from_whole_and_cut_hellos() {
        let h = hello("Api.Example.COM");
        assert_eq!(client_hello(&h), Hello::Tls(Some("api.example.com".into())));
        for cut in 0..h.len() {
            assert_eq!(client_hello(&h[..cut]), Hello::More, "cut at {cut}");
        }
        assert_eq!(client_hello(&hello_with(&[])), Hello::Tls(None));
        assert_eq!(client_hello(b"GET / HTTP/1.1\r\n"), Hello::NotTls);
        assert_eq!(client_hello(&[0x16, 2]), Hello::NotTls);
        // A name that would break a CONNECT line: no name.
        assert_eq!(client_hello(&hello("a\r\nb")), Hello::Tls(None));
    }

    #[test]
    fn sni_from_a_hello_split_over_records() {
        let h = hello("split.example");
        let hs = &h[HDR..];
        let (a, b) = hs.split_at(20);
        let mut two = Vec::new();
        for part in [a, b] {
            two.extend_from_slice(&[CT_HANDSHAKE, 3, 3]);
            two.extend_from_slice(&(part.len() as u16).to_be_bytes());
            two.extend_from_slice(part);
        }
        assert_eq!(client_hello(&two[..30]), Hello::More);
        assert_eq!(client_hello(&two), Hello::Tls(Some("split.example".into())));
        // The second record not handshake: not a hello we can read.
        let mut bad = two.clone();
        bad[HDR + 20] = CT_APP;
        assert_eq!(client_hello(&bad), Hello::NotTls);
    }

    #[test]
    fn garbage_hellos_never_panic() {
        let base = hello("x.example");
        let mut x: u32 = 99;
        for i in 0..20000 {
            let mut h = base.clone();
            for _ in 0..1 + i % 4 {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                let at = HDR + (x as usize) % (h.len() - HDR);
                h[at] = (x >> 8) as u8;
            }
            let _ = client_hello(&h);
            let _ = client_hello(&h[..(x as usize) % h.len()]);
            let mut r = Records::default();
            r.feed(&h);
            let _ = server_hello_13(&h[HDR..]);
        }
    }

    #[test]
    fn records_counted_across_any_split() {
        let mut stream = hello("a.example");
        stream.extend_from_slice(&[CT_ALERT, 3, 3, 0, 2, 2, 48]);
        stream.extend_from_slice(&[CT_APP, 3, 3, 0, 3, 1, 2, 3]);
        for split in 1..stream.len() {
            let mut r = Records::default();
            r.feed(&stream[..split]);
            r.feed(&stream[split..]);
            assert_eq!((r.handshake, r.app, r.alert, r.first_app_len, r.broken), (1, 1, Some((2, 48)), 3, false), "split {split}");
        }
        let mut r = Records::default();
        r.feed(b"HTTP/1.1 200 OK\r\n");
        assert!(r.broken);
    }

    #[test]
    fn server_hello_version() {
        let sh = |exts: &[u8]| {
            let mut b = vec![2, 0, 0, 0, 3, 3];
            b.extend_from_slice(&[1; 32]);
            b.push(0);
            b.extend_from_slice(&[0x13, 1, 0]);
            b.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            b.extend_from_slice(exts);
            b
        };
        assert_eq!(server_hello_13(&sh(&[0, 43, 0, 2, 3, 4])), Some(true));
        assert_eq!(server_hello_13(&sh(&[0, 11, 0, 2, 1, 0])), Some(false));
        assert_eq!(server_hello_13(&[1, 2, 3]), None);
    }
}
