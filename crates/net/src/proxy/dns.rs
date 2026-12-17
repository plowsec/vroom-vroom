//! DNS answers the relay passes to the guest: which name an address came
//! from (for CONNECT when the guest sent no SNI or Host), and lookups
//! that failed. The upstream's bytes are parsed bounded, never trusted.

use std::net::Ipv4Addr;

/// One answer, as far as we care.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Answer {
    /// The name asked for (checked), if it reads as a host name.
    pub name: Option<String>,
    /// Response code: 0 fine, 2 SERVFAIL, 3 NXDOMAIN, 5 REFUSED...
    pub rcode: u8,
    /// Query type (1 = A, 28 = AAAA).
    pub qtype: u16,
    /// A records.
    pub addrs: Vec<Ipv4Addr>,
}

/// At most this many addresses per answer.
const ADDRS_MAX: usize = 32;

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(o)?, *b.get(o + 1)?]))
}

/// Past a (maybe compressed) name at `o`.
fn skip_name(b: &[u8], mut o: usize) -> Option<usize> {
    for _ in 0..128 {
        let l = *b.get(o)? as usize;
        match l {
            0 => return Some(o + 1),
            0xc0.. => return Some(o + 2).filter(|e| *e <= b.len()),
            1..=63 => o += 1 + l,
            _ => return None,
        }
    }
    None
}

/// The question's name, uncompressed (as resolvers send it).
fn read_name(b: &[u8], mut o: usize) -> Option<(String, usize)> {
    let mut name = Vec::new();
    for _ in 0..128 {
        let l = *b.get(o)? as usize;
        if l == 0 {
            return Some((String::from_utf8(name).ok()?, o + 1));
        }
        if l > 63 {
            return None;
        }
        if !name.is_empty() {
            name.push(b'.');
        }
        name.extend_from_slice(b.get(o + 1..o + 1 + l)?);
        if name.len() > 253 {
            return None;
        }
        o += 1 + l;
    }
    None
}

/// A response to one question. None: not a response we can read.
pub fn answer(b: &[u8]) -> Option<Answer> {
    if b.len() < 12 || b[2] & 0x80 == 0 || u16_at(b, 4)? != 1 {
        return None;
    }
    let rcode = b[3] & 0x0f;
    let an = u16_at(b, 6)?;
    let (name, mut o) = read_name(b, 12)?;
    let qtype = u16_at(b, o)?;
    o += 4;
    let mut addrs = Vec::new();
    for _ in 0..an.min(64) {
        o = skip_name(b, o)?;
        let (ty, len) = (u16_at(b, o)?, u16_at(b, o + 8)? as usize);
        let data = b.get(o + 10..o + 10 + len)?;
        if ty == 1 && len == 4 && addrs.len() < ADDRS_MAX {
            addrs.push(Ipv4Addr::new(data[0], data[1], data[2], data[3]));
        }
        o += 10 + len;
    }
    Some(Answer { name: crate::proxy::tls::host_name(name.as_bytes()), rcode, qtype, addrs })
}

/// DNS response codes, for the log.
pub fn rcode_name(r: u8) -> &'static str {
    match r {
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(name: &str, rcode: u8, addrs: &[[u8; 4]]) -> Vec<u8> {
        let mut b = vec![0x12, 0x34, 0x81, 0x80 | rcode, 0, 1, 0, addrs.len() as u8 + 1, 0, 0, 0, 0];
        for l in name.split('.') {
            b.push(l.len() as u8);
            b.extend_from_slice(l.as_bytes());
        }
        b.extend_from_slice(&[0, 0, 1, 0, 1]);
        // A CNAME first, compressed name, then the A records.
        b.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12]);
        for a in addrs {
            b.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            b.extend_from_slice(a);
        }
        b
    }

    #[test]
    fn names_and_addresses() {
        let a = answer(&response("api.Bank.example", 0, &[[93, 184, 215, 14], [1, 2, 3, 4]])).unwrap();
        assert_eq!(a.name.as_deref(), Some("api.bank.example"));
        assert_eq!(a.addrs, [Ipv4Addr::new(93, 184, 215, 14), Ipv4Addr::new(1, 2, 3, 4)]);
        assert_eq!((a.rcode, a.qtype), (0, 1));
        let nx = answer(&response("nope.example", 3, &[])).unwrap();
        assert_eq!((nx.rcode, nx.addrs.len()), (3, 0));
        // A query (QR clear) isn't an answer.
        let mut q = response("x.example", 0, &[]);
        q[2] = 1;
        assert!(answer(&q).is_none());
    }

    #[test]
    fn garbage_never_panics() {
        let base = response("a.b.example", 0, &[[1, 2, 3, 4]]);
        let mut x: u32 = 7;
        for i in 0..20000 {
            let mut b = base.clone();
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            let at = (x as usize) % b.len();
            b[at] = (x >> 9) as u8;
            let _ = answer(&b);
            let _ = answer(&b[..i % b.len()]);
        }
        // A pointer loop.
        let mut l = response("a.example", 0, &[]);
        l[7] = 1;
        l.extend_from_slice(&[0xc0, 0x1d]);
        let _ = answer(&l);
    }
}
