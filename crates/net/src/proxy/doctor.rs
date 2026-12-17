//! `vroom proxy doctor`: checks of the proxy itself, from the host. Does
//! it listen, speak HTTP proxy, say what it is, serve its CA, intercept
//! TLS? Each a line with a verdict and what to do. Blocking, bounded
//! (timeouts, byte caps); what the proxy sends is parsed as hostile.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::Digest;

use super::http;

const STEP: Duration = Duration::from_secs(5);
/// Most bytes of a page (or a certificate) we read through the proxy.
const BODY_MAX: usize = 256 << 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Ok,
    Warn,
    Fail,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    /// "address", "connect", "connect_method", "product", "ca", "tls"...
    pub what: String,
    pub verdict: Verdict,
    pub line: String,
    /// What to do, when not fine.
    pub hint: String,
}

/// The proxy's CA, when it serves it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ca {
    pub subject: String,
    pub sha256: String,
    /// Where it came from (paste into the guest's trust store).
    pub url: String,
    /// The certificate itself (DER), for installing it in a guest.
    #[serde(skip)]
    pub der: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Report {
    pub checks: Vec<Check>,
    /// "mitmproxy", "Burp Suite"...
    pub product: Option<String>,
    pub ca: Option<Ca>,
    /// It answered TLS for the probe host with its own certificate.
    pub intercepts: Option<bool>,
    /// Issuer of the certificate it served for the probe host.
    pub issuer: Option<String>,
}

impl Report {
    fn add(&mut self, what: &str, verdict: Verdict, line: String, hint: &str) {
        self.checks.push(Check { what: what.into(), verdict, line, hint: hint.into() });
    }

    pub fn failed(&self) -> bool {
        self.checks.iter().any(|c| c.verdict == Verdict::Fail)
    }
}

fn connect(addr: SocketAddr) -> std::io::Result<TcpStream> {
    let s = TcpStream::connect_timeout(&addr, STEP)?;
    s.set_read_timeout(Some(STEP))?;
    s.set_write_timeout(Some(STEP))?;
    Ok(s)
}

/// Read until `done` says so, EOF, a cap or the deadline.
fn read_until(s: &mut TcpStream, cap: usize, done: impl Fn(&[u8]) -> bool) -> Vec<u8> {
    let deadline = Instant::now() + STEP;
    let mut b = Vec::new();
    let mut buf = [0u8; 16 << 10];
    while b.len() < cap && Instant::now() < deadline && !done(&b) {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => b.extend_from_slice(&buf[..n.min(cap - b.len())]),
        }
    }
    b
}

/// A listener that closes without a byte: usually a port forward or an
/// SSH tunnel whose far end has no proxy behind it.
const SILENT: &str = "accepts, then closes without answering";
const SILENT_HINT: &str = "nothing behind the port: a port forward or tunnel whose proxy is stopped? start the proxy";

/// CONNECT host:port; the stream and the proxy's answer.
fn tunnel(proxy: SocketAddr, host: &str, port: u16) -> Result<(TcpStream, http::Reply), String> {
    let mut s = connect(proxy).map_err(|e| super::connect_error(&e))?;
    s.write_all(&http::connect_request(host, port)).map_err(|e| e.to_string())?;
    let head = read_until(&mut s, http::REPLY_MAX, |b| !matches!(http::parse_reply(b), http::Reply::More));
    if head.is_empty() {
        return Err(SILENT.into());
    }
    let r = http::parse_reply(&head);
    Ok((s, if r == http::Reply::More { http::Reply::Garbage("no answer".into()) } else { r }))
}

/// GET an absolute URL through the proxy: status code and body (capped).
fn get(proxy: SocketAddr, url: &str, host: &str) -> Option<(u16, Vec<u8>)> {
    let mut s = connect(proxy).ok()?;
    s.write_all(format!("GET {url} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: vroom-proxy-doctor\r\n\r\n").as_bytes()).ok()?;
    let b = read_until(&mut s, BODY_MAX, |_| false);
    match http::parse_reply(&b) {
        http::Reply::Head { code, len, .. } => Some((code, b[len..].to_vec())),
        _ => None,
    }
}

fn contains(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

fn b64(s: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &c in s {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\r' | b'\n' | b' ' => continue,
            _ => return None,
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// The first certificate of a PEM text, as DER.
pub fn pem_der(pem: &[u8]) -> Option<Vec<u8>> {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    let start = pem.windows(BEGIN.len()).position(|w| w == BEGIN)? + BEGIN.len();
    let end = start + pem[start..].windows(5).position(|w| w == b"-----")?;
    b64(&pem[start..end])
}

// ---- DER, as little as a certificate's names need --------------------------

/// A TLV at `o`: tag, content range, end.
fn tlv(b: &[u8], o: usize) -> Option<(u8, usize, usize)> {
    let tag = *b.get(o)?;
    let l0 = *b.get(o + 1)? as usize;
    let (len, hdr) = if l0 < 0x80 {
        (l0, 2)
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 3 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *b.get(o + 2 + i)? as usize;
        }
        (len, 2 + n)
    };
    let start = o + hdr;
    let end = start.checked_add(len)?;
    (end <= b.len()).then_some((tag, start, end))
}

/// "CN=x, O=y" from a Name.
fn name(b: &[u8], start: usize, end: usize) -> Option<String> {
    let mut parts = Vec::new();
    let mut o = start;
    while o < end && parts.len() < 16 {
        let (_, s_start, s_end) = tlv(b, o)?; // SET
        let mut p = s_start;
        while p < s_end {
            let (_, a_start, a_end) = tlv(b, p)?; // SEQUENCE { OID, value }
            let (_, oid_s, oid_e) = tlv(b, a_start)?;
            let (_, v_s, v_e) = tlv(b, oid_e)?;
            let key = match &b[oid_s..oid_e] {
                [0x55, 4, 3] => Some("CN"),
                [0x55, 4, 10] => Some("O"),
                [0x55, 4, 11] => Some("OU"),
                _ => None,
            };
            if let Some(k) = key {
                parts.push(format!("{k}={}", http::printable(&b[v_s..v_e], 80)));
            }
            p = a_end;
        }
        o = s_end;
    }
    Some(parts.join(", "))
}

/// A certificate's (subject, issuer).
pub fn cert_names(der: &[u8]) -> Option<(String, String)> {
    let (_, c_s, _) = tlv(der, 0)?;
    let (_, t_s, t_e) = tlv(der, c_s)?; // tbsCertificate
    let mut o = t_s;
    let (tag, _, e) = tlv(der, o)?;
    if tag == 0xa0 {
        o = e; // version
    }
    let (_, _, e) = tlv(der, o)?; // serial
    let (_, _, e) = tlv(der, e)?; // signature algorithm
    let (_, i_s, i_e) = tlv(der, e)?; // issuer
    let (_, _, e) = tlv(der, i_e)?; // validity
    let (_, s_s, s_e) = tlv(der, e)?; // subject
    if s_e > t_e {
        return None;
    }
    Some((name(der, s_s, s_e)?, name(der, i_s, i_e)?))
}

fn sha256_hex(b: &[u8]) -> String {
    sha2::Sha256::digest(b).iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(":")
}

// ---- a TLS 1.2 ClientHello, and the Certificate it brings back -------------

/// A TLS 1.2-only ClientHello for `host`: the server's certificate then
/// comes in the clear.
pub fn client_hello_12(host: &str, random: [u8; 32]) -> Vec<u8> {
    let mut exts = Vec::new();
    let mut ext = |ty: u16, data: &[u8]| {
        exts.extend_from_slice(&ty.to_be_bytes());
        exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
        exts.extend_from_slice(data);
    };
    let h = host.as_bytes();
    let mut sni = ((h.len() + 3) as u16).to_be_bytes().to_vec();
    sni.push(0);
    sni.extend_from_slice(&(h.len() as u16).to_be_bytes());
    sni.extend_from_slice(h);
    ext(0, &sni);
    ext(10, &[0, 6, 0, 0x1d, 0, 0x17, 0, 0x18]); // x25519, P-256, P-384
    ext(11, &[1, 0]);
    ext(13, &[0, 14, 4, 1, 4, 3, 8, 4, 5, 1, 5, 3, 8, 5, 6, 1]);
    ext(23, &[]); // extended master secret
    ext(0xff01, &[0]); // renegotiation info
    let suites: [u16; 8] = [0xc02f, 0xc02b, 0xc030, 0xc02c, 0xcca8, 0xcca9, 0x009c, 0x002f];
    let mut body = vec![3, 3];
    body.extend_from_slice(&random);
    body.push(0);
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for s in suites {
        body.extend_from_slice(&s.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let mut hs = vec![1];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    let mut rec = vec![22, 3, 1];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// What came back for our ClientHello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerCert {
    /// The leaf certificate, DER.
    Leaf(Vec<u8>),
    /// A TLS alert instead (description).
    Alert(u8),
    /// Something else (why).
    Other(String),
}

/// Find the leaf certificate in the server's first flight.
pub fn server_cert(b: &[u8]) -> Option<ServerCert> {
    let mut hs = Vec::new();
    let mut o = 0;
    while let Some(h) = b.get(o..o + 5) {
        let len = u16::from_be_bytes([h[3], h[4]]) as usize;
        let Some(body) = b.get(o + 5..o + 5 + len) else { break };
        match h[0] {
            21 if body.len() >= 2 => return Some(ServerCert::Alert(body[1])),
            22 => hs.extend_from_slice(body),
            _ => return Some(ServerCert::Other(format!("record type {}", h[0]))),
        }
        o += 5 + len;
    }
    let mut p = 0;
    while let Some(m) = hs.get(p..p + 4) {
        let len = ((m[1] as usize) << 16) | ((m[2] as usize) << 8) | m[3] as usize;
        let body = hs.get(p + 4..p + 4 + len)?;
        match m[0] {
            11 => {
                let first = body.get(3..6)?;
                let n = ((first[0] as usize) << 16) | ((first[1] as usize) << 8) | first[2] as usize;
                return body.get(6..6 + n).map(|d| ServerCert::Leaf(d.to_vec())).or(Some(ServerCert::Other("cut certificate".into())));
            }
            14 => return Some(ServerCert::Other("no certificate".into())),
            _ => {}
        }
        p += 4 + len;
    }
    None
}

/// Check the proxy at `host:port`, with `probe` (a well-known site) for
/// CONNECT and TLS.
pub fn run(host: &str, port: u16, probe: &str) -> Report {
    let mut r = Report::default();
    // 1. Address.
    let addr = match (host, port).to_socket_addrs().map(|mut a| a.next()) {
        Ok(Some(a)) => {
            r.add("address", Verdict::Ok, format!("proxy {host}:{port} is {a}"), "");
            a
        }
        _ => {
            r.add("address", Verdict::Fail, format!("can't resolve {host}"), "use the proxy's IP address");
            return r;
        }
    };
    // 2. TCP.
    if let Err(e) = connect(addr) {
        let hint = "start the proxy, or fix the address (Burp: Proxy > Proxy settings > listener; mitmdump --listen-port)";
        r.add("connect", Verdict::Fail, format!("{addr}: {}", super::connect_error(&e)), hint);
        return r;
    }
    r.add("connect", Verdict::Ok, format!("{addr} accepts connections"), "");
    // 3. CONNECT.
    match tunnel(addr, probe, 443) {
        Ok((_, http::Reply::Head { code: 200..=299, line, .. })) => {
            r.add("connect_method", Verdict::Ok, format!("CONNECT {probe}:443: {line}"), "")
        }
        Ok((_, http::Reply::Head { code: 407, line, .. })) => {
            r.add("connect_method", Verdict::Fail, format!("CONNECT {probe}:443: {line}"), "the proxy wants a login: turn its authentication off");
            return r;
        }
        Ok((_, http::Reply::Head { code: c @ (502..=504), line, .. })) => r.add(
            "connect_method",
            Verdict::Warn,
            format!("CONNECT {probe}:443: {line} ({c}: the proxy can't reach the site)"),
            "the proxy has no way out: check the host's network and the proxy's upstream settings",
        ),
        Ok((_, http::Reply::Head { line, .. })) => {
            r.add("connect_method", Verdict::Fail, format!("CONNECT {probe}:443: {line}"), "the proxy refuses CONNECT: check its access rules");
            return r;
        }
        Ok((_, http::Reply::Garbage(g))) => {
            r.add("connect_method", Verdict::Fail, format!("not an HTTP proxy: answered {g:?}"), "that port is something else: point at the proxy's listener");
            return r;
        }
        Ok((_, http::Reply::More)) => unreachable!("tunnel() maps it"),
        Err(e) if e == SILENT => {
            r.add("connect_method", Verdict::Fail, format!("{addr} {SILENT}"), SILENT_HINT);
            return r;
        }
        Err(e) => {
            r.add("connect_method", Verdict::Fail, e, "");
            return r;
        }
    }
    // 4. Product and CA: what it serves through itself.
    let found = [
        ("mitmproxy", "http://mitm.it/", "mitm.it", "mitmproxy", "http://mitm.it/cert/pem"),
        ("Burp Suite", "http://burp/", "burp", "Burp Suite", "http://burp/cert"),
    ]
    .into_iter()
    .find_map(|(product, page, h, mark, ca)| get(addr, page, h).filter(|(_, body)| contains(body, mark)).map(|_| (product, h, ca)));
    match found {
        Some((product, h, ca_url)) => {
            r.add("product", Verdict::Info, format!("it is {product}"), "");
            r.product = Some(product.into());
            let der = get(addr, ca_url, h).and_then(|(code, body)| match code {
                200 if body.starts_with(b"-----BEGIN") => pem_der(&body),
                200 => Some(body),
                _ => None,
            });
            match der.as_deref().and_then(|d| cert_names(d).map(|n| (n, d))) {
                Some(((subject, _), d)) => {
                    let sha256 = sha256_hex(d);
                    r.add("ca", Verdict::Info, format!("CA {subject}, SHA-256 {sha256} ({ca_url})"), "");
                    r.ca = Some(Ca { subject, sha256, url: ca_url.into(), der: d.to_vec() });
                }
                None => r.add("ca", Verdict::Warn, format!("no CA certificate at {ca_url}"), "export the CA from the proxy by hand"),
            }
        }
        None => r.add("product", Verdict::Info, "it doesn't say what it is (not mitmproxy or Burp, or their pages are off)".into(), ""),
    }
    // 5. TLS through it: whose certificate comes back for the probe host?
    let mut random = [0u8; 32];
    let _ = getrandom::getrandom(&mut random);
    let tls = tunnel(addr, probe, 443).and_then(|(mut s, rep)| {
        if !matches!(rep, http::Reply::Head { code: 200..=299, .. }) {
            return Err("CONNECT failed".into());
        }
        s.write_all(&client_hello_12(probe, random)).map_err(|e| e.to_string())?;
        let b = read_until(&mut s, 64 << 10, |b| server_cert(b).is_some());
        server_cert(&b).ok_or_else(|| if b.is_empty() { "no answer to a TLS 1.2 ClientHello".to_string() } else { "no certificate in the answer".into() })
    });
    match tls {
        Ok(ServerCert::Leaf(der)) => match cert_names(&der) {
            Some((subject, issuer)) => {
                let own = match &r.ca {
                    Some(ca) => issuer == ca.subject,
                    None => ["mitmproxy", "PortSwigger", "OWASP Zed", "Charles Proxy", "Fiddler"].iter().any(|m| issuer.contains(m)),
                };
                r.issuer = Some(issuer.clone());
                r.intercepts = Some(own);
                if own {
                    r.add("tls", Verdict::Ok, format!("intercepts TLS: {probe} gets {subject}, issued by {issuer}"), "");
                } else {
                    r.add(
                        "tls",
                        Verdict::Warn,
                        format!("doesn't intercept TLS: {probe} gets {subject}, issued by {issuer} (the real one?)"),
                        "turn interception on (Burp: TLS pass through list; mitmproxy: --ignore-hosts / --allow-hosts)",
                    );
                }
            }
            None => r.add("tls", Verdict::Warn, "a certificate came back that we can't read".into(), ""),
        },
        Ok(ServerCert::Alert(a)) => r.add(
            "tls",
            Verdict::Warn,
            format!("TLS 1.2 to {probe} through it: alert {a} {}", super::tls::alert_name(a)),
            "the proxy (or the site) refused TLS 1.2: can't tell whose certificate it serves",
        ),
        Ok(ServerCert::Other(why)) | Err(why) => r.add("tls", Verdict::Warn, format!("TLS to {probe} through it: {why}"), ""),
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tiny certificate-shaped DER: names are all we read.
    fn fake_cert(subject_cn: &str, issuer_cn: &str) -> Vec<u8> {
        fn t(tag: u8, c: &[u8]) -> Vec<u8> {
            let mut v = vec![tag];
            if c.len() < 128 {
                v.push(c.len() as u8);
            } else {
                v.extend_from_slice(&[0x82, (c.len() >> 8) as u8, c.len() as u8]);
            }
            v.extend_from_slice(c);
            v
        }
        let name = |cn: &str| {
            let atv = [t(6, &[0x55, 4, 3]), t(12, cn.as_bytes())].concat();
            let o = [t(6, &[0x55, 4, 10]), t(12, b"Org")].concat();
            t(0x30, &[t(0x31, &t(0x30, &atv)), t(0x31, &t(0x30, &o))].concat())
        };
        let tbs = [t(0xa0, &t(2, &[2])), t(2, &[1]), t(0x30, &[]), name(issuer_cn), t(0x30, &[]), name(subject_cn)].concat();
        t(0x30, &[t(0x30, &tbs), t(0x30, &[]), t(3, &[0])].concat())
    }

    #[test]
    fn certificate_names() {
        let c = fake_cert("example.com", "mitmproxy");
        assert_eq!(cert_names(&c), Some(("CN=example.com, O=Org".into(), "CN=mitmproxy, O=Org".into())));
        for cut in 0..c.len() {
            let _ = cert_names(&c[..cut]);
        }
        let mut x: u32 = 5;
        for _ in 0..5000 {
            let mut d = c.clone();
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            let i = x as usize % d.len();
            d[i] = (x >> 11) as u8;
            let _ = cert_names(&d);
        }
    }

    #[test]
    fn pem_and_base64() {
        assert_eq!(b64(b"aGVsbG8=").unwrap(), b"hello");
        let pem = b"x\n-----BEGIN CERTIFICATE-----\naGVs\nbG8=\n-----END CERTIFICATE-----\n";
        assert_eq!(pem_der(pem).unwrap(), b"hello");
        assert!(b64(b"a$b").is_none());
    }

    #[test]
    fn server_flight() {
        let leaf = fake_cert("a", "b");
        let mut certs = Vec::new();
        certs.extend_from_slice(&(leaf.len() as u32).to_be_bytes()[1..]);
        certs.extend_from_slice(&leaf);
        let mut msg = vec![11];
        msg.extend_from_slice(&((certs.len() + 3) as u32).to_be_bytes()[1..]);
        msg.extend_from_slice(&(certs.len() as u32).to_be_bytes()[1..]);
        msg.extend_from_slice(&certs);
        let mut hs = vec![2, 0, 0, 2, 3, 3]; // a (short) ServerHello first
        hs.extend_from_slice(&msg);
        // Split over two records.
        let mut b = Vec::new();
        for part in [&hs[..10], &hs[10..]] {
            b.extend_from_slice(&[22, 3, 3]);
            b.extend_from_slice(&(part.len() as u16).to_be_bytes());
            b.extend_from_slice(part);
        }
        assert_eq!(server_cert(&b[..20]), None);
        assert_eq!(server_cert(&b), Some(ServerCert::Leaf(leaf)));
        assert_eq!(server_cert(&[21, 3, 3, 0, 2, 2, 40]), Some(ServerCert::Alert(40)));
        let h = client_hello_12("example.com", [0; 32]);
        assert_eq!(crate::proxy::tls::client_hello(&h), crate::proxy::tls::Hello::Tls(Some("example.com".into())));
    }

    /// The whole run against a fake proxy that intercepts.
    #[test]
    fn doctor_against_a_fake_mitmproxy() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let ca = fake_cert("mitmproxy", "mitmproxy");
        let ca_der = ca.clone();
        let leaf = fake_cert("example.com", "mitmproxy");
        let t = std::thread::spawn(move || {
            for s in l.incoming().take(5) {
                let mut s = s.unwrap();
                let head = read_until(&mut s, 8192, |b| b.windows(4).any(|w| w == b"\r\n\r\n"));
                let head = String::from_utf8_lossy(&head).into_owned();
                if head.starts_with("CONNECT") {
                    s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").unwrap();
                    let hello = read_until(&mut s, 4096, |b| crate::proxy::tls::client_hello(b) != crate::proxy::tls::Hello::More);
                    if hello.is_empty() {
                        continue;
                    }
                    let mut certs = (leaf.len() as u32).to_be_bytes()[1..].to_vec();
                    certs.extend_from_slice(&leaf);
                    let mut msg = vec![11];
                    msg.extend_from_slice(&((certs.len() + 3) as u32).to_be_bytes()[1..]);
                    msg.extend_from_slice(&(certs.len() as u32).to_be_bytes()[1..]);
                    msg.extend_from_slice(&certs);
                    let mut rec = vec![22, 3, 3];
                    rec.extend_from_slice(&(msg.len() as u16).to_be_bytes());
                    rec.extend_from_slice(&msg);
                    let _ = s.write_all(&rec);
                } else if head.starts_with("GET http://mitm.it/cert/pem") {
                    s.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n").unwrap();
                    s.write_all(&ca).unwrap();
                } else if head.starts_with("GET http://mitm.it/") {
                    s.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n<title>mitmproxy</title>").unwrap();
                }
            }
        });
        let r = run("127.0.0.1", port, "example.com");
        t.join().unwrap();
        assert!(!r.failed(), "{r:#?}");
        assert_eq!(r.product.as_deref(), Some("mitmproxy"));
        assert_eq!(r.ca.as_ref().map(|c| c.subject.as_str()), Some("CN=mitmproxy, O=Org"));
        assert_eq!(r.ca.as_ref().map(|c| c.der.clone()), Some(ca_der), "the DER bytes come too");
        assert_eq!(r.intercepts, Some(true), "{r:#?}");
        // Nothing listening: a failed connect, nothing after.
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let r = run("127.0.0.1", dead, "example.com");
        assert_eq!(r.checks.last().map(|c| (c.what.as_str(), c.verdict)), Some(("connect", Verdict::Fail)));
        // A forward with nothing behind it: accepts, closes.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let t = std::thread::spawn(move || {
            for s in l.incoming().take(2) {
                drop(s);
            }
        });
        let r = run("127.0.0.1", port, "example.com");
        t.join().unwrap();
        let last = r.checks.last().unwrap();
        assert_eq!((last.what.as_str(), last.verdict), ("connect_method", Verdict::Fail));
        assert!(last.hint.contains("forward"), "{last:?}");
    }
}
