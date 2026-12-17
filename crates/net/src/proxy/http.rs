//! HTTP/1 bits: the CONNECT we send, the proxy's answer, the Host of a
//! guest's plain request. Bounded, no allocation beyond the caps.

/// Most bytes of a proxy's answer head we read.
pub const REPLY_MAX: usize = 8 << 10;
/// Most bytes of a status line we keep.
pub const STATUS_MAX: usize = 120;

/// `CONNECT name:port`. `name` must already be a checked host name or an
/// IP address (nothing a guest wrote unchecked goes in here).
pub fn connect_request(name: &str, port: u16) -> Vec<u8> {
    let auth = if name.contains(':') { format!("[{name}]:{port}") } else { format!("{name}:{port}") };
    format!("CONNECT {auth} HTTP/1.1\r\nHost: {auth}\r\n\r\n").into_bytes()
}

/// The proxy's answer to CONNECT, once its head is complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// Not all of the head yet.
    More,
    /// The head ends `n` bytes in; status code and line (capped).
    Head { code: u16, line: String, len: usize },
    /// Not an HTTP answer (or a head past `REPLY_MAX`).
    Garbage(String),
}

/// A printable, capped copy of bytes someone else wrote.
pub fn printable(b: &[u8], max: usize) -> String {
    b.iter().take(max).map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '.' }).collect()
}

pub fn parse_reply(b: &[u8]) -> Reply {
    let end = b.windows(4).position(|w| w == b"\r\n\r\n");
    let Some(end) = end else {
        // A bare LF head (some tools): accept that too.
        if let Some(e) = b.windows(2).position(|w| w == b"\n\n") {
            return head(b, e + 2);
        }
        if b.len() >= REPLY_MAX || (b.len() >= 5 && !b.starts_with(b"HTTP/")) {
            return Reply::Garbage(printable(b, STATUS_MAX));
        }
        return Reply::More;
    };
    head(b, end + 4)
}

fn head(b: &[u8], len: usize) -> Reply {
    let line_end = b.iter().position(|&c| c == b'\r' || c == b'\n').unwrap_or(b.len());
    let line = &b[..line_end];
    let code = line
        .strip_prefix(b"HTTP/")
        .and_then(|r| r.iter().position(|&c| c == b' ').map(|p| &r[p + 1..]))
        .and_then(|r| r.get(..3))
        .and_then(|c| std::str::from_utf8(c).ok())
        .and_then(|c| c.parse::<u16>().ok());
    match code {
        Some(code) => Reply::Head { code, line: printable(line, STATUS_MAX), len },
        None => Reply::Garbage(printable(line, STATUS_MAX)),
    }
}

const METHODS: [&[u8]; 9] = [b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"TRACE ", b"CONNECT "];

/// What the first bytes of a plain connection say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    More,
    NotHttp,
    /// An HTTP/1 request; its Host (checked, without the port) if any.
    Http(Option<String>),
}

/// Most of a request head we wait for, looking for Host.
pub const HEAD_MAX: usize = 8 << 10;

pub fn request(b: &[u8]) -> Request {
    let n = b.len().min(8);
    if !METHODS.iter().any(|m| m[..n.min(m.len())] == b[..n.min(m.len())]) {
        return Request::NotHttp;
    }
    if !METHODS.iter().any(|m| b.starts_with(m)) {
        return Request::More;
    }
    let end = b.windows(4).position(|w| w == b"\r\n\r\n");
    let head = match end {
        Some(e) => &b[..e],
        None if b.len() >= HEAD_MAX => &b[..HEAD_MAX],
        None => return Request::More,
    };
    for line in head.split(|&c| c == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.len() > 5 && line[..5].eq_ignore_ascii_case(b"host:") {
            let v = line[5..].trim_ascii();
            // Drop a port; an IPv6 literal is no name to us.
            let name = match v.iter().rposition(|&c| c == b':') {
                Some(p) if !v.starts_with(b"[") => &v[..p],
                _ => v,
            };
            return Request::Http(crate::proxy::tls::host_name(name));
        }
    }
    Request::Http(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_framing() {
        assert_eq!(connect_request("example.com", 443), b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n");
        assert!(connect_request("2001:db8::1", 80).starts_with(b"CONNECT [2001:db8::1]:80 "));
    }

    #[test]
    fn proxy_answers() {
        assert_eq!(parse_reply(b"HTTP/1.1 200 Conn"), Reply::More);
        assert_eq!(
            parse_reply(b"HTTP/1.1 200 Connection established\r\n\r\n\x16\x03"),
            Reply::Head { code: 200, line: "HTTP/1.1 200 Connection established".into(), len: 39 }
        );
        assert!(matches!(parse_reply(b"HTTP/1.0 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n"), Reply::Head { code: 407, .. }));
        assert!(matches!(parse_reply(b"SSH-2.0-OpenSSH\r\n"), Reply::Garbage(_)));
        assert!(matches!(parse_reply(b"HTTP/1.1 abc\r\n\r\n"), Reply::Garbage(_)));
        assert!(matches!(parse_reply(&vec![b'H'; 3]), Reply::More));
        let long = [b"HTTP/1.1 200 OK\r\nX: ".as_slice(), &vec![b'a'; REPLY_MAX]].concat();
        assert!(matches!(parse_reply(&long), Reply::Garbage(_)));
        match parse_reply(b"HTTP/1.1 502 Bad\x00\x1b[31m\r\n\r\n") {
            Reply::Head { code: 502, line, .. } => assert_eq!(line, "HTTP/1.1 502 Bad..[31m"),
            r => panic!("{r:?}"),
        }
    }

    #[test]
    fn plain_requests() {
        assert_eq!(request(b"GE"), Request::More);
        assert_eq!(request(b"GET / HTTP/1.1\r\nHost: Example.com:8080\r\n"), Request::More);
        assert_eq!(request(b"GET / HTTP/1.1\r\nUser-Agent: x\r\nhost: Example.com:8080\r\n\r\n"), Request::Http(Some("example.com".into())));
        assert_eq!(request(b"GET / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n"), Request::Http(None));
        assert_eq!(request(b"GET / HTTP/1.1\r\nHost: a\r\nb.com\r\n\r\n"), Request::Http(Some("a".into())));
        assert_eq!(request(b"GET / HTTP/1.0\r\n\r\n"), Request::Http(None));
        assert_eq!(request(b"\x16\x03\x01"), Request::NotHttp);
        assert_eq!(request(b"SSH-2.0"), Request::NotHttp);
        let big = [b"GET / HTTP/1.1\r\nX: ".as_slice(), &vec![b'a'; HEAD_MAX]].concat();
        assert_eq!(request(&big), Request::Http(None));
    }
}
