//! A guest TCP connection that goes through the proxy: held until we know
//! the name to ask for (SNI, Host, DNS, else the address), then CONNECT,
//! then a plain tunnel we watch for the log.

use std::io::{self, Read, Write};
use std::net::SocketAddrV4;
use std::time::Instant;

use smoltcp::socket::tcp;

use super::TcpConn;
use crate::proxy::{self, http, tls, Handle, Kind, NameFrom, Observed, Outcome, HELLO_WAIT, HOLD_MAX, REPLY_WAIT};

/// A guest's half-close waits this long with nothing from the proxy
/// before it goes on: proxies take a client's FIN for "gone" and drop
/// the answer (mitmproxy: "Client disconnected"), servers don't.
const FIN_HOLD: std::time::Duration = std::time::Duration::from_secs(3);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    /// Connecting to the proxy (the guest's SYN waits).
    Connecting,
    /// Waiting for the guest's first bytes.
    Hello,
    /// CONNECT sent, waiting for the answer.
    Reply,
    Tunnel,
}

pub(super) struct Proxied {
    pub id: u64,
    pub phase: Phase,
    /// When the phase began.
    since: Instant,
    t0: Instant,
    dst: SocketAddrV4,
    /// Guest bytes held until the tunnel is up.
    held: Vec<u8>,
    reply: Vec<u8>,
    pub obs: Observed,
    /// An outcome went to the record while it was still open.
    decided: bool,
    /// Decided before the tunnel: why it failed.
    pub failed: Option<(Outcome, String)>,
    /// The proxy last sent us something.
    pub last_down: Instant,
    /// When we saw the guest's FIN (held, see FIN_HOLD).
    fin: Option<Instant>,
}

/// What the pump does with the connection now.
pub(super) enum Step {
    /// Not yet: nothing else to do this round.
    Wait,
    /// A tunnel: move bytes as for any connection.
    Go,
    /// Over: drop it (the guest gets a reset).
    Dead,
}

impl Proxied {
    pub fn new(id: u64, dst: SocketAddrV4) -> Proxied {
        let now = Instant::now();
        Proxied {
            id,
            phase: Phase::Connecting,
            since: now,
            t0: now,
            dst,
            held: Vec::new(),
            reply: Vec::new(),
            obs: Observed { port: dst.port(), ..Default::default() },
            decided: false,
            failed: None,
            last_down: now,
            fin: None,
        }
    }

    /// The proxy took the connection: the guest's handshake goes ahead.
    pub fn connected(&mut self) {
        self.phase = Phase::Hello;
        self.since = Instant::now();
    }

    /// Has a deadline soon: wants a faster tick.
    pub fn waiting(&self) -> bool {
        matches!(self.phase, Phase::Hello | Phase::Reply) || self.fin.is_some()
    }

    /// The guest half-closed: keep the proxy's side open while it may
    /// still answer.
    pub fn hold_fin(&mut self) -> bool {
        let now = Instant::now();
        let since = *self.fin.get_or_insert(now);
        let hold = now.duration_since(since.max(self.last_down)) < FIN_HOLD;
        if !hold {
            self.fin = None;
        }
        hold
    }

    fn fail(&mut self, o: Outcome, why: String) -> Step {
        self.failed = Some((o, why));
        Step::Dead
    }

    /// After bytes moved in the tunnel: an outcome for the log as soon as
    /// there is one.
    pub fn check(&mut self, h: &Handle) {
        if self.decided {
            return;
        }
        let (o, detail) = self.obs.classify(false);
        if o != Outcome::Open {
            self.decided = true;
            let tls = tls_version(&self.obs);
            h.update(self.id, |r| {
                r.outcome = o;
                r.detail = detail;
                r.tls = tls.into();
            });
        }
    }

    /// The connection is gone: its record's last word.
    pub fn finish(self, h: &Handle) {
        let (o, detail) = self.failed.clone().unwrap_or_else(|| self.obs.classify(true));
        let tls = tls_version(&self.obs);
        let (up, down, ms) = (self.obs.up, self.obs.down, self.t0.elapsed().as_millis() as u64);
        h.update(self.id, |r| {
            r.open = false;
            r.outcome = o;
            r.detail = detail;
            r.tls = tls.into();
            r.up = up;
            r.down = down;
            r.ms = ms;
        });
    }
}

fn tls_version(o: &Observed) -> &'static str {
    match o.tls13() {
        Some(true) => "1.3",
        Some(false) => "1.2",
        None => "",
    }
}

/// What the guest's first bytes are, the name they carry, and whether
/// that's all we will learn.
fn sniff(b: &[u8]) -> (Kind, Option<(String, NameFrom)>, bool) {
    if b.is_empty() {
        return (Kind::Unknown, None, false);
    }
    match tls::client_hello(b) {
        tls::Hello::More => (Kind::Tls, None, false),
        tls::Hello::Tls(n) => (Kind::Tls, n.map(|n| (n, NameFrom::Sni)), true),
        tls::Hello::NotTls if b[0] == tls::CT_HANDSHAKE => (Kind::Other, None, true),
        tls::Hello::NotTls => match http::request(b) {
            http::Request::More => (Kind::Http, None, false),
            http::Request::Http(n) => (Kind::Http, n.map(|n| (n, NameFrom::Host)), true),
            http::Request::NotHttp => (Kind::Other, None, true),
        },
    }
}

/// The pump's part before the tunnel is up. `buf`: scratch for reads.
pub(super) fn before_tunnel(c: &mut TcpConn, s: &mut tcp::Socket<'static>, h: &Handle, buf: &mut [u8]) -> Step {
    let Some(p) = c.proxied.as_deref_mut() else { return Step::Go };
    match p.phase {
        Phase::Tunnel => return Step::Go,
        Phase::Connecting => return Step::Wait,
        Phase::Hello | Phase::Reply => {}
    }
    match s.state() {
        // The guest's handshake isn't done yet: the wait starts after it.
        tcp::State::Listen | tcp::State::SynReceived => {
            p.since = Instant::now();
            return Step::Wait;
        }
        tcp::State::Closed | tcp::State::TimeWait => return Step::Dead,
        _ => {}
    }
    while p.held.len() < HOLD_MAX && s.can_recv() {
        let room = HOLD_MAX - p.held.len();
        let r = s.recv(|b| {
            let n = b.len().min(room);
            p.held.extend_from_slice(&b[..n]);
            (n, n)
        });
        if !matches!(r, Ok(n) if n > 0) {
            break;
        }
    }
    if p.phase == Phase::Hello {
        let (kind, name, ready) = sniff(&p.held);
        let forced = !s.may_recv() || p.held.len() >= HOLD_MAX || p.since.elapsed() >= HELLO_WAIT;
        if !ready && !forced {
            return Step::Wait;
        }
        let (name, from) = name
            .or_else(|| h.name_of(*p.dst.ip()).map(|n| (n, NameFrom::Dns)))
            .unwrap_or_else(|| (p.dst.ip().to_string(), NameFrom::Ip));
        p.obs.kind = if kind == Kind::Unknown { Kind::Other } else { kind };
        c.to_host = http::connect_request(&name, p.dst.port());
        h.update(p.id, |r| {
            r.name = name;
            r.name_from = from;
        });
        p.phase = Phase::Reply;
        p.since = Instant::now();
    }
    // CONNECT out.
    while !c.to_host.is_empty() {
        match c.stream.write(&c.to_host) {
            Ok(0) => break,
            Ok(n) => {
                c.to_host.drain(..n);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => return p.fail(Outcome::ProxyUnreachable, format!("the proxy hung up before CONNECT: {e}")),
        }
    }
    // Its answer. Bytes after the head are the tunnel's: kept for the guest.
    while c.host_readable && p.reply.len() < http::REPLY_MAX {
        let room = (http::REPLY_MAX - p.reply.len()).min(buf.len());
        match c.stream.read(&mut buf[..room]) {
            Ok(0) if p.reply.is_empty() => {
                return p.fail(Outcome::ProxyUnreachable, "the proxy's port accepted, then closed without a word (nothing behind a forward?)".into())
            }
            Ok(0) => return p.fail(Outcome::ProxyRefused, "the proxy hung up without answering CONNECT".into()),
            Ok(n) => p.reply.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => c.host_readable = false,
            Err(e) if p.reply.is_empty() => {
                return p.fail(Outcome::ProxyUnreachable, format!("the proxy's port accepted, then dropped us: {e}"))
            }
            Err(e) => return p.fail(Outcome::ProxyRefused, format!("the proxy hung up: {e}")),
        }
    }
    match http::parse_reply(&p.reply) {
        http::Reply::More if p.since.elapsed() >= REPLY_WAIT => {
            p.fail(Outcome::ProxyUnreachable, format!("no answer to CONNECT in {} s", REPLY_WAIT.as_secs()))
        }
        http::Reply::More => Step::Wait,
        http::Reply::Garbage(line) => p.fail(Outcome::ProxyRefused, format!("not an HTTP proxy's answer: {line}")),
        http::Reply::Head { code: 200..=299, len, .. } => {
            let rest = p.reply.split_off(len.min(p.reply.len()));
            p.reply = Vec::new();
            let held = std::mem::take(&mut p.held);
            p.obs.guest_sent(&held);
            c.to_host = held;
            if !rest.is_empty() {
                // Nothing went to the guest yet: its buffer has room.
                let n = s.send_slice(&rest).unwrap_or(0);
                p.obs.proxy_sent(&rest[..n]);
            }
            p.phase = Phase::Tunnel;
            p.check(h);
            Step::Go
        }
        http::Reply::Head { code, line, .. } => {
            let o = if matches!(code, 502..=504) { Outcome::UpstreamFailed } else { Outcome::ProxyRefused };
            p.fail(o, line)
        }
    }
}

/// Why connecting to the proxy failed (the outcome is always the same).
pub(super) fn unreachable(e: &io::Error) -> (Outcome, String) {
    (Outcome::ProxyUnreachable, proxy::connect_error(e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffing() {
        assert_eq!(sniff(b""), (Kind::Unknown, None, false));
        assert_eq!(sniff(&[0x16]), (Kind::Tls, None, false));
        let h = crate::proxy::tls::tests::hello("x.example");
        assert_eq!(sniff(&h), (Kind::Tls, Some(("x.example".into(), NameFrom::Sni)), true));
        assert_eq!(sniff(b"GET / HTTP/1.1\r\nHost: y.example\r\n\r\n"), (Kind::Http, Some(("y.example".into(), NameFrom::Host)), true));
        assert_eq!(sniff(b"GET / HT"), (Kind::Http, None, false));
        assert_eq!(sniff(b"SSH-2.0-x\r\n"), (Kind::Other, None, true));
        assert_eq!(sniff(&[0x16, 1, 2, 3, 4, 5, 6, 7, 8, 9]), (Kind::Other, None, true));
    }
}
