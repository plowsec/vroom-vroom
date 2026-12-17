//! The NAT's intercepting proxy: guest TCP to chosen ports goes to an
//! HTTP proxy (Burp, mitmproxy, ZAP) as `CONNECT name:port`, whatever the
//! guest thinks. One [`Handle`] per adapter, shared by its NAT (which
//! reads the setting and writes what happened) and the VMM (which sets it
//! and reads back). What happened: a bounded ring of connection records,
//! counters, and the names DNS answers gave addresses.
//!
//! The control socket and the viewer speak [`Request`] / [`Reply`] as JSON.

pub mod dns;
pub mod doctor;
pub mod http;
pub mod tls;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Connection records kept per adapter.
pub const RING_MAX: usize = 512;
/// Addresses whose DNS name we remember per adapter.
const NAMES_MAX: usize = 4096;
/// Ports counted one by one among those not proxied (the rest: "other").
const DIRECT_PORTS_MAX: usize = 64;
/// Failed lookups kept.
const DNS_FAILED_MAX: usize = 16;
/// Most guest bytes held before CONNECT (a ClientHello, a request head).
pub const HOLD_MAX: usize = 20 << 10;
/// How long we wait for the guest's first bytes before CONNECT anyway
/// (protocols where the server speaks first).
pub const HELLO_WAIT: Duration = Duration::from_millis(1000);
/// How long the proxy has to answer CONNECT.
pub const REPLY_WAIT: Duration = Duration::from_secs(15);
/// Bytes of the first answer from the far side we keep (an HTTP status).
const FIRST_DOWN: usize = 128;

/// Which destination ports go through the proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ports {
    All,
    List(Vec<u16>),
}

impl Ports {
    pub fn contains(&self, port: u16) -> bool {
        match self {
            Ports::All => true,
            Ports::List(l) => l.contains(&port),
        }
    }
}

impl std::fmt::Display for Ports {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Ports::All => f.write_str("all"),
            Ports::List(l) => f.write_str(&l.iter().map(u16::to_string).collect::<Vec<_>>().join(",")),
        }
    }
}

/// The proxy as the NAT uses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// As the user wrote it.
    pub url: String,
    /// Where we connect.
    pub addr: SocketAddr,
    pub ports: Ports,
    /// UDP to a proxied port is refused (QUIC: clients fall back to TCP).
    pub block_quic: bool,
}

impl Settings {
    /// Whether UDP to `port` is refused.
    pub fn blocks_udp(&self, port: u16) -> bool {
        self.block_quic && port != 53 && (port == 443 || matches!(&self.ports, Ports::List(l) if l.contains(&port)))
    }
}

/// How a proxied connection ended (or stands).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Still open, nothing decided yet.
    Open,
    /// TLS completed and application data flowed (or an HTTP answer came).
    Intercepted,
    /// Another protocol, passed through the proxy as is.
    Tunneled,
    /// Closed before anything was exchanged.
    NoData,
    /// The proxy's port: refused, timed out, no route, not allowed.
    ProxyUnreachable,
    /// The proxy answered CONNECT with an error (407, 403...).
    ProxyRefused,
    /// The proxy couldn't reach the site (502/504, or it hung up).
    UpstreamFailed,
    /// The guest's client didn't trust the certificate it got.
    CertRejected,
    /// TLS failed another way.
    TlsFailed,
    /// Something not TLS on port 443.
    NotTls,
}

impl Outcome {
    pub fn name(self) -> &'static str {
        match self {
            Outcome::Open => "open",
            Outcome::Intercepted => "intercepted",
            Outcome::Tunneled => "tunneled",
            Outcome::NoData => "no_data",
            Outcome::ProxyUnreachable => "proxy_unreachable",
            Outcome::ProxyRefused => "proxy_refused",
            Outcome::UpstreamFailed => "upstream_failed",
            Outcome::CertRejected => "cert_rejected",
            Outcome::TlsFailed => "tls_failed",
            Outcome::NotTls => "not_tls",
        }
    }

    /// A failure worth telling about.
    pub fn failed(self) -> bool {
        !matches!(self, Outcome::Open | Outcome::Intercepted | Outcome::Tunneled | Outcome::NoData)
    }

    /// Most likely to be the cause of "nothing shows in Burp" first.
    pub fn rank(self) -> u8 {
        match self {
            Outcome::ProxyUnreachable => 0,
            Outcome::ProxyRefused => 1,
            Outcome::CertRejected => 2,
            Outcome::UpstreamFailed => 3,
            Outcome::TlsFailed => 4,
            Outcome::NotTls => 5,
            _ => 9,
        }
    }

    /// What to do about it, in a line.
    pub fn hint(self, detail: &str) -> &'static str {
        match self {
            Outcome::ProxyUnreachable if detail.contains("sandbox") => {
                "the VMM's sandbox refused: restart the VM (it allows the proxy set at start)"
            }
            Outcome::ProxyUnreachable => "start the proxy, or fix its address (Burp: Proxy > Proxy settings > listener)",
            Outcome::ProxyRefused if detail.contains(" 407") => "the proxy wants a login: turn its authentication off",
            Outcome::ProxyRefused => "the proxy said no: check its listener and access rules",
            Outcome::UpstreamFailed => "the proxy can't reach the site: check the host's network, the proxy's upstream settings, the name",
            Outcome::CertRejected => {
                "the client doesn't trust the proxy's CA: put the CA in the guest's system store; still failing with the CA in: the app pins its certificate"
            }
            Outcome::TlsFailed => "TLS failed for another reason than trust: see the alert; try the site without the proxy",
            Outcome::NotTls => "not TLS on 443: passed through the proxy as is",
            _ => "",
        }
    }
}

/// Where a CONNECT name came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NameFrom {
    /// TLS ClientHello server_name.
    Sni,
    /// Plain HTTP Host header.
    Host,
    /// The guest's last DNS answer for that address, through our relay.
    Dns,
    /// No name: the address.
    #[default]
    Ip,
}

/// One proxied connection, as the log shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub id: u64,
    /// Bumped on every change: `Log { since }` asks for later ones.
    pub seq: u64,
    pub nic: u8,
    /// Start, Unix milliseconds.
    pub start_ms: u64,
    pub guest_port: u16,
    /// Where the guest connected, IP:port.
    pub dst: String,
    /// The name in CONNECT.
    pub name: String,
    pub name_from: NameFrom,
    /// Guest to proxy, proxy to guest (after CONNECT).
    pub up: u64,
    pub down: u64,
    /// How long it lasted (so far).
    pub ms: u64,
    pub open: bool,
    pub outcome: Outcome,
    /// Status line, alert, error: why, in a few words.
    pub detail: String,
    /// "1.2", "1.3" or "".
    pub tls: String,
}

/// A lookup the relay saw fail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsFailure {
    pub name: String,
    /// "NXDOMAIN", "SERVFAIL", "upstream unreachable"...
    pub why: String,
    pub count: u64,
}

/// Counters since the VM started.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Counts {
    /// Connections sent to the proxy.
    pub proxied: u64,
    /// By outcome (finished connections, and open ones once decided).
    pub outcomes: BTreeMap<String, u64>,
    /// UDP datagrams refused while the proxy is on (QUIC).
    pub quic_blocked: u64,
    /// New TCP connections to ports not proxied, by port (proxy on).
    /// JSON: `[[port, count], ...]`.
    #[serde(with = "port_counts")]
    pub direct: BTreeMap<u16, u64>,
    /// ... to ports past the first `DIRECT_PORTS_MAX` seen.
    pub direct_other: u64,
    /// DNS answers with an error code, and queries the relay couldn't send.
    pub dns_failures: u64,
}

/// Record changes, numbered across adapters (one `since` for all).
static SEQ: AtomicU64 = AtomicU64::new(0);

fn next_seq() -> u64 {
    SEQ.fetch_add(1, Ordering::Relaxed) + 1
}

/// Port keys as pairs: JSON map keys are strings, which a tagged enum
/// (`Reply`) won't read back as numbers.
mod port_counts {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(m: &BTreeMap<u16, u64>, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(m.iter())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<u16, u64>, D::Error> {
        Ok(Vec::<(u16, u64)>::deserialize(d)?.into_iter().collect())
    }
}

struct Diag {
    ring: VecDeque<Record>,
    next_id: u64,
    counts: Counts,
    names: HashMap<Ipv4Addr, String>,
    names_order: VecDeque<Ipv4Addr>,
    dns_failed: VecDeque<DnsFailure>,
}

struct Shared {
    nic: u8,
    /// Bumped when the setting changes: the NAT re-reads it then.
    gen: AtomicU64,
    settings: Mutex<Option<Arc<Settings>>>,
    diag: Mutex<Diag>,
}

/// One adapter's proxy setting and what it saw. Cheap to clone.
#[derive(Clone)]
pub struct Handle(Arc<Shared>);

impl std::fmt::Debug for Handle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("proxy::Handle").field("nic", &self.0.nic).field("on", &self.get().is_some()).finish()
    }
}

impl Default for Handle {
    fn default() -> Self {
        Handle::new(0)
    }
}

fn unix_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What the NAT last read of the setting.
#[derive(Debug, Default)]
pub(crate) struct Cached {
    gen: u64,
    pub cur: Option<Arc<Settings>>,
}

impl Handle {
    pub fn new(nic: u8) -> Handle {
        Handle(Arc::new(Shared {
            nic,
            gen: AtomicU64::new(1),
            settings: Mutex::new(None),
            diag: Mutex::new(Diag {
                ring: VecDeque::new(),
                next_id: 1,
                counts: Counts::default(),
                names: HashMap::new(),
                names_order: VecDeque::new(),
                dns_failed: VecDeque::new(),
            }),
        }))
    }

    pub fn nic(&self) -> u8 {
        self.0.nic
    }

    /// Proxy on (Some) or off. New connections follow; open ones stay as
    /// they are.
    pub fn set(&self, s: Option<Settings>) {
        *lock(&self.0.settings) = s.map(Arc::new);
        self.0.gen.fetch_add(1, Ordering::Release);
    }

    pub fn get(&self) -> Option<Arc<Settings>> {
        lock(&self.0.settings).clone()
    }

    /// The setting, re-read only when it changed (a load per packet).
    pub(crate) fn current<'a>(&self, c: &'a mut Cached) -> Option<&'a Arc<Settings>> {
        let g = self.0.gen.load(Ordering::Acquire);
        if g != c.gen {
            c.cur = self.get();
            c.gen = g;
        }
        c.cur.as_ref()
    }

    fn diag(&self) -> MutexGuard<'_, Diag> {
        lock(&self.0.diag)
    }

    /// A new proxied connection; its record's id.
    pub(crate) fn begin(&self, guest_port: u16, dst: SocketAddrV4) -> u64 {
        let mut d = self.diag();
        d.counts.proxied += 1;
        let id = d.next_id;
        d.next_id += 1;
        let r = Record {
            id,
            seq: next_seq(),
            nic: self.0.nic,
            start_ms: unix_ms(),
            guest_port,
            dst: dst.to_string(),
            name: dst.ip().to_string(),
            name_from: NameFrom::Ip,
            up: 0,
            down: 0,
            ms: 0,
            open: true,
            outcome: Outcome::Open,
            detail: String::new(),
            tls: String::new(),
        };
        if d.ring.len() >= RING_MAX {
            d.ring.pop_front();
        }
        d.ring.push_back(r);
        id
    }

    /// Change record `id` (if still in the ring). An outcome counts once,
    /// when it is first decided.
    pub(crate) fn update(&self, id: u64, f: impl FnOnce(&mut Record)) {
        let mut d = self.diag();
        let Some(front) = d.ring.front().map(|r| r.id) else { return };
        let Some(i) = id.checked_sub(front).map(|i| i as usize) else { return };
        let Some(r) = d.ring.get_mut(i) else { return };
        let seq = next_seq();
        let before = r.outcome;
        f(r);
        r.seq = seq;
        let after = r.outcome;
        if before == Outcome::Open && after != Outcome::Open {
            *d.counts.outcomes.entry(after.name().into()).or_default() += 1;
        }
    }

    /// The name DNS last gave this address, if any.
    pub(crate) fn name_of(&self, ip: Ipv4Addr) -> Option<String> {
        self.diag().names.get(&ip).cloned()
    }

    /// A DNS answer the relay passed to the guest.
    pub(crate) fn dns(&self, a: &dns::Answer) {
        let mut d = self.diag();
        if a.rcode != 0 {
            d.counts.dns_failures += 1;
            let name = a.name.clone().unwrap_or_else(|| "?".into());
            dns_failed(&mut d, name, dns::rcode_name(a.rcode).into());
            return;
        }
        let Some(name) = &a.name else { return };
        for ip in &a.addrs {
            if d.names.insert(*ip, name.clone()).is_none() {
                d.names_order.push_back(*ip);
                if d.names_order.len() > NAMES_MAX {
                    if let Some(old) = d.names_order.pop_front() {
                        d.names.remove(&old);
                    }
                }
            }
        }
    }

    /// The relay couldn't pass a query on.
    pub(crate) fn dns_unsent(&self, why: &str) {
        let mut d = self.diag();
        d.counts.dns_failures += 1;
        dns_failed(&mut d, "(any)".into(), why.into());
    }

    pub(crate) fn quic_blocked(&self) {
        self.diag().counts.quic_blocked += 1;
    }

    /// A new connection to a port the proxy doesn't take.
    pub(crate) fn direct(&self, port: u16) {
        let mut d = self.diag();
        let c = &mut d.counts;
        if let Some(n) = c.direct.get_mut(&port) {
            *n += 1;
        } else if c.direct.len() < DIRECT_PORTS_MAX {
            c.direct.insert(port, 1);
        } else {
            c.direct_other += 1;
        }
    }

    /// Records changed after `since` (at most `max`, the latest), and
    /// the newest seq of all adapters.
    pub fn log(&self, since: u64, max: usize) -> (Vec<Record>, u64) {
        let d = self.diag();
        let seq = SEQ.load(Ordering::Relaxed);
        let mut v: Vec<Record> = d.ring.iter().filter(|r| r.seq > since).cloned().collect();
        v.sort_by_key(|r| r.seq);
        if v.len() > max {
            v.drain(..v.len() - max);
        }
        (v, seq)
    }

    pub fn counts(&self) -> Counts {
        self.diag().counts.clone()
    }

    pub fn open_count(&self) -> usize {
        self.diag().ring.iter().filter(|r| r.open).count()
    }

    pub fn dns_failed(&self) -> Vec<DnsFailure> {
        self.diag().dns_failed.iter().cloned().collect()
    }
}

fn dns_failed(d: &mut Diag, name: String, why: String) {
    if let Some(f) = d.dns_failed.iter_mut().find(|f| f.name == name && f.why == why) {
        f.count += 1;
        return;
    }
    if d.dns_failed.len() >= DNS_FAILED_MAX {
        d.dns_failed.pop_front();
    }
    d.dns_failed.push_back(DnsFailure { name, why, count: 1 });
}

/// What the first guest bytes were.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Kind {
    #[default]
    Unknown,
    Tls,
    Http,
    Other,
}

/// What passed through a tunnel, as far as telling outcomes goes.
#[derive(Debug, Clone, Default)]
pub struct Observed {
    pub kind: Kind,
    pub port: u16,
    pub up: u64,
    pub down: u64,
    /// The guest's records, and the proxy's.
    pub client: tls::Records,
    pub server: tls::Records,
    /// The far side's first bytes (an HTTP status line).
    pub first_down: Vec<u8>,
}

impl Observed {
    pub fn guest_sent(&mut self, b: &[u8]) {
        self.up += b.len() as u64;
        if self.kind == Kind::Tls {
            self.client.feed(b);
        }
    }

    pub fn proxy_sent(&mut self, b: &[u8]) {
        self.down += b.len() as u64;
        if self.first_down.len() < FIRST_DOWN {
            let n = (FIRST_DOWN - self.first_down.len()).min(b.len());
            self.first_down.extend_from_slice(&b[..n]);
        }
        if self.kind == Kind::Tls {
            self.server.feed(b);
        }
    }

    /// TLS 1.3, from the ServerHello, or from encrypted records the server
    /// sent before the client finished (1.2 sends none then).
    pub fn tls13(&self) -> Option<bool> {
        if self.kind != Kind::Tls {
            return None;
        }
        match self.server.tls13 {
            Some(v) => Some(v),
            None if self.server.app > 0 && self.client.ccs == 0 && self.client.app == 0 => Some(true),
            None if self.server.handshake > 0 => Some(false),
            None => None,
        }
    }

    /// The outcome so far (`closed`: the connection is over) and why.
    pub fn classify(&self, closed: bool) -> (Outcome, String) {
        let open = |o: Outcome, d: String| if closed { (o, d) } else { (Outcome::Open, String::new()) };
        match self.kind {
            Kind::Tls => {
                let (c, s) = (&self.client, &self.server);
                if let Some((_, code)) = c.alert {
                    let what = format!("client sent TLS alert {code} {}", tls::alert_name(code));
                    return if tls::cert_alert(code) { (Outcome::CertRejected, what) } else { (Outcome::TlsFailed, what) };
                }
                if self.tls13() == Some(true) {
                    if c.app >= 2 || (c.app == 1 && c.first_app_len >= 40 && closed) {
                        return (Outcome::Intercepted, String::new());
                    }
                    if s.app > 0 {
                        let how = if c.app == 1 { "sent an encrypted alert" } else { "closed" };
                        return open(
                            Outcome::CertRejected,
                            format!("client {how} right after the certificate, sent no data (inferred, TLS 1.3)"),
                        );
                    }
                } else if c.app >= 1 {
                    return (Outcome::Intercepted, String::new());
                } else if s.handshake > 0 && c.ccs == 0 && s.alert.is_none() {
                    return open(Outcome::CertRejected, "client closed after the certificate without finishing (inferred)".into());
                }
                if let Some((_, code)) = s.alert {
                    return (
                        Outcome::UpstreamFailed,
                        format!("the proxy sent TLS alert {code} {}: it may not reach the site", tls::alert_name(code)),
                    );
                }
                if s.handshake == 0 && self.up > 0 {
                    return open(Outcome::UpstreamFailed, "the proxy hung up without answering the TLS handshake".into());
                }
                open(Outcome::NoData, String::new())
            }
            Kind::Http => {
                if self.down == 0 {
                    return open(Outcome::NoData, "no answer".into());
                }
                let line_end = self.first_down.iter().position(|&c| c == b'\r' || c == b'\n').unwrap_or(self.first_down.len());
                let line = http::printable(&self.first_down[..line_end], http::STATUS_MAX);
                match http::parse_reply(&self.first_down) {
                    http::Reply::Head { code: 502..=504, .. } => (Outcome::UpstreamFailed, line),
                    _ => (Outcome::Intercepted, line),
                }
            }
            Kind::Other if self.port == 443 => (Outcome::NotTls, String::new()),
            Kind::Other if self.up > 0 || self.down > 0 => open(Outcome::Tunneled, String::new()),
            _ => open(Outcome::NoData, String::new()),
        }
    }
}

/// Why connecting to the proxy failed, in words.
pub fn connect_error(e: &std::io::Error) -> String {
    use std::io::ErrorKind as K;
    match e.kind() {
        K::ConnectionRefused => "proxy refused the connection (nothing listening?)".into(),
        K::TimedOut => "proxy didn't answer (timed out)".into(),
        K::HostUnreachable | K::NetworkUnreachable => "no route to the proxy".into(),
        K::PermissionDenied => "the VMM's sandbox refused the proxy's address".into(),
        _ if e.raw_os_error() == Some(libc::EPERM) => "the VMM's sandbox refused the proxy's address".into(),
        _ => format!("proxy: {e}"),
    }
}

// ---- control requests ----------------------------------------------------

/// A request to the VMM about its proxy (control socket: one JSON line;
/// viewer: `ToVmm::Proxy`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// Proxy on. `nic`: one adapter (0-based); none: every NAT adapter.
    /// `url`: http://HOST:PORT; HOST a name only if the VMM may resolve
    /// it (send `addr` too: the IP:port the caller resolved). `ports`:
    /// "80,443" or "all"; `quic`: "block" or "allow". Unset: as before
    /// (or the defaults).
    Set {
        #[serde(default)]
        nic: Option<u8>,
        url: String,
        #[serde(default)]
        addr: Option<String>,
        #[serde(default)]
        ports: Option<String>,
        #[serde(default)]
        quic: Option<String>,
    },
    /// Proxy off.
    Off {
        #[serde(default)]
        nic: Option<u8>,
    },
    Status,
    /// Records changed after `since` (a seq), at most `max`.
    Log {
        #[serde(default)]
        since: u64,
        #[serde(default = "log_max")]
        max: u32,
    },
}

fn log_max() -> u32 {
    RING_MAX as u32
}

/// One adapter, for `status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Adapter {
    pub nic: u8,
    /// On NAT now (the proxy only works there).
    pub nat: bool,
    /// The proxy, when on: URL, the address used, ports, QUIC.
    pub url: Option<String>,
    pub addr: Option<String>,
    pub ports: Option<String>,
    pub quic: Option<String>,
    pub open: u32,
    pub counts: Counts,
    pub dns_failed: Vec<DnsFailure>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Status {
    pub adapters: Vec<Adapter>,
    /// Host loopback ports the VMM's sandbox lets it reach (a proxy on
    /// loopback must use one of these); None: all.
    pub loopback_ports: Option<Vec<u16>>,
    /// The sandbox allows connections out at all.
    pub nat_ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reply", rename_all = "snake_case")]
pub enum Reply {
    Status(Status),
    Log { records: Vec<Record>, seq: u64 },
    Error { why: String },
}

/// Most bytes of one request or reply line.
pub const LINE_MAX: usize = 1 << 20;

impl Adapter {
    pub fn of(h: &Handle, nat: bool) -> Adapter {
        let s = h.get();
        Adapter {
            nic: h.nic(),
            nat,
            url: s.as_ref().map(|s| s.url.clone()),
            addr: s.as_ref().map(|s| s.addr.to_string()),
            ports: s.as_ref().map(|s| s.ports.to_string()),
            quic: s.as_ref().map(|s| if s.block_quic { "block".into() } else { "allow".into() }),
            open: h.open_count() as u32,
            counts: h.counts(),
            dns_failed: h.dns_failed(),
        }
    }
}

/// Failures in records, grouped by outcome, detail and name; most
/// likely cause first, then most frequent.
pub fn failures(records: &[Record]) -> Vec<(Outcome, String, Vec<String>, u64)> {
    let mut g: BTreeMap<(Outcome, String), (BTreeMap<String, u64>, u64)> = BTreeMap::new();
    for r in records.iter().filter(|r| r.outcome.failed()) {
        let e = g.entry((r.outcome, r.detail.clone())).or_default();
        *e.0.entry(r.name.clone()).or_default() += 1;
        e.1 += 1;
    }
    let mut v: Vec<_> = g
        .into_iter()
        .map(|((o, d), (names, n))| {
            let mut names: Vec<_> = names.into_iter().collect();
            names.sort_by_key(|n| std::cmp::Reverse(n.1));
            (o, d, names.into_iter().take(5).map(|(n, _)| n).collect(), n)
        })
        .collect();
    v.sort_by(|a, b| a.0.rank().cmp(&b.0.rank()).then(b.3.cmp(&a.3)));
    v
}

#[cfg(test)]
mod tests;
