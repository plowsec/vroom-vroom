//! Userspace NAT ("slirp"-style), unprivileged.
//!
//! The guest sees a /24 with a gateway (default 10.0.2.2) and a DNS relay
//! (default 10.0.2.3). We terminate its TCP connections in smoltcp and proxy them
//! over normal host sockets; UDP flows map to connected host UDP sockets.
//!
//! Policy (secure by default): the guest can reach the internet but NOT
//! the host's loopback services or own addresses, link-local, multicast or our own subnet.
//! Every table is capped so a hostile guest can't exhaust host memory.

mod fragment;
mod ping;
mod proxied;

/// Pure guest-input parsers, exposed for the fuzz targets only.
#[doc(hidden)]
pub mod fuzzing {
    pub use crate::dhcp::{handle as dhcp, Lease};

    #[derive(Default)]
    #[allow(missing_debug_implementations)]
    pub struct Reassembly(super::fragment::Reassembly);

    impl Reassembly {
        pub fn push(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
            self.0.push(frame)
        }
    }
}

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use mio::net::{TcpListener, TcpStream, UdpSocket};
use mio::{Interest, Registry, Token};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint};

use crate::packet::*;
use crate::proxy;
use crate::NetBackend;

/// Default addresses (10.0.2.0/24). The VM's `[identity]` can change them;
/// adapter N gets the next /24 up with the same host parts.
pub const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
pub const DNS: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);
pub const GUEST: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
const NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
pub const GATEWAY_MAC: Mac = [0x02, 0x42, 0x57, 0x4b, 0x00, 0x01];

const MAX_TCP: usize = 512;
const MAX_UDP: usize = 256;
const MAX_TO_GUEST: usize = 4096;
/// smoltcp buffers per TCP connection (each way). Their size is the TCP
/// window, and with the guest a few tens of microseconds away the window
/// is what limits throughput: 64 KiB caps a stream near 6 Gbit/s, 512 KiB
/// lets it run at 20. Only the first few connections get the big ones,
/// so a guest opening MAX_TCP connections still can't make us allocate
/// more than ~80 MiB.
const TCP_BUF: usize = 64 << 10;
const TCP_BUF_BIG: usize = 512 << 10;
const MAX_BIG_BUFS: usize = 16;
const UDP_IDLE: Duration = Duration::from_secs(60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Whether `dst` is one of this host's own addresses, asked now (they change while a VM runs).
/// Connecting a UDP socket sends nothing; the kernel picks `dst` itself as source when it is local.
/// No route: not ours. No bind (`connected_udp`): the sandbox refuses it (macOS) or kills us (Linux).
pub fn host_owns(dst: Ipv4Addr) -> io::Result<bool> {
    match connected_udp(SocketAddr::V4(SocketAddrV4::new(dst, 9))) {
        Ok(s) => Ok(s.local_addr()?.ip() == std::net::IpAddr::V4(dst)),
        Err(e) if matches!(e.kind(), io::ErrorKind::NetworkUnreachable | io::ErrorKind::HostUnreachable) => Ok(false),
        Err(e) => Err(e),
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NatPolicy {
    /// Let the guest reach host 127.0.0.1 through the gateway address.
    pub allow_host_loopback: bool,
    /// ... only on these ports (when not all of them).
    pub host_ports: Vec<u16>,
    /// Block RFC1918 / CGNAT destinations (isolate from the LAN).
    pub block_private: bool,
}

#[derive(Debug, Clone)]
pub struct TcpForward {
    pub host: SocketAddr,
    pub guest_port: u16,
}

#[derive(Debug, Clone)]
pub struct NatConfig {
    pub guest_mac: Mac,
    pub policy: NatPolicy,
    /// Where DNS queries to `dns` go. None = DNS disabled.
    pub dns_upstream: Option<SocketAddr>,
    pub forwards: Vec<TcpForward>,
    /// The guest's /24: its address, the gateway and the DNS relay (may be
    /// the gateway). One /24 per adapter, so a guest with two NICs routes
    /// sanely. The config checks they share a /24.
    pub guest: Ipv4Addr,
    pub gateway: Ipv4Addr,
    pub dns: Ipv4Addr,
    /// The gateway's MAC, as the guest's ARP table shows it.
    pub gateway_mac: Mac,
    /// Network and prefix length: datagrams the guest sends there come
    /// back to it, source and destination swapped.
    pub mirror: Option<(Ipv4Addr, u8)>,
    /// The adapter's intercepting proxy: its setting and its log.
    pub proxy: proxy::Handle,
}

impl NatConfig {
    pub fn new(guest_mac: Mac) -> Self {
        NatConfig {
            guest_mac,
            policy: NatPolicy::default(),
            dns_upstream: host_dns(),
            forwards: Vec::new(),
            guest: GUEST,
            gateway: GATEWAY,
            dns: DNS,
            gateway_mac: GATEWAY_MAC,
            mirror: None,
            proxy: proxy::Handle::default(),
        }
    }
}

/// First IPv4 nameserver from /etc/resolv.conf.
pub fn host_dns() -> Option<SocketAddr> {
    let s = std::fs::read_to_string("/etc/resolv.conf").ok()?;
    s.lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|v| v.trim().parse::<Ipv4Addr>().ok())
        .map(|ip| SocketAddr::V4(SocketAddrV4::new(ip, 53)))
        .next()
}

/// A UDP socket connected to `dst`, without an explicit bind: connect()
/// picks the ephemeral port. Keeps the sandbox free of "bind" rights, so a
/// compromised VMM can't open listening UDP ports.
fn connected_udp(dst: SocketAddr) -> io::Result<UdpSocket> {
    let domain = if dst.is_ipv4() { socket2::Domain::IPV4 } else { socket2::Domain::IPV6 };
    let s = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    s.set_nonblocking(true)?;
    s.connect(&dst.into())?;
    Ok(UdpSocket::from_std(s.into()))
}

/// smoltcp <-> frame queues.
#[derive(Default)]
struct Pipe {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

struct RxTok(Vec<u8>);
struct TxTok<'a>(&'a mut VecDeque<Vec<u8>>);

impl RxToken for RxTok {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for TxTok<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut b = vec![0u8; len];
        let r = f(&mut b);
        self.0.push_back(b);
        r
    }
}

impl Device for Pipe {
    type RxToken<'a> = RxTok;
    type TxToken<'a> = TxTok<'a>;

    fn receive(&mut self, _t: smoltcp::time::Instant) -> Option<(RxTok, TxTok<'_>)> {
        let f = self.rx.pop_front()?;
        Some((RxTok(f), TxTok(&mut self.tx)))
    }

    fn transmit(&mut self, _t: smoltcp::time::Instant) -> Option<TxTok<'_>> {
        (self.tx.len() < MAX_TO_GUEST).then_some(TxTok(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ethernet;
        c.max_transmission_unit = 1514;
        // Frames from the guest went through RAM, not a wire: checking
        // their checksums catches nothing (and a guest can send any bytes
        // with a right checksum anyway). Ours to the guest are computed.
        c.checksum.ipv4 = Checksum::Tx;
        c.checksum.tcp = Checksum::Tx;
        c.checksum.udp = Checksum::Tx;
        c.checksum.icmpv4 = Checksum::Tx;
        c
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    guest_port: u16,
    dst: SocketAddrV4,
}

struct TcpConn {
    key: Option<FlowKey>,
    stream: TcpStream,
    handle: Option<SocketHandle>,
    /// Outbound connect in progress; holds the guest's SYN to replay.
    pending_syn: Option<(Vec<u8>, u32)>,
    to_host: Vec<u8>,
    host_readable: bool,
    host_eof: bool,
    host_wr_closed: bool,
    created: Instant,
    /// Size of its smoltcp buffers (0 before it has a socket).
    buf: usize,
    /// Through the proxy.
    proxied: Option<Box<proxied::Proxied>>,
}

struct UdpFlow {
    key: FlowKey,
    sock: UdpSocket,
    last: Instant,
}

enum Owner {
    Tcp,
    Ping,
    Udp(FlowKey),
    Listener(usize),
}

pub struct Nat {
    cfg: NatConfig,
    guest_mac: Mac,
    to_guest: VecDeque<Vec<u8>>,
    pipe: Pipe,
    iface: Interface,
    sockets: SocketSet<'static>,
    epoch: Instant,
    registry: Option<Registry>,
    next_token: usize,
    owners: HashMap<usize, Owner>,
    tcp: HashMap<usize, TcpConn>,
    tcp_by_key: HashMap<FlowKey, usize>,
    udp: HashMap<FlowKey, (usize, UdpFlow)>,
    listeners: Vec<(TcpListener, u16)>,
    next_local_port: u16,
    fragments: fragment::Reassembly,
    next_ip_id: u16,
    pings: HashMap<usize, ping::Pending>,
    /// Reused buffer for reads from host sockets.
    scratch: Vec<u8>,
    /// Connections holding TCP_BUF_BIG buffers.
    big_bufs: usize,
    /// The proxy setting as last read.
    proxy_now: proxy::Cached,
}

impl std::fmt::Debug for Nat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Nat").field("tcp", &self.tcp.len()).field("udp", &self.udp.len()).finish()
    }
}

fn smol_now(epoch: Instant) -> smoltcp::time::Instant {
    smoltcp::time::Instant::from_micros(epoch.elapsed().as_micros() as i64)
}

impl Nat {
    pub fn new(cfg: NatConfig) -> io::Result<Nat> {
        let mut pipe = Pipe::default();
        let mut icfg = IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(cfg.gateway_mac)));
        let mut seed = [0u8; 8];
        getrandom::getrandom(&mut seed).map_err(|e| io::Error::other(e.to_string()))?;
        icfg.random_seed = u64::from_le_bytes(seed);
        let epoch = Instant::now();
        let mut iface = Interface::new(icfg, &mut pipe, smol_now(epoch));
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(cfg.gateway), 24));
        });
        let _ = iface.routes_mut().add_default_ipv4_route(cfg.gateway);
        // Accept TCP for any destination: that's how we proxy.
        iface.set_any_ip(true);
        let mut listeners = Vec::new();
        for f in &cfg.forwards {
            let l = TcpListener::bind(f.host)?;
            listeners.push((l, f.guest_port));
        }
        Ok(Nat {
            guest_mac: cfg.guest_mac,
            cfg,
            to_guest: VecDeque::new(),
            pipe,
            iface,
            sockets: SocketSet::new(Vec::new()),
            epoch,
            registry: None,
            next_token: 0,
            owners: HashMap::new(),
            tcp: HashMap::new(),
            tcp_by_key: HashMap::new(),
            udp: HashMap::new(),
            listeners,
            next_local_port: 40000,
            fragments: fragment::Reassembly::default(),
            next_ip_id: u16::from_le_bytes([seed[0], seed[1]]),
            pings: HashMap::new(),
            scratch: vec![0u8; 64 << 10],
            big_bufs: 0,
            proxy_now: proxy::Cached::default(),
        })
    }

    /// Where a guest destination really goes, or None if policy says no.
    fn resolve(&self, dst: Ipv4Addr, port: u16) -> Option<SocketAddr> {
        // DNS may share the gateway's address: port 53 goes upstream then.
        if dst == self.cfg.dns && port == 53 {
            return self.cfg.dns_upstream;
        }
        if dst == self.cfg.dns && dst != self.cfg.gateway {
            return None;
        }
        if dst == self.cfg.gateway {
            let p = &self.cfg.policy;
            return (p.allow_host_loopback || p.host_ports.contains(&port)).then(|| SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)));
        }
        let o = dst.octets();
        let in_subnet = o[..3] == self.cfg.gateway.octets()[..3];
        let cgnat = o[0] == 100 && (64..128).contains(&o[1]);
        if dst.is_loopback()
            || dst.is_unspecified()
            || dst.is_broadcast()
            || dst.is_multicast()
            || dst.is_link_local()
            || in_subnet
            || port == 0
        {
            return None;
        }
        if self.cfg.policy.block_private && (dst.is_private() || cgnat) {
            return None;
        }
        // The host's own LAN/VPN/bridge addresses reach its `*`-bound services: host loopback rules.
        // Unknown means no.
        if !self.cfg.policy.allow_host_loopback && host_owns(dst).unwrap_or(true) {
            return None;
        }
        Some(SocketAddr::V4(SocketAddrV4::new(dst, port)))
    }

    fn alloc_token(&mut self, owner: Owner) -> usize {
        let base = crate::TOKEN_BASE;
        let t = base + self.next_token;
        self.next_token += 1;
        self.owners.insert(t, owner);
        t
    }

    fn push_guest(&mut self, f: Vec<u8>) {
        let frames = if f.len() > 1514 {
            self.next_ip_id = self.next_ip_id.wrapping_add(1);
            fragment_ipv4(f, 1500, self.next_ip_id)
        } else {
            vec![f]
        };
        // Queue the whole datagram or none of it.
        if self.to_guest.len() + frames.len() <= MAX_TO_GUEST {
            self.to_guest.extend(frames);
        }
    }

    fn handle_arp(&mut self, frame: &[u8]) {
        let Some(a) = parse_arp(frame) else { return };
        // Only speak for our own two addresses. Answering for everything
        // (smoltcp any_ip) would break the guest's duplicate address checks.
        if a.target_ip == self.cfg.gateway || a.target_ip == self.cfg.dns {
            if a.op == 1 && a.target_ip == self.cfg.dns && self.cfg.dns != self.cfg.gateway {
                self.push_guest(arp_reply(&a, self.cfg.dns, self.cfg.gateway_mac));
                return;
            }
            self.pipe.rx.push_back(frame.to_vec());
        }
    }

    fn handle_dhcp(&mut self, eth: &Eth, payload: &[u8]) {
        let lease = crate::dhcp::Lease {
            client: self.cfg.guest,
            server: self.cfg.gateway,
            mask: NETMASK,
            router: Some(self.cfg.gateway),
            dns: Some(self.cfg.dns),
            seconds: 86400,
        };
        if let Some(reply) = crate::dhcp::handle(payload, &lease) {
            let f = build_udp(eth.src, self.cfg.gateway_mac, (self.cfg.gateway, 67), (Ipv4Addr::BROADCAST, 68), &reply);
            self.push_guest(f);
        }
    }

    fn handle_udp(&mut self, frame: &[u8], ip: &Ipv4<'_>, u: &Udp<'_>) {
        let key = FlowKey { guest_port: u.src_port, dst: SocketAddrV4::new(ip.dst, u.dst_port) };
        let is_dns = ip.dst == self.cfg.dns && u.dst_port == 53;
        if !is_dns && ip.dst != self.cfg.gateway {
            let h = self.cfg.proxy.clone();
            if h.current(&mut self.proxy_now).is_some_and(|s| s.blocks_udp(u.dst_port)) {
                // QUIC around the proxy: refused, so the client falls back to TCP.
                h.quic_blocked();
                if let Some((t, mut f)) = self.udp.remove(&key) {
                    if let Some(r) = &self.registry {
                        let _ = r.deregister(&mut f.sock);
                    }
                    self.owners.remove(&t);
                }
                self.error_to_guest(frame, 3, 13);
                return;
            }
        }
        if !self.udp.contains_key(&key) {
            let Some(real) = self.resolve(ip.dst, u.dst_port) else { return };
            if self.udp.len() >= MAX_UDP {
                self.expire_udp(true);
            }
            let Some(reg) = self.registry.as_ref().and_then(|r| r.try_clone().ok()) else { return };
            let mut sock = match connected_udp(real) {
                Ok(s) => s,
                Err(e) => {
                    if is_dns {
                        self.cfg.proxy.dns_unsent(&format!("upstream unreachable: {e}"));
                    }
                    return;
                }
            };
            let t = self.alloc_token(Owner::Udp(key));
            if reg.register(&mut sock, Token(t), Interest::READABLE).is_err() {
                self.owners.remove(&t);
                return;
            }
            self.udp.insert(key, (t, UdpFlow { key, sock, last: Instant::now() }));
        }
        if let Some((_, flow)) = self.udp.get_mut(&key) {
            flow.last = Instant::now();
            if let Err(e) = flow.sock.send(u.payload) {
                if is_dns && e.kind() != io::ErrorKind::WouldBlock {
                    self.cfg.proxy.dns_unsent(&format!("upstream unreachable: {e}"));
                }
            }
        }
    }

    fn udp_readable(&mut self, key: FlowKey) {
        let mut buf = std::mem::take(&mut self.scratch);
        buf.resize(65536, 0);
        let mut out = Vec::new();
        if let Some((_, flow)) = self.udp.get_mut(&key) {
            loop {
                match flow.sock.recv(&mut buf) {
                    Ok(n) => {
                        flow.last = Instant::now();
                        if *flow.key.dst.ip() == self.cfg.dns && flow.key.dst.port() == 53 {
                            // What the guest will think these addresses are called.
                            if let Some(a) = proxy::dns::answer(&buf[..n]) {
                                self.cfg.proxy.dns(&a);
                            }
                        }
                        if n <= 65507 {
                            out.push(build_udp(
                                self.guest_mac,
                                self.cfg.gateway_mac,
                                (*flow.key.dst.ip(), flow.key.dst.port()),
                                (self.cfg.guest, flow.key.guest_port),
                                &buf[..n],
                            ));
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
        self.scratch = buf;
        for f in out {
            self.push_guest(f);
        }
    }

    fn expire_udp(&mut self, force_one: bool) {
        let now = Instant::now();
        let mut dead: Vec<FlowKey> =
            self.udp.iter().filter(|(_, (_, f))| now - f.last > UDP_IDLE).map(|(k, _)| *k).collect();
        if dead.is_empty() && force_one {
            if let Some(k) = self.udp.iter().min_by_key(|(_, (_, f))| f.last).map(|(k, _)| *k) {
                dead.push(k);
            }
        }
        for k in dead {
            if let Some((t, mut f)) = self.udp.remove(&k) {
                if let Some(r) = &self.registry {
                    let _ = r.deregister(&mut f.sock);
                }
                self.owners.remove(&t);
            }
        }
    }

    fn handle_tcp(&mut self, frame: &[u8], ip: &Ipv4<'_>, t: &Tcp) {
        let key = FlowKey { guest_port: t.src_port, dst: SocketAddrV4::new(ip.dst, t.dst_port) };
        let is_syn = t.flags & TCP_SYN != 0 && t.flags & TCP_ACK == 0;
        if let Some(&tok) = self.tcp_by_key.get(&key) {
            let stale = self.tcp.get(&tok).is_some_and(|c| {
                c.handle.is_some_and(|h| {
                    matches!(self.sockets.get::<tcp::Socket>(h).state(), tcp::State::Closed | tcp::State::TimeWait)
                })
            });
            if !(is_syn && stale) {
                if let Some(c) = self.tcp.get_mut(&tok) {
                    if c.pending_syn.is_some() {
                        if is_syn {
                            c.pending_syn = Some((frame.to_vec(), t.seq));
                        }
                        return;
                    }
                }
                self.pipe.rx.push_back(frame.to_vec());
                return;
            }
            self.drop_tcp(tok);
        }
        if !is_syn {
            // No connection: let smoltcp answer with RST.
            self.pipe.rx.push_back(frame.to_vec());
            return;
        }
        let refuse = |nat: &mut Nat| {
            let rst = build_tcp_rst(
                nat.guest_mac,
                nat.cfg.gateway_mac,
                (ip.dst, t.dst_port),
                (ip.src, t.src_port),
                t.seq.wrapping_add(1),
            );
            nat.push_guest(rst);
        };
        if self.tcp.len() >= MAX_TCP {
            return refuse(self);
        }
        let Some(real) = self.resolve(ip.dst, t.dst_port) else { return refuse(self) };
        let Some(reg) = self.registry.as_ref().and_then(|r| r.try_clone().ok()) else { return };
        // Through the proxy: not the host aliases (loopback, DNS), which
        // stay governed by their own rules.
        let h = self.cfg.proxy.clone();
        let via = match h.current(&mut self.proxy_now) {
            Some(s) if ip.dst != self.cfg.gateway && ip.dst != self.cfg.dns => {
                if s.ports.contains(t.dst_port) {
                    Some(s.addr)
                } else {
                    h.direct(t.dst_port);
                    None
                }
            }
            _ => None,
        };
        let mut proxied = via.map(|_| Box::new(proxied::Proxied::new(h.begin(t.src_port, key.dst), key.dst)));
        let mut stream = match TcpStream::connect(via.unwrap_or(real)) {
            Ok(s) => s,
            Err(e) => {
                if let Some(mut p) = proxied.take() {
                    p.failed = Some(proxied::unreachable(&e));
                    p.finish(&h);
                }
                return refuse(self);
            }
        };
        let tok = self.alloc_token(Owner::Tcp);
        if reg.register(&mut stream, Token(tok), Interest::READABLE | Interest::WRITABLE).is_err() {
            self.owners.remove(&tok);
            return refuse(self);
        }
        self.tcp.insert(
            tok,
            TcpConn {
                key: Some(key),
                stream,
                handle: None,
                pending_syn: Some((frame.to_vec(), t.seq)),
                to_host: Vec::new(),
                host_readable: false,
                host_eof: false,
                host_wr_closed: false,
                created: Instant::now(),
                buf: 0,
                proxied,
            },
        );
        self.tcp_by_key.insert(key, tok);
    }

    /// A socket and the size of its buffers. Hand the size to the
    /// connection (or `release_buf` it), so big buffers are counted back.
    fn new_tcp_socket(&mut self) -> (tcp::Socket<'static>, usize) {
        let size = if self.big_bufs < MAX_BIG_BUFS {
            self.big_bufs += 1;
            TCP_BUF_BIG
        } else {
            TCP_BUF
        };
        let mut s = tcp::Socket::new(tcp::SocketBuffer::new(vec![0u8; size]), tcp::SocketBuffer::new(vec![0u8; size]));
        s.set_nagle_enabled(false);
        (s, size)
    }

    fn release_buf(&mut self, size: usize) {
        if size == TCP_BUF_BIG {
            self.big_bufs -= 1;
        }
    }

    /// Host side of an outbound connection became ready.
    fn tcp_event(&mut self, tok: usize) {
        let Some(c) = self.tcp.get_mut(&tok) else { return };
        c.host_readable = true;
        let Some((syn, seq)) = c.pending_syn.clone() else { return };
        let failed = match c.stream.take_error() {
            Ok(Some(e)) | Err(e) => Some(e),
            Ok(None) => match c.stream.peer_addr() {
                Ok(_) => None,
                Err(e) if e.kind() == io::ErrorKind::NotConnected => return,
                Err(e) => Some(e),
            },
        };
        let Some(key) = c.key else { return };
        match (&mut c.proxied, &failed) {
            (Some(p), Some(e)) => p.failed = Some(proxied::unreachable(e)),
            (Some(p), None) => p.connected(),
            _ => {}
        }
        if failed.is_some() {
            let rst = build_tcp_rst(
                self.guest_mac,
                self.cfg.gateway_mac,
                (*key.dst.ip(), key.dst.port()),
                (self.cfg.guest, key.guest_port),
                seq.wrapping_add(1),
            );
            self.push_guest(rst);
            self.drop_tcp(tok);
            return;
        }
        let (mut s, size) = self.new_tcp_socket();
        if let Some(c) = self.tcp.get_mut(&tok) {
            c.buf = size;
        }
        if s.listen(IpListenEndpoint { addr: Some(IpAddress::Ipv4(*key.dst.ip())), port: key.dst.port() }).is_err() {
            self.drop_tcp(tok);
            return;
        }
        let h = self.sockets.add(s);
        if let Some(c) = self.tcp.get_mut(&tok) {
            c.handle = Some(h);
            c.pending_syn = None;
        }
        self.pipe.rx.push_back(syn);
    }

    fn accept_forward(&mut self, idx: usize) {
        loop {
            let Some((l, guest_port)) = self.listeners.get(idx) else { return };
            let guest_port = *guest_port;
            let (mut stream, _) = match l.accept() {
                Ok(x) => x,
                Err(_) => return,
            };
            if self.tcp.len() >= MAX_TCP {
                continue;
            }
            let Some(reg) = self.registry.as_ref().and_then(|r| r.try_clone().ok()) else { return };
            let (mut s, size) = self.new_tcp_socket();
            let local = self.next_local_port;
            self.next_local_port = if local >= 60000 { 40000 } else { local + 1 };
            let remote = IpEndpoint::new(IpAddress::Ipv4(self.cfg.guest), guest_port);
            if s.connect(self.iface.context(), remote, (IpAddress::Ipv4(self.cfg.gateway), local)).is_err() {
                self.release_buf(size);
                continue;
            }
            let tok = self.alloc_token(Owner::Tcp);
            if reg.register(&mut stream, Token(tok), Interest::READABLE | Interest::WRITABLE).is_err() {
                self.owners.remove(&tok);
                self.release_buf(size);
                continue;
            }
            let h = self.sockets.add(s);
            self.tcp.insert(
                tok,
                TcpConn {
                    key: None,
                    stream,
                    handle: Some(h),
                    pending_syn: None,
                    to_host: Vec::new(),
                    host_readable: true,
                    host_eof: false,
                    host_wr_closed: false,
                    created: Instant::now(),
                    buf: size,
                    proxied: None,
                },
            );
        }
    }

    fn drop_tcp(&mut self, tok: usize) {
        if let Some(mut c) = self.tcp.remove(&tok) {
            if let Some(r) = &self.registry {
                let _ = r.deregister(&mut c.stream);
            }
            if let Some(h) = c.handle {
                self.sockets.get_mut::<tcp::Socket>(h).abort();
                self.sockets.remove(h);
            }
            if let Some(k) = c.key {
                self.tcp_by_key.remove(&k);
            }
            self.owners.remove(&tok);
            self.release_buf(c.buf);
            if let Some(p) = c.proxied {
                p.finish(&self.cfg.proxy);
            }
        }
    }

    /// Move bytes between smoltcp sockets and host streams.
    fn pump_tcp(&mut self) {
        let mut dead = Vec::new();
        let mut buf = std::mem::take(&mut self.scratch);
        buf.resize(64 << 10, 0);
        let ph = &self.cfg.proxy;
        for (&tok, c) in self.tcp.iter_mut() {
            let Some(h) = c.handle else { continue };
            let s = self.sockets.get_mut::<tcp::Socket>(h);
            match proxied::before_tunnel(c, s, ph, &mut buf) {
                proxied::Step::Go => {}
                proxied::Step::Wait => continue,
                proxied::Step::Dead => {
                    s.abort();
                    dead.push(tok);
                    continue;
                }
            }
            // guest -> host
            let start = c.to_host.len();
            while c.to_host.len() < c.buf && s.can_recv() {
                let room = c.buf - c.to_host.len();
                let r = s.recv(|b| {
                    let n = b.len().min(room);
                    c.to_host.extend_from_slice(&b[..n]);
                    (n, n)
                });
                if !matches!(r, Ok(n) if n > 0) {
                    break;
                }
            }
            if let Some(p) = c.proxied.as_mut() {
                if c.to_host.len() > start {
                    p.obs.guest_sent(&c.to_host[start..]);
                    p.check(ph);
                }
            }
            while !c.to_host.is_empty() {
                match c.stream.write(&c.to_host) {
                    Ok(0) => break,
                    Ok(n) => {
                        c.to_host.drain(..n);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        s.abort();
                        dead.push(tok);
                        break;
                    }
                }
            }
            let established_once =
                !matches!(s.state(), tcp::State::Listen | tcp::State::SynReceived | tcp::State::SynSent);
            if established_once
                && !s.may_recv()
                && c.to_host.is_empty()
                && !c.host_wr_closed
                && !c.proxied.as_mut().is_some_and(|p| p.hold_fin())
            {
                let _ = c.stream.shutdown(Shutdown::Write);
                c.host_wr_closed = true;
            }
            // host -> guest
            while c.host_readable && !c.host_eof && s.can_send() {
                let space = (s.send_capacity() - s.send_queue()).min(buf.len());
                if space == 0 {
                    break;
                }
                match c.stream.read(&mut buf[..space]) {
                    Ok(0) => {
                        c.host_eof = true;
                        s.close();
                    }
                    Ok(n) => {
                        let _ = s.send_slice(&buf[..n]);
                        if let Some(p) = c.proxied.as_mut() {
                            p.last_down = Instant::now();
                            p.obs.proxy_sent(&buf[..n]);
                            p.check(ph);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => c.host_readable = false,
                    Err(_) => {
                        s.abort();
                        dead.push(tok);
                        break;
                    }
                }
            }
            if matches!(s.state(), tcp::State::Closed | tcp::State::TimeWait) && established_once {
                dead.push(tok);
            }
        }
        self.scratch = buf;
        for t in dead {
            self.drop_tcp(t);
        }
    }

    fn expire_connects(&mut self) {
        let dead: Vec<_> = self
            .tcp
            .iter()
            .filter(|(_, c)| c.pending_syn.is_some() && c.created.elapsed() >= CONNECT_TIMEOUT)
            .map(|(&t, _)| t)
            .collect();
        for t in dead {
            if let Some(p) = self.tcp.get_mut(&t).and_then(|c| c.proxied.as_mut()) {
                p.failed = Some((proxy::Outcome::ProxyUnreachable, format!("proxy didn't take the connection in {} s", CONNECT_TIMEOUT.as_secs())));
            }
            if let Some(c) = self.tcp.get(&t) {
                if let (Some(k), Some((_, seq))) = (c.key, &c.pending_syn) {
                    self.push_guest(build_tcp_rst(
                        self.guest_mac,
                        self.cfg.gateway_mac,
                        (*k.dst.ip(), k.dst.port()),
                        (self.cfg.guest, k.guest_port),
                        seq.wrapping_add(1),
                    ));
                }
            }
            self.drop_tcp(t);
        }
    }

    fn poll_stack(&mut self) {
        for _ in 0..4 {
            let now = smol_now(self.epoch);
            self.iface.poll(now, &mut self.pipe, &mut self.sockets);
            self.pump_tcp();
            let now = smol_now(self.epoch);
            self.iface.poll(now, &mut self.pipe, &mut self.sockets);
            if self.pipe.rx.is_empty() {
                break;
            }
        }
        while let Some(f) = self.pipe.tx.pop_front() {
            self.push_guest(f);
        }
    }
}

fn arp_reply(req: &Arp, ip: Ipv4Addr, mac: Mac) -> Vec<u8> {
    let mut f = Vec::with_capacity(42);
    f.extend_from_slice(&req.sender_mac);
    f.extend_from_slice(&mac);
    f.extend_from_slice(&ETHERTYPE_ARP.to_be_bytes());
    f.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
    f.extend_from_slice(&mac);
    f.extend_from_slice(&ip.octets());
    f.extend_from_slice(&req.sender_mac);
    f.extend_from_slice(&req.sender_ip.octets());
    f
}

impl Nat {
    fn mirrored(&self, ip: Ipv4Addr) -> bool {
        self.cfg.mirror.is_some_and(|(net, len)| {
            let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
            u32::from(ip) & mask == u32::from(net) & mask
        })
    }

    /// Back to the guest as from the address it went to: MACs and IPv4
    /// addresses swapped (no checksum changes: the sums are the same).
    /// Fragments too, each on its own.
    fn mirror(&mut self, frame: &[u8]) {
        let mut f = frame.to_vec();
        f[0..6].copy_from_slice(&self.guest_mac);
        f[6..12].copy_from_slice(&self.cfg.gateway_mac);
        let (src, dst) = (ETH_HLEN + 12, ETH_HLEN + 16);
        let from: [u8; 4] = f[src..src + 4].try_into().expect("parsed IPv4 header");
        f.copy_within(dst..dst + 4, src);
        f[dst..dst + 4].copy_from_slice(&from);
        if self.to_guest.len() < MAX_TO_GUEST {
            self.to_guest.push_back(f);
        }
    }

    /// Take one guest frame in; the stack runs later (`poll_stack`).
    fn take_frame(&mut self, frame: &[u8]) {
        let Some(eth) = parse_eth(frame) else { return };
        if eth.src != self.guest_mac {
            return; // one configured guest per backend
        }
        match eth.ethertype {
            ETHERTYPE_ARP => self.handle_arp(frame),
            ETHERTYPE_IPV4 => {
                let Some(ip) = parse_ipv4(frame) else { return };
                if ip.src == self.cfg.guest && self.mirrored(ip.dst) {
                    self.mirror(frame);
                    return;
                }
                if ip.fragmented {
                    if eth.src == self.guest_mac && ip.src == self.cfg.guest {
                        if let Some(complete) = self.fragments.push(frame) {
                            self.take_frame(&complete);
                        }
                    }
                    return;
                }
                let dhcp = ip.proto == PROTO_UDP
                    && parse_udp(ip.payload).is_some_and(|u| u.src_port == 68 && u.dst_port == 67);
                if eth.src != self.guest_mac || (!dhcp && ip.src != self.cfg.guest) {
                    return;
                }
                if !dhcp && ip.ttl <= 1 && ip.dst != self.cfg.gateway && ip.dst != self.cfg.dns {
                    self.error_to_guest(frame, 11, 0);
                    return;
                }
                match ip.proto {
                    PROTO_UDP => {
                        if let Some(u) = parse_udp(ip.payload) {
                            if dhcp {
                                self.handle_dhcp(&eth, u.payload);
                            } else {
                                self.handle_udp(frame, &ip, &u);
                            }
                        }
                    }
                    PROTO_TCP => {
                        if let Some(t) = parse_tcp(ip.payload) {
                            self.handle_tcp(frame, &ip, &t);
                        }
                    }
                    PROTO_ICMP if ip.dst == self.cfg.gateway => self.pipe.rx.push_back(frame.to_vec()),
                    PROTO_ICMP => self.handle_ping(frame, &ip),
                    _ => {}
                }
            }
            _ => {} // IPv6 etc: not offered on the NAT network.
        }
    }
}

impl NetBackend for Nat {
    fn send_frame(&mut self, frame: &[u8]) {
        self.take_frame(frame);
        self.poll_stack();
    }

    fn send_frames(&mut self, frames: &[Vec<u8>]) {
        for f in frames {
            self.take_frame(f);
        }
        self.poll_stack();
    }

    fn recv_frame(&mut self) -> Option<Vec<u8>> {
        self.to_guest.pop_front()
    }

    fn register(&mut self, reg: &Registry) -> io::Result<()> {
        self.registry = Some(reg.try_clone()?);
        for i in 0..self.listeners.len() {
            let t = self.alloc_token(Owner::Listener(i));
            reg.register(&mut self.listeners[i].0, Token(t), Interest::READABLE)?;
        }
        // Flows that outlived a device reset (the guest re-activated the
        // NIC): back on the new poller under their old tokens.
        for (&t, c) in self.tcp.iter_mut() {
            let _ = reg.register(&mut c.stream, Token(t), Interest::READABLE | Interest::WRITABLE);
        }
        for (t, f) in self.udp.values_mut() {
            let _ = reg.register(&mut f.sock, Token(*t), Interest::READABLE);
        }
        for (&t, p) in self.pings.iter_mut() {
            let _ = reg.register(&mut p.sock, Token(t), Interest::READABLE);
        }
        Ok(())
    }

    fn deregister(&mut self, reg: &Registry) {
        for (l, _) in self.listeners.iter_mut() {
            let _ = reg.deregister(l);
        }
        self.owners.retain(|_, o| !matches!(o, Owner::Listener(_)));
        for c in self.tcp.values_mut() {
            let _ = reg.deregister(&mut c.stream);
        }
        for (_, f) in self.udp.values_mut() {
            let _ = reg.deregister(&mut f.sock);
        }
        for p in self.pings.values_mut() {
            let _ = reg.deregister(&mut p.sock);
        }
        self.registry = None;
    }

    fn ready(&mut self, token: usize) {
        if token == crate::RESUME_TOKEN {
            for c in self.tcp.values_mut() {
                c.host_readable = true;
            }
            let keys: Vec<FlowKey> = self.udp.keys().copied().collect();
            for k in keys {
                self.udp_readable(k);
            }
            let tokens: Vec<_> = self.pings.keys().copied().collect();
            for t in tokens {
                self.ping_readable(t);
            }
            for i in 0..self.listeners.len() {
                self.accept_forward(i);
            }
        } else {
            match self.owners.get(&token) {
                Some(Owner::Tcp) => self.tcp_event(token),
                Some(Owner::Ping) => self.ping_readable(token),
                Some(Owner::Udp(k)) => {
                    let k = *k;
                    self.udp_readable(k)
                }
                Some(Owner::Listener(i)) => {
                    let i = *i;
                    self.accept_forward(i)
                }
                None => {}
            }
        }
        self.poll_stack();
    }

    fn poll_delay(&mut self) -> Option<Duration> {
        let now = smol_now(self.epoch);
        let d = self.iface.poll_delay(now, &self.sockets).map(|d| Duration::from_micros(d.total_micros()));
        // A connection held for its first bytes or the proxy's answer has a deadline.
        let waiting = self.tcp.values().any(|c| c.proxied.as_ref().is_some_and(|p| p.waiting()));
        let cap = if waiting { Duration::from_millis(100) } else { Duration::from_secs(1) };
        Some(d.map_or(cap, |d| d.min(cap)))
    }

    fn tick(&mut self) {
        self.fragments.expire();
        self.expire_pings();
        self.expire_connects();
        self.expire_udp(false);
        self.poll_stack();
    }

    fn set_nat_policy(&mut self, p: &NatPolicy) -> bool {
        // Connections already open stay; the policy is checked on the
        // next one.
        self.cfg.policy = p.clone();
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nat() -> Nat {
        Nat::new(NatConfig::new([2, 0, 0, 0, 0, 9])).unwrap()
    }

    #[test]
    fn mirror_reflects_into_the_guest() {
        let mut cfg = NatConfig::new([2, 0, 0, 0, 0, 9]);
        cfg.mirror = Some((Ipv4Addr::new(10, 99, 0, 0), 24));
        let mut n = Nat::new(cfg).unwrap();
        let peer = Ipv4Addr::new(10, 99, 0, 7);
        let out = build_udp(GATEWAY_MAC, [2, 0, 0, 0, 0, 9], (GUEST, 51000), (peer, 7000), b"data");
        n.send_frame(&out);
        let back = n.recv_frame().expect("mirrored");
        let ip = parse_ipv4(&back).expect("valid IPv4, checksum included");
        assert_eq!((ip.src, ip.dst), (peer, GUEST));
        let udp = parse_udp(ip.payload).unwrap();
        assert_eq!((udp.src_port, udp.dst_port, udp.payload), (51000, 7000, &b"data"[..]));
        assert_eq!(&back[0..12], &[[2, 0, 0, 0, 0, 9], GATEWAY_MAC].concat()[..]);
        // Outside the mirror: NATed, not reflected.
        n.send_frame(&build_udp(GATEWAY_MAC, [2, 0, 0, 0, 0, 9], (GUEST, 51000), (Ipv4Addr::new(10, 98, 0, 7), 7000), b"x"));
        assert!(n.recv_frame().is_none());
    }

    #[test]
    fn policy() {
        let mut n = nat();
        assert!(n.resolve(Ipv4Addr::new(1, 1, 1, 1), 443).is_some());
        assert!(n.resolve(Ipv4Addr::LOCALHOST, 22).is_none());
        assert!(n.resolve(GATEWAY, 22).is_none());
        assert!(n.resolve(Ipv4Addr::new(10, 0, 2, 99), 22).is_none());
        assert!(n.resolve(Ipv4Addr::new(169, 254, 169, 254), 80).is_none());
        assert!(n.resolve(Ipv4Addr::new(224, 0, 0, 1), 80).is_none());
        assert!(n.resolve(DNS, 80).is_none());
        assert!(n.resolve(Ipv4Addr::new(192, 168, 1, 1), 80).is_some());
        n.cfg.policy.block_private = true;
        assert!(n.resolve(Ipv4Addr::new(192, 168, 1, 1), 80).is_none());
        n.cfg.policy.host_ports = vec![8000];
        assert_eq!(n.resolve(GATEWAY, 8000), Some("127.0.0.1:8000".parse().unwrap()));
        assert!(n.resolve(GATEWAY, 22).is_none(), "only the ports listed");
        assert!(n.resolve(Ipv4Addr::LOCALHOST, 8000).is_none());
        n.cfg.policy.allow_host_loopback = true;
        assert_eq!(n.resolve(GATEWAY, 22), Some("127.0.0.1:22".parse().unwrap()));
    }

    /// This host's address towards 192.0.2.1 (TEST-NET-1), if it has a non-loopback one.
    fn own_address() -> Option<Ipv4Addr> {
        let s = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
        s.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
        match s.local_addr().ok()?.ip() {
            std::net::IpAddr::V4(a) if !a.is_loopback() && !a.is_unspecified() => Some(a),
            _ => None,
        }
    }

    #[test]
    fn own_addresses_are_host_loopback() {
        let Some(me) = own_address() else {
            eprintln!("skipped: host has only loopback");
            return;
        };
        let mut n = nat();
        assert!(host_owns(me).unwrap());
        assert!(!host_owns(Ipv4Addr::new(1, 1, 1, 1)).unwrap_or(true));
        assert!(n.resolve(me, 22).is_none(), "{me} is this host");
        assert!(n.resolve(Ipv4Addr::new(1, 1, 1, 1), 443).is_some());
        n.cfg.policy.host_ports = vec![22];
        assert!(n.resolve(me, 22).is_none(), "host_ports: gateway alias only");
        n.cfg.policy.allow_host_loopback = true;
        assert_eq!(n.resolve(me, 22), Some(SocketAddr::V4(SocketAddrV4::new(me, 22))));
    }

    /// The same inside the VMM's sandbox, which allows no bind: the check
    /// must still tell ours from theirs (an error there refuses every flow).
    /// In a child, as a sandbox is for the whole process.
    #[cfg(target_os = "macos")]
    #[test]
    fn own_address_check_works_in_the_sandbox() {
        const ME: &str = "nat::tests::own_address_check_works_in_the_sandbox";
        if std::env::var_os("VROOM_NAT_SB_CHILD").is_none() {
            let st = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", ME, "--nocapture", "--test-threads=1"])
                .env("VROOM_NAT_SB_CHILD", "1")
                .status()
                .unwrap();
            assert!(st.success());
            return;
        }
        let me = own_address();
        let n = nat();
        vroom_sandbox::apply(&vroom_sandbox::Policy { network_outbound: true, ..Default::default() }).unwrap();
        assert!(std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).is_err(), "the sandbox allows no bind");
        assert!(!host_owns(Ipv4Addr::new(1, 1, 1, 1)).unwrap(), "a remote address, no error");
        assert!(n.resolve(Ipv4Addr::new(1, 1, 1, 1), 443).is_some(), "the internet stays reachable");
        if let Some(me) = me {
            // Seatbelt's "localhost" covers our own addresses: the probe itself is refused.
            assert!(host_owns(me).unwrap_or(true));
            assert!(n.resolve(me, 22).is_none(), "{me} is this host");
        }
    }

    #[test]
    fn dhcp_and_arp() {
        let mut n = nat();
        // DHCP discover from the guest.
        let mut d = vec![0u8; 240];
        d[0] = 1;
        d[1] = 1;
        d[2] = 6;
        d[236..240].copy_from_slice(&[99, 130, 83, 99]);
        d.extend_from_slice(&[53, 1, 1, 255]);
        let f = build_udp([0xff; 6], [2, 0, 0, 0, 0, 9], (Ipv4Addr::UNSPECIFIED, 68), (Ipv4Addr::BROADCAST, 67), &d);
        n.send_frame(&f);
        let r = n.recv_frame().unwrap();
        let ip = parse_ipv4(&r).unwrap();
        let u = parse_udp(ip.payload).unwrap();
        assert_eq!(u.dst_port, 68);
        assert_eq!(&u.payload[16..20], &GUEST.octets());

        // ARP for gateway: answered. ARP for a random IP (guest DAD): ignored.
        let arp = |target: Ipv4Addr| {
            let mut f = vec![0xff; 6];
            f.extend_from_slice(&[2, 0, 0, 0, 0, 9]);
            f.extend_from_slice(&[0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 9, 10, 0, 2, 15]);
            f.extend_from_slice(&[0; 6]);
            f.extend_from_slice(&target.octets());
            f
        };
        n.send_frame(&arp(GATEWAY));
        let r = n.recv_frame().expect("arp reply for gateway");
        assert_eq!(parse_arp(&r).unwrap().op, 2);
        n.send_frame(&arp(Ipv4Addr::new(10, 0, 2, 15)));
        assert!(n.recv_frame().is_none());
        n.send_frame(&arp(DNS));
        assert_eq!(parse_arp(&n.recv_frame().unwrap()).unwrap().sender_ip, DNS);
    }

    #[test]
    fn configured_addresses() {
        // Home router look: DNS on the gateway, vendor MAC.
        let gw = Ipv4Addr::new(192, 168, 1, 1);
        let mut cfg = NatConfig::new([2, 0, 0, 0, 0, 9]);
        cfg.guest = Ipv4Addr::new(192, 168, 1, 100);
        cfg.gateway = gw;
        cfg.dns = gw;
        cfg.gateway_mac = [0x00, 0x1b, 0x21, 1, 2, 3];
        cfg.dns_upstream = Some("9.9.9.9:53".parse().unwrap());
        let mut n = Nat::new(cfg).unwrap();

        let mut d = vec![0u8; 240];
        d[0] = 1;
        d[1] = 1;
        d[2] = 6;
        d[236..240].copy_from_slice(&[99, 130, 83, 99]);
        d.extend_from_slice(&[53, 1, 1, 255]);
        n.send_frame(&build_udp([0xff; 6], [2, 0, 0, 0, 0, 9], (Ipv4Addr::UNSPECIFIED, 68), (Ipv4Addr::BROADCAST, 67), &d));
        let r = n.recv_frame().unwrap();
        assert_eq!(&r[6..12], &[0x00, 0x1b, 0x21, 1, 2, 3]);
        let ip = parse_ipv4(&r).unwrap();
        assert_eq!(ip.src, gw);
        let u = parse_udp(ip.payload).unwrap();
        assert_eq!(&u.payload[16..20], &[192, 168, 1, 100]);
        for opt in [[3u8, 4, 192, 168, 1, 1], [6, 4, 192, 168, 1, 1]] {
            assert!(u.payload.windows(6).any(|w| w == opt), "option {}", opt[0]);
        }

        // ARP for the gateway: our MAC.
        let mut a = vec![0xff; 6];
        a.extend_from_slice(&[2, 0, 0, 0, 0, 9]);
        a.extend_from_slice(&[0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 9, 192, 168, 1, 100]);
        a.extend_from_slice(&[0; 6]);
        a.extend_from_slice(&gw.octets());
        n.send_frame(&a);
        let r = parse_arp(&n.recv_frame().expect("arp reply")).unwrap();
        assert_eq!((r.op, r.sender_mac, r.sender_ip), (2, [0x00, 0x1b, 0x21, 1, 2, 3], gw));

        // Port 53 on the shared address is DNS, the rest is the gateway.
        assert_eq!(n.resolve(gw, 53), Some("9.9.9.9:53".parse().unwrap()));
        assert!(n.resolve(gw, 22).is_none());
        assert!(n.resolve(Ipv4Addr::new(192, 168, 1, 50), 80).is_none(), "own /24");
        assert!(n.resolve(Ipv4Addr::new(10, 0, 2, 99), 22).is_some());
        n.cfg.policy.allow_host_loopback = true;
        assert_eq!(n.resolve(gw, 22), Some("127.0.0.1:22".parse().unwrap()));
    }

    #[test]
    fn fuzz_garbage_frames() {
        let mut n = nat();
        let mut x: u32 = 12345;
        for len in 0..600 {
            let mut f = vec![0u8; len];
            for b in f.iter_mut() {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                *b = x as u8;
            }
            if len > 14 {
                f[12] = 0x08;
                f[13] = if len % 2 == 0 { 0x00 } else { 0x06 };
            }
            n.send_frame(&f);
        }
    }
}

#[cfg(test)]
mod live {
    use super::*;
    use mio::{Events, Poll};

    /// Needs network: `cargo test -p vroom-net live -- --ignored`
    #[test]
    #[ignore]
    fn first_dns_query_answers() {
        let mut n = Nat::new(NatConfig::new([2, 0, 0, 0, 0, 9])).unwrap();
        let mut poll = Poll::new().unwrap();
        n.register(poll.registry()).unwrap();
        // DNS query for example.com A, id 0x1234.
        let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in ["example", "com"] {
            q.push(l.len() as u8);
            q.extend_from_slice(l.as_bytes());
        }
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        let f = build_udp(GATEWAY_MAC, [2, 0, 0, 0, 0, 9], (GUEST, 5555), (DNS, 53), &q);
        let t0 = Instant::now();
        n.send_frame(&f);
        let mut events = Events::with_capacity(8);
        while t0.elapsed() < Duration::from_secs(3) {
            poll.poll(&mut events, Some(Duration::from_millis(50))).unwrap();
            for e in events.iter() {
                n.ready(e.token().0);
            }
            if let Some(r) = n.recv_frame() {
                let ip = parse_ipv4(&r).unwrap();
                let u = parse_udp(ip.payload).unwrap();
                assert_eq!(&u.payload[..2], &[0x12, 0x34]);
                eprintln!("answer after {:?}", t0.elapsed());
                return;
            }
        }
        panic!("no DNS answer in 3s");
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod integration_tests;
