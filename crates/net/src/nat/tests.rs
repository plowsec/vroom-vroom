use super::*;
use mio::{Events, Poll};

const MAC: Mac = [2, 0, 0, 0, 0, 9];

fn drive(n: &mut Nat, poll: &mut Poll) {
    let mut events = Events::with_capacity(64);
    poll.poll(&mut events, Some(Duration::from_millis(2))).unwrap();
    for e in events.iter() {
        n.ready(e.token().0);
    }
    n.tick();
}

#[test]
fn fragmented_udp_round_trip_through_host_socket() {
    let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut cfg = NatConfig::new(MAC);
    cfg.dns_upstream = Some(server.local_addr().unwrap());
    let data: Vec<u8> = (0..8000).map(|i| (i % 251) as u8).collect();
    let expected = data.clone();
    let thread = std::thread::spawn(move || {
        let mut b = vec![0; 65535];
        let (len, peer) = server.recv_from(&mut b).unwrap();
        assert_eq!(&b[..len], expected);
        server.send_to(&b[..len], peer).unwrap();
    });
    let mut n = Nat::new(cfg).unwrap();
    let mut poll = Poll::new().unwrap();
    n.register(poll.registry()).unwrap();
    let frames = fragment_ipv4(build_udp(GATEWAY_MAC, MAC, (GUEST, 4444), (DNS, 53), &data), 1500, 123);
    for f in frames.iter().rev() {
        n.send_frame(f);
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut reassembly = fragment::Reassembly::default();
    let mut result = None;
    while Instant::now() < deadline && result.is_none() {
        drive(&mut n, &mut poll);
        while let Some(f) = n.recv_frame() {
            assert!(f.len() <= 1514);
            if let Some(complete) = reassembly.push(&f) {
                result = Some(complete);
            }
        }
    }
    thread.join().unwrap();
    let f = result.expect("fragmented reply");
    let ip = parse_ipv4(&f).unwrap();
    let u = parse_udp(ip.payload).unwrap();
    assert_eq!((ip.src, ip.dst, u.src_port, u.dst_port), (DNS, GUEST, 53, 4444));
    assert_eq!(u.payload, data);
}

#[test]
fn tcp_large_transfer_and_half_close() {
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    let mut cfg = NatConfig::new(MAC);
    cfg.dns_upstream = Some(server.local_addr().unwrap());
    let data: Vec<u8> = (0..300_000).map(|i| (i % 251) as u8).collect();
    let expected = data.clone();
    let thread = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut s = loop {
            match server.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(2))
                }
                Err(e) => panic!("accept: {e}"),
            }
        };
        s.set_nonblocking(false).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut received = Vec::new();
        s.read_to_end(&mut received).unwrap_or_else(|e| panic!("host read after {} bytes: {e}", received.len()));
        assert_eq!(received, expected);
        s.write_all(&received).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
    });
    let mut n = Nat::new(cfg).unwrap();
    let mut poll = Poll::new().unwrap();
    n.register(poll.registry()).unwrap();
    let mut pipe = Pipe::default();
    let mut icfg = IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(MAC)));
    icfg.random_seed = 123;
    let epoch = Instant::now();
    let mut iface = Interface::new(icfg, &mut pipe, smol_now(epoch));
    iface.update_ip_addrs(|a| {
        a.push(IpCidr::new(IpAddress::Ipv4(GUEST), 24)).unwrap();
    });
    iface.routes_mut().add_default_ipv4_route(GATEWAY).unwrap();
    let mut sockets = SocketSet::new(Vec::new());
    // The guest's end.
    let mut socket = tcp::Socket::new(tcp::SocketBuffer::new(vec![0u8; TCP_BUF]), tcp::SocketBuffer::new(vec![0u8; TCP_BUF]));
    socket.connect(iface.context(), (IpAddress::Ipv4(DNS), 53), 3456).unwrap();
    let handle = sockets.add(socket);
    let mut sent = 0;
    let mut received = Vec::new();
    let mut closed = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let s = sockets.get_mut::<tcp::Socket>(handle);
        if sent < data.len() && s.can_send() {
            sent += s.send_slice(&data[sent..]).unwrap();
        }
        if sent == data.len() && !closed {
            s.close();
            closed = true;
        }
        while s.can_recv() {
            s.recv(|b| {
                received.extend_from_slice(b);
                (b.len(), ())
            })
            .unwrap();
        }
        if received.len() == data.len() && !s.may_recv() {
            break;
        }
        iface.poll(smol_now(epoch), &mut pipe, &mut sockets);
        while let Some(f) = pipe.tx.pop_front() {
            n.send_frame(&f);
        }
        drive(&mut n, &mut poll);
        while let Some(f) = n.recv_frame() {
            pipe.rx.push_back(f);
        }
    }
    thread.join().unwrap();
    assert_eq!(sent, data.len());
    assert_eq!(received, data);
}

#[test]
fn echo_policy_ttl_and_spoofed_source() {
    let mut cfg = NatConfig::new(MAC);
    cfg.policy.block_private = true;
    let mut n = Nat::new(cfg).unwrap();
    let blocked = build_icmp(GATEWAY_MAC, MAC, GUEST, Ipv4Addr::new(192, 168, 1, 1), &[8, 0, 0, 0, 0, 1, 0, 2, 3]);
    n.send_frame(&blocked);
    let f = n.recv_frame().unwrap();
    let ip = parse_ipv4(&f).unwrap();
    assert_eq!(&ip.payload[..2], &[3, 13]);
    assert_eq!(checksum(0, ip.payload), 0);
    let mut ttl = build_icmp(GATEWAY_MAC, MAC, GUEST, Ipv4Addr::new(1, 1, 1, 1), &[8, 0, 0, 0, 0, 1, 0, 2, 3]);
    ttl[22] = 1;
    ttl[24..26].fill(0);
    let c = checksum(0, &ttl[14..34]);
    ttl[24..26].copy_from_slice(&c.to_be_bytes());
    n.send_frame(&ttl);
    let f = n.recv_frame().unwrap();
    assert_eq!(&parse_ipv4(&f).unwrap().payload[..2], &[11, 0]);
    assert!(n.pings.is_empty());
    let spoof = build_icmp(GATEWAY_MAC, MAC, Ipv4Addr::LOCALHOST, Ipv4Addr::new(1, 1, 1, 1), &[8, 0, 0, 0, 0, 1, 0, 2]);
    n.send_frame(&spoof);
    assert!(n.pings.is_empty());
    assert!(n.recv_frame().is_none());
}

#[test]
fn pending_connect_expires_and_refuses_guest() {
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = TcpStream::connect(server.local_addr().unwrap()).unwrap();
    let mut n = Nat::new(NatConfig::new(MAC)).unwrap();
    let key = FlowKey { guest_port: 123, dst: SocketAddrV4::new(DNS, 53) };
    let tok = n.alloc_token(Owner::Tcp);
    n.tcp_by_key.insert(key, tok);
    n.tcp.insert(
        tok,
        TcpConn {
            key: Some(key),
            stream,
            handle: None,
            pending_syn: Some((Vec::new(), 42)),
            to_host: Vec::new(),
            host_readable: false,
            host_eof: false,
            host_wr_closed: false,
            created: Instant::now() - CONNECT_TIMEOUT,
            buf: 0,
            proxied: None,
        },
    );
    n.tick();
    assert!(n.tcp.is_empty() && n.tcp_by_key.is_empty() && n.owners.is_empty());
    let f = n.recv_frame().unwrap();
    let t = parse_tcp(parse_ipv4(&f).unwrap().payload).unwrap();
    assert_eq!((t.ack, t.flags), (43, TCP_RST | TCP_ACK));
}

/// Opt-in real network test. Run the same exchange in a subprocess with the
/// production sandbox, since applying Seatbelt affects the entire process.
#[test]
#[ignore = "requires outbound ICMP and host permission for datagram ping sockets"]
fn sandboxed_external_echo() {
    if std::env::var_os("VROOM_PING_SANDBOX_CHILD").is_none() {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "nat::integration_tests::sandboxed_external_echo", "--ignored", "--nocapture"])
            .env("VROOM_PING_SANDBOX_CHILD", "1")
            .status()
            .unwrap();
        assert!(result.success());
        return;
    }
    let mut n = Nat::new(NatConfig::new(MAC)).unwrap();
    let mut poll = Poll::new().unwrap();
    n.register(poll.registry()).unwrap();
    vroom_sandbox::apply(&vroom_sandbox::Policy { network_outbound: true, ..Default::default() }).unwrap();
    let dst = Ipv4Addr::new(1, 1, 1, 1);
    // Large, odd-sized payload exercises fragmentation in both directions.
    let mut payload = vec![42; 4009];
    payload[..8].copy_from_slice(&[8, 0, 0, 0, 0x12, 0x34, 0, 7]);
    let fs = fragment_ipv4(build_icmp(GATEWAY_MAC, MAC, GUEST, dst, &payload), 1500, 87);
    for f in fs {
        n.send_frame(&f);
    }
    let mut reassembly = fragment::Reassembly::default();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        drive(&mut n, &mut poll);
        while let Some(f) = n.recv_frame() {
            let ip = parse_ipv4(&f).unwrap();
            if !ip.fragmented {
                panic!("unexpected ICMP {} code {}", ip.payload[0], ip.payload[1]);
            }
            if let Some(f) = reassembly.push(&f) {
                let ip = parse_ipv4(&f).unwrap();
                assert_eq!((ip.src, ip.dst, ip.proto), (dst, GUEST, PROTO_ICMP));
                assert_eq!(&ip.payload[..2], &[0, 0]);
                assert_eq!(&ip.payload[4..], &payload[4..]);
                assert_eq!(checksum(0, ip.payload), 0);
                assert!(n.pings.is_empty());
                return;
            }
        }
    }
    panic!("no echo reply under sandbox");
}

fn arp_for_gateway() -> Vec<u8> {
    let mut arp = Vec::new();
    arp.extend_from_slice(&[0xff; 6]);
    arp.extend_from_slice(&MAC);
    arp.extend_from_slice(&[0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1]);
    arp.extend_from_slice(&MAC);
    arp.extend_from_slice(&GUEST.octets());
    arp.extend_from_slice(&[0; 6]);
    arp.extend_from_slice(&GATEWAY.octets());
    arp
}

fn echo_request(seq: u8) -> Vec<u8> {
    let mut echo = vec![8, 0, 0, 0, 0x12, 0x34, 0, seq];
    echo.extend_from_slice(b"ping payload");
    let c = checksum(0, &echo);
    echo[2..4].copy_from_slice(&c.to_be_bytes());
    build_icmp(GATEWAY_MAC, MAC, GUEST, GATEWAY, &echo)
}

#[test]
fn a_batch_of_frames_is_handled_like_single_ones() {
    let mut n = Nat::new(NatConfig::new(MAC)).unwrap();
    n.send_frames(&[arp_for_gateway(), echo_request(1), echo_request(2), vec![0; 3]]);
    let seqs: Vec<u8> = std::iter::from_fn(|| n.recv_frame())
        .filter_map(|f| parse_ipv4(&f).filter(|ip| ip.proto == PROTO_ICMP).map(|ip| ip.payload[7]))
        .collect();
    assert_eq!(seqs, [1, 2]);
}

#[test]
fn gateway_answers_ping() {
    let mut n = Nat::new(NatConfig::new(MAC)).unwrap();
    // The guest asks for the gateway's MAC first, as a real one does.
    n.send_frame(&arp_for_gateway());
    while n.recv_frame().is_some() {}
    n.send_frame(&echo_request(1));
    let reply = std::iter::from_fn(|| n.recv_frame())
        .find(|f| parse_ipv4(f).is_some_and(|ip| ip.proto == PROTO_ICMP))
        .expect("echo reply");
    let ip = parse_ipv4(&reply).unwrap();
    assert_eq!((ip.src, ip.dst), (GATEWAY, GUEST));
    assert_eq!(ip.payload[0], 0);
    assert_eq!(&ip.payload[8..], b"ping payload");
}

#[test]
fn only_a_few_connections_get_big_buffers() {
    let mut n = Nat::new(NatConfig::new(MAC)).unwrap();
    let sizes: Vec<usize> = (0..MAX_BIG_BUFS + 4).map(|_| n.new_tcp_socket().1).collect();
    assert!(sizes[..MAX_BIG_BUFS].iter().all(|&s| s == TCP_BUF_BIG));
    assert!(sizes[MAX_BIG_BUFS..].iter().all(|&s| s == TCP_BUF));
    n.release_buf(TCP_BUF_BIG);
    n.release_buf(TCP_BUF);
    assert_eq!(n.new_tcp_socket().1, TCP_BUF_BIG);
    assert_eq!(n.new_tcp_socket().1, TCP_BUF);
}

// ---- the intercepting proxy ------------------------------------------------

/// A guest TCP/IP stack on the other end of a Nat.
struct Guest {
    n: Nat,
    poll: Poll,
    pipe: Pipe,
    iface: Interface,
    sockets: SocketSet<'static>,
    epoch: Instant,
    /// Frames the guest got that smoltcp doesn't take (ICMP errors).
    other: Vec<Vec<u8>>,
}

impl Guest {
    fn new(cfg: NatConfig) -> Guest {
        let mut n = Nat::new(cfg).unwrap();
        let poll = Poll::new().unwrap();
        n.register(poll.registry()).unwrap();
        let mut pipe = Pipe::default();
        let mut icfg = IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(MAC)));
        icfg.random_seed = 7;
        let epoch = Instant::now();
        let mut iface = Interface::new(icfg, &mut pipe, smol_now(epoch));
        iface.update_ip_addrs(|a| {
            a.push(IpCidr::new(IpAddress::Ipv4(GUEST), 24)).unwrap();
        });
        iface.routes_mut().add_default_ipv4_route(GATEWAY).unwrap();
        Guest { n, poll, pipe, iface, sockets: SocketSet::new(Vec::new()), epoch, other: Vec::new() }
    }

    fn connect(&mut self, dst: SocketAddrV4, port: u16) -> SocketHandle {
        let mut s = tcp::Socket::new(tcp::SocketBuffer::new(vec![0u8; TCP_BUF]), tcp::SocketBuffer::new(vec![0u8; TCP_BUF]));
        s.connect(self.iface.context(), (IpAddress::Ipv4(*dst.ip()), dst.port()), port).unwrap();
        self.sockets.add(s)
    }

    fn step(&mut self) {
        self.iface.poll(smol_now(self.epoch), &mut self.pipe, &mut self.sockets);
        while let Some(f) = self.pipe.tx.pop_front() {
            self.n.send_frame(&f);
        }
        drive(&mut self.n, &mut self.poll);
        while let Some(f) = self.n.recv_frame() {
            let tcp = parse_ipv4(&f).is_some_and(|ip| ip.proto == PROTO_TCP);
            if tcp || parse_arp(&f).is_some() {
                self.pipe.rx.push_back(f);
            } else {
                self.other.push(f);
            }
        }
    }

    fn sock(&mut self, h: SocketHandle) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut::<tcp::Socket>(h)
    }

    /// Run until `done` or 5 s.
    fn until(&mut self, mut done: impl FnMut(&mut Guest) -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            self.step();
            if done(self) {
                return true;
            }
        }
        false
    }

    fn read_all(&mut self, h: SocketHandle, into: &mut Vec<u8>) {
        let s = self.sock(h);
        while s.can_recv() {
            s.recv(|b| {
                into.extend_from_slice(b);
                (b.len(), ())
            })
            .unwrap();
        }
    }
}

/// A fake intercepting proxy: answers one CONNECT with `answer`, then
/// sends `then` and returns the CONNECT head and what came after it.
fn fake_proxy(answer: &'static [u8], then: Vec<u8>, read_after: usize) -> (SocketAddr, std::thread::JoinHandle<(String, Vec<u8>)>) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let t = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if s.read(&mut b).unwrap_or(0) == 0 {
                break;
            }
            head.push(b[0]);
        }
        s.write_all(answer).unwrap();
        let mut after = vec![0u8; read_after];
        let _ = s.read_exact(&mut after);
        s.write_all(&then).unwrap();
        // Keep it open a moment so the guest reads it all.
        std::thread::sleep(Duration::from_millis(300));
        (String::from_utf8_lossy(&head).into_owned(), after)
    });
    (addr, t)
}

fn with_proxy(addr: SocketAddr, ports: proxy::Ports) -> NatConfig {
    let mut cfg = NatConfig::new(MAC);
    cfg.proxy = proxy::Handle::new(2);
    cfg.proxy.set(Some(proxy::Settings { url: format!("http://{addr}"), addr, ports, block_quic: true }));
    cfg
}

const SITE: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(93, 184, 215, 14), 443);

#[test]
fn tls_goes_to_the_proxy_by_sni_and_a_tls12_alert_is_logged() {
    let hello = crate::proxy::tls::tests::hello("api.bank.example");
    // The proxy's ServerHello (TLS 1.2) and a certificate record.
    let mut flight = vec![22, 3, 3, 0, 42, 2, 0, 0, 38, 3, 3];
    flight.extend_from_slice(&[9; 32]);
    flight.extend_from_slice(&[0, 0xc0, 0x2f, 0]);
    flight.extend_from_slice(&[22, 3, 3, 0, 4, 11, 0, 0, 0]);
    let (addr, t) = fake_proxy(b"HTTP/1.1 200 Connection established\r\n\r\n", flight.clone(), hello.len());
    let cfg = with_proxy(addr, proxy::Ports::List(vec![80, 443]));
    let h = cfg.proxy.clone();
    let mut g = Guest::new(cfg);
    let c = g.connect(SITE, 40001);
    assert!(g.until(|g| g.sock(c).may_send()), "guest connected");
    g.sock(c).send_slice(&hello).unwrap();
    let mut got = Vec::new();
    assert!(g.until(|g| {
        g.read_all(c, &mut got);
        got.len() >= flight.len()
    }));
    assert_eq!(got, flight, "the proxy's bytes reach the guest");
    // unknown_ca, then the guest hangs up.
    g.sock(c).send_slice(&[21, 3, 3, 0, 2, 2, 48]).unwrap();
    g.sock(c).close();
    let (head, after) = t.join().unwrap();
    assert!(head.starts_with("CONNECT api.bank.example:443 HTTP/1.1\r\n"), "{head}");
    assert_eq!(after, hello, "the held ClientHello follows CONNECT");
    assert!(g.until(|g| { g.sock(c).state() == tcp::State::Closed || !h.log(0, 10).0[0].open }));
    let (log, _) = h.log(0, 10);
    let r = &log[0];
    assert_eq!((r.name.as_str(), r.name_from, r.dst.as_str(), r.nic), ("api.bank.example", proxy::NameFrom::Sni, "93.184.215.14:443", 2));
    assert!(g.until(|_| !h.log(0, 10).0[0].open), "closed: {:?}", h.log(0, 10).0);
    let r = &h.log(0, 10).0[0];
    assert_eq!(r.outcome, proxy::Outcome::CertRejected, "{r:?}");
    assert!(r.detail.contains("48 unknown_ca") && r.tls == "1.2", "{r:?}");
    assert_eq!(h.counts().outcomes.get("cert_rejected"), Some(&1));
}

#[test]
fn plain_http_by_host_header() {
    let req = b"GET /x HTTP/1.1\r\nHost: shop.example\r\n\r\n".to_vec();
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi".to_vec();
    let (addr, t) = fake_proxy(b"HTTP/1.1 200 OK\r\n\r\n", resp.clone(), req.len());
    let cfg = with_proxy(addr, proxy::Ports::List(vec![80, 443]));
    let h = cfg.proxy.clone();
    let mut g = Guest::new(cfg);
    let c = g.connect(SocketAddrV4::new(*SITE.ip(), 80), 40002);
    assert!(g.until(|g| g.sock(c).may_send()));
    g.sock(c).send_slice(&req).unwrap();
    let mut got = Vec::new();
    assert!(g.until(|g| {
        g.read_all(c, &mut got);
        got.len() >= resp.len()
    }));
    assert_eq!(got, resp);
    let (head, after) = t.join().unwrap();
    assert!(head.starts_with("CONNECT shop.example:80 "), "{head}");
    assert_eq!(after, req);
    let r = &h.log(0, 10).0[0];
    assert_eq!((r.outcome, r.name_from, r.detail.as_str()), (proxy::Outcome::Intercepted, proxy::NameFrom::Host, "HTTP/1.1 200 OK"));
}

#[test]
fn server_first_waits_then_uses_the_dns_name() {
    let (addr, t) = fake_proxy(b"HTTP/1.1 200 OK\r\n\r\n", b"220 hello\r\n".to_vec(), 0);
    let cfg = with_proxy(addr, proxy::Ports::All);
    let h = cfg.proxy.clone();
    h.dns(&proxy::dns::Answer { name: Some("mail.example".into()), rcode: 0, qtype: 1, addrs: vec![*SITE.ip()] });
    let mut g = Guest::new(cfg);
    let c = g.connect(SocketAddrV4::new(*SITE.ip(), 25), 40003);
    let t0 = Instant::now();
    let mut got = Vec::new();
    assert!(g.until(|g| {
        g.read_all(c, &mut got);
        !got.is_empty()
    }));
    assert!(t0.elapsed() >= crate::proxy::HELLO_WAIT, "waited for guest bytes first");
    assert_eq!(got, b"220 hello\r\n");
    let (head, _) = t.join().unwrap();
    assert!(head.starts_with("CONNECT mail.example:25 "), "{head}");
    assert_eq!(h.log(0, 10).0[0].name_from, proxy::NameFrom::Dns);
}

#[test]
fn proxy_refusal_and_proxy_down_reset_the_guest_and_say_why() {
    let (addr, t) = fake_proxy(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n", Vec::new(), 0);
    let cfg = with_proxy(addr, proxy::Ports::List(vec![443]));
    let h = cfg.proxy.clone();
    let mut g = Guest::new(cfg);
    let c = g.connect(SITE, 40004);
    assert!(g.until(|g| g.sock(c).may_send()));
    g.sock(c).send_slice(&crate::proxy::tls::tests::hello("a.example")).unwrap();
    assert!(g.until(|g| g.sock(c).state() == tcp::State::Closed), "reset");
    t.join().unwrap();
    let r = &h.log(0, 10).0[0];
    assert_eq!((r.outcome, r.detail.as_str(), r.open), (proxy::Outcome::ProxyRefused, "HTTP/1.1 407 Proxy Authentication Required", false));
    assert!(r.outcome.hint(&r.detail).contains("login"));

    // Nothing listening there any more.
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    h.set(Some(proxy::Settings { url: String::new(), addr: dead, ports: proxy::Ports::List(vec![443]), block_quic: true }));
    let c = g.connect(SITE, 40005);
    assert!(g.until(|g| g.sock(c).state() == tcp::State::Closed), "refused");
    let log = h.log(0, 10).0;
    let r = log.iter().find(|r| r.guest_port == 40005).unwrap();
    assert_eq!(r.outcome, proxy::Outcome::ProxyUnreachable, "{r:?}");
    assert!(r.detail.contains("refused"), "{r:?}");

    // A port forward with nothing behind it: accepts, then closes.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let fwd = l.local_addr().unwrap();
    let t = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let _ = s.read(&mut [0u8; 512]);
    });
    h.set(Some(proxy::Settings { url: String::new(), addr: fwd, ports: proxy::Ports::List(vec![443]), block_quic: true }));
    let c = g.connect(SITE, 40006);
    assert!(g.until(|g| g.sock(c).may_send()));
    g.sock(c).send_slice(&crate::proxy::tls::tests::hello("b.example")).unwrap();
    assert!(g.until(|g| g.sock(c).state() == tcp::State::Closed), "reset");
    t.join().unwrap();
    let log = h.log(0, 10).0;
    let r = log.iter().find(|r| r.guest_port == 40006).unwrap();
    assert_eq!(r.outcome, proxy::Outcome::ProxyUnreachable, "{r:?}");
}

#[test]
fn other_ports_go_direct_and_are_counted_quic_is_refused() {
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let cfg = with_proxy(dead, proxy::Ports::List(vec![80, 443]));
    let h = cfg.proxy.clone();
    let mut g = Guest::new(cfg);
    g.connect(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 8443), 40006);
    g.step();
    g.step();
    assert_eq!(h.counts().direct.get(&8443), Some(&1));
    assert_eq!(h.counts().proxied, 0);
    // QUIC: an ICMP error back, counted.
    let quic = build_udp(GATEWAY_MAC, MAC, (GUEST, 5000), (*SITE.ip(), 443), &[0xc0; 1200]);
    g.n.send_frame(&quic);
    g.step();
    let f = g.other.pop().expect("an ICMP error");
    let ip = parse_ipv4(&f).unwrap();
    assert_eq!((ip.proto, &ip.payload[..2]), (PROTO_ICMP, &[3u8, 13][..]));
    assert_eq!(h.counts().quic_blocked, 1);
    assert!(g.n.udp.is_empty());
    // Proxy off: as before, nothing counted.
    h.set(None);
    g.n.send_frame(&quic);
    g.step();
    assert_eq!(h.counts().quic_blocked, 1);
    assert_eq!(g.n.udp.len(), 1);
}

#[test]
fn a_guest_half_close_waits_for_the_answer() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let req = b"GET / HTTP/1.1\r\nHost: h.example\r\n\r\n".to_vec();
    let n = req.len();
    let t = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut head = [0u8; 256];
        let mut got = 0;
        while !head[..got].ends_with(b"\r\n\r\n") {
            got += s.read(&mut head[got..]).unwrap();
        }
        s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        let mut r = vec![0u8; n];
        s.read_exact(&mut r).unwrap();
        // Like mitmproxy: a client EOF before the answer drops it.
        s.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let eof = matches!(s.read(&mut [0u8; 1]), Ok(0));
        if !eof {
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").unwrap();
        }
        eof
    });
    let mut g = Guest::new(with_proxy(addr, proxy::Ports::List(vec![80])));
    let c = g.connect(SocketAddrV4::new(*SITE.ip(), 80), 40010);
    assert!(g.until(|g| g.sock(c).may_send()));
    g.sock(c).send_slice(&req).unwrap();
    g.sock(c).close();
    let mut got = Vec::new();
    assert!(g.until(|g| {
        g.read_all(c, &mut got);
        !got.is_empty()
    }));
    assert!(!t.join().unwrap(), "the proxy saw the FIN before it answered");
    assert!(got.starts_with(b"HTTP/1.1 200 OK"));
}
