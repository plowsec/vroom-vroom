use super::*;

fn rec(len: u16, ty: u8, body0: &[u8]) -> Vec<u8> {
    let mut r = vec![ty, 3, 3];
    r.extend_from_slice(&len.to_be_bytes());
    let mut body = body0.to_vec();
    body.resize(len as usize, 0);
    r.extend_from_slice(&body);
    r
}

fn server_hello(v13: bool) -> Vec<u8> {
    let mut b = vec![2, 0, 0, 0, 3, 3];
    b.extend_from_slice(&[1; 32]);
    b.push(0);
    b.extend_from_slice(&[0x13, 1, 0]);
    let ext: &[u8] = if v13 { &[0, 43, 0, 2, 3, 4] } else { &[0, 11, 0, 2, 1, 0] };
    b.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    b.extend_from_slice(ext);
    rec(b.len() as u16, tls::CT_HANDSHAKE, &b)
}

fn tls_obs() -> Observed {
    let mut o = Observed { kind: Kind::Tls, port: 443, ..Default::default() };
    o.guest_sent(&tls::tests::hello("a.example"));
    o
}

#[test]
fn tls12_alert_is_a_cert_rejection() {
    let mut o = tls_obs();
    o.proxy_sent(&server_hello(false));
    o.proxy_sent(&rec(900, tls::CT_HANDSHAKE, &[11]));
    assert_eq!(o.classify(false).0, Outcome::Open);
    o.guest_sent(&rec(2, tls::CT_ALERT, &[2, 48]));
    let (out, why) = o.classify(true);
    assert_eq!(out, Outcome::CertRejected);
    assert!(why.contains("48 unknown_ca"), "{why}");
    assert_eq!(o.tls13(), Some(false));
    // Another alert: TLS failed, not trust.
    let mut o = tls_obs();
    o.proxy_sent(&server_hello(false));
    o.guest_sent(&rec(2, tls::CT_ALERT, &[2, 40]));
    assert_eq!(o.classify(true).0, Outcome::TlsFailed);
}

#[test]
fn tls12_working() {
    let mut o = tls_obs();
    o.proxy_sent(&server_hello(false));
    o.guest_sent(&rec(1, tls::CT_CCS, &[1]));
    o.guest_sent(&rec(40, tls::CT_HANDSHAKE, &[]));
    o.guest_sent(&rec(100, tls::CT_APP, &[]));
    assert_eq!(o.classify(false).0, Outcome::Intercepted);
}

#[test]
fn tls13_inferred_rejection_and_success() {
    // Server flight, then the client hangs up: inferred, once closed.
    let mut o = tls_obs();
    o.proxy_sent(&server_hello(true));
    o.proxy_sent(&rec(1, tls::CT_CCS, &[1]));
    o.proxy_sent(&rec(2000, tls::CT_APP, &[]));
    assert_eq!(o.tls13(), Some(true));
    assert_eq!(o.classify(false).0, Outcome::Open);
    let (out, why) = o.classify(true);
    assert_eq!(out, Outcome::CertRejected);
    assert!(why.contains("inferred") && why.contains("closed"), "{why}");
    // An encrypted alert (one short record).
    o.guest_sent(&rec(1, tls::CT_CCS, &[1]));
    o.guest_sent(&rec(19, tls::CT_APP, &[]));
    let (out, why) = o.classify(true);
    assert_eq!(out, Outcome::CertRejected);
    assert!(why.contains("encrypted alert"), "{why}");
    // Finished and data: working.
    let mut o = tls_obs();
    o.proxy_sent(&server_hello(true));
    o.proxy_sent(&rec(2000, tls::CT_APP, &[]));
    o.guest_sent(&rec(53, tls::CT_APP, &[]));
    o.guest_sent(&rec(80, tls::CT_APP, &[]));
    assert_eq!(o.classify(false).0, Outcome::Intercepted);
    // Without the ServerHello's version: the server's early encrypted records tell.
    let mut o = tls_obs();
    o.proxy_sent(&rec(100, tls::CT_HANDSHAKE, &[0]));
    o.proxy_sent(&rec(2000, tls::CT_APP, &[]));
    assert_eq!(o.tls13(), Some(true));
}

#[test]
fn proxy_side_tls_failures() {
    let mut o = tls_obs();
    assert_eq!(o.classify(false).0, Outcome::Open);
    assert_eq!(o.classify(true).0, Outcome::UpstreamFailed, "hung up on the hello");
    o.proxy_sent(&rec(2, tls::CT_ALERT, &[2, 40]));
    let (out, why) = o.classify(true);
    assert_eq!(out, Outcome::UpstreamFailed);
    assert!(why.contains("alert 40"), "{why}");
}

#[test]
fn plain_and_other() {
    let mut o = Observed { kind: Kind::Http, port: 80, ..Default::default() };
    o.guest_sent(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(o.classify(true).0, Outcome::NoData);
    o.proxy_sent(b"HTTP/1.1 200 OK\r\nX: y\r\n\r\nbody");
    assert_eq!(o.classify(false), (Outcome::Intercepted, "HTTP/1.1 200 OK".into()));
    let mut o = Observed { kind: Kind::Http, port: 80, ..Default::default() };
    o.proxy_sent(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
    assert_eq!(o.classify(true).0, Outcome::UpstreamFailed);
    let o = Observed { kind: Kind::Other, port: 443, up: 5, ..Default::default() };
    assert_eq!(o.classify(false).0, Outcome::NotTls);
    let o = Observed { kind: Kind::Other, port: 22, up: 5, ..Default::default() };
    assert_eq!((o.classify(false).0, o.classify(true).0), (Outcome::Open, Outcome::Tunneled));
}

#[test]
fn ring_is_capped_and_seq_ordered() {
    let h = Handle::new(2);
    let dst: SocketAddrV4 = "1.2.3.4:443".parse().unwrap();
    let mut ids = Vec::new();
    for i in 0..RING_MAX + 10 {
        ids.push(h.begin(1000 + i as u16, dst));
    }
    let (all, seq) = h.log(0, usize::MAX);
    assert_eq!(all.len(), RING_MAX);
    assert_eq!(all[0].id, 11, "oldest dropped");
    assert_eq!(all[0].nic, 2);
    // Updating a dropped record does nothing; a kept one moves to the end.
    h.update(ids[0], |r| r.outcome = Outcome::Intercepted);
    h.update(ids[20], |r| {
        r.outcome = Outcome::CertRejected;
        r.open = false;
    });
    let (later, seq2) = h.log(seq, 10);
    assert!(seq2 > seq);
    assert_eq!(later.iter().map(|r| r.id).collect::<Vec<_>>(), [ids[20]]);
    assert_eq!(h.counts().outcomes.get("cert_rejected"), Some(&1));
    assert_eq!(h.counts().proxied, (RING_MAX + 10) as u64);
    // Counted once even if updated again.
    h.update(ids[20], |r| r.detail = "x".into());
    assert_eq!(h.counts().outcomes.get("cert_rejected"), Some(&1));
    assert_eq!(h.log(0, 3).0.len(), 3, "max");
}

#[test]
fn names_direct_ports_dns_failures_capped() {
    let h = Handle::new(0);
    for i in 0..(NAMES_MAX + 100) as u32 {
        let a = dns::Answer { name: Some(format!("h{i}.example")), rcode: 0, qtype: 1, addrs: vec![Ipv4Addr::from(0x0a00_0000 + i)] };
        h.dns(&a);
    }
    assert!(h.name_of(Ipv4Addr::from(0x0a00_0000)).is_none(), "oldest forgotten");
    assert_eq!(h.name_of(Ipv4Addr::from(0x0a00_0000 + NAMES_MAX as u32 + 99)).as_deref(), Some(&*format!("h{}.example", NAMES_MAX + 99)));
    assert!(h.diag().names.len() <= NAMES_MAX);
    for p in 0..200u16 {
        h.direct(1000 + p);
        h.direct(1000);
    }
    let c = h.counts();
    assert_eq!(c.direct.len(), DIRECT_PORTS_MAX);
    assert_eq!(c.direct[&1000], 201);
    assert_eq!(c.direct_other, 200 - DIRECT_PORTS_MAX as u64);
    for i in 0..40 {
        h.dns(&dns::Answer { name: Some(format!("n{i}.example")), rcode: 3, qtype: 1, addrs: vec![] });
        h.dns(&dns::Answer { name: Some("same.example".into()), rcode: 3, qtype: 1, addrs: vec![] });
    }
    let f = h.dns_failed();
    assert_eq!(f.len(), DNS_FAILED_MAX);
    assert_eq!(h.counts().dns_failures, 80);
}

#[test]
fn quic_blocking_follows_ports() {
    let s = |ports, block_quic| Settings { url: String::new(), addr: "127.0.0.1:8080".parse().unwrap(), ports, block_quic };
    assert!(s(Ports::List(vec![80, 443]), true).blocks_udp(443));
    assert!(!s(Ports::List(vec![80, 443]), true).blocks_udp(53));
    assert!(!s(Ports::List(vec![80, 443]), true).blocks_udp(5353));
    assert!(s(Ports::All, true).blocks_udp(443) && !s(Ports::All, true).blocks_udp(8443));
    assert!(!s(Ports::List(vec![443]), false).blocks_udp(443));
}

#[test]
fn failures_grouped_most_likely_first() {
    let h = Handle::new(0);
    let dst: SocketAddrV4 = "1.2.3.4:443".parse().unwrap();
    for (o, name) in [
        (Outcome::CertRejected, "a"),
        (Outcome::CertRejected, "a"),
        (Outcome::CertRejected, "b"),
        (Outcome::ProxyUnreachable, "c"),
        (Outcome::Intercepted, "d"),
    ] {
        let id = h.begin(1, dst);
        h.update(id, |r| {
            r.outcome = o;
            r.name = name.into();
        });
    }
    let f = failures(&h.log(0, 100).0);
    assert_eq!(f.len(), 2);
    assert_eq!((f[0].0, f[0].3), (Outcome::ProxyUnreachable, 1));
    assert_eq!((f[1].0, f[1].3, f[1].2.clone()), (Outcome::CertRejected, 3, vec!["a".to_string(), "b".to_string()]));
}

#[test]
fn requests_and_replies_as_json() {
    let r: Request = serde_json::from_str(r#"{"op":"set","url":"http://127.0.0.1:8080","ports":"all"}"#).unwrap();
    assert_eq!(r, Request::Set { nic: None, url: "http://127.0.0.1:8080".into(), addr: None, ports: Some("all".into()), quic: None });
    let r: Request = serde_json::from_str(r#"{"op":"log","since":5}"#).unwrap();
    assert_eq!(r, Request::Log { since: 5, max: RING_MAX as u32 });
    assert!(serde_json::from_str::<Request>(r#"{"op":"rm"}"#).is_err());
    let h = Handle::new(1);
    h.direct(8443);
    let st = Reply::Status(Status { adapters: vec![Adapter::of(&h, true)], loopback_ports: Some(vec![8080]), nat_ok: true });
    let j = serde_json::to_string(&st).unwrap();
    assert!(j.contains(r#""direct":[[8443,1]]"#), "{j}");
    assert_eq!(serde_json::from_str::<Reply>(&j).unwrap(), st, "status reads back");
    let back = serde_json::to_string(&Reply::Error { why: "x".into() }).unwrap();
    assert_eq!(back, r#"{"reply":"error","why":"x"}"#);
}
