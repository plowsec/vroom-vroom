//! The intercepting proxy in an Android window: the bar button's state,
//! its popover (address, on/off, ports, Check, trust the CA, recent
//! failures by cause) and what it writes to the VM file.
//!
//! The VMM answers `ToVmm::Proxy` (JSON, `vroom_net::proxy::Request`)
//! with `ToViewer::Proxy` (`Reply`): we ask for its status and new
//! records every couple of seconds while the proxy is on or the popover
//! open. Everything from the VMM is data: parsed, bounded, cleaned.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

use slint::{ModelRc, VecModel};
use vroom_config::{GuestOs, NetKind, ProxyPorts, VmConfig};
use vroom_display::ToVmm;
use vroom_net::proxy::{self, doctor, Outcome, Record, Reply, Request, Status};

use super::{clean, with, Console};
use crate::ProxyCause;

/// How often the VMM is asked.
const POLL: Duration = Duration::from_secs(2);
/// Records kept (the most recent).
const KEEP: usize = 2000;
/// Records looked at for the button's state: the latest ones.
const RECENT: usize = 40;
/// Records the popover's causes come from: the latest ones (a fixed
/// problem drops out).
const CAUSES_FROM: usize = 300;
/// The site Check tries through the proxy.
const PROBE: &str = "example.com";

/// The bar button, in a word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Glance {
    Off,
    /// On, nothing through it yet.
    On,
    Intercepting,
    /// The latest connections fail: why, in a word or two.
    Failing(&'static str),
}

/// A failure's name on the button.
fn short(o: Outcome) -> &'static str {
    match o {
        Outcome::ProxyUnreachable => "unreachable",
        Outcome::ProxyRefused => "refused",
        Outcome::CertRejected => "cert rejected",
        Outcome::UpstreamFailed => "upstream",
        Outcome::TlsFailed => "TLS failed",
        Outcome::NotTls => "not TLS",
        _ => "",
    }
}

/// The button's state from the VMM's status and its latest records
/// (oldest first). The most recent finished connection says it: a
/// failure there is what the tester sees now.
pub(super) fn glance(st: &Status, records: &[Record], restart: bool) -> Glance {
    let on = st.adapters.iter().any(|a| a.url.is_some() && a.nat);
    if !on {
        return Glance::Off;
    }
    if restart || !st.nat_ok {
        return Glance::Failing("restart VM");
    }
    // The latest that says something: finished (not empty), or open
    // with data back through the proxy (a long-lived tunnel works).
    let last = records.iter().rev().take(RECENT).find(|r| if r.open { r.down > 0 } else { r.outcome != Outcome::NoData });
    if let Some(r) = last {
        return if r.outcome.failed() { Glance::Failing(short(r.outcome)) } else { Glance::Intercepting };
    }
    let ever = st.adapters.iter().any(|a| a.counts.outcomes.get("intercepted").is_some_and(|n| *n > 0));
    if ever {
        Glance::Intercepting
    } else {
        Glance::On
    }
}

/// One cause of trouble for the popover's list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Cause {
    pub title: String,
    pub names: String,
    pub hint: String,
    pub count: u64,
    pub severe: bool,
}

/// Recent failures grouped by cause (most likely first), then traffic
/// that went around the proxy, QUIC blocked and names that didn't resolve.
pub(super) fn causes(st: &Status, records: &[Record]) -> Vec<Cause> {
    let mut out: Vec<Cause> = proxy::failures(records)
        .into_iter()
        .take(8)
        .map(|(o, detail, names, n)| Cause {
            title: if detail.is_empty() { short(o).to_string() } else { format!("{}: {}", short(o), clean(&detail)) },
            names: names.iter().map(|n| clean(n)).collect::<Vec<_>>().join(", "),
            hint: if o == Outcome::CertRejected {
                "Trust the proxy's CA (below). Still rejected with the CA in: the app pins its certificate.".into()
            } else {
                o.hint(&detail).to_string()
            },
            count: n,
            severe: o.rank() <= 2,
        })
        .collect();
    let mut direct: BTreeMap<u16, u64> = BTreeMap::new();
    let (mut quic, mut other) = (0, 0);
    let mut dns: BTreeMap<String, u64> = BTreeMap::new();
    for a in st.adapters.iter().filter(|a| a.url.is_some()) {
        for (p, n) in &a.counts.direct {
            *direct.entry(*p).or_default() += n;
        }
        quic += a.counts.quic_blocked;
        other += a.counts.direct_other;
        for d in &a.dns_failed {
            *dns.entry(clean(&d.name)).or_default() += d.count;
        }
    }
    let mut direct: Vec<_> = direct.into_iter().filter(|(p, _)| *p != 53).collect();
    direct.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    for (p, n) in direct.into_iter().take(4) {
        out.push(Cause { title: format!("port {p} not proxied"), names: String::new(), hint: format!("Went around the proxy. Add {p} to the ports, or proxy all ports."), count: n, severe: false });
    }
    if other > 0 {
        out.push(Cause { title: "other ports not proxied".into(), names: String::new(), hint: "Went around the proxy.".into(), count: other, severe: false });
    }
    if quic > 0 {
        out.push(Cause { title: "QUIC blocked".into(), names: String::new(), hint: "Apps fall back to TCP, through the proxy.".into(), count: quic, severe: false });
    }
    let mut dns: Vec<_> = dns.into_iter().collect();
    dns.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    if !dns.is_empty() {
        let n = dns.iter().map(|d| d.1).sum();
        out.push(Cause { title: "DNS failed".into(), names: dns.iter().take(5).map(|d| d.0.clone()).collect::<Vec<_>>().join(", "), hint: "The name doesn't resolve on this Mac.".into(), count: n, severe: false });
    }
    out
}

/// Why the running VM can't use the proxy at `addr` until it restarts:
/// its sandbox allows the loopback port it was started with only.
pub(super) fn restart_why(st: &Status, addr: Option<SocketAddr>) -> Option<String> {
    if !st.nat_ok {
        return Some("Restart the VM: it started without outside connections allowed.".into());
    }
    let a = addr?;
    let allowed = st.loopback_ports.as_ref()?;
    (a.ip().is_loopback() && !allowed.contains(&a.port())).then(|| match allowed.as_slice() {
        [] => format!("Restart the VM to use port {}: its sandbox allowed no loopback proxy at start.", a.port()),
        l => format!("Restart the VM to use port {}: its sandbox allows {} (set at start).", a.port(), l.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")),
    })
}

/// The proxy's address as an IP: the VMM's sandbox can't resolve
/// names. Blocking for a name: off the UI thread.
fn resolve(url: &str) -> Result<SocketAddr, String> {
    let (host, port) = vroom_config::proxy_addr(url).map_err(|e| e.to_string())?;
    let h = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = h.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    (h, port).to_socket_addrs().map_err(|e| format!("{h}: {e}"))?.next().ok_or_else(|| format!("{h}: no address"))
}

/// The popover's fields, as the VM file has them (the first NAT
/// adapter's proxy; the popover sets every NAT adapter's).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Fields {
    pub url: String,
    pub on: bool,
    /// 0: 80 and 443, 1: all, 2: a list.
    pub ports: i32,
    pub list: String,
}

pub(super) fn fields(c: &VmConfig) -> Fields {
    let p = c.nets.iter().filter(|n| n.mode == NetKind::Nat).find_map(|n| n.proxy.clone());
    match p {
        None => Fields { url: crate::edit::DEFAULT_PROXY.into(), ..Fields::default() },
        Some(p) => Fields {
            url: p.url.clone(),
            on: p.enabled,
            ports: match &p.ports {
                ProxyPorts::All => 1,
                ProxyPorts::List(l) if *l == [80, 443] => 0,
                _ => 2,
            },
            list: match &p.ports {
                ProxyPorts::List(l) => l.iter().map(u16::to_string).collect::<Vec<_>>().join(","),
                ProxyPorts::All => String::new(),
            },
        },
    }
}

/// The popover's change to the VM file: every NAT adapter.
pub(super) fn apply_fields(c: &mut VmConfig, what: &str, v: &str) -> Result<(), String> {
    let nat: Vec<usize> = c.nets.iter().enumerate().filter(|(_, n)| n.mode == NetKind::Nat).map(|(i, _)| i).collect();
    if nat.is_empty() {
        return Err("no NAT adapter: the proxy works on NAT only".into());
    }
    for i in nat {
        crate::edit::set(c, &format!("net.{i}.{what}"), v, None)?;
    }
    Ok(())
}

/// The proxy's state in a window.
#[derive(Default)]
pub(super) struct ProxyView {
    pub status: Option<Status>,
    records: BTreeMap<u64, Record>,
    seq: u64,
    asked: Option<Instant>,
    /// The address the VMM was told (resolved), for the restart check.
    addr: Option<SocketAddr>,
    checking: bool,
    /// A replies arrived since the popover was last drawn.
    dirty: bool,
}

impl ProxyView {
    fn recent(&self) -> Vec<Record> {
        self.records.values().cloned().collect()
    }

    fn take(&mut self, records: Vec<Record>, seq: u64) {
        for r in records {
            self.records.insert(r.id, r);
        }
        while self.records.len() > KEEP {
            let Some(k) = self.records.keys().next().copied() else { break };
            self.records.remove(&k);
        }
        self.seq = self.seq.max(seq);
    }
}

impl Console {
    fn proxy_send(&mut self, r: &Request) {
        if let Ok(j) = serde_json::to_string(r) {
            self.io.borrow_mut().send(ToVmm::Proxy(j));
        }
    }

    /// Ask the VMM how its proxy is (from `tick`).
    pub(super) fn proxy_tick(&mut self, now: Instant) {
        if self.phone.is_none() || self.state != crate::VmState::Running {
            return;
        }
        let Some(p) = self.proxy.as_mut() else { return };
        if p.asked.is_some_and(|t| now.duration_since(t) < POLL) {
            return;
        }
        p.asked = Some(now);
        let on = p.status.as_ref().is_some_and(|s| s.adapters.iter().any(|a| a.url.is_some()));
        let since = p.seq;
        self.proxy_send(&Request::Status);
        if on || self.win.get_proxy_open() {
            self.proxy_send(&Request::Log { since, max: 500 });
        }
    }

    /// A reply from the VMM.
    pub(super) fn proxy_reply(&mut self, j: &str) {
        let Some(p) = self.proxy.as_mut() else { return };
        match serde_json::from_str::<Reply>(j) {
            Ok(Reply::Status(s)) => p.status = Some(s),
            Ok(Reply::Log { records, seq }) => p.take(records, seq),
            Ok(Reply::Error { why }) => {
                let why = clean(&why);
                self.win.set_proxy_error(why.into());
            }
            Err(e) => log::warn!("{}: proxy reply: {e}", self.name),
        }
        if let Some(p) = self.proxy.as_mut() {
            p.dirty = true;
        }
        self.proxy_show();
    }

    /// The button, and the popover when open.
    fn proxy_show(&mut self) {
        let Some(p) = self.proxy.as_mut() else { return };
        p.dirty = false;
        let st = p.status.clone().unwrap_or_default();
        let recs = p.recent();
        let restart = restart_why(&st, p.addr);
        let g = glance(&st, &recs, restart.is_some());
        let (state, label) = match &g {
            Glance::Off => (0, String::new()),
            Glance::On => (1, String::new()),
            Glance::Intercepting => (2, String::new()),
            Glance::Failing(w) => (3, w.to_string()),
        };
        self.win.set_proxy_state(state);
        self.win.set_proxy_label(label.into());
        let open = st.adapters.iter().map(|a| a.open).sum::<u32>();
        let done: u64 = st.adapters.iter().filter(|a| a.url.is_some()).map(|a| a.counts.proxied).sum();
        self.win.set_proxy_summary(
            match g {
                Glance::Off => "Off: the guest's traffic goes straight out.".into(),
                Glance::On => "On. Nothing through it yet.".into(),
                _ => format!("{done} connections to it, {open} open."),
            }
            .into(),
        );
        self.win.set_proxy_note(restart.unwrap_or_default().into());
        if self.win.get_proxy_open() {
            let rows: Vec<ProxyCause> = causes(&st, &recs[recs.len().saturating_sub(CAUSES_FROM)..])
                .into_iter()
                .map(|c| ProxyCause { title: c.title.into(), names: c.names.into(), hint: c.hint.into(), count: c.count.min(i32::MAX as u64) as i32, severe: c.severe })
                .collect();
            self.win.set_proxy_causes(ModelRc::new(VecModel::from(rows)));
        }
    }

    /// The popover opens: its fields from the VM file.
    fn proxy_open(&mut self) {
        let f = VmConfig::load_raw(&self.path).map(|c| fields(&c)).unwrap_or_default();
        self.win.set_proxy_url(f.url.into());
        self.win.set_proxy_on(f.on);
        self.win.set_proxy_ports(f.ports);
        self.win.set_proxy_list(f.list.into());
        self.win.set_proxy_error("".into());
        self.win.set_proxy_open(true);
        if let Some(p) = self.proxy.as_mut() {
            p.asked = None;
        }
        self.proxy_tick(Instant::now());
        self.proxy_show();
    }

    /// The popover's controls ("proxy.on", "proxy.url=...", ...).
    pub(super) fn proxy_command(&mut self, cmd: &str) {
        if self.proxy.is_none() {
            return;
        }
        let (what, v) = cmd.split_once('=').unwrap_or((cmd, ""));
        let edit = |c: &mut Console, k: &str, v: &str| {
            let r = super::netmenu::edit_file(&c.path, |cfg| apply_fields(cfg, k, v));
            match r {
                Ok(()) => {
                    c.win.set_proxy_error("".into());
                    c.proxy_apply();
                    true
                }
                Err(e) => {
                    c.win.set_proxy_error(clean(&e).into());
                    false
                }
            }
        };
        match what {
            "proxy-menu" => self.proxy_open(),
            "proxy.close" => self.win.set_proxy_open(false),
            "proxy.toggle" => {
                // On: the address typed (or the usual one) first.
                let on = !self.win.get_proxy_on();
                let url = self.win.get_proxy_url().to_string();
                if on && !url.trim().is_empty() && !edit(self, "proxy_url", url.trim()) {
                    return;
                }
                if edit(self, "proxy", if on { "true" } else { "false" }) {
                    self.win.set_proxy_on(on);
                }
            }
            "proxy.url" => {
                let url = v.trim().to_string();
                if url.is_empty() {
                    self.win.set_proxy_error("An address: http://HOST:PORT".into());
                } else if edit(self, "proxy_url", &url) {
                    self.win.set_proxy_url(url.into());
                }
            }
            "proxy.ports" => {
                let n = v.parse::<i32>().unwrap_or(0).clamp(0, 2);
                if edit(self, "proxy_ports", &n.to_string()) {
                    let f = VmConfig::load_raw(&self.path).map(|c| fields(&c)).unwrap_or_default();
                    self.win.set_proxy_ports(f.ports);
                    self.win.set_proxy_list(f.list.into());
                }
            }
            "proxy.list" => {
                if edit(self, "proxy_list", v) {
                    let f = VmConfig::load_raw(&self.path).map(|c| fields(&c)).unwrap_or_default();
                    self.win.set_proxy_list(f.list.into());
                }
            }
            "proxy.check" => self.proxy_check(),
            "proxy.trust" => self.proxy_trust(),
            _ => {}
        }
    }

    /// The VM file's proxy to the running VM: on (address resolved here)
    /// or off, adapter by adapter.
    pub(super) fn proxy_apply(&mut self) {
        if self.proxy.is_none() {
            return;
        }
        let Ok(cfg) = VmConfig::load_raw(&self.path) else { return };
        let map = self.net.map.clone();
        let nic_of = |i: usize| -> Option<u8> {
            match &map {
                Some(m) => m.get(i).copied().flatten(),
                None => u8::try_from(i).ok(),
            }
        };
        let mut jobs = Vec::new();
        for (i, n) in cfg.nets.iter().enumerate() {
            let Some(nic) = nic_of(i) else { continue };
            if n.mode != NetKind::Nat {
                continue;
            }
            match n.proxy.as_ref().filter(|p| p.enabled) {
                Some(p) => jobs.push((nic, Some(p.clone()))),
                None => jobs.push((nic, None)),
            }
        }
        let key = self.key.clone();
        std::thread::spawn(move || {
            let mut msgs = Vec::new();
            let mut addr = None;
            let mut err = None;
            for (nic, p) in jobs {
                let r = match p {
                    None => Request::Off { nic: Some(nic) },
                    Some(p) => match resolve(&p.url) {
                        Ok(a) => {
                            addr = Some(a);
                            Request::Set {
                                nic: Some(nic),
                                url: p.url.clone(),
                                addr: Some(a.to_string()),
                                ports: Some(match &p.ports {
                                    ProxyPorts::All => "all".into(),
                                    ProxyPorts::List(l) => l.iter().map(u16::to_string).collect::<Vec<_>>().join(","),
                                }),
                                quic: Some(if p.quic == vroom_config::ProxyQuic::Allow { "allow" } else { "block" }.into()),
                            }
                        }
                        Err(e) => {
                            err = Some(e);
                            continue;
                        }
                    },
                };
                if let Ok(j) = serde_json::to_string(&r) {
                    msgs.push(j);
                }
            }
            let _ = slint::invoke_from_event_loop(move || {
                with(&key, |c| {
                    for j in msgs {
                        c.io.borrow_mut().send(ToVmm::Proxy(j));
                    }
                    if let Some(p) = c.proxy.as_mut() {
                        p.addr = addr;
                        p.asked = None;
                    }
                    if let Some(e) = err {
                        c.win.set_proxy_error(clean(&e).into());
                    }
                    c.proxy_tick(Instant::now());
                });
            });
        });
    }

    /// Check: the proxy itself, from this Mac (address, port, CONNECT,
    /// its CA), off the UI thread.
    fn proxy_check(&mut self) {
        let Some(p) = self.proxy.as_mut() else { return };
        if p.checking {
            return;
        }
        let url = self.win.get_proxy_url().to_string();
        let (host, port) = match vroom_config::proxy_addr(url.trim()) {
            Ok(x) => x,
            Err(e) => return self.win.set_proxy_error(clean(&e.to_string()).into()),
        };
        p.checking = true;
        self.win.set_proxy_checking(true);
        self.win.set_proxy_check("".into());
        let key = self.key.clone();
        std::thread::spawn(move || {
            let r = doctor::run(&host, port, PROBE);
            let text = check_text(&r);
            let _ = slint::invoke_from_event_loop(move || {
                with(&key, |c| {
                    if let Some(p) = c.proxy.as_mut() {
                        p.checking = false;
                    }
                    c.win.set_proxy_checking(false);
                    c.win.set_proxy_check(text.into());
                });
            });
        });
    }

    /// "Trust the proxy's CA in Android": `vroom android pentest VM
    /// --json` (fetches the proxy's CA, installs it as a system CA).
    fn proxy_trust(&mut self) {
        if self.win.get_proxy_trusting() {
            return;
        }
        self.win.set_proxy_trusting(true);
        self.win.set_proxy_check("".into());
        self.job(super::phone::Job {
            what: "Trusting the proxy's CA".into(),
            args: vec!["pentest".into(), self.path.clone().into_os_string(), "--json".into()],
            timeout: Duration::from_secs(300),
            done: Box::new(|c, o| {
                c.win.set_proxy_trusting(false);
                let text = if o.ok || !o.stdout.trim().is_empty() {
                    pentest_text(&o.stdout)
                } else if o.stderr.contains("unrecognized subcommand") || o.stderr.contains("unexpected argument") {
                    "Needs `vroom android pentest` (not in this build of vroom).".into()
                } else {
                    String::new()
                };
                let text = if text.is_empty() { format!("Failed: {}", o.why()) } else { text };
                c.win.set_proxy_check(text.into());
            }),
        });
    }
}

/// Check's report, a line per check.
fn check_text(r: &doctor::Report) -> String {
    let mut out = Vec::new();
    for c in r.checks.iter().take(12) {
        let mark = match c.verdict {
            doctor::Verdict::Ok => "✓",
            doctor::Verdict::Warn => "!",
            doctor::Verdict::Fail => "✗",
            doctor::Verdict::Info => "·",
        };
        let mut l = format!("{mark} {}", clean(&c.line));
        if !c.hint.is_empty() && c.verdict != doctor::Verdict::Ok {
            l.push_str(&format!(" ({})", clean(&c.hint)));
        }
        out.push(l);
    }
    out.join("\n")
}

/// `vroom android pentest --json`'s answer as lines: JSON lines, or an
/// array, of steps (what/step, verdict/ok, line/text/detail, hint/next). Any
/// other text: its last lines.
pub(super) fn pentest_text(s: &str) -> String {
    use serde_json::Value;
    let mut items: Vec<Value> = Vec::new();
    match serde_json::from_str::<Value>(s.trim()) {
        Ok(Value::Array(a)) => items = a,
        Ok(Value::Object(o)) => match o.get("steps").or_else(|| o.get("checks")) {
            Some(Value::Array(a)) => items = a.clone(),
            _ => items.push(Value::Object(o)),
        },
        _ => {
            for l in s.lines() {
                if let Ok(v @ Value::Object(_)) = serde_json::from_str::<Value>(l) {
                    items.push(v);
                }
            }
        }
    }
    if items.is_empty() {
        let lines: Vec<&str> = s.lines().filter(|l| !l.trim().is_empty()).collect();
        return lines[lines.len().saturating_sub(6)..].iter().map(|l| clean(l)).collect::<Vec<_>>().join("\n");
    }
    let str_of = |v: &Value, ks: &[&str]| ks.iter().find_map(|k| v.get(*k).and_then(|x| x.as_str()).map(str::to_string)).unwrap_or_default();
    items
        .iter()
        .take(16)
        .map(|v| {
            let verdict = str_of(v, &["verdict", "status"]).to_ascii_lowercase();
            let ok = v.get("ok").and_then(Value::as_bool);
            let mark = match (verdict.as_str(), ok) {
                ("ok" | "pass" | "done", _) | (_, Some(true)) => "✓",
                ("fail" | "error" | "failed", _) | (_, Some(false)) => "✗",
                ("warn" | "warning", _) => "!",
                _ => "·",
            };
            let what = str_of(v, &["what", "step", "name"]);
            let line = str_of(v, &["line", "text", "detail", "message"]);
            let hint = str_of(v, &["hint", "next"]);
            let mut l = format!("{mark} {}", clean(&[what, line].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(": ")));
            if !hint.is_empty() && mark != "✓" {
                l.push_str(&format!(" ({})", clean(&hint)));
            }
            l
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The window has a proxy button (Android VMs with a NAT adapter).
pub(super) fn wanted(cfg: &VmConfig) -> bool {
    cfg.guest_os() == GuestOs::Android && cfg.nets.iter().any(|n| n.mode == NetKind::Nat)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vroom_net::proxy::{Adapter, Counts, NameFrom};

    fn rec(id: u64, o: Outcome, detail: &str, name: &str) -> Record {
        Record {
            id,
            seq: id,
            nic: 0,
            start_ms: id,
            guest_port: 443,
            dst: "1.2.3.4:443".into(),
            name: name.into(),
            name_from: NameFrom::Sni,
            up: 0,
            down: 0,
            ms: 1,
            open: false,
            outcome: o,
            detail: detail.into(),
            tls: String::new(),
        }
    }

    fn status(on: bool) -> Status {
        Status {
            adapters: vec![Adapter { nic: 0, nat: true, url: on.then(|| "http://127.0.0.1:8080".into()), addr: None, ports: None, quic: None, open: 0, counts: Counts::default(), dns_failed: vec![] }],
            loopback_ports: Some(vec![8080]),
            nat_ok: true,
        }
    }

    #[test]
    fn the_button_says_the_latest() {
        assert_eq!(glance(&status(false), &[], false), Glance::Off);
        assert_eq!(glance(&status(true), &[], false), Glance::On);
        let ok = rec(1, Outcome::Intercepted, "", "a.com");
        let bad = rec(2, Outcome::CertRejected, "alert 48 unknown_ca", "bank.com");
        assert_eq!(glance(&status(true), std::slice::from_ref(&ok), false), Glance::Intercepting);
        assert_eq!(glance(&status(true), &[ok.clone(), bad.clone()], false), Glance::Failing("cert rejected"));
        // A later success: it works again.
        let ok2 = rec(3, Outcome::Intercepted, "", "a.com");
        assert_eq!(glance(&status(true), &[bad.clone(), ok2], false), Glance::Intercepting);
        // Open and empty ones say nothing.
        let mut open = rec(4, Outcome::ProxyUnreachable, "", "x");
        open.open = true;
        assert_eq!(glance(&status(true), &[ok, open.clone(), rec(5, Outcome::NoData, "", "y")], false), Glance::Intercepting);
        // A tunnel still open with data back, after older failures: works.
        let mut tunnel = rec(7, Outcome::Open, "", "example.com");
        (tunnel.open, tunnel.down) = (true, 5000);
        assert_eq!(glance(&status(true), &[rec(6, Outcome::ProxyUnreachable, "", "x"), tunnel], false), Glance::Intercepting);
        assert_eq!(glance(&status(true), &[rec(6, Outcome::ProxyUnreachable, "connection refused", "x")], false), Glance::Failing("unreachable"));
        assert_eq!(glance(&status(true), &[], true), Glance::Failing("restart VM"));
        let mut st = status(true);
        st.adapters[0].counts.outcomes.insert("intercepted".into(), 3);
        assert_eq!(glance(&st, &[], false), Glance::Intercepting);
    }

    #[test]
    fn causes_are_grouped_with_hints() {
        let mut st = status(true);
        st.adapters[0].counts.direct.insert(8443, 7);
        st.adapters[0].counts.direct.insert(53, 100);
        st.adapters[0].counts.quic_blocked = 4;
        let recs = vec![
            rec(1, Outcome::CertRejected, "alert 48", "bank.com"),
            rec(2, Outcome::CertRejected, "alert 48", "api.bank.com"),
            rec(3, Outcome::ProxyUnreachable, "refused", "x.com"),
            rec(4, Outcome::Intercepted, "", "ok.com"),
        ];
        let c = causes(&st, &recs);
        assert_eq!(c[0].title, "unreachable: refused");
        assert!(c[0].severe);
        assert_eq!((c[1].count, c[1].names.as_str()), (2, "api.bank.com, bank.com"));
        assert!(c[1].hint.contains("pins"));
        assert_eq!(c[2].title, "port 8443 not proxied");
        assert!(c[2].hint.contains("Add 8443"));
        assert_eq!((c[3].title.as_str(), c[3].count), ("QUIC blocked", 4));
        assert_eq!(c.len(), 4, "port 53 is DNS, not a miss: {c:?}");
    }

    #[test]
    fn restart_when_the_sandbox_says_no() {
        let st = status(true);
        let a = |s: &str| Some(s.parse::<SocketAddr>().unwrap());
        assert_eq!(restart_why(&st, a("127.0.0.1:8080")), None);
        assert!(restart_why(&st, a("127.0.0.1:8081")).unwrap().contains("allows 8080"));
        assert_eq!(restart_why(&st, a("10.0.0.5:8081")), None, "not loopback");
        let mut st2 = status(true);
        st2.nat_ok = false;
        assert!(restart_why(&st2, None).is_some());
        st2.nat_ok = true;
        st2.loopback_ports = None;
        assert_eq!(restart_why(&st2, a("127.0.0.1:1")), None);
    }

    #[test]
    fn the_popover_edits_every_nat_adapter() {
        let mut c = VmConfig::from_toml("name = \"p\"\n[boot]\ntype = \"uefi\"\nvars = \"v.fd\"\n[[net]]\nmode = \"nat\"\n[[net]]\nmode = \"nat\"\n").unwrap();
        assert_eq!(fields(&c), Fields { url: crate::edit::DEFAULT_PROXY.into(), ..Fields::default() });
        apply_fields(&mut c, "proxy_url", "http://127.0.0.1:8081").unwrap();
        apply_fields(&mut c, "proxy_ports", "1").unwrap();
        assert!(c.nets.iter().all(|n| n.proxy.as_ref().is_some_and(|p| p.url.ends_with("8081") && p.ports == ProxyPorts::All)));
        assert_eq!(fields(&c), Fields { url: "http://127.0.0.1:8081".into(), on: true, ports: 1, list: String::new() });
        apply_fields(&mut c, "proxy", "false").unwrap();
        assert!(!fields(&c).on);
        assert!(apply_fields(&mut c, "proxy_url", "ftp://x").is_err());
        assert!(resolve("http://127.0.0.1:8080").is_ok());
        assert!(resolve("http://[::1]:8080").is_ok());
    }

    #[test]
    fn pentest_output_as_lines() {
        let j = r#"[{"step":"ca","verdict":"ok","line":"fetched Burp's CA"},{"what":"install","ok":false,"detail":"remount failed","hint":"reboot"}]"#;
        assert_eq!(pentest_text(j), "✓ ca: fetched Burp's CA\n✗ install: remount failed (reboot)");
        let jl = "{\"what\":\"a\",\"verdict\":\"warn\",\"line\":\"x\"}\nnoise\n{\"what\":\"b\",\"status\":\"done\"}";
        assert_eq!(pentest_text(jl), "! a: x\n✓ b");
        assert_eq!(pentest_text("plain\ntext\n"), "plain\ntext");
        // The shape `vroom android pentest --json` prints.
        let real = r#"{"ok":false,"steps":[{"step":"vm","verdict":"ok","line":"runs","next":""},{"step":"store","verdict":"fail","line":"not trusted","next":"restart the VM"}]}"#;
        assert_eq!(pentest_text(real), "✓ vm: runs\n✗ store: not trusted (restart the VM)");
        assert_eq!(pentest_text(r#"{"steps":[{"what":"z","ok":true}]}"#), "✓ z");
    }
}
