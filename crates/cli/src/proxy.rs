//! `vroom proxy VM ...`: the NAT's intercepting proxy. The guest's TCP to
//! chosen ports goes to Burp / mitmproxy as CONNECT, whatever the guest
//! thinks; `log` and `doctor` say why interception fails.
//!
//! Live changes go over the VM's control socket (one JSON line each way,
//! `vroom_net::proxy::Request`); `set` and `off` also write the VM file
//! (comments kept) unless `--once`.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Subcommand};
use vroom_config::{NetKind, NetProxy, ProxyPorts, ProxyQuic, VmConfig};
use vroom_net::proxy::{self, doctor, Outcome, Record, Reply, Request};

#[derive(Debug, Args)]
pub struct ProxyArgs {
    /// VM definition (TOML), or the name of one of the app's VMs.
    vm: String,
    #[arg(long)]
    state_dir: Option<PathBuf>,
    #[command(subcommand)]
    cmd: ProxyCmd,
}

#[derive(Debug, Subcommand)]
pub enum ProxyCmd {
    /// Proxy on: http://HOST:PORT (Burp, mitmproxy, ZAP). No URL: the one
    /// in the VM file. Live if the VM runs, and saved in the VM file.
    Set {
        url: Option<String>,
        /// Ports to send through it: "80,443" (default), "all".
        #[arg(long)]
        ports: Option<String>,
        /// QUIC (UDP 443): "block" (default: clients fall back to TCP) or "allow".
        #[arg(long)]
        quic: Option<String>,
        /// Only this adapter (1 = first [[net]]). Default: every NAT adapter.
        #[arg(long)]
        nic: Option<u8>,
        /// Only now: leave the VM file alone.
        #[arg(long)]
        once: bool,
    },
    /// Proxy off (the file keeps the address, `enabled = false`).
    Off {
        #[arg(long)]
        nic: Option<u8>,
        #[arg(long)]
        once: bool,
    },
    /// What is set, and counters since the VM started.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Proxied connections: name, outcome, why.
    Log {
        /// Keep printing new ones.
        #[arg(short, long)]
        follow: bool,
        #[arg(long)]
        json: bool,
        /// Only failures.
        #[arg(long)]
        failed: bool,
        /// The last N (default 50).
        #[arg(short = 'n', long, default_value_t = 50)]
        lines: usize,
    },
    /// Check the proxy from this host, and what the VM saw.
    Doctor {
        /// Another proxy than the VM's.
        url: Option<String>,
        /// The well-known site to try through it.
        #[arg(long, default_value = "example.com")]
        site: String,
        #[arg(long)]
        json: bool,
    },
}

type Load = fn(&Path) -> Result<VmConfig, String>;

pub fn run(a: ProxyArgs, load: Load) -> Result<(), String> {
    // `vroom proxy VM log | head`: exit quietly, don't panic on EPIPE.
    // SAFETY: setting a signal disposition to the default; no handler.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    let path = crate::guest::find(&a.vm);
    let cfg = load(&path)?;
    let dir = a.state_dir.clone().unwrap_or_else(|| cfg.default_state_dir(&path));
    let vm = Vm { path, cfg, dir };
    match a.cmd {
        ProxyCmd::Set { url, ports, quic, nic, once } => set(&vm, url, ports, quic, nic, once),
        ProxyCmd::Off { nic, once } => off(&vm, nic, once),
        ProxyCmd::Status { json } => status(&vm, json),
        ProxyCmd::Log { follow, json, failed, lines } => log(&vm, follow, json, failed, lines),
        ProxyCmd::Doctor { url, site, json } => doctor_cmd(&vm, url, &site, json),
    }
}

pub(crate) struct Vm {
    pub path: PathBuf,
    pub cfg: VmConfig,
    pub dir: PathBuf,
}

impl Vm {
    pub(crate) fn open(vm: &str, state_dir: Option<PathBuf>) -> Result<Vm, String> {
        let path = crate::guest::find(vm);
        let cfg = crate::load(&path)?;
        let dir = state_dir.unwrap_or_else(|| cfg.default_state_dir(&path));
        Ok(Vm { path, cfg, dir })
    }

    /// The running VM's answer; None: it isn't running.
    pub(crate) fn ask(&self, req: &Request) -> Result<Option<Reply>, String> {
        let Some(sock) = vroom_vmm::state::hostile::running_socket(&self.dir, vroom_vmm::control::CONTROL_FILE, "ctl") else {
            return Ok(None);
        };
        let Ok(mut s) = UnixStream::connect(sock) else { return Ok(None) };
        s.set_read_timeout(Some(Duration::from_secs(10))).map_err(|e| e.to_string())?;
        let mut line = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        line.push(b'\n');
        s.write_all(&line).map_err(|e| format!("{}: {e}", self.cfg.name))?;
        let mut back = Vec::new();
        BufReader::new(&mut s).take(proxy::LINE_MAX as u64).read_until(b'\n', &mut back).map_err(|e| e.to_string())?;
        if back.is_empty() {
            return Err(format!("{}: no answer (a VMM from before `vroom proxy`?)", self.cfg.name));
        }
        serde_json::from_slice(&back).map(Some).map_err(|e| format!("a strange answer: {e}"))
    }

    fn running(&self, req: &Request) -> Result<Reply, String> {
        self.ask(req)?.ok_or_else(|| format!("{} isn't running", self.cfg.name))
    }

    /// The adapters a change is for (0-based): `nic` (1-based), or
    /// every NAT one.
    fn nics(&self, nic: Option<u8>) -> Result<Vec<usize>, String> {
        match nic {
            Some(0) => Err("adapters count from 1".into()),
            Some(n) => match self.cfg.nets.get(n as usize - 1) {
                Some(net) if net.mode == NetKind::Nat => Ok(vec![n as usize - 1]),
                Some(_) => Err(format!("adapter {n} isn't NAT: the proxy works on NAT only")),
                None => Err(format!("{} has no adapter {n}", self.cfg.name)),
            },
            None => {
                let v: Vec<usize> = (0..self.cfg.nets.len()).filter(|&i| self.cfg.nets[i].mode == NetKind::Nat).collect();
                if v.is_empty() {
                    return Err(format!("{} has no NAT adapter: the proxy works on NAT only", self.cfg.name));
                }
                Ok(v)
            }
        }
    }

    /// The proxy the file names (the first adapter with one).
    pub(crate) fn file_proxy(&self, nics: &[usize]) -> Option<&NetProxy> {
        nics.iter().find_map(|&i| self.cfg.nets[i].proxy.as_ref())
    }
}

/// `url`'s IP:port, looked up here (the VMM's sandbox can't).
pub(crate) fn resolve(url: &str) -> Result<String, String> {
    use std::net::ToSocketAddrs;
    let (host, port) = vroom_config::proxy_addr(url).map_err(|e| e.to_string())?;
    let a = (host.as_str(), port).to_socket_addrs().map_err(|e| format!("{host}: {e}"))?.next().ok_or_else(|| format!("{host}: no address"))?;
    Ok(a.to_string())
}

fn quic_word(q: ProxyQuic) -> &'static str {
    match q {
        ProxyQuic::Block => "block",
        ProxyQuic::Allow => "allow",
    }
}

fn set(vm: &Vm, url: Option<String>, ports: Option<String>, quic: Option<String>, nic: Option<u8>, once: bool) -> Result<(), String> {
    let nics = vm.nics(nic)?;
    let old = vm.file_proxy(&nics).cloned();
    let url = url.or_else(|| old.as_ref().map(|p| p.url.clone())).ok_or("no proxy URL given, none in the VM file: vroom proxy VM set http://127.0.0.1:8080")?;
    let mut p = NetProxy { url: url.clone(), enabled: true, ..old.clone().unwrap_or_else(|| NetProxy::new(&url)) };
    if let Some(s) = &ports {
        p.ports = ProxyPorts::parse(s).map_err(|e| e.to_string())?;
    }
    p.quic = match quic.as_deref() {
        None => p.quic,
        Some("block") => ProxyQuic::Block,
        Some("allow") => ProxyQuic::Allow,
        Some(q) => return Err(format!("--quic {q}: block or allow")),
    };
    p.check().map_err(|e| e.to_string())?;
    let addr = resolve(&url)?;
    let saved = if once {
        false
    } else {
        save(&vm.path, &nics, &|_| Some(p.clone()))?;
        true
    };
    let req = Request::Set {
        nic: nic.map(|n| n - 1),
        url: url.clone(),
        addr: Some(addr.clone()),
        ports: Some(p.ports.to_string()),
        quic: Some(quic_word(p.quic).into()),
    };
    let where_ = if saved { format!("saved in {}", vm.path.display()) } else { "not saved".into() };
    match vm.ask(&req)? {
        Some(Reply::Status(st)) => {
            println!("proxy on: {url} ({addr}), ports {}, QUIC {}; {where_}", p.ports, quic_word(p.quic));
            print_status(&st, None);
            Ok(())
        }
        Some(Reply::Error { why }) if saved => Err(format!("{url}: {where_}, from the VM's next start. Not now: {}", not_now(vm, &why))),
        Some(Reply::Error { why }) => Err(not_now(vm, &why)),
        Some(_) => Err("a strange answer".into()),
        None if saved => {
            println!("{} isn't running: proxy {url} ({addr}) from its next start; {where_}", vm.cfg.name);
            Ok(())
        }
        None => Err(format!("{} isn't running (--once changes only a running VM)", vm.cfg.name)),
    }
}

/// Why the running VM won't take a proxy now, and what works without a
/// restart when the sandbox is the reason.
pub(crate) fn not_now(vm: &Vm, why: &str) -> String {
    if !why.contains("sandbox reaches its loopback only") {
        return why.to_string();
    }
    let ports = match vm.ask(&Request::Status) {
        Ok(Some(Reply::Status(st))) => st.loopback_ports.unwrap_or_default(),
        _ => Vec::new(),
    };
    let name = &vm.cfg.name;
    let mut s = format!("the VM's sandbox lets it reach this Mac's loopback only on the ports it started with ({}): restart the VM to use another port", ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", "));
    if let Some(p) = ports.first() {
        s += &format!(
            ". No restart: run the proxy on 127.0.0.1:{p} (Burp: Proxy > Proxy settings > listener; mitmdump --listen-port {p}), then `vroom proxy {name} set http://127.0.0.1:{p}`"
        );
    }
    s
}

fn off(vm: &Vm, nic: Option<u8>, once: bool) -> Result<(), String> {
    let nics = vm.nics(nic)?;
    if !once && vm.file_proxy(&nics).is_some() {
        save(&vm.path, &nics, &|p| p.map(|p| NetProxy { enabled: false, ..p.clone() }))?;
    }
    match vm.ask(&Request::Off { nic: nic.map(|n| n - 1) })? {
        Some(Reply::Status(st)) => {
            println!("proxy off: traffic goes out directly");
            print_status(&st, None);
            Ok(())
        }
        Some(Reply::Error { why }) => Err(why),
        Some(_) => Err("a strange answer".into()),
        None => {
            println!("{} isn't running: the proxy is off from its next start", vm.cfg.name);
            Ok(())
        }
    }
}

/// Write `f(current)` as the proxy of adapters `nics` in the VM file,
/// changing only that key (comments and layout stay).
pub(crate) fn save(path: &Path, nics: &[usize], f: &dyn Fn(Option<&NetProxy>) -> Option<NetProxy>) -> Result<(), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let before = VmConfig::from_toml(&text).map_err(|e| e.to_string())?;
    let out = edit(&text, &before, nics, f)?;
    let after = VmConfig::from_toml(&out).map_err(|e| format!("the edited file doesn't read back ({e}): edit it by hand"))?;
    for &i in nics {
        if after.nets[i].proxy != f(before.nets[i].proxy.as_ref()) {
            return Err("the edit didn't come out as meant: edit the file by hand".into());
        }
    }
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path).map(|m| m.permissions().mode() & 0o777).unwrap_or(0o644);
    vroom_vmm::state::hostile::write_atomic(path, out.as_bytes(), mode).map_err(|e| format!("{}: {e}", path.display()))
}

fn edit(text: &str, before: &VmConfig, nics: &[usize], f: &dyn Fn(Option<&NetProxy>) -> Option<NetProxy>) -> Result<String, String> {
    let mut doc: toml_edit::DocumentMut = text.parse().map_err(|e| format!("{e}"))?;
    let nets = doc
        .get_mut("net")
        .and_then(|n| n.as_array_of_tables_mut())
        .ok_or("the adapters aren't written as [[net]] tables: edit the file by hand")?;
    for &i in nics {
        let t = nets.get_mut(i).ok_or("adapter missing in the file")?;
        match f(before.nets[i].proxy.as_ref()) {
            None => {
                t.remove("proxy");
            }
            Some(p) => {
                let mut v = proxy_value(&p);
                if let Some(old) = t.get("proxy").and_then(|i| i.as_value()) {
                    *v.decor_mut() = old.decor().clone();
                }
                t.insert("proxy", toml_edit::Item::Value(v));
            }
        }
    }
    Ok(doc.to_string())
}

/// The TOML of a proxy setting: a string, or an inline table when more
/// than the URL is set.
fn proxy_value(p: &NetProxy) -> toml_edit::Value {
    let plain = NetProxy::new(&p.url);
    if *p == plain {
        return p.url.as_str().into();
    }
    let mut t = toml_edit::InlineTable::new();
    t.insert("url", p.url.as_str().into());
    if p.ports != plain.ports {
        let v: toml_edit::Value = match &p.ports {
            ProxyPorts::All => "all".into(),
            ProxyPorts::List(l) => l.iter().map(|&x| i64::from(x)).collect::<toml_edit::Array>().into(),
        };
        t.insert("ports", v);
    }
    if p.quic != plain.quic {
        t.insert("quic", quic_word(p.quic).into());
    }
    if !p.enabled {
        t.insert("enabled", false.into());
    }
    toml_edit::Value::InlineTable(t)
}

fn status(vm: &Vm, json: bool) -> Result<(), String> {
    let st = match vm.running(&Request::Status)? {
        Reply::Status(s) => s,
        Reply::Error { why } => return Err(why),
        _ => return Err("a strange answer".into()),
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&st).map_err(|e| e.to_string())?);
        return Ok(());
    }
    let recent = match vm.ask(&Request::Log { since: 0, max: proxy::RING_MAX as u32 })? {
        Some(Reply::Log { records, .. }) => records,
        _ => Vec::new(),
    };
    print_status(&st, Some(&recent));
    Ok(())
}

pub(crate) fn print_status(st: &proxy::Status, recent: Option<&[Record]>) {
    for a in &st.adapters {
        let n = a.nic as usize + 1;
        let (Some(url), Some(addr)) = (&a.url, &a.addr) else {
            if a.nat {
                println!("adapter {n}: NAT, proxy off");
            }
            continue;
        };
        let on = if a.nat { "" } else { " (not on NAT now: no effect)" };
        println!(
            "adapter {n}: proxy {url} ({addr}), ports {}, QUIC {}{on}",
            a.ports.as_deref().unwrap_or("?"),
            if a.quic.as_deref() == Some("allow") { "allowed" } else { "blocked" }
        );
        let c = &a.counts;
        let outcomes: Vec<String> = c.outcomes.iter().map(|(k, v)| format!("{k} {v}")).collect();
        println!("  proxied {} (open {}){}{}", c.proxied, a.open, if outcomes.is_empty() { "" } else { ": " }, outcomes.join(", "));
        if !c.direct.is_empty() || c.direct_other > 0 {
            let mut d: Vec<_> = c.direct.iter().collect();
            d.sort_by(|x, y| y.1.cmp(x.1));
            let mut s: Vec<String> = d.iter().take(8).map(|(p, n)| format!("{p} x{n}")).collect();
            if c.direct_other > 0 {
                s.push(format!("other x{}", c.direct_other));
            }
            println!("  not proxied (direct): {}", s.join(", "));
        }
        if c.quic_blocked > 0 {
            println!("  QUIC blocked: {} datagrams", c.quic_blocked);
        }
        if c.dns_failures > 0 {
            let f: Vec<String> = a.dns_failed.iter().rev().take(5).map(|f| format!("{} {} x{}", f.name, f.why, f.count)).collect();
            println!("  DNS failures: {} ({})", c.dns_failures, f.join(", "));
        }
    }
    if let Some(recent) = recent {
        for (o, detail, names, n) in proxy::failures(recent).iter().take(3) {
            println!("  {} x{n} ({}): {detail}", o.name(), names.join(", "));
            println!("    -> {}", o.hint(detail));
        }
    }
}

/// HH:MM:SS, local time, of a Unix time in ms.
fn when(ms: u64) -> String {
    let d = (ms as i64 / 1000 + local_offset()).rem_euclid(86400);
    format!("{:02}:{:02}:{:02}", d / 3600, d / 60 % 60, d % 60)
}

/// Seconds east of UTC, now (libc's: no time zone crate).
fn local_offset() -> i64 {
    let mut tm: libc::tm = libc::tm {
        tm_sec: 0,
        tm_min: 0,
        tm_hour: 0,
        tm_mday: 0,
        tm_mon: 0,
        tm_year: 0,
        tm_wday: 0,
        tm_yday: 0,
        tm_isdst: 0,
        tm_gmtoff: 0,
        tm_zone: std::ptr::null_mut(),
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()) as libc::time_t;
    // SAFETY: valid pointers to a time_t and a tm we own.
    if unsafe { libc::localtime_r(&now, &mut tm) }.is_null() {
        return 0;
    }
    tm.tm_gmtoff
}

fn size(n: u64) -> String {
    match n {
        0..=9999 => n.to_string(),
        10_000..=9_999_999 => format!("{}k", n / 1000),
        _ => format!("{}M", n / 1_000_000),
    }
}

fn line(r: &Record) -> String {
    let from = match r.name_from {
        proxy::NameFrom::Sni => "sni",
        proxy::NameFrom::Host => "host",
        proxy::NameFrom::Dns => "dns",
        proxy::NameFrom::Ip => "ip",
    };
    let port = r.dst.rsplit(':').next().unwrap_or("");
    let tls = if r.tls.is_empty() { String::new() } else { format!(" TLS{}", r.tls) };
    let open = if r.open { " (open)" } else { "" };
    let mut s = format!(
        "{} {:<17} {}:{port} [{from}] {} up {} down {} {}ms{tls}{open}",
        when(r.start_ms),
        r.outcome.name(),
        r.name,
        r.dst,
        size(r.up),
        size(r.down),
        r.ms
    );
    if !r.detail.is_empty() {
        s += &format!(": {}", r.detail);
    }
    s
}

fn log(vm: &Vm, follow: bool, json: bool, failed: bool, lines: usize) -> Result<(), String> {
    let show = |r: &Record| !failed || r.outcome.failed();
    let print = |r: &Record| {
        if json {
            println!("{}", serde_json::to_string(r).unwrap_or_default());
        } else {
            println!("{}", line(r));
        }
    };
    let (records, mut seq) = match vm.running(&Request::Log { since: 0, max: (proxy::RING_MAX * 8) as u32 })? {
        Reply::Log { records, seq } => (records, seq),
        Reply::Error { why } => return Err(why),
        _ => return Err("a strange answer".into()),
    };
    let mut by_start: Vec<&Record> = records.iter().filter(|r| show(r)).collect();
    by_start.sort_by_key(|r| (r.start_ms, r.nic, r.id));
    let skip = by_start.len().saturating_sub(lines);
    for r in &by_start[skip..] {
        print(r);
    }
    if !follow {
        if by_start.is_empty() && !json {
            println!("no proxied connections yet");
        }
        return Ok(());
    }
    // New and newly decided ones, each once.
    let mut printed: HashSet<(u8, u64)> = records.iter().filter(|r| r.outcome != Outcome::Open).map(|r| (r.nic, r.id)).collect();
    loop {
        std::thread::sleep(Duration::from_millis(500));
        let (records, s) = match vm.running(&Request::Log { since: seq, max: (proxy::RING_MAX * 8) as u32 })? {
            Reply::Log { records, seq } => (records, seq),
            Reply::Error { why } => return Err(why),
            _ => return Err("a strange answer".into()),
        };
        seq = s;
        for r in records.iter().filter(|r| r.outcome != Outcome::Open && show(r)) {
            if printed.insert((r.nic, r.id)) {
                print(r);
            }
        }
        if printed.len() > 100_000 {
            printed.clear();
        }
        let _ = std::io::stdout().flush();
    }
}

fn doctor_cmd(vm: &Vm, url: Option<String>, site: &str, json: bool) -> Result<(), String> {
    let live = match vm.ask(&Request::Status)? {
        Some(Reply::Status(s)) => Some(s),
        _ => None,
    };
    let nics = vm.nics(None).unwrap_or_default();
    let url = url
        .or_else(|| live.as_ref().and_then(|s| s.adapters.iter().find_map(|a| a.url.clone())))
        .or_else(|| vm.file_proxy(&nics).map(|p| p.url.clone()))
        .ok_or("no proxy in the VM (file or running): vroom proxy VM doctor http://127.0.0.1:8080")?;
    let (host, port) = vroom_config::proxy_addr(&url).map_err(|e| e.to_string())?;
    let report = doctor::run(&host, port, site);
    let mut checks = Vec::new();
    let mut add = |verdict, line: String, hint: &str| checks.push(doctor::Check { what: "vm".into(), verdict, line, hint: hint.into() });
    let mut recent = Vec::new();
    match &live {
        None => add(doctor::Verdict::Info, format!("{} isn't running", vm.cfg.name), ""),
        Some(st) => {
            let on: Vec<&proxy::Adapter> = st.adapters.iter().filter(|a| a.url.is_some() && a.nat).collect();
            if on.is_empty() {
                add(doctor::Verdict::Fail, format!("{} runs with the proxy off", vm.cfg.name), "vroom proxy VM set URL");
            }
            for a in &on {
                let same = a.url.as_deref() == Some(url.as_str());
                let v = if same { doctor::Verdict::Ok } else { doctor::Verdict::Warn };
                add(
                    v,
                    format!(
                        "{} runs with adapter {} through {} ({}), ports {}",
                        vm.cfg.name,
                        a.nic + 1,
                        a.url.as_deref().unwrap_or("?"),
                        a.addr.as_deref().unwrap_or("?"),
                        a.ports.as_deref().unwrap_or("?")
                    ),
                    if same { "" } else { "not the proxy checked here" },
                );
                let c = &a.counts;
                if let Some((p, n)) = c.direct.iter().max_by_key(|(_, n)| **n) {
                    let ports = a.ports.as_deref().unwrap_or("80,443");
                    add(
                        doctor::Verdict::Info,
                        format!("adapter {}: {n} connection(s) to port {p} went direct (not proxied)", a.nic + 1),
                        &format!("if the app talks there: vroom proxy VM set --ports {ports},{p} (or --ports all)"),
                    );
                }
                if c.quic_blocked > 0 {
                    add(doctor::Verdict::Info, format!("adapter {}: {} QUIC datagram(s) refused", a.nic + 1, c.quic_blocked), "clients fall back to TCP; an app that doesn't: --quic allow (then it bypasses the proxy)");
                }
                if c.dns_failures > 0 {
                    let f: Vec<String> = a.dns_failed.iter().rev().take(3).map(|f| format!("{} {}", f.name, f.why)).collect();
                    add(doctor::Verdict::Warn, format!("adapter {}: {} DNS failure(s): {}", a.nic + 1, c.dns_failures, f.join(", ")), "the guest can't look names up: it never connects");
                }
            }
            if let Some(Reply::Log { records, .. }) = vm.ask(&Request::Log { since: 0, max: (proxy::RING_MAX * 8) as u32 })? {
                recent = records;
            }
        }
    }
    let groups = proxy::failures(&recent);
    if live.is_some() && groups.is_empty() {
        let ok = recent.iter().filter(|r| r.outcome == Outcome::Intercepted).count();
        add(doctor::Verdict::Info, format!("no failures among the last {} proxied connections ({ok} intercepted)", recent.len()), "");
    }
    for (o, detail, names, n) in &groups {
        let detail = if detail.is_empty() { String::new() } else { format!(": {detail}") };
        add(doctor::Verdict::Fail, format!("{} x{n} ({}){detail}", o.name(), names.join(", ")), o.hint(&detail));
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "proxy": report, "vm": checks })).map_err(|e| e.to_string())?);
        return Ok(());
    }
    for c in report.checks.iter().chain(&checks) {
        let v = match c.verdict {
            doctor::Verdict::Ok => "ok  ",
            doctor::Verdict::Warn => "warn",
            doctor::Verdict::Fail => "FAIL",
            doctor::Verdict::Info => "info",
        };
        println!("{v} {}", c.line);
        if !c.hint.is_empty() {
            println!("     -> {}", c.hint);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = r#"# my phone
name = "f1"

[boot]
type = "kernel"
kernel = "/k"

[[net]]
mode = "nat"   # first
[[net]]
mode = "host-only"
# the one that carries traffic
[[net]]
mode = "nat"
port_forwards = [{ host_port = 15621, guest_port = 5555 }]  # adb
"#;

    fn apply(text: &str, nics: &[usize], f: &dyn Fn(Option<&NetProxy>) -> Option<NetProxy>) -> String {
        let c = VmConfig::from_toml(text).unwrap();
        edit(text, &c, nics, f).unwrap()
    }

    #[test]
    fn file_edits_keep_comments() {
        let on = apply(FILE, &[0, 2], &|_| Some(NetProxy::new("http://127.0.0.1:8080")));
        assert!(on.contains("# my phone") && on.contains("# the one that carries traffic") && on.contains("# adb"), "{on}");
        let c = VmConfig::from_toml(&on).unwrap();
        assert_eq!(c.nets[2].proxy, Some(NetProxy::new("http://127.0.0.1:8080")));
        assert!(c.nets[1].proxy.is_none());
        assert!(on.contains("proxy = \"http://127.0.0.1:8080\""), "{on}");
        // Off keeps the address; ports and QUIC as a table.
        let off = apply(&on, &[2], &|p| p.map(|p| NetProxy { enabled: false, ports: ProxyPorts::All, quic: ProxyQuic::Allow, ..p.clone() }));
        let c = VmConfig::from_toml(&off).unwrap();
        let p = c.nets[2].proxy.clone().unwrap();
        assert_eq!((p.enabled, p.ports, p.quic), (false, ProxyPorts::All, ProxyQuic::Allow));
        assert!(off.contains("# adb"));
        let list = apply(&on, &[2], &|p| p.map(|p| NetProxy { ports: ProxyPorts::List(vec![80, 443, 8443]), ..p.clone() }));
        assert!(list.contains("ports = [80, 443, 8443]"), "{list}");
        let gone = apply(&on, &[0, 2], &|_| None);
        assert!(!gone.contains("proxy"));
        assert_eq!(VmConfig::from_toml(&gone).unwrap(), VmConfig::from_toml(FILE).unwrap());
    }

    #[test]
    fn log_lines() {
        let r = Record {
            id: 1,
            seq: 1,
            nic: 2,
            start_ms: 0,
            guest_port: 40000,
            dst: "93.184.215.14:443".into(),
            name: "api.bank.example".into(),
            name_from: proxy::NameFrom::Sni,
            up: 517,
            down: 41_000,
            ms: 120,
            open: false,
            outcome: Outcome::CertRejected,
            detail: "client sent TLS alert 48 unknown_ca".into(),
            tls: "1.2".into(),
        };
        let l = line(&r);
        assert!(l.contains("cert_rejected") && l.contains("api.bank.example:443 [sni] 93.184.215.14:443 up 517 down 41k 120ms TLS1.2: client sent TLS alert 48"), "{l}");
    }
}
