//! `[gateway]`: the app makes a running guest the gateway of another
//! adapter's network, through its agent (the VMM's control socket, as
//! `vroom guest exec/push`): it puts scripts/guest/gateway's script in
//! the guest and runs it. Whenever the agent comes (boot, tools update),
//! and when the settings change while it is up.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use vroom_config::{Gateway, GatewayWan, GuestOs, VmConfig};
use vroom_proto::{Decoder, ExecEnd, Message, Shell, MAX_PAYLOAD};

const LINUX_SCRIPT: &str = include_str!("../../../scripts/guest/gateway/vroom-gw.sh");
const WINDOWS_SCRIPT: &str = include_str!("../../../scripts/guest/gateway/vroom-gw.ps1");
const LINUX_PATH: &str = "/run/vroom-gw.sh";
const WINDOWS_PATH: &str = r"C:\ProgramData\vroom-gw.ps1";
/// Up may install dnsmasq first.
const UP_SECS: u32 = 300;

/// What the app knows of a VM's gateway now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Live {
    /// Its status said so (None: not asked yet).
    pub up: Option<bool>,
    pub busy: bool,
    /// The last run's failure.
    pub error: String,
    /// "LAN enp0s8 10.77.0.1/24 fd77::1/64 -> WAN enp0s7".
    pub summary: String,
    /// LAN guests: "10.77.0.120 02:..:.. kali".
    pub guests: Vec<String>,
    /// The guest's interfaces: (name, MAC or "-"), for the way-out list.
    pub ifaces: Vec<(String, String)>,
}

#[derive(Default)]
struct Job {
    live: Live,
    /// A run is wanted after this one (the settings changed meanwhile).
    again: Option<Want>,
    /// The guest's agent connected this run.
    agent: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Want {
    Up,
    Down,
    Status,
}

static JOBS: Mutex<Option<HashMap<String, Job>>> = Mutex::new(None);

fn jobs<R>(f: impl FnOnce(&mut HashMap<String, Job>) -> R) -> R {
    let mut g = JOBS.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(HashMap::new))
}

pub fn live(key: &str) -> Live {
    jobs(|j| j.get(key).map(|j| j.live.clone()).unwrap_or_default())
}

/// The guest's agent connected since the VM started.
pub fn agent_here(key: &str) -> bool {
    jobs(|j| j.get(key).is_some_and(|j| j.agent))
}

/// The VM stopped: what we knew is gone with it.
pub fn forget(key: &str) {
    jobs(|j| {
        match j.get_mut(key) {
            Some(job) if job.live.busy => job.agent = false,
            Some(_) => {
                j.remove(key);
            }
            None => {}
        }
    });
}

/// The guest's agent came: a VM with `[gateway]` gets it set up.
pub fn agent_came(key: &str, path: &Path) {
    jobs(|j| j.entry(key.to_string()).or_default().agent = true);
    if VmConfig::load_raw(path).is_ok_and(|c| c.gateway.is_some()) {
        run(key, path, Want::Up);
    }
}

/// The settings changed: an up gateway follows; one turned off goes down.
pub fn changed(key: &str, path: &Path) {
    let on = VmConfig::load_raw(path).is_ok_and(|c| c.gateway.is_some());
    let up = live(key).up == Some(true);
    match (on, up) {
        (true, true) => run(key, path, Want::Up),
        (false, true) => run(key, path, Want::Down),
        _ => {}
    }
}

/// Run `want` in the guest on a thread; one at a time per VM (the last
/// wish waits for the running one).
pub fn run(key: &str, path: &Path, want: Want) {
    let start = jobs(|j| {
        let job = j.entry(key.to_string()).or_default();
        if job.live.busy {
            job.again = Some(match (job.again, want) {
                (Some(Want::Up | Want::Down), Want::Status) => job.again.unwrap_or(want),
                _ => want,
            });
            false
        } else {
            job.live.busy = true;
            true
        }
    });
    if start {
        crate::msg::send(crate::msg::Msg::Refresh);
        let (key, path) = (key.to_string(), path.to_path_buf());
        std::thread::spawn(move || worker(key, path, want));
    }
}

fn worker(key: String, path: PathBuf, mut want: Want) {
    loop {
        let r = once(&path, want);
        let next = jobs(|j| {
            let job = j.entry(key.clone()).or_default();
            match r {
                Ok((up, summary, guests, ifaces)) => {
                    job.live = Live { up: Some(up), busy: false, error: String::new(), summary, guests, ifaces };
                }
                Err(e) => {
                    job.live.busy = false;
                    job.live.error = e;
                }
            }
            let next = job.again.take();
            job.live.busy = next.is_some();
            next
        });
        let _ = slint::invoke_from_event_loop(|| crate::msg::send(crate::msg::Msg::Refresh));
        match next {
            Some(w) => want = w,
            None => return,
        }
    }
}

type Status = (bool, String, Vec<String>, Vec<(String, String)>);

fn once(path: &Path, want: Want) -> Result<Status, String> {
    let cfg = VmConfig::load_raw(path).map_err(|e| e.to_string())?;
    let state = cfg.default_state_dir(path);
    let windows = cfg.guest_os() == GuestOs::Windows;
    let g = &Guest { state: &state, windows };
    // This app's script, also for status: the guest may have another.
    g.push()?;
    match (want, &cfg.gateway) {
        (Want::Up, Some(gw)) => {
            let cmd = if windows { windows_up(&cfg, gw)? } else { linux_up(&cfg, gw)? };
            g.exec(&cmd, UP_SECS)?;
        }
        (Want::Up, None) | (Want::Down, _) => {
            g.exec(&g.script("down"), 60)?;
        }
        (Want::Status, _) => {}
    }
    Ok(parse_status(&g.exec(&g.script("status"), 30)?))
}

/// `s` as one sh word.
fn sq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// `s` as one PowerShell string.
fn pq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// The guest's name for adapter `n` (1-based): its MAC, as the VM file
/// gives it (the guest keeps it).
fn adapter_mac(cfg: &VmConfig, n: u32) -> Result<String, String> {
    let i = (n as usize).checked_sub(1).ok_or("no adapter 0")?;
    let net = cfg.nets.get(i).ok_or_else(|| format!("no adapter {n}"))?;
    net.mac_of(&cfg.identity, &cfg.name, i).map(|m| vroom_config::format_mac(&m)).map_err(|e| e.to_string())
}

fn wan(cfg: &VmConfig, gw: &Gateway) -> Result<String, String> {
    match &gw.wan {
        GatewayWan::Adapter(n) => adapter_mac(cfg, *n),
        GatewayWan::Interface(i) => Ok(i.clone()),
    }
}

/// The Linux guest's commands: dnsmasq if it can get it, then up and the
/// forwards. As a unit of its own (systemd-run): the agent's own commands
/// may not touch the network.
fn linux_up(cfg: &VmConfig, gw: &Gateway) -> Result<String, String> {
    let gwsh = |a: &str| format!("sh {LINUX_PATH} {a}");
    let mut c = String::from(
        "command -v dnsmasq >/dev/null || { command -v apt-get >/dev/null && export DEBIAN_FRONTEND=noninteractive && \
         { timeout 150 apt-get install -y -q dnsmasq-base || { timeout 120 apt-get update -q && timeout 150 apt-get install -y -q dnsmasq-base; }; } >/dev/null 2>&1; }\n",
    );
    let v6 = if gw.ipv6 { "fd77::1/64" } else { "off" };
    c += &gwsh(&format!("up {} {} 10.77.0.1/24 {v6}", sq(&wan(cfg, gw)?), sq(&adapter_mac(cfg, gw.lan)?)));
    for f in &gw.forwards {
        c += &format!(" && {}", gwsh(&format!("fwd {} {} {}", f.proto, f.port, sq(&f.to))));
    }
    Ok(c)
}

fn windows_up(cfg: &VmConfig, gw: &Gateway) -> Result<String, String> {
    let gwps = |a: &str| format!("& {} {a}", pq(WINDOWS_PATH));
    let mut c = String::from("$ErrorActionPreference = 'Stop'\n");
    c += &gwps(&format!("up {} {}", pq(&wan(cfg, gw)?), pq(&adapter_mac(cfg, gw.lan)?)));
    c += "\n";
    for f in &gw.forwards {
        c += &gwps(&format!("fwd {} {} {}", f.proto, f.port, pq(&f.to)));
        c += "\n";
    }
    for t in &gw.to6 {
        c += &gwps(&format!("to6 {} {}", t.port, pq(&t.to)));
        c += "\n";
    }
    Ok(c)
}

/// What the scripts' `status` says: up or not, its first line, the guests.
fn parse_status(out: &str) -> Status {
    let lines: Vec<&str> = out.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let up = lines.first().is_some_and(|l| *l != "down");
    let summary = if !up {
        String::new()
    } else {
        // Linux: one "LAN ... -> WAN ..." line; Windows: "WAN x", "LAN y".
        match (lines.iter().find(|l| l.starts_with("WAN ")), lines.iter().find(|l| l.starts_with("LAN "))) {
            (Some(w), Some(l)) if !l.contains("->") => format!("{} -> {}", l, w),
            (_, Some(l)) => l.to_string(),
            _ => lines[0].to_string(),
        }
    };
    // "iface: NAME MAC": the name may hold spaces (Windows: "Wi-Fi 2").
    let ifaces = lines
        .iter()
        .filter_map(|l| l.strip_prefix("iface: ")?.rsplit_once(' '))
        .map(|(n, m)| (n.trim().to_string(), m.to_lowercase()))
        .filter(|(n, _)| !n.is_empty())
        .collect();
    let mut guests: Vec<String> = Vec::new();
    for l in &lines {
        let Some(g) = l.strip_prefix("lease: ").or_else(|| l.strip_prefix("neigh6: ")) else { continue };
        let g = g.trim_end_matches(" *").to_string();
        if !guests.contains(&g) {
            guests.push(g);
        }
    }
    (up, summary, guests, ifaces)
}

/// A running guest, through its VM's control socket.
struct Guest<'a> {
    state: &'a Path,
    windows: bool,
}

impl Guest<'_> {
    fn connect(&self) -> Result<UnixStream, String> {
        let not = || "the VM isn't running".to_string();
        let sock = vroom_state::hostile::running_socket(self.state, "control", "ctl").ok_or_else(not)?;
        UnixStream::connect(sock).map_err(|_| not())
    }

    fn script(&self, args: &str) -> String {
        if self.windows {
            format!("& {} {args}", pq(WINDOWS_PATH))
        } else {
            format!("sh {LINUX_PATH} {args}")
        }
    }

    fn push(&self) -> Result<(), String> {
        let (path, body) = if self.windows { (WINDOWS_PATH, WINDOWS_SCRIPT) } else { (LINUX_PATH, LINUX_SCRIPT) };
        let mut s = self.connect()?;
        s.write_all(&Message::FilePut { id: 0, size: body.len() as u64, path: path.into() }.encode()).map_err(|e| e.to_string())?;
        s.write_all(body.as_bytes()).map_err(|e| e.to_string())?;
        match reply(&mut s, Duration::from_secs(60))? {
            Message::FileDone { ok: true, size, .. } if size == body.len() as u64 => Ok(()),
            Message::FileDone { ok: true, .. } => Err("the guest got the script short".into()),
            Message::FileDone { why, .. } => Err(format!("putting the script in the guest: {why}")),
            _ => Err("a strange answer from the VM".into()),
        }
    }

    /// Run `cmd` (sh as root / PowerShell as SYSTEM); its output, or why not.
    fn exec(&self, cmd: &str, secs: u32) -> Result<String, String> {
        let command = if self.windows {
            cmd.to_string()
        } else {
            format!(
                "if [ -d /run/systemd/system ] && command -v systemd-run >/dev/null; then systemd-run --quiet --wait --pipe --collect sh -c {c}; else sh -c {c}; fi",
                c = sq(cmd)
            )
        };
        let mut s = self.connect()?;
        let shell = if self.windows { Shell::PowerShell } else { Shell::Default };
        s.write_all(&Message::Exec { id: 0, shell, timeout_ms: secs * 1000, max_out: 64 << 10, command }.encode()).map_err(|e| e.to_string())?;
        let Message::ExecDone { end, stdout, stderr, .. } = reply(&mut s, Duration::from_secs(secs as u64 + 30))? else {
            return Err("a strange answer from the VM".into());
        };
        let err = || {
            let e = String::from_utf8_lossy(&stderr);
            // PowerShell's errors come as CLIXML: the message is in <S S="Error">.
            let e = e.split("<S S=\"Error\">").nth(1).map(|m| m.split("</S>").next().unwrap_or(m).replace("_x000D__x000A_", " ")).unwrap_or_else(|| e.to_string());
            e.lines().map(str::trim).filter(|l| !l.is_empty()).map(|l| l.trim_start_matches("vroom-gw: ")).next_back().unwrap_or("").chars().take(300).collect::<String>()
        };
        match end {
            ExecEnd::Exited(0) => Ok(String::from_utf8_lossy(&stdout).into_owned()),
            ExecEnd::Exited(c) => Err(match err() {
                e if e.is_empty() => format!("exit {c}"),
                e => e,
            }),
            ExecEnd::Failed => Err(err()),
            _ => Err(format!("still running after {secs}s: stopped")),
        }
    }
}

fn reply(s: &mut UnixStream, wait: Duration) -> Result<Message, String> {
    s.set_read_timeout(Some(wait)).map_err(|e| e.to_string())?;
    let mut d = Decoder::new(MAX_PAYLOAD);
    let mut buf = vec![0u8; 64 << 10];
    loop {
        if let Some(m) = d.next().map_err(|e| e.to_string())? {
            return Ok(m);
        }
        match s.read(&mut buf) {
            Ok(0) => return Err("the VM hung up".into()),
            Ok(n) => d.push(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Err("the guest didn't answer".into()),
            Err(e) => return Err(e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(os: &str, gw: &str) -> VmConfig {
        VmConfig::from_toml(&format!(
            "name = \"gw\"\nos = \"{os}\"\n[boot]\ntype = \"uefi\"\nvars = \"v.fd\"\n[[net]]\nmode = \"bridged\"\ninterface = \"en7\"\nmac = \"34:99:71:d5:73:ee\"\n[[net]]\nmode = \"internal\"\nnetwork = \"acme\"\nmac = \"02:00:00:00:00:02\"\n[gateway]\n{gw}"
        ))
        .unwrap()
    }

    #[test]
    fn linux_commands() {
        let c = cfg("ubuntu", "wan = 1\nlan = 2\nforward = [{ port = 4444, to = \"10.77.0.120\" }, { proto = \"udp\", port = 53, to = \"[fd77::120]:5353\" }]\n");
        let s = linux_up(&c, c.gateway.as_ref().unwrap()).unwrap();
        assert!(s.contains("sh /run/vroom-gw.sh up '34:99:71:d5:73:ee' '02:00:00:00:00:02' 10.77.0.1/24 fd77::1/64"), "{s}");
        assert!(s.contains("&& sh /run/vroom-gw.sh fwd tcp 4444 '10.77.0.120' && sh /run/vroom-gw.sh fwd udp 53 '[fd77::120]:5353'"), "{s}");
        let c = cfg("ubuntu", "wan = \"tun0\"\nlan = 2\nipv6 = false\n");
        let s = linux_up(&c, c.gateway.as_ref().unwrap()).unwrap();
        assert!(s.contains("up 'tun0' '02:00:00:00:00:02' 10.77.0.1/24 off"), "{s}");
        // It parses as sh, wrapped as exec sends it.
        let wrapped = format!("sh -c {}", sq(&s));
        let out = std::process::Command::new("/bin/sh").arg("-n").arg("-c").arg(&wrapped).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }

    #[test]
    fn windows_commands() {
        let c = cfg("windows", "wan = \"Customer VPN\"\nlan = 2\nforward = [{ port = 4444, to = \"192.168.137.50\" }]\nto6 = [{ port = 8445, to = \"[2001:db8::10]:445\" }]\n");
        let s = windows_up(&c, c.gateway.as_ref().unwrap()).unwrap();
        assert!(s.contains(r"& 'C:\ProgramData\vroom-gw.ps1' up 'Customer VPN' '02:00:00:00:00:02'"), "{s}");
        assert!(s.contains("fwd tcp 4444 '192.168.137.50'") && s.contains("to6 8445 '[2001:db8::10]:445'"), "{s}");
        assert_eq!(pq("it's"), "'it''s'");
    }

    #[test]
    fn statuses() {
        let (up, sum, g, _) = parse_status("LAN enp0s6 10.77.0.1/24 fd77::1/64 -> WAN wan0\nfwd: -i wan0 ...\nlease: 10.77.0.185 02:9d:a6:ad:b1:28 linner\nlease: fd77::1ce linner\nneigh6: fd77::1ce 02:9d:a6:ad:b1:28\nlease: 10.77.0.9 02:00:00:00:00:09 *\n");
        assert!(up);
        assert_eq!(sum, "LAN enp0s6 10.77.0.1/24 fd77::1/64 -> WAN wan0");
        assert_eq!(g, vec!["10.77.0.185 02:9d:a6:ad:b1:28 linner", "fd77::1ce linner", "fd77::1ce 02:9d:a6:ad:b1:28", "10.77.0.9 02:00:00:00:00:09"]);
        // Down, the guest's interfaces still come (the way-out list).
        let (up, sum, g, i) = parse_status("down\niface: enp0s7 02:00:00:00:00:07\niface: wlx00c0ca123456 00:C0:CA:12:34:56\niface: tun0 -\n");
        assert_eq!((up, sum.as_str(), g.len()), (false, "", 0));
        let want = |v: &[(&str, &str)]| v.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect::<Vec<_>>();
        assert_eq!(i, want(&[("enp0s7", "02:00:00:00:00:07"), ("wlx00c0ca123456", "00:c0:ca:12:34:56"), ("tun0", "-")]));
        let (up, sum, g, i) = parse_status("WAN CustomerVPN\r\nLAN Ethernet 3\r\nlease: 192.168.137.50 02:00:00:00:00:05\r\niface: Wi-Fi 2 3c:7c:3f:00:00:01\r\n");
        assert_eq!(i, want(&[("Wi-Fi 2", "3c:7c:3f:00:00:01")]));
        assert!(up);
        assert_eq!(sum, "LAN Ethernet 3 -> WAN CustomerVPN");
        assert_eq!(g, vec!["192.168.137.50 02:00:00:00:00:05"]);
    }
}
