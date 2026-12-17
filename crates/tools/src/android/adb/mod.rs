//! adb client: the device side of `adb connect`, over TCP, std only.
//!
//! One [`Device`] is one transport connection; one [`Stream`] is open on
//! it at a time (what the CLI and the clipboard bridge need). Everything
//! the device says is checked: packet sizes, stream ids, buffered bytes,
//! sync and shell framing; every wait has a deadline.
//!
//! ```text
//! Device::connect(addr)          CNXN (AUTH: Error::Auth)
//! dev.shell("id", ..)            shell,v2,raw: (exit status), else shell: + marker
//! dev.exec_out("screencap -p")   exec: (raw stdout)
//! dev.push / pull / stat         sync:
//! dev.install(&[apk])            exec:cmd package install -S (install-create/write/commit for splits)
//! dev.root() / unroot()          root: / unroot: (adbd restarts: connect again)
//! dev.reboot("")                 reboot:
//! ```

pub mod sync;
pub mod wire;

use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::{Duration, Instant};

pub use wire::{Error, Limits, Result};
use wire::{Packet, CLSE, CNXN, MAX_PAYLOAD, OKAY, OPEN, WRTE};

/// A byte pipe to adbd (TCP; a Unix socket pair in tests).
pub trait Io: Read + Write + Send {
    fn set_read_timeout(&self, d: Option<Duration>) -> std::io::Result<()>;
}

impl Io for TcpStream {
    fn set_read_timeout(&self, d: Option<Duration>) -> std::io::Result<()> {
        TcpStream::set_read_timeout(self, d)
    }
}

impl Io for std::os::unix::net::UnixStream {
    fn set_read_timeout(&self, d: Option<Duration>) -> std::io::Result<()> {
        std::os::unix::net::UnixStream::set_read_timeout(self, d)
    }
}

/// Features we can use if the device offers them.
const HOST_BANNER: &[u8] = b"host::features=shell_v2,cmd,stat_v2\0";
/// Longest banner, service reply or failure text kept.
const TEXT_MAX: usize = 64 << 10;

/// The stream open now.
#[derive(Debug)]
struct Cur {
    local: u32,
    /// 0 until the device took the OPEN.
    remote: u32,
    inbound: VecDeque<u8>,
    closed: bool,
    /// Our last WRTE was acknowledged.
    acked: bool,
}

/// A connection to one adbd.
pub struct Device {
    io: Box<dyn Io>,
    rbuf: Vec<u8>,
    banner: String,
    features: Vec<String>,
    /// Biggest WRTE payload the device takes.
    max_write: usize,
    next_id: u32,
    limits: Limits,
    cur: Option<Cur>,
}

impl std::fmt::Debug for Device {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Device").field("banner", &self.banner).finish()
    }
}

/// What a shell command did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Output {
    /// Exit status; None if the device didn't say (stream cut).
    pub status: Option<i32>,
    pub stdout: Vec<u8>,
    /// Empty without shell v2 (stderr is in stdout then).
    pub stderr: Vec<u8>,
    /// Some output was dropped past the cap.
    pub truncated: bool,
}

impl Output {
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).trim_end().to_string()
    }

    /// Ok if it exited 0, else its words.
    pub fn ok(self) -> Result<Output> {
        if self.status == Some(0) {
            return Ok(self);
        }
        let mut why = String::from_utf8_lossy(if self.stderr.is_empty() { &self.stdout } else { &self.stderr }).trim().to_string();
        why.truncate(why.char_indices().nth(500).map_or(why.len(), |(i, _)| i));
        Err(Error::Failed(match self.status {
            Some(s) => format!("exit {s}: {why}"),
            None => format!("no exit status: {why}"),
        }))
    }
}

/// One read from a stream.
#[derive(Debug, PartialEq, Eq)]
pub enum Got {
    Data(Vec<u8>),
    /// The device closed it.
    Eof,
    /// Nothing within the wait.
    Idle,
}

impl Device {
    /// Connect to adbd at `addr` (a VM's forwarded port: [`crate::android::adb::target`]).
    pub fn connect(addr: SocketAddr, limits: Limits) -> Result<Device> {
        let s = TcpStream::connect_timeout(&addr, limits.connect).map_err(|e| Error::Unreachable(format!("{addr}: {e}")))?;
        let _ = s.set_nodelay(true);
        s.set_write_timeout(Some(limits.idle)).map_err(|e| Error::Io(e.to_string()))?;
        Device::handshake(Box::new(s), limits)
    }

    /// `connect` on a host:port string.
    pub fn connect_str(addr: &str, limits: Limits) -> Result<Device> {
        let a = addr.to_socket_addrs().map_err(|e| Error::Unreachable(format!("{addr}: {e}")))?.next().ok_or_else(|| Error::Unreachable(addr.into()))?;
        Device::connect(a, limits)
    }

    /// CNXN on an open pipe.
    pub fn handshake(io: Box<dyn Io>, limits: Limits) -> Result<Device> {
        let mut d = Device { io, rbuf: Vec::new(), banner: String::new(), features: Vec::new(), max_write: 4096, next_id: 0, limits, cur: None };
        // A forward with nothing behind it yet takes the connection and
        // drops it: adbd isn't up.
        match d.send(&Packet::new(CNXN, wire::VERSION, MAX_PAYLOAD as u32, HOST_BANNER)) {
            Err(Error::Closed | Error::Io(_)) => return Err(Error::NotReady),
            r => r?,
        }
        let deadline = Instant::now() + limits.connect;
        loop {
            let p = match d.recv(deadline, "the device's CNXN") {
                Err(Error::Closed) | Err(Error::Io(_)) => return Err(Error::NotReady),
                r => r?,
            };
            match p.cmd {
                CNXN => {
                    // Its payload limit: never below 4 KiB (protocol v1's), never above ours.
                    d.max_write = (p.arg1 as usize).clamp(4096, MAX_PAYLOAD);
                    let text = String::from_utf8_lossy(&p.data[..p.data.len().min(TEXT_MAX)]).trim_end_matches('\0').to_string();
                    d.features = text
                        .split(';')
                        .find_map(|kv| kv.split("features=").nth(1))
                        .map(|f| f.split(',').filter(|s| !s.is_empty()).map(str::to_string).collect())
                        .unwrap_or_default();
                    d.banner = text;
                    return Ok(d);
                }
                wire::AUTH => return Err(Error::Auth),
                wire::STLS => return Err(Error::Protocol("the device wants TLS (wireless debugging pairing): not supported".into())),
                _ => {}
            }
        }
    }

    /// The device's banner (`device::ro.product.name=...;features=...`).
    pub fn banner(&self) -> &str {
        &self.banner
    }

    pub fn has_feature(&self, f: &str) -> bool {
        self.features.iter().any(|x| x == f)
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    fn send(&mut self, p: &Packet) -> Result<()> {
        self.io.write_all(&p.encode()).map_err(|e| match e.kind() {
            ErrorKind::BrokenPipe | ErrorKind::ConnectionReset => Error::Closed,
            ErrorKind::WouldBlock | ErrorKind::TimedOut => Error::Timeout("sending"),
            _ => Error::Io(e.to_string()),
        })
    }

    /// The next packet, by `deadline`.
    fn recv(&mut self, deadline: Instant, what: &'static str) -> Result<Packet> {
        let mut buf = [0u8; 64 << 10];
        loop {
            if let Some((p, n)) = Packet::decode(&self.rbuf, MAX_PAYLOAD)? {
                self.rbuf.drain(..n);
                return Ok(p);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Error::Timeout(what));
            }
            self.io.set_read_timeout(Some(left.max(Duration::from_millis(1)))).map_err(|e| Error::Io(e.to_string()))?;
            match self.io.read(&mut buf) {
                Ok(0) => return Err(Error::Closed),
                Ok(n) => self.rbuf.extend_from_slice(&buf[..n]),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {}
                Err(e) if matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe) => return Err(Error::Closed),
                Err(e) => return Err(Error::Io(e.to_string())),
            }
        }
    }

    /// Take one packet and apply it to the open stream.
    fn pump(&mut self, deadline: Instant, what: &'static str) -> Result<()> {
        let p = self.recv(deadline, what)?;
        let buffer = self.limits.buffer;
        let Some(c) = self.cur.as_mut() else {
            if p.cmd == WRTE {
                // A stream we closed: tell it again.
                self.send(&Packet::new(CLSE, p.arg1, p.arg0, b""))?;
            }
            return Ok(());
        };
        if p.cmd == CNXN {
            // adbd restarted the transport (root:, unroot:).
            c.closed = true;
            return Err(Error::Closed);
        }
        if p.arg1 != c.local || c.closed {
            if p.cmd == WRTE {
                self.send(&Packet::new(CLSE, p.arg1, p.arg0, b""))?;
            }
            return Ok(());
        }
        // Once it took the OPEN, only that remote id is this stream.
        if c.remote != 0 && p.arg0 != c.remote && p.cmd != CLSE {
            return Err(Error::Protocol("a packet from another stream id".into()));
        }
        match p.cmd {
            OKAY => {
                if c.remote == 0 {
                    if p.arg0 == 0 {
                        return Err(Error::Protocol("OKAY with remote id 0".into()));
                    }
                    c.remote = p.arg0;
                }
                c.acked = true;
            }
            WRTE => {
                if c.remote == 0 {
                    return Err(Error::Protocol("data before the stream was open".into()));
                }
                if c.inbound.len() + p.data.len() > buffer {
                    return Err(Error::Protocol(format!("more than {buffer} bytes not read yet")));
                }
                c.inbound.extend(&p.data);
                let (l, r) = (c.local, c.remote);
                self.send(&Packet::new(OKAY, l, r, b""))?;
            }
            CLSE => c.closed = true,
            _ => {}
        }
        Ok(())
    }

    /// Open `service` (`shell:...`, `sync:`, ...).
    pub fn open(&mut self, service: &str) -> Result<Stream<'_>> {
        if let Some(c) = self.cur.take() {
            if !c.closed && c.remote != 0 {
                self.send(&Packet::new(CLSE, c.local, c.remote, b""))?;
            }
        }
        if service.len() + 1 > self.max_write || service.contains('\0') {
            return Err(Error::Protocol("service name too long or with a NUL".into()));
        }
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let local = self.next_id;
        self.cur = Some(Cur { local, remote: 0, inbound: VecDeque::new(), closed: false, acked: false });
        let mut name = service.as_bytes().to_vec();
        name.push(0);
        self.send(&Packet::new(OPEN, local, 0, &name))?;
        let deadline = Instant::now() + self.limits.idle;
        loop {
            let c = self.cur.as_ref().ok_or(Error::Closed)?;
            if c.remote != 0 {
                break;
            }
            if c.closed {
                self.cur = None;
                let svc: String = service.split(':').next().unwrap_or(service).chars().take(40).collect();
                return Err(Error::Refused(format!("{svc}:")));
            }
            self.pump(deadline, "opening a service")?;
        }
        Ok(Stream { dev: self })
    }

    /// Run `cmd` in `sh` on the device: its output (each stream at most
    /// `max_out` bytes kept) and exit status. Shell v2 if offered, else a
    /// marker line carries the status (stderr then comes with stdout).
    pub fn shell(&mut self, cmd: &str, timeout: Duration, max_out: usize) -> Result<Output> {
        let deadline = Instant::now() + timeout;
        if self.has_feature("shell_v2") {
            let mut s = self.open(&format!("shell,v2,raw:{cmd}"))?;
            // No stdin: commands that read it see EOF.
            s.write_all(&[4, 0, 0, 0, 0])?;
            let mut out = Output::default();
            let mut buf: Vec<u8> = Vec::new();
            loop {
                while let Some((id, data)) = shell_v2_packet(&mut buf)? {
                    match id {
                        1 | 2 => {
                            let o = if id == 1 { &mut out.stdout } else { &mut out.stderr };
                            let keep = data.len().min(max_out.saturating_sub(o.len()));
                            o.extend_from_slice(&data[..keep]);
                            out.truncated |= keep < data.len();
                        }
                        3 => {
                            if data.len() != 1 {
                                return Err(Error::Protocol("shell v2 exit packet of the wrong size".into()));
                            }
                            out.status = Some(data[0] as i32);
                        }
                        _ => {}
                    }
                }
                match s.read_until(deadline)? {
                    Got::Data(d) => buf.extend_from_slice(&d),
                    Got::Eof => break,
                    Got::Idle => return Err(Error::Timeout("the command")),
                }
            }
            s.close();
            return Ok(out);
        }
        let mut s = self.open(&format!("shell:{cmd} ; printf '\\n{MARKER}%d\\n' $?"))?;
        let (mut stdout, truncated) = s.read_to_end(max_out + MARKER.len() + 16, deadline)?;
        s.close();
        let mut status = None;
        if let Some(at) = rfind(&stdout, format!("\n{MARKER}").as_bytes()) {
            let tail = String::from_utf8_lossy(&stdout[at + 1 + MARKER.len()..]).trim().to_string();
            status = tail.parse::<i32>().ok();
            stdout.truncate(at);
        }
        let truncated = truncated || stdout.len() > max_out;
        stdout.truncate(max_out);
        Ok(Output { status, stdout, stderr: Vec::new(), truncated })
    }

    /// `exec:cmd`: its raw stdout (no pty, binary safe), at most `max`
    /// bytes, and whether that was all.
    pub fn exec_out(&mut self, cmd: &str, timeout: Duration, max: usize) -> Result<(Vec<u8>, bool)> {
        let deadline = Instant::now() + timeout;
        let mut s = self.open(&format!("exec:{cmd}"))?;
        let (v, cut) = s.read_to_end(max, deadline)?;
        s.close();
        Ok((v, !cut))
    }

    /// Open a service that answers with one message and closes (`root:`).
    fn one_shot(&mut self, service: &str) -> Result<String> {
        let deadline = Instant::now() + self.limits.idle;
        let mut s = self.open(service)?;
        let r = s.read_to_end(TEXT_MAX, deadline);
        let text = match r {
            Ok((v, _)) => String::from_utf8_lossy(&v).trim().to_string(),
            // adbd restarting can cut it short.
            Err(Error::Closed) => String::new(),
            Err(e) => return Err(e),
        };
        Ok(text)
    }

    /// adbd as root (userdebug). adbd restarts: this connection ends;
    /// connect again ([`wait_ready`]). Its words.
    pub fn root(&mut self) -> Result<String> {
        self.one_shot("root:")
    }

    pub fn unroot(&mut self) -> Result<String> {
        self.one_shot("unroot:")
    }

    /// `reboot:` (`how`: "" normal, "bootloader", "recovery").
    pub fn reboot(&mut self, how: &str) -> Result<()> {
        match self.one_shot(&format!("reboot:{how}")) {
            Ok(_) | Err(Error::Closed) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// `getprop NAME`, trimmed.
    pub fn getprop(&mut self, name: &str) -> Result<String> {
        if !name.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)) {
            return Err(Error::Failed(format!("bad property name {name:?}")));
        }
        Ok(self.shell(&format!("getprop {name}"), self.limits.idle, 4096)?.stdout_text())
    }

    /// Whether adbd runs as root.
    pub fn is_root(&mut self) -> Result<bool> {
        Ok(self.shell("id -u", self.limits.idle, 64)?.ok()?.stdout_text() == "0")
    }

    /// Install APK files (several: one app's split APKs). `extra`: more
    /// `pm install` flags (`-r -t -d -g`...). The device's words.
    pub fn install(&mut self, apks: &[&Path], extra: &[&str]) -> Result<String> {
        if apks.is_empty() {
            return Err(Error::Failed("no APK given".into()));
        }
        if !self.has_feature("cmd") {
            return Err(Error::Failed("this device has no `cmd` service (Android 7 or older)".into()));
        }
        for f in extra {
            if !f.starts_with('-') || !f.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
                return Err(Error::Failed(format!("install flag {f:?}: only -x style flags")));
            }
        }
        let flags = extra.join(" ");
        let mut files = Vec::new();
        for p in apks {
            let f = std::fs::File::open(p).map_err(|e| Error::Failed(format!("{}: {e}", p.display())))?;
            let size = f.metadata().map_err(|e| Error::Failed(format!("{}: {e}", p.display())))?.len();
            files.push((f, size));
        }
        let timeout = Duration::from_secs(600);
        if files.len() == 1 {
            let (mut f, size) = files.remove(0);
            return self.install_stream(&format!("cmd package install {flags} -S {size}"), &mut f, size, timeout);
        }
        let total: u64 = files.iter().map(|f| f.1).sum();
        let out = self.exec_out(&format!("cmd package install-create {flags} -S {total}"), timeout, TEXT_MAX)?.0;
        let text = String::from_utf8_lossy(&out).to_string();
        let id = text.split_once('[').and_then(|(_, r)| r.split_once(']')).map(|(id, _)| id.to_string()).filter(|id| !id.is_empty() && id.bytes().all(|c| c.is_ascii_digit()));
        let Some(id) = id else { return Err(Error::Failed(format!("install-create: {}", text.trim()))) };
        let r = (|| {
            for (i, (f, size)) in files.iter_mut().enumerate() {
                self.install_stream(&format!("cmd package install-write -S {size} {id} {i}.apk -"), f, *size, timeout)?;
            }
            let out = self.exec_out(&format!("cmd package install-commit {id}"), timeout, TEXT_MAX)?.0;
            success(&out)
        })();
        if r.is_err() {
            let _ = self.exec_out(&format!("cmd package install-abandon {id}"), timeout, TEXT_MAX);
        }
        r
    }

    /// Stream `size` bytes into `service` (an `exec:` that reads stdin),
    /// then read its answer: Ok if it says Success.
    fn install_stream(&mut self, cmd: &str, from: &mut dyn Read, size: u64, timeout: Duration) -> Result<String> {
        let deadline = Instant::now() + timeout;
        let mut s = self.open(&format!("exec:{cmd}"))?;
        let chunk = s.max_write();
        let mut buf = vec![0u8; chunk];
        let mut left = size;
        while left > 0 {
            let want = (left as usize).min(chunk);
            let n = from.read(&mut buf[..want]).map_err(|e| Error::Failed(format!("reading the APK: {e}")))?;
            if n == 0 {
                return Err(Error::Failed("the APK got shorter while being sent".into()));
            }
            s.write_all(&buf[..n])?;
            left -= n as u64;
        }
        let (out, _) = s.read_to_end(TEXT_MAX, deadline)?;
        s.close();
        success(&out)
    }
}

/// `pm install`'s answer: "Success", or why not.
fn success(out: &[u8]) -> Result<String> {
    let text = String::from_utf8_lossy(out).trim().to_string();
    if text.lines().any(|l| l.trim() == "Success" || l.starts_with("Success:")) {
        Ok(text)
    } else {
        Err(Error::Failed(if text.is_empty() { "install failed (no answer)".into() } else { text }))
    }
}

/// Marks the exit status at the end of a shell v1 command's output.
const MARKER: &str = "\u{1e}vroom-exit=";

fn rfind(h: &[u8], n: &[u8]) -> Option<usize> {
    (0..=h.len().checked_sub(n.len())?).rev().find(|&i| &h[i..i + n.len()] == n)
}

/// Longest shell v2 packet taken.
const SHELL_PACKET_MAX: usize = 1 << 20;

/// One shell v2 packet (`id u8 | len u32 LE | data`) off the front of `buf`.
fn shell_v2_packet(buf: &mut Vec<u8>) -> Result<Option<(u8, Vec<u8>)>> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let len = u32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    if len > SHELL_PACKET_MAX {
        return Err(Error::Protocol(format!("shell v2 packet of {len} bytes")));
    }
    if buf.len() < 5 + len {
        return Ok(None);
    }
    let id = buf[0];
    let data = buf[5..5 + len].to_vec();
    buf.drain(..5 + len);
    Ok(Some((id, data)))
}

/// The open stream; closed when dropped.
pub struct Stream<'a> {
    dev: &'a mut Device,
}

impl std::fmt::Debug for Stream<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Stream")
    }
}

impl Stream<'_> {
    fn cur(&mut self) -> Result<&mut Cur> {
        self.dev.cur.as_mut().ok_or(Error::Closed)
    }

    pub fn max_write(&self) -> usize {
        self.dev.max_write
    }

    /// Send all of `data`, each packet acknowledged before the next.
    pub fn write_all(&mut self, data: &[u8]) -> Result<()> {
        for chunk in data.chunks(self.dev.max_write) {
            let c = self.cur()?;
            if c.closed {
                return Err(Error::Closed);
            }
            c.acked = false;
            let (l, r) = (c.local, c.remote);
            self.dev.send(&Packet::new(WRTE, l, r, chunk))?;
            let deadline = Instant::now() + self.dev.limits.idle;
            loop {
                let c = self.cur()?;
                if c.acked {
                    break;
                }
                if c.closed {
                    return Err(Error::Closed);
                }
                self.dev.pump(deadline, "the device to take data")?;
            }
        }
        Ok(())
    }

    /// What came, waiting until `deadline` at most.
    pub fn read_until(&mut self, deadline: Instant) -> Result<Got> {
        loop {
            let c = self.cur()?;
            if !c.inbound.is_empty() {
                return Ok(Got::Data(c.inbound.drain(..).collect()));
            }
            if c.closed {
                return Ok(Got::Eof);
            }
            match self.dev.pump(deadline, "data") {
                Err(Error::Timeout(_)) => return Ok(Got::Idle),
                r => r?,
            }
        }
    }

    /// Exactly `n` bytes (sync framing).
    pub fn read_exact(&mut self, n: usize, deadline: Instant) -> Result<Vec<u8>> {
        loop {
            let c = self.cur()?;
            if c.inbound.len() >= n {
                return Ok(c.inbound.drain(..n).collect());
            }
            if c.closed {
                return Err(Error::Closed);
            }
            self.dev.pump(deadline, "data")?;
        }
    }

    /// Everything until the device closes it, keeping `max` bytes; and
    /// whether more came than that.
    pub fn read_to_end(&mut self, max: usize, deadline: Instant) -> Result<(Vec<u8>, bool)> {
        let mut v = Vec::new();
        let mut cut = false;
        loop {
            match self.read_until(deadline)? {
                Got::Data(d) => {
                    let keep = d.len().min(max - v.len());
                    v.extend_from_slice(&d[..keep]);
                    cut |= keep < d.len();
                }
                Got::Eof => return Ok((v, cut)),
                Got::Idle => return Err(Error::Timeout("the end of the output")),
            }
        }
    }

    /// Close it (also done on drop).
    pub fn close(self) {}
}

impl Drop for Stream<'_> {
    fn drop(&mut self) {
        if let Some(c) = self.dev.cur.take() {
            if !c.closed && c.remote != 0 {
                let _ = self.dev.send(&Packet::new(CLSE, c.local, c.remote, b""));
            }
        }
    }
}

/// Connect to `addr` until adbd answers (it restarts after `root:`, or
/// the VM is booting), by `timeout`.
pub fn wait_ready(addr: SocketAddr, limits: Limits, timeout: Duration) -> Result<Device> {
    let deadline = Instant::now() + timeout;
    loop {
        match Device::connect(addr, limits) {
            Ok(d) => return Ok(d),
            Err(e @ (Error::Auth | Error::Protocol(_))) => return Err(e),
            Err(e) if Instant::now() >= deadline => return Err(e),
            Err(_) => std::thread::sleep(Duration::from_millis(500)),
        }
    }
}

/// Wait until Android says it finished booting (`sys.boot_completed=1`).
pub fn wait_booted(addr: SocketAddr, limits: Limits, timeout: Duration) -> Result<Device> {
    let deadline = Instant::now() + timeout;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let mut d = wait_ready(addr, limits, left)?;
        match d.getprop("sys.boot_completed") {
            Ok(v) if v == "1" => return Ok(d),
            Err(e @ (Error::Auth | Error::Protocol(_))) => return Err(e),
            _ if Instant::now() >= deadline => return Err(Error::Timeout("sys.boot_completed=1")),
            _ => std::thread::sleep(Duration::from_secs(1)),
        }
    }
}

/// A connection to adbd running as root: asks for it (`root:`) if it
/// isn't, then connects again.
pub fn rooted(addr: SocketAddr, limits: Limits) -> Result<Device> {
    let mut d = Device::connect(addr, limits)?;
    if d.is_root()? {
        return Ok(d);
    }
    let said = d.root()?;
    drop(d);
    std::thread::sleep(Duration::from_millis(500));
    let mut d = wait_ready(addr, limits, Duration::from_secs(30))?;
    if !d.is_root()? {
        return Err(Error::Failed(format!("adbd didn't become root (a user build?): {said}")));
    }
    Ok(d)
}

/// Quote `s` for the device's `sh`.
pub fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub mod target;

#[cfg(test)]
pub(crate) mod fake;

#[cfg(test)]
mod tests;
