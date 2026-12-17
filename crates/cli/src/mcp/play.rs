//! The playground: the one folder `vroom mcp` works in. An MCP client
//! names VMs, never host paths; every VM it reaches was made here, from
//! a fixed template, and is checked against the policy before each start.
//!
//! ```text
//! <root>/.vroom-playground      ours: made by us, or the folder was empty
//! <root>/vms/<name>/            a VM (vroom new --ready)
//! <root>/run/<name>.in          its console (FIFO): Ctrl-A keys
//! <root>/run/<name>.log         serial console and notes, since its start
//! <root>/run/<name>.pid|.create.log|.account   its creation
//! <root>/iso/                   installer ISOs the user put there
//! <root>/tmp/                   files on their way between guests
//! ```

use std::io::{Read, Seek, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use vroom_config::{NetKind, Serial, VmConfig};
use vroom_vmm::state::{self, hostile, StateLock};

use crate::guest;

const MARKER: &str = ".vroom-playground";
/// The account every playground VM gets (not the host user's name).
const GUEST_USER: &str = "vroom";
/// The MCP client's own VM, in `guest_copy`.
pub const SELF: &str = "self";
/// Most bytes `guest_copy` moves.
pub(super) const COPY_MAX: u64 = 4 << 30;
/// Most bytes `guest_write_file` takes and `guest_read_file` gives.
pub const FILE_MAX: u64 = 8 << 20;
const RUN_FILES: [&str; 5] = ["in", "log", "pid", "create.log", "account"];

#[derive(Debug, Clone)]
pub struct Limits {
    pub max_vms: usize,
    pub max_running: usize,
    pub max_cpus: u32,
    pub max_memory_mib: u64,
    pub max_disk_gib: u64,
    pub allow_lan: bool,
    /// `debug_*` tools: VMs under `vroom-lab`, whose VMM isn't sandboxed.
    pub debugger: bool,
}

#[derive(Debug)]
pub struct Playground {
    root: PathBuf,
    pub(super) limits: Limits,
    /// This `vroom`: it makes and runs the VMs.
    pub(super) exe: PathBuf,
    /// The MCP client's VM file (`vroom mcp tunnel`).
    agent_vm: Option<PathBuf>,
    /// One create, start, stop or delete at a time.
    change: Mutex<()>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Creating,
    /// Creation ended without a VM: `.create.log` says why.
    Failed,
    Stopped,
    Suspended,
    Running,
}

impl State {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            State::Creating => "creating",
            State::Failed => "failed",
            State::Stopped => "stopped",
            State::Suspended => "suspended",
            State::Running => "running",
        }
    }
}

/// How `vm_stop` ends a VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Shutdown,
    PowerOff,
    Suspend,
}

/// A name a client may give a VM.
fn name_ok(n: &str) -> bool {
    vroom_config::valid_name(n) && n.len() <= 32 && n != SELF && n.as_bytes()[0].is_ascii_alphanumeric()
}

/// The file name of a process's executable.
#[cfg(target_os = "macos")]
pub(super) fn exe_name(pid: u32) -> Option<String> {
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: the buffer is as large as the call allows.
    let n = unsafe { libc::proc_pidpath(pid as libc::c_int, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    Path::new(&*String::from_utf8_lossy(&buf[..n as usize])).file_name().map(|f| f.to_string_lossy().into_owned())
}

#[cfg(not(target_os = "macos"))]
pub(super) fn exe_name(pid: u32) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok()?.file_name().map(|f| f.to_string_lossy().into_owned())
}

pub(super) fn random_hex(bytes: usize) -> Result<String, String> {
    let mut b = vec![0u8; bytes];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).map_err(|e| format!("/dev/urandom: {e}"))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

fn private_dir(p: &Path) -> Result<(), String> {
    if !p.is_dir() {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(p).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    Ok(())
}

/// The last `max` bytes of a text file of ours.
pub(super) fn tail(p: &Path, max: u64) -> String {
    let Ok(mut f) = std::fs::File::open(p) else { return String::new() };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let _ = f.seek(std::io::SeekFrom::Start(len.saturating_sub(max)));
    let mut b = Vec::new();
    let _ = f.take(max).read_to_end(&mut b);
    clean(&b)
}

/// Guest bytes as text for a client: no escape sequences, no control
/// characters but newline and tab (the text may end up on a terminal).
pub fn clean(b: &[u8]) -> String {
    let s = String::from_utf8_lossy(b);
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\x1b' => match it.peek() {
                // CSI: to its final byte.
                Some('[') => {
                    it.next();
                    for c in it.by_ref() {
                        if ('\x40'..='\x7e').contains(&c) {
                            break;
                        }
                    }
                }
                // OSC, DCS, SOS, PM, APC: to BEL or ST.
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    while let Some(c) = it.next() {
                        if c == '\x07' || (c == '\x1b' && it.next_if_eq(&'\\').is_some()) {
                            break;
                        }
                    }
                }
                _ => {}
            },
            '\n' | '\t' => out.push(c),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

pub(super) fn wait_for(limit: Duration, mut done: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + limit;
    loop {
        if done() {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A child that outlives us and whoever started us (its own session).
fn detached(cmd: &mut Command) -> std::io::Result<Child> {
    use std::os::unix::process::CommandExt;
    // SAFETY: setsid is async-signal-safe and touches no memory.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        })
    };
    cmd.spawn()
}

/// What in a VM file is outside the playground's policy.
fn violations(cfg: &mut VmConfig, name: &str, dir: &Path, allow_lan: bool) -> Vec<String> {
    let mut bad = Vec::new();
    let mut no = |cond: bool, what: &str| {
        if cond {
            bad.push(what.to_string());
        }
    };
    no(cfg.name != name, "its name isn't its folder's");
    no(!cfg.security.sandbox, "the sandbox is off");
    no(!cfg.shares.is_empty(), "shared folders");
    no(!cfg.usb.is_empty(), "USB devices");
    no(cfg.camera, "the camera");
    no(cfg.virtual_camera.is_some_and(|v| v.mac), "the Mac camera as the virtual camera's picture ([virtual_camera] mac)");
    no(cfg.audio.input, "the microphone");
    no(cfg.gateway.is_some(), "a gateway");
    no(!matches!(cfg.serial, Serial::Stdio | Serial::None), "a serial console file");
    for n in &cfg.nets {
        no(n.mode != NetKind::Nat, "a network that isn't NAT");
        no(n.allow_host_loopback || !n.host_ports.is_empty(), "host loopback");
        no(n.port_forwards.iter().any(|f| f.host_addr != "127.0.0.1" && f.host_addr != "::1"), "a port forward open to other machines");
        no(!n.block_private && !allow_lan, "LAN access (block_private is off)");
    }
    let mut outside = false;
    cfg.each_path(|p| {
        let lexical = p.starts_with(dir) && !p.components().any(|c| matches!(c, Component::ParentDir));
        let link = std::fs::symlink_metadata(&*p).is_ok_and(|m| m.file_type().is_symlink());
        outside |= !lexical || link;
    });
    no(outside, "a file outside its folder");
    bad
}

impl Playground {
    /// `root`: made if missing; an existing folder must be a playground
    /// already or empty (never somebody's home or VM library).
    pub fn open(root: &Path, limits: Limits, agent_vm: Option<PathBuf>) -> Result<Playground, String> {
        let err = |e: std::io::Error| format!("{}: {e}", root.display());
        private_dir(root)?;
        let root = std::fs::canonicalize(root).map_err(err)?;
        if !root.join(MARKER).is_file() {
            if std::fs::read_dir(&root).map_err(err)?.next().is_some() {
                return Err(format!("{}: not a playground (no {MARKER}) and not empty: give an empty or new folder", root.display()));
            }
            std::fs::write(root.join(MARKER), "vroom mcp works in this folder: VMs it makes, nothing else.\n").map_err(err)?;
        }
        for d in ["vms", "run", "iso", "tmp"] {
            private_dir(&root.join(d))?;
        }
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        Ok(Playground { root, limits, exe, agent_vm, change: Mutex::new(()) })
    }

    pub(super) fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.change.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The VM's folder; the name is checked here, for every caller.
    pub(super) fn dir(&self, name: &str) -> Result<PathBuf, String> {
        if !name_ok(name) {
            return Err(format!("{name:?}: a VM name is 1 to 32 letters, digits, '.', '_' or '-', starting with a letter or digit"));
        }
        Ok(self.root.join("vms").join(name))
    }

    pub(super) fn config(&self, name: &str) -> Result<PathBuf, String> {
        Ok(self.dir(name)?.join(format!("{name}.toml")))
    }

    pub(super) fn state_dir(&self, name: &str) -> Result<PathBuf, String> {
        Ok(self.dir(name)?.join(format!("{name}.state")))
    }

    fn run_file(&self, name: &str, ext: &str) -> PathBuf {
        self.root.join("run").join(format!("{name}.{ext}"))
    }

    /// Host paths out of text a client reads.
    pub fn scrub(&self, s: &str) -> String {
        let mut s = s.replace(&*self.root.to_string_lossy(), "<playground>");
        // Socket and log names (ours) are under the temp folder.
        let tmp = std::env::temp_dir();
        if tmp.components().count() > 2 {
            s = s.replace(tmp.to_string_lossy().trim_end_matches('/'), "<tmp>");
        }
        if let Some(home) = std::env::var_os("HOME").filter(|h| h.len() > 1) {
            s = s.replace(&*home.to_string_lossy(), "~");
        }
        s
    }

    fn creating(&self, name: &str) -> bool {
        let pid = std::fs::read_to_string(self.run_file(name, "pid")).ok().and_then(|s| s.trim().parse::<u32>().ok());
        pid.is_some_and(|p| p > 1 && exe_name(p).as_deref() == Some("vroom"))
    }

    fn state(&self, name: &str) -> Result<State, String> {
        // `vroom new --ready` writes the VM file last.
        if !self.config(name)?.is_file() {
            return Ok(if self.creating(name) { State::Creating } else { State::Failed });
        }
        let st = self.state_dir(name)?;
        Ok(if StateLock::in_use(&st) {
            State::Running
        } else if state::is_suspended(&st) {
            State::Suspended
        } else {
            State::Stopped
        })
    }

    /// Every VM: a folder, or a creation that left its log.
    fn names(&self) -> Vec<String> {
        let mut v = Vec::new();
        for e in std::fs::read_dir(self.root.join("vms")).into_iter().flatten().flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                v.push(e.file_name().to_string_lossy().into_owned());
            }
        }
        for e in std::fs::read_dir(self.root.join("run")).into_iter().flatten().flatten() {
            let f = e.file_name().to_string_lossy().into_owned();
            if let Some(n) = f.strip_suffix(".create.log") {
                v.push(n.to_string());
            }
        }
        v.retain(|n| name_ok(n));
        v.sort();
        v.dedup();
        v
    }

    pub(super) fn known(&self, name: &str) -> Result<State, String> {
        self.dir(name)?;
        if !self.names().iter().any(|n| n == name) {
            return Err(format!("no VM {name:?} here (vm_list)"));
        }
        self.state(name)
    }

    pub(super) fn running(&self, name: &str) -> Result<(), String> {
        match self.known(name)? {
            State::Running => Ok(()),
            s => Err(format!("{name} is {}: vm_start first", s.as_str())),
        }
    }

    /// The VM file, if it is within the policy.
    pub(super) fn audit(&self, name: &str) -> Result<VmConfig, String> {
        let dir = self.dir(name)?;
        if !std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            return Err(format!("{name}: not a folder"));
        }
        let mut cfg = VmConfig::load(&self.config(name)?).map_err(|e| e.to_string())?;
        let bad = violations(&mut cfg, name, &dir, self.limits.allow_lan);
        if !bad.is_empty() {
            return Err(format!("{name}'s VM file has what a playground VM can't have: {}", bad.join(", ")));
        }
        if cfg.cpus > self.limits.max_cpus || cfg.memory_mib > self.limits.max_memory_mib {
            return Err(format!("{name}: more CPUs or memory than the playground's limits"));
        }
        Ok(cfg)
    }

    pub fn info(&self) -> Value {
        let isos: Vec<String> = std::fs::read_dir(self.root.join("iso"))
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.to_ascii_lowercase().ends_with(".iso") && vroom_config::valid_name(n))
            .collect();
        let free = std::fs::File::open(&self.root).ok().and_then(|f| state::free_bytes(&f).ok());
        let names = self.names();
        json!({
            "host": { "os": std::env::consts::OS, "arch": std::env::consts::ARCH, "vroom": env!("CARGO_PKG_VERSION") },
            "guests": "ubuntu (24.04, ARM64), windows (11 ARM64, needs one of `isos`)",
            "limits": {
                "vms": self.limits.max_vms, "running": self.limits.max_running, "cpus_per_vm": self.limits.max_cpus,
                "memory_mib_per_vm": self.limits.max_memory_mib, "disk_gib_per_vm": self.limits.max_disk_gib,
                "lan": self.limits.allow_lan, "file_bytes": FILE_MAX, "copy_bytes": COPY_MAX,
            },
            "debugger": if self.limits.debugger { "on: debug_start" } else { "off (the host allows it with `vroom mcp --debugger`)" },
            "vms": names.len(),
            "running": names.iter().filter(|n| self.state(n) == Ok(State::Running)).count(),
            "isos": isos,
            "free_disk_gib": free.map(|b| b >> 30),
            "self": if self.agent_vm.is_some() { "your own VM is `self` in guest_copy" } else { "unknown here: guest_copy works between playground VMs only" },
        })
    }

    pub fn list(&self) -> Value {
        let rows: Vec<Value> = self.names().iter().map(|n| json!({ "name": n, "state": self.state(n).map_or("?", State::as_str), "debugger": self.debugged(n) })).collect();
        json!({ "vms": rows })
    }

    pub fn vm_info(&self, name: &str) -> Result<Value, String> {
        let st = self.known(name)?;
        let mut v = json!({ "name": name, "state": st.as_str(), "debugger": self.debugged(name) });
        if let Ok(a) = std::fs::read_to_string(self.run_file(name, "account")) {
            v["account"] = serde_json::from_str(&a).unwrap_or(Value::Null);
        }
        match st {
            State::Creating | State::Failed => v["creation_log"] = json!(self.scrub(&tail(&self.run_file(name, "create.log"), 2000))),
            _ => {
                if let Ok(c) = VmConfig::load(&self.config(name)?) {
                    v["os"] = json!(c.guest_os().label());
                    v["cpus"] = json!(c.cpus);
                    v["memory_mib"] = json!(c.memory_mib);
                }
                v["snapshots"] = json!(self.snapshot_names(name)?);
                let console = if self.debugged(name) { self.debug_console(name, 4000) } else { tail(&self.run_file(name, "log"), 4000) };
                v["console_tail"] = json!(self.scrub(&console));
            }
        }
        Ok(v)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create(&self, name: &str, os: &str, cpus: Option<u32>, memory_mib: Option<u64>, disk_gib: Option<u64>, desktop: bool, iso: Option<&str>) -> Result<Value, String> {
        let _g = self.lock();
        self.dir(name)?;
        let l = &self.limits;
        if self.names().iter().any(|n| n == name) {
            return Err(format!("{name} exists already (vm_delete it first, or pick another name)"));
        }
        if self.names().len() >= l.max_vms {
            return Err(format!("the playground holds {} VMs at most: vm_delete one", l.max_vms));
        }
        if cpus.is_some_and(|c| c == 0 || c > l.max_cpus) || memory_mib.is_some_and(|m| m < 1024 || m > l.max_memory_mib) || disk_gib.is_some_and(|d| d < 8 || d > l.max_disk_gib) {
            return Err(format!("out of bounds: cpus 1 to {}, memory_mib 1024 to {}, disk_gib 8 to {}", l.max_cpus, l.max_memory_mib, l.max_disk_gib));
        }
        let mut cmd = Command::new(&self.exe);
        cmd.arg("new").arg(name).args(["--ready", "--user", GUEST_USER, "--dir"]).arg(self.root.join("vms"));
        match (os, iso) {
            ("ubuntu", None) => {
                cmd.args(["--os", "ubuntu"]);
                if desktop {
                    cmd.arg("--desktop");
                }
            }
            ("ubuntu", Some(_)) => return Err("iso: for windows only (ubuntu comes from its cloud image)".into()),
            ("windows", Some(i)) => {
                let p = self.root.join("iso").join(i);
                if !vroom_config::valid_name(i) || !hostile::plain_file(&p) {
                    return Err(format!("iso {i:?}: not one of playground_info's isos"));
                }
                cmd.args(["--os", "windows", "--iso"]).arg(p);
            }
            ("windows", None) => return Err("windows needs iso: a Windows 11 ARM64 ISO from playground_info's isos (the host's user puts them there)".into()),
            _ => return Err("os: ubuntu or windows".into()),
        }
        if let Some(c) = cpus {
            cmd.args(["--cpus", &c.to_string()]);
        }
        if let Some(m) = memory_mib {
            cmd.args(["--memory-mib", &m.to_string()]);
        }
        if let Some(d) = disk_gib {
            cmd.args(["--disk", &format!("{d}G")]);
        }
        if !l.allow_lan {
            cmd.arg("--block-private");
        }
        let password = random_hex(8)?;
        let log = std::fs::File::create(self.run_file(name, "create.log")).map_err(|e| e.to_string())?;
        cmd.env("VROOM_NEW_PASSWORD", &password).stdin(Stdio::null()).stdout(log.try_clone().map_err(|e| e.to_string())?).stderr(log);
        let account = json!({ "user": GUEST_USER, "password": password });
        hostile::write_atomic(&self.run_file(name, "account"), account.to_string().as_bytes(), 0o600).map_err(|e| e.to_string())?;
        let mut child = detached(&mut cmd).map_err(|e| format!("vroom new: {e}"))?;
        let pid_file = self.run_file(name, "pid");
        std::fs::write(&pid_file, child.id().to_string()).map_err(|e| e.to_string())?;
        std::thread::spawn(move || {
            let _ = child.wait();
            let _ = std::fs::remove_file(pid_file);
        });
        Ok(json!({
            "name": name, "state": "creating", "account": account,
            "next": "vm_info shows the progress (ubuntu: seconds once its image is downloaded; windows: minutes). Then vm_start; the first boot installs the system and the guest tools.",
        }))
    }

    pub fn start(&self, name: &str, snapshot: Option<&str>, fresh: bool) -> Result<Value, String> {
        let _g = self.lock();
        match self.known(name)? {
            State::Stopped | State::Suspended => {}
            s => return Err(format!("{name} is {}", s.as_str())),
        }
        self.audit(name)?;
        self.room_to_run()?;
        let mut cmd = Command::new(&self.exe);
        // Headless `vroom run` would sync the host's clipboard.
        cmd.arg("run").arg(self.config(name)?).arg("--no-clipboard");
        if let Some(s) = snapshot {
            if !self.snapshot_names(name)?.iter().any(|n| n == s) {
                return Err(format!("{name} has no snapshot {s:?} (vm_info lists them)"));
            }
            cmd.arg("--restore").arg(self.state_dir(name)?.join("snapshots").join(s));
        } else if fresh {
            cmd.arg("--fresh");
        }
        // The console: a FIFO we also hold a writer of, so it never ends.
        let fifo = self.run_file(name, "in");
        if !std::fs::symlink_metadata(&fifo).is_ok_and(|m| m.file_type().is_fifo()) {
            let _ = std::fs::remove_file(&fifo);
            let c = std::ffi::CString::new(fifo.to_string_lossy().as_bytes()).map_err(|e| e.to_string())?;
            // SAFETY: a valid NUL-terminated path.
            if unsafe { libc::mkfifo(c.as_ptr(), 0o600) } != 0 {
                return Err(format!("console: {}", std::io::Error::last_os_error()));
            }
        }
        let stdin = std::fs::OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW).open(&fifo).map_err(|e| format!("console: {e}"))?;
        let log = std::fs::File::create(self.run_file(name, "log")).map_err(|e| e.to_string())?;
        cmd.env_remove("VROOM_NEW_PASSWORD").current_dir(self.dir(name)?).stdin(stdin).stdout(log.try_clone().map_err(|e| e.to_string())?).stderr(log);
        let mut child = detached(&mut cmd).map_err(|e| format!("vroom run: {e}"))?;
        let st = self.state_dir(name)?;
        let mut exited = false;
        wait_for(Duration::from_secs(20), || {
            exited = !matches!(child.try_wait(), Ok(None));
            exited || StateLock::in_use(&st)
        });
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        if exited {
            return Err(format!("{name} didn't start: {}", self.scrub(tail(&self.run_file(name, "log"), 1500).trim())));
        }
        Ok(json!({ "name": name, "state": "running", "next": "guest_exec with wait_s waits for the guest agent (a first boot takes minutes)" }))
    }

    pub(super) fn room_to_run(&self) -> Result<(), String> {
        let running = self.names().iter().filter(|n| self.state(n) == Ok(State::Running)).count();
        if running >= self.limits.max_running {
            return Err(format!("{} VMs run at most at once: vm_stop one", self.limits.max_running));
        }
        Ok(())
    }

    /// A `vroom run` console key (after Ctrl-A).
    fn key(&self, name: &str, key: u8) -> Result<(), String> {
        let stale = || format!("{name} wasn't started through this playground: no console to ask");
        let mut f = std::fs::OpenOptions::new().write(true).custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW).open(self.run_file(name, "in")).map_err(|_| stale())?;
        if !f.metadata().is_ok_and(|m| m.file_type().is_fifo()) {
            return Err(stale());
        }
        f.write_all(&[1, key]).map_err(|e| e.to_string())
    }

    /// SIGTERM, then SIGKILL, to the VMM on this VM: a `vroom` or
    /// `vroom-lab` process only (the pid is in a file the VMM can write).
    pub(super) fn force(&self, name: &str) -> Result<(), String> {
        let st = self.state_dir(name)?;
        let ours = |pid: u32| StateLock::holder(&st) == Some(pid) && matches!(exe_name(pid).as_deref(), Some("vroom" | "vroom-lab"));
        let pid = StateLock::holder(&st).ok_or("it isn't running")?;
        for sig in [libc::SIGTERM, libc::SIGKILL] {
            if !ours(pid) {
                break;
            }
            // SAFETY: a plain signal to a checked pid.
            unsafe { libc::kill(pid as libc::pid_t, sig) };
            if wait_for(Duration::from_secs(3), || !StateLock::in_use(&st)) {
                break;
            }
        }
        Ok(())
    }

    pub fn stop(&self, name: &str, how: Stop) -> Result<Value, String> {
        let _g = self.lock();
        self.running(name)?;
        if self.debugged(name) && how != Stop::PowerOff {
            return Err(format!("{name} is under the debugger: debug_stop ends it (or mode poweroff)"));
        }
        let st = self.state_dir(name)?;
        let gone = |secs| wait_for(Duration::from_secs(secs), || !StateLock::in_use(&st));
        let note = match how {
            Stop::Shutdown => {
                self.key(name, b'd')?;
                if gone(90) { "" } else { "the guest hasn't shut down yet (no guest agent, or busy): ask again, or mode poweroff" }
            }
            Stop::Suspend => {
                self.key(name, b'z')?;
                if gone(180) { "" } else { "not suspended (vm_info's console_tail says why)" }
            }
            Stop::PowerOff => {
                if self.debugged(name) || self.key(name, b'x').is_err() || !gone(10) {
                    self.force(name)?;
                }
                ""
            }
        };
        Ok(json!({ "name": name, "state": self.state(name)?.as_str(), "note": note }))
    }

    pub fn reset(&self, name: &str) -> Result<Value, String> {
        let _g = self.lock();
        self.running(name)?;
        if self.debugged(name) {
            return Err(format!("{name} is under the debugger: debug_run vm.restore takes it back to a snapshot"));
        }
        self.key(name, b'r')?;
        Ok(json!({ "name": name, "state": "running", "note": "reset: the guest boots again" }))
    }

    pub fn delete(&self, name: &str) -> Result<Value, String> {
        let _g = self.lock();
        match self.known(name)? {
            State::Running => return Err(format!("{name} is running: vm_stop first")),
            State::Creating => return Err(format!("{name} is being created: wait for it")),
            _ => {}
        }
        let dir = self.dir(name)?;
        let vms = self.root.join("vms");
        match std::fs::symlink_metadata(&dir) {
            // A folder of ours, itself (no link), right below <root>/vms.
            Ok(m) if m.is_dir() => {
                if std::fs::canonicalize(&dir).ok().as_deref() != Some(&*vms.join(name)) || dir.parent() != Some(&*vms) || !self.root.join(MARKER).is_file() {
                    return Err(format!("{name}: not a folder of this playground"));
                }
                self.drop_lab_log(name);
                std::fs::remove_dir_all(&dir).map_err(|e| self.scrub(&format!("{name}: {e}")))?;
            }
            Ok(_) => return Err(format!("{name}: not a folder")),
            Err(_) => {}
        }
        for ext in RUN_FILES {
            let _ = std::fs::remove_file(self.run_file(name, ext));
        }
        Ok(json!({ "name": name, "state": "deleted" }))
    }

    pub(super) fn snapshot_names(&self, name: &str) -> Result<Vec<String>, String> {
        let st = self.state_dir(name)?;
        Ok(state::list(&st).map_err(|e| e.to_string())?.into_iter().map(|s| s.name).filter(|n| vroom_config::valid_name(n)).collect())
    }

    pub fn snapshot(&self, name: &str) -> Result<Value, String> {
        let _g = self.lock();
        self.running(name)?;
        if self.debugged(name) {
            return Err(format!("{name} is under the debugger: debug_run vm.snapshot"));
        }
        let before = self.snapshot_names(name)?;
        self.key(name, b's')?;
        let mut new = None;
        wait_for(Duration::from_secs(180), || {
            new = self.snapshot_names(name).ok().and_then(|now| now.into_iter().find(|n| !before.contains(n)));
            new.is_some()
        });
        match new {
            Some(s) => Ok(json!({ "name": name, "snapshot": s, "next": "vm_stop mode poweroff, then vm_start with this snapshot, takes the VM back to now" })),
            None => Err(format!("no snapshot came: {}", self.scrub(tail(&self.run_file(name, "log"), 600).trim()))),
        }
    }

    pub fn snapshot_delete(&self, name: &str, snapshot: &str) -> Result<Value, String> {
        let _g = self.lock();
        if self.known(name)? == State::Running {
            return Err(format!("{name} is running: vm_stop first"));
        }
        if !self.snapshot_names(name)?.iter().any(|n| n == snapshot) {
            return Err(format!("{name} has no snapshot {snapshot:?}"));
        }
        let cfg = self.audit(name)?;
        let st = self.state_dir(name)?;
        let _lock = StateLock::acquire(&st).map_err(|e| e.to_string())?;
        let bases: Vec<PathBuf> = cfg.disks.iter().map(|d| d.path.clone()).collect();
        state::delete(&st, snapshot, &bases).map_err(|e| self.scrub(&e.to_string()))?;
        Ok(json!({ "name": name, "deleted": snapshot }))
    }

    /// The guest's screen, as a PNG.
    pub fn screenshot(&self, name: &str) -> Result<Vec<u8>, String> {
        let _g = self.lock();
        self.running(name)?;
        if self.debugged(name) {
            return self.debug_screenshot(name);
        }
        let st = self.state_dir(name)?;
        // `vroom run` writes screen-<seconds>.png there. The VMM can write
        // that folder: plain files only, read with a cap, by our pattern.
        let shots = || -> Vec<PathBuf> {
            let ours = |n: &str| n.strip_prefix("screen-").and_then(|r| r.strip_suffix(".png")).is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()));
            std::fs::read_dir(&st).into_iter().flatten().flatten().filter(|e| ours(&e.file_name().to_string_lossy())).map(|e| e.path()).filter(|p| hostile::plain_file(p)).collect()
        };
        for old in shots() {
            let _ = std::fs::remove_file(old);
        }
        self.key(name, b'g')?;
        let mut png = None;
        wait_for(Duration::from_secs(15), || {
            png = shots().first().and_then(|p| hostile::read_small(p, 64 << 20).ok()).filter(|b| b.ends_with(b"IEND\xaeB`\x82"));
            png.is_some()
        });
        for old in shots() {
            let _ = std::fs::remove_file(old);
        }
        png.ok_or_else(|| format!("no screenshot came: {}", self.scrub(tail(&self.run_file(name, "log"), 400).trim())))
    }

    /// A running VM to talk to. `SELF`: the client's own VM.
    pub(super) fn guest(&self, vm: &str, or_self: bool) -> Result<Guest, String> {
        let config = if vm == SELF && or_self {
            self.agent_vm.clone().ok_or("`self` is unknown here: the host didn't open this with `vroom mcp tunnel`")?
        } else if vm == SELF {
            return Err("`self` (your own VM) works in guest_copy only".into());
        } else {
            self.running(vm)?;
            self.config(vm)?
        };
        let linux = VmConfig::load(&config).map_err(|e| self.scrub(&e.to_string()))?.guest_os().is_linux();
        Ok(Guest { config, linux })
    }

    fn connect(&self, g: &Guest) -> Result<UnixStream, String> {
        guest::connect_config(&g.config).map(|(s, _)| s).map_err(|e| self.scrub(&e))
    }

    /// A script as real root in a Linux guest; its failure is an error.
    fn root_sh(&self, g: &Guest, script: &str) -> Result<(), String> {
        let out = guest::exec_on(&mut self.connect(g)?, false, 600, 64 << 10, unconfined(script, 600))?;
        match out.code {
            Some(0) => Ok(()),
            _ => Err(clean(&out.stderr).trim().to_string()),
        }
    }

    /// `size` bytes of `from` as the guest's file `path`.
    pub(super) fn put(&self, g: &Guest, path: &str, from: &mut dyn Read, size: u64) -> Result<String, String> {
        if !g.linux {
            return guest::send(&mut self.connect(g)?, from, size, path.to_string());
        }
        // The agent writes only its own folder: there, then moved as root.
        let stage = stage()?;
        let done = guest::send(&mut self.connect(g)?, from, size, stage.clone())?;
        let to = sh_quote(path);
        self.root_sh(g, &format!("chmod 0644 {stage} && mkdir -p -- \"$(dirname -- {to})\" && mv -f -- {stage} {to} || {{ rm -f -- {stage}; exit 1; }}"))?;
        Ok(done)
    }

    /// The guest's file `path` into `to`, `max` bytes at most: the size,
    /// and whether that is all of it.
    fn get(&self, g: &Guest, path: &str, to: &mut dyn Write, max: u64) -> Result<(u64, bool), String> {
        if !g.linux {
            return guest::fetch(&mut self.connect(g)?, path.to_string(), to, max);
        }
        // The agent doesn't see /root, /home or the real /tmp: a hard link
        // in its folder, or (another file system) what we'd read of it.
        let (stage, from) = (stage()?, sh_quote(path));
        self.root_sh(g, &format!("[ -f {from} ] || {{ echo {from}: not a file >&2; exit 1; }}; ln -Lf -- {from} {stage} 2>/dev/null || head -c {} -- {from} > {stage}", max + 1))?;
        let r = self.connect(g).and_then(|mut s| guest::fetch(&mut s, stage.clone(), to, max));
        let _ = self.root_sh(g, &format!("rm -f -- {stage}"));
        r
    }

    pub fn exec(&self, vm: &str, command: &str, powershell: bool, timeout: u32, max_out: u32, wait: u64) -> Result<Value, String> {
        let g = self.guest(vm, false)?;
        let line = if g.linux && !powershell { unconfined(command, timeout) } else { command.to_string() };
        let end = Instant::now() + Duration::from_secs(wait);
        let out = loop {
            // Up, but its control socket or guest agent isn't yet.
            match self.connect(&g).and_then(|mut s| guest::exec_on(&mut s, powershell, timeout, max_out, line.clone())) {
                Err(e) if Instant::now() < end && self.state(vm) == Ok(State::Running) && (e.contains("agent") || e.contains("isn't running")) => {
                    std::thread::sleep(Duration::from_secs(2));
                }
                // Paused under the debugger, the agent is frozen too.
                Err(e) if self.debugged(vm) => return Err(format!("{e} ({vm} is under the debugger: paused? debug_run vm.status, vm.resume)")),
                r => break r?,
            }
        };
        Ok(json!({
            "exit_code": out.code, "timed_out": out.code.is_none(), "output_cut": out.truncated,
            "stdout": clean(&out.stdout), "stderr": clean(&out.stderr),
        }))
    }

    pub fn write_file(&self, vm: &str, path: &str, data: &[u8]) -> Result<Value, String> {
        let done = self.put(&self.guest(vm, false)?, path, &mut &*data, data.len() as u64)?;
        Ok(json!({ "path": path, "written": done }))
    }

    /// The first `max` bytes of a guest file, and whether that is all.
    pub fn read_file(&self, vm: &str, path: &str, max: u64) -> Result<(Vec<u8>, bool), String> {
        let mut b = Vec::new();
        let (_, whole) = self.get(&self.guest(vm, false)?, path, &mut b, max.min(FILE_MAX))?;
        Ok((b, whole))
    }

    /// A file from one guest to another, through a file of ours.
    pub fn copy(&self, from_vm: &str, from_path: &str, to_vm: &str, to_path: &str) -> Result<Value, String> {
        let (from, to) = (self.guest(from_vm, true)?, self.guest(to_vm, true)?);
        let tmp = self.root.join("tmp").join(format!("copy-{}", random_hex(8)?));
        let mut f = std::fs::OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&tmp).map_err(|e| e.to_string())?;
        let r = (|| {
            let (size, whole) = self.get(&from, from_path, &mut f, COPY_MAX)?;
            if !whole {
                return Err(format!("{from_path}: larger than {} GiB", COPY_MAX >> 30));
            }
            f.rewind().map_err(|e| e.to_string())?;
            self.put(&to, to_path, &mut f, size)
        })();
        let _ = std::fs::remove_file(&tmp);
        Ok(json!({ "from": format!("{from_vm}:{from_path}"), "to": format!("{to_vm}:{to_path}"), "copied": r? }))
    }
}

/// A running VM: its file, and whether its guest is Linux.
pub(super) struct Guest {
    config: PathBuf,
    linux: bool,
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// A new file name in the Linux agent's own folder (on disk, root's).
fn stage() -> Result<String, String> {
    Ok(format!("/var/lib/vroom-agent/mcp-{}", random_hex(8)?))
}

/// Older Linux agents run commands in their sandbox: read-only system,
/// no /root or /home, a /tmp of their own, no network (newer ones do
/// this themselves). A client needs the machine: the command as a
/// transient root service instead. It ends with the unit, shortly after
/// the agent's own timeout. `$` doubled: systemd expands `${X}` and `$$`.
fn unconfined(command: &str, timeout: u32) -> String {
    format!("systemd-run --quiet --wait --pipe --collect -p RuntimeMaxSec={} --setenv=HOME=/root --working-directory=/root sh -c {}", timeout + 5, sh_quote(&command.replace('$', "$$")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> Limits {
        Limits { max_vms: 2, max_running: 1, max_cpus: 4, max_memory_mib: 4096, max_disk_gib: 64, allow_lan: false, debugger: false }
    }

    fn temp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("vroom-mcp-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::canonicalize(d).unwrap()
    }

    #[test]
    fn names_never_leave_the_playground() {
        for bad in ["", ".", "..", "a/b", "../x", ".hidden", "self", "a b", "-x", "x\0", &"a".repeat(33)] {
            assert!(!name_ok(bad), "{bad:?}");
        }
        for good in ["a", "win11", "t-1.x_y", "0day"] {
            assert!(name_ok(good), "{good:?}");
        }
        let d = temp("names");
        let p = Playground::open(&d.join("pg"), limits(), None).unwrap();
        assert!(p.dir("../../etc").is_err() && p.vm_info("../x").is_err() && p.delete("..").is_err());
        assert_eq!(p.dir("a").unwrap(), d.join("pg/vms/a"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn only_an_empty_or_marked_folder_is_a_playground() {
        let d = temp("root");
        std::fs::write(d.join("mine.txt"), "x").unwrap();
        let e = Playground::open(&d, limits(), None).unwrap_err();
        assert!(e.contains("not a playground"), "{e}");
        assert!(d.join("mine.txt").exists() && !d.join("vms").exists());
        let pg = d.join("pg");
        Playground::open(&pg, limits(), None).unwrap();
        assert!(pg.join(MARKER).is_file() && pg.join("vms").is_dir());
        // Again: it is one now.
        Playground::open(&pg, limits(), None).unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }

    const VM: &str = "name = \"t\"\nos = \"ubuntu\"\ncpus = 2\nmemory_mib = 2048\n[boot]\ntype = \"uefi\"\nvars = \"t.state/efivars.fd\"\n[[disk]]\npath = \"disk.qcow2\"\nformat = \"qcow2\"\n";

    fn bad(extra: &str, allow_lan: bool) -> Vec<String> {
        let dir = Path::new("/pg/vms/t");
        let mut c = VmConfig::from_toml(&format!("{VM}{extra}")).unwrap();
        c.rebase_paths(dir);
        violations(&mut c, "t", dir, allow_lan)
    }

    #[test]
    fn a_vm_file_outside_the_policy_is_refused() {
        let nat = "[[net]]\nmode = \"nat\"\n";
        assert_eq!(bad(&format!("{nat}block_private = true\n"), false), Vec::<String>::new());
        assert_eq!(bad(nat, true), Vec::<String>::new());
        assert!(bad(nat, false)[0].contains("LAN"));
        assert!(bad(&format!("{nat}allow_host_loopback = true\n"), true)[0].contains("loopback"));
        assert!(bad(&format!("{nat}host_ports = [22]\n"), true)[0].contains("loopback"));
        assert!(bad(&format!("{nat}port_forwards = [{{ host_port = 2222, guest_port = 22, host_addr = \"0.0.0.0\" }}]\n"), true)[0].contains("other machines"));
        assert_eq!(bad(&format!("{nat}port_forwards = [{{ host_port = 2222, guest_port = 22 }}]\n"), true), Vec::<String>::new());
        assert!(bad("[[net]]\nmode = \"host-only\"\n", true)[0].contains("NAT"));
        assert!(bad("[[share]]\npath = \"/Users\"\ntag = \"home\"\n", true).iter().any(|b| b == "shared folders"));
        assert!(bad("[security]\nsandbox = false\n", true)[0].contains("sandbox"));
        assert!(bad("[[disk]]\npath = \"/etc/passwd\"\nformat = \"raw\"\nreadonly = true\n", true)[0].contains("outside"));
        assert!(bad("[[disk]]\npath = \"../other/disk.qcow2\"\nformat = \"qcow2\"\n", true)[0].contains("outside"));
        let dir = Path::new("/pg/vms/t");
        let mut c = VmConfig::from_toml(VM).unwrap();
        c.rebase_paths(dir);
        assert!(violations(&mut c, "other", dir, true)[0].contains("name"));
    }

    #[test]
    fn delete_takes_a_vm_folder_and_nothing_through_a_link() {
        let d = temp("delete");
        let p = Playground::open(&d.join("pg"), limits(), None).unwrap();
        let keep = d.join("keep");
        std::fs::create_dir_all(&keep).unwrap();
        std::fs::write(keep.join("file"), "x").unwrap();
        // A link where a VM folder would be: refused, its target untouched.
        std::os::unix::fs::symlink(&keep, d.join("pg/vms/evil")).unwrap();
        assert!(p.delete("evil").is_err());
        assert!(keep.join("file").exists());
        // A VM folder: gone, with its run files.
        std::fs::create_dir_all(d.join("pg/vms/a/a.state")).unwrap();
        std::fs::write(d.join("pg/vms/a/a.toml"), "").unwrap();
        std::fs::write(d.join("pg/run/a.log"), "").unwrap();
        assert_eq!(p.list()["vms"][0]["state"], "stopped");
        p.delete("a").unwrap();
        assert!(!d.join("pg/vms/a").exists() && !d.join("pg/run/a.log").exists());
        assert!(p.delete("a").unwrap_err().contains("no VM"));
        assert!(d.join("pg").join(MARKER).exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn requests_beyond_the_limits_are_refused_before_anything_is_made() {
        let d = temp("limits");
        let p = Playground::open(&d.join("pg"), limits(), None).unwrap();
        assert!(p.create("a", "ubuntu", Some(64), None, None, false, None).unwrap_err().contains("out of bounds"));
        assert!(p.create("a", "ubuntu", None, Some(1 << 20), None, false, None).unwrap_err().contains("out of bounds"));
        assert!(p.create("a", "windows", None, None, None, false, None).unwrap_err().contains("iso"));
        assert!(p.create("a", "windows", None, None, None, false, Some("../../x.iso")).unwrap_err().contains("not one of"));
        assert!(p.create("a", "macos", None, None, None, false, None).unwrap_err().contains("ubuntu or windows"));
        std::fs::create_dir_all(d.join("pg/vms/x")).unwrap();
        std::fs::create_dir_all(d.join("pg/vms/y")).unwrap();
        assert!(p.create("a", "ubuntu", None, None, None, false, None).unwrap_err().contains("at most"));
        assert!(std::fs::read_dir(d.join("pg/run")).unwrap().next().is_none());
        assert!(p.scrub(&format!("{}/vms/a: gone", d.join("pg").display())).starts_with("<playground>/vms/a"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_debugger_is_off_unless_the_host_said_so() {
        let root = temp("dbg");
        let pg = Playground::open(&root, limits(), None).unwrap();
        for r in [pg.debug_start("x", None), pg.debug_stop("x"), pg.debug_run("x", "vm.status", None, None), pg.debug_files("x"), pg.debug_get_file("x", "a", "y", "/tmp/a")] {
            assert!(r.unwrap_err().contains("--debugger"));
        }
        assert!(!pg.debugged("x"));
    }

    #[test]
    fn linux_commands_are_quoted_whole() {
        assert_eq!(sh_quote("it's"), "'it'\\''s'");
        let c = unconfined("echo 'a b'; exit 3", 60);
        assert!(c.starts_with("systemd-run ") && c.contains("RuntimeMaxSec=65") && c.ends_with("sh -c 'echo '\\''a b'\\''; exit 3'"), "{c}");
        assert!(unconfined("echo ${x} $$", 60).ends_with("sh -c 'echo $${x} $$$$'"));
    }

    #[test]
    fn guest_text_loses_its_control_characters() {
        assert_eq!(clean(b"a\x1b]52;c;eA==\x07b\r\n\tc\xff"), "ab\n\tc\u{fffd}");
        assert_eq!(clean(b"[\x1b[0;32m  OK  \x1b[0m] up\x1b]0;t\x1b\\!\x1bP1$r\x1b\\\x00\x7f"), "[  OK  ] up!");
    }
}
