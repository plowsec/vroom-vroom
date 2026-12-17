//! `vroom guest ...`: a running VM's guest, through its agent (the VMM's
//! control socket, see vroom_vmm::control).

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Subcommand};
use vroom_config::{GuestOs, VmConfig};
use vroom_proto::{Decoder, ExecEnd, Message, Shell, MAX_PAYLOAD};

#[derive(Debug, Subcommand)]
pub enum GuestCmd {
    /// Run a command in the guest (Windows: cmd.exe as SYSTEM; Linux: sh
    /// as root). Prints its output, exits with its code (124: timed out).
    Exec(ExecArgs),
    /// Install this vroom's guest tools in the guest (no window needed).
    UpdateTools(Vm),
    /// Copy a file into the guest (made or replaced once all came).
    Push {
        #[command(flatten)]
        vm: Vm,
        host: PathBuf,
        /// The guest's path (Windows: C:\...).
        guest: String,
    },
    /// Copy a file out of the guest (to a folder: same name).
    Pull {
        #[command(flatten)]
        vm: Vm,
        guest: String,
        host: PathBuf,
    },
}

#[derive(Debug, Args)]
pub struct Vm {
    /// VM definition (TOML), or the name of one of the app's VMs.
    vm: String,
    #[arg(long)]
    state_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct ExecArgs {
    #[command(flatten)]
    vm: Vm,
    /// PowerShell instead (Linux: pwsh).
    #[arg(long, short)]
    powershell: bool,
    /// Seconds before it's killed.
    #[arg(long, short, default_value_t = 60)]
    timeout: u32,
    /// Most bytes kept of each output.
    #[arg(long, default_value_t = 1 << 20)]
    max_out: u32,
    /// The command line (words joined with spaces).
    #[arg(last = true, required = true)]
    command: Vec<String>,
}

type Load = fn(&Path) -> Result<VmConfig, String>;
type StateDir = fn(&Path, &VmConfig) -> PathBuf;

pub fn run(c: GuestCmd, load: Load, state_dir: StateDir) -> Result<(), String> {
    match c {
        GuestCmd::Exec(a) => exec(a, load, state_dir),
        GuestCmd::UpdateTools(vm) => update_tools(vm, load, state_dir),
        GuestCmd::Push { vm, host, guest } => push(vm, &host, guest, load, state_dir),
        GuestCmd::Pull { vm, guest, host } => pull(vm, guest, &host, load, state_dir),
    }
}

/// The VM's control socket, and its definition.
fn connect(vm: &Vm, load: Load, state_dir: StateDir) -> Result<(UnixStream, VmConfig), String> {
    connect_file(&find(&vm.vm), vm.state_dir.clone(), load, state_dir)
}

/// The same, for a VM file and its default state dir (`vroom mcp`).
pub(crate) fn connect_config(config: &Path) -> Result<(UnixStream, VmConfig), String> {
    connect_file(config, None, crate::load, crate::default_state_dir)
}

/// As `connect_config`, with the state dir given (`--state-dir`) or not.
pub(crate) fn connect_state(config: &Path, dir: Option<PathBuf>) -> Result<(UnixStream, VmConfig), String> {
    connect_file(config, dir, crate::load, crate::default_state_dir)
}

fn connect_file(config: &Path, dir: Option<PathBuf>, load: Load, state_dir: StateDir) -> Result<(UnixStream, VmConfig), String> {
    let cfg = load(config)?;
    let dir = dir.unwrap_or_else(|| state_dir(config, &cfg));
    let not_running = || format!("{} isn't running", cfg.name);
    // The VMM writes that file: only the socket a VM on this state dir
    // would have, never one the file names elsewhere.
    let sock = vroom_vmm::state::hostile::running_socket(&dir, vroom_vmm::control::CONTROL_FILE, "ctl").ok_or_else(not_running)?;
    let s = UnixStream::connect(sock).map_err(|_| not_running())?;
    Ok((s, cfg))
}

/// The VMM's answers, frame by frame.
struct Frames<'a> {
    s: &'a mut UnixStream,
    d: Decoder,
    buf: Vec<u8>,
}

impl Frames<'_> {
    fn new(s: &mut UnixStream, wait: Duration) -> Result<Frames<'_>, String> {
        s.set_read_timeout(Some(wait)).map_err(|e| e.to_string())?;
        Ok(Frames { s, d: Decoder::new(MAX_PAYLOAD), buf: vec![0u8; 64 << 10] })
    }

    fn next(&mut self) -> Result<Message, String> {
        loop {
            if let Some(m) = self.d.next().map_err(|e| e.to_string())? {
                return Ok(m);
            }
            match self.s.read(&mut self.buf) {
                Ok(0) => return Err("the VM hung up".into()),
                Ok(n) => self.d.push(&self.buf[..n]),
                Err(e) => return Err(e.to_string()),
            }
        }
    }
}

/// The VMM's answer.
fn reply(s: &mut UnixStream, wait: Duration) -> Result<Message, String> {
    Frames::new(s, wait)?.next()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A file's size and SHA-256 as the guest's agent and we both saw them.
fn agreed(m: Message, size: u64, sha256: [u8; 32]) -> Result<String, String> {
    match m {
        Message::FileDone { ok: true, size: s2, sha256: h2, .. } if (s2, h2) == (size, sha256) => Ok(format!("{size} bytes, sha256 {}", hex(&sha256))),
        Message::FileDone { ok: true, .. } => Err("the guest's file differs from ours (size or SHA-256)".into()),
        Message::FileDone { why, .. } => Err(why),
        _ => Err("a strange answer".into()),
    }
}

fn push(vm: Vm, host: &Path, guest: String, load: Load, state_dir: StateDir) -> Result<(), String> {
    let mut f = std::fs::File::open(host).map_err(|e| format!("{}: {e}", host.display()))?;
    let size = f.metadata().map_err(|e| e.to_string())?.len();
    let (mut s, _) = connect(&vm, load, state_dir)?;
    println!("{}", send(&mut s, &mut f, size, guest).map_err(|e| e.replace("the source", &host.display().to_string()))?);
    Ok(())
}

/// `size` bytes of `from` into the guest's `guest`; what both sides saw.
pub(crate) fn send(s: &mut UnixStream, from: &mut dyn Read, size: u64, guest: String) -> Result<String, String> {
    use sha2::Digest;
    s.write_all(&Message::FilePut { id: 0, size, path: guest }.encode()).map_err(|e| e.to_string())?;
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 256 << 10];
    let mut left = size;
    while left > 0 {
        let want = left.min(buf.len() as u64) as usize;
        let n = from.read(&mut buf[..want]).map_err(|e| format!("the source: {e}"))?;
        if n == 0 {
            return Err("the source: changed while being sent".into());
        }
        h.update(&buf[..n]);
        s.write_all(&buf[..n]).map_err(|e| format!("to the VM: {e}"))?;
        left -= n as u64;
    }
    agreed(reply(s, Duration::from_secs(120))?, size, h.finalize().into())
}

/// The guest's file `guest` into `to`, at most `max` bytes of it: the
/// size, and whether that was all of it.
pub(crate) fn fetch(s: &mut UnixStream, guest: String, to: &mut dyn Write, max: u64) -> Result<(u64, bool), String> {
    use sha2::Digest;
    s.write_all(&Message::FileGet { id: 0, path: guest }.encode()).map_err(|e| e.to_string())?;
    let mut frames = Frames::new(s, Duration::from_secs(120))?;
    let mut h = sha2::Sha256::new();
    let mut size = 0u64;
    loop {
        match frames.next()? {
            Message::FileData { data, .. } => {
                let keep = data.len().min((max - size) as usize);
                to.write_all(&data[..keep]).map_err(|e| e.to_string())?;
                h.update(&data[..keep]);
                size += keep as u64;
                if keep < data.len() {
                    // Hanging up ends the transfer in the VMM.
                    return Ok((size, false));
                }
            }
            m => return agreed(m, size, h.finalize().into()).map(|_| (size, true)),
        }
    }
}

fn pull(vm: Vm, guest: String, host: &Path, load: Load, state_dir: StateDir) -> Result<(), String> {
    let to = if host.is_dir() { host.join(guest.rsplit(['/', '\\']).next().filter(|n| !n.is_empty()).unwrap_or("file")) } else { host.to_path_buf() };
    let (mut s, _) = connect(&vm, load, state_dir)?;
    s.write_all(&Message::FileGet { id: 0, path: guest }.encode()).map_err(|e| e.to_string())?;
    println!("{}: {}", to.display(), receive(&mut s, &to)?);
    Ok(())
}

/// A pulled file's data into `to` (via `<to>.vroom-part`), quarantined: it is the guest's.
fn receive(s: &mut UnixStream, to: &Path) -> Result<String, String> {
    use sha2::Digest;
    let part = PathBuf::from(format!("{}.vroom-part", to.display()));
    // Ours alone (0600: it may be the guest's secrets), and a new file:
    // a link someone left at that name is removed, not written through.
    let _ = std::fs::remove_file(&part);
    let mut f = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&part).map_err(|e| format!("{}: {e}", part.display()))?
    };
    let r = (|| {
        vroom_sandbox::quarantine::mark(&f).map_err(|e| format!("{}: quarantine: {e}", part.display()))?;
        let mut frames = Frames::new(s, Duration::from_secs(120))?;
        let mut h = sha2::Sha256::new();
        let mut size = 0u64;
        loop {
            match frames.next()? {
                Message::FileData { data, .. } => {
                    f.write_all(&data).map_err(|e| format!("{}: {e}", part.display()))?;
                    h.update(&data);
                    size += data.len() as u64;
                }
                m => return agreed(m, size, h.finalize().into()),
            }
        }
    })()
    .and_then(|ok| std::fs::rename(&part, to).map(|_| ok).map_err(|e| format!("{}: {e}", to.display())));
    if r.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    r
}

/// The `Exec` for these arguments, or what is wrong with them. The VMM
/// drops a request out of the protocol's bounds unanswered ("the VM hung
/// up"), so they are checked here.
fn exec_request(powershell: bool, timeout: u32, max_out: u32, command: &[String]) -> Result<Message, String> {
    use vroom_proto::{EXEC_CMD_MAX, EXEC_OUT_MAX, EXEC_TIMEOUT_MAX_MS};
    let command = command.join(" ");
    let timeout_ms = timeout.saturating_mul(1000);
    if max_out > EXEC_OUT_MAX {
        return Err(format!("--max-out: at most {EXEC_OUT_MAX} bytes"));
    }
    if !(1..=EXEC_TIMEOUT_MAX_MS).contains(&timeout_ms) {
        return Err(format!("--timeout: 1 to {} seconds", EXEC_TIMEOUT_MAX_MS / 1000));
    }
    if !vroom_proto::exec_ok(&command, timeout_ms, max_out) {
        return Err(format!("a command the guest can't take: empty, longer than {EXEC_CMD_MAX} bytes or with a NUL"));
    }
    Ok(Message::Exec { id: 0, shell: if powershell { Shell::PowerShell } else { Shell::Default }, timeout_ms, max_out, command })
}

/// How a guest command ended.
#[derive(Debug)]
pub(crate) struct ExecOut {
    /// Its exit code; `None`: killed at the timeout.
    pub code: Option<i32>,
    pub truncated: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Run `command` in the VM behind `s` (`vroom mcp`).
pub(crate) fn exec_on(s: &mut UnixStream, powershell: bool, timeout: u32, max_out: u32, command: String) -> Result<ExecOut, String> {
    let req = exec_request(powershell, timeout, max_out, &[command])?;
    s.write_all(&req.encode()).map_err(|e| e.to_string())?;
    let Message::ExecDone { end, truncated, stdout, stderr, .. } = reply(s, Duration::from_secs(timeout as u64 + 60))? else {
        return Err("a strange answer".into());
    };
    match end {
        ExecEnd::Failed => Err(String::from_utf8_lossy(&stderr).trim().to_string()),
        ExecEnd::Exited(c) => Ok(ExecOut { code: Some(c), truncated, stdout, stderr }),
        ExecEnd::TimedOut => Ok(ExecOut { code: None, truncated, stdout, stderr }),
    }
}

fn exec(a: ExecArgs, load: Load, state_dir: StateDir) -> Result<(), String> {
    let req = exec_request(a.powershell, a.timeout, a.max_out, &a.command)?;
    let (mut s, _) = connect(&a.vm, load, state_dir)?;
    s.write_all(&req.encode()).map_err(|e| e.to_string())?;
    let Message::ExecDone { end, truncated, stdout, stderr, .. } = reply(&mut s, Duration::from_secs(a.timeout as u64 + 60))? else {
        return Err("a strange answer".into());
    };
    if end == ExecEnd::Failed {
        return Err(String::from_utf8_lossy(&stderr).trim().to_string());
    }
    let mut out = crate::term::guest_out();
    let _ = out.write_all(&stdout);
    let _ = out.flush();
    let _ = crate::term::guest_err().write_all(&stderr);
    if truncated {
        eprintln!("vroom: output cut at {} bytes", a.max_out);
    }
    match end {
        ExecEnd::Exited(0) => Ok(()),
        // 256, -1073741510...: still a failure in 8 bits.
        ExecEnd::Exited(c) => std::process::exit(if c & 0xff == 0 { 1 } else { c & 0xff }),
        _ => {
            eprintln!("vroom: timed out after {}s: killed", a.timeout);
            std::process::exit(124)
        }
    }
}

fn update_tools(vm: Vm, load: Load, state_dir: StateDir) -> Result<(), String> {
    let (mut s, cfg) = connect(&vm, load, state_dir)?;
    let os = if cfg.guest_os() == GuestOs::Windows { vroom_tools::Os::Windows } else { vroom_tools::Os::Linux };
    let dir = vroom_tools::os_dir(os).ok_or("no guest tools here: build them with scripts/make-guest-tools.sh")?;
    let v = vroom_tools::version(os).ok_or("no version in the agent")?;
    vroom_tools::bundle::write(&mut s, 0, &v.to_string(), &dir).map_err(|e| e.to_string())?;
    s.shutdown(std::net::Shutdown::Write).map_err(|e| e.to_string())?;
    match reply(&mut s, Duration::from_secs(660))? {
        Message::UpdateDone { ok: true, .. } => {
            println!("{}: installing {v}; the agent restarts", cfg.name);
            Ok(())
        }
        Message::UpdateDone { why, .. } => Err(why),
        _ => Err("a strange answer".into()),
    }
}

/// A VM file, or the app's VM of that name.
pub(crate) fn find(vm: &str) -> PathBuf {
    let p = PathBuf::from(vm);
    if p.exists() || vm.contains('/') {
        return p;
    }
    data_dir().join("VMs").join(vm).join(format!("{vm}.toml"))
}

/// vroom's data folder (the app's VMs, the MCP playground).
pub(crate) fn data_dir() -> PathBuf {
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/tmp"));
    match std::env::var_os("VROOM_HOME") {
        Some(h) => PathBuf::from(h),
        None if cfg!(target_os = "macos") => home.join("Library/Application Support/vroom"),
        None => std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".local/share")).join("vroom"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_arguments_out_of_bounds_are_refused_before_the_vmm_sees_them() {
        let cmd = ["ver".to_string()];
        assert!(matches!(exec_request(false, 60, 1 << 20, &cmd), Ok(Message::Exec { timeout_ms: 60_000, max_out: 1_048_576, .. })));
        assert!(exec_request(true, 3600, vroom_proto::EXEC_OUT_MAX, &cmd).is_ok());
        assert_eq!(exec_request(false, 60, 8 << 20, &cmd).unwrap_err(), "--max-out: at most 4194304 bytes");
        assert_eq!(exec_request(false, 0, 0, &cmd).unwrap_err(), "--timeout: 1 to 3600 seconds");
        assert_eq!(exec_request(false, 3601, 0, &cmd).unwrap_err(), "--timeout: 1 to 3600 seconds");
        assert!(exec_request(false, 60, 0, &["x".repeat(vroom_proto::EXEC_CMD_MAX + 1)]).unwrap_err().starts_with("a command the guest can't take"));
        // What gets through is what the VMM's decoder takes.
        let mut d = Decoder::new(MAX_PAYLOAD);
        d.push(&exec_request(false, 3600, vroom_proto::EXEC_OUT_MAX, &cmd).unwrap().encode());
        assert!(d.next().unwrap().is_some());
    }

    #[test]
    fn pulled_files_are_owner_only_and_never_written_through_a_link() {
        use sha2::Digest;
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("vroom-pull-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let victim = d.join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        let to = d.join("shadow");
        std::os::unix::fs::symlink(&victim, d.join("shadow.vroom-part")).unwrap();
        let (mut a, mut b) = UnixStream::pair().unwrap();
        let sha: [u8; 32] = sha2::Sha256::digest(b"secret").into();
        b.write_all(&Message::FileData { id: 0, data: b"secret".to_vec() }.encode()).unwrap();
        b.write_all(&Message::FileDone { id: 0, ok: true, size: 6, sha256: sha, why: String::new() }.encode()).unwrap();
        receive(&mut a, &to).unwrap();
        assert_eq!(std::fs::read(&to).unwrap(), b"secret");
        assert_eq!(std::fs::metadata(&to).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn pulled_files_are_quarantined() {
        use sha2::Digest;
        let d = std::env::temp_dir().join(format!("vroom-pull-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let (mut a, mut b) = UnixStream::pair().unwrap();
        let sha: [u8; 32] = sha2::Sha256::digest(b"#!/bin/sh\n").into();
        b.write_all(&Message::FileData { id: 0, data: b"#!/bin/sh\n".to_vec() }.encode()).unwrap();
        b.write_all(&Message::FileDone { id: 0, ok: true, size: 10, sha256: sha, why: String::new() }.encode()).unwrap();
        let to = d.join("run.command");
        receive(&mut a, &to).unwrap();
        let o = std::process::Command::new("xattr").args(["-p", "com.apple.quarantine"]).arg(&to).output().unwrap();
        assert!(String::from_utf8_lossy(&o.stdout).contains(";vroom;"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
