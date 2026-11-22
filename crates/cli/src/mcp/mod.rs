//! `vroom mcp`: a Model Context Protocol server over a playground of VMs
//! (docs/MCP.md). On stdio for a client on this machine; on a Unix socket
//! (`serve`); or for a client inside a guest (`tunnel`): this side dials
//! the guest's SSH and lends it the socket as a loopback port there. The
//! guest holds no key to the host, and nothing here listens on a network.

mod debug;
mod play;
mod rpc;
mod tools;

use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, Subcommand};

use play::{Limits, Playground};

#[derive(Debug, Args)]
pub struct McpArgs {
    /// The playground: the folder the VMs made through MCP live in. The
    /// client reaches those and nothing else. Default: `playground` in
    /// vroom's data folder.
    #[arg(long, global = true)]
    root: Option<PathBuf>,
    /// Most VMs in the playground.
    #[arg(long, global = true, default_value_t = 8)]
    max_vms: usize,
    /// Most VMs running at once.
    #[arg(long, global = true, default_value_t = 3)]
    max_running: usize,
    /// Most CPUs a VM gets.
    #[arg(long, global = true, default_value_t = 8)]
    max_cpus: u32,
    /// Most memory a VM gets.
    #[arg(long, global = true, default_value_t = 8192)]
    max_memory_mib: u64,
    /// Largest disk a VM gets.
    #[arg(long, global = true, default_value_t = 128)]
    max_disk_gib: u64,
    /// Let the playground's guests reach your LAN (default: internet only).
    #[arg(long, global = true)]
    allow_lan: bool,
    /// Offer the kernel debugger (`debug_*` tools, vroom-lab). A VM under
    /// it runs without the VMM sandbox.
    #[arg(long, global = true)]
    debugger: bool,
    #[command(subcommand)]
    cmd: Option<McpCmd>,
}

#[derive(Debug, Subcommand)]
enum McpCmd {
    /// Serve on a Unix socket (owner-only) instead of stdio: MCP over
    /// HTTP (`POST /mcp`) or JSON lines, per connection.
    Serve {
        #[arg(long)]
        socket: PathBuf,
    },
    /// Open the door for a client inside a VM: SSH to that guest, with the
    /// MCP server as a loopback port there. Runs until interrupted.
    Tunnel {
        /// The client's VM: a VM file, or the name of one of the app's
        /// VMs. It needs SSH with your key (`vroom new --ready --ssh-key`).
        vm: String,
        /// The guest's user (default: yours).
        #[arg(long)]
        user: Option<String>,
        /// The port in the guest: http://127.0.0.1:<port>/mcp.
        #[arg(long, default_value_t = 7777)]
        guest_port: u16,
        /// The host port forwarded to the guest's SSH (default: the VM
        /// file's forward to port 22).
        #[arg(long)]
        ssh_port: Option<u16>,
        /// SSH private key (default: ssh's own choice).
        #[arg(long, short)]
        identity: Option<PathBuf>,
        /// An ssh option, as for `ssh -o` (e.g. UserKnownHostsFile=FILE).
        #[arg(long = "ssh-opt", value_name = "KEY=VALUE")]
        ssh_opts: Vec<String>,
    },
    /// The playground's VMs and their states.
    List,
}

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

/// SIGINT, SIGTERM, SIGHUP set `STOP`: we close the door ourselves.
fn catch_signals() {
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: the handler only stores to an atomic.
        unsafe { libc::signal(sig, on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t) };
    }
}

/// An owner-only socket at `path`, served until the process ends.
fn listen(path: &Path, pg: Arc<Playground>) -> Result<(), String> {
    let err = |e: std::io::Error| format!("{}: {e}", path.display());
    // A socket a server of ours left; anything else there stays.
    if std::fs::symlink_metadata(path).is_ok_and(|m| std::os::unix::fs::FileTypeExt::is_socket(&m.file_type())) {
        std::fs::remove_file(path).map_err(err)?;
    }
    let l = UnixListener::bind(path).map_err(err)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(err)?;
    std::thread::Builder::new()
        .name("mcp-accept".into())
        .spawn(move || {
            for s in l.incoming().flatten() {
                let pg = pg.clone();
                let _ = std::thread::Builder::new().name("mcp".into()).spawn(move || {
                    let Ok(r) = s.try_clone() else { return };
                    if let Err(e) = rpc::connection(&pg, r, s) {
                        log::info!("mcp: {e}");
                    }
                });
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn tunnel(pg: Arc<Playground>, config: &Path, user: Option<String>, guest_port: u16, ssh_port: Option<u16>, identity: Option<PathBuf>, ssh_opts: &[String]) -> Result<(), String> {
    let cfg = crate::load(config)?;
    let forwarded = cfg.nets.iter().flat_map(|n| &n.port_forwards).find(|f| f.guest_port == 22).map(|f| f.host_port);
    let port = ssh_port.or(forwarded).ok_or_else(|| {
        format!("{}: no port forward to the guest's port 22. Make the VM with --ssh-key, or add port_forwards = [{{ host_port = 2222, guest_port = 22 }}] to its [[net]]", cfg.name)
    })?;
    let user = user.or_else(|| std::env::var("USER").ok()).ok_or("--user: the guest's user")?;
    let socket = vroom_vmm::state::hostile::socket_dir().map_err(|e| e.to_string())?.join(format!("mcp-{}.sock", std::process::id()));
    listen(&socket, pg)?;
    catch_signals();
    let mut ssh = Command::new("ssh");
    ssh.args(["-N", "-T"]);
    // The caller's first: ssh keeps the first value an option gets.
    for o in ssh_opts {
        ssh.args(["-o", o]);
    }
    // Ours alone: no shared connection that would outlive us, no shell,
    // and done if the guest's port is taken. A host key per VM name (VMs
    // take turns on a forwarded port), taken on first use: the other end
    // is this machine's forward to the guest.
    for o in ["ExitOnForwardFailure=yes", "ControlMaster=no", "ControlPath=none", "ServerAliveInterval=15", "ServerAliveCountMax=3", "StrictHostKeyChecking=accept-new"] {
        ssh.args(["-o", o]);
    }
    ssh.args(["-o", &format!("HostKeyAlias=vroom-{}", cfg.name), "-p", &port.to_string()]);
    if let Some(i) = identity {
        ssh.arg("-i").arg(i);
    }
    ssh.arg("-R").arg(format!("127.0.0.1:{guest_port}:{}", socket.display())).arg(format!("{user}@127.0.0.1"));
    let mut child = ssh.spawn().map_err(|e| format!("ssh: {e}"))?;
    eprintln!("vroom mcp: {} reaches the playground at http://127.0.0.1:{guest_port}/mcp while this runs (Ctrl-C closes it)", cfg.name);
    eprintln!("vroom mcp: in the guest, once: claude mcp add --transport http vroom http://127.0.0.1:{guest_port}/mcp");
    let status = loop {
        if STOP.load(Ordering::Relaxed) {
            let _ = child.kill();
            break child.wait();
        }
        match child.try_wait() {
            Ok(None) => std::thread::sleep(Duration::from_millis(200)),
            Ok(Some(s)) => break Ok(s),
            Err(e) => break Err(e),
        }
    };
    let _ = std::fs::remove_file(&socket);
    eprintln!("vroom mcp: closed (VMs the client started keep running: `vroom mcp list`)");
    match status {
        Ok(s) if s.success() || STOP.load(Ordering::Relaxed) => Ok(()),
        Ok(s) => Err(format!("ssh ended: {s}")),
        Err(e) => Err(format!("ssh: {e}")),
    }
}

pub fn run(a: McpArgs) -> Result<(), String> {
    let root = a.root.unwrap_or_else(|| crate::guest::data_dir().join("playground"));
    let limits = Limits { max_vms: a.max_vms, max_running: a.max_running, max_cpus: a.max_cpus, max_memory_mib: a.max_memory_mib, max_disk_gib: a.max_disk_gib, allow_lan: a.allow_lan, debugger: a.debugger };
    let agent_vm = match &a.cmd {
        Some(McpCmd::Tunnel { vm, .. }) => Some(std::path::absolute(crate::guest::find(vm)).map_err(|e| e.to_string())?),
        _ => None,
    };
    let pg = Playground::open(&root, limits, agent_vm.clone())?;
    match a.cmd {
        None => rpc::lines(&pg, std::io::stdin().lock(), std::io::stdout().lock()).map_err(|e| e.to_string()),
        Some(McpCmd::List) => {
            println!("{}", serde_json::to_string_pretty(&pg.list()).map_err(|e| e.to_string())?);
            Ok(())
        }
        Some(McpCmd::Serve { socket }) => {
            listen(&socket, Arc::new(pg))?;
            catch_signals();
            eprintln!("vroom mcp: serving on {}", socket.display());
            while !STOP.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(200));
            }
            let _ = std::fs::remove_file(&socket);
            Ok(())
        }
        Some(McpCmd::Tunnel { user, guest_port, ssh_port, identity, ssh_opts, .. }) => {
            let config = agent_vm.ok_or("no VM")?;
            tunnel(Arc::new(pg), &config, user, guest_port, ssh_port, identity, &ssh_opts)
        }
    }
}
