//! Android VMs: `vroom new NAME --os android` (vroom_tools::android), and
//! `vroom android` helpers: an adb client for a running VM (its NAT port
//! forward to guest 5555), the system CA store, the clipboard.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Subcommand};
use vroom_tools::android::adb::{self, Device, Limits};
use vroom_tools::android::{self, bootconfig, ca, clip};

#[derive(Debug, Subcommand)]
pub enum AndroidCmd {
    /// Write an initrd with a bootconfig appended (what the VMM does at
    /// start), for other VMMs: QEMU's -initrd.
    Initrd {
        /// The VM's initrd.img.
        initrd: PathBuf,
        /// The VM's bootconfig (key = value lines).
        bootconfig: PathBuf,
        /// Where to write it.
        #[arg(short, long)]
        out: PathBuf,
    },
    /// The latest Android build id on ci.android.com.
    Latest,
    /// Run a command (sh) in the VM, or an interactive sh without one.
    /// Exits with its status (124: timed out).
    Shell {
        #[command(flatten)]
        vm: Vm,
        /// Seconds before giving up on it.
        #[arg(long, short, default_value_t = 60)]
        timeout: u64,
        /// The command line (words joined with spaces).
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Install APKs (several: one app's split APKs).
    Install {
        #[command(flatten)]
        vm: Vm,
        #[arg(required = true)]
        apks: Vec<PathBuf>,
        /// Grant all runtime permissions (-g).
        #[arg(short, long)]
        grant: bool,
        /// Allow a version downgrade (-d).
        #[arg(short, long)]
        downgrade: bool,
    },
    /// Copy a file into the VM.
    Push {
        #[command(flatten)]
        vm: Vm,
        host: PathBuf,
        /// The device's path (to a folder: same name).
        device: String,
    },
    /// Copy a file out of the VM (to a folder: same name).
    Pull {
        #[command(flatten)]
        vm: Vm,
        device: String,
        host: PathBuf,
    },
    /// adbd as root (userdebug builds); --off: back to shell.
    Root {
        #[command(flatten)]
        vm: Vm,
        #[arg(long)]
        off: bool,
    },
    /// Save the screen as PNG (screencap).
    Screenshot {
        #[command(flatten)]
        vm: Vm,
        out: PathBuf,
    },
    /// Press a key: back, home, recents, menu, power, volup, voldown.
    Key {
        #[command(flatten)]
        vm: Vm,
        key: String,
    },
    /// Wait until Android finished booting (sys.boot_completed=1).
    Wait {
        #[command(flatten)]
        vm: Vm,
        #[arg(long, short, default_value_t = 300)]
        timeout: u64,
    },
    /// The system CA store: apps trust these without asking.
    #[command(subcommand)]
    Ca(CaCmd),
    /// The clipboard (the VM window syncs it by itself).
    #[command(subcommand)]
    Clip(ClipCmd),
    /// What a running VM's camera shows ([virtual_camera]): a picture,
    /// the Mac's camera, or nothing.
    Camera {
        /// VM definition (TOML), or the name of one of the app's VMs.
        vm: String,
        #[command(subcommand)]
        what: crate::android_camera::CameraCmdArg,
    },
}

#[derive(Debug, Subcommand)]
pub enum CaCmd {
    /// Add a CA certificate (PEM or DER, e.g. Burp's) to the system
    /// store; kept across reboots.
    Install {
        #[command(flatten)]
        vm: Vm,
        cert: PathBuf,
    },
    /// The CAs vroom added.
    List(Vm),
    /// Take out one (its file name, e.g. 9a5ba575.0) or all of vroom's.
    Remove {
        #[command(flatten)]
        vm: Vm,
        /// NAME.N or "all".
        name: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ClipCmd {
    /// Print the clipboard's text.
    Get(Vm),
    /// Put text on the clipboard.
    Set {
        #[command(flatten)]
        vm: Vm,
        text: String,
    },
}

#[derive(Debug, Args)]
pub struct Vm {
    /// VM definition (TOML), or the name of one of the app's VMs.
    vm: String,
    #[arg(long)]
    state_dir: Option<PathBuf>,
}

pub fn run(c: AndroidCmd) -> Result<(), String> {
    match c {
        AndroidCmd::Initrd { initrd, bootconfig, out } => {
            let mut b = std::fs::read(&initrd).map_err(|e| format!("{}: {e}", initrd.display()))?;
            let text = std::fs::read_to_string(&bootconfig).map_err(|e| format!("{}: {e}", bootconfig.display()))?;
            // Checked the way we wrote it.
            bootconfig::render(&bootconfig::parse(&text)?)?;
            bootconfig::append(&mut b, &text)?;
            std::fs::write(&out, &b).map_err(|e| format!("{}: {e}", out.display()))
        }
        AndroidCmd::Camera { vm, what } => crate::android_camera::run(&vm, what),
        AndroidCmd::Latest => {
            println!("{}", android::fetch::latest_build()?);
            Ok(())
        }
        AndroidCmd::Shell { vm, timeout, command } => shell(&vm, timeout, &command),
        AndroidCmd::Install { vm, apks, grant, downgrade } => {
            let mut d = connect(&vm)?;
            let mut flags = vec!["-r"];
            flags.extend(grant.then_some("-g"));
            flags.extend(downgrade.then_some("-d"));
            let paths: Vec<&Path> = apks.iter().map(PathBuf::as_path).collect();
            println!("{}", d.install(&paths, &flags)?.lines().last().unwrap_or("Success"));
            Ok(())
        }
        AndroidCmd::Push { vm, host, device } => {
            let mut f = std::fs::File::open(&host).map_err(|e| format!("{}: {e}", host.display()))?;
            let meta = f.metadata().map_err(|e| e.to_string())?;
            let mut d = connect(&vm)?;
            let to = match d.stat(&device)? {
                Some(s) if s.is_dir() => format!("{}/{}", device.trim_end_matches('/'), host.file_name().and_then(|n| n.to_str()).ok_or("the file's name isn't UTF-8")?),
                _ => device,
            };
            use std::os::unix::fs::PermissionsExt;
            let mtime = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs() as u32);
            let n = d.push(&mut f, meta.len(), &to, meta.permissions().mode() & 0o777, mtime)?;
            println!("{to}: {n} bytes");
            Ok(())
        }
        AndroidCmd::Pull { vm, device, host } => {
            let to = if host.is_dir() { host.join(device.rsplit('/').next().filter(|n| !n.is_empty()).unwrap_or("file")) } else { host };
            let mut d = connect(&vm)?;
            // Into a new file beside it, renamed once all came.
            let part = to.with_file_name(format!(".{}.part", to.file_name().and_then(|n| n.to_str()).unwrap_or("pull")));
            let mut f = std::fs::File::create(&part).map_err(|e| format!("{}: {e}", part.display()))?;
            match d.pull(&device, &mut f, u64::MAX) {
                Ok(n) => {
                    std::fs::rename(&part, &to).map_err(|e| format!("{}: {e}", to.display()))?;
                    println!("{}: {n} bytes", to.display());
                    Ok(())
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&part);
                    Err(e.into())
                }
            }
        }
        AndroidCmd::Root { vm, off } => {
            let (name, addr) = resolve(&vm)?;
            let mut d = dial(&name, addr)?;
            let said = if off { d.unroot()? } else { d.root()? };
            if !said.is_empty() {
                println!("{said}");
            }
            drop(d);
            // adbd restarts: wait for it, then check.
            std::thread::sleep(Duration::from_millis(500));
            let mut d = adb::wait_ready(addr, Limits::default(), Duration::from_secs(30))?;
            let root = d.is_root()?;
            if root == off {
                return Err(format!("adbd still runs as {}", if root { "root" } else { "shell" }));
            }
            println!("adbd: {}", if root { "root" } else { "shell" });
            Ok(())
        }
        AndroidCmd::Screenshot { vm, out } => {
            let mut d = connect(&vm)?;
            let (png, all) = d.exec_out("screencap -p", Duration::from_secs(30), 64 << 20)?;
            if !all || !png.starts_with(b"\x89PNG\r\n\x1a\n") {
                return Err("screencap gave no PNG".into());
            }
            std::fs::write(&out, &png).map_err(|e| format!("{}: {e}", out.display()))?;
            println!("{}: {} bytes", out.display(), png.len());
            Ok(())
        }
        AndroidCmd::Key { vm, key } => {
            let code = android::keycode(&key).ok_or_else(|| format!("{key}: one of {}", android::KEYS.iter().map(|k| k.0).collect::<Vec<_>>().join(", ")))?;
            connect(&vm)?.shell(&format!("input keyevent {code}"), Duration::from_secs(20), 4096)?.ok()?;
            Ok(())
        }
        AndroidCmd::Wait { vm, timeout } => {
            let (name, addr) = resolve(&vm)?;
            adb::wait_booted(addr, Limits::default(), Duration::from_secs(timeout)).map_err(|e| format!("{name}: {e}"))?;
            println!("{name}: booted");
            Ok(())
        }
        AndroidCmd::Ca(c) => run_ca(c),
        AndroidCmd::Clip(c) => run_clip(c),
    }
}

fn run_ca(c: CaCmd) -> Result<(), String> {
    match c {
        CaCmd::Install { vm, cert } => {
            let b = std::fs::read(&cert).map_err(|e| format!("{}: {e}", cert.display()))?;
            let cert = android::cert::Cert::parse(&b)?;
            let (name, addr) = resolve(&vm)?;
            let mut d = adb::rooted(addr, Limits::default()).map_err(|e| format!("{name}: {e}"))?;
            let r = ca::install(&mut d, &cert)?;
            println!("{}: {} ({})", r.file, cert.subject_text, if r.added { "added" } else { "there already" });
            println!("in the store now: init, zygotes and {} running app namespaces", r.namespaces);
            let changed = boot_key(&vm, true)?;
            println!("after reboots too ({}bootconfig: {})", if changed { "set in the VM's " } else { "the VM's " }, ca::BOOT_KEY);
            Ok(())
        }
        CaCmd::List(vm) => {
            let mut d = connect(&vm)?;
            for e in ca::list(&mut d)? {
                let fp: String = e.sha256.iter().map(|b| format!("{b:02x}")).collect();
                println!("{}  {}  sha256:{fp}", e.file, e.subject);
            }
            Ok(())
        }
        CaCmd::Remove { vm, name } => {
            let (vm_name, addr) = resolve(&vm)?;
            let mut d = adb::rooted(addr, Limits::default()).map_err(|e| format!("{vm_name}: {e}"))?;
            for f in ca::remove(&mut d, &name)? {
                println!("removed {f}");
            }
            if ca::list(&mut d)?.is_empty() && boot_key(&vm, false)? {
                println!("the VM's bootconfig: {} dropped", ca::BOOT_KEY);
            }
            Ok(())
        }
    }
}

/// Set or drop the CA store's bootconfig key in the VM's bootconfig
/// file; whether it changed.
fn boot_key(vm: &Vm, on: bool) -> Result<bool, String> {
    let config = crate::guest::find(&vm.vm);
    let cfg = crate::load(&config)?;
    let vroom_config::Boot::Kernel { bootconfig: Some(p), .. } = &cfg.boot else {
        return Err(format!("{}: no [boot] bootconfig file: can't keep the CAs across reboots", cfg.name));
    };
    let old = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let new = ca::boot_key(&old, on);
    if new == old {
        return Ok(false);
    }
    bootconfig::render(&bootconfig::parse(&new)?)?;
    // Beside it, then renamed: never a half-written bootconfig.
    let tmp = p.with_extension("vroom-new");
    std::fs::write(&tmp, &new).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, p).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(true)
}

fn run_clip(c: ClipCmd) -> Result<(), String> {
    match c {
        ClipCmd::Get(vm) => {
            let mut d = connect(&vm)?;
            let dex = clip::helper_dex()?;
            print!("{}", clip::get(&mut d, &dex)?);
            Ok(())
        }
        ClipCmd::Set { vm, text } => {
            let mut d = connect(&vm)?;
            let dex = clip::helper_dex()?;
            clip::set(&mut d, &dex, &text)?;
            Ok(())
        }
    }
}

/// The VM's name and its adbd's address; an error if it isn't running.
fn resolve(vm: &Vm) -> Result<(String, SocketAddr), String> {
    let config = crate::guest::find(&vm.vm);
    let cfg = crate::load(&config)?;
    let addr = adb::target::adb_addr(&cfg)?;
    let dir = vm.state_dir.clone().unwrap_or_else(|| crate::default_state_dir(&config, &cfg));
    if vroom_vmm::state::hostile::running_socket(&dir, vroom_vmm::control::CONTROL_FILE, "ctl").is_none() {
        return Err(format!("{} isn't running", cfg.name));
    }
    Ok((cfg.name, addr))
}

fn dial(name: &str, addr: SocketAddr) -> Result<Device, String> {
    Device::connect(addr, Limits::default()).map_err(|e| match e {
        adb::Error::NotReady => format!("{name}: adbd isn't answering yet (still booting? `vroom android wait {name}`)"),
        adb::Error::Unreachable(_) => format!("{name}: nothing answers on {addr} (its adb forward)"),
        e => format!("{name}: {e}"),
    })
}

fn connect(vm: &Vm) -> Result<Device, String> {
    let (name, addr) = resolve(vm)?;
    dial(&name, addr)
}

fn shell(vm: &Vm, timeout: u64, command: &[String]) -> Result<(), String> {
    use std::io::Write;
    let mut d = connect(vm)?;
    if command.is_empty() {
        return interactive(&mut d);
    }
    let o = match d.shell(&command.join(" "), Duration::from_secs(timeout), 64 << 20) {
        Err(adb::Error::Timeout(_)) => {
            eprintln!("vroom: timed out after {timeout}s");
            std::process::exit(124)
        }
        r => r?,
    };
    std::io::stdout().write_all(&o.stdout).map_err(|e| e.to_string())?;
    std::io::stderr().write_all(&o.stderr).map_err(|e| e.to_string())?;
    if o.truncated {
        eprintln!("vroom: output cut at 64 MiB");
    }
    match o.status {
        Some(0) => Ok(()),
        Some(c) => std::process::exit(c & 0xff),
        None => Err("the device didn't give an exit status".into()),
    }
}

/// sh without a terminal: lines from stdin, output as it comes.
fn interactive(d: &mut Device) -> Result<(), String> {
    use std::io::{BufRead, Write};
    let (tx, rx) = std::sync::mpsc::channel::<Option<String>>();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            let Ok(l) = line else { break };
            if tx.send(Some(l + "\n")).is_err() {
                return;
            }
        }
        let _ = tx.send(None);
    });
    let mut s = d.open("shell:")?;
    loop {
        match s.read_until(std::time::Instant::now() + Duration::from_millis(50))? {
            adb::Got::Data(b) => {
                let mut o = std::io::stdout();
                o.write_all(&b).and_then(|_| o.flush()).map_err(|e| e.to_string())?;
            }
            adb::Got::Eof => return Ok(()),
            adb::Got::Idle => {}
        }
        match rx.try_recv() {
            Ok(Some(l)) => s.write_all(l.as_bytes())?,
            Ok(None) => s.write_all(b"exit\n")?,
            Err(_) => {}
        }
    }
}

/// Settings `vroom new --os android` takes.
#[derive(Debug)]
pub struct New {
    pub name: String,
    pub dir: PathBuf,
    pub cpus: Option<u32>,
    pub memory_mib: Option<u64>,
    /// userdata size, bytes.
    pub userdata: u64,
    /// A folder of images, or the image zip.
    pub image: Option<PathBuf>,
    pub build: Option<String>,
    pub cache: Option<PathBuf>,
    pub screen: Option<String>,
    pub dpi: Option<u32>,
    pub selinux_permissive: bool,
}

fn screen(s: &str) -> Result<(u32, u32), String> {
    let (w, h) = s.split_once('x').ok_or("--screen: WIDTHxHEIGHT, e.g. 720x1280")?;
    let n = |v: &str| v.parse::<u32>().ok().filter(|n| (320..=4096).contains(n));
    Ok((n(w).ok_or("--screen: width 320 to 4096")?, n(h).ok_or("--screen: height 320 to 4096")?))
}

pub fn new(a: New) -> Result<(), String> {
    let (width, height) = screen(a.screen.as_deref().unwrap_or("720x1280"))?;
    let memory_mib = a.memory_mib.unwrap_or(4096);
    if memory_mib < 2048 {
        return Err("Android needs 2048 MiB of memory or more".into());
    }
    let mut spec = android::Spec {
        name: a.name.clone(),
        dir: a.dir.join(&a.name),
        cpus: a.cpus.unwrap_or(4),
        memory_mib,
        userdata: a.userdata,
        width,
        height,
        adb_port: android::adb_port(&[]),
        knobs: bootconfig::Knobs { dpi: a.dpi.unwrap_or(320), memory_mib, selinux_permissive: a.selinux_permissive, ..bootconfig::Knobs::default() },
        build: "local".into(),
    };
    if spec.dir.exists() {
        return Err(format!("{} exists already", spec.dir.display()));
    }
    let mut say = |s: &str| println!("{s}");
    let cfg = match a.image {
        Some(p) if p.is_dir() => android::create(&p, &spec, &mut say)?,
        Some(zip) => {
            // Extracted beside the VM, then removed file by file.
            let tmp = a.dir.join(format!(".{}-images", a.name));
            say("Extracting the images");
            let r = android::fetch::extract(&zip, &tmp).and_then(|()| android::create(&tmp, &spec, &mut say));
            for f in android::fetch::FILES {
                let _ = std::fs::remove_file(tmp.join(f));
            }
            let _ = std::fs::remove_dir(&tmp);
            r?
        }
        None => {
            let cache = a.cache.unwrap_or_else(cache_dir);
            let (images, build) = android::fetch::images(&cache, a.build.as_deref(), &mut say)?;
            spec.build = build;
            android::create(&images, &spec, &mut say)?
        }
    };
    println!("created {}", cfg.display());
    println!("adb: adb connect localhost:{}", spec.adb_port);
    Ok(())
}

fn cache_dir() -> PathBuf {
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/tmp"));
    if cfg!(target_os = "macos") {
        home.join("Library/Caches/vroom")
    } else {
        home.join(".cache/vroom")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screens() {
        assert_eq!(screen("720x1280"), Ok((720, 1280)));
        assert!(screen("720").is_err());
        assert!(screen("10x1280").is_err());
        assert!(screen("720x99999").is_err());
    }
}
