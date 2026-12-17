//! Settings changes from the UI, by key ("cpus", "net.0.fwd.1.host"), and
//! saving them without wrecking the file: only what changed is rewritten,
//! comments and layout stay.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use toml_edit::{ArrayOfTables, DocumentMut, Item, Table};
use vroom_config::{NetProxy, OpenglHost, ProxyPorts,
    Boot, Disk, DiskBus, DiskFormat, DiskSync, Gateway, GatewayForward, GatewayTo6, GatewayWan, GuestOs, Gpu, Net, NetKind, PortForward, Serial, Share, Transport, Usb, VmConfig,
};

/// A new proxy's address: Burp's and mitmproxy's usual listener.
pub const DEFAULT_PROXY: &str = "http://127.0.0.1:8080";

fn bool_of(v: &str) -> Result<bool, String> {
    match v {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(format!("{v:?} is not on or off")),
    }
}

/// One of `n` choices, by index.
fn choice(v: &str, n: usize, what: &str) -> Result<usize, String> {
    let i: usize = num(v, what)?;
    if i < n {
        Ok(i)
    } else {
        Err(format!("no {what} {i}"))
    }
}

fn num<T: std::str::FromStr>(v: &str, what: &str) -> Result<T, String> {
    v.trim().parse().map_err(|_| format!("{what}: {v:?} is not a number"))
}

fn idx<T>(list: &mut [T], i: &str, what: &str) -> Result<usize, String> {
    let i: usize = num(i, what)?;
    if i < list.len() {
        Ok(i)
    } else {
        Err(format!("no {what} {i}"))
    }
}

fn opt_path(v: &str) -> Option<PathBuf> {
    let v = v.trim();
    (!v.is_empty()).then(|| PathBuf::from(v))
}

/// Change one setting. The caller validates and saves.
pub fn set(c: &mut VmConfig, key: &str, v: &str, default_iface: Option<&str>) -> Result<(), String> {
    let parts: Vec<&str> = key.split('.').collect();
    match parts.as_slice() {
        ["cpus"] => c.cpus = num(v, "CPUs")?,
        ["memory"] => c.memory_mib = num::<u64>(v, "memory")?.checked_mul(1024).ok_or("memory: too large")?,
        ["nested"] => c.nested = bool_of(v)?,
        ["tpm"] => c.tpm = bool_of(v)?,
        ["audio"] => c.audio.output = bool_of(v)?,
        ["audio", "in"] => c.audio.input = bool_of(v)?,
        ["camera"] => c.camera = bool_of(v)?,
        ["sandbox"] => c.security.sandbox = bool_of(v)?,
        ["lock_network"] => c.lock_network = bool_of(v)?,
        ["gateway", "on"] => c.gateway = if bool_of(v)? { Some(new_gateway(c)?) } else { None },
        ["gateway", f] => {
            let n = c.nets.len();
            let windows = c.guest_os() == GuestOs::Windows;
            let g = c.gateway.as_mut().ok_or("no gateway")?;
            match *f {
                // The adapters, then another interface.
                "wan" => {
                    let i = choice(v, n + 1, "way out")?;
                    g.wan = match (i < n, &g.wan) {
                        (true, _) => GatewayWan::Adapter(i as u32 + 1),
                        (false, GatewayWan::Interface(_)) => return Ok(()),
                        (false, _) => GatewayWan::Interface(if windows { "VPN".into() } else { "tun0".into() }),
                    }
                }
                "wan_iface" => g.wan = GatewayWan::Interface(v.trim().to_string()),
                "lan" => g.lan = choice(v, n, "network served")? as u32 + 1,
                "ipv6" => g.ipv6 = bool_of(v)?,
                _ => return Err(format!("unknown setting {key}")),
            }
        }
        ["gateway", "fwd", j, f] => {
            let g = c.gateway.as_mut().ok_or("no gateway")?;
            let j = idx(&mut g.forwards, j, "forward")?;
            let fw = &mut g.forwards[j];
            match *f {
                "proto" => fw.proto = ["tcp", "udp"][choice(v, 2, "protocol")?].into(),
                "port" => fw.port = num(v, "port")?,
                "to" => fw.to = v.trim().to_string(),
                _ => return Err(format!("unknown setting {key}")),
            }
        }
        ["gateway", "to6", j, f] => {
            let g = c.gateway.as_mut().ok_or("no gateway")?;
            let j = idx(&mut g.to6, j, "IPv6 target")?;
            let t = &mut g.to6[j];
            match *f {
                "port" => t.port = num(v, "port")?,
                "to" => t.to = v.trim().to_string(),
                _ => return Err(format!("unknown setting {key}")),
            }
        }
        ["os"] => c.os = Some(GuestOs::EVERY[choice(v, GuestOs::EVERY.len(), "system")?]),
        ["gpu"] => c.display.gpu = [Gpu::None, Gpu::Virtio2d, Gpu::Virtio3d][choice(v, 3, "display")?],
        ["opengl"] => c.display.opengl = bool_of(v)?,
        ["opengl_host"] => c.display.opengl_host = [OpenglHost::Apple, OpenglHost::Angle][choice(v, 2, "OpenGL driver")?],
        ["width"] => c.display.width = num(v, "width")?,
        ["height"] => c.display.height = num(v, "height")?,
        ["hidpi"] => c.display.hidpi = bool_of(v)?,
        ["monitors"] => c.display.monitors = num(v, "monitors")?,
        ["video_decode"] => c.display.video_decode = bool_of(v)?,
        ["video_encode"] => c.display.video_encode = bool_of(v)?,
        ["clip", "in"] => c.clipboard.host_to_guest = bool_of(v)?,
        ["clip", "out"] => c.clipboard.guest_to_host = bool_of(v)?,
        ["clip", "max"] => c.clipboard.max_bytes = num::<u32>(v, "size")?.saturating_mul(1024),
        ["transport"] => c.virtio_transport = [Transport::Auto, Transport::Mmio, Transport::Pci][choice(v, 3, "transport")?],
        ["serial"] => {
            c.serial = match choice(v, 3, "serial")? {
                1 => Serial::File { path: PathBuf::from(format!("{}.state/serial.log", c.name)) },
                2 => Serial::None,
                _ => Serial::Stdio,
            }
        }
        ["boot", "kind"] => {
            let kernel = choice(v, 2, "boot")? == 1;
            match (&c.boot, kernel) {
                (Boot::Uefi { .. }, true) => {
                    c.boot = Boot::Kernel { kernel: PathBuf::new(), initrd: None, cmdline: "console=ttyAMA0 root=/dev/vda1".into(), bootconfig: None }
                }
                (Boot::Kernel { .. }, false) => {
                    c.boot = Boot::Uefi { firmware: None, vars: PathBuf::from(format!("{}.state/efivars.fd", c.name)), secure_boot: false }
                }
                _ => {}
            }
        }
        ["boot", "firmware"] => match &mut c.boot {
            Boot::Uefi { firmware, .. } => *firmware = opt_path(v),
            _ => return Err("not a UEFI VM".into()),
        },
        ["boot", "secure_boot"] => match &mut c.boot {
            Boot::Uefi { secure_boot, .. } => *secure_boot = bool_of(v)?,
            _ => return Err("not a UEFI VM".into()),
        },
        ["boot", f @ ("kernel" | "initrd" | "cmdline")] => match &mut c.boot {
            Boot::Kernel { kernel, initrd, cmdline, .. } => match *f {
                "kernel" => *kernel = PathBuf::from(v.trim()),
                "initrd" => *initrd = opt_path(v),
                _ => *cmdline = v.to_string(),
            },
            _ => return Err("not a kernel-boot VM".into()),
        },
        ["disk", i, f] => {
            let i = idx(&mut c.disks, i, "disk")?;
            let d = &mut c.disks[i];
            match *f {
                "bus" => d.bus = [DiskBus::Virtio, DiskBus::Nvme][choice(v, 2, "disk bus")?],
                "sync" => d.sync = [DiskSync::Full, DiskSync::Fsync, DiskSync::None][choice(v, 3, "write safety")?],
                "readonly" => d.readonly = bool_of(v)? || d.cdrom,
                _ => return Err(format!("unknown setting {key}")),
            }
        }
        ["net", i, "fwd", j, f] => {
            let i = idx(&mut c.nets, i, "adapter")?;
            let n = &mut c.nets[i];
            let j = idx(&mut n.port_forwards, j, "port forward")?;
            let p = &mut n.port_forwards[j];
            match *f {
                "host" => p.host_port = num(v, "port")?,
                "guest" => p.guest_port = num(v, "port")?,
                "lan" => p.host_addr = if bool_of(v)? { "0.0.0.0" } else { "127.0.0.1" }.into(),
                _ => return Err(format!("unknown setting {key}")),
            }
        }
        // NAT: one of this Mac's loopback ports the guest reaches (host_ports).
        ["net", i, "hp", j] => {
            let i = idx(&mut c.nets, i, "adapter")?;
            let n = &mut c.nets[i];
            let j = idx(&mut n.host_ports, j, "Mac port")?;
            n.host_ports[j] = num(v, "port")?;
        }
        ["net", i, f] => {
            let i = idx(&mut c.nets, i, "adapter")?;
            let n = &mut c.nets[i];
            match *f {
                "mode" => {
                    let mode = [NetKind::Nat, NetKind::Bridged, NetKind::HostOnly, NetKind::Internal][choice(v, 4, "network mode")?];
                    if mode != n.mode {
                        // Keep only what the new mode takes.
                        *n = Net { mode, mac: n.mac.take(), connected: n.connected, ..empty_net() };
                        match mode {
                            NetKind::Bridged => n.interface = Some(default_iface.unwrap_or("en0").to_string()),
                            NetKind::HostOnly => n.network = Some(vroom_config::DEFAULT_HOST_ONLY.into()),
                            NetKind::Internal => n.network = Some(vroom_config::DEFAULT_INTERNAL.into()),
                            NetKind::Nat => {}
                        }
                    }
                }
                "iface" => n.interface = Some(v.trim().to_string()),
                "network" => n.network = Some(v.trim()).filter(|v| !v.is_empty()).map(str::to_string),
                "loopback" => n.allow_host_loopback = bool_of(v)?,
                "block" => n.block_private = bool_of(v)?,
                "connected" => n.connected = bool_of(v)?,
                "mac" => n.mac = Some(v.trim().to_ascii_lowercase()).filter(|m| !m.is_empty()),
                // The intercepting proxy (NAT). On without one: Burp's
                // usual address. An empty URL drops it.
                "proxy" => {
                    let on = bool_of(v)?;
                    match &mut n.proxy {
                        Some(p) => p.enabled = on,
                        None if on => n.proxy = Some(NetProxy::new(DEFAULT_PROXY)),
                        None => {}
                    }
                }
                "proxy_url" => {
                    let url = v.trim();
                    if url.is_empty() {
                        n.proxy = None;
                    } else {
                        vroom_config::proxy_addr(url).map_err(|e| e.to_string())?;
                        match &mut n.proxy {
                            Some(p) => p.url = url.to_string(),
                            None => n.proxy = Some(NetProxy::new(url)),
                        }
                    }
                }
                // 0: 80 and 443, 1: all, 2: a list (80, 443 and 8443 to start).
                "proxy_ports" => {
                    let p = n.proxy.as_mut().ok_or("set the proxy's address first")?;
                    p.ports = match choice(v, 3, "proxy ports")? {
                        0 => ProxyPorts::default(),
                        1 => ProxyPorts::All,
                        _ => match &p.ports {
                            ProxyPorts::List(l) if *l != [80, 443] => ProxyPorts::List(l.clone()),
                            _ => ProxyPorts::List(vec![80, 443, 8443]),
                        },
                    }
                }
                "proxy_list" => {
                    let p = n.proxy.as_mut().ok_or("set the proxy's address first")?;
                    p.ports = ProxyPorts::parse(v).map_err(|e| e.to_string())?;
                }
                _ => return Err(format!("unknown setting {key}")),
            }
        }
        ["identity", f] => {
            let id = &mut c.identity;
            match *f {
                "vendor" => id.vendor = v.trim().to_string(),
                "product" => id.product = v.trim().to_string(),
                "announce" => id.announce_vm = bool_of(v)?,
                _ => return Err(format!("unknown setting {key}")),
            }
        }
        ["share", i, f] => {
            let i = idx(&mut c.shares, i, "share")?;
            let s = &mut c.shares[i];
            match *f {
                "tag" => s.tag = v.trim().to_string(),
                "writable" => s.readonly = !bool_of(v)?,
                _ => return Err(format!("unknown setting {key}")),
            }
        }
        // How a USB disk goes to the guest ("device", "files", "disk").
        ["usb", i, f] => {
            let i = idx(&mut c.usb, i, "USB device")?;
            let u = &mut c.usb[i];
            match *f {
                // The settings page sends its choice's number.
                "mode" => {
                    u.mode = match v {
                        "0" => vroom_config::UsbMode::Files,
                        "1" => vroom_config::UsbMode::Disk,
                        "2" => vroom_config::UsbMode::Device,
                        v => vroom_config::UsbMode::parse(v).ok_or_else(|| format!("unknown USB mode {v:?}"))?,
                    }
                }
                "readonly" => u.readonly = bool_of(v)?,
                _ => return Err(format!("unknown setting {key}")),
            }
        }
        _ => return Err(format!("unknown setting {key}")),
    }
    Ok(())
}

/// A gateway out the first adapter that isn't internal (else a VPN's
/// interface), serving the first internal one.
fn new_gateway(c: &VmConfig) -> Result<Gateway, String> {
    let lan = c.nets.iter().position(|n| n.mode == NetKind::Internal).ok_or("a gateway serves an internal network: add an Internal adapter")?;
    let wan = match c.nets.iter().position(|n| n.mode != NetKind::Internal) {
        Some(i) => GatewayWan::Adapter(i as u32 + 1),
        None if c.guest_os() == GuestOs::Windows => GatewayWan::Interface("VPN".into()),
        None => GatewayWan::Interface("tun0".into()),
    };
    Ok(Gateway { wan, lan: lan as u32 + 1, ipv6: true, forwards: Vec::new(), to6: Vec::new() })
}

fn empty_net() -> Net {
    Net {
        mode: NetKind::Nat,
        interface: None,
        network: None,
        port_forwards: Vec::new(),
        allow_host_loopback: false,
        host_ports: Vec::new(),
        block_private: false,
        mirror: None,
        mac: None,
        connected: true,
        proxy: None,
    }
}

/// Add or remove things. Pickers (share.add, disk.add-*) are done by the
/// caller, which then uses [`add_share`] / [`add_disk`].
pub fn act(c: &mut VmConfig, key: &str) -> Result<(), String> {
    let parts: Vec<&str> = key.split('.').collect();
    match parts.as_slice() {
        ["net", "add"] => c.nets.push(empty_net()),
        ["net", i, "remove"] => {
            let i = idx(&mut c.nets, i, "adapter")?;
            c.nets.remove(i);
            // The gateway's adapters move up; one that went takes it along.
            let gone = i as u32 + 1;
            if let Some(g) = &mut c.gateway {
                let wan_gone = g.wan == GatewayWan::Adapter(gone);
                if g.lan == gone || wan_gone {
                    c.gateway = None;
                } else {
                    g.lan -= (g.lan > gone) as u32;
                    if let GatewayWan::Adapter(w) = &mut g.wan {
                        *w -= (*w > gone) as u32;
                    }
                }
            }
        }
        ["gateway", "fwd", "add"] => {
            let windows = c.guest_os() == GuestOs::Windows;
            let g = c.gateway.as_mut().ok_or("no gateway")?;
            let port = (4444..=u16::MAX).find(|p| !g.forwards.iter().any(|f| f.port == *p)).ok_or("no free port")?;
            let to = if windows { "192.168.137.100" } else { "10.77.0.100" };
            g.forwards.push(GatewayForward { proto: "tcp".into(), port, to: to.into() });
        }
        ["gateway", "fwd", j, "remove"] => {
            let g = c.gateway.as_mut().ok_or("no gateway")?;
            let j = idx(&mut g.forwards, j, "forward")?;
            g.forwards.remove(j);
        }
        ["gateway", "to6", "add"] => {
            let g = c.gateway.as_mut().ok_or("no gateway")?;
            let port = (8445..=u16::MAX).find(|p| !g.to6.iter().any(|t| t.port == *p)).ok_or("no free port")?;
            g.to6.push(GatewayTo6 { port, to: "[2001:db8::10]:445".into() });
        }
        ["gateway", "to6", j, "remove"] => {
            let g = c.gateway.as_mut().ok_or("no gateway")?;
            let j = idx(&mut g.to6, j, "IPv6 target")?;
            g.to6.remove(j);
        }
        ["net", i, "fwd", "add"] => {
            let used: Vec<u16> = c.nets.iter().flat_map(|n| n.port_forwards.iter().map(|p| p.host_port)).collect();
            let i = idx(&mut c.nets, i, "adapter")?;
            let n = &mut c.nets[i];
            let guest = [22u16, 80, 443, 8080, 3389].into_iter().find(|g| !n.port_forwards.iter().any(|p| p.guest_port == *g)).unwrap_or(8000);
            let first = if guest == 22 { 2222 } else { 8000 + guest % 1000 };
            let host = (first..=u16::MAX).find(|h| !used.contains(h)).ok_or("no free host port")?;
            n.port_forwards.push(PortForward { proto: "tcp".into(), host_addr: "127.0.0.1".into(), host_port: host, guest_port: guest });
        }
        ["net", i, "fwd", j, "remove"] => {
            let i = idx(&mut c.nets, i, "adapter")?;
            let n = &mut c.nets[i];
            let j = idx(&mut n.port_forwards, j, "port forward")?;
            n.port_forwards.remove(j);
        }
        ["net", i, "hp", "add"] => {
            let i = idx(&mut c.nets, i, "adapter")?;
            let n = &mut c.nets[i];
            let port = (8000..=u16::MAX).find(|p| !n.host_ports.contains(p)).ok_or("no free port")?;
            n.host_ports.push(port);
        }
        ["net", i, "hp", j, "remove"] => {
            let i = idx(&mut c.nets, i, "adapter")?;
            let n = &mut c.nets[i];
            let j = idx(&mut n.host_ports, j, "Mac port")?;
            n.host_ports.remove(j);
        }
        ["net", i, "mac", "random"] => {
            let i = idx(&mut c.nets, i, "adapter")?;
            // identity.mac_prefix, not QEMU's 52:54:00.
            c.nets[i].mac = Some(vroom_config::format_mac(&c.identity.mac(random_bytes())));
        }
        ["identity", "random"] => c.identity.randomize_serials(random_bytes()),
        ["identity", "reset"] => c.identity = vroom_config::Identity::default(),
        ["share", i, "remove"] => {
            let i = idx(&mut c.shares, i, "share")?;
            c.shares.remove(i);
        }
        ["disk", i, "remove"] => {
            let i = idx(&mut c.disks, i, "disk")?;
            c.disks.remove(i);
        }
        ["usb", i, "remove"] => {
            let i = idx(&mut c.usb, i, "USB device")?;
            c.usb.remove(i);
        }
        _ => return Err(format!("unknown action {key}")),
    }
    Ok(())
}

pub fn add_share(c: &mut VmConfig, path: &Path) {
    let base: String = path
        .file_name()
        .map(|n| n.to_string_lossy().chars().filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c)).take(30).collect())
        .unwrap_or_default();
    let base = if base.is_empty() || base.starts_with('.') { "host".to_string() } else { base.to_ascii_lowercase() };
    let mut tag = base.clone();
    let mut n = 2;
    while c.shares.iter().any(|s| s.tag == tag) {
        tag = format!("{base}{n}");
        n += 1;
    }
    c.shares.push(Share { path: path.to_path_buf(), tag, readonly: true });
}

/// Give the VM a host USB device (from the app's list of them). The
/// serial number pins it when it has a usable one; the name is a label.
pub fn add_usb(c: &mut VmConfig, id: &str, serial: Option<&str>, name: Option<&str>) -> Result<(), String> {
    let text = |ch: char| (' '..='~').contains(&ch);
    // A serial that isn't plain text can't go in the file: match by id then.
    let serial = serial.filter(|s| !s.is_empty() && s.len() <= 126 && s.chars().all(text)).map(str::to_string);
    let name = name.map(|n| n.chars().filter(|&ch| text(ch)).take(64).collect::<String>().trim().to_string()).filter(|n| !n.is_empty());
    if c.usb.iter().any(|u| u.id == id && u.serial == serial) {
        return Err("That device is already in the list".into());
    }
    c.usb.push(Usb { id: id.to_string(), serial, name, mode: Default::default(), readonly: false });
    Ok(())
}

pub enum NewDisk {
    Image,
    Iso,
}

pub fn add_disk(c: &mut VmConfig, path: &Path, kind: NewDisk) {
    let nvme = c.guest_os() == GuestOs::Windows;
    c.disks.push(match kind {
        NewDisk::Iso => Disk {
            path: path.to_path_buf(),
            readonly: true,
            format: DiskFormat::Raw,
            cdrom: true,
            bus: DiskBus::Virtio,
            sync: DiskSync::Fsync,
            backing: None,
        },
        NewDisk::Image => Disk {
            path: path.to_path_buf(),
            readonly: false,
            format: DiskFormat::Auto,
            cdrom: false,
            bus: if nvme { DiskBus::Nvme } else { DiskBus::Virtio },
            sync: DiskSync::Fsync,
            backing: None,
        },
    });
}

fn random_bytes<const N: usize>() -> [u8; N] {
    use std::io::Read;
    let mut b = [0u8; N];
    if std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).is_err() {
        let t = crate::fmt::now() ^ std::process::id() as u64;
        for (i, x) in b.iter_mut().enumerate() {
            *x = (t >> (i * 8)) as u8;
        }
    }
    b
}

/// Write `after` to `path`, which currently holds `before`. Rewrites only
/// the keys that changed. Refuses (and leaves the file alone) when the file
/// no longer holds `before` (edited meanwhile) or when the change can't be
/// made without rewriting what the user wrote.
pub fn save(path: &Path, before: &VmConfig, after: &VmConfig) -> Result<(), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if VmConfig::from_toml(&text).ok().as_ref() != Some(before) {
        return Err("the file changed on disk meanwhile. Try again".into());
    }
    let out = merge(&text, before, after)
        .filter(|m| VmConfig::from_toml(m).is_ok_and(|c| &c == after))
        .ok_or("this file is laid out in a way the app can't change without rewriting it. Edit it by hand")?;
    crate::library::write_atomic(path, out.as_bytes())
}

fn merge(text: &str, before: &VmConfig, after: &VmConfig) -> Option<String> {
    let mut doc: DocumentMut = text.parse().ok()?;
    let old: DocumentMut = before.to_toml().ok()?.parse().ok()?;
    let new: DocumentMut = after.to_toml().ok()?.parse().ok()?;
    // New tables go after everything that's there.
    let end = last_position(doc.as_table()).map_or(0, |p| p + 1);
    merge_table(doc.as_table_mut(), old.as_table(), new.as_table(), 0, end);
    Some(doc.to_string())
}

/// A table as text, with the tables under it (`[[gateway.forward]]`):
/// its own text leaves those out.
fn whole(t: &Table) -> String {
    let mut d = DocumentMut::new();
    *d.as_table_mut() = t.clone();
    d.to_string()
}

fn render(i: Option<&Item>) -> Option<String> {
    i.map(|i| match i {
        Item::Table(t) => whole(t),
        Item::ArrayOfTables(a) => a.iter().map(whole).collect::<Vec<_>>().join("\n"),
        _ => i.to_string(),
    })
}

/// The last place in the file a table (or one under it) sits.
fn last_position(t: &Table) -> Option<usize> {
    let mut m = t.position();
    for (_, i) in t.iter() {
        let sub = match i {
            Item::Table(t) => last_position(t),
            Item::ArrayOfTables(a) => a.iter().filter_map(last_position).max(),
            _ => None,
        };
        m = m.max(sub);
    }
    m
}

/// Put a table (and the ones under it) at `pos` in the file. Tables at the
/// same place keep their order, so this means "right after what's there".
fn place(t: &mut Table, pos: usize) {
    t.set_position(pos);
    for (_, i) in t.iter_mut() {
        match i {
            Item::Table(t) => place(t, pos),
            Item::ArrayOfTables(a) => a.iter_mut().for_each(|t| place(t, pos)),
            _ => {}
        }
    }
}

fn merge_table(dst: &mut Table, old: &Table, new: &Table, depth: usize, end: usize) {
    let empty = Table::new();
    let keys: BTreeSet<String> = old.iter().chain(new.iter()).map(|(k, _)| k.to_string()).collect();
    for k in keys {
        let (o, n) = (old.get(&k), new.get(&k));
        if render(o) == render(n) {
            continue;
        }
        let Some(n) = n else {
            dst.remove(&k);
            continue;
        };
        match (dst.get_mut(&k), o, n) {
            // A table the old file didn't write (all defaults) counts as empty.
            (Some(Item::Table(d)), None | Some(Item::Table(_)), Item::Table(nt)) => {
                merge_table(d, o.and_then(Item::as_table).unwrap_or(&empty), nt, depth + 1, end)
            }
            (Some(Item::ArrayOfTables(d)), Some(Item::ArrayOfTables(oa)), Item::ArrayOfTables(na)) if d.len() == oa.len() => {
                merge_entries(d, oa, na, depth + 1, end)
            }
            (Some(Item::Value(dv)), _, n) => {
                // Keep the user's inline style and the comment after it.
                if let Ok(mut nv) = n.clone().into_value() {
                    one_line(&mut nv);
                    *nv.decor_mut() = dv.decor().clone();
                    *dv = nv;
                }
            }
            _ => {
                let mut item = n.clone();
                if let Some(v) = item.as_value_mut() {
                    one_line(v);
                }
                if depth > 0 {
                    // Nested lists (port forwards) read better inline.
                    if item.is_array_of_tables() || item.is_table() {
                        item = item.into_value().map(Item::Value).unwrap_or_else(|i| i);
                    }
                } else if let Some(t) = item.as_table_mut() {
                    place(t, end);
                } else if let Some(a) = item.as_array_of_tables_mut() {
                    a.iter_mut().for_each(|t| place(t, end));
                }
                dst.insert(&k, item);
            }
        }
    }
}

/// A list of numbers or strings on one line (`host_ports = [8000, 11434]`):
/// the serializer puts each on its own.
fn one_line(v: &mut toml_edit::Value) {
    if let toml_edit::Value::Array(a) = v {
        if a.iter().all(|x| !x.is_array() && !x.is_inline_table()) {
            a.fmt();
        }
    }
}

/// `[[disk]]`, `[[net]]`...: match old entries to new ones so adding or
/// removing one leaves the others (and their comments) alone. The app adds
/// at the end and removes one at a time.
fn merge_entries(dst: &mut ArrayOfTables, old: &ArrayOfTables, new: &ArrayOfTables, depth: usize, end: usize) {
    let o: Vec<String> = old.iter().map(whole).collect();
    let n: Vec<String> = new.iter().map(whole).collect();
    // Old entries that are gone: skip the ones that don't match the next
    // new one, as long as there are more old ones left than new ones.
    let mut gone = Vec::new();
    let mut j = 0;
    for (i, ot) in o.iter().enumerate() {
        if o.len() - gone.len() > n.len() && n.get(j) != Some(ot) {
            gone.push(i);
        } else {
            j += 1;
        }
    }
    for &i in gone.iter().rev() {
        dst.remove(i);
    }
    let kept: Vec<usize> = (0..o.len()).filter(|i| !gone.contains(i)).collect();
    for (di, &oi) in kept.iter().enumerate() {
        if let (Some(d), Some(ot), Some(nt)) = (dst.get_mut(di), old.get(oi), new.get(di)) {
            merge_table(d, ot, nt, depth, end);
        }
    }
    // Added ones go right after the last entry.
    let at = dst.iter().filter_map(last_position).max().unwrap_or(end);
    for t in new.iter().skip(kept.len()) {
        let mut t = t.clone();
        place(&mut t, at);
        dst.push(t);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = r#"# my dev box
name = "dev"
cpus = 2  # keep it small
memory_mib = 4096

[boot]
type = "uefi"
vars = "dev.state/efivars.fd"

# system disk
[[disk]]
path = "dev.qcow2"

[[net]]
mode = "nat"
port_forwards = [{ host_port = 2222, guest_port = 22 }]
"#;

    fn edit(f: impl FnOnce(&mut VmConfig)) -> (String, VmConfig) {
        edit_file(FILE, f)
    }

    fn edit_file(file: &str, f: impl FnOnce(&mut VmConfig)) -> (String, VmConfig) {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("dev.toml");
        std::fs::write(&p, file).unwrap();
        let before = VmConfig::from_toml(file).unwrap();
        let mut after = before.clone();
        f(&mut after);
        after.validate().unwrap();
        save(&p, &before, &after).unwrap();
        let text = std::fs::read_to_string(&p).unwrap();
        assert_eq!(VmConfig::from_toml(&text).unwrap(), after, "{text}");
        (text, after)
    }

    const GW: &str = "name = \"gw\"\n\n[boot]\ntype = \"uefi\"\nvars = \"gw.state/efivars.fd\"\n\n[[net]]\nmode = \"bridged\"\ninterface = \"en7\"\n\n[[net]]\nmode = \"internal\"\nnetwork = \"acme\"\n";

    #[test]
    fn a_gateway_from_the_settings() {
        let (t, c) = edit_file(GW, |c| {
            set(c, "lock_network", "true", None).unwrap();
            set(c, "gateway.on", "true", None).unwrap();
            act(c, "gateway.fwd.add").unwrap();
            act(c, "gateway.fwd.add").unwrap();
            set(c, "gateway.fwd.1.proto", "1", None).unwrap();
            set(c, "gateway.fwd.1.to", " [fd77::120]:53 ", None).unwrap();
            set(c, "gateway.ipv6", "false", None).unwrap();
        });
        let g = c.gateway.as_ref().unwrap();
        assert_eq!((&g.wan, g.lan, g.ipv6), (&GatewayWan::Adapter(1), 2, false));
        assert_eq!((g.forwards[0].port, g.forwards[1].port, g.forwards[1].proto.as_str(), g.forwards[1].to.as_str()), (4444, 4445, "udp", "[fd77::120]:53"));
        // The lock with the top keys, the gateway after the adapters.
        assert!(t.find("lock_network = true").unwrap() < t.find("[boot]").unwrap(), "{t}");
        assert!(t.find("[gateway]").unwrap() > t.rfind("[[net]]").unwrap(), "{t}");
        let mut c2 = c.clone();
        // Another interface, then back to an adapter.
        set(&mut c2, "gateway.wan", "2", None).unwrap();
        assert_eq!(c2.gateway.as_ref().unwrap().wan, GatewayWan::Interface("tun0".into()));
        set(&mut c2, "gateway.wan_iface", "wg0", None).unwrap();
        set(&mut c2, "gateway.wan", "2", None).unwrap();
        assert_eq!(c2.gateway.as_ref().unwrap().wan, GatewayWan::Interface("wg0".into()), "kept");
        // Taking out the WAN adapter takes the gateway along; one before
        // them moves them up.
        let mut c3 = c.clone();
        act(&mut c3, "net.0.remove").unwrap();
        assert!(c3.gateway.is_none());
        let mut c4 = c.clone();
        c4.nets.insert(0, empty_net());
        c4.gateway.as_mut().unwrap().wan = GatewayWan::Adapter(2);
        c4.gateway.as_mut().unwrap().lan = 3;
        act(&mut c4, "net.0.remove").unwrap();
        assert_eq!(c4.gateway, c.gateway);
        // No internal adapter: no gateway.
        let mut nat = VmConfig::from_toml("name = \"n\"\n[boot]\ntype = \"uefi\"\nvars = \"v.fd\"\n[[net]]\nmode = \"nat\"\n").unwrap();
        assert!(set(&mut nat, "gateway.on", "true", None).is_err());
        // Off again: gone from the file.
        let (t, _) = edit_file(&t, |c| set(c, "gateway.on", "false", None).unwrap());
        assert!(!t.contains("gateway") && !t.contains("forward"), "{t}");
    }

    /// The app saves after every click: a gateway, then its forwards.
    #[test]
    fn a_gateway_one_save_at_a_time() {
        let (t, _) = edit_file(GW, |c| set(c, "gateway.on", "true", None).unwrap());
        let (t, _) = edit_file(&t, |c| act(c, "gateway.fwd.add").unwrap());
        let (t, _) = edit_file(&t, |c| act(c, "gateway.fwd.add").unwrap());
        let (t, _) = edit_file(&t, |c| set(c, "gateway.fwd.1.proto", "1", None).unwrap());
        let (t, _) = edit_file(&t, |c| act(c, "gateway.fwd.0.remove").unwrap());
        let (t, c) = edit_file(&t, |c| set(c, "gateway.ipv6", "false", None).unwrap());
        let g = c.gateway.as_ref().unwrap();
        assert_eq!((g.forwards.len(), g.forwards[0].port, g.ipv6), (1, 4445, false), "{t}");
        let (t, _) = edit_file(&t, |c| set(c, "gateway.on", "false", None).unwrap());
        assert!(!t.contains("gateway"), "{t}");
    }

    #[test]
    fn host_ports_from_the_nat_card() {
        let file = "name = \"n\"\n[boot]\ntype = \"uefi\"\nvars = \"v.fd\"\n\n[[net]]\nmode = \"nat\"\n";
        let (t, _) = edit_file(file, |c| act(c, "net.0.hp.add").unwrap());
        let (t, _) = edit_file(&t, |c| act(c, "net.0.hp.add").unwrap());
        let (t, c) = edit_file(&t, |c| set(c, "net.0.hp.0", " 11434 ", None).unwrap());
        assert_eq!(c.nets[0].host_ports, [11434, 8001]);
        assert!(t.contains("host_ports = [11434, 8001]"), "{t}");
        let (t, c) = edit_file(&t, |c| act(c, "net.0.hp.1.remove").unwrap());
        assert_eq!(c.nets[0].host_ports, [11434], "{t}");
        let (t, _) = edit_file(&t, |c| act(c, "net.0.hp.0.remove").unwrap());
        assert!(!t.contains("host_ports"), "{t}");
        let mut c = c;
        assert!(set(&mut c, "net.0.hp.0", "port", None).is_err() && set(&mut c, "net.0.hp.1", "1", None).is_err());
        set(&mut c, "net.0.hp.0", "0", None).unwrap();
        assert!(c.validate().is_err(), "port 0");
    }

    fn has_all(text: &str, want: &[&str]) {
        for w in want {
            assert!(text.contains(w), "lost {w:?}:\n{text}");
        }
    }

    const COMMENTS: &str = r#"# top
# more top

name = "dev" # the name
# before cpus
cpus = 2
memory_mib = 4096 # mem

# boot it
[boot] # header comment
# inside boot
type = "uefi"
vars = "dev.state/efivars.fd" # nvram

# first disk
[[disk]]
path = "a.qcow2" # a
# second disk
[[disk]]
path = "b.qcow2" # b
readonly = true
# third disk
[[disk]]
path = "c.iso" # c
cdrom = true
readonly = true

# the network
[[net]]
mode = "nat" # nat
# forwards
[[net.port_forwards]]
host_port = 2222 # ssh
guest_port = 22

# second net
[[net]]
mode = "host-only"
network = "lab" # lab

# trailing
"#;

    const COMMENTS_KEPT: &[&str] = &[
        "# top",
        "# more top",
        "# the name",
        "# before cpus",
        "# mem",
        "# boot it",
        "# header comment",
        "# inside boot",
        "# nvram",
        "# the network",
        "# nat",
        "# forwards",
        "# ssh",
        "# second net",
        "# lab",
        "# trailing",
    ];

    #[test]
    fn comments_everywhere() {
        let (t, _) = edit_file(COMMENTS, |c| {
            set(c, "cpus", "4", None).unwrap();
            set(c, "disk.1.readonly", "false", None).unwrap();
            set(c, "net.0.fwd.0.host", "2200", None).unwrap();
            set(c, "clip.out", "false", None).unwrap();
        });
        has_all(&t, COMMENTS_KEPT);
        has_all(&t, &["# first disk", "# a", "# second disk", "# b", "# third disk", "# c"]);
        assert!(t.contains("host_port = 2200 # ssh"), "{t}");
        // A new table goes at the end, not between [[disk]] entries.
        assert!(t.find("[clipboard]") > t.find("network = \"lab\""), "{t}");
    }

    #[test]
    fn removing_and_adding_entries() {
        // The middle disk goes: the others keep their comments.
        let (t, c) = edit_file(COMMENTS, |c| act(c, "disk.1.remove").unwrap());
        assert_eq!(c.disks.len(), 2);
        has_all(&t, COMMENTS_KEPT);
        has_all(&t, &["# first disk", "# a", "# third disk", "# c"]);
        assert!(!t.contains("b.qcow2"), "{t}");
        // The first one.
        let (t, _) = edit_file(COMMENTS, |c| act(c, "disk.0.remove").unwrap());
        has_all(&t, &["# second disk", "# b", "# third disk", "# c"]);
        // A disk added: after the last one, everything else kept.
        let (t, c) = edit_file(COMMENTS, |c| add_disk(c, Path::new("d.qcow2"), NewDisk::Image));
        assert_eq!(c.disks[3].path, Path::new("d.qcow2"));
        has_all(&t, COMMENTS_KEPT);
        has_all(&t, &["# first disk", "# a", "# second disk", "# b", "# third disk", "# c"]);
        // A net added after one with port forward subtables: those must stay
        // with their own net.
        let (t, c) = edit_file(COMMENTS, |c| act(c, "net.add").unwrap());
        assert_eq!(c.nets.len(), 3);
        assert_eq!(c.nets[0].port_forwards.len(), 1);
        has_all(&t, COMMENTS_KEPT);
        // The first net goes.
        let (t, c) = edit_file(COMMENTS, |c| act(c, "net.0.remove").unwrap());
        assert_eq!(c.nets[0].network.as_deref(), Some("lab"));
        has_all(&t, &["# second net", "# lab", "# first disk", "# trailing"]);
        // A port forward added to a net whose forwards are subtables.
        let (t, c) = edit_file(COMMENTS, |c| act(c, "net.0.fwd.add").unwrap());
        assert_eq!(c.nets[0].port_forwards.len(), 2);
        has_all(&t, COMMENTS_KEPT);
    }

    #[test]
    fn inline_tables() {
        let file = r#"name = "dev"
boot = { type = "uefi", vars = "dev.fd" } # inline boot
display = { gpu = "virtio2d", width = 1024 } # screen
disk = [{ path = "a.qcow2" }, { path = "b.iso", cdrom = true, readonly = true }] # disks
net = [{ mode = "nat", port_forwards = [{ host_port = 2222, guest_port = 22 }] }]
"#;
        let (t, c) = edit_file(file, |c| {
            set(c, "width", "1920", None).unwrap();
            set(c, "boot.firmware", "/fw.fd", None).unwrap();
            act(c, "disk.0.remove").unwrap();
            act(c, "net.0.fwd.add").unwrap();
        });
        assert_eq!(c.display.width, 1920);
        has_all(&t, &["# inline boot", "# screen", "# disks"]);
        // Still inline: no headers appeared.
        assert!(!t.contains("[display]") && !t.contains("[[disk]]") && !t.contains("[boot]"), "{t}");
        let (t, _) = edit_file(file, |c| add_disk(c, Path::new("c.qcow2"), NewDisk::Image));
        has_all(&t, &["# disks"]);
    }

    #[test]
    fn dotted_keys() {
        let file = r#"name = "dev"
boot.type = "uefi" # dotted
boot.vars = "dev.fd"
clipboard.host_to_guest = false # no paste
security.sandbox = true

[display] # hdr
gpu = "virtio2d"
"#;
        let (t, c) = edit_file(file, |c| {
            set(c, "clip.out", "false", None).unwrap();
            set(c, "clip.in", "true", None).unwrap();
            set(c, "sandbox", "false", None).unwrap();
            set(c, "height", "900", None).unwrap();
        });
        assert!(!c.clipboard.guest_to_host && c.clipboard.host_to_guest && !c.security.sandbox);
        has_all(&t, &["# dotted", "# no paste", "# hdr", "clipboard.host_to_guest = true"]);
    }

    #[test]
    fn identity_table_of_defaults() {
        // An [identity] the user wrote that only holds defaults: to_toml
        // skips it, the merge must not wipe the user's comments in it.
        let file = "name = \"dev\"\n[boot]\ntype = \"uefi\"\nvars = \"x.fd\"\n# looks\n[identity] # who\nvendor = \"vroom\" # maker\n";
        let (t, c) = edit_file(file, |c| set(c, "identity.product", "Box", None).unwrap());
        assert_eq!(c.identity.product, "Box");
        has_all(&t, &["# looks", "# who", "# maker"]);
    }

    #[test]
    fn file_changed_meanwhile() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("dev.toml");
        let before = VmConfig::from_toml(FILE).unwrap();
        // Someone set cpus to 3 by hand after we read the file.
        let theirs = FILE.replace("cpus = 2", "cpus = 3");
        std::fs::write(&p, &theirs).unwrap();
        let mut after = before.clone();
        set(&mut after, "memory", "8", None).unwrap();
        assert!(save(&p, &before, &after).is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), theirs);
    }

    /// Every settings key the UI sends, with a value it can send.
    const UI_SETS: &[(&str, &str)] = &[
        ("cpus", "3"),
        ("memory", "4"),
        ("nested", "true"),
        ("os", "1"),
        ("gpu", "2"),
        ("monitors", "2"),
        ("opengl", "false"),
        ("opengl_host", "1"),
        ("width", "1600"),
        ("height", "900"),
        ("hidpi", "false"),
        ("video_decode", "true"),
        ("video_encode", "true"),
        ("disk.0.bus", "1"),
        ("disk.0.readonly", "true"),
        ("disk.0.sync", "0"),
        ("net.0.mode", "0"),
        ("net.0.fwd.0.host", "2201"),
        ("net.0.fwd.0.guest", "2022"),
        ("net.0.fwd.0.lan", "true"),
        ("net.0.loopback", "true"),
        ("net.0.block", "true"),
        ("net.0.connected", "false"),
        ("net.0.mac", "52:54:00:aa:bb:cc"),
        ("net.0.proxy_url", "http://127.0.0.1:8081"),
        ("net.0.proxy_ports", "2"),
        ("net.0.proxy_list", "443,8443"),
        ("net.0.proxy", "false"),
        ("share.0.tag", "work"),
        ("share.0.writable", "true"),
        ("audio", "true"),
        ("audio.in", "true"),
        ("camera", "true"),
        ("clip.in", "false"),
        ("clip.out", "false"),
        ("clip.max", "64"),
        ("sandbox", "false"),
        ("tpm", "true"),
        ("transport", "2"),
        ("identity.vendor", "Acme"),
        ("identity.product", "Box"),
        ("identity.announce", "false"),
        ("serial", "1"),
        ("boot.firmware", "/fw.fd"),
        ("boot.secure_boot", "true"),
        ("boot.kind", "1"),
        ("boot.kernel", "/k"),
        ("boot.initrd", "/i"),
        ("boot.cmdline", "console=hvc0"),
        ("lock_network", "true"),
        // Last: only valid for bridged/host-only adapters.
        ("net.0.mode", "1"),
        ("net.0.iface", "en1"),
        ("net.0.mode", "2"),
        ("net.0.network", "lab2"),
    ];

    const UI_ACTS: &[&str] = &[
        "net.0.fwd.add",
        "net.0.fwd.0.remove",
        "net.0.mac.random",
        "identity.random",
        "share.0.remove",
        "disk.0.remove",
        "usb.0.remove",
        "net.add",
        "net.0.remove",
    ];

    /// The gateway card's, on a VM that can have one (in this order).
    const GW_SETS: &[(&str, &str)] = &[
        ("gateway.on", "true"),
        ("gateway.wan", "2"),
        ("gateway.wan_iface", "wg0"),
        ("gateway.wan", "0"),
        ("gateway.lan", "1"),
        ("gateway.ipv6", "false"),
        ("gateway.fwd.0.proto", "1"),
        ("gateway.fwd.0.port", "8443"),
        ("gateway.fwd.0.to", "10.77.0.5:443"),
        ("gateway.to6.0.port", "8445"),
        ("gateway.to6.0.to", "[fd00::5]:445"),
    ];
    const GW_ACTS: &[&str] = &["gateway.fwd.add", "gateway.to6.add"];
    const GW_ACTS_AFTER: &[&str] = &["gateway.fwd.0.remove", "gateway.to6.0.remove"];

    #[test]
    fn every_gateway_key_works() {
        let mut c = VmConfig::from_toml(GW).unwrap();
        let (first, rest) = GW_SETS.split_at(1);
        set(&mut c, first[0].0, first[0].1, None).unwrap();
        for a in GW_ACTS {
            act(&mut c, a).unwrap_or_else(|e| panic!("{a}: {e}"));
        }
        for (k, v) in rest {
            set(&mut c, k, v, None).unwrap_or_else(|e| panic!("{k}={v}: {e}"));
            c.validate().unwrap_or_else(|e| panic!("{k}={v}: {e}"));
        }
        for a in GW_ACTS_AFTER {
            act(&mut c, a).unwrap_or_else(|e| panic!("{a}: {e}"));
            c.validate().unwrap_or_else(|e| panic!("{a}: {e}"));
        }
        let g = c.gateway.as_ref().unwrap();
        assert!(g.forwards.is_empty() && g.to6.is_empty() && g.lan == 2 && !g.ipv6);
    }

    #[test]
    fn every_ui_key_works() {
        let mut c = VmConfig::from_toml(FILE).unwrap();
        add_share(&mut c, Path::new("/tmp/x"));
        add_usb(&mut c, "1050:0407", Some("12345"), Some("YubiKey")).unwrap();
        for (k, v) in UI_SETS {
            set(&mut c, k, v, None).unwrap_or_else(|e| panic!("{k}={v}: {e}"));
            c.validate().unwrap_or_else(|e| panic!("{k}={v}: {e}"));
            // Garbage is refused, not taken as some default.
            let text = ["boot.firmware", "boot.kernel", "boot.initrd", "boot.cmdline", "share.0.tag", "identity.vendor", "identity.product", "net.0.iface", "net.0.network"];
            if !text.contains(k) {
                for bad in ["nonsense", "99999999999999999999", "-1"] {
                    let mut d = c.clone();
                    assert!(set(&mut d, k, bad, None).is_err() || d.validate().is_err(), "{k} took {bad}");
                }
            }
        }
        set(&mut c, "net.0.mode", "0", None).unwrap();
        for a in UI_ACTS {
            act(&mut c, a).unwrap_or_else(|e| panic!("{a}: {e}"));
            c.validate().unwrap_or_else(|e| panic!("{a}: {e}"));
        }
        assert!(set(&mut c, "memory", "18014398509481984", None).is_err(), "overflow");
        assert!(act(&mut c, "net.1.remove").is_err(), "no such adapter");
    }

    /// The literal keys in the settings UI are all in the lists above (keys
    /// built from an index are checked there by hand).
    #[test]
    fn ui_sends_known_keys() {
        let ui = include_str!("../ui/settings.slint");
        for (call, rest) in ui.split("Bus.").skip(1).filter_map(|s| s.split_once("(\"")) {
            let key = rest.split('"').next().unwrap();
            if key.ends_with('.') {
                continue; // "disk." + i + ...: in the lists with an index
            }
            match call {
                "set" => assert!(UI_SETS.iter().chain(GW_SETS).any(|(k, _)| k == &key), "Bus.set({key:?}) not tested"),
                "act" => assert!(
                    UI_ACTS.contains(&key) || GW_ACTS.contains(&key) || ["gateway.start", "gateway.stop", "gateway.refresh", "disk.add-new", "disk.add-existing", "disk.add-iso", "share.add", "usb.add", "edit-file", "netd.setup", "netd.remove", "tools"].contains(&key),
                    "Bus.act({key:?}) not tested"
                ),
                _ => {}
            }
        }
    }

    #[test]
    fn the_proxy_from_the_settings() {
        // On with none: the usual address, written as a plain string.
        let (t, c) = edit(|c| set(c, "net.0.proxy", "true", None).unwrap());
        assert!(t.contains("proxy = \"http://127.0.0.1:8080\"") && t.contains("# system disk"), "{t}");
        assert_eq!(c.nets[0].proxy, Some(NetProxy::new(DEFAULT_PROXY)));
        // All ports, then off: the table form, the address kept.
        let (t, c) = edit(|c| {
            set(c, "net.0.proxy_url", "http://10.0.0.5:8080", None).unwrap();
            set(c, "net.0.proxy_ports", "1", None).unwrap();
            set(c, "net.0.proxy", "false", None).unwrap();
        });
        let p = c.nets[0].proxy.clone().unwrap();
        assert!(!p.enabled && p.ports == ProxyPorts::All && p.url == "http://10.0.0.5:8080", "{t}");
        // A list; back to the default; an empty URL drops it.
        let mut c = VmConfig::from_toml(FILE).unwrap();
        assert!(set(&mut c, "net.0.proxy_ports", "1", None).is_err(), "no proxy yet");
        set(&mut c, "net.0.proxy_url", "http://127.0.0.1:8080", None).unwrap();
        set(&mut c, "net.0.proxy_ports", "2", None).unwrap();
        assert_eq!(c.nets[0].proxy.as_ref().unwrap().ports, ProxyPorts::List(vec![80, 443, 8443]));
        set(&mut c, "net.0.proxy_list", "8443, 443", None).unwrap();
        assert_eq!(c.nets[0].proxy.as_ref().unwrap().ports, ProxyPorts::List(vec![8443, 443]));
        set(&mut c, "net.0.proxy_ports", "2", None).unwrap();
        assert_eq!(c.nets[0].proxy.as_ref().unwrap().ports, ProxyPorts::List(vec![8443, 443]), "custom keeps its list");
        set(&mut c, "net.0.proxy_ports", "0", None).unwrap();
        assert_eq!(c.nets[0].proxy.as_ref().unwrap().ports, ProxyPorts::default());
        assert!(set(&mut c, "net.0.proxy_url", "https://x:1", None).is_err());
        set(&mut c, "net.0.proxy_url", " ", None).unwrap();
        assert_eq!(c.nets[0].proxy, None);
    }

    #[test]
    fn keeps_comments() {
        let (t, _) = edit(|c| set(c, "cpus", "4", None).unwrap());
        assert!(t.contains("# my dev box") && t.contains("# system disk"), "{t}");
        assert!(t.contains("cpus = 4  # keep it small"), "{t}");
        assert!(!t.contains("[clipboard]"), "untouched defaults stay out: {t}");
    }

    #[test]
    fn nested_lists_stay_inline() {
        let (t, c) = edit(|c| {
            act(c, "net.0.fwd.add").unwrap();
            set(c, "net.0.fwd.1.lan", "true", None).unwrap();
        });
        assert_eq!(c.nets[0].port_forwards[1].host_addr, "0.0.0.0");
        assert!(!t.contains("[[net.port_forwards]]"), "{t}");
        assert!(t.contains("# system disk"), "{t}");
    }

    #[test]
    fn adding_tables_and_modes() {
        let (t, c) = edit(|c| {
            act(c, "net.add").unwrap();
            set(c, "net.1.mode", "1", Some("en7")).unwrap();
            set(c, "gpu", "2", None).unwrap();
            add_share(c, Path::new("/Users/me/My Stuff"));
            set(c, "memory", "8", None).unwrap();
        });
        assert_eq!(c.nets[1].interface.as_deref(), Some("en7"));
        assert_eq!(c.shares[0].tag, "mystuff");
        assert_eq!(c.memory_mib, 8192);
        assert!(t.contains("# my dev box"), "{t}");
    }

    #[test]
    fn usb_devices() {
        let (t, c) = edit(|c| {
            add_usb(c, "1050:0407", Some("0012\u{1}"), Some("Yubico YubiKey OTP+FIDO+CCID \u{2122}")).unwrap();
            add_usb(c, "0403:6001", Some("A1"), None).unwrap();
            assert!(add_usb(c, "0403:6001", Some("A1"), None).is_err(), "twice");
        });
        assert_eq!(c.usb[0].serial, None, "control characters: no serial");
        assert_eq!(c.usb[0].name.as_deref(), Some("Yubico YubiKey OTP+FIDO+CCID"));
        assert!(t.contains("[[usb]]") && t.contains("# system disk"), "{t}");
        let (t, c) = edit_file(&t, |c| act(c, "usb.0.remove").unwrap());
        assert_eq!(c.usb.len(), 1);
        assert!(t.contains("0403:6001") && !t.contains("1050:0407"), "{t}");
    }

    #[test]
    fn mode_switch_drops_foreign_fields() {
        let mut c = VmConfig::from_toml(FILE).unwrap();
        set(&mut c, "net.0.mode", "2", None).unwrap();
        assert!(c.nets[0].port_forwards.is_empty());
        assert_eq!(c.nets[0].network.as_deref(), Some("lab"));
        c.validate().unwrap();
        assert!(set(&mut c, "net.5.mode", "0", None).is_err());
        assert!(set(&mut c, "cpus", "lots", None).is_err());
    }
}
