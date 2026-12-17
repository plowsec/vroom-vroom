//! Which address reaches a VM's adbd: the host side of its NAT port
//! forward to guest TCP 5555.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use vroom_config::{GuestOs, NetKind, VmConfig};

/// adbd's port in the guest.
pub const ADBD_PORT: u16 = 5555;

/// The host address forwarded to the guest's adbd, from the VM file.
pub fn adb_addr(cfg: &VmConfig) -> Result<SocketAddr, String> {
    if cfg.guest_os() != GuestOs::Android {
        return Err(format!("{} isn't an Android VM (os = \"android\")", cfg.name));
    }
    for n in cfg.nets.iter().filter(|n| n.mode == NetKind::Nat) {
        for f in n.port_forwards.iter().filter(|f| f.guest_port == ADBD_PORT && f.proto.eq_ignore_ascii_case("tcp")) {
            // A forward on all addresses: reach it on loopback.
            let ip = match f.host_addr.parse::<IpAddr>() {
                Ok(ip) if !ip.is_unspecified() => ip,
                _ => IpAddr::V4(Ipv4Addr::LOCALHOST),
            };
            return Ok(SocketAddr::new(ip, f.host_port));
        }
    }
    Err(format!("{}: no NAT port forward to guest port {ADBD_PORT} (adb) in the VM file: add port_forwards = [{{ host_port = N, guest_port = 5555 }}] to its third [[net]]", cfg.name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(toml: &str) -> VmConfig {
        VmConfig::from_toml(toml).unwrap()
    }

    #[test]
    fn finds_the_forward() {
        let base = "name = \"p\"\nos = \"android\"\nvirtio_transport = \"pci\"\n[boot]\ntype = \"kernel\"\nkernel = \"k\"\n";
        let c = cfg(&format!("{base}[[net]]\nmode = \"nat\"\n[[net]]\nmode = \"nat\"\nport_forwards = [{{ host_port = 15611, guest_port = 5555 }}]\n"));
        assert_eq!(adb_addr(&c).unwrap(), "127.0.0.1:15611".parse().unwrap());
        let c = cfg(&format!("{base}[[net]]\nmode = \"nat\"\nport_forwards = [{{ host_port = 2, guest_port = 22 }}]\n"));
        assert!(adb_addr(&c).unwrap_err().contains("no NAT port forward"));
        let c = cfg("name = \"u\"\nos = \"ubuntu\"\n[boot]\ntype = \"kernel\"\nkernel = \"k\"\n");
        assert!(adb_addr(&c).unwrap_err().contains("isn't an Android VM"));
    }
}
