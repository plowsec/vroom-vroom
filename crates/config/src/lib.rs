//! VM definition.
//!
//! One TOML file per VM. Unknown keys are errors (typos must not silently
//! disable a security setting). Everything is validated before use.
#![forbid(unsafe_code)]

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

pub mod template;

use serde::{Deserialize, Serialize};

pub const MAX_CPUS: u32 = 64;
pub const MAX_DISKS: usize = 16;
pub const MAX_NICS: usize = 8;
/// The host-only network an adapter is on when its `network` is unset
/// (vroom-netd offers it unless told otherwise).
pub const DEFAULT_HOST_ONLY: &str = "lab";
/// The internal network an adapter is on when its `network` is unset.
pub const DEFAULT_INTERNAL: &str = "internal";
/// The host, in warnings.
const HOST: &str = if cfg!(target_os = "macos") { "this Mac" } else { "this host" };
pub const MAX_USB: usize = 8;
pub const MIN_MEMORY_MIB: u64 = 64;
pub const MAX_MEMORY_MIB: u64 = 512 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("parse: {0}")]
    Parse(String),
    #[error("invalid config: {0}")]
    Invalid(String),
    #[error("{0}")]
    Io(String),
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmConfig {
    pub name: String,
    #[serde(default = "default_cpus")]
    pub cpus: u32,
    #[serde(default = "default_memory")]
    pub memory_mib: u64,
    pub boot: Boot,
    #[serde(default, rename = "disk")]
    pub disks: Vec<Disk>,
    #[serde(default, rename = "net")]
    pub nets: Vec<Net>,
    /// No network change while the VM runs (another network, cable, an
    /// adapter added or taken out): an attack VM stays on its internal
    /// network. Changes wait for the VM to be off.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub lock_network: bool,
    /// The guest routes another adapter's network out one of its own
    /// (scripts/guest/gateway): the app sets it up whenever the guest's
    /// agent comes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<Gateway>,
    #[serde(default)]
    pub display: Display,
    #[serde(default)]
    pub clipboard: Clipboard,
    #[serde(default)]
    pub serial: Serial,
    #[serde(default)]
    pub security: Security,
    /// How virtio devices attach. Auto: MMIO for direct kernel boot, PCI
    /// for UEFI (Windows drivers only speak PCI).
    #[serde(default)]
    pub virtio_transport: Transport,
    /// Let the guest run its own VMs (KVM inside the guest). ARM: needs an
    /// M3 or newer Mac on macOS 15+. Snapshots are not supported then.
    #[serde(default)]
    pub nested: bool,
    #[serde(default)]
    pub audio: Audio,
    /// The Mac's camera, as a USB webcam in the guest (Windows and Linux
    /// drivers built in). On only while the guest uses it and the VM's
    /// window is open; macOS asks for permission the first time.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub camera: bool,
    /// A camera whose picture vroom picks (a still image, the Mac's
    /// camera, or a placeholder): virtio-media, for Android's camera HAL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_camera: Option<VirtualCamera>,
    /// Host folders the guest can mount (virtio-fs).
    #[serde(default, rename = "share")]
    pub shares: Vec<Share>,
    /// A memory balloon: the guest gives the Mac back the memory it frees,
    /// and its caches when the Mac runs short.
    #[serde(default = "yes", skip_serializing_if = "is_yes")]
    pub balloon: bool,
    /// A TPM 2.0 (swtpm in its own process; state in the state dir).
    /// Windows 11 wants one; Linux uses it for measured boot.
    #[serde(default)]
    pub tpm: bool,
    /// What the guest runs. Only picks icons and sensible defaults; the
    /// VM is the same either way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<GuestOs>,
    /// Host USB devices handed to the guest (passthrough).
    #[serde(default, rename = "usb", skip_serializing_if = "Vec::is_empty")]
    pub usb: Vec<Usb>,
    /// What the guest can read about its "hardware".
    #[serde(default, skip_serializing_if = "Identity::is_default")]
    pub identity: Identity,
}

/// A host USB device the guest gets to use. The VM takes the first
/// device that matches `id` (and `serial`, if set) while it runs; a
/// device that is unplugged and plugged back in comes back to the guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Usb {
    /// "vendor:product", 4 hex digits each, as `vroom usb list` and
    /// `lsusb` print them.
    pub id: String,
    /// Only the device with this serial number (two of the same kind).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    /// A label for the app; the guest never sees it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// How a USB disk goes to the guest (other devices: always as the
    /// device). "files" and "disk" are macOS only, and the app does them.
    #[serde(default, skip_serializing_if = "UsbMode::is_device")]
    pub mode: UsbMode,
    /// "files" and "disk": the guest may read, not change.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub readonly: bool,
}

/// How a USB disk reaches the guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UsbMode {
    /// The USB device itself (passthrough). macOS 15.3 and later keep USB
    /// disks from it without Full Disk Access.
    #[default]
    Device,
    /// macOS keeps the disk mounted; its volumes are a shared folder.
    Files,
    /// Unmounted on the Mac; the guest gets the whole disk as a plain
    /// USB stick (not the device itself).
    Disk,
}

impl UsbMode {
    pub fn is_device(&self) -> bool {
        *self == UsbMode::Device
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            UsbMode::Device => "device",
            UsbMode::Files => "files",
            UsbMode::Disk => "disk",
        }
    }

    pub fn parse(s: &str) -> Option<UsbMode> {
        Some(match s {
            "device" => UsbMode::Device,
            "files" => UsbMode::Files,
            "disk" => UsbMode::Disk,
            _ => return None,
        })
    }
}

/// Tags of the shares a USB disk's files come through (`vroom-usb0`...):
/// not for `[[share]]`.
pub const USB_SHARE_PREFIX: &str = "vroom-usb";

impl Usb {
    /// (vendor, product) from `id`.
    pub fn ids(&self) -> Option<(u16, u16)> {
        usb_id(&self.id)
    }
}

/// "vendor:product" in hex, e.g. "1050:0407". Vendor 0 isn't a device.
pub fn usb_id(s: &str) -> Option<(u16, u16)> {
    let hex = |x: &str| (x.len() == 4 && x.bytes().all(|b| b.is_ascii_hexdigit())).then(|| u16::from_str_radix(x, 16).ok()).flatten();
    let (v, p) = s.split_once(':')?;
    let (v, p) = (hex(v)?, hex(p)?);
    (v != 0).then_some((v, p))
}

/// Every name and number the guest can read about the machine it runs on
/// (firmware tables, PCI IDs, disk and USB descriptors, MACs and NAT
/// addresses, the agent's port). Defaults say "vroom" or match QEMU and set
/// the "this is a VM" flags; change them to look like
/// something else, e.g. for malware analysis. The guest can still tell it
/// is virtualized from other things (virtio devices, CPU registers): see
/// docs/SECURITY.md.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Identity {
    /// SMBIOS: BIOS vendor and the system, chassis, CPU and memory maker.
    pub vendor: String,
    /// SMBIOS system product name.
    pub product: String,
    /// SMBIOS system family.
    pub family: String,
    /// SMBIOS system SKU. Default: the VM's name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sku: Option<String>,
    /// SMBIOS BIOS, system and chassis version.
    pub version: String,
    /// SMBIOS BIOS date, MM/DD/YYYY.
    pub bios_date: String,
    /// SMBIOS system and chassis serial. Default: from the VM's UUID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    /// SMBIOS chassis type (1 other, 3 desktop, 10 notebook, ...).
    pub chassis_type: u8,
    /// SMBIOS processor version: the CPU name Windows and `dmidecode` show.
    pub cpu_name: String,
    /// Set the SMBIOS "virtual machine" BIOS flag and the ACPI hypervisor
    /// vendor field.
    pub announce_vm: bool,
    /// ACPI OEM ID (up to 6 chars), table ID (8), creator ID (4).
    pub acpi_oem_id: String,
    pub acpi_table_id: String,
    pub acpi_creator_id: String,
    /// ACPI FADT hypervisor vendor (up to 8 chars), when `announce_vm`.
    pub hypervisor_id: String,
    /// Device tree model and compatible (direct kernel boot only).
    pub dt_model: String,
    /// NVMe controller model (up to 40 chars).
    pub disk_model: String,
    /// Disk serial prefix (up to 16 chars): NVMe and virtio disks append
    /// a number.
    pub disk_serial: String,
    /// NVMe firmware revision (up to 8 chars).
    pub disk_firmware: String,
    /// PCI IDs, "vendor:device" or "vendor:device:subvendor:subdevice" in
    /// hex. Without the subsystem part it is vendor:0000.
    pub pci_bridge_id: String,
    /// The hot plug root ports (PCI Express root port).
    pub pcie_port_id: String,
    pub nvme_pci_id: String,
    pub usb_pci_id: String,
    /// Sound card (HD Audio controller), when `[audio]` uses one.
    pub hda_pci_id: String,
    /// HD Audio codec: vendor:device, then its subsystem ID (same format).
    pub hda_codec_id: String,
    /// USB keyboard and tablet (and virtio input): vendor ID and
    /// manufacturer string.
    pub usb_vendor_id: u16,
    pub usb_manufacturer: String,
    /// First 1-3 bytes of generated NIC MACs ("02" or "00:1b:21"); the rest
    /// comes from the VM name. `mac` in `[[net]]` still wins.
    pub mac_prefix: String,
    /// NAT network of the first adapter: guest, gateway and DNS addresses,
    /// one private /24. Adapter N adds N to the third number. DNS may be
    /// the gateway.
    pub nat_guest: Ipv4Addr,
    pub nat_gateway: Ipv4Addr,
    pub nat_dns: Ipv4Addr,
    /// MAC of the NAT gateway (the guest's ARP table).
    pub nat_gateway_mac: String,
    /// The guest agent's virtio-console port. The agent must be told if
    /// this changes (`vroom-agent --port`).
    pub agent_port: String,
    /// OpenGL renderer name (virtio3d): the guest shows "virgl (<this>)".
    /// Default: the host's, which names its GPU and macOS version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gl_renderer: Option<String>,
}

impl Default for Identity {
    fn default() -> Self {
        Identity {
            vendor: "vroom".into(),
            product: "vroom VM".into(),
            family: "Virtual Machine".into(),
            sku: None,
            version: "1.0".into(),
            bios_date: "10/14/2026".into(),
            serial: None,
            chassis_type: 1,
            cpu_name: "CPU".into(),
            announce_vm: true,
            acpi_oem_id: "VROOM".into(),
            acpi_table_id: "VROOMVM".into(),
            acpi_creator_id: "VRM".into(),
            hypervisor_id: "VROOM".into(),
            dt_model: "linux,dummy-virt".into(),
            disk_model: "vroom NVMe".into(),
            disk_serial: "VRM".into(),
            disk_firmware: "1.0".into(),
            pci_bridge_id: "1b36:0008".into(),
            pcie_port_id: "1b36:000c".into(),
            nvme_pci_id: "1b36:0010".into(),
            usb_pci_id: "1b36:000d".into(),
            hda_pci_id: "8086:2668:1af4:1100".into(),
            hda_codec_id: "1af4:0022:1af4:0022".into(),
            usb_vendor_id: 0x1209,
            usb_manufacturer: "vroom".into(),
            mac_prefix: "02".into(),
            nat_guest: Ipv4Addr::new(10, 0, 2, 15),
            nat_gateway: Ipv4Addr::new(10, 0, 2, 2),
            nat_dns: Ipv4Addr::new(10, 0, 2, 3),
            nat_gateway_mac: "02:42:57:4b:00:01".into(),
            agent_port: "org.vroom.agent.0".into(),
            gl_renderer: None,
        }
    }
}

impl Identity {
    pub fn is_default(&self) -> bool {
        *self == Identity::default()
    }

    fn validate(&self) -> Result<()> {
        let text = |what: &str, v: &str, max: usize, empty_ok: bool| -> Result<()> {
            if (!empty_ok && v.is_empty()) || v.len() > max || !v.bytes().all(|b| (0x20..0x7f).contains(&b)) {
                return Err(Error::Invalid(format!("identity.{what}: {} printable ASCII chars", if empty_ok { format!("up to {max}") } else { format!("1-{max}") })));
            }
            Ok(())
        };
        text("vendor", &self.vendor, 64, false)?;
        text("product", &self.product, 64, false)?;
        text("family", &self.family, 64, false)?;
        text("version", &self.version, 64, false)?;
        text("bios_date", &self.bios_date, 10, false)?;
        if let Some(s) = &self.serial {
            text("serial", s, 64, false)?;
        }
        text("acpi_oem_id", &self.acpi_oem_id, 6, false)?;
        text("acpi_table_id", &self.acpi_table_id, 8, false)?;
        text("acpi_creator_id", &self.acpi_creator_id, 4, false)?;
        text("hypervisor_id", &self.hypervisor_id, 8, true)?;
        text("disk_model", &self.disk_model, 40, false)?;
        text("disk_serial", &self.disk_serial, 16, false)?;
        text("usb_manufacturer", &self.usb_manufacturer, 64, false)?;
        if let Some(s) = &self.sku {
            text("sku", s, 64, false)?;
        }
        text("cpu_name", &self.cpu_name, 64, false)?;
        text("dt_model", &self.dt_model, 64, false)?;
        text("disk_firmware", &self.disk_firmware, 8, false)?;
        if let Some(s) = &self.gl_renderer {
            // 63 + NUL fill virgl's 64-byte field.
            text("gl_renderer", s, 63, false)?;
        }
        if !(1..=0x24).contains(&self.chassis_type) {
            return Err(Error::Invalid("identity.chassis_type: 1-36 (SMBIOS chassis type)".into()));
        }
        for (what, v) in [
            ("pci_bridge_id", &self.pci_bridge_id),
            ("pcie_port_id", &self.pcie_port_id),
            ("nvme_pci_id", &self.nvme_pci_id),
            ("usb_pci_id", &self.usb_pci_id),
            ("hda_pci_id", &self.hda_pci_id),
            ("hda_codec_id", &self.hda_codec_id),
        ] {
            // Vendor 0xffff reads as "no device here".
            if !pci_ids(v).is_some_and(|[vendor, ..]| vendor != 0 && vendor != 0xffff) {
                return Err(Error::Invalid(format!(
                    "identity.{what}: \"vendor:device\" or \"vendor:device:subvendor:subdevice\", 4 hex digits each"
                )));
            }
        }
        if mac_prefix(&self.mac_prefix).is_none() {
            return Err(Error::Invalid("identity.mac_prefix: 1-3 bytes like \"02\" or \"00:1b:21\", not multicast".into()));
        }
        if !parse_mac(&self.nat_gateway_mac).is_ok_and(|m| m[0] & 1 == 0 && m != [0; 6]) {
            return Err(Error::Invalid("identity.nat_gateway_mac: a unicast MAC like \"02:42:57:4b:00:01\"".into()));
        }
        let (g, gw, dns) = (self.nat_guest.octets(), self.nat_gateway.octets(), self.nat_dns.octets());
        let host_ok = |o: [u8; 4]| o[3] != 0 && o[3] != 255;
        if !self.nat_gateway.is_private()
            || g[..3] != gw[..3]
            || dns[..3] != gw[..3]
            || ![g, gw, dns].into_iter().all(host_ok)
            || g == gw
            || g == dns
        {
            return Err(Error::Invalid(
                "identity.nat_guest/nat_gateway/nat_dns: one private /24 (10/8, 172.16/12, 192.168/16), host parts 1-254, guest apart from the others".into(),
            ));
        }
        if !valid_name(&self.agent_port) {
            return Err(Error::Invalid("identity.agent_port: 1-64 chars of [A-Za-z0-9._-]".into()));
        }
        Ok(())
    }

    /// The SMBIOS SKU: `sku`, or the VM's name.
    pub fn sku_or<'a>(&'a self, vm_name: &'a str) -> &'a str {
        self.sku.as_deref().unwrap_or(vm_name)
    }

    /// A NIC MAC: `mac_prefix`, then bytes from `fill`.
    pub fn mac(&self, fill: [u8; 6]) -> [u8; 6] {
        let prefix = mac_prefix(&self.mac_prefix).unwrap_or_else(|| vec![0x02]);
        let mut m = [0u8; 6];
        m[..prefix.len()].copy_from_slice(&prefix);
        m[prefix.len()..].copy_from_slice(&fill[..6 - prefix.len()]);
        m
    }

    /// The MAC adapter `nic` of VM `name` gets when the file sets none:
    /// the same at every boot (the guest keeps its DHCP identity) without
    /// storing anything. Starts with `mac_prefix`.
    pub fn nic_mac(&self, name: &str, nic: usize) -> [u8; 6] {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in name.bytes().chain([0, nic as u8]) {
            h ^= b as u64;
            h = h.wrapping_mul(0x100_0000_01b3);
        }
        let b = h.to_le_bytes();
        self.mac([b[0], b[1], b[2], b[3], b[4], b[5]])
    }

    /// NAT addresses of adapter `nic`: (guest, gateway, DNS).
    pub fn nat_addrs(&self, nic: usize) -> (Ipv4Addr, Ipv4Addr, Ipv4Addr) {
        let shift = |a: Ipv4Addr| {
            let mut o = a.octets();
            o[2] = o[2].wrapping_add(nic as u8);
            Ipv4Addr::from(o)
        };
        (shift(self.nat_guest), shift(self.nat_gateway), shift(self.nat_dns))
    }

    /// New random serials (system and disks), so two VMs never match.
    pub fn randomize_serials(&mut self, random: [u8; 8]) {
        let hex: String = random.iter().map(|b| format!("{b:02X}")).collect();
        self.serial = Some(hex[..12].to_string());
        self.disk_serial = hex[12..].to_string();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuestOs {
    Windows,
    Ubuntu,
    Debian,
    Fedora,
    Alpine,
    Linux,
    Other,
    /// Android (Cuttlefish images): direct kernel boot on PCI, hvc
    /// consoles, a touchscreen. Never guessed for a VM: set it.
    Android,
}

impl GuestOs {
    /// What a new VM can be (Android VMs come from their own tooling).
    pub const ALL: [GuestOs; 7] =
        [GuestOs::Ubuntu, GuestOs::Windows, GuestOs::Debian, GuestOs::Fedora, GuestOs::Alpine, GuestOs::Linux, GuestOs::Other];
    /// Every one, `ALL` first: what a VM's settings can say.
    pub const EVERY: [GuestOs; 8] = [
        GuestOs::Ubuntu,
        GuestOs::Windows,
        GuestOs::Debian,
        GuestOs::Fedora,
        GuestOs::Alpine,
        GuestOs::Linux,
        GuestOs::Other,
        GuestOs::Android,
    ];

    pub fn label(self) -> &'static str {
        match self {
            GuestOs::Windows => "Windows",
            GuestOs::Ubuntu => "Ubuntu",
            GuestOs::Debian => "Debian",
            GuestOs::Fedora => "Fedora",
            GuestOs::Alpine => "Alpine",
            GuestOs::Linux => "Linux",
            GuestOs::Other => "Other",
            GuestOs::Android => "Android",
        }
    }

    /// A Linux distribution (Android's userland isn't one).
    pub fn is_linux(self) -> bool {
        !matches!(self, GuestOs::Windows | GuestOs::Other | GuestOs::Android)
    }

    /// Best guess from a file name ("ubuntu-24.04-arm64.iso", "Win11_ARM64.iso").
    pub fn guess(name: &str) -> Option<GuestOs> {
        let n = name.to_ascii_lowercase();
        let has = |k: &str| n.contains(k);
        let windows = has("windows") || n.starts_with("win") || ["win1", "-win", "_win", " win"].iter().any(|k| has(k));
        Some(if windows {
            GuestOs::Windows
        } else if ["android", "cuttlefish", "aosp"].iter().any(|k| has(k)) {
            GuestOs::Android
        } else if ["ubuntu", "noble", "jammy", "focal", "oracular", "plucky", "questing"].iter().any(|k| has(k)) {
            GuestOs::Ubuntu
        } else if has("debian") {
            GuestOs::Debian
        } else if has("fedora") {
            GuestOs::Fedora
        } else if has("alpine") {
            GuestOs::Alpine
        } else if has("linux") || has("arch") || has("mint") || has("kali") || has("suse") || has("rocky") || has("alma") {
            GuestOs::Linux
        } else {
            return None;
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Transport {
    #[default]
    Auto,
    Mmio,
    Pci,
}

impl VmConfig {
    /// The sound card to build, if any (`auto` resolved).
    pub fn sound_device(&self) -> Option<SoundDevice> {
        if !self.audio.output && !self.audio.input {
            return None;
        }
        Some(match self.audio.device {
            SoundDevice::Auto if self.guest_os() == GuestOs::Windows => SoundDevice::Hda,
            SoundDevice::Auto => SoundDevice::Virtio,
            d => d,
        })
    }

    /// Resolved transport.
    pub fn use_pci(&self) -> bool {
        match self.virtio_transport {
            Transport::Pci => true,
            Transport::Mmio => false,
            Transport::Auto => matches!(self.boot, Boot::Uefi { .. }),
        }
    }
}

fn default_cpus() -> u32 {
    2
}
fn default_memory() -> u64 {
    2048
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Boot {
    /// Direct kernel boot (fast, no firmware).
    Kernel {
        kernel: PathBuf,
        #[serde(default)]
        initrd: Option<PathBuf>,
        #[serde(default)]
        cmdline: String,
        /// A text file appended to the initrd as a Linux bootconfig
        /// (`/proc/bootconfig`): what Android's bootloader adds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bootconfig: Option<PathBuf>,
    },
    /// UEFI firmware (needed for Windows and installer ISOs).
    Uefi {
        #[serde(default)]
        firmware: Option<PathBuf>,
        /// Per-VM NVRAM; created on first boot.
        vars: PathBuf,
        /// UEFI Secure Boot, Microsoft's keys enrolled (Debian's EDK2,
        /// bundled). Turned on for a VM whose NVRAM has no keys, that NVRAM
        /// starts over (the old one is kept as `<vars>.bak`).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        secure_boot: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiskFormat {
    #[default]
    Auto,
    Raw,
    Qcow2,
}

/// `[virtual_camera]`: what the guest's virtio-media camera is. The
/// picture is chosen while the VM runs (`vroom android camera`, the
/// window); the Mac's camera only if `mac`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirtualCamera {
    /// Which way it looks: apps scanning codes open the back camera.
    #[serde(default)]
    pub facing: Facing,
    /// The Mac's camera may be its picture (as `camera`: only while the
    /// window is open; macOS asks the first time).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mac: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Facing {
    #[default]
    Back,
    Front,
}

/// Sound. The microphone is a separate opt-in (`input`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Audio {
    /// Guest playback through the host's speakers.
    #[serde(default)]
    pub output: bool,
    /// The host microphone, for the guest to record from. Flows only while
    /// the VM's window is open, the VM runs and the guest records.
    #[serde(default)]
    pub input: bool,
    /// Which sound card the guest gets.
    #[serde(default)]
    pub device: SoundDevice,
}

/// The emulated sound card.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SoundDevice {
    /// HD Audio for Windows guests, virtio-snd for the others.
    #[default]
    Auto,
    /// Intel HD Audio: Windows and Linux have a driver built in.
    Hda,
    /// virtio-snd: Linux (`virtio_snd`); Windows has no driver.
    Virtio,
}

/// A host folder shared with the guest. Linux: `mount -t virtiofs <tag> /mnt`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Share {
    pub path: PathBuf,
    /// Name the guest mounts it by.
    pub tag: String,
    /// The guest can't change anything (default). Set false to allow it.
    #[serde(default = "yes")]
    pub readonly: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Disk {
    pub path: PathBuf,
    #[serde(default)]
    pub readonly: bool,
    #[serde(default)]
    pub format: DiskFormat,
    /// Present as a CD-ROM style read-only device (installer ISOs).
    #[serde(default)]
    pub cdrom: bool,
    /// virtio-blk (fast, needs a driver) or NVMe (every OS has a driver,
    /// including Windows setup).
    #[serde(default)]
    pub bus: DiskBus,
    /// What a guest flush costs: "full" (power-loss safe, slow on macOS),
    /// "fsync" (default, survives a host crash) or "none" (scratch disks).
    #[serde(default)]
    pub sync: DiskSync,
    /// A writable qcow2 image's own backing file (`vroom disk create
    /// --backing`). vroom writes the image, so it believes the name in
    /// its header only when it is this file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backing: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiskSync {
    Full,
    #[default]
    Fsync,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiskBus {
    #[default]
    Virtio,
    Nvme,
}

/// Typed network mode, derived from a validated [`Net`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetMode {
    /// Userspace NAT. Guest reaches the outside; nothing reaches the guest
    /// except explicit port forwards.
    Nat { port_forwards: Vec<PortForward> },
    /// Guest appears on the host's physical LAN.
    Bridged { interface: String },
    /// Private network shared by VMs and the host only. No outside access.
    HostOnly { network: String },
    /// Network of VMs alone: not the host, no DHCP. A VM on it with
    /// another adapter can be its gateway.
    Internal { network: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetKind {
    Nat,
    Bridged,
    HostOnly,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortForward {
    #[serde(default = "default_proto", skip_serializing_if = "is_default_proto")]
    pub proto: String,
    /// Binds to 127.0.0.1 unless set; exposing to the LAN is explicit.
    #[serde(default = "default_bind", skip_serializing_if = "is_default_bind")]
    pub host_addr: String,
    pub host_port: u16,
    pub guest_port: u16,
}

fn default_proto() -> String {
    "tcp".into()
}
fn default_bind() -> String {
    "127.0.0.1".into()
}
fn is_default_proto(p: &str) -> bool {
    p == "tcp"
}
fn is_default_bind(a: &str) -> bool {
    a == "127.0.0.1"
}

/// One network adapter, as written in TOML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Net {
    pub mode: NetKind,
    /// Bridged: host interface (e.g. "en0").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Host-only, internal: network name shared between VMs. Unset:
    /// [`DEFAULT_HOST_ONLY`], [`DEFAULT_INTERNAL`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// NAT: forwarded ports.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub port_forwards: Vec<PortForward>,
    /// NAT: let the guest reach host loopback services via the gateway IP.
    /// Off by default: localhost services often have no auth.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_host_loopback: bool,
    /// NAT: only these ports of host loopback, through the gateway IP (a
    /// model server, say); `allow_host_loopback` opens them all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_ports: Vec<u16>,
    /// NAT: block private (LAN) destinations; internet only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub block_private: bool,
    /// NAT: "10.99.0.0/24". What the guest sends there comes back to it
    /// through its NIC, from there: the guest's own services, reached as
    /// from a remote peer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirror: Option<String>,
    /// "02:12:34:56:78:9a". Generated if absent (`identity.mac_prefix`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    /// The cable is plugged in. False: the guest sees no link and no
    /// frames go either way (VMware's "Connected" box).
    #[serde(default = "yes", skip_serializing_if = "is_yes")]
    pub connected: bool,
    /// NAT: the guest's TCP to these ports goes through this HTTP proxy
    /// (Burp, mitmproxy), whatever the guest's own proxy settings say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<NetProxy>,
}

/// `proxy = "http://127.0.0.1:8080"`, or the table form for the rest:
/// `proxy = { url = "http://127.0.0.1:8080", ports = "all", quic = "allow", enabled = false }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetProxy {
    pub url: String,
    pub ports: ProxyPorts,
    pub quic: ProxyQuic,
    /// False: off, but the address stays (and the sandbox allows it, so
    /// it can be turned on while the VM runs).
    pub enabled: bool,
}

/// Which guest TCP destination ports go through the proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyPorts {
    All,
    List(Vec<u16>),
}

impl Default for ProxyPorts {
    fn default() -> Self {
        ProxyPorts::List(vec![80, 443])
    }
}

impl ProxyPorts {
    pub fn contains(&self, port: u16) -> bool {
        match self {
            ProxyPorts::All => true,
            ProxyPorts::List(l) => l.contains(&port),
        }
    }

    /// "80,443", "all": as `vroom proxy --ports` takes it.
    pub fn parse(s: &str) -> Result<ProxyPorts> {
        let s = s.trim();
        if s.eq_ignore_ascii_case("all") {
            return Ok(ProxyPorts::All);
        }
        let bad = || Error::Invalid(format!("proxy ports {s:?}: \"all\" or a list like \"80,443\""));
        let l = s.split(',').map(|p| p.trim().parse::<u16>().map_err(|_| bad())).collect::<Result<Vec<_>>>()?;
        let p = ProxyPorts::List(l);
        p.check()?;
        Ok(p)
    }

    fn check(&self) -> Result<()> {
        match self {
            ProxyPorts::List(l) if l.is_empty() || l.len() > PROXY_PORTS_MAX || l.contains(&0) => {
                Err(Error::Invalid(format!("net.proxy ports: 1 to {PROXY_PORTS_MAX} ports, none of them 0, or \"all\"")))
            }
            _ => Ok(()),
        }
    }
}

impl std::fmt::Display for ProxyPorts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProxyPorts::All => f.write_str("all"),
            ProxyPorts::List(l) => f.write_str(&l.iter().map(u16::to_string).collect::<Vec<_>>().join(",")),
        }
    }
}

/// QUIC (UDP to a proxied port) while the proxy is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyQuic {
    /// Refused (ICMP port unreachable): clients fall back to TCP, which
    /// goes through the proxy.
    #[default]
    Block,
    /// Goes out as before, around the proxy.
    Allow,
}

/// Most ports `proxy.ports` may list.
pub const PROXY_PORTS_MAX: usize = 64;

/// A proxy URL's host and port: `http://HOST:PORT`, HOST a name, an IPv4
/// address or `[IPv6]`. No login, no path.
pub fn proxy_addr(url: &str) -> Result<(String, u16)> {
    let bad = |why: &str| Error::Invalid(format!("net.proxy {url:?}: {why} (http://HOST:PORT, e.g. http://127.0.0.1:8080)"));
    let rest = url
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("http://"))
        .map(|_| &url[7..])
        .ok_or_else(|| bad("an http:// URL"))?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.contains('@') {
        return Err(bad("proxy logins aren't supported: turn the proxy's authentication off"));
    }
    if rest.contains(['/', '?', '#']) {
        return Err(bad("no path"));
    }
    let (host, port) = rest.rsplit_once(':').ok_or_else(|| bad("the port is missing"))?;
    let port: u16 = port.parse().ok().filter(|p| *p != 0).ok_or_else(|| bad("bad port"))?;
    let host = if let Some(h) = host.strip_prefix('[') {
        let h = h.strip_suffix(']').ok_or_else(|| bad("bad address"))?;
        h.parse::<std::net::Ipv6Addr>().map_err(|_| bad("bad IPv6 address"))?;
        h
    } else {
        host
    };
    let name_ok = !host.is_empty()
        && host.len() <= 253
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b':')
        && !host.starts_with(['.', '-']);
    if !name_ok {
        return Err(bad("bad host"));
    }
    Ok((host.to_string(), port))
}

impl NetProxy {
    pub fn new(url: &str) -> NetProxy {
        NetProxy { url: url.to_string(), ports: ProxyPorts::default(), quic: ProxyQuic::default(), enabled: true }
    }

    pub fn check(&self) -> Result<()> {
        proxy_addr(&self.url)?;
        self.ports.check()
    }

    /// Only the URL set: written as a plain string.
    fn plain(&self) -> bool {
        self.ports == ProxyPorts::default() && self.quic == ProxyQuic::default() && self.enabled
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxyTable {
    url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ports: Option<PortsRepr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    quic: Option<ProxyQuic>,
    #[serde(default = "yes", skip_serializing_if = "is_yes")]
    enabled: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum PortsRepr {
    List(Vec<u16>),
    Word(String),
}

impl Serialize for NetProxy {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        if self.plain() {
            return s.serialize_str(&self.url);
        }
        let ports = match &self.ports {
            p if *p == ProxyPorts::default() => None,
            ProxyPorts::All => Some(PortsRepr::Word("all".into())),
            ProxyPorts::List(l) => Some(PortsRepr::List(l.clone())),
        };
        let quic = (self.quic != ProxyQuic::default()).then_some(self.quic);
        ProxyTable { url: self.url.clone(), ports, quic, enabled: self.enabled }.serialize(s)
    }
}

impl<'de> Deserialize<'de> for NetProxy {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = NetProxy;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a proxy URL, or { url, ports, quic, enabled }")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<NetProxy, E> {
                Ok(NetProxy::new(v))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, m: A) -> std::result::Result<NetProxy, A::Error> {
                use serde::de::Error as _;
                let t = ProxyTable::deserialize(serde::de::value::MapAccessDeserializer::new(m))?;
                let ports = match t.ports {
                    None => ProxyPorts::default(),
                    Some(PortsRepr::List(l)) => ProxyPorts::List(l),
                    Some(PortsRepr::Word(w)) if w == "all" => ProxyPorts::All,
                    Some(PortsRepr::Word(w)) => return Err(A::Error::custom(format!("proxy ports {w:?}: a list of ports or \"all\""))),
                };
                Ok(NetProxy { url: t.url, ports, quic: t.quic.unwrap_or_default(), enabled: t.enabled })
            }
        }
        d.deserialize_any(V)
    }
}

/// `[gateway]`: this guest routes adapter `lan`'s network out `wan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gateway {
    pub wan: GatewayWan,
    /// Adapter number (1 = the first `[[net]]`).
    pub lan: u32,
    /// Linux: IPv6 on LAN too (NAT66). Windows (ICS): IPv4 only.
    #[serde(default = "yes", skip_serializing_if = "is_yes")]
    pub ipv6: bool,
    /// WAN ports that lead to a LAN guest.
    #[serde(default, rename = "forward", skip_serializing_if = "Vec::is_empty")]
    pub forwards: Vec<GatewayForward>,
    /// Windows: LAN guests reach an IPv6 target at the gateway's
    /// `192.168.137.1:port` (TCP).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub to6: Vec<GatewayTo6>,
}

/// The way out: an adapter number, or an interface the guest makes
/// itself (a VPN's `tun0`; Windows: its adapter name).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum GatewayWan {
    Adapter(u32),
    Interface(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayForward {
    #[serde(default = "default_proto")]
    pub proto: String,
    pub port: u16,
    /// `10.77.0.120`, `10.77.0.120:8443`, `fd77::120`, `[fd77::120]:8443`.
    pub to: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayTo6 {
    pub port: u16,
    /// `2001:db8::10` or `[2001:db8::10]:445`.
    pub to: String,
}

/// A forward's target: an address of that family and maybe a port.
pub fn gateway_target_ok(to: &str) -> bool {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    let port_ok = |p: &str| p.parse::<u16>().is_ok_and(|p| p > 0);
    to.parse::<Ipv4Addr>().is_ok()
        || to.parse::<Ipv6Addr>().is_ok()
        || to.parse::<SocketAddr>().is_ok_and(|a| a.port() > 0)
        || to.rsplit_once(':').is_some_and(|(a, p)| a.parse::<Ipv4Addr>().is_ok() && port_ok(p))
}

/// An IPv6 target (`to6`), with or without a port.
pub fn gateway_target6_ok(to: &str) -> bool {
    to.parse::<std::net::Ipv6Addr>().is_ok() || to.parse::<std::net::SocketAddrV6>().is_ok_and(|a| a.port() > 0)
}

/// A guest interface or Windows adapter name: no quotes, no controls.
fn gateway_iface_ok(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 64 && s.chars().all(|c| !c.is_control() && !"'\"`$\\;&|<>".contains(c))
}

impl Gateway {
    fn validate(&self, nets: &[Net], windows: bool) -> Result<()> {
        let bad = |m: String| Err(Error::Invalid(format!("gateway.{m}")));
        let adapter = |n: u32| n >= 1 && (n as usize) <= nets.len();
        if !adapter(self.lan) {
            return bad(format!("lan: adapter 1 to {}", nets.len()));
        }
        match &self.wan {
            GatewayWan::Adapter(n) if !adapter(*n) => return bad(format!("wan: adapter 1 to {}, or an interface name", nets.len())),
            GatewayWan::Adapter(n) if *n == self.lan => return bad("wan and lan are the same adapter".into()),
            GatewayWan::Interface(i) if !gateway_iface_ok(i) => return bad(format!("wan {i:?}: an interface name")),
            _ => {}
        }
        if self.forwards.len() > 64 || self.to6.len() > 64 {
            return bad("at most 64 forwards".into());
        }
        for (i, f) in self.forwards.iter().enumerate() {
            if f.proto != "tcp" && f.proto != "udp" {
                return bad(format!("forward proto {:?}: tcp or udp", f.proto));
            }
            if f.port == 0 || !gateway_target_ok(&f.to) {
                return bad(format!("forward {} -> {:?}: a port, and an address (and port)", f.port, f.to));
            }
            if windows && f.to.parse::<std::net::Ipv4Addr>().is_err() && f.to.rsplit_once(':').is_none_or(|(a, _)| a.parse::<std::net::Ipv4Addr>().is_err()) {
                return bad(format!("forward {} -> {:?}: Windows (ICS) forwards to IPv4 only; IPv6 targets: to6", f.port, f.to));
            }
            if self.forwards[..i].iter().any(|o| o.proto == f.proto && o.port == f.port) {
                return bad(format!("forward {} {} twice", f.proto, f.port));
            }
        }
        for (i, t) in self.to6.iter().enumerate() {
            if t.port == 0 || !gateway_target6_ok(&t.to) {
                return bad(format!("to6 {} -> {:?}: a port, and an IPv6 address (and port)", t.port, t.to));
            }
            if self.to6[..i].iter().any(|o| o.port == t.port) {
                return bad(format!("to6 {} twice", t.port));
            }
        }
        Ok(())
    }
}

/// `target` relative to the directory `from` (`..` as needed), when both
/// are inside `root` (a VM's folder): a record there that names the file
/// so keeps working when the folder moves. None otherwise.
pub fn relative_within(target: &Path, from: &Path, root: &Path) -> Option<PathBuf> {
    let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let (target, from, root) = (real(target), real(from), real(root));
    if !target.starts_with(&root) || !from.starts_with(&root) {
        return None;
    }
    let common = from.ancestors().find(|a| target.starts_with(a))?;
    let mut rel = PathBuf::new();
    for _ in from.strip_prefix(common).ok()?.components() {
        rel.push("..");
    }
    Some(rel.join(target.strip_prefix(common).ok()?))
}

fn is_yes(b: &bool) -> bool {
    *b
}

impl Net {
    /// The adapter's MAC: the file's, or the one generated for adapter
    /// `nic` of VM `name` (see [`Identity::nic_mac`]).
    pub fn mac_of(&self, ident: &Identity, name: &str, nic: usize) -> Result<[u8; 6]> {
        match &self.mac {
            Some(m) => parse_mac(m),
            None => Ok(ident.nic_mac(name, nic)),
        }
    }

    /// The proxy's port when one is set, on or off: the VMM's sandbox lets
    /// it reach that port on host loopback (a proxy there, or on one of
    /// the host's own addresses, is reachable then).
    pub fn proxy_port(&self) -> Option<u16> {
        let p = self.proxy.as_ref().filter(|_| self.mode == NetKind::Nat)?;
        proxy_addr(&p.url).ok().map(|(_, port)| port)
    }

    /// `mirror` as network and prefix length.
    pub fn mirror_net(&self) -> Result<Option<(std::net::Ipv4Addr, u8)>> {
        let Some(m) = &self.mirror else { return Ok(None) };
        let bad = || Error::Invalid(format!("net.mirror {m:?}: an IPv4 network, \"10.99.0.0/24\""));
        let (net, len) = m.split_once('/').ok_or_else(bad)?;
        let net: std::net::Ipv4Addr = net.parse().map_err(|_| bad())?;
        let len: u8 = len.parse().ok().filter(|l| (8..=32).contains(l)).ok_or_else(bad)?;
        Ok(Some((net, len)))
    }

    /// Typed view. Fails if fields don't match the mode.
    pub fn mode(&self) -> Result<NetMode> {
        let bad = |m: &str| Err(Error::Invalid(format!("net ({:?}): {m}", self.mode)));
        match self.mode {
            NetKind::Nat => {
                if self.interface.is_some() || self.network.is_some() {
                    return bad("nat takes no interface/network");
                }
                if self.port_forwards.iter().any(|p| p.proto != "tcp") {
                    return bad("only tcp port forwards are supported for now");
                }
                if self.host_ports.contains(&0) || self.host_ports.len() > HOST_PORTS_MAX {
                    return bad(&format!("host_ports: 1 to {HOST_PORTS_MAX} ports, none of them 0"));
                }
                self.mirror_net()?;
                if let Some(p) = &self.proxy {
                    p.check()?;
                }
                Ok(NetMode::Nat { port_forwards: self.port_forwards.clone() })
            }
            NetKind::Bridged | NetKind::HostOnly | NetKind::Internal
                if self.allow_host_loopback || self.block_private || !self.host_ports.is_empty() || self.mirror.is_some() || self.proxy.is_some() =>
            {
                bad("allow_host_loopback / host_ports / block_private / mirror / proxy only apply to nat")
            }
            NetKind::Bridged => {
                if self.network.is_some() || !self.port_forwards.is_empty() {
                    return bad("bridged takes only interface");
                }
                match &self.interface {
                    Some(i) => Ok(NetMode::Bridged { interface: i.clone() }),
                    None => bad("bridged needs interface"),
                }
            }
            NetKind::HostOnly => {
                if self.interface.is_some() || !self.port_forwards.is_empty() {
                    return bad("host-only takes only network");
                }
                Ok(NetMode::HostOnly { network: self.network.clone().unwrap_or_else(|| DEFAULT_HOST_ONLY.into()) })
            }
            NetKind::Internal => {
                if self.interface.is_some() || !self.port_forwards.is_empty() {
                    return bad("internal takes only network");
                }
                Ok(NetMode::Internal { network: self.network.clone().unwrap_or_else(|| DEFAULT_INTERNAL.into()) })
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Gpu {
    /// No GPU; serial console only.
    #[default]
    None,
    /// virtio-gpu 2D scanout.
    Virtio2d,
    /// virtio-gpu with 3D (Vulkan via Venus, GL via virgl), host-rendered.
    Virtio3d,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Display {
    #[serde(default)]
    pub gpu: Gpu,
    #[serde(default = "default_w")]
    pub width: u32,
    #[serde(default = "default_h")]
    pub height: u32,
    /// Full resolution on HiDPI (Retina) screens: the window gives the
    /// guest its size in physical pixels and has the guest agent scale
    /// the guest's UI to match. Without an agent that can, or off: the
    /// guest gets logical pixels and the window scales the picture up.
    #[serde(default = "yes")]
    pub hidpi: bool,
    /// With `virtio3d`: OpenGL (virgl) next to Vulkan.
    /// Off keeps Venus only: less host code parsing guest commands.
    #[serde(default = "yes")]
    pub opengl: bool,
    /// What runs the guest's OpenGL on the host (see [`OpenglHost`]).
    #[serde(default)]
    pub opengl_host: OpenglHost,
    /// Hardware video decoding: a V4L2 decoder in the guest (H.264, HEVC)
    /// backed by the Mac's VideoToolbox, in a helper process. Linux guests
    /// with the virtio-media driver. Off by default for now.
    #[serde(default)]
    pub video_decode: bool,
    /// Hardware video encoding: a V4L2 encoder in the guest (H.264, HEVC)
    /// backed by VideoToolbox, in a helper process of its own. For video
    /// calls and recording. Off by default for now.
    #[serde(default)]
    pub video_encode: bool,
    /// Guest monitors, 1 to [`MAX_MONITORS`]: the app shows each in a
    /// window of its own. Linux guests get one GPU with that many
    /// outputs; Windows guests one GPU per monitor (its drivers drive one
    /// output each). UEFI's firmware screen stays on the first.
    #[serde(default = "one")]
    pub monitors: u32,
}

/// Most guest monitors a VM can have.
pub const MAX_MONITORS: u32 = 4;

fn one() -> u32 {
    1
}

/// What runs guest OpenGL on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OpenglHost {
    /// macOS's own OpenGL 4.1: the guest gets OpenGL 4.1 (GL 3.3 apps
    /// run), with fewer checks between the guest and Apple's driver.
    #[default]
    Apple,
    /// ANGLE on Metal: OpenGL ES 3.0, so the guest gets OpenGL 2.1. ANGLE
    /// checks every call before the driver sees it.
    Angle,
}

fn default_w() -> u32 {
    1280
}
fn default_h() -> u32 {
    800
}

impl Default for Display {
    fn default() -> Self {
        Display { gpu: Gpu::None, width: default_w(), height: default_h(), hidpi: true, opengl: true, opengl_host: OpenglHost::Apple, video_decode: false, video_encode: false, monitors: 1 }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Clipboard {
    #[serde(default = "yes")]
    pub host_to_guest: bool,
    #[serde(default = "yes")]
    pub guest_to_host: bool,
    /// Per-transfer cap. Text only; no files, no rich formats.
    #[serde(default = "default_clip_max")]
    pub max_bytes: u32,
}

fn yes() -> bool {
    true
}
fn default_clip_max() -> u32 {
    1 << 20
}

impl Default for Clipboard {
    fn default() -> Self {
        Clipboard { host_to_guest: true, guest_to_host: true, max_bytes: default_clip_max() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Serial {
    #[default]
    Stdio,
    File {
        path: PathBuf,
    },
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Security {
    /// Lock the VMM process down (seatbelt / seccomp+landlock) after setup.
    #[serde(default = "yes")]
    pub sandbox: bool,
}

impl Default for Security {
    fn default() -> Self {
        Security { sandbox: true }
    }
}

impl VmConfig {
    /// The guest OS, said or guessed (old files don't say).
    pub fn guest_os(&self) -> GuestOs {
        if let Some(o) = self.os {
            return o;
        }
        // Android changes the board: only when the file says so.
        let guess = |n: &str| GuestOs::guess(n).filter(|o| *o != GuestOs::Android);
        if let Some(o) = guess(&self.name) {
            return o;
        }
        // Installer and image names usually say ("noble.img", "Win11.iso").
        for d in &self.disks {
            let file = d.path.file_name();
            let dir = d.path.parent().and_then(Path::file_name);
            if let Some(o) = [file, dir].into_iter().flatten().find_map(|n| guess(&n.to_string_lossy())) {
                return o;
            }
        }
        if matches!(self.boot, Boot::Kernel { .. }) {
            return GuestOs::Linux;
        }
        // Windows setups here use NVMe + TPM; Linux ones virtio.
        if self.tpm && self.disks.iter().any(|d| d.bus == DiskBus::Nvme) {
            GuestOs::Windows
        } else {
            GuestOs::Linux
        }
    }

    /// Read and check a VM file, then make its relative paths absolute
    /// against the file's directory, so nothing derived from them (qcow2
    /// backing names in snapshot overlays) depends on the current dir.
    pub fn load(p: &Path) -> Result<Self> {
        let mut c = Self::load_raw(p)?;
        c.rebase_paths(&config_dir(p)?);
        Ok(c)
    }

    /// Read and check a VM file, paths as written (for editing it).
    pub fn load_raw(p: &Path) -> Result<Self> {
        let s = std::fs::read_to_string(p).map_err(|e| Error::Io(format!("{}: {e}", p.display())))?;
        Self::from_toml(&s)
    }

    /// `<config dir>/<name>.state`: snapshots, suspend image, NVRAM, overlays.
    pub fn default_state_dir(&self, config: &Path) -> PathBuf {
        let dir = config.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        dir.join(format!("{}.state", self.name))
    }

    pub fn from_toml(s: &str) -> Result<Self> {
        let c: VmConfig = toml::from_str(s).map_err(|e| Error::Parse(e.to_string()))?;
        c.validate()?;
        Ok(c)
    }

    /// Make relative paths absolute against `base` (the config's directory).
    pub fn rebase_paths(&mut self, base: &std::path::Path) {
        self.each_path(|p| {
            if p.is_relative() {
                *p = base.join(&*p);
            }
        });
    }

    /// The inverse, for a copy saved inside the VM's folder `root` (a
    /// snapshot in `base`): paths inside `root` relative to `base`, so the
    /// folder can move (`rebase_paths(base)` reads them back). Paths
    /// elsewhere (a share, a disk on another drive) stay.
    pub fn relative_paths(&mut self, base: &std::path::Path, root: &std::path::Path) {
        self.each_path(|p| {
            if let Some(r) = relative_within(p, base, root) {
                *p = r;
            }
        });
    }

    /// Every host path the file names.
    pub fn each_path(&mut self, mut fix: impl FnMut(&mut PathBuf)) {
        match &mut self.boot {
            Boot::Kernel { kernel, initrd, bootconfig, .. } => {
                fix(kernel);
                if let Some(i) = initrd {
                    fix(i);
                }
                if let Some(b) = bootconfig {
                    fix(b);
                }
            }
            Boot::Uefi { firmware, vars, .. } => {
                if let Some(f) = firmware {
                    fix(f);
                }
                fix(vars);
            }
        }
        for d in &mut self.disks {
            fix(&mut d.path);
            if let Some(b) = &mut d.backing {
                fix(b);
            }
        }
        for s in &mut self.shares {
            fix(&mut s.path);
        }
        if let Serial::File { path } = &mut self.serial {
            fix(path);
        }
    }

    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|e| Error::Parse(e.to_string()))
    }

    /// Valid but risky choices, in plain words (shown by `check` and at
    /// start). Not errors: each can be what the user wants.
    pub fn warnings(&self) -> Vec<String> {
        let mut w = Vec::new();
        if !self.security.sandbox {
            w.push("security.sandbox = false: a guest that breaks the VMM gets your user's full access".into());
        }
        for n in &self.nets {
            if n.allow_host_loopback {
                w.push(format!("net.allow_host_loopback: the guest can reach services listening on {HOST}'s 127.0.0.1"));
            } else if !n.host_ports.is_empty() {
                let ports: Vec<String> = n.host_ports.iter().map(u16::to_string).collect();
                w.push(format!("net.host_ports: the guest can reach {HOST}'s 127.0.0.1 on port {}", ports.join(", ")));
            }
            for f in &n.port_forwards {
                if f.host_addr != "127.0.0.1" && f.host_addr != "::1" {
                    w.push(format!(
                        "port forward {}:{} -> guest {}: reachable from other machines, not only this one",
                        f.host_addr, f.host_port, f.guest_port
                    ));
                }
            }
            if n.mode == NetKind::Bridged {
                w.push("bridged network: the guest sits on your LAN like a physical machine".into());
            }
        }
        let home = std::env::var_os("HOME").map(PathBuf::from);
        for s in &self.shares {
            let p = std::fs::canonicalize(&s.path).unwrap_or_else(|_| s.path.clone());
            let broad = p.parent().is_none() || home.as_deref().is_some_and(|h| h.starts_with(&p));
            if broad {
                w.push(format!("share {:?} ({}) exposes your whole home folder or more", s.tag, p.display()));
            }
            if !s.readonly {
                w.push(format!("share {:?} is writable: the guest can change or delete files in {}", s.tag, p.display()));
            }
        }
        if self.audio.input {
            w.push("audio.input: the guest hears your microphone while its window is open and it records".into());
        }
        if self.clipboard.guest_to_host && self.clipboard.host_to_guest {
            // The default, and gated on window focus: worth a mention only
            // together with a disabled sandbox.
            if !self.security.sandbox {
                w.push("clipboard both ways with no sandbox".into());
            }
        }
        w
    }

    pub fn validate(&self) -> Result<()> {
        self.identity.validate()?;
        let bad = |m: String| Err(Error::Invalid(m));
        if !valid_name(&self.name) {
            return bad(format!("name {:?}: use 1-64 chars of [A-Za-z0-9._-]", self.name));
        }
        if self.cpus == 0 || self.cpus > MAX_CPUS {
            return bad(format!("cpus must be 1..={MAX_CPUS}"));
        }
        if !(MIN_MEMORY_MIB..=MAX_MEMORY_MIB).contains(&self.memory_mib) {
            return bad(format!("memory_mib must be {MIN_MEMORY_MIB}..={MAX_MEMORY_MIB}"));
        }
        if self.disks.len() > MAX_DISKS {
            return bad(format!("at most {MAX_DISKS} disks"));
        }
        for (i, s) in self.shares.iter().enumerate() {
            if s.tag.is_empty() || s.tag.len() > 36 || !s.tag.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
                return bad(format!("share tag {:?}: 1-36 chars of [A-Za-z0-9._-]", s.tag));
            }
            if self.shares[..i].iter().any(|o| o.tag == s.tag) {
                return bad(format!("share tag {:?} used twice", s.tag));
            }
            if s.tag.starts_with(USB_SHARE_PREFIX) {
                return bad(format!("share tag {:?}: tags starting with {USB_SHARE_PREFIX} are for USB disks", s.tag));
            }
        }
        if self.shares.len() > 8 {
            return bad("at most 8 shares".into());
        }
        if self.nets.len() > MAX_NICS {
            return bad(format!("at most {MAX_NICS} network adapters"));
        }
        if let Some(g) = &self.gateway {
            g.validate(&self.nets, self.guest_os() == GuestOs::Windows)?;
        }
        if self.usb.len() > MAX_USB {
            return bad(format!("at most {MAX_USB} USB devices"));
        }
        let printable = |v: &str, max: usize| !v.is_empty() && v.len() <= max && v.bytes().all(|b| (0x20..0x7f).contains(&b));
        for (i, u) in self.usb.iter().enumerate() {
            if u.ids().is_none() {
                return bad(format!("usb id {:?}: \"vendor:product\", 4 hex digits each (vroom usb list shows them)", u.id));
            }
            if u.serial.as_deref().is_some_and(|s| !printable(s, 126)) {
                return bad(format!("usb {}: serial must be 1-126 printable ASCII chars", u.id));
            }
            if u.name.as_deref().is_some_and(|s| !printable(s, 64)) {
                return bad(format!("usb {}: name must be 1-64 printable ASCII chars", u.id));
            }
            if self.usb[..i].iter().any(|o| o.ids() == u.ids() && o.serial == u.serial) {
                return bad(format!("usb {} listed twice", u.id));
            }
        }
        if let Boot::Kernel { cmdline, initrd, bootconfig, .. } = &self.boot {
            if cmdline.len() > 2048 {
                return bad("cmdline too long".into());
            }
            if bootconfig.is_some() && initrd.is_none() {
                return bad("boot.bootconfig needs an initrd (it is appended to it)".into());
            }
        }
        if self.os == Some(GuestOs::Android) {
            if !matches!(self.boot, Boot::Kernel { .. }) {
                return bad("os = \"android\" needs [boot] type = \"kernel\" (direct kernel boot)".into());
            }
            if self.virtio_transport != Transport::Pci {
                return bad("os = \"android\" needs virtio_transport = \"pci\" (androidboot.boot_devices=3f000000.pcie)".into());
            }
        }
        for d in &self.disks {
            if d.cdrom && !d.readonly {
                return bad(format!("{}: cdrom must be readonly", d.path.display()));
            }
            if d.backing.is_some() && d.format == DiskFormat::Raw {
                return bad(format!("{}: backing needs a qcow2 disk", d.path.display()));
            }
        }
        // Adapter N's NAT network is the first one's plus N.
        if usize::from(self.identity.nat_gateway.octets()[2]) + self.nets.len().saturating_sub(1) > 255 {
            return bad("identity.nat_gateway: no room for the other adapters' networks (third number too high)".into());
        }
        let gateway_mac = parse_mac(&self.identity.nat_gateway_mac)?;
        let mut macs = Vec::new();
        for n in &self.nets {
            if let Some(m) = &n.mac {
                let mac = parse_mac(m)?;
                if mac[0] & 1 != 0 {
                    return bad(format!("mac {m} is multicast"));
                }
                if mac == gateway_mac {
                    return bad(format!("mac {m} is the NAT gateway's (identity.nat_gateway_mac)"));
                }
                if macs.contains(&mac) {
                    return bad(format!("duplicate mac {m}"));
                }
                macs.push(mac);
            }
            match &n.mode()? {
                NetMode::Bridged { interface } if !valid_ifname(interface) => {
                    return bad(format!("bad interface name {interface:?}"))
                }
                NetMode::HostOnly { network } | NetMode::Internal { network } if !valid_name(network) => {
                    return bad(format!("bad network name {network:?}"))
                }
                NetMode::Nat { port_forwards } => {
                    for p in port_forwards {
                        if p.proto != "tcp" && p.proto != "udp" {
                            return bad(format!("port forward proto {:?}", p.proto));
                        }
                        if p.host_addr.parse::<std::net::IpAddr>().is_err() {
                            return bad(format!("port forward host_addr {:?}", p.host_addr));
                        }
                    }
                }
                _ => {}
            }
        }
        let d = &self.display;
        if d.width < 320 || d.height < 200 || d.width > 7680 || d.height > 4320 {
            return bad("display size out of range".into());
        }
        if !(1..=MAX_MONITORS).contains(&d.monitors) {
            return bad(format!("display.monitors: 1 to {MAX_MONITORS}"));
        }
        if d.monitors > 1 && d.gpu == Gpu::None {
            return bad("display.monitors needs a GPU (display.gpu)".into());
        }
        if self.clipboard.max_bytes > 64 << 20 {
            return bad("clipboard.max_bytes too large (max 64 MiB)".into());
        }
        Ok(())
    }
}

/// The directory a config's relative paths are relative to, canonical.
pub fn config_dir(config: &Path) -> Result<PathBuf> {
    let base = config.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    std::fs::canonicalize(base).map_err(|e| Error::Io(format!("{}: {e}", base.display())))
}

/// Most `host_ports` one adapter may list.
pub const HOST_PORTS_MAX: usize = 16;

/// VM, network and share names: 1-64 of `[A-Za-z0-9._-]`, no leading dot.
pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('.')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn valid_ifname(s: &str) -> bool {
    !s.is_empty() && s.len() <= 15 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

pub fn parse_mac(s: &str) -> Result<[u8; 6]> {
    let mut out = [0u8; 6];
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return Err(Error::Invalid(format!("bad mac {s:?}")));
    }
    for (o, p) in out.iter_mut().zip(parts) {
        if p.len() != 2 {
            return Err(Error::Invalid(format!("bad mac {s:?}")));
        }
        *o = u8::from_str_radix(p, 16).map_err(|_| Error::Invalid(format!("bad mac {s:?}")))?;
    }
    Ok(out)
}

/// A `*_pci_id` value: [vendor, device, subsystem vendor, subsystem].
/// "vendor:device" means subsystem vendor:0000.
pub fn pci_ids(s: &str) -> Option<[u16; 4]> {
    let hex = |x: &str| (x.len() == 4 && x.bytes().all(|b| b.is_ascii_hexdigit())).then(|| u16::from_str_radix(x, 16).ok()).flatten();
    let p = s.split(':').map(hex).collect::<Option<Vec<u16>>>()?;
    match p[..] {
        [v, d] => Some([v, d, v, 0]),
        [v, d, sv, sd] => Some([v, d, sv, sd]),
        _ => None,
    }
}

/// `mac_prefix`: 1-3 bytes, the first one unicast.
fn mac_prefix(s: &str) -> Option<Vec<u8>> {
    let hex = |x: &str| (x.len() == 2 && x.bytes().all(|b| b.is_ascii_hexdigit())).then(|| u8::from_str_radix(x, 16).ok()).flatten();
    let p = s.split(':').map(hex).collect::<Option<Vec<u8>>>()?;
    ((1..=3).contains(&p.len()) && p[0] & 1 == 0).then_some(p)
}

pub fn format_mac(m: &[u8; 6]) -> String {
    m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_gateway() {
        use super::*;
        let vm = |g: &str| VmConfig::from_toml(&format!("name = \"g\"\nlock_network = true\n[boot]\ntype = \"uefi\"\nvars = \"v.fd\"\n[[net]]\nmode = \"bridged\"\ninterface = \"en7\"\n[[net]]\nmode = \"internal\"\nnetwork = \"acme\"\n[gateway]\n{g}"));
        let c = vm("wan = 1\nlan = 2\nforward = [{ port = 4444, to = \"10.77.0.120\" }, { proto = \"udp\", port = 53, to = \"[fd77::120]:5353\" }]\n").unwrap();
        assert!(c.lock_network);
        let g = c.gateway.as_ref().unwrap();
        assert_eq!((&g.wan, g.lan, g.ipv6), (&GatewayWan::Adapter(1), 2, true));
        assert_eq!((g.forwards[0].proto.as_str(), g.forwards[1].proto.as_str()), ("tcp", "udp"));
        // Written back as it came.
        let again = VmConfig::from_toml(&toml::to_string(&c).unwrap()).unwrap();
        assert_eq!(again.gateway, c.gateway);
        assert!(vm("wan = \"tun0\"\nlan = 2\nipv6 = false\nto6 = [{ port = 8445, to = \"[2001:db8::10]:445\" }]\n").is_ok());
        assert!(vm("wan = \"CustomerVPN 2\"\nlan = 2\n").is_ok(), "a Windows adapter name");
        for bad in [
            "wan = 2\nlan = 2\n",
            "wan = 1\nlan = 3\n",
            "wan = 0\nlan = 2\n",
            "wan = \"tun0'; reboot\"\nlan = 2\n",
            "wan = 1\nlan = 2\nforward = [{ port = 1, to = \"10.0.0.1; id\" }]\n",
            "wan = 1\nlan = 2\nforward = [{ port = 1, to = \"host.example\" }]\n",
            "wan = 1\nlan = 2\nforward = [{ proto = \"sctp\", port = 1, to = \"10.0.0.1\" }]\n",
            "wan = 1\nlan = 2\nforward = [{ port = 1, to = \"10.0.0.1\" }, { port = 1, to = \"10.0.0.2\" }]\n",
            "wan = 1\nlan = 2\nto6 = [{ port = 1, to = \"10.0.0.1\" }]\n",
        ] {
            assert!(vm(bad).is_err(), "{bad}");
        }
        assert!(gateway_target_ok("10.77.0.120:8443") && gateway_target_ok("fd77::1") && gateway_target_ok("[fd77::1]:22"));
        assert!(!gateway_target_ok("[fd77::1]") && !gateway_target_ok("10.77.0.120:0") && !gateway_target_ok(""));
    }

    #[test]
    fn records_name_files_relative_inside_the_vm_folder() {
        let td = tempfile::tempdir().unwrap();
        let vm = td.path().join("vm");
        let snap = vm.join("vm.state/snapshots/s1");
        std::fs::create_dir_all(&snap).unwrap();
        std::fs::create_dir_all(vm.join("vm.state/disks")).unwrap();
        for f in ["vm.qcow2", "vm.state/disks/d.qcow2"] {
            std::fs::write(vm.join(f), b"").unwrap();
        }
        std::fs::write(td.path().join("far.qcow2"), b"").unwrap();
        let rel = |t: &str| super::relative_within(&vm.join(t), &snap, &vm).map(|p| p.display().to_string());
        assert_eq!(rel("vm.qcow2").as_deref(), Some("../../../vm.qcow2"));
        assert_eq!(rel("vm.state/disks/d.qcow2").as_deref(), Some("../../disks/d.qcow2"));
        assert_eq!(super::relative_within(&td.path().join("far.qcow2"), &snap, &vm), None, "outside the folder");
        assert_eq!(super::relative_within(&vm.join("vm.qcow2"), td.path(), &vm), None, "a record outside it");
    }

    #[test]
    fn usb_entries() {
        let base = "name = \"u\"\n[boot]\ntype = \"kernel\"\nkernel = \"/k\"\n";
        let ok = super::VmConfig::from_toml(&format!("{base}[[usb]]\nid = \"1050:0407\"\nserial = \"123\"\n[[usb]]\nid = \"1050:0407\"\n")).unwrap();
        assert_eq!(ok.usb[0].ids(), Some((0x1050, 0x0407)));
        for bad in [
            "[[usb]]\nid = \"1050\"\n",
            "[[usb]]\nid = \"0000:0001\"\n",
            "[[usb]]\nid = \"1050:04079\"\n",
            "[[usb]]\nid = \"1050:0407\"\nserial = \"\"\n",
            "[[usb]]\nid = \"1050:0407\"\nbus = 1\n",
            "[[usb]]\nid = \"1050:0407\"\n[[usb]]\nid = \"1050:0407\"\n",
            "[[usb]]\nid = \"1050:0407\"\nmode = \"raw\"\n",
            "[[share]]\npath = \"/tmp\"\ntag = \"vroom-usb0\"\n",
        ] {
            assert!(super::VmConfig::from_toml(&format!("{base}{bad}")).is_err(), "{bad}");
        }
        // The mode: "device" unless set, and only written when it isn't.
        assert_eq!(ok.usb[0].mode, super::UsbMode::Device);
        let m = super::VmConfig::from_toml(&format!("{base}[[usb]]\nid = \"18a5:0302\"\nmode = \"files\"\nreadonly = true\n")).unwrap();
        assert_eq!((m.usb[0].mode, m.usb[0].readonly), (super::UsbMode::Files, true));
        let t = toml::to_string(&ok).unwrap();
        assert!(!t.contains("mode") && !t.contains("readonly"), "{t}");
        assert!(toml::to_string(&m).unwrap().contains("mode = \"files\""));
        assert_eq!(super::UsbMode::parse("disk"), Some(super::UsbMode::Disk));
    }

    #[test]
    fn proxy_key() {
        let vm = |net: &str| super::VmConfig::from_toml(&format!("name = \"w\"\n[boot]\ntype = \"kernel\"\nkernel = \"/k\"\n[[net]]\n{net}\n"));
        let c = vm("mode = \"nat\"\nproxy = \"http://127.0.0.1:8080\"").unwrap();
        let p = c.nets[0].proxy.clone().unwrap();
        assert_eq!((p.ports.clone(), p.quic, p.enabled), (super::ProxyPorts::List(vec![80, 443]), super::ProxyQuic::Block, true));
        assert!(toml::to_string(&c).unwrap().contains("proxy = \"http://127.0.0.1:8080\""), "plain form back");
        let c = vm("mode = \"nat\"\nproxy = { url = \"http://burp.lan:8080/\", ports = \"all\", quic = \"allow\", enabled = false }").unwrap();
        let p = c.nets[0].proxy.clone().unwrap();
        assert_eq!((p.ports.clone(), p.quic, p.enabled), (super::ProxyPorts::All, super::ProxyQuic::Allow, false));
        let back = super::VmConfig::from_toml(&c.to_toml().unwrap()).unwrap();
        assert_eq!(back.nets[0].proxy, c.nets[0].proxy, "table form round trip");
        let c = vm("mode = \"nat\"\nproxy = { url = \"http://[::1]:8080\", ports = [80, 443, 8443] }").unwrap();
        assert!(c.nets[0].proxy.as_ref().unwrap().ports.contains(8443));
        for bad in [
            "mode = \"nat\"\nproxy = \"https://127.0.0.1:8080\"",
            "mode = \"nat\"\nproxy = \"http://127.0.0.1\"",
            "mode = \"nat\"\nproxy = \"http://u:p@127.0.0.1:8080\"",
            "mode = \"nat\"\nproxy = \"http://127.0.0.1:8080/x\"",
            "mode = \"nat\"\nproxy = \"http://a b:8080\"",
            "mode = \"nat\"\nproxy = { url = \"http://127.0.0.1:8080\", port = [80] }",
            "mode = \"nat\"\nproxy = { url = \"http://127.0.0.1:8080\", ports = [] }",
            "mode = \"nat\"\nproxy = { url = \"http://127.0.0.1:8080\", ports = \"some\" }",
            "mode = \"nat\"\nproxy = { url = \"http://127.0.0.1:8080\", quic = \"maybe\" }",
            "mode = \"host-only\"\nproxy = \"http://127.0.0.1:8080\"",
        ] {
            assert!(vm(bad).is_err(), "{bad}");
        }
        assert_eq!(super::proxy_addr("HTTP://Burp:8080").unwrap(), ("Burp".to_string(), 8080));
        assert_eq!(super::ProxyPorts::parse("80, 443,8443").unwrap().to_string(), "80,443,8443");
        assert_eq!(super::ProxyPorts::parse("ALL").unwrap(), super::ProxyPorts::All);
        assert!(super::ProxyPorts::parse("80,0").is_err() && super::ProxyPorts::parse("x").is_err());
    }

    #[test]
    fn host_ports_are_nat_only_and_named() {
        let vm = |net: &str| super::VmConfig::from_toml(&format!("name = \"w\"\n[boot]\ntype = \"kernel\"\nkernel = \"/k\"\n[[net]]\n{net}\n"));
        let c = vm("mode = \"nat\"\nhost_ports = [8000]").unwrap();
        assert_eq!(c.nets[0].host_ports, [8000]);
        assert!(c.warnings().join("\n").contains("127.0.0.1 on port 8000"));
        assert!(vm("mode = \"nat\"\nhost_ports = [0]").is_err());
        assert!(vm("mode = \"host-only\"\nhost_ports = [8000]").is_err());
        assert!(!toml::to_string(&vm("mode = \"nat\"").unwrap()).unwrap().contains("host_ports"));
    }

    #[test]
    fn risky_choices_are_named() {
        let c = super::VmConfig::from_toml(
            r#"
name = "w"
[boot]
type = "uefi"
vars = "w.state/efivars.fd"
[[net]]
mode = "nat"
allow_host_loopback = true
port_forwards = [{ host_port = 2222, guest_port = 22, host_addr = "0.0.0.0" }]
[[share]]
path = "/"
tag = "root"
readonly = false
[security]
sandbox = false
"#,
        )
        .unwrap();
        let w = c.warnings().join("\n");
        for needle in ["sandbox", "127.0.0.1", "0.0.0.0:2222", "whole home folder", "writable"] {
            assert!(w.contains(needle), "{needle} missing in {w}");
        }
        let quiet = super::VmConfig::from_toml("name = \"q\"\n[boot]\ntype = \"uefi\"\nvars = \"v.fd\"\n").unwrap();
        assert!(quiet.warnings().is_empty());
    }

    use super::*;

    const SAMPLE: &str = r#"
name = "ubuntu-dev"
cpus = 4
memory_mib = 4096

[boot]
type = "kernel"
kernel = "/vm/Image"
initrd = "/vm/initrd"
cmdline = "console=ttyAMA0 root=/dev/vda1"

[[disk]]
path = "/vm/disk.qcow2"

[[disk]]
path = "/vm/install.iso"
readonly = true
cdrom = true

[[net]]
mode = "nat"
port_forwards = [{ host_port = 2222, guest_port = 22 }]

[[net]]
mode = "bridged"
interface = "en0"
mac = "52:54:00:aa:bb:cc"

[[net]]
mode = "host-only"
network = "lab"

[display]
gpu = "virtio3d"

[clipboard]
guest_to_host = false
"#;

    #[test]
    fn identity_defaults_and_checks() {
        let c = VmConfig::from_toml(SAMPLE).unwrap();
        assert!(c.identity.is_default());
        assert!(!c.to_toml().unwrap().contains("[identity]"), "defaults stay out of the file");
        let custom = format!("{SAMPLE}\n[identity]\nvendor = \"Dell Inc.\"\nannounce_vm = false\nacpi_oem_id = \"DELL\"\n");
        let c = VmConfig::from_toml(&custom).unwrap();
        assert_eq!(c.identity.vendor, "Dell Inc.");
        assert_eq!(c.identity.acpi_table_id, "VROOMVM", "unset keys keep defaults");
        assert!(VmConfig::from_toml(&custom.replace("DELL", "TOOLONGID")).is_err());
        assert!(VmConfig::from_toml(&custom.replace("Dell Inc.", "Dell\\u0007")).is_err());
        let more = format!(
            "{SAMPLE}\n[identity]\nsku = \"30FA\"\nchassis_type = 3\ncpu_name = \"Snapdragon X Elite\"\n\
             nvme_pci_id = \"144d:a808:144d:a801\"\nusb_pci_id = \"8086:a0ed\"\nmac_prefix = \"00:1b:21\"\n\
             nat_guest = \"192.168.1.100\"\nnat_gateway = \"192.168.1.1\"\nnat_dns = \"192.168.1.1\"\n"
        );
        let c = VmConfig::from_toml(&more).unwrap();
        let i = &c.identity;
        assert_eq!(i.sku_or(&c.name), "30FA");
        assert_eq!(Identity::default().sku_or("dev"), "dev");
        assert_eq!(pci_ids(&i.nvme_pci_id), Some([0x144d, 0xa808, 0x144d, 0xa801]));
        assert_eq!(pci_ids(&i.usb_pci_id), Some([0x8086, 0xa0ed, 0x8086, 0]));
        assert_eq!(i.mac([9, 8, 7, 6, 5, 4]), [0x00, 0x1b, 0x21, 9, 8, 7]);
        assert_eq!(Identity::default().mac([9, 8, 7, 6, 5, 4]), [0x02, 9, 8, 7, 6, 5]);
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        assert_eq!(i.nat_addrs(2), (ip("192.168.3.100"), ip("192.168.3.1"), ip("192.168.3.1")));
        assert_eq!(Identity::default().nat_addrs(0), (ip("10.0.2.15"), ip("10.0.2.2"), ip("10.0.2.3")));
        assert_eq!(VmConfig::from_toml(&c.to_toml().unwrap()).unwrap(), c, "round trip");
        for (from, to) in [
            ("usb_pci_id = \"8086:a0ed\"", "usb_pci_id = \"ffff:a0ed\""),
            ("usb_pci_id = \"8086:a0ed\"", "usb_pci_id = \"8086:a0e\""),
            ("usb_pci_id = \"8086:a0ed\"", "usb_pci_id = \"8086:a0ed:1\""),
            ("mac_prefix = \"00:1b:21\"", "mac_prefix = \"01\""),
            ("mac_prefix = \"00:1b:21\"", "mac_prefix = \"00:1b:21:00\""),
            ("chassis_type = 3", "chassis_type = 0"),
            ("nat_dns = \"192.168.1.1\"", "nat_dns = \"192.168.2.1\""),
            ("nat_guest = \"192.168.1.100\"", "nat_guest = \"192.168.1.1\""),
            ("nat_guest = \"192.168.1.100\"", "nat_guest = \"192.168.1.255\""),
            ("nat_gateway = \"192.168.1.1\"\nnat_dns = \"192.168.1.1\"", "nat_gateway = \"8.8.8.1\"\nnat_dns = \"8.8.8.8\""),
        ] {
            assert!(VmConfig::from_toml(&more.replace(from, to)).is_err(), "{to}");
        }
        // Three adapters need three /24s above the first one.
        let high = more.replace("192.168.1.", "192.168.254.");
        assert!(VmConfig::from_toml(&high).is_err());
        assert!(VmConfig::from_toml(&high.replace("192.168.254.", "192.168.253.")).is_ok());
        // A [[net]] MAC can't be the gateway's.
        let clash = format!("{SAMPLE}\n[identity]\nnat_gateway_mac = \"52:54:00:aa:bb:cc\"\n");
        assert!(VmConfig::from_toml(&clash).is_err());
        // The GL renderer name fills a 64-byte C string.
        let gl = format!("{SAMPLE}\n[identity]\ngl_renderer = \"Mali-G78\"\n");
        assert_eq!(VmConfig::from_toml(&gl).unwrap().identity.gl_renderer.as_deref(), Some("Mali-G78"));
        assert!(VmConfig::from_toml(&gl.replace("Mali-G78", &"x".repeat(64))).is_err());
        assert!(VmConfig::from_toml(&gl.replace("Mali-G78", "")).is_err());

        let mut i = Identity::default();
        i.randomize_serials([1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(i.serial.as_deref(), Some("010203040506"));
        assert_eq!(i.disk_serial, "0708");
    }

    #[test]
    fn opengl_host() {
        let base = "name = \"x\"\n[boot]\ntype = \"uefi\"\nvars = \"v.fd\"\n[display]\ngpu = \"virtio3d\"\n";
        let c = |extra: &str| VmConfig::from_toml(&format!("{base}{extra}")).map(|c| c.display.opengl_host);
        assert_eq!(c("").unwrap(), OpenglHost::Apple);
        assert_eq!(c("opengl_host = \"angle\"\n").unwrap(), OpenglHost::Angle);
        assert_eq!(c("opengl_host = \"apple\"\n").unwrap(), OpenglHost::Apple);
        assert!(c("opengl_host = \"metal\"\n").is_err());
    }

    #[test]
    fn sound_device_follows_the_guest() {
        let base = "name = \"x\"\n[boot]\ntype = \"uefi\"\nvars = \"v.fd\"\n";
        let c = |extra: &str| VmConfig::from_toml(&format!("{base}{extra}")).unwrap();
        assert_eq!(c("").sound_device(), None);
        assert_eq!(c("[audio]\noutput = true\n").sound_device(), Some(SoundDevice::Virtio));
        let win = VmConfig::from_toml(&format!("os = \"windows\"\n{base}[audio]\ninput = true\n")).unwrap();
        assert_eq!(win.sound_device(), Some(SoundDevice::Hda));
        assert_eq!(c("[audio]\noutput = true\ndevice = \"hda\"\n").sound_device(), Some(SoundDevice::Hda));
        assert!(c("[audio]\ninput = true\n").warnings().iter().any(|w| w.contains("microphone")));
        assert!(VmConfig::from_toml(&format!("{base}[audio]\ndevice = \"ac97\"\n")).is_err());
        let ids = c("[identity]\nhda_pci_id = \"8086:a0c8:17aa:22d8\"\nhda_codec_id = \"10ec:0287:17aa:22d8\"\n");
        assert_eq!(pci_ids(&ids.identity.hda_codec_id), Some([0x10ec, 0x0287, 0x17aa, 0x22d8]));
        assert!(VmConfig::from_toml(&format!("{base}[identity]\nhda_codec_id = \"0000:0287\"\n")).is_err());
    }

    #[test]
    fn parses_sample() {
        let c = VmConfig::from_toml(SAMPLE).unwrap();
        assert_eq!(c.cpus, 4);
        assert_eq!(c.nets.len(), 3);
        assert_eq!(c.nets[1].mode().unwrap(), NetMode::Bridged { interface: "en0".into() });
        // Host-only without a network name: the default one.
        let bare = VmConfig::from_toml(&SAMPLE.replace("network = \"lab\"\n", "")).unwrap();
        assert_eq!(bare.nets[2].mode().unwrap(), NetMode::HostOnly { network: DEFAULT_HOST_ONLY.into() });
        assert!(!bare.to_toml().unwrap().contains("network ="));
        let int = VmConfig::from_toml(&SAMPLE.replace("mode = \"host-only\"", "mode = \"internal\"")).unwrap();
        assert_eq!(int.nets[2].mode().unwrap(), NetMode::Internal { network: "lab".into() });
        let int = VmConfig::from_toml(&SAMPLE.replace("mode = \"host-only\"\nnetwork = \"lab\"", "mode = \"internal\"")).unwrap();
        assert_eq!(int.nets[2].mode().unwrap(), NetMode::Internal { network: DEFAULT_INTERNAL.into() });
        assert!(VmConfig::from_toml(&SAMPLE.replace("mode = \"host-only\"\nnetwork = \"lab\"", "mode = \"internal\"\ninterface = \"en0\"")).is_err());
        assert!(VmConfig::from_toml(&SAMPLE.replace("mode = \"host-only\"\nnetwork = \"lab\"", "mode = \"internal\"\nnetwork = \"../x\"")).is_err());
        let NetMode::Nat { port_forwards } = c.nets[0].mode().unwrap() else { panic!() };
        assert_eq!(port_forwards[0].host_addr, "127.0.0.1");
        assert!(c.clipboard.host_to_guest && !c.clipboard.guest_to_host);
        assert!(c.security.sandbox);
        assert!(c.display.opengl, "GL on by default with 3D");
        // Round trip.
        let again = VmConfig::from_toml(&c.to_toml().unwrap()).unwrap();
        assert_eq!(again, c);
    }

    #[test]
    fn rejects_typos_and_bad_values() {
        let typo = SAMPLE.replace("memory_mib", "memroy_mib");
        assert!(VmConfig::from_toml(&typo).is_err());
        let zero = SAMPLE.replace("cpus = 4", "cpus = 0");
        assert!(VmConfig::from_toml(&zero).is_err());
        let mc = SAMPLE.replace("52:54:00:aa:bb:cc", "01:00:5e:00:00:01");
        assert!(VmConfig::from_toml(&mc).is_err());
        let name = SAMPLE.replace("ubuntu-dev", "../etc");
        assert!(VmConfig::from_toml(&name).is_err());
        let mixed = SAMPLE.replace("network = \"lab\"", "network = \"lab\"\ninterface = \"en0\"");
        assert!(VmConfig::from_toml(&mixed).is_err());
        let fwd = SAMPLE.replace("network = \"lab\"", "port_forwards = [{ host_port = 2223, guest_port = 22 }]");
        assert!(VmConfig::from_toml(&fwd).is_err());
        let cd = SAMPLE.replace("readonly = true\ncdrom", "cdrom");
        assert!(VmConfig::from_toml(&cd).is_err());
    }

    #[test]
    fn disk_backing_is_a_path_rebased_like_the_disk() {
        let with = SAMPLE.replace("path = \"/vm/disk.qcow2\"", "path = \"disk.qcow2\"\nbacking = \"base.qcow2\"");
        let mut c = VmConfig::from_toml(&with).unwrap();
        c.rebase_paths(Path::new("/vms/a"));
        assert_eq!(c.disks[0].backing.as_deref(), Some(Path::new("/vms/a/base.qcow2")));
        assert_eq!(c.disks[1].backing, None);
        assert!(VmConfig::from_toml(&c.to_toml().unwrap()).unwrap().disks[0].backing.is_some());
        assert!(!SAMPLE.contains("backing") && !VmConfig::from_toml(SAMPLE).unwrap().to_toml().unwrap().contains("backing"));
        let raw = with.replace("backing =", "format = \"raw\"\nbacking =");
        assert!(VmConfig::from_toml(&raw).is_err());
        assert!(VmConfig::from_toml(&with.replace("backing =", "backing_file =")).is_err(), "unknown key");
    }

    #[test]
    fn android() {
        use super::*;
        let vm = |extra: &str, boot: &str| VmConfig::from_toml(&format!("name = \"phone\"\nos = \"android\"\n{extra}[boot]\n{boot}"));
        let kernel = "type = \"kernel\"\nkernel = \"k\"\ninitrd = \"i\"\ncmdline = \"console=hvc0\"\nbootconfig = \"bc.txt\"\n";
        let c = vm("virtio_transport = \"pci\"\n", kernel).unwrap();
        assert_eq!(c.guest_os(), GuestOs::Android);
        assert!(c.use_pci() && !c.guest_os().is_linux());
        assert!(matches!(&c.boot, Boot::Kernel { bootconfig: Some(b), .. } if b == Path::new("bc.txt")));
        // Paths: relative to the file, like the others.
        let mut r = c.clone();
        r.rebase_paths(Path::new("/vms"));
        assert!(matches!(&r.boot, Boot::Kernel { bootconfig: Some(b), .. } if b == Path::new("/vms/bc.txt")));
        // Written back as it came.
        assert_eq!(VmConfig::from_toml(&c.to_toml().unwrap()).unwrap(), c);
        let e = |r: Result<VmConfig>| r.unwrap_err().to_string();
        assert!(e(vm("", kernel)).contains("virtio_transport = \"pci\""));
        assert!(e(vm("virtio_transport = \"mmio\"\n", kernel)).contains("pci"));
        assert!(e(vm("virtio_transport = \"pci\"\n", "type = \"uefi\"\nvars = \"v.fd\"\n")).contains("kernel"));
        assert!(e(vm("virtio_transport = \"pci\"\n", "type = \"kernel\"\nkernel = \"k\"\nbootconfig = \"bc\"\n")).contains("needs an initrd"));
        assert!(e(vm("virtio_transport = \"pci\"\n", &format!("{kernel}boot_config = \"x\"\n"))).contains("unknown field"));
        assert!(e(VmConfig::from_toml("name = \"p\"\nos = \"androidd\"\n[boot]\ntype = \"kernel\"\nkernel = \"k\"\n")).contains("unknown variant"));
        // No bootconfig: the key isn't written.
        let plain = VmConfig::from_toml("name = \"p\"\n[boot]\ntype = \"kernel\"\nkernel = \"k\"\n").unwrap();
        assert!(!plain.to_toml().unwrap().contains("bootconfig"));
        // Guessed from names for new VMs, never for a VM's board.
        assert_eq!(GuestOs::guess("aosp_cf_arm64_phone-img.zip"), Some(GuestOs::Android));
        assert_eq!(GuestOs::guess("cuttlefish"), Some(GuestOs::Android));
        let named = VmConfig::from_toml("name = \"android-dev\"\nvirtio_transport = \"pci\"\n[boot]\ntype = \"kernel\"\nkernel = \"k\"\n").unwrap();
        assert_eq!(named.guest_os(), GuestOs::Linux);
        let uefi = VmConfig::from_toml("name = \"android-x\"\n[boot]\ntype = \"uefi\"\nvars = \"v\"\n").unwrap();
        assert_ne!(uefi.guest_os(), GuestOs::Android);
    }
}
