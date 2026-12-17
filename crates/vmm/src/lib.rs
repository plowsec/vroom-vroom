//! The VMM: builds a machine from a [`VmConfig`], runs it, and controls
//! its lifecycle (pause, resume, reset, snapshot, suspend, restore).
//!
//! One VMM process runs exactly one VM. Frontends (CLI, GUI) talk to it
//! through [`Vmm`] in-process or through the control socket.

pub mod agent;
mod android;
mod audio;
mod balloon;
mod camera;
pub mod control;
mod debug;
mod disks;

/// Helper processes we started (swtpm, audio): the only processes the
/// sandboxed VMM may still signal (to stop them on exit).
static HELPERS: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());

pub(crate) fn note_helper(pid: u32) {
    HELPERS.lock().unwrap_or_else(|e| e.into_inner()).push(pid);
}
/// A guest program whose 3D drawing the renderer refused since the last
/// call (its context stays broken): its name.
pub fn take_gpu_refused() -> Option<String> {
    vroom_virtio::devices::gpu::take_refused()
}
pub use vroom_state as state;
mod display;
mod firmware;
mod firmware_x86;
mod hotplug;
mod irq;
mod lifecycle;
#[cfg(test)]
mod lifecycle_tests;
mod machine;
mod machine_x86;
#[cfg(test)]
mod machine_x86_tests;
mod net;
mod pio;
pub use machine::gpu_in_process;
pub mod psci;
mod ramfb;
mod reidentify;
mod serial;
mod snapshot;
mod tpm;
mod usb;
mod vcam;
mod vcam_pic;
mod vcpu;
mod video;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use vroom_config::VmConfig;
use vroom_hv::{BootRegs, Hypervisor, IrqChipState, Vm};
#[cfg(feature = "research")]
use vroom_hv::VcpuState;
use vroom_memory::GuestMemory;
use vroom_snapshot::Snapshottable;

pub use vcpu::VmEvent;
use vcpu::{VcpuCmd, VcpuHandle, VcpuShared};
use lifecycle::LifecyclePolicy;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("hypervisor: {0}")]
    Hv(#[from] vroom_hv::Error),
    #[error("memory: {0}")]
    Memory(#[from] vroom_memory::Error),
    #[error("boot: {0}")]
    Arch(#[from] vroom_arch::Error),
    #[error("config: {0}")]
    Config(#[from] vroom_config::Error),
    #[error("snapshot: {0}")]
    Snapshot(#[from] vroom_snapshot::Error),
    #[error("setup: {0}")]
    Setup(String),
    #[error("{0}")]
    State(#[from] vroom_state::Error),
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("a vCPU thread is gone")]
    VcpuGone,
    #[error("{0} is unavailable for a cold-boot-only VM")]
    UnsupportedLifecycle(&'static str),
    #[error("{0}")]
    Unavailable(&'static str),
    #[error("timed out waiting for vCPUs")]
    Timeout,
    #[error("virtio: {0}")]
    Virtio(#[from] vroom_virtio::Error),
    /// The guest isn't in a state we can save, in words for people.
    #[error("{0}")]
    CantSave(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// How the VM should come up.
#[derive(Debug, Clone)]
pub enum StartMode {
    /// Cold boot from the configured kernel/firmware.
    Boot,
    /// Cold boot with CPUs parked before the first guest instruction.
    BootPaused,
    /// Resume from a snapshot directory.
    Restore(PathBuf),
    /// Restore without executing guest instructions until explicitly resumed.
    RestorePaused(PathBuf),
}

/// Host-side wiring the frontend provides.
pub struct VmmOptions {
    pub serial_out: Box<dyn Write + Send>,
    pub start: StartMode,
    /// Host clipboard, if the frontend has one.
    pub clipboard: Option<Box<dyn agent::ClipboardProvider>>,
    /// Connection to a viewer process (GUI). Overrides `clipboard`.
    pub ui: Option<std::os::unix::net::UnixStream>,
    /// Per-VM state directory (disk layers live in `disks/`).
    pub state_dir: PathBuf,
    /// The frontend sandboxes the VMM once it is built (what a network
    /// adapter changed later may still reach).
    pub sandbox: bool,
}

impl std::fmt::Debug for VmmOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmmOptions").field("start", &self.start).finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunState {
    Running,
    Paused,
    Stopped,
}

/// A component that is part of snapshots and reset.
pub(crate) type StatefulDevice = Arc<Mutex<dyn Snapshottable + Send>>;

/// A running VM.
pub struct Vmm {
    /// One VMM per state dir: two would write the same disk layers.
    _lock: state::StateLock,
    config: VmConfig,
    lifecycle: LifecyclePolicy,
    hv: Arc<dyn Hypervisor>,
    vm: Arc<dyn Vm>,
    mem: GuestMemory,
    shared: Arc<VcpuShared>,
    vcpus: Vec<VcpuHandle>,
    events: Receiver<VmEvent>,
    devices: Vec<StatefulDevice>,
    serial_input: serial::SerialInput,
    agent: agent::Agent,
    gpus: Vec<vroom_virtio::devices::gpu::GpuControl>,
    disks: disks::DiskSet,
    viewer: Option<display::ViewerTx>,
    /// Ends the viewer threads at shutdown.
    display: Option<display::DisplayStop>,
    screens: Vec<Arc<display::FbSink>>,
    /// Captured right after build; reset = restore these.
    pristine_devices: Vec<Vec<u8>>,
    /// The host's clocks when the VM was paused (see `agent::HostClock`).
    paused_clock: Option<agent::HostClock>,
    /// None when the backend can't save its irqchip (KVM for now).
    pristine_irqchip: Option<IrqChipState>,
    boot: machine::BootImage,
    state: RunState,
    /// The network adapters have a control queue (what a save records).
    net_ctrl: bool,
    /// Removable shares for USB disks' files (what a save records).
    usb_file_slots: usize,
    /// A resumed VM's folders that are in its file but not in the hardware
    /// it was saved with: served on removable shares.
    later_shares: Vec<vroom_config::Share>,
    /// A resumed VM's saved shares its file no longer has (served empty;
    /// a save records them again).
    gone_shares: GoneShares,
    /// Windows' 3D GPU has memory in BAR 0 (see `machine::GPU3D_VRAM`).
    gpu3d_vram: bool,
    /// The network adapters now (a save records them).
    net_ports: Arc<net::NetPorts>,
    /// Hot plug slots (a VM on PCI).
    hotplug: Option<Arc<hotplug::Hotplug>>,
    #[cfg(feature = "research")]
    research_baseline: Option<ResearchBaseline>,
    /// `research_skip_idle`: the guest clock when the VM paused, put back
    /// on resume (a fuzzer's stops take no guest time).
    #[cfg(feature = "research")]
    research_still_clock: Option<Option<u64>>,
}

/// Interrupt controller registers as (register, value).
#[cfg(feature = "research")]
type GicRegisters = Vec<(u32, u64)>;

#[cfg(feature = "research")]
struct ResearchBaseline {
    devices: Vec<Vec<u8>>,
    vcpus: Vec<VcpuState>,
    irqchip: Option<IrqChipState>,
    /// Run-time interrupt controller registers, shared then per CPU: what
    /// a reset restores when the devices stayed idle.
    gic: Option<(GicRegisters, Vec<GicRegisters>)>,
    clock: u64,
    /// The hypervisor logs guest writes and RAM logs host writes: a reset
    /// copies back only those pages instead of remapping all RAM.
    logged: bool,
    /// `device_exits` when the devices last held `devices`.
    device_exits: u64,
    /// Device workers resumed since then.
    devices_ran: bool,
    /// Devices whose saved state changes by itself (`VROOM_COW_VERIFY`).
    drifting: Vec<bool>,
    /// Per device, guest accesses to its registers when it last held its
    /// saved state; None for devices that also change by themselves
    /// (behind the PCI root: workers, DMA).
    accesses: Vec<Option<u64>>,
}

impl std::fmt::Debug for Vmm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vmm").field("name", &self.config.name).field("state", &self.state).finish()
    }
}

/// How long we wait for every vCPU to acknowledge a pause.
const PAUSE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long Windows gets to turn its 3D display off before a save, and
/// to settle on its basic display afterwards.
const PARK_TIMEOUT: Duration = Duration::from_secs(20);
/// Saved 1.5 s after its 3D display went off, Windows showed nothing on
/// it after the first resume after a boot (4 of 4); 3 s and more, never.
const PARK_SETTLE: Duration = Duration::from_secs(3);
/// Once the device is off, how long its driver's Direct3D contexts get to
/// go before the save drops them (see `GpuControl::set_driver_stopped`).
const PARK_LEFTOVERS: Duration = Duration::from_secs(3);

/// Saved shares the VM file no longer has, by their place among the saved
/// ones: served empty.
type GoneShares = Vec<(usize, vroom_config::Share)>;

/// A snapshot comes back with the hardware it was taken with: its devices
/// and their state are in it. But the sandboxed VMM writes saves, so the
/// save only gives the guest-visible shape; whatever reaches the host comes
/// from the VM file now, and no opt-in may go beyond it:
/// - from the file: boot files, disk images, network attachments (planned
///   against the saved adapters), shares' folders, USB devices, clipboard,
///   serial, sandbox, identity, the window's size;
/// - from the save, if the file allows them too: 3D, OpenGL, video
///   decoding and encoding, nested, TPM, sound, microphone, camera, the
///   virtual camera's Mac source;
/// - from the save: CPUs, memory, transport, balloon, monitors, sound card.
///
/// What the save has and the file can't honour is refused (boot fresh),
/// except a share the file dropped (served empty) and a USB device it
/// dropped (left out).
fn restore_hardware(now: VmConfig, saved: &VmConfig) -> Result<(VmConfig, GoneShares)> {
    use vroom_config::{Boot, Gpu, OpenglHost};
    let refuse = |what: String| Error::Setup(format!("can't resume: {what}; the VM file doesn't allow what the saved VM has (start it fresh: --fresh)"));
    let opt_in = |what: &str, saved: bool, now: bool| if saved && !now { Err(refuse(format!("{what} is off in the VM file"))) } else { Ok(saved) };
    match (&saved.boot, &now.boot) {
        (Boot::Kernel { .. }, Boot::Kernel { .. }) => {}
        (Boot::Uefi { secure_boot: a, .. }, Boot::Uefi { secure_boot: b, .. }) if a == b => {}
        _ => return Err(refuse("its boot (kernel or UEFI, Secure Boot) changed".into())),
    }
    let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    if saved.disks.len() != now.disks.len() {
        return Err(refuse(format!("it has {} disks, the VM file {}", saved.disks.len(), now.disks.len())));
    }
    for (i, (a, b)) in saved.disks.iter().zip(&now.disks).enumerate() {
        let backing = |d: &vroom_config::Disk| d.backing.as_deref().map(real);
        if real(&a.path) != real(&b.path) || backing(a) != backing(b) || (a.readonly, a.format, a.cdrom, a.bus) != (b.readonly, b.format, b.cdrom, b.bus) {
            return Err(refuse(format!("disk {} is {} in the save, {} in the VM file (or set up differently)", i + 1, a.path.display(), b.path.display())));
        }
    }
    if saved.identity != now.identity {
        return Err(refuse("its [identity] changed".into()));
    }
    // Fewer is fine: raised in the file while it was suspended.
    if saved.cpus > now.cpus || saved.memory_mib > now.memory_mib {
        return Err(refuse(format!(
            "it has {} CPUs and {} MiB, the VM file {} and {}",
            saved.cpus, saved.memory_mib, now.cpus, now.memory_mib
        )));
    }
    let three_d = saved.display.gpu == Gpu::Virtio3d;
    if three_d && now.display.gpu != Gpu::Virtio3d {
        return Err(refuse("3D graphics is off in the VM file".into()));
    }
    let opengl = if three_d { opt_in("OpenGL", saved.display.opengl, now.display.opengl)? } else { saved.display.opengl };
    if three_d && opengl && saved.display.opengl_host == OpenglHost::Apple && now.display.opengl_host != OpenglHost::Apple {
        return Err(refuse("OpenGL through Apple's driver is off in the VM file".into()));
    }
    let display = vroom_config::Display {
        gpu: saved.display.gpu,
        width: now.display.width,
        height: now.display.height,
        hidpi: now.display.hidpi,
        opengl,
        opengl_host: saved.display.opengl_host,
        video_decode: opt_in("video decoding", saved.display.video_decode, now.display.video_decode)?,
        video_encode: opt_in("video encoding", saved.display.video_encode, now.display.video_encode)?,
        monitors: saved.display.monitors,
    };
    let audio = vroom_config::Audio {
        output: opt_in("sound", saved.audio.output, now.audio.output)?,
        input: opt_in("the microphone", saved.audio.input, now.audio.input)?,
        device: saved.audio.device,
    };
    let (mut shares, mut gone) = (Vec::new(), Vec::new());
    for (i, s) in saved.shares.iter().enumerate() {
        match now.shares.iter().find(|n| n.tag == s.tag) {
            Some(n) => shares.push(n.clone()),
            None => gone.push((i, s.clone())),
        }
    }
    let usb = saved
        .usb
        .iter()
        .filter_map(|u| now.usb.iter().find(|n| (&n.id, &n.serial, n.mode) == (&u.id, &u.serial, u.mode)).cloned())
        .collect();
    let config = VmConfig {
        name: now.name,
        cpus: saved.cpus,
        memory_mib: saved.memory_mib,
        boot: now.boot,
        disks: now.disks,
        nets: now.nets,
        lock_network: now.lock_network,
        gateway: now.gateway,
        display,
        clipboard: now.clipboard,
        serial: now.serial,
        security: now.security,
        virtio_transport: saved.virtio_transport,
        nested: opt_in("nested virtualization", saved.nested, now.nested)?,
        audio,
        camera: opt_in("the camera", saved.camera, now.camera)?,
        // The device as saved (the guest has it); the Mac's camera as
        // the file allows now.
        virtual_camera: saved.virtual_camera.map(|v| vroom_config::VirtualCamera { mac: v.mac && now.virtual_camera.is_some_and(|n| n.mac), ..v }),
        shares,
        balloon: saved.balloon,
        tpm: opt_in("the TPM", saved.tpm, now.tpm)?,
        os: now.os,
        usb,
        identity: now.identity,
    };
    // The save's values were never checked.
    config.validate().map_err(|e| refuse(format!("the save is not a valid VM ({e})")))?;
    Ok((config, gone))
}

/// Folders in the VM file now that the saved hardware hasn't: shared while
/// it ran (on a removable share), or added while it was suspended.
fn later_shares(now: &VmConfig, saved: &VmConfig) -> Vec<vroom_config::Share> {
    now.shares.iter().filter(|s| !saved.shares.iter().any(|o| o.tag == s.tag)).cloned().collect()
}

impl Vmm {
    /// Build the machine and start it.
    pub fn start(config: VmConfig, hv: Arc<dyn Hypervisor>, opts: VmmOptions) -> Result<Vmm> {
        let lifecycle = match hv.arch() {
            vroom_hv::Arch::X86_64 => LifecyclePolicy::ColdBootOnly,
            vroom_hv::Arch::Aarch64 => LifecyclePolicy::default(),
        };
        Self::start_with_lifecycle(config, hv, opts, lifecycle)
    }

    /// `start`, but `confine` (the frontend's sandbox) runs first, with
    /// every CPU parked: no guest instruction before it. If it fails the
    /// VM is stopped and never ran.
    pub fn start_confined<E: From<Error>>(
        config: VmConfig,
        hv: Arc<dyn Hypervisor>,
        mut opts: VmmOptions,
        confine: impl FnOnce(&Vmm) -> std::result::Result<(), E>,
    ) -> std::result::Result<Vmm, E> {
        let run = matches!(opts.start, StartMode::Boot | StartMode::Restore(_));
        opts.start = match opts.start {
            StartMode::Boot => StartMode::BootPaused,
            StartMode::Restore(d) => StartMode::RestorePaused(d),
            paused => paused,
        };
        let mut vmm = Self::start(config, hv, opts)?;
        if let Err(e) = confine(&vmm) {
            vmm.shutdown();
            return Err(e);
        }
        if run {
            vmm.resume()?;
        }
        Ok(vmm)
    }

    // Tests can also exercise cold-only lifecycle on the existing ARM board.
    fn start_with_lifecycle(config: VmConfig, hv: Arc<dyn Hypervisor>, opts: VmmOptions, lifecycle: LifecyclePolicy) -> Result<Vmm> {
        lifecycle.check_start(&opts.start)?;
        config.validate()?;
        // Validate and own x64 boot inputs before any viewer, state lock,
        // disk layer, identity file, device, or helper is created.
        let x86_boot = if hv.arch() == vroom_hv::Arch::X86_64 {
            if lifecycle != LifecyclePolicy::ColdBootOnly {
                return Err(Error::Setup("x64 requires the cold-boot-only lifecycle".into()));
            }
            Some(machine_x86::prepare(&config, hv.as_ref(), &opts)?)
        } else {
            None
        };
        let saved = match &opts.start {
            StartMode::Restore(dir) | StartMode::RestorePaused(dir) => Some(snapshot::saved_config(dir)?),
            StartMode::Boot | StartMode::BootPaused => None,
        };
        let later_shares = saved.as_ref().map(|(s, _)| later_shares(&config, s)).unwrap_or_default();
        let (config, gone_shares) = match &saved {
            Some((s, _)) => restore_hardware(config, s)?,
            None => (config, Vec::new()),
        };
        let (ev_tx, ev_rx) = mpsc::channel();
        let ui = match opts.ui {
            Some(s) => Some(display::DisplayServer::new(s)?),
            None => None,
        };
        let lock = state::StateLock::acquire(&opts.state_dir)?;
        let layers = match &opts.start {
            StartMode::Restore(dir) | StartMode::RestorePaused(dir) => snapshot::disk_plan(dir)?,
            StartMode::Boot | StartMode::BootPaused => Default::default(),
        };
        let disks = disks::DiskSet::open(&config, &opts.state_dir, &layers)?;
        let uuid = machine_uuid(&opts.state_dir)?;
        let net_ctrl = x86_boot.is_none() && saved.as_ref().is_none_or(|s| s.1);
        // USB disks' files go to removable shares a VM started on a Mac
        // has; a resumed one has those it was saved with.
        let usb_file_slots = match &opts.start {
            StartMode::Restore(dir) | StartMode::RestorePaused(dir) => snapshot::saved_usb_file_slots(dir),
            StartMode::Boot | StartMode::BootPaused if cfg!(target_os = "macos") && x86_boot.is_none() => usb::FILE_SLOTS,
            StartMode::Boot | StartMode::BootPaused => 0,
        };
        let saved = saved.map(|s| s.0);
        let hot_nets = match &opts.start {
            StartMode::Restore(dir) | StartMode::RestorePaused(dir) => snapshot::saved_hot_nets(dir)?,
            StartMode::Boot | StartMode::BootPaused => Default::default(),
        };
        // Windows' 3D GPU has memory in BAR 0; saves from before have not.
        let gpu3d_vram = match &opts.start {
            StartMode::Restore(dir) | StartMode::RestorePaused(dir) => snapshot::saved_gpu3d_vram(dir),
            StartMode::Boot | StartMode::BootPaused => x86_boot.is_none(),
        };
        let env = machine::BuildEnv {
            uuid,
            state_dir: opts.state_dir.clone(),
            resuming: matches!(opts.start, StartMode::Restore(_) | StartMode::RestorePaused(_)),
            saved,
            net_ctrl,
            usb_file_slots,
            later_shares: later_shares.clone(),
            gone_shares: gone_shares.clone(),
            sandbox: opts.sandbox && config.security.sandbox,
            hot_nets,
            gpu3d_vram,
        };
        let m = if let Some(boot) = x86_boot {
            machine_x86::build(&config, hv.as_ref(), opts.serial_out, ev_tx, boot)?
        } else {
            machine::build(&config, hv.as_ref(), opts.serial_out, opts.clipboard, ui, &disks, ev_tx, &env, lifecycle)?
        };
        // A save records the hardware the guest has: a resumed VM keeps
        // the network adapters it was saved with until it restarts.
        let mut config = config;
        config.nets = m.nets;
        let mut vmm = Vmm {
            _lock: lock,
            config,
            lifecycle,
            hv,
            vm: m.vm,
            mem: m.mem,
            shared: m.shared,
            vcpus: m.vcpus,
            events: ev_rx,
            devices: m.devices,
            serial_input: m.serial_input,
            agent: m.agent,
            gpus: m.gpus,
            disks,
            viewer: m.viewer,
            display: m.display,
            screens: m.screens,
            pristine_devices: Vec::new(),
            paused_clock: None,
            pristine_irqchip: None,
            boot: m.boot,
            state: RunState::Paused,
            net_ctrl,
            usb_file_slots,
            later_shares,
            gone_shares,
            gpu3d_vram,
            net_ports: m.net_ports,
            hotplug: m.hotplug,
            #[cfg(feature = "research")]
            research_baseline: None,
            #[cfg(feature = "research")]
            research_still_clock: None,
        };
        if lifecycle == LifecyclePolicy::Resettable {
            vmm.pristine_irqchip = match vmm.vm.save_irqchip() {
                Ok(s) => Some(s),
                Err(vroom_hv::Error::Unsupported(why)) => {
                    log::info!("irqchip state not saveable ({why}); reset won't restore it");
                    None
                }
                Err(e) => return Err(e.into()),
            };
            for d in &vmm.devices {
                let s = d.lock().unwrap_or_else(|e| e.into_inner()).save()?;
                vmm.pristine_devices.push(s);
            }
        }
        let start_paused = matches!(opts.start, StartMode::BootPaused | StartMode::RestorePaused(_));
        // Restore marks each CPU runnable. Park every CPU before loading any
        // state so none can execute against partially restored RAM/devices.
        vmm.state = RunState::Running;
        vmm.pause()?;
        match opts.start {
            StartMode::Boot | StartMode::BootPaused => {
                let regs = vmm.boot.load(&vmm.mem)?;
                // Acknowledge register initialization while every CPU is parked.
                // Secondary CPUs enter KVM only after the later resume.
                for (index, v) in vmm.vcpus.iter().enumerate() {
                    let (tx, rx) = mpsc::channel();
                    let initial = (index == 0).then(|| regs.clone());
                    v.peer.send(VcpuCmd::Initialize(initial, tx))?;
                    rx.recv_timeout(PAUSE_TIMEOUT).map_err(|_| Error::Timeout)??;
                }
            }
            StartMode::Restore(dir) | StartMode::RestorePaused(dir) => {
                snapshot::restore(&mut vmm, &dir)?;
                // Guest wall clock is stuck at snapshot time; fix it.
                vmm.agent.send(agent::AgentCmd::SyncTime);
            }
        }
        if !start_paused { vmm.resume()?; }
        Ok(vmm)
    }

    pub fn config(&self) -> &VmConfig {
        &self.config
    }

    /// Folders served on removable shares since the start (see
    /// `later_shares`): the sandbox must let them be read too.
    pub fn later_shares(&self) -> &[vroom_config::Share] {
        &self.later_shares
    }

    pub fn state(&self) -> RunState {
        self.state
    }

    /// The guest's virtual counter now (CNTVCT on ARM).
    pub fn guest_clock(&self) -> u64 {
        self.vm.clock()
    }

    /// Nanoseconds in `ticks` of [`Vmm::guest_clock`].
    pub fn guest_clock_ns(&self, ticks: u64) -> u64 {
        self.vm.clock_ns(ticks)
    }

    /// Total attempts by the workers to call `Vcpu::run`, saturating at u64::MAX.
    /// This is not an instruction count: a call can return without guest entry.
    /// Zero together with an acknowledged BootPaused/paused state proves that
    /// no worker has attempted entry. Read while paused for a stable value.
    pub fn vcpu_run_calls(&self) -> u64 {
        self.shared.run_calls.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// How many vCPUs the VM has.
    pub fn cpu_count(&self) -> usize {
        self.vcpus.len()
    }

    #[cfg(feature = "research")]
    /// The idle skip and the debug-stop halt as they are now, for a
    /// fuzzer's diagnostics (a timeout): which vCPUs wait in WFI and for
    /// which guest counter value, whether devices hold it back, how often
    /// the clock moved, and a halt in progress. None while the skip is off.
    pub fn research_idle_report(&self) -> Option<String> {
        use std::sync::atomic::Ordering::SeqCst;
        let s = self.vm.idle_skip_state()?;
        let now = self.vm.clock();
        let waiting: Vec<String> = s
            .waiting
            .iter()
            .map(|(cpu, cval)| match cval {
                Some(c) => format!("cpu{cpu} timer {:+}", *c as i64 - now as i64),
                None => format!("cpu{cpu} no timer"),
            })
            .collect();
        Some(format!(
            "idle skip: {}/{} in WFI [{}], devices busy {} ({} unhandled), {} jumps, {} clock moves{}; halt: halting {} parked {} halted_at {}",
            s.waiting.len(),
            s.cpus,
            waiting.join(", "),
            s.busy,
            vroom_virtio::worker::outstanding(),
            s.jumps,
            s.moves,
            if s.rebase_pending { ", rebase pending" } else { "" },
            self.shared.halting.load(SeqCst),
            self.shared.parked.load(SeqCst),
            self.shared.halted_at.load(SeqCst),
        ))
    }

    #[cfg(feature = "research")]
    /// While every vCPU waits for an interrupt, the guest's clock jumps to
    /// its next timer; while the VM is paused, it stands still.
    pub fn research_skip_idle(&mut self, on: bool) {
        self.vm.set_idle_skip(on.then(|| std::sync::Arc::new(vroom_virtio::worker::busy) as std::sync::Arc<dyn Fn() -> bool + Send + Sync>));
        self.research_still_clock = on.then_some(None);
        self.shared.halt_on_stop.store(on, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(feature = "research")]
    /// Capture the paused machine for high-rate fuzz iterations.
    pub fn research_arm(&mut self) -> Result<()> {
        if self.state != RunState::Paused {
            return Err(Error::Setup("research baseline requires a paused VM".into()));
        }
        if self.research_baseline.is_some() {
            return Err(Error::Setup("research baseline is already armed".into()));
        }
        let verify = std::env::var_os("VROOM_COW_VERIFY").is_some();
        let mut devices = Vec::with_capacity(self.devices.len());
        for d in &self.devices {
            devices.push(d.lock().unwrap_or_else(|e| e.into_inner()).save()?);
        }
        let vcpus = ask_vcpus(&self.vcpus, VcpuCmd::Save)?;
        let irqchip = match self.vm.save_irqchip() {
            Ok(s) => Some(s),
            Err(vroom_hv::Error::Unsupported(_)) => None,
            Err(e) => return Err(e.into()),
        };
        let gic = match self.vm.gic_shared_registers(None) {
            Ok(shared) => Some((shared, ask_vcpus(&self.vcpus, |tx| VcpuCmd::GicRegisters(None, tx))?)),
            Err(vroom_hv::Error::Unsupported(_)) => None,
            Err(e) => return Err(e.into()),
        };
        let clock = self.vm.clock();
        let mem = &self.mem;
        self.vm.replace_memory(mem, &mut || {
            mem.snapshot_cow().map_err(|e| vroom_hv::Error::Invalid(format!("COW snapshot: {e}")))
        })?;
        let logged = match self.vm.start_dirty_log(mem) {
            Ok(()) => {
                mem.log_host_writes(true);
                true
            }
            Err(vroom_hv::Error::Unsupported(why)) => {
                log::info!("research resets remap all RAM: no {why}");
                false
            }
            Err(e) => return Err(e.into()),
        };
        // RAM goes back to here, so the page cache will: the disks must too.
        self.disks.arm_rollback()?;
        // A device whose saved state moves on its own (the TPM's clock)
        // can't be compared after a reset.
        let mut drifting = vec![false; devices.len()];
        if verify {
            std::thread::sleep(std::time::Duration::from_millis(20));
            for ((d, state), drifting) in self.devices.iter().zip(&devices).zip(&mut drifting) {
                *drifting = &d.lock().unwrap_or_else(|e| e.into_inner()).save()? != state;
            }
        }
        let device_exits = self.shared.device_exits.load(std::sync::atomic::Ordering::Relaxed);
        let accesses = self.device_accesses();
        self.research_baseline = Some(ResearchBaseline {
            accesses,
            devices,
            vcpus,
            irqchip,
            gic,
            clock,
            logged,
            device_exits,
            devices_ran: false,
            drifting,
        });
        Ok(())
    }

    #[cfg(feature = "research")]
    /// Guest accesses so far to each device that changes only through its
    /// registers (an MMIO device: `name@base`).
    fn device_accesses(&self) -> Vec<Option<u64>> {
        self.devices
            .iter()
            .map(|d| {
                let id = d.lock().unwrap_or_else(|e| e.into_inner()).snapshot_id();
                let base = u64::from_str_radix(id.split_once('@')?.1, 16).ok()?;
                self.shared.mmio.accesses(base)
            })
            .collect()
    }

    #[cfg(feature = "research")]
    /// Whether `len` bytes at `gpa` read the same in live RAM and in the
    /// armed baseline (false when nothing is armed). VM paused.
    pub fn research_matches_baseline(&self, gpa: u64, len: usize) -> Result<bool> {
        if self.state != RunState::Paused {
            return Err(Error::Setup("research check requires a paused VM".into()));
        }
        if self.research_baseline.is_none() {
            return Ok(false);
        }
        let addr = vroom_memory::GuestAddress(gpa);
        let (mut live, mut base) = (vec![0u8; len], vec![0u8; len]);
        self.mem.read(addr, &mut live)?;
        self.mem.read_baseline(addr, &mut base)?;
        Ok(live == base)
    }

    #[cfg(feature = "research")]
    /// Write guest RAM so that research resets keep the change: into the
    /// armed baseline too (a fuzzer's code breakpoints, planted or taken
    /// out). Before `research_arm` it is a plain write. VM paused.
    pub fn research_patch(&self, gpa: u64, bytes: &[u8]) -> Result<()> {
        if self.state != RunState::Paused {
            return Err(Error::Setup("research patch requires a paused VM".into()));
        }
        let addr = vroom_memory::GuestAddress(gpa);
        if !self.mem.check_range(addr, bytes.len() as u64) {
            return Err(Error::Setup(format!("patch outside RAM at {gpa:#x}")));
        }
        if self.research_baseline.is_some() {
            self.mem.write_baseline(addr, bytes)?;
        } else {
            self.mem.write(addr, bytes)?;
        }
        for (pointer, length) in self.mem.host_ranges(addr, bytes.len() as u64).expect("checked RAM") {
            // SAFETY: mapped guest RAM; every vCPU is paused.
            unsafe { debug::sync_instruction_cache(pointer, length) };
        }
        Ok(())
    }

    #[cfg(feature = "research")]
    pub(crate) fn research_devices_ran(&mut self) {
        if let Some(baseline) = &mut self.research_baseline {
            baseline.devices_ran = true;
        }
    }

    #[cfg(feature = "research")]
    /// The disk overlays this VM started on its snapshot are scratch:
    /// delete them when the VM goes away (a fuzzer that restores the same
    /// snapshot again would otherwise leave one behind per restore).
    pub fn research_discard_disk_layers(&mut self) {
        self.disks.discard_fresh_layers();
    }

    #[cfg(feature = "research")]
    /// Restore the armed baseline without rebuilding the VM or its mappings.
    ///
    /// When the devices stayed paused (`debug_resume_cpu`) and no vCPU
    /// touched them, they still hold the baseline and nothing raised a
    /// shared interrupt: their restore is skipped (it costs ~5 ms on the
    /// HEVD VM, mostly PCI and the TPM) and the interrupt controller is put
    /// back register by register (~0.1 ms instead of ~1.7 ms).
    /// `VROOM_COW_VERIFY=1` checks RAM, those devices and the interrupt
    /// controller registers against the baseline after every reset.
    pub fn research_reset(&mut self) -> Result<()> {
        if self.state != RunState::Paused {
            return Err(Error::Setup("research reset requires a paused VM".into()));
        }
        let verify = std::env::var_os("VROOM_COW_VERIFY").is_some();
        let profile = std::env::var_os("VROOM_RESET_PROFILE").is_some();
        let t0 = std::time::Instant::now();
        let mut marks: Vec<(&str, std::time::Duration)> = Vec::new();
        let mut pages = 0u64;
        let device_exits = self.shared.device_exits.load(std::sync::atomic::Ordering::Relaxed);
        let accesses = self.device_accesses();
        let Some(baseline) = &mut self.research_baseline else {
            return Err(Error::Setup("research baseline is not armed".into()));
        };
        let devices_idle = !baseline.devices_ran && baseline.device_exits == device_exits;
        baseline.devices_ran = false;
        baseline.device_exits = device_exits;
        // MMIO devices the guest didn't touch still hold their state: the
        // TPM's restore alone (its state to swtpm) costs ~3 ms.
        let untouched: Vec<bool> = baseline.accesses.iter().zip(&accesses).map(|(was, now)| was.is_some() && was == now).collect();
        baseline.accesses = accesses;
        let baseline = &*baseline;
        let mem = &self.mem;
        if baseline.logged {
            // Copy back only the pages written since the last reset: by the
            // guest (the hypervisor logs them) or by host code (RAM does).
            // Remapping all RAM costs ~130 ms for 8 GiB, and every page the
            // guest touches next faults in again.
            let mut written: Vec<(vroom_memory::GuestAddress, u64)> =
                self.vm.take_dirty_log()?.into_iter().map(|(gpa, len)| (vroom_memory::GuestAddress(gpa), len)).collect();
            let host = mem.take_host_writes();
            written.extend(host.iter().copied());
            pages = written.iter().map(|(_, len)| len / 4096).sum();
            marks.push(("dirty log", t0.elapsed()));
            mem.restore_cow_copy(&written)?;
            marks.push(("copy back", t0.elapsed()));
            // The instruction cache can only hold stale code where code
            // went in during the input and ran: pages the host wrote (disk
            // reads into RAM: paged-in images). Pages the guest wrote are
            // its data (it invalidates what it writes as code itself, and
            // writes the same again next input); syncing those cost half a
            // reset, and as a broadcast slowed every worker on the host.
            for &(gpa, len) in &host {
                if let Some(r) = mem.regions().find(|r| gpa >= r.start() && gpa.0 < r.end().0) {
                    // SAFETY: inside that region's mapping; every CPU is paused.
                    unsafe { debug::sync_instruction_cache(r.host_ptr().add((gpa.0 - r.start().0) as usize), len as usize) };
                }
            }
        } else {
            self.vm.replace_memory(mem, &mut || {
                mem.restore_cow().map_err(|e| vroom_hv::Error::Invalid(format!("COW restore: {e}")))
            })?;
        }
        if verify {
            let differ = mem.cow_verify()?;
            if !differ.is_empty() {
                let first: Vec<String> = differ.iter().take(8).map(|a| format!("{:#x}", a.0)).collect();
                return Err(Error::Setup(format!(
                    "COW reset left {} pages off the baseline: {}",
                    differ.len(),
                    first.join(" ")
                )));
            }
        }
        // Paused devices have no request running.
        marks.push(("icache", t0.elapsed()));
        let dropped = self.disks.rollback()?;
        marks.push(("disks", t0.elapsed()));
        if dropped > 0 {
            log::trace!("research reset: dropped {dropped} bytes of disk writes");
        }
        let light_gic = baseline.gic.as_ref().filter(|_| devices_idle);
        if let Some((shared, _)) = light_gic {
            self.vm.gic_shared_registers(Some(shared))?;
        } else if let Some(irqchip) = &baseline.irqchip {
            self.vm.restore_irqchip(irqchip)?;
        }
        self.vm.set_clock(baseline.clock);
        if let Some(still) = &mut self.research_still_clock {
            *still = None;
        }
        marks.push(("gic+clock", t0.elapsed()));
        if devices_idle {
            if verify {
                for ((d, state), _) in self.devices.iter().zip(&baseline.devices).zip(&baseline.drifting).filter(|(_, drifting)| !**drifting) {
                    let mut d = d.lock().unwrap_or_else(|e| e.into_inner());
                    if &d.save()? != state {
                        return Err(Error::Setup(format!("device {} changed without being accessed", d.snapshot_id())));
                    }
                }
            }
        } else {
            for ((d, state), untouched) in self.devices.iter().zip(&baseline.devices).zip(&untouched) {
                if *untouched {
                    continue;
                }
                let t = std::time::Instant::now();
                let mut d = d.lock().unwrap_or_else(|e| e.into_inner());
                d.restore(state)?;
                if profile && t.elapsed() > std::time::Duration::from_micros(200) {
                    eprintln!("  restore {} {:.2} ms ({} bytes)", d.snapshot_id(), t.elapsed().as_secs_f64() * 1e3, state.len());
                }
            }
        }
        marks.push(("devices", t0.elapsed()));
        let mut cpus = self.shared.cpus.lock().unwrap_or_else(|e| e.into_inner()).clone();
        for (v, state) in self.vcpus.iter().zip(&baseline.vcpus) {
            cpus.set_on(state.index as usize, state.powered_on);
            let (tx, rx) = mpsc::channel();
            v.peer.send(VcpuCmd::Restore(Box::new(state.clone()), state.powered_on, tx))?;
            rx.recv_timeout(PAUSE_TIMEOUT).map_err(|_| Error::Timeout)??;
        }
        if let Some((_, gic_cpus)) = light_gic {
            for (v, saved) in self.vcpus.iter().zip(gic_cpus) {
                let (tx, rx) = mpsc::channel();
                v.peer.send(VcpuCmd::GicRegisters(Some(saved.clone()), tx))?;
                rx.recv_timeout(PAUSE_TIMEOUT).map_err(|_| Error::Timeout)??;
            }
        }
        *self.shared.cpus.lock().unwrap_or_else(|e| e.into_inner()) = cpus;
        if profile {
            marks.push(("vcpus", t0.elapsed()));
            let mut last = std::time::Duration::ZERO;
            let parts: Vec<String> = marks.iter().map(|(n, t)| { let d = *t - last; last = *t; format!("{n} {:.2}", d.as_secs_f64() * 1e3) }).collect();
            eprintln!("reset {:.2} ms: {} pages, devices {}; {}", t0.elapsed().as_secs_f64() * 1e3, pages, if devices_idle { "idle" } else { "ran" }, parts.join(", "));
        }
        if verify {
            // The irqchip blob can't be compared: reading registers reorders
            // HVF's internal state. Every architectural register can.
            if let Some((shared, gic_cpus)) = &baseline.gic {
                let mut differ: Vec<String> = Vec::new();
                let now = self.vm.gic_shared_registers(None)?;
                differ.extend(now.iter().zip(shared).filter(|(a, b)| a != b).map(|(a, b)| format!("GICD+{:#x} {:#x}->{:#x}", a.0, b.1, a.1)));
                let now = ask_vcpus(&self.vcpus, |tx| VcpuCmd::GicRegisters(None, tx))?;
                for (cpu, (now, saved)) in now.iter().zip(gic_cpus).enumerate() {
                    differ.extend(now.iter().zip(saved).filter(|(a, b)| a != b).map(|(a, b)| format!("cpu{cpu} GICR+{:#x} {:#x}->{:#x}", a.0, b.1, a.1)));
                }
                if !differ.is_empty() {
                    return Err(Error::Setup(format!("interrupt controller off the baseline: {}", differ.join(", "))));
                }
            }
        }
        Ok(())
    }

    /// Save the guest screen as PNG. Returns the mode. Other monitors
    /// that are on go next to it, as `<name>-2.png` and so on.
    pub fn screendump(&self, path: &Path) -> Result<(u32, u32)> {
        let Some(first) = self.screens.first() else { return Err(Error::Setup("VM has no display".into())) };
        for (i, s) in self.screens.iter().enumerate().skip(1) {
            if s.mode().0 > 0 {
                let stem = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                let _ = s.screendump(&path.with_file_name(format!("{stem}-{}.png", i + 1)));
            }
        }
        Ok(first.screendump(path)?)
    }

    /// Tell the viewer something (status line).
    pub fn viewer_status(&self, text: &str) {
        if let Some(v) = &self.viewer {
            v.send(&vroom_display::ToViewer::Status(text.to_string()));
        }
    }

    /// Pids of the helper processes this VM started.
    pub fn helper_pids(&self) -> Vec<u32> {
        HELPERS.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Free space where this VM's disk layers live.
    pub fn host_free_bytes(&self) -> std::io::Result<u64> {
        let state = self._lock.free_bytes()?;
        Ok(self.disks.min_free().map_or(state, |d| d.min(state)))
    }

    /// Guest agent channel (clipboard, time sync, clean shutdown).
    pub fn agent(&self) -> &agent::Agent {
        &self.agent
    }

    /// Keyboard input for the serial console.
    /// Returns an error when this board has no host-to-guest serial input.
    pub fn serial_input(&self, bytes: &[u8]) -> Result<()> {
        self.serial_input.queue_input(bytes)
    }

    /// Wait for the next event from the guest.
    pub fn next_event(&self, timeout: Duration) -> Option<VmEvent> {
        match self.events.recv_timeout(timeout) {
            Ok(e) => Some(e),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => Some(VmEvent::Crashed("vcpus gone".into())),
        }
    }

    /// Stop every vCPU at an instruction boundary.
    pub fn pause(&mut self) -> Result<()> {
        if self.state != RunState::Running {
            return Ok(());
        }
        let mut acks = Vec::new();
        for v in &self.vcpus {
            let (tx, rx) = mpsc::channel();
            v.peer.send(VcpuCmd::Pause(tx))?;
            acks.push(rx);
        }
        for rx in acks {
            rx.recv_timeout(PAUSE_TIMEOUT).map_err(|_| Error::Timeout)?;
        }
        // vCPUs first (no new kicks), then device workers (no DMA).
        for d in &self.devices {
            d.lock().unwrap_or_else(|e| e.into_inner()).pause();
        }
        #[cfg(feature = "research")]
        if let Some(still) = &mut self.research_still_clock {
            // A debug stop parked every CPU: the clock from then.
            let halted = self.shared.halted_at.load(std::sync::atomic::Ordering::SeqCst);
            *still = Some(if halted != 0 { halted - 1 } else { self.vm.clock() });
        }
        self.paused_clock = Some(agent::HostClock::now());
        self.state = RunState::Paused;
        Ok(())
    }

    pub fn resume(&mut self) -> Result<()> {
        if self.state != RunState::Paused {
            return Ok(());
        }
        // The host slept while the VM was paused: what the agent service
        // sent when it woke is old by the time the guest reads it.
        if self.paused_clock.take().is_some_and(|mut c| c.jumped().is_some()) {
            self.agent.send(agent::AgentCmd::SyncTime);
        }
        #[cfg(feature = "research")]
        self.research_devices_ran();
        #[cfg(feature = "research")]
        if let Some(clock) = self.research_still_clock.as_mut().and_then(Option::take) {
            self.vm.set_clock(clock);
        }
        self.shared.end_halt();
        for d in &self.devices {
            d.lock().unwrap_or_else(|e| e.into_inner()).resume();
        }
        for v in &self.vcpus {
            v.peer.send(VcpuCmd::Resume)?;
        }
        self.state = RunState::Running;
        Ok(())
    }

    /// Hard reset: like pressing the reset button.
    pub fn reset(&mut self) -> Result<()> {
        self.lifecycle.require_state("reset")?;
        let was_running = self.state == RunState::Running;
        self.pause()?;
        for (d, s) in self.devices.iter().zip(&self.pristine_devices) {
            d.lock().unwrap_or_else(|e| e.into_inner()).reset(s)?;
        }
        self.vm.zero_memory(&self.mem)?;
        if let Some(s) = &self.pristine_irqchip {
            self.vm.restore_irqchip(s)?;
        }
        self.shared.cpus.lock().unwrap_or_else(|e| e.into_inner()).reset();
        let regs = self.boot.load(&self.mem)?;
        for (i, v) in self.vcpus.iter().enumerate() {
            let (tx, rx) = mpsc::channel();
            let r: Option<BootRegs> = if i == 0 { Some(regs.clone()) } else { None };
            v.peer.send(VcpuCmd::Reset(r, tx))?;
            rx.recv_timeout(PAUSE_TIMEOUT).map_err(|_| Error::Timeout)??;
        }
        if was_running {
            self.resume()?;
        }
        Ok(())
    }

    /// Save a full snapshot. The VM keeps running afterwards.
    pub fn snapshot(&mut self, dir: &Path, description: &str) -> Result<()> {
        self.lifecycle.require_state("snapshot")?;
        let was_running = self.state == RunState::Running;
        let parked = self.park_direct3d()?;
        self.pause()?;
        let r = snapshot::save(self, dir, description, snapshot::Kind::Snapshot);
        if parked {
            self.unpark_direct3d();
        }
        if was_running {
            self.resume()?;
        }
        r
    }

    /// Ask for the 3D display back (delivered once the VM runs).
    fn unpark_direct3d(&mut self) {
        for g in &self.gpus {
            g.set_driver_stopped(false);
        }
        self.agent.send(agent::AgentCmd::Gpu3d(true));
    }

    /// Windows' Direct3D state lives on the host GPU and can't be saved.
    /// Have the guest agent turn the 3D display device off first, as in
    /// Device Manager: Windows goes on with its basic display and drops
    /// every Direct3D object; the agent turns it back on when it next
    /// connects, or right after a snapshot. Whether it was parked.
    fn park_direct3d(&mut self) -> Result<bool> {
        let gpus = self.gpus.clone();
        let direct3d = || gpus.iter().any(|g| g.direct3d());
        if !direct3d() || self.state == RunState::Stopped {
            return Ok(false);
        }
        let s = self.agent.status();
        if !s.connected || s.features & vroom_proto::features::GPU3D == 0 {
            return Err(Error::CantSave(
                "Windows draws with Direct3D, and its vroom agent can't turn 3D off for the save (not running, or too old). Update the vroom tools in Windows".into(),
            ));
        }
        // A paused guest can't do it: let it run for that (the caller
        // pauses it again to save).
        let paused = self.state == RunState::Paused;
        if paused {
            self.resume()?;
        }
        log::info!("turning the guest's 3D display off for the save");
        self.agent.send(agent::AgentCmd::Gpu3d(false));
        let deadline = Instant::now() + PARK_TIMEOUT;
        let mut off_since = None;
        let mut dropping = false;
        loop {
            let off = self.agent.status().gpu3d == Some(false);
            if off && !direct3d() {
                break;
            }
            // Off, the driver is stopped and resets the GPU when it starts
            // again: what it didn't destroy is nobody's. Windows destroys a
            // process's contexts after the driver can no longer send that
            // (a suspend waited for them in vain), and the process may be
            // stuck waiting on them: drop them, which tells it so.
            if off && !dropping && off_since.get_or_insert_with(Instant::now).elapsed() > PARK_LEFTOVERS {
                log::info!("the guest's 3D driver stopped with Direct3D contexts left: dropping them");
                for g in &self.gpus {
                    g.set_driver_stopped(true);
                }
                dropping = true;
            }
            if Instant::now() > deadline {
                self.unpark_direct3d();
                if paused {
                    self.pause()?;
                }
                return Err(Error::CantSave("Windows didn't turn its 3D display off in time".into()));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        // Let Windows finish moving to its basic display before we freeze it.
        std::thread::sleep(PARK_SETTLE);
        Ok(true)
    }

    /// Snapshot then stop: the VM can be resumed later with
    /// [`StartMode::Restore`]. This is "suspend to disk".
    /// Borrows the VM so rejecting an unsupported suspend leaves it running.
    pub fn suspend(&mut self, dir: &Path) -> Result<()> {
        self.suspend_in_place(dir)
    }

    /// Like [`suspend`], for callers that keep the handle. On error the
    /// VM is left paused, not stopped, if saving fails. An unsupported policy
    /// is rejected before changing the VM state.
    pub fn suspend_in_place(&mut self, dir: &Path) -> Result<()> {
        self.lifecycle.require_state("suspend")?;
        let parked = self.park_direct3d()?;
        self.pause()?;
        if let Err(e) = snapshot::save(self, dir, "suspend", snapshot::Kind::Suspend) {
            if parked {
                self.unpark_direct3d();
            }
            return Err(e);
        }
        self.shutdown();
        Ok(())
    }

    /// Tear everything down. vCPUs are destroyed on their own threads.
    pub fn shutdown(&mut self) {
        let _ = self.shutdown_checked();
    }

    /// Stop and join every worker, reporting a caught join panic after teardown.
    /// With panic=abort, a worker panic instead terminates the whole process.
    /// A successful host stop does not mean the guest OS powered itself off.
    /// Like `shutdown`, a stuck backend requires a supervising process timeout.
    pub fn shutdown_checked(&mut self) -> Result<()> {
        self.agent.send(agent::AgentCmd::Stop);
        self.disks.flush_all();
        if let Some(v) = &self.viewer {
            v.send(&vroom_display::ToViewer::Closed);
        }
        for v in &self.vcpus {
            let _ = v.peer.send(VcpuCmd::Stop);
        }
        let mut first_error = None;
        for v in &mut self.vcpus {
            if let Err(error) = v.join_checked() {
                if first_error.is_none() { first_error = Some(error); }
            }
        }
        if let Some(d) = &self.display {
            d.stop();
        }
        self.state = RunState::Stopped;
        first_error.map_or(Ok(()), Err)
    }
}

/// Whether a VM can start from snapshot `dir`: its manifest and saved VM
/// file read, and its disk layers are as they were saved.
pub fn check_snapshot(dir: &Path) -> Result<()> {
    snapshot::saved_config(dir)?;
    snapshot::disk_plan(dir)?;
    Ok(())
}

impl Drop for Vmm {
    fn drop(&mut self) {
        if self.state != RunState::Stopped {
            self.shutdown();
        }
    }
}

#[cfg(feature = "research")]
/// Send every vCPU a command and collect the answers in order.
fn ask_vcpus<T>(vcpus: &[vcpu::VcpuHandle], command: impl Fn(mpsc::Sender<Result<T>>) -> VcpuCmd) -> Result<Vec<T>> {
    let mut out = Vec::with_capacity(vcpus.len());
    for v in vcpus {
        let (tx, rx) = mpsc::channel();
        v.peer.send(command(tx))?;
        out.push(rx.recv_timeout(PAUSE_TIMEOUT).map_err(|_| Error::Timeout)??);
    }
    Ok(out)
}

/// The VM's hardware UUID (SMBIOS): random once, then kept in the state
/// dir. Guests key activation and hardware ids on it.
fn machine_uuid(state_dir: &Path) -> Result<[u8; 16]> {
    let path = state_dir.join("uuid");
    // The sandboxed VMM can write the state dir: no links, no FIFOs.
    if let Ok(s) = state::hostile::read_small(&path, 64) {
        let hex: String = s.iter().map(|&b| b as char).filter(|c| c.is_ascii_hexdigit()).collect();
        if hex.len() == 32 {
            let mut u = [0u8; 16];
            for (i, b) in u.iter_mut().enumerate() {
                *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap_or(0);
            }
            return Ok(u);
        }
    }
    let mut u = [0u8; 16];
    std::fs::File::open("/dev/urandom").and_then(|mut f| std::io::Read::read_exact(&mut f, &mut u))?;
    u[6] = (u[6] & 0x0f) | 0x40; // version 4
    u[8] = (u[8] & 0x3f) | 0x80; // variant 1
    std::fs::create_dir_all(state_dir)?;
    let hex: String = u.iter().map(|b| format!("{b:02x}")).collect();
    let text = format!("{}-{}-{}-{}-{}\n", &hex[0..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..]);
    state::hostile::write_atomic(&path, text.as_bytes(), 0o600)?;
    Ok(u)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_planted_uuid_link_is_not_followed() {
        let t = tempfile::tempdir().unwrap();
        let victim = t.path().join("victim");
        std::fs::write(&victim, "0123456789abcdef0123456789abcdef").unwrap();
        let state = t.path().join("vm.state");
        std::fs::create_dir(&state).unwrap();
        std::os::unix::fs::symlink(&victim, state.join("uuid")).unwrap();
        let u = machine_uuid(&state).unwrap();
        assert_ne!(u[..4], [0x01, 0x23, 0x45, 0x67], "read through the link");
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "0123456789abcdef0123456789abcdef", "wrote through the link");
        assert_eq!(machine_uuid(&state).unwrap(), u, "kept in a file of its own");
    }

    #[test]
    fn a_save_gets_no_more_host_access_than_the_file() {
        let base = || {
            let mut c = VmConfig::from_toml("name='t'\ncpus=1\nmemory_mib=64\n[boot]\ntype='kernel'\nkernel='/k'\n[[disk]]\npath='/vm/disk.qcow2'\nformat='qcow2'\n").unwrap();
            c.shares = vec![vroom_config::Share { path: "/home/me/work".into(), tag: "work".into(), readonly: true }];
            c
        };
        let now = base();
        // Unchanged: the file's own.
        let (c, gone) = restore_hardware(now.clone(), &base()).unwrap();
        assert_eq!(c, now);
        assert!(gone.is_empty());
        // A forged save: another folder (writable) under the same tag, an
        // extra share, a kernel elsewhere, a USB device: the file's, or nothing.
        let mut forged = base();
        forged.shares[0] = vroom_config::Share { path: "/".into(), tag: "work".into(), readonly: false };
        forged.shares.push(vroom_config::Share { path: "/home/me/.ssh".into(), tag: "x".into(), readonly: false });
        forged.boot = vroom_config::Boot::Kernel { kernel: "/etc/passwd".into(), initrd: None, cmdline: String::new(), bootconfig: None };
        forged.usb.push(vroom_config::Usb { id: "05ac:1234".into(), serial: None, name: None, mode: Default::default(), readonly: false });
        let (c, gone) = restore_hardware(now.clone(), &forged).unwrap();
        assert_eq!(c.shares, now.shares);
        assert_eq!(c.boot, now.boot);
        assert!(c.usb.is_empty());
        assert_eq!(gone.iter().map(|(i, s)| (*i, s.tag.as_str())).collect::<Vec<_>>(), [(1, "x")], "served empty, not from the save");
        // Another disk image, or more disks: refused.
        let mut forged = base();
        forged.disks[0].path = "/home/me/.ssh/id_ed25519".into();
        let e = restore_hardware(now.clone(), &forged).unwrap_err().to_string();
        assert!(e.contains("disk 1") && e.contains("--fresh"), "{e}");
        let mut forged = base();
        forged.disks.push(forged.disks[0].clone());
        assert!(restore_hardware(now.clone(), &forged).is_err());
        // Another backing file for the image: refused.
        let mut forged = base();
        forged.disks[0].backing = Some("/home/me/.ssh/id_ed25519".into());
        assert!(restore_hardware(now.clone(), &forged).is_err());
        // More CPUs or memory than the file: refused; fewer: the save's.
        for f in [|c: &mut VmConfig| c.cpus = 2, |c: &mut VmConfig| c.memory_mib = 128] {
            let mut forged = base();
            f(&mut forged);
            assert!(restore_hardware(now.clone(), &forged).is_err(), "{forged:?}");
            let (c, _) = restore_hardware(forged.clone(), &now).unwrap();
            assert_eq!((c.cpus, c.memory_mib), (1, 64));
        }
        // Values the file could never have: refused.
        let invalid: [fn(&mut VmConfig); 3] = [|c| c.display.monitors = 0, |c| c.display.monitors = 99, |c| c.memory_mib = 1];
        for f in invalid {
            let mut forged = base();
            f(&mut forged);
            assert!(restore_hardware(now.clone(), &forged).is_err(), "{forged:?}");
        }
        // Opt-ins the file doesn't have.
        let opt_ins: [fn(&mut VmConfig); 9] = [
            |c| c.audio.input = true,
            |c| c.audio.output = true,
            |c| c.camera = true,
            |c| c.tpm = true,
            |c| c.nested = true,
            |c| c.display.video_decode = true,
            |c| c.display.video_encode = true,
            |c| c.display.gpu = vroom_config::Gpu::Virtio3d,
            |c| c.identity.gl_renderer = Some("x".into()),
        ];
        for f in opt_ins {
            let mut forged = base();
            f(&mut forged);
            assert!(restore_hardware(now.clone(), &forged).is_err(), "{forged:?}");
            // With the file allowing it, it comes back.
            let mut allowed = base();
            f(&mut allowed);
            assert!(restore_hardware(allowed, &forged).is_ok());
        }
        // 3D with OpenGL in the save, the file Vulkan only.
        let mut forged = base();
        forged.display.gpu = vroom_config::Gpu::Virtio3d;
        let mut file = forged.clone();
        file.display.opengl = false;
        assert!(restore_hardware(file.clone(), &forged).is_err());
        // The other way round: the save's (less).
        let (c, _) = restore_hardware(forged.clone(), &file).unwrap();
        assert!(!c.display.opengl);
    }

    #[test]
    fn folders_the_saved_hardware_hasnt() {
        let cfg = |tags: &[&str]| {
            let mut c = VmConfig::from_toml("name='t'\ncpus=1\nmemory_mib=64\n[boot]\ntype='kernel'\nkernel='k'\n").unwrap();
            c.shares = tags.iter().map(|t| vroom_config::Share { path: format!("/tmp/{t}").into(), tag: t.to_string(), readonly: true }).collect();
            c
        };
        let saved = cfg(&["boot"]);
        let tags = |v: Vec<vroom_config::Share>| v.into_iter().map(|s| s.tag).collect::<Vec<_>>();
        assert_eq!(tags(later_shares(&cfg(&["boot", "live"]), &saved)), ["live"], "shared while it ran");
        assert!(later_shares(&cfg(&["boot"]), &saved).is_empty(), "nothing new");
        assert!(later_shares(&cfg(&[]), &saved).is_empty(), "removed: the saved device stays until a restart");
        // The resumed VM keeps the saved device; the new folder is extra.
        assert_eq!(tags(restore_hardware(cfg(&["boot", "live"]), &saved).unwrap().0.shares), ["boot"]);
    }
}
