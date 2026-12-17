//! Android board profile (`os = "android"`): Cuttlefish's hvc consoles,
//! as its QEMU launcher sets them up, and its bootconfig.
//!
//! The vroom guest agent doesn't exist there: the VM has none (see
//! `machine::build`), nothing waits for one. The clipboard goes over
//! adb instead ([`clipboard_agent`]).

use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use vroom_virtio::devices::console::{LogFile, PortSpec, Sink, LOG_CAP};

use crate::{Error, Result};

/// hvc ports the Android VM's console device has, all console ports.
pub const HVC_PORTS: usize = 32;

/// What the host does with one hvc port's output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HvcRole {
    /// Appended to `<state dir>/android/<file>`, capped at [`LOG_CAP`].
    Log(&'static str),
    /// Dropped; the guest reads nothing.
    Null,
    /// Answered by a [`Responder`] thread.
    Answer(Answerer),
    /// Android's `console` service (a shell; userdebug) when the VMM sets
    /// `androidboot.console` ([`Provision`] with a camera): see [`Console`].
    /// Else as `Null`.
    Console,
}

/// hvcN: (Cuttlefish's use of it, what vroom does with it). To serve a
/// port later (keymint, gatekeeper...), give it an [`Answerer`].
pub const HVC: [(&str, HvcRole); HVC_PORTS] = [
    ("kernel log", HvcRole::Log("kernel.log")),
    ("serial console", HvcRole::Console),
    ("logcat", HvcRole::Log("logcat.log")),
    ("keymaster", HvcRole::Null),
    ("gatekeeper", HvcRole::Null),
    ("bt", HvcRole::Null),
    ("gnss", HvcRole::Null),
    ("location", HvcRole::Null),
    ("confirmationui", HvcRole::Null),
    ("uwb", HvcRole::Null),
    ("oemlock", HvcRole::Answer(Answerer::OemLock)),
    ("keymint", HvcRole::Null),
    ("nfc", HvcRole::Null),
    ("weaver", HvcRole::Null),
    ("mcu control", HvcRole::Null),
    ("mcu uart", HvcRole::Null),
    ("ti50", HvcRole::Null),
    ("jcardsim", HvcRole::Null),
    ("sensors control", HvcRole::Answer(Answerer::Sensors)),
    ("sensors data", HvcRole::Null),
    ("unused", HvcRole::Null),
    ("unused", HvcRole::Null),
    ("unused", HvcRole::Null),
    ("unused", HvcRole::Null),
    ("unused", HvcRole::Null),
    ("unused", HvcRole::Null),
    ("unused", HvcRole::Null),
    ("unused", HvcRole::Null),
    ("unused", HvcRole::Null),
    ("unused", HvcRole::Null),
    ("unused", HvcRole::Null),
    ("unused", HvcRole::Null),
];

/// Where the log ports' files go: `<state dir>/android`.
pub fn log_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("android")
}

/// The console device's ports, the log files opened (before the sandbox;
/// they are in the state dir, which it lets the VMM write anyway).
/// `watch`: hvc0 (the kernel log, init's words) also goes through it.
pub fn hvc_ports(state_dir: &Path, watch: Option<Arc<Provision>>) -> Result<Vec<PortSpec>> {
    let dir = log_dir(state_dir);
    crate::state::hostile::ensure_dir(&dir, 0o700).map_err(|e| Error::Setup(format!("{}: {e}", dir.display())))?;
    let mut kernel = watch.clone();
    HVC.iter()
        .enumerate()
        .map(|(i, (_, role))| {
            let sink = match role {
                HvcRole::Null => Sink::Null,
                HvcRole::Console => match &watch {
                    Some(p) if p.camera => {
                        let (host, dev) = UnixStream::pair().map_err(|e| Error::Setup(format!("hvc{i}: {e}")))?;
                        let c = Console { p: p.clone(), tail: Vec::new() };
                        std::thread::Builder::new()
                            .name(format!("hvc{i}"))
                            .spawn(move || c.serve(host))
                            .map_err(|e| Error::Setup(format!("hvc{i}: {e}")))?;
                        Sink::Pipe(dev)
                    }
                    _ => Sink::Null,
                },
                HvcRole::Answer(a) => {
                    let (host, dev) = UnixStream::pair().map_err(|e| Error::Setup(format!("hvc{i}: {e}")))?;
                    let mut r = Responder::new(*a);
                    std::thread::Builder::new()
                        .name(format!("hvc{i}"))
                        .spawn(move || r.serve(host))
                        .map_err(|e| Error::Setup(format!("hvc{i}: {e}")))?;
                    Sink::Pipe(dev)
                }
                HvcRole::Log(name) => {
                    let p = dir.join(name);
                    let f = open_log(&p).map_err(|e| Error::Setup(format!("{}: {e}", p.display())))?;
                    match (i, kernel.take()) {
                        (0, Some(w)) => {
                            let (host, dev) = UnixStream::pair().map_err(|e| Error::Setup(format!("hvc{i}: {e}")))?;
                            let len = f.metadata().map_err(|e| Error::Setup(format!("{}: {e}", p.display())))?.len();
                            let mut log = Watched { file: f, len, cap: LOG_CAP, tail: Vec::new() };
                            std::thread::Builder::new()
                                .name(format!("hvc{i}"))
                                .spawn(move || log.serve(host, &w))
                                .map_err(|e| Error::Setup(format!("hvc{i}: {e}")))?;
                            Sink::Pipe(dev)
                        }
                        _ => Sink::File(LogFile::new(f, LOG_CAP).map_err(|e| Error::Setup(format!("{}: {e}", p.display())))?),
                    }
                }
            };
            Ok(PortSpec::console(sink))
        })
        .collect()
}

/// What the console shell runs on a boot without vroom's init script (a
/// new VM's first, a wiped `/metadata`): camera.sh's restart, as soon as
/// the HAL and cameraserver run. adb can't do it then: adbd's TCP waits
/// for system_server, which a hung camera holds up for ~3 min. Then the
/// shell sleeps (no prompt: nothing more is sent until the next boot).
/// No guest output is parsed beyond the prompt.
const CONSOLE_HEAL: &str = "su 0 sh -c 'h=vendor.camera.provider-virtio-media; until [ \"$(getprop init.svc.$h)\" = running ] && [ \"$(getprop init.svc.cameraserver)\" = running ]; do sleep 0.2; done; sleep 1; stop cameraserver; stop $h; start $h; sleep 2; start cameraserver' </dev/null >/dev/null 2>&1; exec sleep 2147483647\n";

/// hvc1: Android's console shell. At its prompt, on a boot without
/// vroom's init script, heals the camera ([`CONSOLE_HEAL`]).
struct Console {
    p: Arc<Provision>,
    tail: Vec<u8>,
}

impl Console {
    const PROMPT: &'static [u8] = b":/ $ ";

    fn serve(mut self, mut s: UnixStream) {
        let mut buf = [0u8; 4096];
        loop {
            let n = match s.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            self.tail.extend_from_slice(&buf[..n]);
            let hit = self.tail.windows(Self::PROMPT.len()).any(|w| w == Self::PROMPT);
            let keep = Self::PROMPT.len() - 1;
            if hit {
                self.tail.clear();
            } else if self.tail.len() > keep {
                self.tail.drain(..self.tail.len() - keep);
            }
            if hit && !self.p.on() {
                log::info!("android: first boot without vroom's init script: camera restart from the console");
                if s.write_all(CONSOLE_HEAL.as_bytes()).is_err() {
                    return;
                }
            }
        }
    }
}

/// The kernel log port: appended to its file as `LogFile` does (emptied
/// at the cap), and read for init's complaint that vroom's init script
/// is missing.
struct Watched {
    file: File,
    len: u64,
    cap: u64,
    /// The end of what came before: a line cut between two reads.
    tail: Vec<u8>,
}

impl Watched {
    fn append(&mut self, data: &[u8]) -> std::io::Result<()> {
        let data = &data[..data.len().min(self.cap as usize / 2)];
        if self.len + data.len() as u64 > self.cap {
            self.file.set_len(0)?;
            let note = format!("[vroom: log emptied at {} MiB]\n", self.cap >> 20);
            self.file.write_all(note.as_bytes())?;
            self.len = note.len() as u64;
        }
        self.file.write_all(data)?;
        self.len += data.len() as u64;
        Ok(())
    }

    /// Whether `data` (with what came before) has `needle`.
    fn saw(&mut self, data: &[u8], needle: &[u8]) -> bool {
        self.tail.extend_from_slice(data);
        let hit = self.tail.windows(needle.len()).any(|w| w == needle);
        let keep = needle.len().saturating_sub(1);
        if self.tail.len() > keep {
            self.tail.drain(..self.tail.len() - keep);
        }
        hit
    }

    fn serve(&mut self, mut s: UnixStream, p: &Provision) {
        let needle = vroom_tools::android::provision::init_rc_missing_line();
        let mut b = [0u8; 16 << 10];
        let mut recovery_said = false;
        loop {
            match s.read(&mut b) {
                Ok(0) => return,
                Ok(n) => {
                    if let Err(e) = self.append(&b[..n]) {
                        log::warn!("android: kernel log: {e}");
                    }
                    if self.saw(&b[..n], needle.as_bytes()) {
                        p.init_rc_missing();
                    }
                    // init gave up on userdata (its key in /metadata gone,
                    // say): a phone would offer a factory reset in recovery.
                    if !recovery_said && b[..n].windows(RECOVERY.len()).any(|w| w == RECOVERY.as_bytes()) {
                        recovery_said = true;
                        log::warn!("android: Android asks for recovery (see android/kernel.log: \"{RECOVERY}\"); vroom boots it normally again. init_user0_failed: userdata can't be decrypted (its key in /metadata is gone): only a new VM helps");
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return,
            }
        }
    }
}

/// init's line when it wants recovery (Cuttlefish's own launcher would
/// boot it; vroom has none).
const RECOVERY: &str = "Rebooting into recovery";

/// vroom's files on the device (vroom_tools::android::provision) and
/// whether the bootconfig names its init script. Set once the VMM put
/// the files there (kept in `<state>/android/provisioned` for the next
/// start); cleared, and the VM reset, when init says the script is
/// missing (`/metadata` wiped): else init would have no actions at all
/// and the VM would never boot.
pub(crate) struct Provision {
    /// `[virtual_camera]`: the console heals the camera on boots without
    /// the init script ([`Console`]).
    camera: bool,
    on: std::sync::atomic::AtomicBool,
    marker: PathBuf,
    reset: std::sync::Mutex<Option<std::sync::mpsc::Sender<crate::vcpu::VmEvent>>>,
}

impl Provision {
    pub fn new(state_dir: &Path, events: std::sync::mpsc::Sender<crate::vcpu::VmEvent>, camera: bool) -> Arc<Provision> {
        let marker = log_dir(state_dir).join("provisioned");
        let on = crate::state::hostile::plain_file(&marker);
        Arc::new(Provision { camera, on: on.into(), marker, reset: std::sync::Mutex::new(Some(events)) })
    }

    pub fn on(&self) -> bool {
        self.on.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The files are on the device: name the script from the next boot.
    fn installed(&self) {
        if !self.on.swap(true, std::sync::atomic::Ordering::SeqCst) {
            let v = format!("{}\n", vroom_tools::android::provision::VERSION);
            if let Err(e) = crate::state::hostile::write_atomic(&self.marker, v.as_bytes(), 0o600) {
                log::warn!("android: {}: {e}", self.marker.display());
            }
        }
    }

    /// A bootconfig file that had the key (`vroom android ca` wrote it
    /// before the VMM took it over): the files were there.
    fn file_had_key(&self) {
        self.on.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// init can't read the script: boot again without it.
    fn init_rc_missing(&self) {
        if !self.on.swap(false, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let _ = std::fs::remove_file(&self.marker);
        log::warn!(
            "android: init can't read {} (/metadata wiped?): rebooting without it; vroom puts it back once Android is up",
            vroom_tools::android::provision::INIT_RC
        );
        if let Some(tx) = self.reset.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            let _ = tx.send(crate::vcpu::VmEvent::Reset);
        }
    }
}

/// Keep vroom's files on the device: once per guest boot, after
/// `sys.boot_completed`, over the VM's adb forward (the sandbox allows
/// that port). Quiet unless something changes.
pub(crate) fn provisioner(config: &vroom_config::VmConfig, p: Arc<Provision>) {
    let addr = match vroom_tools::android::adb::target::adb_addr(config) {
        Ok(a) => a,
        Err(e) => {
            log::info!("android: no provisioning (camera fix, CA hook): {e}");
            return;
        }
    };
    let camera = config.virtual_camera.is_some();
    let r = std::thread::Builder::new().name("android-provision".into()).spawn(move || provision_loop(addr, &p, camera));
    if let Err(e) = r {
        log::warn!("android: no provisioning: {e}");
    }
}

fn provision_loop(addr: std::net::SocketAddr, p: &Provision, camera: bool) {
    use std::time::{Duration, Instant};
    use vroom_tools::android::{adb, provision};
    let limits = adb::Limits { connect: Duration::from_secs(5), idle: Duration::from_secs(30), buffer: 1 << 20 };
    let mut done = String::new();
    let mut said = String::new();
    let mut say = |s: String, warn: bool| {
        if s != said {
            if warn {
                log::warn!("android: {s}");
            } else {
                log::info!("android: {s}");
            }
            said = s;
        }
    };
    let hal = provision::CAMERA_HAL;
    let ask = format!(
        "cat /proc/sys/kernel/random/boot_id; getprop sys.boot_completed; getprop ro.boot.init_rc; getprop init.svc.{hal}; getprop init.svc.cameraserver"
    );
    loop {
        let mut d = match adb::wait_ready(addr, limits, Duration::from_secs(30)) {
            Ok(d) => d,
            Err(_) => {
                std::thread::sleep(Duration::from_secs(2));
                continue;
            }
        };
        let st = d.shell(&ask, limits.idle, 1024).map(|o| o.stdout_text()).unwrap_or_default();
        let st: Vec<&str> = st.lines().map(str::trim).collect();
        let at = |i: usize| st.get(i).copied().unwrap_or("");
        let boot = at(0).to_string();
        if boot.is_empty() {
            std::thread::sleep(Duration::from_secs(2));
            continue;
        }
        if boot != done {
            // Once booted; or, on a boot without vroom's init script (the
            // first), as soon as the camera HAL and cameraserver run: a
            // hung camera holds the boot itself up (system_server waits on
            // cameraserver until its watchdog fires, ~3 min).
            let early = camera && at(2) != provision::INIT_RC && at(3) == "running" && at(4) == "running";
            if at(1) != "1" && !early {
                std::thread::sleep(Duration::from_secs(1));
                continue;
            }
            match provision::apply(&mut d, camera) {
                Ok(r) => {
                    p.installed();
                    done = boot.clone();
                    let mut s = format!("vroom's files (v{}) on the device", provision::VERSION);
                    if r.changed > 0 {
                        s += &format!(", {} written", r.changed);
                    }
                    s += if r.active { "; its init script runs" } else { "; its init script runs from the next boot" };
                    if r.camera_now {
                        s += "; camera HAL restarted now";
                    }
                    say(s, false);
                }
                Err(adb::Error::Failed(e)) if e.contains("debuggable") => {
                    say(format!("no provisioning (camera fix, CA hook): {e}"), true);
                    return;
                }
                Err(e) => {
                    say(format!("provisioning failed ({e}); trying again"), true);
                    std::thread::sleep(Duration::from_secs(10));
                    continue;
                }
            }
        }
        // Wait on one shell stream until it ends: a guest reboot, adbd
        // restarting (`adb root`), suspend/restore cutting the forward.
        let Ok(mut s) = d.open("shell:while sleep 10; do echo; done") else {
            std::thread::sleep(Duration::from_secs(5));
            continue;
        };
        while let Ok(adb::Got::Data(_)) = s.read_until(Instant::now() + Duration::from_secs(30)) {}
    }
}

/// Which Cuttlefish host service an [`HvcRole::Answer`] port stands in for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answerer {
    /// Sensors control (hvc18): "no sensors". Without an answer the
    /// sensors HAL never registers and system_server waits for it.
    Sensors,
    /// OEM lock (hvc10): kept in memory. Without one OemLockService calls hang.
    OemLock,
}

/// Frames are Cuttlefish's `transport::RawMessage`, little endian:
/// `u32 command | is_response << 31`, `u32 payload size`, payload.
const HEADER: usize = 8;
const RESPONSE: u32 = 1 << 31;
/// Biggest payload taken. The guest sends a few dozen bytes; a bigger
/// size is junk, and everything buffered is dropped.
const PAYLOAD_MAX: usize = 4096;
/// The sensors HAL reads this as the mask of sensors present: none.
const SENSORS_MASK: &[u8] = b"0\n";
/// `kUpdateHal` in the HAL's proxy; it doesn't check the command.
const SENSORS_UPDATE: u32 = 1;

/// Answers one hvc port's frames. Guest bytes in, bytes for the guest
/// out; the buffer never holds more than one frame.
#[derive(Debug)]
pub struct Responder {
    what: Answerer,
    buf: Vec<u8>,
    /// OEM lock: allowed by carrier, by device, allowed, locked.
    oem: [bool; 4],
}

impl Responder {
    pub fn new(what: Answerer) -> Self {
        Responder { what, buf: Vec::new(), oem: [true, false, false, false] }
    }

    /// Take guest bytes; return what to send back.
    pub fn feed(&mut self, mut data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        while !data.is_empty() {
            let want = match self.frame_len() {
                Some(n) => n,
                None => HEADER,
            };
            let take = want.saturating_sub(self.buf.len()).min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            match self.frame_len() {
                // Junk size: drop it all, start again with what follows.
                None if self.buf.len() >= HEADER => self.buf.clear(),
                Some(n) if self.buf.len() == n => {
                    let word = u32::from_le_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]);
                    let f = std::mem::take(&mut self.buf);
                    out.extend(self.answer(word & !RESPONSE, &f[HEADER..]));
                }
                _ => {}
            }
        }
        out
    }

    /// The whole frame's length once the header is in, if the size is sane.
    fn frame_len(&self) -> Option<usize> {
        let h = self.buf.get(..HEADER)?;
        let size = u32::from_le_bytes([h[4], h[5], h[6], h[7]]) as usize;
        (size <= PAYLOAD_MAX).then_some(HEADER + size)
    }

    fn answer(&mut self, cmd: u32, payload: &[u8]) -> Vec<u8> {
        match self.what {
            // "time:<n>", "set-delay:<ms>": nothing to say.
            Answerer::Sensors if payload.starts_with(b"list-sensors") => frame(SENSORS_UPDATE, SENSORS_MASK),
            Answerer::Sensors => Vec::new(),
            Answerer::OemLock => {
                // Empty payload: get; one byte: set. 2 (allowed) is derived.
                let i = cmd as usize;
                if payload.len() == 1 && matches!(i, 0 | 1 | 3) {
                    self.oem[i] = payload[0] != 0;
                }
                self.oem[2] = self.oem[0] && self.oem[1];
                let v = self.oem.get(i).copied().unwrap_or(false);
                frame(cmd, &[v as u8])
            }
        }
    }

    /// Read the guest's bytes, answer, until the device end closes.
    fn serve(&mut self, mut s: UnixStream) {
        let mut b = [0u8; 4096];
        loop {
            match s.read(&mut b) {
                Ok(0) => return,
                Ok(n) => {
                    let out = self.feed(&b[..n]);
                    if !out.is_empty() && s.write_all(&out).is_err() {
                        return;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return,
            }
        }
    }
}

fn frame(cmd: u32, payload: &[u8]) -> Vec<u8> {
    let mut v = (cmd | RESPONSE).to_le_bytes().to_vec();
    v.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    v.extend_from_slice(payload);
    v
}

/// A log file in the state dir, for appending. The sandboxed VMM could
/// have put a link or a hard link to another file there: neither is
/// followed or written.
fn open_log(p: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let f = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)?;
    let m = f.metadata()?;
    if !m.is_file() || m.nlink() != 1 {
        return Err(std::io::Error::other("not a plain file"));
    }
    Ok(f)
}

/// The touchscreen's name. Not Cuttlefish's: its idc file pins the
/// touchscreen to crosvm's display ID (`touch.displayId`, from its EDID),
/// which ours isn't, and Android then drops every touch (mapper mode
/// DISABLED). `INPUT_PROP_DIRECT` alone makes it an internal touchscreen.
pub const TOUCH_NAME: &str = "vroom Touchscreen";

/// Most bytes a bootconfig file may have.
pub const BOOTCONFIG_MAX: u64 = vroom_arch::bootconfig::DATA_MAX as u64;

/// The VM file's `[audio]` for Cuttlefish's audio HAL, appended to the
/// bootconfig text (`:=` overrides the file's value; the file can't know
/// whether the VM has a sound card this start). Without a card the HAL
/// must drop output and fake input; with one it uses card 0 (virtio-snd).
pub fn audio_overrides(text: &mut Vec<u8>, output: bool, input: bool) {
    if !text.is_empty() && !text.ends_with(b"\n") {
        text.push(b'\n');
    }
    let line = |k: &str, v: bool| format!("androidboot.audio.tinyalsa.{k} := {v}\n");
    text.extend_from_slice(line("ignore_output", !output).as_bytes());
    text.extend_from_slice(line("simulate_input", !input).as_bytes());
}

/// The bootconfig appended to the initrd at each (re)boot. Read again
/// each time: a change (`vroom android ca` sets `androidboot.init_rc`)
/// applies at the guest's next reboot, not only at the VM's next start.
pub(crate) struct Bootconfig {
    path: PathBuf,
    /// `[audio]` output, input; Some for Android guests.
    audio: Option<(bool, bool)>,
    /// Android: whether to name vroom's init script. The file's own
    /// `androidboot.init_rc` lines are dropped (the VMM decides).
    provision: Option<Arc<Provision>>,
    /// What was read last: used if the file can't be read at a reboot.
    last: std::sync::Mutex<Vec<u8>>,
}

impl Bootconfig {
    pub fn new(path: &Path, audio: Option<(bool, bool)>, provision: Option<Arc<Provision>>) -> Result<Bootconfig> {
        let b = Bootconfig { path: path.to_path_buf(), audio, provision, last: std::sync::Mutex::new(Vec::new()) };
        if let Some(p) = &b.provision {
            if std::fs::read(path).is_ok_and(|t| vroom_tools::android::provision::has_boot_key(&t)) {
                p.file_had_key();
            }
        }
        let text = b.read()?;
        vroom_arch::bootconfig::append(&mut Vec::new(), &text).map_err(|e| Error::Setup(format!("{}: {e}", path.display())))?;
        *b.last.lock().unwrap_or_else(|e| e.into_inner()) = text;
        Ok(b)
    }

    fn read(&self) -> Result<Vec<u8>> {
        let p = &self.path;
        let mut f = File::open(p).map_err(|e| Error::Setup(format!("bootconfig {}: {e}", p.display())))?;
        let mut text = Vec::new();
        (&mut f).take(BOOTCONFIG_MAX + 1).read_to_end(&mut text).map_err(|e| Error::Setup(format!("bootconfig {}: {e}", p.display())))?;
        if text.len() as u64 > BOOTCONFIG_MAX {
            return Err(Error::Setup(format!("bootconfig {} too large", p.display())));
        }
        if let Some(p) = &self.provision {
            use vroom_tools::android::provision::{strip_boot_key, BOOT_KEY, INIT_RC};
            text = strip_boot_key(&text);
            if p.on() {
                if !text.is_empty() && !text.ends_with(b"\n") {
                    text.push(b'\n');
                }
                text.extend_from_slice(format!("{BOOT_KEY} = {INIT_RC}\n").as_bytes());
            }
            // The console shell on hvc1 (see Console), unless the file names one.
            if p.camera && !String::from_utf8_lossy(&text).lines().any(|l| l.split(['=', ':']).next().map(str::trim) == Some("androidboot.console")) {
                if !text.is_empty() && !text.ends_with(b"\n") {
                    text.push(b'\n');
                }
                text.extend_from_slice(b"androidboot.console = hvc1\n");
            }
        }
        if let Some((o, i)) = self.audio {
            audio_overrides(&mut text, o, i);
        }
        Ok(text)
    }

    /// `initrd` with the bootconfig as the file says now (if it can't
    /// be read or is bad: as it was last).
    pub fn append_to(&self, initrd: &[u8]) -> Result<Vec<u8>> {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let mut v = initrd.to_vec();
        match self.read() {
            Ok(t) => match vroom_arch::bootconfig::append(&mut v, &t) {
                Ok(()) => {
                    *last = t;
                    return Ok(v);
                }
                Err(e) => log::warn!("bootconfig {}: {e}: booting with the one read before", self.path.display()),
            },
            Err(e) => log::warn!("{e}: booting with the bootconfig read before"),
        }
        v.truncate(initrd.len());
        vroom_arch::bootconfig::append(&mut v, &last).map_err(|e| Error::Setup(format!("bootconfig {}: {e}", self.path.display())))?;
        Ok(v)
    }
}

/// The clipboard for an Android VM: the agent service (its rules: focus,
/// limits, each direction on or off), fed by a thread that speaks the
/// agent protocol on one side and drives the helper dex over adb
/// (vroom_tools::android::clip) on the other. Here, not in a helper
/// process: the VMM owns the port forward; the sandbox lets it reach
/// that one loopback port. None (no agent, as before) without an adb
/// forward, without the helper, or with both directions off.
pub(crate) fn clipboard_agent(config: &vroom_config::VmConfig, clip: Option<Box<dyn crate::agent::ClipboardProvider>>, screen: crate::agent::Screen, why: &'static str) -> Option<crate::agent::Agent> {
    let policy = config.clipboard.clone();
    if !policy.host_to_guest && !policy.guest_to_host {
        return None;
    }
    let addr = match vroom_tools::android::adb::target::adb_addr(config) {
        Ok(a) => a,
        Err(e) => {
            log::info!("android: no clipboard: {e}");
            return None;
        }
    };
    let dex = match vroom_tools::android::clip::helper_dex() {
        Ok(d) => d,
        Err(e) => {
            // One line, said once per start: what is missing, what stops working.
            log::warn!("android: {e}: no clipboard sync (the rest works)");
            return None;
        }
    };
    let (host, ours) = UnixStream::pair().ok()?;
    let max = policy.max_bytes as usize;
    let agent = crate::agent::spawn(host, policy, clip, screen).ok()?;
    std::thread::Builder::new().name("android-clip".into()).spawn(move || clip_bridge(ours, addr, &dex, max)).ok()?;
    log::info!("android: clipboard over adb ({addr})");
    Some(agent.clipboard_only(why))
}

/// Shuttle the clipboard between the agent service (`svc`, the agent
/// protocol) and the device's helper, reconnecting across guest reboots
/// and adbd restarts, until the service goes.
fn clip_bridge(svc: UnixStream, addr: std::net::SocketAddr, dex: &[u8], max: usize) {
    use std::time::{Duration, Instant};
    use vroom_proto::{features, Message};
    use vroom_tools::android::{adb, clip};
    let limits = adb::Limits { connect: Duration::from_secs(5), idle: Duration::from_secs(30), buffer: 2 * clip::FRAME_MAX };
    let mut rx = ServiceRx::new(&svc, max);
    let mut out = match svc.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut send = |m: Message| out.write_all(&m.encode()).is_ok();
    // Host text that came while the device was away: given once it's back.
    let mut pending: Option<String> = None;
    let mut said = String::new();
    let mut say = |s: String| {
        if s != said {
            log::info!("android clipboard: {s}");
            said = s;
        }
    };
    loop {
        if !rx.take(&mut pending) {
            return;
        }
        let mut d = match adb::wait_booted(addr, limits, Duration::from_secs(5)) {
            Ok(d) => d,
            Err(e) => {
                say(format!("waiting for adb ({e})"));
                std::thread::sleep(Duration::from_secs(1));
                continue;
            }
        };
        let mut b = match clip::Bridge::start(&mut d, dex) {
            Ok((b, v)) => {
                say(format!("helper running ({v})"));
                b
            }
            Err(e) => {
                say(format!("helper won't start: {e}"));
                std::thread::sleep(Duration::from_secs(5));
                continue;
            }
        };
        if !send(Message::Hello { features: features::CLIPBOARD_TEXT, agent: "Android clipboard (adb)".into() }) {
            return;
        }
        loop {
            if let Some(t) = pending.take() {
                if b.set(&t).is_err() {
                    break;
                }
            }
            match b.next(Instant::now() + Duration::from_millis(200)) {
                // An emptied clipboard doesn't empty the Mac's.
                Ok(Some(clip::Event::Clip(t))) if !t.is_empty() && t.len() <= max => {
                    if !send(Message::ClipboardText(t)) {
                        return;
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    say(format!("helper gone ({e}); reconnecting"));
                    break;
                }
            }
            if !rx.take(&mut pending) {
                return;
            }
        }
    }
}

/// What the agent service sends the "guest": only clipboard text matters.
struct ServiceRx<'a> {
    s: &'a UnixStream,
    dec: vroom_proto::Decoder,
}

impl<'a> ServiceRx<'a> {
    fn new(s: &'a UnixStream, max: usize) -> Self {
        let _ = s.set_read_timeout(Some(std::time::Duration::from_millis(1)));
        ServiceRx { s, dec: vroom_proto::Decoder::new(max + 4096) }
    }

    /// Read what's there; the latest host text into `pending`. false:
    /// the service is gone.
    fn take(&mut self, pending: &mut Option<String>) -> bool {
        let mut buf = [0u8; 64 << 10];
        loop {
            match (&mut &*self.s).read(&mut buf) {
                Ok(0) => return false,
                Ok(n) => self.dec.push(&buf[..n]),
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted) => break,
                Err(_) => return false,
            }
        }
        loop {
            match self.dec.next() {
                Ok(Some(vroom_proto::Message::ClipboardText(t))) => *pending = Some(t),
                Ok(Some(_)) => {}
                Ok(None) => return true,
                Err(e) => {
                    log::warn!("android clipboard: {e}");
                    return false;
                }
            }
        }
    }
}

/// `cmdline` with `bootconfig` added if it hasn't it: the kernel reads
/// the initrd's bootconfig only when asked (or built to always).
pub fn cmdline_with_bootconfig(cmdline: &str) -> String {
    if cmdline.split_ascii_whitespace().any(|w| w == "bootconfig" || w.starts_with("bootconfig=")) {
        cmdline.to_string()
    } else if cmdline.trim().is_empty() {
        "bootconfig".into()
    } else {
        format!("{} bootconfig", cmdline.trim_end())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootconfig_is_read_at_each_boot() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("bootconfig");
        std::fs::write(&p, "androidboot.a = 1\n").unwrap();
        let b = Bootconfig::new(&p, Some((true, false)), None).unwrap();
        let has = |v: &[u8], s: &str| v.windows(s.len()).any(|w| w == s.as_bytes());
        let one = b.append_to(b"INITRD").unwrap();
        assert!(one.starts_with(b"INITRD") && has(&one, "androidboot.a = 1") && has(&one, "ignore_output := false"));
        std::fs::write(&p, "androidboot.a = 1\nandroidboot.init_rc = /metadata/vroom/init.rc\n").unwrap();
        assert!(has(&b.append_to(b"INITRD").unwrap(), "init_rc"), "a change applies at the next boot");
        std::fs::remove_file(&p).unwrap();
        assert!(has(&b.append_to(b"INITRD").unwrap(), "init_rc"), "gone: the last one read");
        std::fs::write(&p, vec![b'x'; BOOTCONFIG_MAX as usize + 1]).unwrap();
        assert!(has(&b.append_to(b"INITRD").unwrap(), "init_rc"), "too big: the last one read");
        assert!(Bootconfig::new(&p, None, None).is_err());
    }

    #[test]
    fn the_init_script_key_is_the_vmms() {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir(t.path().join("android")).unwrap();
        let p = t.path().join("bootconfig");
        // A key `vroom android ca` wrote before: taken as "the files are there".
        std::fs::write(&p, "androidboot.a = 1\nandroidboot.init_rc = /metadata/vroom/init.rc\n").unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let prov = Provision::new(t.path(), tx, false);
        assert!(!prov.on());
        let b = Bootconfig::new(&p, Some((false, false)), Some(prov.clone())).unwrap();
        assert!(prov.on());
        let count = |v: &[u8]| String::from_utf8_lossy(v).matches("androidboot.init_rc").count();
        assert_eq!(count(&b.append_to(b"I").unwrap()), 1);
        // init says the script is missing: no key, one reset, once.
        let mut w = Watched { file: tempfile::tempfile().unwrap(), len: 0, cap: 1 << 20, tail: Vec::new() };
        let needle = vroom_tools::android::provision::init_rc_missing_line();
        let line = format!("[    0.26][    T1] {needle}: open() failed\n");
        let (a, z) = line.as_bytes().split_at(40);
        assert!(!w.saw(a, needle.as_bytes()));
        assert!(w.saw(z, needle.as_bytes()), "found across two reads");
        assert!(!w.saw(b"init: Parsing file /system/etc/init\n", needle.as_bytes()));
        prov.init_rc_missing();
        prov.init_rc_missing();
        assert!(matches!(rx.try_recv(), Ok(crate::vcpu::VmEvent::Reset)));
        assert!(rx.try_recv().is_err());
        assert_eq!(count(&b.append_to(b"I").unwrap()), 0);
        // Installed again: back, and kept for the next start.
        prov.installed();
        assert_eq!(count(&b.append_to(b"I").unwrap()), 1);
        let (tx, _rx) = std::sync::mpsc::channel();
        assert!(Provision::new(t.path(), tx, false).on());
    }

    #[test]
    fn the_table() {
        assert_eq!(HVC.len(), 32);
        assert_eq!(HVC[0].1, HvcRole::Log("kernel.log"));
        assert_eq!(HVC[2].1, HvcRole::Log("logcat.log"));
        assert_eq!(HVC[10].1, HvcRole::Answer(Answerer::OemLock));
        assert_eq!(HVC[18].1, HvcRole::Answer(Answerer::Sensors));
        assert_eq!(HVC.iter().filter(|h| h.1 != HvcRole::Null).count(), 4);
    }

    fn msg(cmd: u32, payload: &[u8]) -> Vec<u8> {
        let mut v = cmd.to_le_bytes().to_vec();
        v.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn sensors_say_none() {
        let mut r = Responder::new(Answerer::Sensors);
        // What the guest sends at boot (QEMU reference run).
        let mut all = msg(0, b"list-sensors");
        all.extend(msg(0, b"time:1447163166"));
        all.extend(msg(0, b"set-delay:200"));
        assert_eq!(r.feed(&all), [&(1u32 | 1 << 31).to_le_bytes()[..], &2u32.to_le_bytes(), b"0\n"].concat());
        // A byte at a time: the same.
        let mut out = Vec::new();
        for b in msg(0, b"list-sensors") {
            out.extend(r.feed(&[b]));
        }
        assert_eq!(out.len(), 10);
        assert!(r.feed(&msg(0, b"time:1")).is_empty());
    }

    #[test]
    fn oemlock_gets_and_sets() {
        let mut r = Responder::new(Answerer::OemLock);
        let get = |r: &mut Responder, c: u32| r.feed(&msg(c, b""));
        assert_eq!(get(&mut r, 0), msg(1 << 31, &[1]));
        assert_eq!(get(&mut r, 2), msg(2 | 1 << 31, &[0]));
        assert_eq!(r.feed(&msg(1, &[1])), msg(1 | 1 << 31, &[1]));
        assert_eq!(get(&mut r, 2), msg(2 | 1 << 31, &[1]));
        // Unknown command, response bit set by the guest: answered false.
        assert_eq!(get(&mut r, 7 | 1 << 31), msg(7 | 1 << 31, &[0]));
        assert_eq!(get(&mut r, 3), msg(3 | 1 << 31, &[0]));
    }

    #[test]
    fn junk_is_dropped_not_kept() {
        let mut r = Responder::new(Answerer::OemLock);
        // A huge size: nothing buffered, nothing answered; then a frame works.
        assert!(r.feed(&msg(0, b"")[..4].iter().chain(&u32::MAX.to_le_bytes()).copied().collect::<Vec<_>>()).is_empty());
        assert!(r.buf.is_empty());
        assert!(r.feed(&vec![0xff; 1 << 20]).is_empty());
        assert!(r.buf.len() < HEADER);
        r.buf.clear();
        assert_eq!(r.feed(&msg(0, b"")).len(), 9);
        // A long payload within the limit: one answer, buffer empty after.
        assert_eq!(r.feed(&msg(0, &[0; PAYLOAD_MAX])).len(), 9);
        assert!(r.buf.is_empty());
    }

    #[test]
    fn the_thread_answers_over_the_port() {
        let t = tempfile::tempdir().unwrap();
        let mut ports = hvc_ports(t.path(), None).unwrap();
        let Sink::Pipe(mut s) = std::mem::replace(&mut ports[18].sink, Sink::Null) else { panic!("hvc18 not a pipe") };
        s.write_all(&msg(0, b"list-sensors")).unwrap();
        let mut b = [0u8; 10];
        s.read_exact(&mut b).unwrap();
        assert_eq!(&b[8..], b"0\n");
    }

    #[test]
    fn ports_and_their_files() {
        let t = tempfile::tempdir().unwrap();
        let ports = hvc_ports(t.path(), None).unwrap();
        assert_eq!(ports.len(), 32);
        assert!(ports.iter().all(|p| p.console && p.name.is_none()));
        assert!(matches!(ports[0].sink, Sink::File(_)) && matches!(ports[2].sink, Sink::File(_)));
        assert!(matches!(ports[1].sink, Sink::Null) && matches!(ports[31].sink, Sink::Null));
        for f in ["kernel.log", "logcat.log"] {
            assert!(crate::state::hostile::plain_file(&t.path().join("android").join(f)));
        }
        // Again (a restart): the files are kept, appended to.
        std::fs::write(t.path().join("android/kernel.log"), b"before\n").unwrap();
        hvc_ports(t.path(), None).unwrap();
        assert_eq!(std::fs::read(t.path().join("android/kernel.log")).unwrap(), b"before\n");
    }

    #[test]
    fn planted_links_are_refused() {
        let t = tempfile::tempdir().unwrap();
        let victim = t.path().join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        let dir = t.path().join("android");
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(&victim, dir.join("kernel.log")).unwrap();
        assert!(hvc_ports(t.path(), None).is_err());
        std::fs::remove_file(dir.join("kernel.log")).unwrap();
        std::fs::hard_link(&victim, dir.join("kernel.log")).unwrap();
        assert!(hvc_ports(t.path(), None).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        // The dir itself a link elsewhere: refused too.
        let t2 = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(t.path(), t2.path().join("android")).unwrap();
        assert!(hvc_ports(t2.path(), None).is_err());
    }

    #[test]
    fn audio_follows_the_vm_file() {
        let mut t = b"androidboot.audio.tinyalsa.ignore_output = true".to_vec();
        audio_overrides(&mut t, true, false);
        assert_eq!(
            String::from_utf8(t).unwrap(),
            "androidboot.audio.tinyalsa.ignore_output = true\nandroidboot.audio.tinyalsa.ignore_output := false\nandroidboot.audio.tinyalsa.simulate_input := true\n"
        );
        let mut t = Vec::new();
        audio_overrides(&mut t, false, true);
        assert!(t.starts_with(b"androidboot.audio.tinyalsa.ignore_output := true\n"));
    }

    #[test]
    fn bootconfig_on_the_command_line() {
        assert_eq!(cmdline_with_bootconfig(""), "bootconfig");
        assert_eq!(cmdline_with_bootconfig("console=hvc0 "), "console=hvc0 bootconfig");
        assert_eq!(cmdline_with_bootconfig("bootconfig console=hvc0"), "bootconfig console=hvc0");
        assert_eq!(cmdline_with_bootconfig("a nobootconfig"), "a nobootconfig bootconfig");
    }
}
