//! Android windows: the phone's buttons and keys, the mouse as fingers
//! (scroll, pinch), files dropped on the window, the camera menu, and the
//! `vroom android ...` jobs that do the work in the guest.
//!
//! Android has no vroom agent: a scroll is a finger we drag (the VMM only
//! places fingers, `ToVmm::Touch`), a dropped file is ours to send with
//! adb (the bundled CLI, as a subprocess, off the UI thread).

use std::cell::RefCell;
use std::collections::VecDeque;
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command as Proc, Stdio};
use std::rc::{Rc, Weak};
use std::time::{Duration, Instant};

use slint::winit_030::winit::keyboard::KeyCode;
use vroom_display::{CameraCmd, CameraSource, CameraState, ToVmm, TouchPoint, POINTER_MAX};

use super::{with, Console, Io, BTN_LEFT};

// evdev keys Android's Generic.kl maps.
pub(super) const KEY_LEFTCTRL: u16 = 29;
pub(super) const KEY_BACK: u16 = 158;
pub(super) const KEY_HOMEPAGE: u16 = 172;
pub(super) const KEY_APPSELECT: u16 = 0x244;
pub(super) const KEY_MENU: u16 = 139;
pub(super) const KEY_POWER: u16 = 116;
pub(super) const KEY_VOLUMEUP: u16 = 115;
pub(super) const KEY_VOLUMEDOWN: u16 = 114;
const BTN_RIGHT: u16 = 0x111;

/// How long a toolbar button holds its key (a press, not a long press).
const PRESS: Duration = Duration::from_millis(90);
/// Fingers: the scroll's, and the pinch's two (0 is the pointer's).
const SCROLL_FINGER: u8 = 1;
const PINCH_FINGERS: [u8; 2] = [2, 3];
/// No wheel event this long: the scroll's finger lifts. Android takes a
/// finger still for 40 ms as stopped (VelocityTracker's
/// ASSUME_POINTER_STOPPED_TIME): no fling of its own. The Mac's momentum
/// scrolling still glides: its events keep the finger moving.
const IDLE: Duration = Duration::from_millis(100);
/// The finger reached the screen's edge with more to go: it lifts after
/// this (still), and a new one goes on from the pointer.
const STOP: Duration = Duration::from_millis(60);
/// How often the scroll's finger is checked for lifting.
const TICK: Duration = Duration::from_millis(16);
/// Pixels the finger keeps from the screen's edges.
const MARGIN: f32 = 2.0;
/// Android's touch slop, 8 dp, at this density (dpi) when the VM's
/// bootconfig doesn't say.
const DENSITY: f32 = 320.0;

/// What a key does in an Android window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KeyUse {
    /// A window command ("phone.back"), on the press only.
    Host(&'static str),
    /// This key to the guest.
    Guest(u16),
    /// Ctrl + this key to the guest (⌘C: copy).
    Ctrl(u16),
    /// Nothing (⌘ itself, ⌘ with keys that mean nothing here).
    Drop,
}

/// The Android Emulator's shortcuts on a Mac (⌘ where it says Ctrl), Esc
/// as Back, ⌘C/V/X/A/Z as Android's Ctrl ones. ⌘ itself never reaches the
/// guest (Android's Meta opens things).
pub(super) fn key_use(k: KeyCode, cmd: bool, shift: bool) -> KeyUse {
    use KeyCode as K;
    if matches!(k, K::SuperLeft | K::SuperRight) {
        return KeyUse::Drop;
    }
    if !cmd {
        return match k {
            K::Escape => KeyUse::Guest(KEY_BACK),
            k => crate::keymap::evdev(k).map_or(KeyUse::Drop, KeyUse::Guest),
        };
    }
    match k {
        K::Backspace => KeyUse::Host("phone.back"),
        K::KeyH if shift => KeyUse::Host("phone.home"),
        K::KeyO => KeyUse::Host("phone.recents"),
        K::KeyM => KeyUse::Host("phone.menu"),
        K::KeyP => KeyUse::Host("phone.power"),
        K::Equal | K::ArrowUp => KeyUse::Host("phone.volup"),
        K::Minus | K::ArrowDown => KeyUse::Host("phone.voldown"),
        K::KeyS => KeyUse::Host("phone.shot"),
        K::KeyA | K::KeyC | K::KeyV | K::KeyX | K::KeyZ => crate::keymap::evdev(k).map_or(KeyUse::Drop, KeyUse::Ctrl),
        _ => KeyUse::Drop,
    }
}

/// A toolbar button's key.
pub(super) fn button_key(name: &str) -> Option<u16> {
    Some(match name {
        "back" => KEY_BACK,
        "home" => KEY_HOMEPAGE,
        "recents" => KEY_APPSELECT,
        "menu" => KEY_MENU,
        "power" => KEY_POWER,
        "volup" => KEY_VOLUMEUP,
        "voldown" => KEY_VOLUMEDOWN,
        _ => return None,
    })
}

/// Android's touch slop (8 dp) in screen pixels, for a VM's bootconfig
/// (`androidboot.lcd_density`).
pub(super) fn slop_px(bootconfig: Option<&str>) -> f32 {
    let dpi = bootconfig
        .and_then(|t| {
            t.lines().find_map(|l| {
                let (k, v) = l.split_once('=')?;
                (k.trim() == "androidboot.lcd_density").then(|| v.trim().trim_matches('"').parse::<f32>().ok()).flatten()
            })
        })
        .filter(|d| (60.0..=1000.0).contains(d))
        .unwrap_or(DENSITY);
    8.0 * dpi / 160.0
}

/// One synthetic finger's event, in screen pixels.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Finger {
    Down(f32, f32),
    Move(f32, f32),
    Up(f32, f32),
}

/// The wheel (or two fingers on the trackpad) as a finger dragging the
/// content under the pointer, the same distance on the screen as the
/// fingers on the trackpad. It goes down past Android's touch slop at
/// once, so it never makes a tap and the content follows from the first
/// pixel (lists take the slop off their first move), and lifts when the
/// wheel has been quiet a moment, so Android sees no fling.
#[derive(Debug, Default)]
pub(super) struct Scroll {
    /// The finger, while down: where it is.
    at: Option<(f32, f32)>,
    /// Scrolling not sent yet: under a pixel, or past the screen's edge.
    pending: (f32, f32),
    last_wheel: Option<Instant>,
    last_move: Option<Instant>,
    /// At an edge with more to go.
    stalled: bool,
}

fn len((x, y): (f32, f32)) -> f32 {
    (x * x + y * y).sqrt()
}

fn clamp_in((x, y): (f32, f32), (w, h): (f32, f32)) -> (f32, f32) {
    (x.clamp(MARGIN, (w - 1.0 - MARGIN).max(MARGIN)), y.clamp(MARGIN, (h - 1.0 - MARGIN).max(MARGIN)))
}

impl Scroll {
    /// The finger is down.
    pub fn active(&self) -> bool {
        self.at.is_some()
    }

    /// Wheel `d` (screen pixels; positive: content down / right, as a
    /// finger moving that way) with the pointer at `pointer` on a screen
    /// of `size`.
    pub fn wheel(&mut self, now: Instant, d: (f32, f32), pointer: (f32, f32), size: (f32, f32), slop: f32) -> Vec<Finger> {
        if !(d.0.is_finite() && d.1.is_finite()) {
            return Vec::new();
        }
        self.pending = (self.pending.0 + d.0, self.pending.1 + d.1);
        self.last_wheel = Some(now);
        let mut out = Vec::new();
        match self.at {
            None => self.start(now, pointer, size, slop, &mut out),
            Some(at) if !self.stalled => {
                let want = (at.0 + self.pending.0, at.1 + self.pending.1);
                let to = clamp_in(want, size);
                if to != at {
                    out.push(Finger::Move(to.0, to.1));
                    self.at = Some(to);
                    self.last_move = Some(now);
                }
                self.pending = (want.0 - to.0, want.1 - to.1);
                self.stalled = len(self.pending) >= 0.5;
            }
            Some(_) => {}
        }
        out
    }

    /// A finger down at the pointer (or back from it, with no room ahead),
    /// then at once past the slop plus what is pending.
    fn start(&mut self, now: Instant, pointer: (f32, f32), size: (f32, f32), slop: f32, out: &mut Vec<Finger>) {
        let l = len(self.pending);
        if l < 1.0 {
            return;
        }
        let dir = (self.pending.0 / l, self.pending.1 / l);
        // Past the slop (Android: more than it), the content moving `l`.
        let travel = l + slop;
        let reach = |p: (f32, f32)| (p.0 + dir.0 * travel, p.1 + dir.1 * travel);
        let mut from = clamp_in(pointer, size);
        if clamp_in(reach(from), size) != reach(from) {
            // No room ahead: start further back.
            from = clamp_in((from.0 - dir.0 * travel, from.1 - dir.1 * travel), size);
        }
        let to = clamp_in(reach(from), size);
        // Too small a screen to get past the slop: no touch at all (it
        // would be a tap).
        if len((to.0 - from.0, to.1 - from.1)) <= slop {
            self.pending = (0.0, 0.0);
            return;
        }
        out.push(Finger::Down(from.0, from.1));
        out.push(Finger::Move(to.0, to.1));
        self.at = Some(to);
        self.pending = (0.0, 0.0);
        self.last_move = Some(now);
        self.stalled = false;
    }

    /// Time passed: lift the finger once the wheel is quiet (or it sat at
    /// an edge), and go on with a new one when there is more to scroll.
    pub fn tick(&mut self, now: Instant, pointer: (f32, f32), size: (f32, f32), slop: f32) -> Vec<Finger> {
        let mut out = Vec::new();
        let since = |t: Option<Instant>| t.map_or(Duration::MAX, |t| now.saturating_duration_since(t));
        let Some(at) = self.at else {
            if since(self.last_wheel) >= IDLE {
                self.pending = (0.0, 0.0);
            }
            return out;
        };
        let quiet = since(self.last_wheel) >= IDLE;
        let stopped = self.stalled && since(self.last_move) >= STOP;
        if quiet || stopped {
            out.push(Finger::Up(at.0, at.1));
            self.at = None;
            self.stalled = false;
            if quiet {
                self.pending = (0.0, 0.0);
            } else {
                self.start(now, pointer, size, slop, &mut out);
            }
        }
        out
    }

    /// Lift now (a pinch or a click starts).
    pub fn cancel(&mut self) -> Vec<Finger> {
        self.pending = (0.0, 0.0);
        self.stalled = false;
        self.at.take().map(|a| vec![Finger::Up(a.0, a.1)]).unwrap_or_default()
    }
}

/// A point on the screen (pixels of a `size` screen) in the pointer's range.
fn to_ptr((x, y): (f32, f32), (w, h): (f32, f32)) -> (u16, u16) {
    let f = |v: f32, s: f32| ((v / (s - 1.0).max(1.0)).clamp(0.0, 1.0) * POINTER_MAX as f32).round() as u16;
    (f(x, w), f(y, h))
}

/// The pinch's two fingers for the pointer at `p` (pointer range): it,
/// and its mirror through the screen's centre (the Android Emulator's
/// pinch: drag away from the centre to zoom in).
pub(super) fn pinch_points(p: (u16, u16)) -> [(u16, u16); 2] {
    let (x, y) = (p.0.min(POINTER_MAX), p.1.min(POINTER_MAX));
    [(x, y), (POINTER_MAX - x, POINTER_MAX - y)]
}

/// The mouse as fingers, in an Android window (lives in `Io`).
#[derive(Default)]
pub(super) struct Gestures {
    pub scroll: Scroll,
    /// ⌘ was held when the button went down: a pinch until it goes up.
    pub pinch: bool,
    /// The right button is Back: it is held.
    pub back: bool,
    /// The pointer, 0..1 over the screen.
    pub at: (f32, f32),
    /// The guest screen, pixels; screen pixels per logical pixel of the window.
    pub mode: (u32, u32),
    pub k: f32,
    pub slop: f32,
    timer: Option<slint::Timer>,
}

impl Gestures {
    pub fn new(slop: f32) -> Self {
        Gestures { slop, k: 1.0, ..Default::default() }
    }

    fn size(&self) -> (f32, f32) {
        (self.mode.0.max(1) as f32, self.mode.1.max(1) as f32)
    }

    fn pointer_px(&self) -> (f32, f32) {
        let (w, h) = self.size();
        (self.at.0 * (w - 1.0), self.at.1 * (h - 1.0))
    }

    fn touch(&self, f: &[Finger]) -> Option<ToVmm> {
        let size = self.size();
        let pts: Vec<TouchPoint> = f
            .iter()
            .map(|e| {
                let (p, down) = match *e {
                    Finger::Down(x, y) | Finger::Move(x, y) => ((x, y), true),
                    Finger::Up(x, y) => ((x, y), false),
                };
                let (x, y) = to_ptr(p, size);
                TouchPoint { finger: SCROLL_FINGER, x, y, down }
            })
            .collect();
        (!pts.is_empty()).then_some(ToVmm::Touch(pts))
    }
}

/// Send each finger event as its own report (a down, then the move past
/// the slop: Android needs to see the down first).
fn send_fingers(io: &mut Io, f: &[Finger]) {
    for e in f {
        if let Some(m) = io.phone.as_ref().and_then(|g| g.touch(std::slice::from_ref(e))) {
            io.send(m);
        }
    }
}

/// The wheel in an Android window.
pub(super) fn wheel(io: &Rc<RefCell<Io>>, dx: f32, dy: f32) {
    let mut guard = io.borrow_mut();
    let i: &mut Io = &mut guard;
    let held = i.buttons.contains(&BTN_LEFT);
    let Some(g) = i.phone.as_mut() else { return };
    if g.pinch || g.mode.0 == 0 || held {
        return;
    }
    let (k, size, ptr, slop) = (g.k, g.size(), g.pointer_px(), g.slop);
    let f = g.scroll.wheel(Instant::now(), (dx * k, dy * k), ptr, size, slop);
    let start = g.scroll.active() && g.timer.is_none();
    send_fingers(i, &f);
    if start {
        let t = slint::Timer::default();
        let weak = Rc::downgrade(io);
        t.start(slint::TimerMode::Repeated, TICK, move || tick(&weak));
        if let Some(g) = i.phone.as_mut() {
            g.timer = Some(t);
        }
    }
}

fn tick(io: &Weak<RefCell<Io>>) {
    let Some(io) = io.upgrade() else { return };
    let Ok(mut guard) = io.try_borrow_mut() else { return };
    let i: &mut Io = &mut guard;
    let Some(g) = i.phone.as_mut() else { return };
    let (size, ptr, slop) = (g.size(), g.pointer_px(), g.slop);
    let f = g.scroll.tick(Instant::now(), ptr, size, slop);
    if !g.scroll.active() {
        // Stopped from inside its own callback: Slint allows that.
        if let Some(t) = g.timer.take() {
            t.stop();
        }
    }
    send_fingers(i, &f);
}

/// A mouse button in an Android window. True: handled here (not the
/// pointer's finger).
pub(super) fn button(io: &Rc<RefCell<Io>>, code: u16, down: bool) -> bool {
    let mut guard = io.borrow_mut();
    let i: &mut Io = &mut guard;
    let cmd = i.mods.super_key();
    let Some(g) = i.phone.as_mut() else { return false };
    match code {
        BTN_LEFT if down && cmd && !g.pinch => {
            let lift = g.scroll.cancel();
            g.pinch = true;
            let pts = pinch_points(to_ptr(g.pointer_px(), g.size()));
            send_fingers(i, &lift);
            i.send(ToVmm::Touch(PINCH_FINGERS.iter().zip(pts).map(|(&finger, (x, y))| TouchPoint { finger, x, y, down: true }).collect()));
            true
        }
        BTN_LEFT if !down && g.pinch => {
            g.pinch = false;
            let pts = pinch_points(to_ptr(g.pointer_px(), g.size()));
            i.send(ToVmm::Touch(PINCH_FINGERS.iter().zip(pts).map(|(&finger, (x, y))| TouchPoint { finger, x, y, down: false }).collect()));
            true
        }
        BTN_LEFT if down => {
            let lift = g.scroll.cancel();
            send_fingers(i, &lift);
            false
        }
        BTN_LEFT => false,
        // Right click: Back.
        BTN_RIGHT if down != g.back => {
            g.back = down;
            i.key(KEY_BACK, down);
            true
        }
        _ => true,
    }
}

/// The pointer moved (0..1 over the screen): a pinch follows it.
pub(super) fn moved(io: &Rc<RefCell<Io>>, fx: f32, fy: f32) -> bool {
    let mut guard = io.borrow_mut();
    let i: &mut Io = &mut guard;
    let Some(g) = i.phone.as_mut() else { return false };
    g.at = (fx.clamp(0.0, 1.0), fy.clamp(0.0, 1.0));
    if !g.pinch {
        return false;
    }
    let pts = pinch_points(to_ptr(g.pointer_px(), g.size()));
    i.send(ToVmm::Touch(PINCH_FINGERS.iter().zip(pts).map(|(&finger, (x, y))| TouchPoint { finger, x, y, down: true }).collect()));
    true
}

/// Focus lost mid-gesture: every gesture finger up.
pub(super) fn release(io: &mut Io) {
    let Some(g) = io.phone.as_mut() else { return };
    let lift = g.scroll.cancel();
    let pinch = std::mem::take(&mut g.pinch).then(|| pinch_points(to_ptr(g.pointer_px(), g.size())));
    g.back = false;
    send_fingers(io, &lift);
    if let Some(pts) = pinch {
        io.send(ToVmm::Touch(PINCH_FINGERS.iter().zip(pts).map(|(&finger, (x, y))| TouchPoint { finger, x, y, down: false }).collect()));
    }
}

// ---- files dropped on the window ------------------------------------------

/// What a dropped file becomes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DropPlan {
    /// The camera's picture (one PNG or JPEG, alone of its kind).
    Camera(PathBuf),
    /// One app: an APK, or the split APKs of one app.
    Install(Vec<PathBuf>),
    /// A CA certificate for the system store (asked first).
    Ca(PathBuf),
    /// Copied to /sdcard/Download/.
    Push(PathBuf),
    /// Not sent, and why.
    Skip(PathBuf, &'static str),
}

fn ext(p: &Path) -> String {
    p.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default()
}

fn is_image(p: &Path) -> bool {
    matches!(ext(p).as_str(), "png" | "jpg" | "jpeg")
}

/// What to do with the files of one drop.
pub(super) fn plan(paths: &[PathBuf]) -> Vec<DropPlan> {
    let files: Vec<&PathBuf> = paths.iter().collect();
    let images = files.iter().filter(|p| is_image(p) && !p.is_dir()).count();
    let mut apks = Vec::new();
    let mut out = Vec::new();
    for p in files {
        if p.is_dir() {
            out.push(DropPlan::Skip(p.clone(), "a folder: drop its files"));
            continue;
        }
        match ext(p).as_str() {
            "apk" => apks.push(p.clone()),
            "cer" | "crt" | "der" | "pem" => out.push(DropPlan::Ca(p.clone())),
            _ if is_image(p) && images == 1 => out.push(DropPlan::Camera(p.clone())),
            _ => out.push(DropPlan::Push(p.clone())),
        }
    }
    if !apks.is_empty() {
        out.insert(0, DropPlan::Install(apks));
    }
    out
}

fn name(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// What a drop will do, for the window while files hover.
pub(super) fn plan_text(plan: &[DropPlan]) -> String {
    let pushes = plan.iter().filter(|p| matches!(p, DropPlan::Push(_))).count();
    let mut parts: Vec<String> = Vec::new();
    for p in plan {
        match p {
            DropPlan::Camera(f) => parts.push(format!("Camera picture: {}", name(f))),
            DropPlan::Install(a) if a.len() == 1 => parts.push(format!("Install {}", name(&a[0]))),
            DropPlan::Install(a) => parts.push(format!("Install {} split APKs", a.len())),
            DropPlan::Ca(f) => parts.push(format!("Trust {} as a system CA", name(f))),
            DropPlan::Push(f) if pushes == 1 => parts.push(format!("Copy {} to Download", name(f))),
            DropPlan::Skip(f, why) => parts.push(format!("{}: {why}", name(f))),
            _ => {}
        }
    }
    if pushes > 1 {
        parts.push(format!("Copy {pushes} files to Download"));
    }
    parts.join(" · ")
}

// ---- the CLI, as a subprocess -----------------------------------------------

/// Bytes of a job's stdout and stderr kept.
const OUT_MAX: usize = 1 << 20;

/// How a `vroom` subprocess ended.
#[derive(Debug, Default, Clone)]
pub(super) struct Out {
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

impl Out {
    /// Why it failed, in a line: adb's "Failure [...]", else the last line
    /// of stderr (the CLI's error).
    pub fn why(&self) -> String {
        if self.timed_out {
            return "it took too long".into();
        }
        let all = format!("{}\n{}", self.stdout, self.stderr);
        let failure = all.lines().rev().find(|l| l.contains("Failure") || l.contains("INSTALL_FAILED"));
        let last = self.stderr.lines().rev().find(|l| !l.trim().is_empty());
        let l = failure.or(last).unwrap_or("it failed").trim();
        let l = l.strip_prefix("vroom: ").unwrap_or(l);
        super::clean(l)
    }
}

/// The CLI next to this app (`VROOM_CLI`: another, for tests).
pub(super) fn cli() -> PathBuf {
    if let Some(p) = std::env::var_os("VROOM_CLI") {
        return PathBuf::from(p);
    }
    std::env::current_exe().and_then(std::fs::canonicalize).map(|e| e.with_file_name("vroom")).unwrap_or_else(|_| PathBuf::from("vroom"))
}

fn read_capped(mut r: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut b = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                // Read on past the cap: a full pipe would block the child.
                Ok(n) => b.extend_from_slice(&buf[..n.min(OUT_MAX.saturating_sub(b.len()))]),
            }
        }
        b
    })
}

/// Run `exe args` to the end or `timeout` (then killed). Blocking: off
/// the UI thread.
pub(super) fn run(exe: &Path, args: &[OsString], timeout: Duration) -> Out {
    let child = Proc::new(exe).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => return Out { stderr: format!("{}: {e}", exe.display()), ..Out::default() },
    };
    let (o, e) = (child.stdout.take().map(read_capped), child.stderr.take().map(read_capped));
    let deadline = Instant::now() + timeout;
    let (mut ok, mut timed_out) = (false, false);
    loop {
        match child.try_wait() {
            Ok(Some(s)) => {
                ok = s.success();
                break;
            }
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                timed_out = true;
                break;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(_) => break,
        }
    }
    let text = |h: Option<std::thread::JoinHandle<Vec<u8>>>| h.and_then(|h| h.join().ok()).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    Out { ok, stdout: text(o), stderr: text(e), timed_out }
}

/// What a job does with its result, on the UI thread.
pub(super) type Done = Box<dyn FnOnce(&mut Console, Out)>;
/// What Yes does in a question.
type Yes = Box<dyn FnOnce(&mut Console)>;

/// A job for the guest, through the CLI.
pub(super) struct Job {
    /// Shown while it runs ("Installing app.apk").
    pub what: String,
    pub args: Vec<OsString>,
    pub timeout: Duration,
    pub done: Done,
}

/// The phone's own state in its window.
#[derive(Default)]
pub(super) struct Phone {
    /// Jobs waiting; the first runs.
    jobs: VecDeque<Job>,
    running: bool,
    /// A dialog's answer to wait for: what Yes does.
    ask: Option<Yes>,
    /// Files over the window now.
    hover: Vec<PathBuf>,
    pub camera: Option<CameraState>,
    pub state_dir: PathBuf,
}

impl Phone {
    pub fn new(state_dir: PathBuf) -> Self {
        Phone { state_dir, ..Default::default() }
    }
}

impl Console {
    fn phone(&mut self) -> Option<&mut Phone> {
        self.phone.as_mut()
    }

    /// The fingers follow the guest's screen size and the window's.
    pub(super) fn phone_tick(&mut self) {
        let sw = self.win.get_screen_width();
        let mode = self.mode;
        if let Some(g) = self.io.borrow_mut().phone.as_mut() {
            g.mode = mode;
            g.k = if sw > 0.0 && mode.0 > 0 { mode.0 as f32 / sw } else { 1.0 };
        }
    }

    /// A phone button or shortcut ("phone.back", "phone.shot", "camera.off").
    pub(super) fn phone_command(&mut self, cmd: &str) {
        if self.phone.is_none() {
            return;
        }
        if let Some(code) = cmd.strip_prefix("phone.").and_then(button_key) {
            return self.phone_press(code);
        }
        match cmd {
            "phone.shot" => self.phone_shot(),
            "camera-menu" => self.camera_open(),
            "camera.close" => self.win.set_cam_open(false),
            "camera.off" => self.camera_send(CameraCmd::Off),
            "camera.mac" => self.camera_send(CameraCmd::Mac),
            "camera.choose" => self.camera_choose(),
            "camera.paste" => self.camera_paste(),
            "ask.ok" => {
                self.win.set_ask_text("".into());
                if let Some(f) = self.phone().and_then(|p| p.ask.take()) {
                    f(self);
                }
            }
            "ask.cancel" => {
                self.win.set_ask_text("".into());
                if let Some(p) = self.phone() {
                    p.ask = None;
                }
            }
            _ => {}
        }
    }

    /// A key pressed and let go, as a phone's button is.
    fn phone_press(&mut self, code: u16) {
        self.io.borrow_mut().key(code, true);
        let k = self.key.clone();
        slint::Timer::single_shot(PRESS, move || {
            with(&k, |c| c.io.borrow_mut().key(code, false));
        });
    }

    /// The screen as a PNG on the Desktop (as the Android Emulator does).
    fn phone_shot(&mut self) {
        let Some((buf, w, h)) = self.scaled(u32::MAX) else {
            return self.toast("No screen to take");
        };
        // VROOM_SCREENSHOTS: another folder (tests).
        let dir = std::env::var_os("VROOM_SCREENSHOTS")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Desktop")))
            .filter(|d| d.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let file: String = self.name.chars().filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c)).collect();
        let p = dir.join(format!("{file}-{}.png", crate::fmt::local_stamp(crate::fmt::now())));
        match super::write_png(&p, &buf, w, h) {
            Ok(()) => self.toast_for(&format!("Screenshot: {}", crate::paths::tilde(&p)), Duration::from_secs(5)),
            Err(e) => self.toast(&format!("Screenshot: {e}")),
        }
    }

    // ---- jobs ----

    /// Queue a job; it runs after the ones before it.
    pub(super) fn job(&mut self, j: Job) {
        let Some(p) = self.phone() else { return };
        p.jobs.push_back(j);
        self.job_next();
    }

    fn job_next(&mut self) {
        let Some(p) = self.phone.as_mut() else { return };
        if p.running {
            return;
        }
        let Some(j) = p.jobs.pop_front() else {
            self.win.set_job_text("".into());
            return;
        };
        p.running = true;
        self.win.set_job_text(format!("{}...", j.what).into());
        let mut args: Vec<OsString> = vec!["android".into()];
        args.extend(j.args);
        let (key, exe, timeout, done) = (self.key.clone(), cli(), j.timeout, j.done);
        log::info!("{}: {} {:?}", self.name, exe.display(), args);
        // The result comes back to the UI thread: only its parts that are
        // Send go through the thread; `done` waits here, by number.
        let id = JOB_SEQ.with(|s| {
            let id = s.get().wrapping_add(1);
            s.set(id);
            id
        });
        DONE.with(|d| d.borrow_mut().push((id, done)));
        let k = key.clone();
        let r = std::thread::Builder::new().name("android-job".into()).spawn(move || {
            let out = run(&exe, &args, timeout);
            let _ = slint::invoke_from_event_loop(move || job_done(&key, id, out));
        });
        if let Err(e) = r {
            // Not from in here (this window is borrowed).
            let e = e.to_string();
            slint::Timer::single_shot(Duration::ZERO, move || job_done(&k, id, Out { stderr: e, ..Out::default() }));
        }
    }

    // ---- drops ----

    /// A file dragged over the window (one event each, all at once).
    pub(super) fn phone_hover(&mut self, p: PathBuf) {
        let Some(ph) = self.phone() else { return };
        let first = ph.hover.is_empty();
        if !ph.hover.contains(&p) {
            ph.hover.push(p);
        }
        if first {
            let k = self.key.clone();
            slint::Timer::single_shot(Duration::ZERO, move || {
                with(&k, |c| {
                    let paths = c.phone().map(|p| p.hover.clone()).unwrap_or_default();
                    c.win.set_drop_over(true);
                    c.win.set_drop_text(plan_text(&plan(&paths)).into());
                });
            });
        }
    }

    pub(super) fn phone_hover_end(&mut self) {
        if let Some(p) = self.phone() {
            p.hover.clear();
        }
        self.win.set_drop_over(false);
        self.win.set_drop_text("".into());
    }

    /// Dropped (one event per file, all at once): do it after the last.
    pub(super) fn phone_dropped(&mut self, p: PathBuf) {
        let Some(ph) = self.phone() else { return };
        if !ph.hover.contains(&p) {
            ph.hover.push(p);
        }
        let k = self.key.clone();
        slint::Timer::single_shot(Duration::ZERO, move || {
            with(&k, |c| {
                let paths = c.phone().map(|p| std::mem::take(&mut p.hover)).unwrap_or_default();
                c.phone_hover_end();
                if !paths.is_empty() {
                    c.phone_drop(plan(&paths));
                }
            });
        });
    }

    pub(super) fn phone_drop(&mut self, plan: Vec<DropPlan>) {
        let vm = self.path.clone().into_os_string();
        for p in plan {
            match p {
                DropPlan::Camera(f) => self.camera_file(f),
                DropPlan::Install(apks) => {
                    let what = if apks.len() == 1 { format!("Installing {}", name(&apks[0])) } else { format!("Installing {} split APKs", apks.len()) };
                    let n = if apks.len() == 1 { name(&apks[0]) } else { format!("{} split APKs", apks.len()) };
                    let mut args: Vec<OsString> = vec!["install".into(), vm.clone()];
                    args.extend(apks.into_iter().map(PathBuf::into_os_string));
                    self.job(Job {
                        what,
                        args,
                        timeout: Duration::from_secs(600),
                        done: Box::new(move |c, o| {
                            if o.ok {
                                c.toast_for(&format!("Installed {n}"), Duration::from_secs(5));
                            } else {
                                c.toast_for(&format!("{n} didn't install: {}", o.why()), Duration::from_secs(12));
                            }
                        }),
                    });
                }
                DropPlan::Ca(f) => {
                    let n = name(&f);
                    self.ask(&format!("Trust {n} as a system CA in Android? Every app will trust what it signs."), "Trust", move |c| c.ca_install(f));
                }
                DropPlan::Push(f) => {
                    let n = name(&f);
                    let to = format!("/sdcard/Download/{}", crate::dnd::guest_name(&n));
                    self.job(Job {
                        what: format!("Copying {n}"),
                        args: vec!["push".into(), vm.clone(), f.into_os_string(), to.into()],
                        timeout: Duration::from_secs(600),
                        done: Box::new(move |c, o| {
                            if o.ok {
                                c.toast(&format!("Copied {n} to Download"));
                            } else {
                                c.toast_for(&format!("{n} wasn't copied: {}", o.why()), Duration::from_secs(10));
                            }
                        }),
                    });
                }
                DropPlan::Skip(f, why) => self.toast(&format!("{}: {why}", name(&f))),
            }
        }
    }

    /// Ask in the window; `yes` runs on Yes.
    pub(super) fn ask(&mut self, text: &str, yes: &str, f: impl FnOnce(&mut Console) + 'static) {
        let Some(p) = self.phone() else { return };
        p.ask = Some(Box::new(f));
        self.win.set_ask_ok(yes.into());
        self.win.set_ask_text(text.into());
    }

    fn ca_install(&mut self, f: PathBuf) {
        let n = name(&f);
        self.job(Job {
            what: format!("Trusting {n}"),
            args: vec!["ca".into(), "install".into(), self.path.clone().into_os_string(), f.into_os_string()],
            timeout: Duration::from_secs(180),
            done: Box::new(move |c, o| {
                if o.ok {
                    let hash = o.stdout.split_whitespace().find(|w| w.ends_with(".0")).unwrap_or("").to_string();
                    c.toast_for(&format!("{n} is a system CA {hash}: apps trust it"), Duration::from_secs(6));
                } else {
                    c.toast_for(&format!("{n} isn't trusted: {}", o.why()), Duration::from_secs(12));
                }
            }),
        });
    }

    // ---- camera ----

    /// The VMM's word on the virtual camera.
    pub(super) fn camera_state(&mut self, st: CameraState) {
        let Some(p) = self.phone() else { return };
        let err = st.error.clone();
        p.camera = Some(st);
        if !err.is_empty() {
            self.toast_for(&format!("Camera: {}", super::clean(&err)), Duration::from_secs(8));
        }
        self.camera_show();
    }

    fn camera_show(&mut self) {
        let Some(st) = self.phone.as_ref().and_then(|p| p.camera.clone()) else { return };
        let (text, mac) = match st.source {
            CameraSource::Off => ("No picture (a gray placeholder)".to_string(), st.mac_allowed),
            CameraSource::Image => (format!("Picture, {}x{}", st.width, st.height), st.mac_allowed),
            CameraSource::Mac => ("The Mac's camera".to_string(), true),
        };
        let reading = match st.streaming {
            Some((w, h, fps)) => format!("An app reads it: {w}x{h}, {fps} fps"),
            None => "No app reads it now".into(),
        };
        self.win.set_cam_source(match st.source {
            CameraSource::Off => 0,
            CameraSource::Image => 1,
            CameraSource::Mac => 2,
        });
        self.win.set_cam_text(text.into());
        self.win.set_cam_reading(reading.into());
        self.win.set_cam_streaming(st.streaming.is_some());
        self.win.set_cam_mac(mac);
        // The picture's thumbnail: the VMM keeps what it shows.
        if st.source == CameraSource::Image {
            self.camera_thumb();
        } else {
            self.win.set_cam_thumb(slint::Image::default());
        }
    }

    /// Load `<state>/camera/picture.png` (the VMM wrote it: checked, off
    /// the UI thread) as a small picture for the menu and the toast.
    fn camera_thumb(&mut self) {
        let Some(p) = self.phone.as_ref().map(|p| p.state_dir.join("camera").join("picture.png")) else { return };
        let key = self.key.clone();
        std::thread::spawn(move || {
            let t = thumb(&p, 160);
            let _ = slint::invoke_from_event_loop(move || {
                with(&key, |c| {
                    if let Some(b) = t {
                        c.win.set_cam_thumb(slint::Image::from_rgba8(b));
                    }
                });
            });
        });
    }

    fn camera_open(&mut self) {
        self.io.borrow_mut().send(ToVmm::Camera(CameraCmd::Status));
        self.win.set_cam_paste(clipboard_has_image());
        self.camera_show();
        self.win.set_cam_open(true);
    }

    fn camera_send(&mut self, c: CameraCmd) {
        self.win.set_cam_open(false);
        self.io.borrow_mut().send(ToVmm::Camera(c));
    }

    /// A picture file for the camera: decoded by the CLI (PNG, JPEG, EXIF
    /// rotation), which hands it to the VMM.
    pub(super) fn camera_file(&mut self, f: PathBuf) {
        self.win.set_cam_open(false);
        let n = name(&f);
        self.job(Job {
            what: format!("Camera: {n}"),
            args: vec!["camera".into(), self.path.clone().into_os_string(), "image".into(), f.into_os_string()],
            timeout: Duration::from_secs(60),
            done: Box::new(move |c, o| {
                if o.ok {
                    c.toast_pic = true;
                    c.toast_for(&format!("The camera shows {n}"), Duration::from_secs(5));
                } else {
                    c.toast_for(&format!("Camera: {}", o.why()), Duration::from_secs(10));
                }
            }),
        });
    }

    /// "Choose picture...": a file dialog, from the event loop (not a
    /// timer: its own loop runs Slint's timers).
    fn camera_choose(&mut self) {
        self.win.set_cam_open(false);
        let k = self.key.clone();
        let _ = slint::invoke_from_event_loop(move || {
            let f = rfd::FileDialog::new().set_title("A picture for the camera").add_filter("Picture", &["png", "jpg", "jpeg"]).pick_file();
            if let Some(f) = f {
                with(&k, |c| c.camera_file(f));
            }
        });
    }

    /// "Paste picture": the Mac clipboard's image, through a PNG file of
    /// ours (made, used, removed).
    fn camera_paste(&mut self) {
        self.win.set_cam_open(false);
        let Some(png) = clipboard_png() else {
            return self.toast("No picture on the clipboard");
        };
        let dir = match tempdir() {
            Ok(d) => d,
            Err(e) => return self.toast(&format!("Camera: {e}")),
        };
        let file = dir.join("clipboard.png");
        if let Err(e) = std::fs::write(&file, png) {
            remove_temp(&dir, &file);
            return self.toast(&format!("Camera: {e}"));
        }
        self.job(Job {
            what: "Camera: the clipboard's picture".into(),
            args: vec!["camera".into(), self.path.clone().into_os_string(), "image".into(), file.clone().into_os_string()],
            timeout: Duration::from_secs(60),
            done: Box::new(move |c, o| {
                remove_temp(&dir, &file);
                if o.ok {
                    c.toast_pic = true;
                    c.toast_for("The camera shows the clipboard's picture", Duration::from_secs(5));
                } else {
                    c.toast_for(&format!("Camera: {}", o.why()), Duration::from_secs(10));
                }
            }),
        });
    }
}

thread_local! {
    static JOB_SEQ: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// What each running job does when it ends (not Send: kept here).
    static DONE: RefCell<Vec<(u64, Done)>> = const { RefCell::new(Vec::new()) };
}

fn job_done(key: &str, id: u64, out: Out) {
    let done = DONE.with(|d| {
        let mut d = d.borrow_mut();
        d.iter().position(|(i, _)| *i == id).map(|i| d.remove(i).1)
    });
    if !out.ok {
        log::warn!("android job: {} {}", out.stdout.trim(), out.stderr.trim());
    }
    with(key, |c| {
        if let Some(p) = c.phone.as_mut() {
            p.running = false;
        }
        if let Some(f) = done {
            f(c, out);
        }
        c.job_next();
    });
}

/// A temp folder of our own (mode 700) for a file a job reads.
fn tempdir() -> std::io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let base = std::env::temp_dir();
    for i in 0..100u32 {
        let d = base.join(format!("vroom-gui-{}-{}-{i}", std::process::id(), crate::fmt::now()));
        match std::fs::DirBuilder::new().mode(0o700).create(&d) {
            Ok(()) => return Ok(d),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other("no temp folder"))
}

/// Remove the one file we made and its folder (nothing else: no
/// recursive delete).
fn remove_temp(dir: &Path, file: &Path) {
    let ours = dir.is_absolute() && dir.starts_with(std::env::temp_dir()) && dir.file_name().is_some_and(|n| n.to_string_lossy().starts_with("vroom-gui-")) && file.parent() == Some(dir);
    if !ours {
        log::warn!("not removing {}: not a temp folder of ours", dir.display());
        return;
    }
    let _ = std::fs::remove_file(file);
    let _ = std::fs::remove_dir(dir);
}

/// A PNG (written by the VMM: size checked, decoder limited) shrunk to at
/// most `side` pixels a side, RGBA.
fn thumb(p: &Path, side: u32) -> Option<slint::SharedPixelBuffer<slint::Rgba8Pixel>> {
    let f = std::fs::File::open(p).ok()?;
    if f.metadata().ok()?.len() > 64 << 20 {
        return None;
    }
    let mut d = png::Decoder::new_with_limits(std::io::BufReader::new(f), png::Limits { bytes: 64 << 20 });
    d.set_transformations(png::Transformations::normalize_to_color8());
    let mut r = d.read_info().ok()?;
    let mut buf = vec![0u8; r.output_buffer_size()];
    let info = r.next_frame(&mut buf).ok()?;
    let (w, h) = (info.width, info.height);
    let ch = match info.color_type {
        png::ColorType::Rgb => 3,
        png::ColorType::Rgba => 4,
        png::ColorType::Grayscale => 1,
        png::ColorType::GrayscaleAlpha => 2,
        _ => return None,
    };
    if w == 0 || h == 0 {
        return None;
    }
    let k = (w.max(h) as f32 / side as f32).max(1.0);
    let (tw, th) = (((w as f32 / k) as u32).max(1), ((h as f32 / k) as u32).max(1));
    let mut out = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::new(tw, th);
    let o = out.make_mut_slice();
    for y in 0..th {
        for x in 0..tw {
            let (sx, sy) = ((x as u64 * w as u64 / tw as u64) as usize, (y as u64 * h as u64 / th as u64) as usize);
            let i = (sy * w as usize + sx) * ch;
            let px = buf.get(i..i + ch)?;
            let (r, g, b, a) = match ch {
                1 => (px[0], px[0], px[0], 255),
                2 => (px[0], px[0], px[0], px[1]),
                3 => (px[0], px[1], px[2], 255),
                _ => (px[0], px[1], px[2], px[3]),
            };
            o[(y * tw + x) as usize] = slint::Rgba8Pixel { r, g, b, a };
        }
    }
    Some(out)
}

#[cfg(target_os = "macos")]
fn clipboard_has_image() -> bool {
    crate::mac::pasteboard_image(false).is_some()
}

#[cfg(target_os = "macos")]
fn clipboard_png() -> Option<Vec<u8>> {
    crate::mac::pasteboard_image(true)
}

#[cfg(not(target_os = "macos"))]
fn clipboard_has_image() -> bool {
    false
}

#[cfg(not(target_os = "macos"))]
fn clipboard_png() -> Option<Vec<u8>> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZE: (f32, f32) = (720.0, 1280.0);
    const SLOP: f32 = 16.0;

    fn ms(t: Instant, n: u64) -> Instant {
        t + Duration::from_millis(n)
    }

    /// Where the content under a finger ends up, as Android's lists
    /// scroll: the finger's travel less the slop, once past it.
    fn content(f: &[Finger]) -> f32 {
        let mut start = None;
        let mut end = 0.0;
        for e in f {
            match *e {
                Finger::Down(_, y) => start = Some(y),
                Finger::Move(_, y) | Finger::Up(_, y) => end = y,
            }
        }
        let d = end - start.unwrap_or(end);
        (d.abs() - SLOP).max(0.0) * d.signum()
    }

    #[test]
    fn a_scroll_is_a_finger_past_the_slop_that_lifts_when_still() {
        let t = Instant::now();
        let mut s = Scroll::default();
        // Sub-pixel: nothing yet (no touch that could be a tap).
        assert!(s.wheel(t, (0.0, -0.4), (360.0, 640.0), SIZE, SLOP).is_empty());
        let mut all = s.wheel(ms(t, 16), (0.0, -10.0), (360.0, 640.0), SIZE, SLOP);
        assert!(matches!(all[0], Finger::Down(x, y) if x == 360.0 && y == 640.0));
        let Finger::Move(_, y) = all[1] else { panic!("{all:?}") };
        assert!(640.0 - y > SLOP, "past the slop at once: {y}");
        for i in 2..20 {
            all.extend(s.wheel(ms(t, 16 * i), (0.0, -10.0), (360.0, 640.0), SIZE, SLOP));
        }
        // Quiet for less than IDLE: still down.
        assert!(s.tick(ms(t, 16 * 19 + 50), (0.0, 0.0), SIZE, SLOP).is_empty());
        let up = s.tick(ms(t, 16 * 19 + 101), (0.0, 0.0), SIZE, SLOP);
        assert!(matches!(up[..], [Finger::Up(..)]));
        all.extend(up);
        // The content moved what the wheel said: 0.4 + 19 x 10.
        assert!((content(&all) + 190.4).abs() < 0.01, "{}", content(&all));
        assert!(!s.active());
    }

    #[test]
    fn at_the_edge_it_lifts_still_and_goes_on() {
        let t = Instant::now();
        let mut s = Scroll::default();
        // The pointer near the bottom, content going down (finger down):
        // it starts further up, with room.
        let f = s.wheel(t, (0.0, 30.0), (360.0, 1270.0), SIZE, SLOP);
        let Finger::Down(_, y0) = f[0] else { panic!() };
        assert!(y0 <= 1270.0 - 30.0 - SLOP, "{y0}");
        // Push it to the edge, with 100 px more to go.
        let Some(at) = s.at else { panic!() };
        let f = s.wheel(ms(t, 16), (0.0, SIZE.1 - 1.0 - MARGIN - at.1 + 100.0), (360.0, 1270.0), SIZE, SLOP);
        assert!(matches!(f[..], [Finger::Move(_, y)] if y == SIZE.1 - 1.0 - MARGIN));
        // More while stalled: nothing moves.
        assert!(s.wheel(ms(t, 32), (0.0, 10.0), (360.0, 1270.0), SIZE, SLOP).is_empty());
        // Still for STOP: up, and a new finger right away.
        let f = s.tick(ms(t, 16 + 61), (360.0, 600.0), SIZE, SLOP);
        assert!(matches!(f[..], [Finger::Up(..), Finger::Down(_, y), Finger::Move(_, y2)] if y == 600.0 && y2 - y == 110.0 + SLOP), "{f:?}");
        // Edges: never outside the screen.
        for e in &f {
            let (Finger::Down(x, y) | Finger::Move(x, y) | Finger::Up(x, y)) = *e;
            assert!((0.0..SIZE.0).contains(&x) && (0.0..SIZE.1).contains(&y));
        }
    }

    #[test]
    fn junk_and_cancel() {
        let t = Instant::now();
        let mut s = Scroll::default();
        assert!(s.wheel(t, (f32::NAN, 1.0), (1.0, 1.0), SIZE, SLOP).is_empty());
        s.wheel(t, (0.0, 5.0), (1.0, 1.0), SIZE, SLOP);
        assert!(s.active());
        assert!(matches!(s.cancel()[..], [Finger::Up(..)]));
        assert!(s.cancel().is_empty() && !s.active());
        // A screen too small to get past the slop: no touch.
        assert!(s.wheel(t, (0.0, 5.0), (1.0, 1.0), (10.0, 10.0), SLOP).is_empty());
    }

    #[test]
    fn pinch_is_symmetric_about_the_centre() {
        let m = POINTER_MAX;
        assert_eq!(pinch_points((0, 0)), [(0, 0), (m, m)]);
        assert_eq!(pinch_points((m / 2, 100)), [(m / 2, 100), (m - m / 2, m - 100)]);
        assert_eq!(pinch_points((u16::MAX, 5)), [(m, 5), (0, m - 5)]);
        assert_eq!(to_ptr((719.0, 0.0), SIZE), (m, 0));
        assert_eq!(to_ptr((-5.0, 9999.0), SIZE), (0, m));
    }

    #[test]
    fn keys_in_an_android_window() {
        use KeyCode as K;
        assert_eq!(key_use(K::Escape, false, false), KeyUse::Guest(KEY_BACK));
        assert_eq!(key_use(K::KeyA, false, true), KeyUse::Guest(30));
        assert_eq!(key_use(K::SuperLeft, false, false), KeyUse::Drop);
        assert_eq!(key_use(K::Backspace, true, false), KeyUse::Host("phone.back"));
        assert_eq!(key_use(K::KeyH, true, true), KeyUse::Host("phone.home"));
        assert_eq!(key_use(K::KeyH, true, false), KeyUse::Drop, "⌘H hides the app");
        assert_eq!(key_use(K::KeyO, true, false), KeyUse::Host("phone.recents"));
        assert_eq!(key_use(K::Equal, true, false), KeyUse::Host("phone.volup"));
        assert_eq!(key_use(K::Minus, true, false), KeyUse::Host("phone.voldown"));
        assert_eq!(key_use(K::KeyC, true, false), KeyUse::Ctrl(46));
        assert_eq!(key_use(K::KeyQ, true, false), KeyUse::Drop);
        for (n, k) in [("back", KEY_BACK), ("home", KEY_HOMEPAGE), ("recents", KEY_APPSELECT), ("power", KEY_POWER), ("volup", KEY_VOLUMEUP), ("voldown", KEY_VOLUMEDOWN), ("menu", KEY_MENU)] {
            assert_eq!(button_key(n), Some(k));
        }
        assert_eq!(button_key("x"), None);
        assert_eq!(slop_px(Some("androidboot.serialno = x\nandroidboot.lcd_density = 480\n")), 24.0);
        assert_eq!(slop_px(Some("androidboot.lcd_density = 99999")), 16.0);
        assert_eq!(slop_px(None), 16.0);
    }

    #[test]
    fn drops_are_sorted_by_kind() {
        let p = |s: &str| PathBuf::from(s);
        assert_eq!(plan(&[p("/x/qr.PNG")]), vec![DropPlan::Camera(p("/x/qr.PNG"))]);
        // Two pictures: copies, not the camera.
        assert_eq!(plan(&[p("/x/a.jpg"), p("/x/b.jpeg")]), vec![DropPlan::Push(p("/x/a.jpg")), DropPlan::Push(p("/x/b.jpeg"))]);
        // Split APKs go together, first; a cert is asked about; the rest copied.
        assert_eq!(
            plan(&[p("/x/notes.txt"), p("/x/base.apk"), p("/x/split_config.arm64.apk"), p("/x/burp.der"), p("/x/qr.png")]),
            vec![
                DropPlan::Install(vec![p("/x/base.apk"), p("/x/split_config.arm64.apk")]),
                DropPlan::Push(p("/x/notes.txt")),
                DropPlan::Ca(p("/x/burp.der")),
                DropPlan::Camera(p("/x/qr.png")),
            ]
        );
        for c in ["a.cer", "a.crt", "a.pem"] {
            assert_eq!(plan(&[p(c)]), vec![DropPlan::Ca(p(c))]);
        }
        assert_eq!(plan_text(&plan(&[p("/x/base.apk"), p("/x/s.apk")])), "Install 2 split APKs");
        assert_eq!(plan_text(&plan(&[p("/x/a.txt"), p("/x/b.bin"), p("/x/q.png")])), "Camera picture: q.png · Copy 2 files to Download");
        let d = tempfile::tempdir().unwrap();
        assert!(matches!(&plan(&[d.path().to_path_buf()])[..], [DropPlan::Skip(..)]));
    }

    #[test]
    fn jobs_run_with_a_timeout_and_keep_stderr() {
        let sh = PathBuf::from("/bin/sh");
        let o = run(&sh, &["-c".into(), "echo hi; echo 'adb: Failure [INSTALL_FAILED_OLDER_SDK]' >&2; exit 1".into()], Duration::from_secs(10));
        assert!(!o.ok && o.stdout == "hi\n" && !o.timed_out);
        assert_eq!(o.why(), "adb: Failure [INSTALL_FAILED_OLDER_SDK]");
        let o = run(&sh, &["-c".into(), "echo \"vroom: phone isn't running\" >&2; exit 2".into()], Duration::from_secs(10));
        assert_eq!(o.why(), "phone isn't running");
        let t = Instant::now();
        let o = run(&sh, &["-c".into(), "sleep 30".into()], Duration::from_millis(300));
        assert!(o.timed_out && !o.ok && t.elapsed() < Duration::from_secs(5));
        assert_eq!(o.why(), "it took too long");
        let o = run(Path::new("/nonexistent/vroom"), &[], Duration::from_secs(1));
        assert!(!o.ok && o.why().contains("/nonexistent/vroom"));
        // Lots of output doesn't block the child.
        let o = run(&sh, &["-c".into(), "head -c 3000000 /dev/zero".into()], Duration::from_secs(10));
        assert!(o.ok && o.stdout.len() == OUT_MAX);
    }

    #[test]
    fn temp_files_are_ours_to_remove() {
        let d = tempdir().unwrap();
        let f = d.join("clipboard.png");
        std::fs::write(&f, b"x").unwrap();
        remove_temp(&d, &f);
        assert!(!d.exists());
        // Not one of ours: left alone.
        let t = tempfile::tempdir().unwrap();
        let g = t.path().join("keep");
        std::fs::write(&g, b"x").unwrap();
        remove_temp(t.path(), &g);
        assert!(g.exists());
        remove_temp(Path::new(""), Path::new("x"));
    }
}
