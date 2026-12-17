//! virtio-input: keyboard, absolute-pointer tablet and multitouch
//! touchscreen (Android: INPUT_PROP_DIRECT, type B slots).
//!
//! The display server writes batches of evdev events (8 bytes each:
//! type u16, code u16, value i32, little endian) into the host end of a
//! datagram socket; we forward them into the guest's event queue.

use std::collections::VecDeque;
use std::io;
use std::os::unix::net::UnixDatagram as StdUnixDatagram;

use mio::net::UnixDatagram;
use mio::{Interest, Registry, Token};

use crate::worker::{QueueCtx, QueueHandler, WorkerSlot, BACKEND_TOKEN_BASE};
use crate::{types, ActivateContext, DeviceState, Result, VirtioDevice};

pub const EV_SYN: u16 = 0;
pub const EV_KEY: u16 = 1;
pub const EV_REL: u16 = 2;
pub const EV_ABS: u16 = 3;
pub const EV_REP: u16 = 0x14;
pub const REL_HWHEEL: u16 = 6;
pub const REL_WHEEL: u16 = 8;
pub const ABS_X: u16 = 0;
pub const ABS_Y: u16 = 1;
pub const BTN_LEFT: u16 = 0x110;
pub const BTN_RIGHT: u16 = 0x111;
pub const BTN_MIDDLE: u16 = 0x112;
pub const BTN_TOUCH: u16 = 0x14a;
pub const ABS_MT_SLOT: u16 = 0x2f;
pub const ABS_MT_POSITION_X: u16 = 0x35;
pub const ABS_MT_POSITION_Y: u16 = 0x36;
pub const ABS_MT_TRACKING_ID: u16 = 0x39;
pub const INPUT_PROP_DIRECT: u16 = 1;
pub const ABS_MAX: u32 = 32767;
/// Touch slots the touchscreen offers: 0 is the pointer's finger, the
/// others the host's gestures (scroll, pinch).
pub const TOUCH_SLOTS: u32 = 10;
/// Keys past the first 248 the keyboard has: KEY_APPSELECT (Android's
/// recent apps).
pub const KEY_APPSELECT: u16 = 0x244;
const KEYS_EXTRA: [u16; 1] = [KEY_APPSELECT];

/// Whether the keyboard has this key (the rest are dropped).
pub fn keyboard_has(code: u16) -> bool {
    (1..=248).contains(&code) || KEYS_EXTRA.contains(&code)
}
/// Largest tracking ID; they wrap.
const TRACKING_ID_MAX: i32 = 0xffff;

const CFG_ID_NAME: u8 = 1;
const CFG_ID_SERIAL: u8 = 2;
const CFG_ID_DEVIDS: u8 = 3;
const CFG_PROP_BITS: u8 = 0x10;
const CFG_EV_BITS: u8 = 0x11;
const CFG_ABS_INFO: u8 = 0x12;

const MAX_PENDING: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    Keyboard,
    Tablet,
    /// Direct-input multitouch screen: Android takes it for a touchscreen.
    Touchscreen,
}

/// Encode one evdev event.
pub fn event(ty: u16, code: u16, value: i32) -> [u8; 8] {
    let mut e = [0u8; 8];
    e[0..2].copy_from_slice(&ty.to_le_bytes());
    e[2..4].copy_from_slice(&code.to_le_bytes());
    e[4..8].copy_from_slice(&value.to_le_bytes());
    e
}

#[derive(Debug)]
pub struct Input {
    kind: InputKind,
    events: StdUnixDatagram,
    select: u8,
    subsel: u8,
    worker: WorkerSlot<InputHandler>,
    /// What the guest reads as the device name.
    name: String,
    /// Vendor in the device IDs (product: 1 keyboard, 2 tablet).
    vendor: u16,
}

impl Input {
    pub fn new(kind: InputKind, events: StdUnixDatagram) -> Self {
        let name = match kind {
            InputKind::Keyboard => "vroom Keyboard",
            InputKind::Tablet => "vroom Tablet",
            InputKind::Touchscreen => "vroom Touchscreen",
        };
        Input { kind, events, select: 0, subsel: 0, worker: WorkerSlot::default(), name: name.into(), vendor: 0x1209 }
    }

    /// Device name and vendor ID the guest sees (from the VM's `[identity]`).
    pub fn with_ids(mut self, name: &str, vendor: u16) -> Self {
        self.name = name.to_string();
        self.vendor = vendor;
        self
    }

    fn handler(&self) -> Result<InputHandler> {
        let s = self.events.try_clone()?;
        s.set_nonblocking(true)?;
        Ok(InputHandler { sock: UnixDatagram::from_std(s), pending: VecDeque::new() })
    }

    /// Config payload for the current select/subsel.
    fn payload(&self) -> Vec<u8> {
        let bits = |codes: &[u16]| -> Vec<u8> {
            let max = codes.iter().copied().max().unwrap_or(0) as usize;
            let mut b = vec![0u8; max / 8 + 1];
            for &c in codes {
                b[c as usize / 8] |= 1 << (c % 8);
            }
            b
        };
        match (self.select, self.kind) {
            (CFG_ID_NAME, _) => self.name.as_bytes().to_vec(),
            (CFG_ID_SERIAL, _) => b"0".to_vec(),
            (CFG_ID_DEVIDS, k) => {
                let product: u16 = match k {
                    InputKind::Keyboard => 1,
                    InputKind::Tablet => 2,
                    InputKind::Touchscreen => 3,
                };
                // BUS_VIRTUAL: it is a virtio device whatever it says.
                [0x06u16, self.vendor, product, 1].iter().flat_map(|v| v.to_le_bytes()).collect()
            }
            (CFG_EV_BITS, InputKind::Keyboard) => match self.subsel as u16 {
                EV_KEY => bits(&(1u16..=248).chain(KEYS_EXTRA).collect::<Vec<_>>()),
                // Non-empty = "kernel, do autorepeat for me".
                EV_REP => vec![1],
                _ => vec![],
            },
            (CFG_EV_BITS, InputKind::Tablet) => match self.subsel as u16 {
                EV_KEY => bits(&[BTN_LEFT, BTN_RIGHT, BTN_MIDDLE]),
                EV_ABS => bits(&[ABS_X, ABS_Y]),
                EV_REL => bits(&[REL_HWHEEL, REL_WHEEL]),
                _ => vec![],
            },
            (CFG_ABS_INFO, InputKind::Tablet) if matches!(self.subsel as u16, ABS_X | ABS_Y) => absinfo(0, ABS_MAX),
            (CFG_PROP_BITS, InputKind::Touchscreen) => bits(&[INPUT_PROP_DIRECT]),
            (CFG_EV_BITS, InputKind::Touchscreen) => match self.subsel as u16 {
                EV_KEY => bits(&[BTN_TOUCH]),
                EV_ABS => bits(&[ABS_X, ABS_Y, ABS_MT_SLOT, ABS_MT_POSITION_X, ABS_MT_POSITION_Y, ABS_MT_TRACKING_ID]),
                _ => vec![],
            },
            (CFG_ABS_INFO, InputKind::Touchscreen) => match self.subsel as u16 {
                ABS_X | ABS_Y | ABS_MT_POSITION_X | ABS_MT_POSITION_Y => absinfo(0, ABS_MAX),
                ABS_MT_SLOT => absinfo(0, TOUCH_SLOTS - 1),
                ABS_MT_TRACKING_ID => absinfo(0, TRACKING_ID_MAX as u32),
                _ => vec![],
            },
            _ => vec![],
        }
    }
}

/// virtio_input_absinfo: min, max, fuzz, flat, res.
fn absinfo(min: u32, max: u32) -> Vec<u8> {
    [min, max, 0, 0, 0].iter().flat_map(|v| v.to_le_bytes()).collect()
}

/// Fingers on the touchscreen. Finger 0 is the viewer's pointer: left
/// button down = finger down, moves while down = drag, up = lift; moves
/// with no finger down only remember where it is. The others (1..) are
/// the host's gestures, placed directly. Multitouch type B (a slot per
/// finger), plus single-touch (BTN_TOUCH while any is down, ABS_X/Y).
#[derive(Debug, Default)]
pub struct Touch {
    /// Where each finger is (or the pointer was), and whether it is down.
    at: [(i32, i32); TOUCH_SLOTS as usize],
    down: [bool; TOUCH_SLOTS as usize],
    next_id: i32,
}

fn clamp_abs(v: u16) -> i32 {
    i32::from(v).min(ABS_MAX as i32)
}

impl Touch {
    fn any_down(&self) -> bool {
        self.down.iter().any(|d| *d)
    }

    /// Finger `slot` is at `at`, going down, moving or lifting: its events,
    /// without the SYN.
    fn put(&mut self, slot: usize, at: (i32, i32), down: bool, out: &mut Vec<[u8; 8]>) {
        let was = self.down[slot];
        if !was && !down {
            self.at[slot] = at;
            return;
        }
        if was && down && self.at[slot] == at {
            return;
        }
        let before = self.any_down();
        self.at[slot] = at;
        self.down[slot] = down;
        out.push(event(EV_ABS, ABS_MT_SLOT, slot as i32));
        match (was, down) {
            (false, true) => {
                let id = self.next_id;
                self.next_id = (id + 1) & TRACKING_ID_MAX;
                out.push(event(EV_ABS, ABS_MT_TRACKING_ID, id));
                out.push(event(EV_ABS, ABS_MT_POSITION_X, at.0));
                out.push(event(EV_ABS, ABS_MT_POSITION_Y, at.1));
            }
            (true, true) => {
                out.push(event(EV_ABS, ABS_MT_POSITION_X, at.0));
                out.push(event(EV_ABS, ABS_MT_POSITION_Y, at.1));
            }
            _ => out.push(event(EV_ABS, ABS_MT_TRACKING_ID, -1)),
        }
        let after = self.any_down();
        if before != after {
            out.push(event(EV_KEY, BTN_TOUCH, after as i32));
        }
        if down {
            out.push(event(EV_ABS, ABS_X, at.0));
            out.push(event(EV_ABS, ABS_Y, at.1));
        }
    }

    fn syn(mut out: Vec<[u8; 8]>) -> Vec<[u8; 8]> {
        if !out.is_empty() {
            out.push(event(EV_SYN, 0, 0));
        }
        out
    }

    /// The pointer is at `x`, `y` (0..=ABS_MAX).
    pub fn moved(&mut self, x: u16, y: u16) -> Vec<[u8; 8]> {
        let mut out = Vec::new();
        self.put(0, (clamp_abs(x), clamp_abs(y)), self.down[0], &mut out);
        Self::syn(out)
    }

    /// The pointer's finger goes down (`true`) or up where the pointer is.
    pub fn press(&mut self, down: bool) -> Vec<[u8; 8]> {
        if down == self.down[0] {
            return Vec::new();
        }
        let mut out = Vec::new();
        self.put(0, self.at[0], down, &mut out);
        Self::syn(out)
    }

    /// Other fingers (`slot` 1..TOUCH_SLOTS), all in one report: where
    /// each is and whether it is down. Out of range slots are ignored.
    pub fn fingers(&mut self, f: &[(u8, u16, u16, bool)]) -> Vec<[u8; 8]> {
        let mut out = Vec::new();
        for &(slot, x, y, down) in f {
            let slot = slot as usize;
            if (1..TOUCH_SLOTS as usize).contains(&slot) {
                self.put(slot, (clamp_abs(x), clamp_abs(y)), down, &mut out);
            }
        }
        Self::syn(out)
    }
}

#[derive(Debug)]
pub struct InputHandler {
    sock: UnixDatagram,
    pending: VecDeque<[u8; 8]>,
}

impl InputHandler {
    fn pull(&mut self) {
        let mut buf = [0u8; 4096];
        while let Ok(n) = self.sock.recv(&mut buf) {
            for e in buf[..n - n % 8].as_chunks::<8>().0 {
                if self.pending.len() < MAX_PENDING {
                    let mut a = [0u8; 8];
                    a.copy_from_slice(e);
                    self.pending.push_back(a);
                }
            }
        }
    }

    fn deliver(&mut self, ctx: &mut QueueCtx) {
        while let Some(e) = self.pending.front() {
            let chain = match ctx.queues[0].pop(&ctx.mem) {
                Ok(Some(c)) => c,
                _ => break,
            };
            let head = chain.head();
            let mut len = 0;
            if let Ok((_, mut w)) = chain.into_rw() {
                if w.write_all(e).is_ok() {
                    len = 8;
                }
            }
            self.pending.pop_front();
            ctx.add_used(0, head, len);
        }
    }
}

impl QueueHandler for InputHandler {
    fn process_queue(&mut self, ctx: &mut QueueCtx, q: usize) {
        if q == 1 {
            // Status queue (LEDs): consume and ignore.
            while let Ok(Some(c)) = ctx.queues[1].pop(&ctx.mem) {
                let h = c.head();
                ctx.add_used(1, h, 0);
            }
        }
        self.pull();
        self.deliver(ctx);
    }

    fn backend_ready(&mut self, ctx: &mut QueueCtx, _token: usize) {
        self.pull();
        self.deliver(ctx);
    }

    fn register(&mut self, reg: &Registry) -> io::Result<()> {
        reg.register(&mut self.sock, Token(BACKEND_TOKEN_BASE), Interest::READABLE)
    }
}

impl VirtioDevice for Input {
    fn device_type(&self) -> u32 {
        types::INPUT
    }
    fn name(&self) -> String {
        match self.kind {
            InputKind::Keyboard => "kbd".into(),
            InputKind::Tablet => "tablet".into(),
            InputKind::Touchscreen => "touch".into(),
        }
    }
    fn queue_max_sizes(&self) -> Vec<u16> {
        vec![64, 64]
    }
    fn device_features(&self) -> u64 {
        crate::features::RING_EVENT_IDX
    }
    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let p = self.payload();
        let mut c = [0u8; 136];
        c[0] = self.select;
        c[1] = self.subsel;
        c[2] = p.len().min(128) as u8;
        let n = p.len().min(128);
        c[8..8 + n].copy_from_slice(&p[..n]);
        let o = offset as usize;
        data.fill(0);
        if o < c.len() {
            let n = data.len().min(c.len() - o);
            data[..n].copy_from_slice(&c[o..o + n]);
        }
    }
    fn write_config(&mut self, offset: u64, data: &[u8]) {
        for (i, &b) in data.iter().enumerate() {
            match offset as usize + i {
                0 => self.select = b,
                1 => self.subsel = b,
                _ => {}
            }
        }
    }
    fn activate(&mut self, ctx: ActivateContext) -> Result<()> {
        let h = self.handler()?;
        self.worker.start(&self.name(), ctx, h, false)
    }
    fn queue_notify(&mut self, q: u16) {
        self.worker.notify(q);
    }
    fn reset(&mut self) {
        self.worker.stop();
    }
    fn pause(&mut self) {
        self.worker.pause();
    }
    fn resume(&mut self) {
        self.worker.resume();
    }
    fn save_active(&mut self) -> Result<DeviceState> {
        Ok(DeviceState { queues: self.worker.queues(), data: Vec::new() })
    }
    fn restore_active(&mut self, ctx: ActivateContext, _data: &[u8]) -> Result<()> {
        let h = self.handler()?;
        self.worker.start(&self.name(), ctx, h, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_space() {
        let (a, _b) = StdUnixDatagram::pair().unwrap();
        let mut t = Input::new(InputKind::Tablet, a);
        t.write_config(0, &[CFG_ABS_INFO, ABS_Y as u8]);
        let mut d = [0u8; 16];
        t.read_config(0, &mut d);
        assert_eq!(d[2], 20);
        assert_eq!(u32::from_le_bytes([d[12], d[13], d[14], d[15]]), ABS_MAX);
        t.write_config(0, &[CFG_EV_BITS, EV_KEY as u8]);
        let mut d = [0u8; 136];
        t.read_config(0, &mut d);
        // BTN_LEFT = 0x110 -> byte 34, bit 0
        assert_eq!(d[8 + 34] & 1, 1);
    }

    #[test]
    fn ids_from_config() {
        let (a, _b) = StdUnixDatagram::pair().unwrap();
        let mut k = Input::new(InputKind::Keyboard, a).with_ids("Logitech K120", 0x046d);
        k.write_config(0, &[CFG_ID_NAME, 0]);
        let mut d = [0u8; 21];
        k.read_config(0, &mut d);
        assert_eq!((d[2], &d[8..21]), (13, &b"Logitech K120"[..]));
        k.write_config(0, &[CFG_ID_DEVIDS, 0]);
        let mut d = [0u8; 16];
        k.read_config(0, &mut d);
        assert_eq!(&d[8..16], &[0x06, 0, 0x6d, 0x04, 1, 0, 1, 0]);
    }

    fn read(t: &mut Input, select: u8, subsel: u16) -> Vec<u8> {
        t.write_config(0, &[select, subsel as u8]);
        let mut d = [0u8; 136];
        t.read_config(0, &mut d);
        d[8..8 + d[2] as usize].to_vec()
    }

    fn has(bits: &[u8], code: u16) -> bool {
        bits.get(code as usize / 8).is_some_and(|b| b & (1 << (code % 8)) != 0)
    }

    #[test]
    fn touchscreen_config_space() {
        let (a, _b) = StdUnixDatagram::pair().unwrap();
        let mut t = Input::new(InputKind::Touchscreen, a).with_ids("Cuttlefish Vhost User Multitouch Touchscreen 0", 0x1209);
        assert_eq!(read(&mut t, CFG_ID_NAME, 0), b"Cuttlefish Vhost User Multitouch Touchscreen 0");
        assert_eq!(read(&mut t, CFG_PROP_BITS, 0), vec![1 << INPUT_PROP_DIRECT]);
        let keys = read(&mut t, CFG_EV_BITS, EV_KEY);
        assert!(has(&keys, BTN_TOUCH) && !has(&keys, BTN_LEFT));
        let abs = read(&mut t, CFG_EV_BITS, EV_ABS);
        for c in [ABS_X, ABS_Y, ABS_MT_SLOT, ABS_MT_POSITION_X, ABS_MT_POSITION_Y, ABS_MT_TRACKING_ID] {
            assert!(has(&abs, c), "abs {c:#x}");
        }
        assert_eq!(abs.len(), ABS_MT_TRACKING_ID as usize / 8 + 1);
        assert!(read(&mut t, CFG_EV_BITS, EV_REL).is_empty(), "no wheel");
        let info = |t: &mut Input, c| -> Vec<u32> { read(t, CFG_ABS_INFO, c).chunks(4).map(|b| u32::from_le_bytes(b.try_into().unwrap())).collect() };
        assert_eq!(info(&mut t, ABS_MT_POSITION_X), vec![0, ABS_MAX, 0, 0, 0]);
        assert_eq!(info(&mut t, ABS_Y), vec![0, ABS_MAX, 0, 0, 0]);
        assert_eq!(info(&mut t, ABS_MT_SLOT), vec![0, TOUCH_SLOTS - 1, 0, 0, 0]);
        assert_eq!(info(&mut t, ABS_MT_TRACKING_ID), vec![0, 0xffff, 0, 0, 0]);
        assert!(read(&mut t, CFG_ABS_INFO, 0x30).is_empty(), "ABS_MT_TOUCH_MAJOR: not offered");
        assert_eq!(read(&mut t, CFG_ID_DEVIDS, 0), vec![0x06, 0, 0x09, 0x12, 3, 0, 1, 0]);
        // The tablet and keyboard have no properties.
        let (a, _b) = StdUnixDatagram::pair().unwrap();
        assert!(read(&mut Input::new(InputKind::Tablet, a), CFG_PROP_BITS, 0).is_empty());
    }

    #[test]
    fn a_click_and_drag_is_one_touch() {
        let ev = |t: u16, c: u16, v: i32| event(t, c, v);
        let syn = ev(EV_SYN, 0, 0);
        let mut t = Touch::default();
        assert!(t.moved(100, 200).is_empty(), "no finger down: nothing");
        assert!(t.press(false).is_empty());
        assert_eq!(
            t.press(true),
            vec![
                ev(EV_ABS, ABS_MT_SLOT, 0),
                ev(EV_ABS, ABS_MT_TRACKING_ID, 0),
                ev(EV_ABS, ABS_MT_POSITION_X, 100),
                ev(EV_ABS, ABS_MT_POSITION_Y, 200),
                ev(EV_KEY, BTN_TOUCH, 1),
                ev(EV_ABS, ABS_X, 100),
                ev(EV_ABS, ABS_Y, 200),
                syn
            ]
        );
        assert!(t.press(true).is_empty(), "already down");
        assert_eq!(
            t.moved(300, 400),
            vec![
                ev(EV_ABS, ABS_MT_SLOT, 0),
                ev(EV_ABS, ABS_MT_POSITION_X, 300),
                ev(EV_ABS, ABS_MT_POSITION_Y, 400),
                ev(EV_ABS, ABS_X, 300),
                ev(EV_ABS, ABS_Y, 400),
                syn
            ]
        );
        assert!(t.moved(300, 400).is_empty(), "same place");
        assert_eq!(
            t.press(false),
            vec![ev(EV_ABS, ABS_MT_SLOT, 0), ev(EV_ABS, ABS_MT_TRACKING_ID, -1), ev(EV_KEY, BTN_TOUCH, 0), syn]
        );
        // The next touch has a new ID; out of range input is clamped.
        assert!(t.moved(u16::MAX, 5).is_empty());
        let e = t.press(true);
        assert_eq!(e[1], ev(EV_ABS, ABS_MT_TRACKING_ID, 1));
        assert_eq!(e[2], ev(EV_ABS, ABS_MT_POSITION_X, ABS_MAX as i32));
        // IDs wrap within the advertised range.
        let mut t = Touch { next_id: 0xffff, ..Default::default() };
        assert_eq!(t.press(true)[1], ev(EV_ABS, ABS_MT_TRACKING_ID, 0xffff));
        t.press(false);
        assert_eq!(t.press(true)[1], ev(EV_ABS, ABS_MT_TRACKING_ID, 0));
        // Encoding: type, code, value, little endian.
        assert_eq!(ev(EV_ABS, ABS_MT_TRACKING_ID, -1), [3, 0, 0x39, 0, 0xff, 0xff, 0xff, 0xff]);
    }

    #[test]
    fn gesture_fingers_share_one_report() {
        let ev = |t: u16, c: u16, v: i32| event(t, c, v);
        let syn = ev(EV_SYN, 0, 0);
        let mut t = Touch::default();
        // Two fingers down at once (a pinch): one BTN_TOUCH, one SYN.
        assert_eq!(
            t.fingers(&[(1, 10, 20, true), (2, 30, 40, true)]),
            vec![
                ev(EV_ABS, ABS_MT_SLOT, 1),
                ev(EV_ABS, ABS_MT_TRACKING_ID, 0),
                ev(EV_ABS, ABS_MT_POSITION_X, 10),
                ev(EV_ABS, ABS_MT_POSITION_Y, 20),
                ev(EV_KEY, BTN_TOUCH, 1),
                ev(EV_ABS, ABS_X, 10),
                ev(EV_ABS, ABS_Y, 20),
                ev(EV_ABS, ABS_MT_SLOT, 2),
                ev(EV_ABS, ABS_MT_TRACKING_ID, 1),
                ev(EV_ABS, ABS_MT_POSITION_X, 30),
                ev(EV_ABS, ABS_MT_POSITION_Y, 40),
                ev(EV_ABS, ABS_X, 30),
                ev(EV_ABS, ABS_Y, 40),
                syn
            ]
        );
        // One moves, one stays: only the mover.
        let e = t.fingers(&[(1, 11, 20, true), (2, 30, 40, true)]);
        assert_eq!(e[0], ev(EV_ABS, ABS_MT_SLOT, 1));
        assert!(!e.contains(&ev(EV_ABS, ABS_MT_SLOT, 2)));
        // One lifts: the screen is still touched.
        let e = t.fingers(&[(1, 11, 20, false)]);
        assert_eq!(e, vec![ev(EV_ABS, ABS_MT_SLOT, 1), ev(EV_ABS, ABS_MT_TRACKING_ID, -1), syn]);
        // The last lifts: BTN_TOUCH 0.
        assert_eq!(t.fingers(&[(2, 30, 40, false)]), vec![ev(EV_ABS, ABS_MT_SLOT, 2), ev(EV_ABS, ABS_MT_TRACKING_ID, -1), ev(EV_KEY, BTN_TOUCH, 0), syn]);
        // Slot 0 is the pointer's; slots past the last don't exist.
        assert!(t.fingers(&[(0, 1, 1, true), (TOUCH_SLOTS as u8, 1, 1, true)]).is_empty());
        assert!(t.fingers(&[(3, 1, 1, false)]).is_empty(), "lifting a finger that isn't down: nothing");
        // The pointer's finger and a gesture finger: BTN_TOUCH stays until both are up.
        t.moved(5, 5);
        t.press(true);
        t.fingers(&[(1, 9, 9, true)]);
        assert!(!t.press(false).contains(&ev(EV_KEY, BTN_TOUCH, 0)));
        assert!(t.fingers(&[(1, 9, 9, false)]).contains(&ev(EV_KEY, BTN_TOUCH, 0)));
    }

    #[test]
    fn the_keyboard_has_androids_keys() {
        let (a, _b) = StdUnixDatagram::pair().unwrap();
        let mut k = Input::new(InputKind::Keyboard, a);
        let keys = read(&mut k, CFG_EV_BITS, EV_KEY);
        // BACK, HOMEPAGE, MENU, POWER, VOLUMEDOWN, VOLUMEUP, APPSELECT.
        for c in [158u16, 172, 139, 116, 114, 115, KEY_APPSELECT] {
            assert!(has(&keys, c) && keyboard_has(c), "key {c}");
        }
        assert!(keys.len() <= 128, "fits the config space");
        assert!(!keyboard_has(0) && !keyboard_has(249) && !keyboard_has(0x2ff));
    }
}
