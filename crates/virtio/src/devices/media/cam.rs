//! virtio-media as a camera: a V4L2 capture device (`/dev/videoN`, NV12
//! out) whose pictures come from the VMM (a still image, the Mac's
//! camera, a placeholder): a [`FrameSource`].
//!
//! Made for Cuttlefish's camera HAL (`com.google.emulated.camera.
//! provider.hal.v4l2`): it takes virtio-media capture devices only
//! (`bus_info` "platform:virtio-media", set by the guest driver), NV12
//! (or MJPEG, YU12...) at discrete sizes and frame rates, and reads the
//! facing from a control named `LENS_FACING` (0 front, 1 back, 2
//! external: skipped). It stamps frames itself when the buffer's
//! timestamp isn't flagged monotonic, which is what we do.
//!
//! The same transport as the decoder (`super`): commands on queue 0,
//! finished buffers as events on queue 1, buffers in a shared memory
//! window the guest maps. Guest input checked: sizes, indices, counts.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use vroom_memory::{GuestAddress, GuestMemory};

use super::v4l2::*;
use super::{read_payload, resp_header, Alloc, Answer, WindowPlacer};
use super::{CMD_CLOSE, CMD_IOCTL, CMD_MMAP, CMD_MUNMAP, CMD_OPEN, EBUSY, EINVAL, ENOMEM, ENOTTY, EVT_DQBUF, MAX_EVENTS};
use crate::worker::{QueueCtx, QueueHandler, WorkerSlot};
use crate::{types, ActivateContext, DeviceState, Reader, Result, VirtioDevice, Writer};

/// The camera's buffer window (guest-visible BAR): room for 16 buffers
/// of the biggest size, with slack.
pub const CAM_WINDOW: u64 = 64 << 20;
/// Sizes offered, biggest first (the HAL takes the first as the sensor).
pub const SIZES: [(u32, u32); 3] = [(1920, 1080), (1280, 720), (640, 480)];
/// Frame rates offered. 5: Android's V4L2 HAL caps 1280x720 at 7.5 fps
/// and 1920x1080 at 5 (its USB webcam defaults) and drops a size with
/// no rate under its cap.
pub const RATES: [u32; 3] = [30, 15, 5];
const MAX_BUFS: u32 = 16;
/// Open file handles at once (the HAL opens one or two).
const MAX_SESSIONS: u32 = 16;
/// The facing control: a driver-private user control; the HAL finds it
/// by name.
pub const CID_LENS_FACING: u32 = 0x0098_1900;
const CAP_VIDEO_CAPTURE_MPLANE: u32 = 0x0000_1000;
const BUF_FLAG_TIMESTAMP_UNKNOWN: u32 = 0;
const ENUMINPUT_SIZE: usize = 80;
const INPUT_TYPE_CAMERA: u32 = 2;
const COLORSPACE_SRGB: u32 = 8;
const QUANTIZATION_FULL_RANGE: u8 = 1;
const YCBCR_ENC_601: u8 = 1;
mod ioc_cam {
    pub const ENUMINPUT: u32 = 26;
    pub const G_INPUT: u32 = 38;
    pub const S_INPUT: u32 = 39;
}

/// Which way the camera looks (`LENS_FACING`'s values).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Facing {
    Front = 0,
    #[default]
    Back = 1,
}

/// Where pictures come from (the VMM).
pub trait FrameSource: Send + Sync {
    /// A picture for a guest streaming `w` x `h` at `fps`: NV12, exactly
    /// `w * h * 3 / 2` bytes. Asked once a frame while it streams, so it
    /// doubles as "still wanted".
    fn frame(&self, w: u32, h: u32, fps: u32) -> Option<Arc<Vec<u8>>>;
    /// Nobody streams any more.
    fn stopped(&self);
}

/// NV12 bytes for a picture of `w` x `h`.
pub fn nv12_size(w: u32, h: u32) -> u32 {
    w * h + 2 * w.div_ceil(2) * h.div_ceil(2)
}

#[derive(Debug, Clone)]
struct Buf {
    off: u64,
    len: u32,
    queued: bool,
}

#[derive(Debug, Clone)]
struct Session {
    /// Index into SIZES.
    size: usize,
    fps: u32,
    bufs: Vec<Buf>,
    queue: VecDeque<u32>,
    streaming: bool,
    sequence: u32,
}

impl Session {
    fn new() -> Session {
        Session { size: 1, fps: RATES[0], bufs: Vec::new(), queue: VecDeque::new(), streaming: false, sequence: 0 }
    }

    fn dims(&self) -> (u32, u32) {
        SIZES[self.size.min(SIZES.len() - 1)]
    }
}

/// Snapshot form, checked again on restore.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Saved {
    id: u32,
    size: usize,
    fps: u32,
    /// (offset, length, queued).
    bufs: Vec<(u64, u32, bool)>,
    queue: Vec<u32>,
    streaming: bool,
    sequence: u32,
}

struct Handler {
    source: Arc<dyn FrameSource>,
    facing: Facing,
    window: GuestMemory,
    sessions: BTreeMap<u32, Session>,
    alloc: Alloc,
    events: VecDeque<Vec<u8>>,
    /// When the streaming session's next frame is due.
    next: Option<Instant>,
}

pub struct Camera {
    source: Arc<dyn FrameSource>,
    facing: Facing,
    window: GuestMemory,
    placer: Arc<dyn WindowPlacer>,
    worker: WorkerSlot<Handler>,
}

impl std::fmt::Debug for Camera {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Camera").field("facing", &self.facing).finish_non_exhaustive()
    }
}

impl Camera {
    /// `window`: [`CAM_WINDOW`] bytes at guest address 0 (our view of
    /// the BAR `placer` maps).
    pub fn new(source: Arc<dyn FrameSource>, facing: Facing, window: GuestMemory, placer: Arc<dyn WindowPlacer>) -> Camera {
        Camera { source, facing, window, placer, worker: WorkerSlot::default() }
    }

    fn handler(&self) -> Handler {
        Handler {
            source: self.source.clone(),
            facing: self.facing,
            window: self.window.clone(),
            sessions: BTreeMap::new(),
            alloc: Alloc::default(),
            events: VecDeque::new(),
            next: None,
        }
    }
}

fn size_index(w: u32, h: u32) -> usize {
    // The offered size nearest in area, same shape first.
    let area = |(a, b): (u32, u32)| a as i64 * b as i64;
    let want = w as i64 * h as i64;
    (0..SIZES.len())
        .min_by_key(|&i| {
            let (sw, sh) = SIZES[i];
            let shape = (sw as u64 * h as u64 != sh as u64 * w as u64) as i64;
            (shape, (area(SIZES[i]) - want).abs())
        })
        .unwrap_or(1)
}

fn nearest_rate(fps: u32) -> u32 {
    *RATES.iter().min_by_key(|&&r| r.abs_diff(fps)).unwrap_or(&RATES[0])
}

impl Handler {
    fn event(&mut self, ev: Vec<u8>) {
        if self.events.len() >= MAX_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(ev);
    }

    fn flush_events(&mut self, ctx: &mut QueueCtx) {
        while !self.events.is_empty() {
            let chain = match ctx.queues[1].pop(&ctx.mem) {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(e) => {
                    log::warn!("camera: eventq: {e}");
                    break;
                }
            };
            let head = chain.head();
            let Some(ev) = self.events.pop_front() else { break };
            let mut n = 0;
            if let Ok((_, mut w)) = chain.into_rw() {
                if w.available() >= ev.len() && w.write_all(&ev).is_ok() {
                    n = ev.len() as u32;
                }
            }
            ctx.add_used(1, head, n);
        }
    }

    fn command(&mut self, r: &mut Reader, w: &mut Writer) {
        let mut h = [0u8; 8];
        if r.read_exact(&mut h).is_err() {
            return;
        }
        let out: Vec<u8> = match get_u32(&h, 0) {
            CMD_OPEN => match (0..MAX_SESSIONS).find(|i| !self.sessions.contains_key(i)) {
                Some(id) => {
                    self.sessions.insert(id, Session::new());
                    let mut v = resp_header(0).to_vec();
                    v.extend_from_slice(&id.to_le_bytes());
                    v.extend_from_slice(&[0; 4]);
                    v
                }
                None => resp_header(ENOMEM).to_vec(),
            },
            CMD_CLOSE => {
                if let Ok(b) = read_payload(r, 8) {
                    self.close(get_u32(&b, 0));
                }
                Vec::new()
            }
            CMD_IOCTL => match read_payload(r, 8) {
                Ok(b) => match self.ioctl(get_u32(&b, 0), get_u32(&b, 4), r) {
                    Ok(payload) => {
                        let mut v = resp_header(0).to_vec();
                        v.extend_from_slice(&payload);
                        v
                    }
                    Err(e) => resp_header(e).to_vec(),
                },
                Err(e) => resp_header(e).to_vec(),
            },
            CMD_MMAP => match read_payload(r, 12) {
                Ok(b) => {
                    let (id, off) = (get_u32(&b, 0), get_u32(&b, 8) as u64);
                    let ok = self.sessions.get(&id).is_some_and(|s| s.bufs.iter().any(|x| x.off == off));
                    match self.alloc.len(off).filter(|_| ok) {
                        Some(len) => {
                            let mut v = resp_header(0).to_vec();
                            v.extend_from_slice(&off.to_le_bytes());
                            v.extend_from_slice(&len.to_le_bytes());
                            v
                        }
                        None => resp_header(EINVAL).to_vec(),
                    }
                }
                Err(e) => resp_header(e).to_vec(),
            },
            CMD_MUNMAP => resp_header(0).to_vec(),
            _ => resp_header(EINVAL).to_vec(),
        };
        if !out.is_empty() && w.write_all(&out[..out.len().min(w.available())]).is_err() {
            log::debug!("camera: short response buffer");
        }
    }

    fn close(&mut self, id: u32) {
        let Some(s) = self.sessions.remove(&id) else { return };
        for b in &s.bufs {
            self.alloc.free(b.off);
        }
        self.events.retain(|e| get_u32(e, 4) != id);
        if s.streaming {
            self.streaming_changed();
        }
    }

    fn close_all(&mut self) {
        let ids: Vec<u32> = self.sessions.keys().copied().collect();
        for id in ids {
            self.close(id);
        }
    }

    /// The session that streams, if one does.
    fn streamer(&self) -> Option<u32> {
        self.sessions.iter().find(|(_, s)| s.streaming).map(|(&id, _)| id)
    }

    fn streaming_changed(&mut self) {
        if self.streamer().is_some() {
            self.next.get_or_insert_with(Instant::now);
        } else {
            self.next = None;
            self.source.stopped();
        }
    }

    fn format(&self, mut b: Vec<u8>, size: usize) -> Vec<u8> {
        let (w, h) = SIZES[size];
        b[8..].fill(0);
        put_u32(&mut b, fmt::WIDTH, w);
        put_u32(&mut b, fmt::HEIGHT, h);
        put_u32(&mut b, fmt::PIXELFORMAT, PIX_NV12);
        put_u32(&mut b, fmt::FIELD, FIELD_NONE);
        put_u32(&mut b, fmt::COLORSPACE, COLORSPACE_SRGB);
        put_u32(&mut b, fmt::SIZEIMAGE, nv12_size(w, h));
        put_u32(&mut b, fmt::BYTESPERLINE, w);
        put_u8(&mut b, fmt::NUM_PLANES, 1);
        put_u8(&mut b, fmt::YCBCR_ENC, YCBCR_ENC_601);
        put_u8(&mut b, fmt::QUANTIZATION, QUANTIZATION_FULL_RANGE);
        b
    }

    fn ioctl(&mut self, id: u32, code: u32, r: &mut Reader) -> Answer {
        if !self.sessions.contains_key(&id) {
            return Err(EINVAL);
        }
        let capture = |t: u32| t == CAPTURE_MPLANE;
        match code {
            ioc::ENUM_FMT => {
                let mut b = read_payload(r, FMTDESC_SIZE)?;
                if get_u32(&b, 0) != 0 || !capture(get_u32(&b, 4)) {
                    return Err(EINVAL);
                }
                b[8..].fill(0);
                put_str(&mut b, 12, 32, "Y/UV 4:2:0");
                put_u32(&mut b, 44, PIX_NV12);
                Ok(b)
            }
            ioc::ENUM_FRAMESIZES => {
                let mut b = read_payload(r, FRMSIZEENUM_SIZE)?;
                let i = get_u32(&b, 0) as usize;
                if get_u32(&b, 4) != PIX_NV12 || i >= SIZES.len() {
                    return Err(EINVAL);
                }
                b[8..].fill(0);
                put_u32(&mut b, 8, 1); // discrete
                put_u32(&mut b, 12, SIZES[i].0);
                put_u32(&mut b, 16, SIZES[i].1);
                Ok(b)
            }
            ioc::ENUM_FRAMEINTERVALS => {
                let mut b = read_payload(r, FRMIVALENUM_SIZE)?;
                let i = get_u32(&b, 0) as usize;
                let size = (get_u32(&b, 8), get_u32(&b, 12));
                if get_u32(&b, 4) != PIX_NV12 || !SIZES.contains(&size) || i >= RATES.len() {
                    return Err(EINVAL);
                }
                b[16..].fill(0);
                put_u32(&mut b, 16, 1); // discrete
                put_u32(&mut b, 20, 1);
                put_u32(&mut b, 24, RATES[i]);
                Ok(b)
            }
            ioc::G_FMT | ioc::S_FMT | ioc::TRY_FMT => {
                let b = read_payload(r, FORMAT_SIZE)?;
                if !capture(get_u32(&b, fmt::TYPE)) {
                    return Err(EINVAL);
                }
                let s = self.sessions.get_mut(&id).ok_or(EINVAL)?;
                let size = match code {
                    ioc::G_FMT => s.size,
                    _ => size_index(get_u32(&b, fmt::WIDTH), get_u32(&b, fmt::HEIGHT)),
                };
                if code == ioc::S_FMT {
                    if s.streaming || (!s.bufs.is_empty() && size != s.size) {
                        return Err(EBUSY);
                    }
                    s.size = size;
                }
                Ok(self.format(b, size))
            }
            ioc::G_PARM | ioc::S_PARM => {
                let mut b = read_payload(r, STREAMPARM_SIZE)?;
                let t = get_u32(&b, 0);
                if t != CAPTURE && t != CAPTURE_MPLANE {
                    return Err(EINVAL);
                }
                let s = self.sessions.get_mut(&id).ok_or(EINVAL)?;
                if code == ioc::S_PARM {
                    // Seconds a frame: numerator / denominator.
                    let (num, den) = (get_u32(&b, 12), get_u32(&b, 16));
                    s.fps = if num == 0 { RATES[0] } else { nearest_rate(den / num) };
                }
                b[4..].fill(0);
                put_u32(&mut b, 4, CAP_TIMEPERFRAME);
                put_u32(&mut b, 12, 1);
                put_u32(&mut b, 16, s.fps);
                Ok(b)
            }
            ioc::REQBUFS => {
                let mut b = read_payload(r, REQBUFS_SIZE)?;
                let (count, t, mem) = (get_u32(&b, 0), get_u32(&b, 4), get_u32(&b, 8));
                if !capture(t) || mem != MEMORY_MMAP {
                    return Err(EINVAL);
                }
                let s = self.sessions.get_mut(&id).ok_or(EINVAL)?;
                if s.streaming {
                    return Err(EBUSY);
                }
                let (w, h) = s.dims();
                let old = std::mem::take(&mut s.bufs);
                s.queue.clear();
                for x in &old {
                    self.alloc.free(x.off);
                }
                let size = nv12_size(w, h);
                let mut new = Vec::new();
                for _ in 0..count.min(MAX_BUFS) {
                    match self.alloc.alloc(size as u64) {
                        Some(off) if off + size as u64 <= CAM_WINDOW => new.push(Buf { off, len: size, queued: false }),
                        Some(off) => {
                            self.alloc.free(off);
                            break;
                        }
                        None => break,
                    }
                }
                if count > 0 && new.is_empty() {
                    return Err(ENOMEM);
                }
                put_u32(&mut b, 0, new.len() as u32);
                put_u32(&mut b, 12, BUF_CAP_SUPPORTS_MMAP);
                self.sessions.get_mut(&id).ok_or(EINVAL)?.bufs = new;
                Ok(b)
            }
            ioc::QUERYBUF | ioc::QBUF => {
                let mut b = read_payload(r, BUFFER_SIZE)?;
                let index = get_u32(&b, buf::INDEX);
                let nplanes = get_u32(&b, buf::LENGTH) as usize;
                if !capture(get_u32(&b, buf::TYPE)) || !(1..=MAX_PLANES).contains(&nplanes) {
                    return Err(EINVAL);
                }
                let mut planes = read_payload(r, PLANE_SIZE * nplanes)?;
                let s = self.sessions.get_mut(&id).ok_or(EINVAL)?;
                let x = s.bufs.get_mut(index as usize).ok_or(EINVAL)?;
                if code == ioc::QBUF {
                    if x.queued || get_u32(&b, buf::MEMORY) != MEMORY_MMAP {
                        return Err(EINVAL);
                    }
                    x.queued = true;
                    s.queue.push_back(index);
                }
                let x = x.clone();
                put_u32(&mut b, buf::FLAGS, if x.queued { BUF_FLAG_QUEUED } else { 0 });
                put_u32(&mut b, buf::MEMORY, MEMORY_MMAP);
                put_u32(&mut b, buf::FIELD, FIELD_NONE);
                put_u32(&mut b, buf::LENGTH, 1);
                b[buf::M..buf::M + 8].fill(0);
                planes[..PLANE_SIZE].fill(0);
                put_u32(&mut planes, plane::LENGTH, x.len);
                put_u32(&mut planes, plane::MEM_OFFSET, x.off as u32);
                b.extend_from_slice(&planes);
                Ok(b)
            }
            ioc::STREAMON | ioc::STREAMOFF => {
                let b = read_payload(r, 4)?;
                if !capture(get_u32(&b, 0)) {
                    return Err(EINVAL);
                }
                let other = self.streamer().filter(|&o| o != id);
                let s = self.sessions.get_mut(&id).ok_or(EINVAL)?;
                if code == ioc::STREAMOFF {
                    s.streaming = false;
                    s.queue.clear();
                    for b in &mut s.bufs {
                        b.queued = false;
                    }
                } else {
                    // One camera, one reader.
                    if other.is_some() {
                        return Err(EBUSY);
                    }
                    if s.bufs.is_empty() {
                        return Err(EINVAL);
                    }
                    if !s.streaming {
                        let (w, h) = s.dims();
                        log::info!("camera: guest streams {w}x{h} at {} fps", s.fps);
                    }
                    s.streaming = true;
                }
                self.streaming_changed();
                Ok(Vec::new())
            }
            ioc::QUERYCTRL | ioc::QUERY_EXT_CTRL => {
                let size = if code == ioc::QUERYCTRL { QUERYCTRL_SIZE } else { QUERY_EXT_CTRL_SIZE };
                let mut b = read_payload(r, size)?;
                let want = get_u32(&b, 0);
                let next = want & (CTRL_FLAG_NEXT_CTRL | CTRL_FLAG_NEXT_COMPOUND) != 0;
                let after = want & !(CTRL_FLAG_NEXT_CTRL | CTRL_FLAG_NEXT_COMPOUND);
                if !(next && after < CID_LENS_FACING || !next && want == CID_LENS_FACING) {
                    return Err(EINVAL);
                }
                b.fill(0);
                put_u32(&mut b, 0, CID_LENS_FACING);
                put_u32(&mut b, 4, CTRL_TYPE_INTEGER);
                put_str(&mut b, 8, 32, "LENS_FACING");
                if code == ioc::QUERYCTRL {
                    for (i, v) in [0, 2, 1, self.facing as u32, CTRL_FLAG_READ_ONLY].into_iter().enumerate() {
                        put_u32(&mut b, 40 + 4 * i, v);
                    }
                } else {
                    // v4l2_query_ext_ctrl: s64 min, max, u64 step, s64
                    // default, flags, elem_size, elems, nr_of_dims.
                    put_u64(&mut b, 40, 0);
                    put_u64(&mut b, 48, 2);
                    put_u64(&mut b, 56, 1);
                    put_u64(&mut b, 64, self.facing as u64);
                    put_u32(&mut b, 72, CTRL_FLAG_READ_ONLY);
                    put_u32(&mut b, 76, 4);
                    put_u32(&mut b, 80, 1);
                }
                Ok(b)
            }
            ioc::G_CTRL => {
                let mut b = read_payload(r, CONTROL_SIZE)?;
                if get_u32(&b, 0) != CID_LENS_FACING {
                    return Err(EINVAL);
                }
                put_u32(&mut b, 4, self.facing as u32);
                Ok(b)
            }
            ioc::G_EXT_CTRLS => {
                let mut b = read_payload(r, EXT_CONTROLS_SIZE)?;
                let (which, count) = (get_u32(&b, 0), get_u32(&b, 4) as usize);
                if !matches!(which, CTRL_WHICH_CUR_VAL | CTRL_WHICH_DEF_VAL | CTRL_CLASS_USER) || count == 0 || count > 8 {
                    return Err(EINVAL);
                }
                let mut list = read_payload(r, count * EXT_CONTROL_SIZE)?;
                for i in 0..count {
                    if get_u32(&list, i * EXT_CONTROL_SIZE) != CID_LENS_FACING {
                        put_u32(&mut b, 8, i as u32);
                        return Err(EINVAL);
                    }
                    put_u64(&mut list, i * EXT_CONTROL_SIZE + 12, self.facing as u64);
                }
                put_u32(&mut b, 8, count as u32);
                b.extend_from_slice(&list);
                Ok(b)
            }
            ioc::S_CTRL | ioc::S_EXT_CTRLS | ioc::TRY_EXT_CTRLS => Err(EINVAL),
            ioc_cam::ENUMINPUT => {
                let mut b = read_payload(r, ENUMINPUT_SIZE)?;
                if get_u32(&b, 0) != 0 {
                    return Err(EINVAL);
                }
                b[4..].fill(0);
                put_str(&mut b, 4, 32, "Camera");
                put_u32(&mut b, 36, INPUT_TYPE_CAMERA);
                Ok(b)
            }
            ioc_cam::G_INPUT => {
                read_payload(r, 4)?;
                Ok(vec![0; 4])
            }
            ioc_cam::S_INPUT => {
                let b = read_payload(r, 4)?;
                if get_u32(&b, 0) != 0 {
                    return Err(EINVAL);
                }
                Ok(b)
            }
            ioc::SUBSCRIBE_EVENT | ioc::UNSUBSCRIBE_EVENT => {
                // Nothing ever happens to subscribe to.
                let b = read_payload(r, SUBSCRIPTION_SIZE)?;
                if code == ioc::SUBSCRIBE_EVENT && get_u32(&b, 0) != EVENT_ALL {
                    return Err(EINVAL);
                }
                Ok(Vec::new())
            }
            _ => Err(ENOTTY),
        }
    }

    /// A frame into the streaming session's oldest queued buffer, if one
    /// is due.
    fn produce(&mut self, now: Instant) {
        let Some(id) = self.streamer() else { return };
        let Some(due) = self.next else { return };
        if now < due {
            return;
        }
        let Some(s) = self.sessions.get(&id) else { return };
        let (w, h) = s.dims();
        let every = Duration::from_micros(1_000_000 / s.fps.max(1) as u64);
        // Late (a pause): don't catch up with a burst.
        self.next = Some(if now - due > every { now + every } else { due + every });
        let Some(index) = s.queue.front().copied() else {
            // The guest holds every buffer: the frame is skipped, but the
            // source still hears the camera is wanted.
            let _ = self.source.frame(w, h, s.fps);
            return;
        };
        let pic = self.source.frame(w, h, s.fps);
        let Some(s) = self.sessions.get_mut(&id) else { return };
        s.queue.pop_front();
        let Some(b) = s.bufs.get_mut(index as usize) else { return };
        b.queued = false;
        let size = nv12_size(w, h);
        let ok = match pic.as_deref() {
            Some(px) if px.len() == size as usize && b.len >= size => self.window.write(GuestAddress(b.off), px).is_ok(),
            _ => false,
        };
        let used = if ok { size } else { 0 };
        let (off, len) = (b.off, b.len);
        let seq = s.sequence;
        s.sequence = s.sequence.wrapping_add(1);
        // The guest driver takes events of the full size (all planes).
        let mut ev = vec![0u8; 8 + BUFFER_SIZE + MAX_PLANES * PLANE_SIZE];
        put_u32(&mut ev, 0, EVT_DQBUF);
        put_u32(&mut ev, 4, id);
        let o = 8;
        put_u32(&mut ev, o + buf::INDEX, index);
        put_u32(&mut ev, o + buf::TYPE, CAPTURE_MPLANE);
        // No timestamp: the HAL stamps the frame with its own clock.
        put_u32(&mut ev, o + buf::FLAGS, BUF_FLAG_TIMESTAMP_UNKNOWN | if ok { 0 } else { BUF_FLAG_ERROR });
        put_u32(&mut ev, o + buf::FIELD, FIELD_NONE);
        put_u32(&mut ev, o + buf::SEQUENCE, seq);
        put_u32(&mut ev, o + buf::MEMORY, MEMORY_MMAP);
        put_u32(&mut ev, o + buf::LENGTH, 1);
        let p = o + BUFFER_SIZE;
        put_u32(&mut ev, p + plane::BYTESUSED, used);
        put_u32(&mut ev, p + plane::LENGTH, len);
        put_u32(&mut ev, p + plane::MEM_OFFSET, off as u32);
        self.event(ev);
    }

    fn saved(&self) -> Vec<Saved> {
        self.sessions
            .iter()
            .map(|(&id, s)| Saved {
                id,
                size: s.size,
                fps: s.fps,
                bufs: s.bufs.iter().map(|b| (b.off, b.len, b.queued)).collect(),
                queue: s.queue.iter().copied().collect(),
                streaming: s.streaming,
                sequence: s.sequence,
            })
            .collect()
    }

    /// Sessions from a snapshot (a file the user could have changed):
    /// whatever doesn't hold together is dropped, and the guest gets
    /// errors for it.
    fn restore(&mut self, data: &[u8]) {
        let saved: Vec<Saved> = serde_json::from_slice(data).unwrap_or_default();
        for sv in saved {
            if sv.id >= MAX_SESSIONS || self.sessions.contains_key(&sv.id) || sv.size >= SIZES.len() || !RATES.contains(&sv.fps) || sv.bufs.len() > MAX_BUFS as usize {
                continue;
            }
            let (w, h) = SIZES[sv.size];
            let size = nv12_size(w, h);
            let mut s = Session { size: sv.size, fps: sv.fps, bufs: Vec::new(), queue: VecDeque::new(), streaming: false, sequence: sv.sequence };
            let mut ok = true;
            for &(off, len, _) in &sv.bufs {
                if len != size || off + len as u64 > CAM_WINDOW || !self.alloc.claim(off, len as u64) {
                    ok = false;
                    break;
                }
                s.bufs.push(Buf { off, len, queued: false });
            }
            for &i in &sv.queue {
                match s.bufs.get_mut(i as usize) {
                    Some(b) if !b.queued && sv.bufs[i as usize].2 => {
                        b.queued = true;
                        s.queue.push_back(i);
                    }
                    _ => ok = false,
                }
            }
            if !ok {
                for b in &s.bufs {
                    self.alloc.free(b.off);
                }
                log::warn!("camera: session {}: saved state doesn't hold together", sv.id);
                continue;
            }
            s.streaming = sv.streaming && !s.bufs.is_empty() && self.streamer().is_none();
            self.sessions.insert(sv.id, s);
        }
        self.streaming_changed();
    }
}

impl QueueHandler for Handler {
    fn process_queue(&mut self, ctx: &mut QueueCtx, q: usize) {
        if q == 0 {
            loop {
                let chain = match ctx.queues[0].pop(&ctx.mem) {
                    Ok(Some(c)) => c,
                    Ok(None) => break,
                    Err(e) => {
                        log::warn!("camera: commandq: {e}");
                        break;
                    }
                };
                let head = chain.head();
                let mut n = 0;
                if let Ok((mut r, mut w)) = chain.into_rw() {
                    self.command(&mut r, &mut w);
                    n = w.written() as u32;
                }
                ctx.add_used(0, head, n);
            }
        }
        self.produce(Instant::now());
        self.flush_events(ctx);
    }

    fn tick_interval(&mut self) -> Option<Duration> {
        self.next.map(|t| t.saturating_duration_since(Instant::now()).max(Duration::from_millis(1)))
    }

    fn tick(&mut self, ctx: &mut QueueCtx) {
        self.produce(Instant::now());
        self.flush_events(ctx);
    }

    /// The VM pauses: answer what the guest waits on first (its driver
    /// gives up on a command after 5 s).
    fn quiesce(&mut self, ctx: &mut QueueCtx) {
        self.process_queue(ctx, 0);
    }
}

impl VirtioDevice for Camera {
    fn device_type(&self) -> u32 {
        types::MEDIA
    }
    fn name(&self) -> String {
        "camera".into()
    }
    fn queue_max_sizes(&self) -> Vec<u16> {
        vec![128, 128]
    }
    fn device_features(&self) -> u64 {
        0
    }
    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let mut cfg = [0u8; 40];
        put_u32(&mut cfg, 0, CAP_VIDEO_CAPTURE_MPLANE | CAP_STREAMING | CAP_EXT_PIX_FORMAT);
        put_u32(&mut cfg, 4, 0); // VFL_TYPE_VIDEO
        put_str(&mut cfg, 8, 32, "vroom camera");
        for (i, b) in data.iter_mut().enumerate() {
            *b = cfg.get(offset as usize + i).copied().unwrap_or(0);
        }
    }
    fn shm_regions(&self) -> Vec<(u8, u64)> {
        vec![(0, CAM_WINDOW)]
    }
    fn set_shm_base(&mut self, id: u8, gpa: u64) {
        if id == 0 {
            self.placer.place(gpa);
        }
    }
    fn activate(&mut self, ctx: ActivateContext) -> Result<()> {
        let h = self.handler();
        self.worker.start("camera", ctx, h, false)
    }
    fn queue_notify(&mut self, q: u16) {
        self.worker.notify(q);
    }
    fn reset(&mut self) {
        self.worker.stop_with(|h| h.close_all());
    }
    fn pause(&mut self) {
        self.worker.pause();
    }
    fn resume(&mut self) {
        self.worker.resume();
    }
    fn save_active(&mut self) -> Result<DeviceState> {
        let saved = self.worker.with(|_, h| h.saved()).unwrap_or_default();
        let data = serde_json::to_vec(&saved).map_err(|e| crate::Error::Device(e.to_string()))?;
        Ok(DeviceState { queues: self.worker.queues(), data })
    }
    fn restore_active(&mut self, ctx: ActivateContext, data: &[u8]) -> Result<()> {
        let mut h = self.handler();
        h.restore(data);
        self.worker.start("camera", ctx, h, true)
    }
}

#[cfg(test)]
#[path = "cam_tests.rs"]
mod tests;
