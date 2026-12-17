use std::sync::Mutex;

use super::*;
use crate::queue::tests::{TestRing, DATA};

/// A source that fills frames with one byte and records what it hears.
#[derive(Default)]
struct Fake {
    asked: Mutex<Vec<(u32, u32, u32)>>,
    stopped: Mutex<u32>,
}

impl FrameSource for Fake {
    fn frame(&self, w: u32, h: u32, fps: u32) -> Option<Arc<Vec<u8>>> {
        self.asked.lock().unwrap().push((w, h, fps));
        Some(Arc::new(vec![7; nv12_size(w, h) as usize]))
    }
    fn stopped(&self) {
        *self.stopped.lock().unwrap() += 1;
    }
}

struct T {
    h: Handler,
    src: Arc<Fake>,
}

impl T {
    fn new() -> T {
        let src = Arc::new(Fake::default());
        let window = GuestMemory::new(&[(GuestAddress(0), CAM_WINDOW)]).unwrap();
        let h = Handler {
            source: src.clone(),
            facing: Facing::Back,
            window,
            sessions: BTreeMap::new(),
            alloc: Alloc::default(),
            events: VecDeque::new(),
            next: None,
        };
        T { h, src }
    }

    fn cmd(&mut self, input: &[u8], out: u32) -> Vec<u8> {
        let mut ring = TestRing::new(4);
        let mut q = ring.q.clone();
        let head = ring.add_chain(&[(input.len() as u32, false), (out.max(1), true)]);
        ring.mem.write(GuestAddress(DATA + 0x1000 * head as u64), input).unwrap();
        let chain = q.pop(&ring.mem).unwrap().unwrap();
        let (mut r, mut w) = chain.into_rw().unwrap();
        self.h.command(&mut r, &mut w);
        let mut v = vec![0u8; w.written()];
        ring.mem.read(GuestAddress(DATA + 0x1000 * (head as u64 + 1)), &mut v).unwrap();
        v
    }

    fn open(&mut self) -> u32 {
        let r = self.cmd(&[1, 0, 0, 0, 0, 0, 0, 0], 16);
        assert_eq!(get_u32(&r, 0), 0);
        get_u32(&r, 8)
    }

    fn ioctl_on(&mut self, id: u32, code: u32, payload: &[u8], out: u32) -> (u32, Vec<u8>) {
        let mut c = vec![0u8; 16];
        put_u32(&mut c, 0, CMD_IOCTL);
        put_u32(&mut c, 8, id);
        put_u32(&mut c, 12, code);
        c.extend_from_slice(payload);
        let r = self.cmd(&c, 8 + out);
        (get_u32(&r, 0), r.get(8..).unwrap_or(&[]).to_vec())
    }

    fn ioctl(&mut self, code: u32, payload: &[u8], out: u32) -> (u32, Vec<u8>) {
        self.ioctl_on(0, code, payload, out)
    }

    fn reqbufs(&mut self, id: u32, count: u32) -> u32 {
        let mut b = vec![0u8; REQBUFS_SIZE];
        put_u32(&mut b, 0, count);
        put_u32(&mut b, 4, CAPTURE_MPLANE);
        put_u32(&mut b, 8, MEMORY_MMAP);
        let (st, r) = self.ioctl_on(id, ioc::REQBUFS, &b, REQBUFS_SIZE as u32);
        assert_eq!(st, 0);
        get_u32(&r, 0)
    }

    fn qbuf(&mut self, id: u32, index: u32) -> u32 {
        let mut b = vec![0u8; BUFFER_SIZE + PLANE_SIZE];
        put_u32(&mut b, buf::INDEX, index);
        put_u32(&mut b, buf::TYPE, CAPTURE_MPLANE);
        put_u32(&mut b, buf::MEMORY, MEMORY_MMAP);
        put_u32(&mut b, buf::LENGTH, 1);
        self.ioctl_on(id, ioc::QBUF, &b, (BUFFER_SIZE + PLANE_SIZE) as u32).0
    }

    fn stream(&mut self, id: u32, code: u32) -> u32 {
        self.ioctl_on(id, code, &CAPTURE_MPLANE.to_le_bytes(), 0).0
    }

    /// (index, flags, bytesused, offset) of buffers handed back.
    fn dequeued(&mut self) -> Vec<(u32, u32, u32, u32)> {
        self.h
            .events
            .drain(..)
            .map(|e| {
                assert_eq!(get_u32(&e, 0), EVT_DQBUF);
                // Full size: the guest driver drops shorter events.
                assert_eq!(e.len(), 8 + BUFFER_SIZE + MAX_PLANES * PLANE_SIZE);
                let p = 8 + BUFFER_SIZE;
                (get_u32(&e, 8 + buf::INDEX), get_u32(&e, 8 + buf::FLAGS), get_u32(&e, p + plane::BYTESUSED), get_u32(&e, p + plane::MEM_OFFSET))
            })
            .collect()
    }
}

#[test]
fn offers_nv12_at_discrete_sizes_and_rates() {
    let mut t = T::new();
    t.open();
    let mut d = vec![0u8; FMTDESC_SIZE];
    put_u32(&mut d, 4, CAPTURE_MPLANE);
    let (st, r) = t.ioctl(ioc::ENUM_FMT, &d, FMTDESC_SIZE as u32);
    assert_eq!((st, get_u32(&r, 44)), (0, PIX_NV12));
    put_u32(&mut d, 0, 1);
    assert_eq!(t.ioctl(ioc::ENUM_FMT, &d, FMTDESC_SIZE as u32).0, EINVAL);
    for (i, &(w, h)) in SIZES.iter().enumerate() {
        let mut f = vec![0u8; FRMSIZEENUM_SIZE];
        put_u32(&mut f, 0, i as u32);
        put_u32(&mut f, 4, PIX_NV12);
        let (st, r) = t.ioctl(ioc::ENUM_FRAMESIZES, &f, FRMSIZEENUM_SIZE as u32);
        assert_eq!((st, get_u32(&r, 8), get_u32(&r, 12), get_u32(&r, 16)), (0, 1, w, h));
        for (j, &fps) in RATES.iter().enumerate() {
            let mut iv = vec![0u8; FRMIVALENUM_SIZE];
            put_u32(&mut iv, 0, j as u32);
            put_u32(&mut iv, 4, PIX_NV12);
            put_u32(&mut iv, 8, w);
            put_u32(&mut iv, 12, h);
            let (st, r) = t.ioctl(ioc::ENUM_FRAMEINTERVALS, &iv, FRMIVALENUM_SIZE as u32);
            assert_eq!((st, get_u32(&r, 16), get_u32(&r, 20), get_u32(&r, 24)), (0, 1, 1, fps));
        }
    }
    let mut f = vec![0u8; FRMSIZEENUM_SIZE];
    put_u32(&mut f, 0, SIZES.len() as u32);
    put_u32(&mut f, 4, PIX_NV12);
    assert_eq!(t.ioctl(ioc::ENUM_FRAMESIZES, &f, FRMSIZEENUM_SIZE as u32).0, EINVAL);
    // S_FMT snaps to an offered size of the same shape.
    let mut f = vec![0u8; FORMAT_SIZE];
    put_u32(&mut f, fmt::TYPE, CAPTURE_MPLANE);
    put_u32(&mut f, fmt::WIDTH, 1000);
    put_u32(&mut f, fmt::HEIGHT, 750);
    let (st, r) = t.ioctl(ioc::S_FMT, &f, FORMAT_SIZE as u32);
    assert_eq!((st, get_u32(&r, fmt::WIDTH), get_u32(&r, fmt::HEIGHT), get_u32(&r, fmt::SIZEIMAGE)), (0, 640, 480, 640 * 480 * 3 / 2));
    // Output queues don't exist.
    put_u32(&mut f, fmt::TYPE, OUTPUT_MPLANE);
    assert_eq!(t.ioctl(ioc::S_FMT, &f, FORMAT_SIZE as u32).0, EINVAL);
}

#[test]
fn lens_facing_is_found_by_name_and_read() {
    let mut t = T::new();
    t.open();
    let mut q = vec![0u8; QUERYCTRL_SIZE];
    put_u32(&mut q, 0, CTRL_FLAG_NEXT_CTRL);
    let (st, r) = t.ioctl(ioc::QUERYCTRL, &q, QUERYCTRL_SIZE as u32);
    assert_eq!(st, 0);
    assert_eq!(&r[8..20], b"LENS_FACING\0");
    let id = get_u32(&r, 0);
    // The enumeration ends after it.
    put_u32(&mut q, 0, id | CTRL_FLAG_NEXT_CTRL);
    assert_eq!(t.ioctl(ioc::QUERYCTRL, &q, QUERYCTRL_SIZE as u32).0, EINVAL);
    let mut c = vec![0u8; EXT_CONTROLS_SIZE];
    put_u32(&mut c, 4, 1);
    let mut item = vec![0u8; EXT_CONTROL_SIZE];
    put_u32(&mut item, 0, id);
    c.extend_from_slice(&item);
    let (st, r) = t.ioctl(ioc::G_EXT_CTRLS, &c, (EXT_CONTROLS_SIZE + EXT_CONTROL_SIZE) as u32);
    assert_eq!((st, get_u32(&r, EXT_CONTROLS_SIZE + 12)), (0, Facing::Back as u32));
    // A hostile count: refused before reading anything more.
    put_u32(&mut c, 4, 1 << 30);
    assert_eq!(t.ioctl(ioc::G_EXT_CTRLS, &c, 64).0, EINVAL);
}

#[test]
fn streams_frames_from_the_source_at_its_rate() {
    let mut t = T::new();
    let id = t.open();
    assert_eq!(t.reqbufs(id, 4), 4);
    // The guest can only map its own buffers.
    let mut m = vec![0u8; 20];
    put_u32(&mut m, 0, CMD_MMAP);
    put_u32(&mut m, 8, id);
    put_u32(&mut m, 16, 12345);
    assert_eq!(get_u32(&t.cmd(&m, 24), 0), EINVAL);
    // Streaming without buffers queued: no frames, no panic.
    assert_eq!(t.stream(id, ioc::STREAMON), 0);
    let start = Instant::now();
    t.h.produce(start);
    assert!(t.dequeued().is_empty());
    for i in 0..4 {
        assert_eq!(t.qbuf(id, i), 0);
    }
    assert_eq!(t.qbuf(id, 0), EINVAL, "already queued");
    assert_eq!(t.qbuf(id, 9), EINVAL);
    // One frame each 1/30 s, not more.
    let every = Duration::from_micros(1_000_000 / 30);
    t.h.next = Some(start);
    t.h.produce(start);
    t.h.produce(start + every / 2);
    let got = t.dequeued();
    let size = 1280 * 720 * 3 / 2;
    assert_eq!(got.len(), 1);
    assert_eq!((got[0].0, got[0].1 & BUF_FLAG_ERROR, got[0].2), (0, 0, size));
    let mut px = vec![0u8; 16];
    t.h.window.read(GuestAddress(got[0].3 as u64), &mut px).unwrap();
    assert!(px.iter().all(|&b| b == 7));
    t.h.produce(start + every);
    assert_eq!(t.dequeued()[0].0, 1);
    assert_eq!(t.src.asked.lock().unwrap()[0], (1280, 720, 30));
    // A second reader can't stream at the same time.
    let other = t.open();
    t.reqbufs(other, 2);
    assert_eq!(t.stream(other, ioc::STREAMON), EBUSY);
    // Closing the streamer stops the source.
    t.cmd(&[2, 0, 0, 0, 0, 0, 0, 0, id as u8, 0, 0, 0, 0, 0, 0, 0], 8);
    assert_eq!(*t.src.stopped.lock().unwrap(), 1);
    assert_eq!(t.h.next, None);
}

#[test]
fn snapshot_keeps_sessions_and_drops_nonsense() {
    let mut t = T::new();
    let id = t.open();
    t.reqbufs(id, 3);
    t.qbuf(id, 1);
    t.stream(id, ioc::STREAMON);
    let data = serde_json::to_vec(&t.h.saved()).unwrap();
    let mut u = T::new();
    u.h.restore(&data);
    let s = &u.h.sessions[&id];
    assert!(s.streaming);
    assert_eq!(s.queue, [1]);
    assert_eq!(s.bufs.len(), 3);
    // Overlapping buffers, a buffer off the window, a bad size: dropped.
    let mut bad: Vec<Saved> = serde_json::from_slice(&data).unwrap();
    bad[0].bufs[1].0 = bad[0].bufs[0].0;
    let mut far = bad[0].clone();
    far.id = 5;
    far.bufs = vec![(CAM_WINDOW, far.bufs[0].1, false)];
    let mut big = bad[0].clone();
    big.id = 6;
    big.size = 99;
    bad.extend([far, big]);
    let mut v = T::new();
    v.h.restore(&serde_json::to_vec(&bad).unwrap());
    assert!(v.h.sessions.is_empty());
    v.h.restore(b"not json");
    assert!(v.h.sessions.is_empty());
}
