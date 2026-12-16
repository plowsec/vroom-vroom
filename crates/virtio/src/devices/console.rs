//! virtio-console (MULTIPORT). Ports, in order:
//! - named ports: the guest sees /dev/virtio-ports/<name>;
//! - console ports (VIRTIO_CONSOLE_CONSOLE_PORT): the guest makes an hvc
//!   tty for each, /dev/hvc0, hvc1... in port order.
//!
//! Each port's host end is a [`Sink`]: a unix stream (both ways), a log
//! file (guest output only, size-capped) or nothing (guest output dropped).
//! A Linux console write spins until we hand its buffer back, so file and
//! null ports take every guest buffer at once, whatever the host does.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::os::unix::net::UnixStream as StdUnixStream;

use mio::net::UnixStream;
use mio::{Interest, Registry, Token};
use serde::{Deserialize, Serialize};

use crate::worker::{QueueCtx, QueueHandler, WorkerSlot, BACKEND_TOKEN_BASE, MAX_QUEUES, RESUME_TOKEN};
use crate::{types, ActivateContext, DeviceState, Result, VirtioDevice};

const F_MULTIPORT: u64 = 1 << 1;

const DEVICE_READY: u16 = 0;
const DEVICE_ADD: u16 = 1;
const PORT_READY: u16 = 3;
const CONSOLE_PORT: u16 = 4;
const PORT_OPEN: u16 = 6;
const PORT_NAME: u16 = 7;

const CTRL_RX: usize = 2;
const CTRL_TX: usize = 3;
/// Per-direction buffering cap per pipe port.
const BUF_CAP: usize = 1 << 20;
/// Most ports a device has: port 0 and control, then a queue pair each.
pub const MAX_PORTS: usize = MAX_QUEUES / 2 - 1;
/// Control messages waiting for the guest's buffers: a guest that asks
/// again and again (DEVICE_READY) without taking them can't grow this.
const CTRL_OUT_MAX: usize = 4 * MAX_PORTS;
/// Default cap of a log file sink.
pub const LOG_CAP: u64 = 64 << 20;
/// Guest output is read in pieces of this size (a chain can be large).
const CHUNK: usize = 16 << 10;

fn port_rx(p: usize) -> usize {
    if p == 0 {
        0
    } else {
        2 + 2 * p
    }
}

fn port_tx(p: usize) -> usize {
    port_rx(p) + 1
}

/// Which queue belongs to which port (None = control).
fn queue_port(q: usize) -> Option<(usize, bool)> {
    match q {
        0 => Some((0, false)),
        1 => Some((0, true)),
        2 | 3 => None,
        q => Some(((q - 2) / 2, q % 2 == 1)),
    }
}

/// A log file the guest's output is appended to. Past `cap` bytes it is
/// emptied and starts again (a line says so): a guest can't fill the disk.
#[derive(Debug)]
pub struct LogFile {
    file: File,
    cap: u64,
    len: u64,
}

impl LogFile {
    /// `file`: opened for appending (by the VMM, before its sandbox).
    pub fn new(file: File, cap: u64) -> io::Result<Self> {
        let len = file.metadata()?.len();
        Ok(LogFile { file, cap: cap.max(4096), len })
    }

    fn try_clone(&self) -> io::Result<Self> {
        Ok(LogFile { file: self.file.try_clone()?, cap: self.cap, len: self.len })
    }

    /// Append, emptying the file first if this would pass the cap.
    fn append(&mut self, data: &[u8]) -> io::Result<()> {
        let data = &data[..data.len().min(self.cap as usize / 2)];
        if self.len + data.len() as u64 > self.cap {
            self.file.set_len(0)?;
            // Not needed with O_APPEND; a file opened without it too.
            self.file.rewind()?;
            let note = format!("[vroom: log emptied at {} MiB]\n", self.cap >> 20);
            self.file.write_all(note.as_bytes())?;
            self.len = note.len() as u64;
        }
        self.file.write_all(data)?;
        self.len += data.len() as u64;
        Ok(())
    }
}

/// Where a port's guest output goes (and its input comes from).
#[derive(Debug)]
pub enum Sink {
    /// A byte pipe both ways: the host end of a socketpair.
    Pipe(StdUnixStream),
    /// Appended to a capped log file; the guest gets no input.
    File(LogFile),
    /// Dropped; the guest gets no input.
    Null,
}

impl Sink {
    fn try_clone(&self) -> io::Result<Self> {
        Ok(match self {
            Sink::Pipe(s) => Sink::Pipe(s.try_clone()?),
            Sink::File(f) => Sink::File(f.try_clone()?),
            Sink::Null => Sink::Null,
        })
    }
}

/// One port as the guest sees it, and its host end.
#[derive(Debug)]
pub struct PortSpec {
    /// /dev/virtio-ports/<name>. None: no name (console ports need none).
    pub name: Option<String>,
    /// A console port: the guest makes an hvc tty for it.
    pub console: bool,
    pub sink: Sink,
}

impl PortSpec {
    /// A named port (the guest agent's).
    pub fn named(name: &str, sink: Sink) -> Self {
        PortSpec { name: Some(name.into()), console: false, sink }
    }

    /// A console port, /dev/hvcN.
    pub fn console(sink: Sink) -> Self {
        PortSpec { name: None, console: true, sink }
    }
}

/// What a snapshot keeps of a port. The same for every kind of port: a
/// VM saved before console ports existed resumes as it was.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct PortState {
    guest_open: bool,
}

#[derive(Debug)]
enum Backend {
    Pipe { stream: UnixStream, to_guest: VecDeque<u8>, to_host: VecDeque<u8>, host_closed: bool },
    File { log: LogFile, failed: bool },
    Null,
}

#[derive(Debug)]
struct Port {
    name: Option<String>,
    console: bool,
    state: PortState,
    backend: Backend,
}

#[derive(Debug)]
pub struct Console {
    /// Moved into the worker (clones) while active.
    ports: Vec<PortSpec>,
    saved: Vec<PortState>,
    worker: WorkerSlot<ConsoleHandler>,
}

impl Console {
    /// Named ports, each a pipe to the host end of a socketpair.
    pub fn new(ports: Vec<(String, StdUnixStream)>) -> Result<Self> {
        Self::with_ports(ports.into_iter().map(|(n, s)| PortSpec::named(&n, Sink::Pipe(s))).collect())
    }

    /// Any mix of ports, numbered in order (console ports: hvc0, hvc1...
    /// in the order they come here).
    pub fn with_ports(ports: Vec<PortSpec>) -> Result<Self> {
        if ports.is_empty() || ports.len() > MAX_PORTS {
            return Err(crate::Error::Device(format!("console: 1..={MAX_PORTS} ports")));
        }
        for p in &ports {
            if p.name.as_ref().is_some_and(|n| n.is_empty() || n.len() > 64 || n.bytes().any(|b| !b.is_ascii_graphic())) {
                return Err(crate::Error::Device(format!("console: bad port name {:?}", p.name)));
            }
        }
        Ok(Console { saved: vec![PortState::default(); ports.len()], ports, worker: WorkerSlot::default() })
    }

    fn handler(&self) -> Result<ConsoleHandler> {
        let mut ports = Vec::new();
        for (i, spec) in self.ports.iter().enumerate() {
            let backend = match spec.sink.try_clone()? {
                Sink::Pipe(s) => {
                    s.set_nonblocking(true)?;
                    Backend::Pipe {
                        stream: UnixStream::from_std(s),
                        to_guest: VecDeque::new(),
                        to_host: VecDeque::new(),
                        host_closed: false,
                    }
                }
                Sink::File(log) => Backend::File { log, failed: false },
                Sink::Null => Backend::Null,
            };
            ports.push(Port {
                name: spec.name.clone(),
                console: spec.console,
                state: self.saved.get(i).cloned().unwrap_or_default(),
                backend,
            });
        }
        Ok(ConsoleHandler { ports, ctrl_out: VecDeque::new() })
    }
}

#[derive(Debug)]
pub struct ConsoleHandler {
    ports: Vec<Port>,
    ctrl_out: VecDeque<Vec<u8>>,
}

fn ctrl(id: u32, event: u16, value: u16) -> Vec<u8> {
    let mut v = id.to_le_bytes().to_vec();
    v.extend_from_slice(&event.to_le_bytes());
    v.extend_from_slice(&value.to_le_bytes());
    v
}

impl ConsoleHandler {
    fn ctrl_push(&mut self, m: Vec<u8>) {
        if self.ctrl_out.len() < CTRL_OUT_MAX {
            self.ctrl_out.push_back(m);
        }
    }

    fn control_from_guest(&mut self, ctx: &mut QueueCtx) {
        loop {
            let chain = match ctx.queues[CTRL_TX].pop(&ctx.mem) {
                Ok(Some(c)) => c,
                _ => break,
            };
            let head = chain.head();
            if let Ok((mut r, _)) = chain.into_rw() {
                let id: u32 = r.read_obj().map(u32::from_le).unwrap_or(u32::MAX);
                let event: u16 = r.read_obj().map(u16::from_le).unwrap_or(u16::MAX);
                let value: u16 = r.read_obj().map(u16::from_le).unwrap_or(0);
                let idx = id as usize;
                match event {
                    DEVICE_READY if value == 1 => {
                        for i in 0..self.ports.len() {
                            self.ctrl_push(ctrl(i as u32, DEVICE_ADD, 0));
                        }
                    }
                    PORT_READY if value == 1 && idx < self.ports.len() => {
                        // As QEMU: console first, then the name, then open.
                        if self.ports[idx].console {
                            self.ctrl_push(ctrl(id, CONSOLE_PORT, 1));
                        }
                        if let Some(name) = &self.ports[idx].name {
                            let mut m = ctrl(id, PORT_NAME, 1);
                            m.extend_from_slice(name.as_bytes());
                            self.ctrl_push(m);
                        }
                        self.ctrl_push(ctrl(id, PORT_OPEN, 1));
                    }
                    PORT_OPEN if idx < self.ports.len() => {
                        let p = &mut self.ports[idx];
                        p.state.guest_open = value == 1;
                        if let (false, Backend::Pipe { to_guest, .. }) = (p.state.guest_open, &mut p.backend) {
                            to_guest.clear();
                        }
                    }
                    _ => {}
                }
            }
            ctx.add_used(CTRL_TX, head, 0);
        }
    }

    fn control_to_guest(&mut self, ctx: &mut QueueCtx) {
        while let Some(m) = self.ctrl_out.front() {
            let chain = match ctx.queues[CTRL_RX].pop(&ctx.mem) {
                Ok(Some(c)) => c,
                _ => break,
            };
            let head = chain.head();
            let mut len = 0;
            if let Ok((_, mut w)) = chain.into_rw() {
                if w.write_all(m).is_ok() {
                    len = m.len() as u32;
                }
            }
            self.ctrl_out.pop_front();
            ctx.add_used(CTRL_RX, head, len);
        }
    }

    fn guest_to_host(&mut self, ctx: &mut QueueCtx, p: usize) {
        let q = port_tx(p);
        let Some(port) = self.ports.get_mut(p) else { return };
        loop {
            // Backpressure for pipes only: stop taking guest buffers while
            // the host is slow. Files and null take everything now.
            if let Backend::Pipe { to_host, .. } = &port.backend {
                if to_host.len() >= BUF_CAP {
                    break;
                }
            }
            let chain = match ctx.queues.get_mut(q).map(|qq| qq.pop(&ctx.mem)) {
                Some(Ok(Some(c))) => c,
                _ => break,
            };
            let head = chain.head();
            match &mut port.backend {
                Backend::Null => {}
                Backend::Pipe { to_host, host_closed, .. } => {
                    if let Ok((mut r, _)) = chain.into_rw() {
                        if let Ok(v) = r.read_to_vec() {
                            if !*host_closed {
                                to_host.extend(v);
                            }
                        }
                    }
                }
                Backend::File { log, failed } => {
                    if let Ok((mut r, _)) = chain.into_rw() {
                        let mut buf = [0u8; CHUNK];
                        while r.available() > 0 {
                            let n = r.available().min(CHUNK);
                            if r.read_exact(&mut buf[..n]).is_err() {
                                break;
                            }
                            if *failed {
                                continue;
                            }
                            if let Err(e) = log.append(&buf[..n]) {
                                log::warn!("console port {p}: log file: {e}; its output is dropped from now on");
                                *failed = true;
                            }
                        }
                    }
                }
            }
            ctx.add_used(q, head, 0);
        }
        if let Backend::Pipe { stream, to_host, host_closed, .. } = &mut port.backend {
            flush_to_host(stream, to_host, host_closed);
        }
    }

    fn host_to_guest(&mut self, ctx: &mut QueueCtx, p: usize) {
        let q = port_rx(p);
        let Some(port) = self.ports.get_mut(p) else { return };
        let Backend::Pipe { stream, to_guest, host_closed, .. } = &mut port.backend else { return };
        // Read what the host has, within the cap.
        let mut buf = [0u8; 16384];
        while to_guest.len() < BUF_CAP && !*host_closed {
            match stream.read(&mut buf) {
                Ok(0) => *host_closed = true,
                Ok(n) => {
                    if port.state.guest_open {
                        to_guest.extend(&buf[..n]);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => *host_closed = true,
            }
        }
        while !to_guest.is_empty() {
            let chain = match ctx.queues.get_mut(q).map(|qq| qq.pop(&ctx.mem)) {
                Some(Ok(Some(c))) => c,
                _ => break,
            };
            let head = chain.head();
            let mut len = 0;
            if let Ok((_, mut w)) = chain.into_rw() {
                let n = w.available().min(to_guest.len());
                let data: Vec<u8> = to_guest.drain(..n).collect();
                if w.write_all(&data).is_ok() {
                    len = n as u32;
                }
            }
            ctx.add_used(q, head, len);
        }
    }
}

fn flush_to_host(stream: &mut UnixStream, to_host: &mut VecDeque<u8>, host_closed: &mut bool) {
    while !to_host.is_empty() {
        let (a, _) = to_host.as_slices();
        match stream.write(a) {
            Ok(0) => break,
            Ok(n) => {
                to_host.drain(..n);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(_) => {
                *host_closed = true;
                to_host.clear();
            }
        }
    }
}

impl QueueHandler for ConsoleHandler {
    fn process_queue(&mut self, ctx: &mut QueueCtx, q: usize) {
        match queue_port(q) {
            None => {
                if q == CTRL_TX {
                    self.control_from_guest(ctx);
                }
                self.control_to_guest(ctx);
            }
            Some((p, true)) => self.guest_to_host(ctx, p),
            Some((p, false)) => self.host_to_guest(ctx, p),
        }
    }

    fn backend_ready(&mut self, ctx: &mut QueueCtx, token: usize) {
        let ports: Vec<usize> = if token == RESUME_TOKEN {
            (0..self.ports.len()).collect()
        } else {
            vec![token.wrapping_sub(BACKEND_TOKEN_BASE)]
        };
        for p in ports {
            if p < self.ports.len() {
                self.guest_to_host(ctx, p);
                self.host_to_guest(ctx, p);
            }
        }
    }

    fn register(&mut self, reg: &Registry) -> io::Result<()> {
        for (i, p) in self.ports.iter_mut().enumerate() {
            if let Backend::Pipe { stream, .. } = &mut p.backend {
                reg.register(stream, Token(BACKEND_TOKEN_BASE + i), Interest::READABLE | Interest::WRITABLE)?;
            }
        }
        Ok(())
    }

    fn deregister(&mut self, reg: &Registry) {
        for p in &mut self.ports {
            if let Backend::Pipe { stream, .. } = &mut p.backend {
                let _ = reg.deregister(stream);
            }
        }
    }
}

impl VirtioDevice for Console {
    fn device_type(&self) -> u32 {
        types::CONSOLE
    }
    fn name(&self) -> String {
        "console".into()
    }
    fn queue_max_sizes(&self) -> Vec<u16> {
        // port0 rx/tx, control rx/tx, then rx/tx per extra port.
        vec![64; 2 + 2 * self.ports.len()]
    }
    fn device_features(&self) -> u64 {
        F_MULTIPORT | crate::features::RING_EVENT_IDX
    }
    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let mut c = [0u8; 12];
        c[4..8].copy_from_slice(&(self.ports.len() as u32).to_le_bytes());
        let o = offset as usize;
        data.fill(0);
        if o < c.len() {
            let n = data.len().min(c.len() - o);
            data[..n].copy_from_slice(&c[o..o + n]);
        }
    }
    fn activate(&mut self, ctx: ActivateContext) -> Result<()> {
        self.saved = vec![PortState::default(); self.ports.len()];
        let h = self.handler()?;
        self.worker.start("console", ctx, h, false)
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
        let ports: Vec<PortState> =
            self.worker.with(|_, h| h.ports.iter().map(|p| p.state.clone()).collect()).unwrap_or_default();
        let data = serde_json::to_vec(&ports).map_err(|e| crate::Error::Device(e.to_string()))?;
        Ok(DeviceState { queues: self.worker.queues(), data })
    }
    fn restore_active(&mut self, ctx: ActivateContext, data: &[u8]) -> Result<()> {
        let ports: Vec<PortState> = serde_json::from_slice(data).map_err(|e| crate::Error::Device(e.to_string()))?;
        if ports.len() != self.ports.len() {
            return Err(crate::Error::Device(format!(
                "console: the snapshot has {} ports, this VM {}",
                ports.len(),
                self.ports.len()
            )));
        }
        self.saved = ports;
        let h = self.handler()?;
        self.worker.start("console", ctx, h, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::queue::{Queue, VIRTQ_DESC_F_WRITE};
    use std::sync::Arc;
    use vroom_memory::{GuestAddress, GuestMemory};

    struct NoIrq;
    impl crate::VirtioInterrupt for NoIrq {
        fn signal_used_queue(&self, _q: u16) {}
        fn signal_config_changed(&self) {}
    }

    const QSIZE: u16 = 16;
    const SPAN: u64 = 0x10000;

    /// The driver's side of every queue of one device, each in its own
    /// 64 KiB of guest memory: rings, then 16 buffers of 1 KiB.
    struct Driver {
        mem: GuestMemory,
        avail: Vec<u16>,
        used_seen: Vec<u16>,
    }

    impl Driver {
        fn new(nq: usize) -> (Self, Vec<Queue>) {
            let mem = GuestMemory::new(&[(GuestAddress(0), (nq as u64 + 1) * SPAN)]).unwrap();
            let queues = (0..nq)
                .map(|q| {
                    let b = q as u64 * SPAN;
                    Queue {
                        max_size: QSIZE,
                        size: QSIZE,
                        ready: true,
                        desc_table: b,
                        avail_ring: b + 0x400,
                        used_ring: b + 0x800,
                        ..Default::default()
                    }
                })
                .collect();
            (Driver { mem, avail: vec![0; nq], used_seen: vec![0; nq] }, queues)
        }

        fn buf(q: usize, slot: u16) -> u64 {
            q as u64 * SPAN + 0x1000 + 0x400 * slot as u64
        }

        /// Offer one buffer: `data` (guest to host), or `len` writable bytes.
        fn offer(&mut self, q: usize, data: &[u8], writable: u32) {
            let slot = self.avail[q] % QSIZE;
            let b = q as u64 * SPAN;
            let addr = Self::buf(q, slot);
            let (len, flags) = if writable > 0 { (writable, VIRTQ_DESC_F_WRITE) } else { (data.len() as u32, 0) };
            self.mem.write(GuestAddress(addr), data).unwrap();
            let d = b + 16 * slot as u64;
            self.mem.write_obj(GuestAddress(d), &addr).unwrap();
            self.mem.write_obj(GuestAddress(d + 8), &len).unwrap();
            self.mem.write_obj(GuestAddress(d + 12), &flags).unwrap();
            self.mem.write_obj(GuestAddress(b + 0x400 + 4 + 2 * slot as u64), &slot).unwrap();
            self.avail[q] = self.avail[q].wrapping_add(1);
            self.mem.write_obj(GuestAddress(b + 0x400 + 2), &self.avail[q]).unwrap();
        }

        /// Buffers the device handed back since last asked: their bytes.
        fn take_used(&mut self, q: usize) -> Vec<Vec<u8>> {
            let b = q as u64 * SPAN;
            let idx: u16 = self.mem.read_obj(GuestAddress(b + 0x800 + 2)).unwrap();
            let mut out = Vec::new();
            while self.used_seen[q] != idx {
                let e = b + 0x800 + 4 + 8 * (self.used_seen[q] % QSIZE) as u64;
                let id: u32 = self.mem.read_obj(GuestAddress(e)).unwrap();
                let len: u32 = self.mem.read_obj(GuestAddress(e + 4)).unwrap();
                let mut v = vec![0u8; len as usize];
                self.mem.read(GuestAddress(Self::buf(q, id as u16)), &mut v).unwrap();
                out.push(v);
                self.used_seen[q] = self.used_seen[q].wrapping_add(1);
            }
            out
        }
    }

    fn ctrl_msgs(bufs: Vec<Vec<u8>>) -> Vec<(u32, u16, u16, Vec<u8>)> {
        bufs.into_iter()
            .map(|b| {
                let id = u32::from_le_bytes(b[0..4].try_into().unwrap());
                let ev = u16::from_le_bytes(b[4..6].try_into().unwrap());
                let val = u16::from_le_bytes(b[6..8].try_into().unwrap());
                (id, ev, val, b[8..].to_vec())
            })
            .collect()
    }

    fn setup(c: &Console) -> (Driver, ConsoleHandler, QueueCtx) {
        let (d, queues) = Driver::new(c.queue_max_sizes().len());
        let h = c.handler().unwrap();
        let ctx = QueueCtx::new(ActivateContext { mem: d.mem.clone(), queues, irq: Arc::new(NoIrq), features: F_MULTIPORT });
        (d, h, ctx)
    }

    fn give(d: &mut Driver, h: &mut ConsoleHandler, ctx: &mut QueueCtx, m: Vec<u8>) {
        d.offer(CTRL_TX, &m, 0);
        h.process_queue(ctx, CTRL_TX);
    }

    /// Control messages the device has for the driver, all of them.
    fn drain(d: &mut Driver, h: &mut ConsoleHandler, ctx: &mut QueueCtx) -> Vec<(u32, u16, u16, Vec<u8>)> {
        // Some may have gone into buffers left over from last time.
        let mut all = ctrl_msgs(d.take_used(CTRL_RX));
        while !h.ctrl_out.is_empty() {
            for _ in 0..4 {
                d.offer(CTRL_RX, &[], 128);
            }
            h.process_queue(ctx, CTRL_RX);
            all.extend(ctrl_msgs(d.take_used(CTRL_RX)));
        }
        all
    }

    /// The driver says ready, the device adds ports, the driver readies
    /// each: what the device answers to those.
    fn handshake(d: &mut Driver, h: &mut ConsoleHandler, ctx: &mut QueueCtx, ports: usize) -> Vec<(u32, u16, u16, Vec<u8>)> {
        give(d, h, ctx, ctrl(0, DEVICE_READY, 1));
        let adds = drain(d, h, ctx);
        assert_eq!(adds, (0..ports as u32).map(|p| (p, DEVICE_ADD, 0, vec![])).collect::<Vec<_>>());
        let mut got = Vec::new();
        for p in 0..ports {
            give(d, h, ctx, ctrl(p as u32, PORT_READY, 1));
            got.extend(drain(d, h, ctx));
        }
        got
    }

    #[test]
    fn queue_mapping() {
        assert_eq!(queue_port(0), Some((0, false)));
        assert_eq!(queue_port(1), Some((0, true)));
        assert_eq!(queue_port(2), None);
        assert_eq!(queue_port(3), None);
        assert_eq!(queue_port(4), Some((1, false)));
        assert_eq!(queue_port(5), Some((1, true)));
        assert_eq!((port_rx(1), port_tx(1)), (4, 5));
        assert_eq!(port_tx(MAX_PORTS - 1), MAX_QUEUES - 1);
    }

    #[test]
    fn thirty_two_console_ports_in_order() {
        const { assert!(MAX_PORTS >= 32) };
        let c = Console::with_ports((0..32).map(|_| PortSpec::console(Sink::Null)).collect()).unwrap();
        assert_eq!(c.queue_max_sizes().len(), 66);
        let mut cfg = [0u8; 12];
        c.read_config(0, &mut cfg);
        assert_eq!(u32::from_le_bytes(cfg[4..8].try_into().unwrap()), 32, "max_nr_ports");
        let (mut d, mut h, mut ctx) = setup(&c);
        let got = handshake(&mut d, &mut h, &mut ctx, 32);
        // Each port: CONSOLE_PORT then PORT_OPEN, no name, in port order.
        let want: Vec<(u32, u16, u16, Vec<u8>)> =
            (0..32).flat_map(|p| [(p, CONSOLE_PORT, 1, vec![]), (p, PORT_OPEN, 1, vec![])]).collect();
        assert_eq!(got, want);
        assert!(Console::with_ports((0..=MAX_PORTS).map(|_| PortSpec::console(Sink::Null)).collect()).is_err());
    }

    #[test]
    fn named_ports_unchanged() {
        let (a, _b) = StdUnixStream::pair().unwrap();
        let c = Console::new(vec![("org.vroom.agent.0".into(), a)]).unwrap();
        assert_eq!(c.queue_max_sizes().len(), 4);
        let (mut d, mut h, mut ctx) = setup(&c);
        let got = handshake(&mut d, &mut h, &mut ctx, 1);
        assert_eq!(got, vec![(0, PORT_NAME, 1, b"org.vroom.agent.0".to_vec()), (0, PORT_OPEN, 1, vec![])]);
    }

    #[test]
    fn a_guest_that_asks_again_and_again_gets_no_more_memory() {
        let c = Console::with_ports((0..32).map(|_| PortSpec::console(Sink::Null)).collect()).unwrap();
        let (mut d, mut h, mut ctx) = setup(&c);
        for _ in 0..40 {
            for _ in 0..QSIZE {
                d.offer(CTRL_TX, &ctrl(0, DEVICE_READY, 1), 0);
            }
            h.process_queue(&mut ctx, CTRL_TX);
        }
        assert!(h.ctrl_out.len() <= CTRL_OUT_MAX);
    }

    #[test]
    fn null_ports_take_everything_at_once() {
        let c = Console::with_ports(vec![PortSpec::console(Sink::Null), PortSpec::console(Sink::Null)]).unwrap();
        let (mut d, mut h, mut ctx) = setup(&c);
        // Many rounds of full rings: every buffer comes back each time.
        for _ in 0..100 {
            for _ in 0..QSIZE {
                d.offer(port_tx(1), &[b'x'; 1024], 0);
            }
            h.process_queue(&mut ctx, port_tx(1));
            assert_eq!(d.take_used(port_tx(1)).len(), QSIZE as usize);
        }
        // The guest never gets input.
        d.offer(port_rx(1), &[], 64);
        h.process_queue(&mut ctx, port_rx(1));
        assert!(d.take_used(port_rx(1)).is_empty());
    }

    fn log_file(cap: u64) -> (tempfile::TempDir, std::path::PathBuf, LogFile) {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("k.log");
        let f = std::fs::OpenOptions::new().create(true).append(true).open(&p).unwrap();
        (t, p.clone(), LogFile::new(f, cap).unwrap())
    }

    #[test]
    fn file_ports_append_and_stay_under_the_cap() {
        let (_t, path, log) = log_file(8192);
        let c = Console::with_ports(vec![PortSpec::console(Sink::File(log)), PortSpec::console(Sink::Null)]).unwrap();
        let (mut d, mut h, mut ctx) = setup(&c);
        d.offer(port_tx(0), b"hello ", 0);
        d.offer(port_tx(0), b"kernel\n", 0);
        h.process_queue(&mut ctx, port_tx(0));
        assert_eq!(d.take_used(port_tx(0)).len(), 2);
        assert_eq!(std::fs::read(&path).unwrap(), b"hello kernel\n");
        // Far past the cap: emptied, said so, never larger than the cap.
        for i in 0..64 {
            d.offer(port_tx(0), &[b'a' + (i % 26) as u8; 1000], 0);
            h.process_queue(&mut ctx, port_tx(0));
            assert_eq!(d.take_used(port_tx(0)).len(), 1);
            assert!(std::fs::metadata(&path).unwrap().len() <= 8192);
        }
        let text = std::fs::read(&path).unwrap();
        assert!(text.starts_with(b"[vroom: log emptied"), "{:?}", String::from_utf8_lossy(&text[..40]));
        assert!(text.ends_with(&[b'a' + 63 % 26; 1000]));
    }

    #[test]
    fn log_cap_counts_what_was_there() {
        let (_t, path, _) = log_file(4096);
        std::fs::write(&path, vec![b'o'; 4000]).unwrap();
        let f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        let mut log = LogFile::new(f, 4096).unwrap();
        log.append(&[b'n'; 200]).unwrap();
        let text = std::fs::read(&path).unwrap();
        assert!(text.len() < 4096 && text.starts_with(b"[vroom") && text.ends_with(&[b'n'; 200]));
    }

    #[test]
    fn pipe_ports_both_ways() {
        let (a, mut b) = StdUnixStream::pair().unwrap();
        let c = Console::with_ports(vec![PortSpec::console(Sink::Null), PortSpec::console(Sink::Pipe(a))]).unwrap();
        let (mut d, mut h, mut ctx) = setup(&c);
        handshake(&mut d, &mut h, &mut ctx, 2);
        // The guest opens it (as Linux does for a console port).
        d.offer(CTRL_TX, &ctrl(1, PORT_OPEN, 1), 0);
        h.process_queue(&mut ctx, CTRL_TX);
        d.offer(port_tx(1), b"ping", 0);
        h.process_queue(&mut ctx, port_tx(1));
        let mut got = [0u8; 4];
        b.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ping");
        b.write_all(b"pong").unwrap();
        d.offer(port_rx(1), &[], 64);
        h.backend_ready(&mut ctx, BACKEND_TOKEN_BASE + 1);
        assert_eq!(d.take_used(port_rx(1)), vec![b"pong".to_vec()]);
    }

    #[test]
    fn snapshots_of_old_consoles_still_restore() {
        // What a VM saved before console ports wrote: one named port.
        let old = br#"[{"guest_open":true}]"#;
        let ports: Vec<PortState> = serde_json::from_slice(old).unwrap();
        assert_eq!(ports, vec![PortState { guest_open: true }]);
        // And today's save of the same is the same bytes.
        assert_eq!(serde_json::to_vec(&ports).unwrap(), old.to_vec());
        let (a, _b) = StdUnixStream::pair().unwrap();
        let mut c = Console::new(vec![("org.vroom.agent.0".into(), a)]).unwrap();
        let (d, queues) = Driver::new(4);
        let ctx = ActivateContext { mem: d.mem.clone(), queues, irq: Arc::new(NoIrq), features: F_MULTIPORT };
        c.restore_active(ctx, old).unwrap();
        assert_eq!(c.save_active().unwrap().data, old.to_vec());
        c.reset();
        // A snapshot with another port count: refused, saying why.
        let (d, queues) = Driver::new(4);
        let ctx = ActivateContext { mem: d.mem.clone(), queues, irq: Arc::new(NoIrq), features: F_MULTIPORT };
        let e = c.restore_active(ctx, br#"[{"guest_open":true},{"guest_open":false}]"#).unwrap_err();
        assert!(e.to_string().contains("2 ports"), "{e}");
    }
}
