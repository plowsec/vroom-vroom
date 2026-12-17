//! A scripted adbd for tests: one stream at a time, served by a closure.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::thread::JoinHandle;

use super::wire::{self, Packet, CLSE, CNXN, OKAY, OPEN, WRTE};
use super::{Device, Limits};

pub struct Fake {
    s: UnixStream,
    buf: Vec<u8>,
    remote: u32,
    local: u32,
    /// Host data that came while we waited for an OKAY.
    early: std::collections::VecDeque<Vec<u8>>,
}

impl Fake {
    fn recv(&mut self) -> Option<Packet> {
        let mut b = [0u8; 65536];
        loop {
            if let Some((p, n)) = Packet::decode(&self.buf, 1 << 24).unwrap() {
                self.buf.drain(..n);
                return Some(p);
            }
            let n = self.s.read(&mut b).ok()?;
            if n == 0 {
                return None;
            }
            self.buf.extend_from_slice(&b[..n]);
        }
    }

    /// Take the OPEN (serve calls it first, or returns false).
    pub fn accept(&mut self) {
        self.raw(Packet::new(OKAY, self.local, self.remote, b""));
    }

    pub fn raw(&mut self, p: Packet) {
        let _ = self.s.write_all(&p.encode());
    }

    /// The host's next data on this stream (OKAYed); None: it closed.
    pub fn read(&mut self) -> Option<Vec<u8>> {
        if let Some(d) = self.early.pop_front() {
            return Some(d);
        }
        loop {
            let p = self.recv()?;
            match p.cmd {
                WRTE if p.arg0 == self.remote => {
                    self.raw(Packet::new(OKAY, self.local, self.remote, b""));
                    return Some(p.data);
                }
                CLSE if p.arg0 == self.remote => return None,
                _ => {}
            }
        }
    }

    /// Exactly `n` bytes of host data.
    pub fn read_n(&mut self, n: usize, pending: &mut Vec<u8>) -> Vec<u8> {
        while pending.len() < n {
            pending.extend(self.read().expect("host closed"));
        }
        pending.drain(..n).collect()
    }

    /// Send `data` in one WRTE, wait for the OKAY.
    pub fn write(&mut self, data: &[u8]) {
        self.raw(Packet::new(WRTE, self.local, self.remote, data));
        while let Some(p) = self.recv() {
            if p.cmd == OKAY && p.arg0 == self.remote {
                return;
            }
            if p.cmd == WRTE && p.arg0 == self.remote {
                self.raw(Packet::new(OKAY, self.local, self.remote, b""));
                self.early.push_back(p.data);
            }
        }
    }

    pub fn close(&mut self) {
        self.raw(Packet::new(CLSE, self.local, self.remote, b""));
    }
}

/// How the fake answers the CNXN.
pub enum Hello {
    Banner(&'static str),
    Auth,
}

/// A device served by `serve(service, stream)` for each OPEN; return
/// false to refuse a service.
pub fn device(hello: Hello, serve: impl FnMut(&str, &mut Fake) -> bool + Send + 'static) -> (Device, JoinHandle<()>) {
    let (d, t) = connect(hello, serve);
    match d {
        Ok(d) => (d, t),
        Err(e) => panic!("{e}"),
    }
}

/// The same, the handshake's result as it came.
pub fn connect(hello: Hello, mut serve: impl FnMut(&str, &mut Fake) -> bool + Send + 'static) -> (super::Result<Device>, JoinHandle<()>) {
    let (a, b) = UnixStream::pair().unwrap();
    let t = std::thread::spawn(move || {
        let mut f = Fake { s: b, buf: Vec::new(), remote: 0, local: 0, early: Default::default() };
        let p = f.recv().unwrap();
        assert_eq!(p.cmd, CNXN);
        assert!(p.data.starts_with(b"host::"));
        match hello {
            Hello::Auth => {
                f.raw(Packet::new(wire::AUTH, 1, 0, &[7u8; 20]));
                return;
            }
            Hello::Banner(b) => f.raw(Packet::new(CNXN, wire::VERSION, 4096, b.as_bytes())),
        }
        let mut next = 100;
        while let Some(p) = f.recv() {
            if p.cmd != OPEN {
                continue;
            }
            next += 1;
            f.remote = p.arg0;
            f.local = next;
            f.early.clear();
            let name = String::from_utf8(p.data[..p.data.len() - 1].to_vec()).unwrap();
            if !serve(&name, &mut f) {
                f.raw(Packet::new(CLSE, 0, p.arg0, b""));
                continue;
            }
        }
    });
    let limits = Limits { connect: std::time::Duration::from_secs(5), idle: std::time::Duration::from_secs(5), buffer: 1 << 20 };
    (Device::handshake(Box::new(a), limits), t)
}
