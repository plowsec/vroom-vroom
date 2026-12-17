//! adb's transport packets (system/core/adb/protocol.txt): a 24-byte
//! header, little endian, then the payload.
//!
//! ```text
//! command | arg0 | arg1 | data length | data checksum | command ^ 0xffffffff
//! ```
//! Since version 0x01000001 the checksum isn't checked (we send it anyway).

use std::time::Duration;

pub const CNXN: u32 = u32::from_le_bytes(*b"CNXN");
pub const AUTH: u32 = u32::from_le_bytes(*b"AUTH");
pub const OPEN: u32 = u32::from_le_bytes(*b"OPEN");
pub const OKAY: u32 = u32::from_le_bytes(*b"OKAY");
pub const CLSE: u32 = u32::from_le_bytes(*b"CLSE");
pub const WRTE: u32 = u32::from_le_bytes(*b"WRTE");
pub const STLS: u32 = u32::from_le_bytes(*b"STLS");

/// The protocol version we speak (no delayed acks: one WRTE in flight).
pub const VERSION: u32 = 0x0100_0001;
/// The largest payload we take, and say we take.
pub const MAX_PAYLOAD: usize = 256 << 10;
pub const HEADER: usize = 24;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub cmd: u32,
    pub arg0: u32,
    pub arg1: u32,
    pub data: Vec<u8>,
}

impl Packet {
    pub fn new(cmd: u32, arg0: u32, arg1: u32, data: &[u8]) -> Packet {
        Packet { cmd, arg0, arg1, data: data.to_vec() }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(HEADER + self.data.len());
        let sum = self.data.iter().fold(0u32, |a, &b| a.wrapping_add(b as u32));
        for w in [self.cmd, self.arg0, self.arg1, self.data.len() as u32, sum, !self.cmd] {
            v.extend_from_slice(&w.to_le_bytes());
        }
        v.extend_from_slice(&self.data);
        v
    }

    /// A packet from the front of `buf`: Ok(None) if more bytes are
    /// needed, else the packet and how many bytes it took.
    pub fn decode(buf: &[u8], max: usize) -> Result<Option<(Packet, usize)>> {
        if buf.len() < HEADER {
            return Ok(None);
        }
        let w = |i: usize| u32::from_le_bytes([buf[i * 4], buf[i * 4 + 1], buf[i * 4 + 2], buf[i * 4 + 3]]);
        let (cmd, arg0, arg1, len, magic) = (w(0), w(1), w(2), w(3) as usize, w(5));
        if magic != !cmd {
            return Err(Error::Protocol("bad packet header (magic)".into()));
        }
        if ![CNXN, AUTH, OPEN, OKAY, CLSE, WRTE, STLS].contains(&cmd) {
            return Err(Error::Protocol(format!("unknown packet {cmd:#010x}")));
        }
        if len > max {
            return Err(Error::Protocol(format!("packet of {len} bytes (at most {max})")));
        }
        if buf.len() < HEADER + len {
            return Ok(None);
        }
        Ok(Some((Packet { cmd, arg0, arg1, data: buf[HEADER..HEADER + len].to_vec() }, HEADER + len)))
    }
}

/// What goes wrong talking to a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Can't reach it (connect failed): the VM isn't running, or the port is wrong.
    Unreachable(String),
    /// It hung up while connecting: adbd isn't up yet (still booting).
    NotReady,
    /// It wants an RSA key (`ro.adb.secure=1`).
    Auth,
    /// No answer in time; what we waited for.
    Timeout(&'static str),
    /// The connection or stream closed under us.
    Closed,
    /// The device refused to open a service.
    Refused(String),
    /// It said something that isn't adb, or too much of it.
    Protocol(String),
    /// A command or file operation failed on the device: its words.
    Failed(String),
    Io(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Unreachable(e) => write!(f, "can't reach adb: {e}"),
            Error::NotReady => f.write_str("adbd isn't answering yet (Android still booting?)"),
            Error::Auth => f.write_str("this device wants adb authorization (ro.adb.secure=1): vroom has no adb key; use a userdebug Cuttlefish image"),
            Error::Timeout(w) => write!(f, "adb: no answer in time ({w})"),
            Error::Closed => f.write_str("adb: the device hung up"),
            Error::Refused(s) => write!(f, "adb: the device refused {s}"),
            Error::Protocol(s) => write!(f, "adb: {s}"),
            Error::Failed(s) => f.write_str(s),
            Error::Io(s) => write!(f, "adb: {s}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<Error> for String {
    fn from(e: Error) -> String {
        e.to_string()
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Timeouts and caps for one device connection.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Connecting and the CNXN exchange.
    pub connect: Duration,
    /// Waiting for any one answer (OKAY, data) once connected.
    pub idle: Duration,
    /// Most bytes buffered for a stream we haven't read yet.
    pub buffer: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits { connect: Duration::from_secs(10), idle: Duration::from_secs(60), buffer: 16 << 20 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let p = Packet::new(WRTE, 1, 2, b"hello");
        let b = p.encode();
        assert_eq!(&b[..4], b"WRTE");
        assert_eq!(b.len(), HEADER + 5);
        assert_eq!(u32::from_le_bytes(b[16..20].try_into().unwrap()), b"hello".iter().map(|&c| c as u32).sum::<u32>());
        assert_eq!(Packet::decode(&b, MAX_PAYLOAD).unwrap(), Some((p, HEADER + 5)));
        assert_eq!(Packet::decode(&b[..HEADER + 4], MAX_PAYLOAD).unwrap(), None);
        assert_eq!(Packet::decode(&b[..10], MAX_PAYLOAD).unwrap(), None);
    }

    #[test]
    fn hostile_headers() {
        let mut b = Packet::new(OKAY, 1, 2, b"").encode();
        b[20] ^= 1;
        assert!(Packet::decode(&b, MAX_PAYLOAD).is_err(), "magic");
        let mut b = Packet::new(OKAY, 1, 2, b"").encode();
        b[..4].copy_from_slice(b"XXXX");
        b[20..24].copy_from_slice(&(!u32::from_le_bytes(*b"XXXX")).to_le_bytes());
        assert!(Packet::decode(&b, MAX_PAYLOAD).is_err(), "unknown command");
        let mut b = Packet::new(WRTE, 1, 2, b"").encode();
        b[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(Packet::decode(&b, MAX_PAYLOAD).is_err(), "huge length");
    }
}
