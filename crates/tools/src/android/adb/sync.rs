//! adb's file service (`sync:`): requests `ID | u32 LE length | data`.
//!
//! ```text
//! STAT path    -> STAT mode u32, size u32, mtime u32      (mode 0: no such file)
//! STA2 path    -> STA2 error u32, dev, ino u64, mode, nlink, uid, gid u32, size u64, atime, mtime, ctime i64
//! SEND "path,mode"  DATA... DONE mtime  -> OKAY 0 | FAIL text
//! RECV path    -> DATA... DONE | FAIL text
//! QUIT
//! ```

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use super::{Device, Error, Result, Stream};

/// Biggest DATA block either way (adb's SYNC_DATA_MAX).
pub const DATA_MAX: usize = 64 << 10;
/// Longest device path we send (adb's limit).
pub const PATH_MAX: usize = 1024;
/// Longest FAIL text kept.
const FAIL_MAX: usize = 64 << 10;

/// A file on the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stat {
    /// st_mode: type and permission bits.
    pub mode: u32,
    pub size: u64,
    pub mtime: i64,
}

impl Stat {
    pub fn is_dir(&self) -> bool {
        self.mode & 0o170000 == 0o040000
    }
}

fn request(id: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut v = id.to_vec();
    v.extend_from_slice(&(data.len() as u32).to_le_bytes());
    v.extend_from_slice(data);
    v
}

fn check_path(p: &str) -> Result<()> {
    if p.is_empty() || p.len() > PATH_MAX || p.contains('\0') {
        return Err(Error::Failed(format!("device path {p:?}: empty, longer than {PATH_MAX} bytes or with a NUL")));
    }
    Ok(())
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn le64(b: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[..8]);
    u64::from_le_bytes(a)
}

/// The text after a FAIL header.
fn fail(s: &mut Stream<'_>, len: u32, deadline: Instant) -> Error {
    let len = len as usize;
    if len > FAIL_MAX {
        return Error::Protocol(format!("sync FAIL text of {len} bytes"));
    }
    match s.read_exact(len, deadline) {
        Ok(t) => Error::Failed(String::from_utf8_lossy(&t).trim().to_string()),
        Err(e) => e,
    }
}

impl Device {
    fn sync_deadline(&self) -> Instant {
        Instant::now() + self.limits.idle
    }

    /// The device's file at `path`: None if there's none.
    pub fn stat(&mut self, path: &str) -> Result<Option<Stat>> {
        check_path(path)?;
        let v2 = self.has_feature("stat_v2");
        let deadline = self.sync_deadline();
        let mut s = self.open("sync:")?;
        let r = if v2 {
            s.write_all(&request(b"STA2", path.as_bytes()))?;
            let b = s.read_exact(72, deadline)?;
            if &b[..4] != b"STA2" {
                return Err(Error::Protocol("sync: bad STA2 answer".into()));
            }
            let error = le32(&b[4..]);
            let mode = le32(&b[24..]);
            if error == 2 || error == 20 {
                // ENOENT, ENOTDIR
                None
            } else if error != 0 {
                return Err(Error::Failed(format!("stat {path}: errno {error}")));
            } else {
                Some(Stat { mode, size: le64(&b[40..]), mtime: le64(&b[56..]) as i64 })
            }
        } else {
            s.write_all(&request(b"STAT", path.as_bytes()))?;
            let b = s.read_exact(16, deadline)?;
            if &b[..4] != b"STAT" {
                return Err(Error::Protocol("sync: bad STAT answer".into()));
            }
            let mode = le32(&b[4..]);
            (mode != 0).then(|| Stat { mode, size: le32(&b[8..]) as u64, mtime: le32(&b[12..]) as i64 })
        };
        let _ = s.write_all(&request(b"QUIT", b""));
        Ok(r)
    }

    /// Write `size` bytes from `from` to the device's `path` (made or
    /// replaced; `mode` its permission bits). Bytes sent.
    pub fn push(&mut self, from: &mut dyn Read, size: u64, path: &str, mode: u32, mtime: u32) -> Result<u64> {
        check_path(path)?;
        let deadline = Instant::now() + Duration::from_secs(600);
        let mut s = self.open("sync:")?;
        s.write_all(&request(b"SEND", format!("{path},{}", mode & 0o7777 | 0o100000).as_bytes()))?;
        let mut buf = vec![0u8; DATA_MAX];
        let mut left = size;
        let mut sent = 0u64;
        while left > 0 {
            let want = (left as usize).min(DATA_MAX);
            let n = from.read(&mut buf[..want]).map_err(|e| Error::Failed(format!("reading the source: {e}")))?;
            if n == 0 {
                return Err(Error::Failed("the source got shorter while being sent".into()));
            }
            s.write_all(&request(b"DATA", &buf[..n]))?;
            left -= n as u64;
            sent += n as u64;
        }
        // DONE's length field is the file's mtime.
        let mut done = b"DONE".to_vec();
        done.extend_from_slice(&mtime.to_le_bytes());
        s.write_all(&done)?;
        let b = s.read_exact(8, deadline)?;
        let r = match &b[..4] {
            b"OKAY" => Ok(sent),
            b"FAIL" => Err(fail(&mut s, le32(&b[4..]), deadline)),
            _ => Err(Error::Protocol("sync: bad SEND answer".into())),
        };
        let _ = s.write_all(&request(b"QUIT", b""));
        r
    }

    /// `push` of a byte slice.
    pub fn push_bytes(&mut self, data: &[u8], path: &str, mode: u32) -> Result<u64> {
        let mtime = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as u32).unwrap_or(0);
        self.push(&mut &data[..], data.len() as u64, path, mode, mtime)
    }

    /// The device's file at `path` into `to`, at most `max` bytes (more:
    /// an error). Bytes written.
    pub fn pull(&mut self, path: &str, to: &mut dyn Write, max: u64) -> Result<u64> {
        check_path(path)?;
        let deadline = Instant::now() + Duration::from_secs(600);
        let mut s = self.open("sync:")?;
        s.write_all(&request(b"RECV", path.as_bytes()))?;
        let mut got = 0u64;
        let r = loop {
            let h = s.read_exact(8, deadline)?;
            let len = le32(&h[4..]);
            match &h[..4] {
                b"DATA" => {
                    if len as usize > DATA_MAX {
                        break Err(Error::Protocol(format!("sync: DATA block of {len} bytes")));
                    }
                    if got + len as u64 > max {
                        break Err(Error::Failed(format!("{path}: bigger than {max} bytes")));
                    }
                    let d = s.read_exact(len as usize, deadline)?;
                    to.write_all(&d).map_err(|e| Error::Failed(format!("writing: {e}")))?;
                    got += len as u64;
                }
                b"DONE" => break Ok(got),
                b"FAIL" => break Err(fail(&mut s, len, deadline)),
                _ => break Err(Error::Protocol("sync: bad RECV answer".into())),
            }
        };
        if r.is_ok() {
            let _ = s.write_all(&request(b"QUIT", b""));
        }
        r
    }

    /// `pull` into memory.
    pub fn pull_bytes(&mut self, path: &str, max: u64) -> Result<Vec<u8>> {
        let mut v = Vec::new();
        self.pull(path, &mut v, max)?;
        Ok(v)
    }
}
