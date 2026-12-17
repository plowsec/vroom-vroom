//! Android's clipboard over adb: the helper dex (`scripts/guest/android-helper`,
//! `vroom.Clip`) run with `app_process` as uid shell, which may read the
//! clipboard in the background. It reports every change and takes new
//! text, on the adb stream's stdin/stdout:
//!
//! ```text
//! frame: type u8 | length u32 BE | UTF-8 text
//! device -> host: 'H' version (first), 'C' clipboard text (on change, on 'G')
//! host -> device: 'S' set the clipboard, 'G' send it now
//! ```

use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::adb::{self, Device, Error, Got, Stream};

/// Where the helper goes on the device (readable by uid shell).
pub const DEX_DEVICE: &str = "/data/local/tmp/vroom-android.dex";
/// The helper's file in the guest tools folder.
pub const DEX_FILE: &str = "android/vroom-android.dex";
/// Biggest helper taken.
const DEX_MAX: u64 = 1 << 20;
/// Biggest frame taken from the device.
pub const FRAME_MAX: usize = 8 << 20;

/// The helper dex: `VROOM_ANDROID_HELPER`, else the guest tools'.
pub fn helper_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("VROOM_ANDROID_HELPER") {
        return Some(PathBuf::from(p));
    }
    crate::dir().map(|d| d.join(DEX_FILE)).filter(|p| p.is_file())
}

/// The helper's bytes, checked to be a dex.
pub fn helper_dex() -> Result<Vec<u8>, String> {
    let p = helper_path().ok_or("no Android helper dex (guest-tools/android/vroom-android.dex, or VROOM_ANDROID_HELPER): build it with scripts/build-android-helper.sh (docs/ANDROID.md)")?;
    let len = std::fs::metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?.len();
    if len > DEX_MAX {
        return Err(format!("{}: too big for the helper", p.display()));
    }
    let b = std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    if !b.starts_with(b"dex\n") {
        return Err(format!("{}: not a dex file", p.display()));
    }
    Ok(b)
}

/// Put the helper on the device unless the same one is there.
pub fn ensure_dex(d: &mut Device, dex: &[u8]) -> adb::Result<()> {
    use sha2::Digest;
    let want: String = sha2::Sha256::digest(dex).iter().map(|b| format!("{b:02x}")).collect();
    if d.stat(DEX_DEVICE)?.is_some_and(|s| s.size == dex.len() as u64) {
        let o = d.shell(&format!("sha256sum {DEX_DEVICE}"), d.limits().idle, 256)?;
        if o.stdout_text().starts_with(&want) {
            return Ok(());
        }
    }
    d.push_bytes(dex, DEX_DEVICE, 0o644)?;
    Ok(())
}

/// The command that runs the helper: as uid shell even when adbd is
/// root (root doesn't own the shell package the clipboard checks).
pub fn helper_command() -> String {
    let run = format!("CLASSPATH={DEX_DEVICE} app_process / vroom.Clip");
    format!("if [ \"$(id -u)\" = 0 ]; then exec su 2000 sh -c '{run}'; else {run}; fi")
}

pub fn frame(kind: u8, text: &str) -> Vec<u8> {
    let mut v = vec![kind];
    v.extend_from_slice(&(text.len() as u32).to_be_bytes());
    v.extend_from_slice(text.as_bytes());
    v
}

/// What the helper says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Hello(String),
    Clip(String),
}

/// Frames from the device's bytes.
#[derive(Debug, Default)]
pub struct Decoder {
    buf: Vec<u8>,
}

impl Decoder {
    pub fn push(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    pub fn event(&mut self) -> adb::Result<Option<Event>> {
        loop {
            if self.buf.len() < 5 {
                return Ok(None);
            }
            let n = u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]) as usize;
            if n > FRAME_MAX {
                return Err(Error::Protocol(format!("clipboard helper: frame of {n} bytes")));
            }
            if self.buf.len() < 5 + n {
                return Ok(None);
            }
            let kind = self.buf[0];
            let text = String::from_utf8_lossy(&self.buf[5..5 + n]).into_owned();
            self.buf.drain(..5 + n);
            match kind {
                b'H' => return Ok(Some(Event::Hello(text.chars().filter(|c| !c.is_control()).take(64).collect()))),
                b'C' => return Ok(Some(Event::Clip(text))),
                _ => {} // newer helpers: skipped
            }
        }
    }
}

/// The helper, running.
#[derive(Debug)]
pub struct Bridge<'a> {
    s: Stream<'a>,
    dec: Decoder,
}

impl<'a> Bridge<'a> {
    /// Start it (the dex pushed first if needed) and wait for its hello.
    pub fn start(d: &'a mut Device, dex: &[u8]) -> adb::Result<(Bridge<'a>, String)> {
        ensure_dex(d, dex)?;
        let deadline = Instant::now() + Duration::from_secs(20);
        let s = d.open(&format!("exec:{}", helper_command()))?;
        let mut b = Bridge { s, dec: Decoder::default() };
        match b.next(deadline)? {
            Some(Event::Hello(v)) => Ok((b, v)),
            Some(_) => Err(Error::Protocol("clipboard helper: no hello".into())),
            None => Err(Error::Timeout("the clipboard helper to start")),
        }
    }

    /// The next event by `deadline` (None: none came). Eof: Closed.
    pub fn next(&mut self, deadline: Instant) -> adb::Result<Option<Event>> {
        loop {
            if let Some(e) = self.dec.event()? {
                return Ok(Some(e));
            }
            match self.s.read_until(deadline)? {
                Got::Data(b) => self.dec.push(&b),
                Got::Eof => return Err(Error::Closed),
                Got::Idle => return Ok(None),
            }
        }
    }

    pub fn set(&mut self, text: &str) -> adb::Result<()> {
        if text.len() > FRAME_MAX {
            return Err(Error::Failed("text too long for the clipboard".into()));
        }
        self.s.write_all(&frame(b'S', text))
    }

    /// Ask for the clipboard: an `Event::Clip` follows.
    pub fn ask(&mut self) -> adb::Result<()> {
        self.s.write_all(&frame(b'G', ""))
    }
}

/// The clipboard's text.
pub fn get(d: &mut Device, dex: &[u8]) -> Result<String, String> {
    let (mut b, _) = Bridge::start(d, dex)?;
    b.ask()?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match b.next(deadline)? {
            Some(Event::Clip(t)) => return Ok(t),
            Some(_) => {}
            None => return Err("the clipboard helper didn't answer".into()),
        }
    }
}

/// Put `text` on the clipboard; checked by reading it back.
pub fn set(d: &mut Device, dex: &[u8], text: &str) -> Result<(), String> {
    let (mut b, _) = Bridge::start(d, dex)?;
    b.set(text)?;
    b.ask()?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match b.next(deadline)? {
            Some(Event::Clip(t)) if t == text => return Ok(()),
            Some(_) => {}
            None => return Err("the clipboard didn't take the text".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::android::adb::fake::{self, Hello};

    #[test]
    fn frames() {
        let mut d = Decoder::default();
        let mut b = frame(b'H', "vroom-clip 1");
        b.extend(frame(b'X', "future"));
        b.extend(frame(b'C', "héllo"));
        d.push(&b[..7]);
        assert_eq!(d.event().unwrap(), None);
        d.push(&b[7..]);
        assert_eq!(d.event().unwrap(), Some(Event::Hello("vroom-clip 1".into())));
        assert_eq!(d.event().unwrap(), Some(Event::Clip("héllo".into())));
        assert_eq!(d.event().unwrap(), None);
        d.push(&[b'C', 0xff, 0xff, 0xff, 0xff]);
        assert!(d.event().is_err());
    }

    #[test]
    fn set_and_get_through_a_fake_helper() {
        let dex = b"dex\n035\0fake".to_vec();
        let n = dex.len() as u64;
        let (mut d, _t) = fake::device(Hello::Banner("device::features=shell_v2,cmd,stat_v2\0"), move |svc, f| {
            f.accept();
            let mut p = Vec::new();
            if svc == "sync:" {
                let h = f.read_n(8, &mut p);
                let len = u32::from_le_bytes(h[4..8].try_into().unwrap()) as usize;
                f.read_n(len, &mut p);
                // STA2: there, same size.
                let mut v = b"STA2".to_vec();
                v.extend([0u8; 20]);
                v.extend(0o100644u32.to_le_bytes());
                v.extend([0u8; 12]);
                v.extend(n.to_le_bytes());
                v.extend([0u8; 24]);
                f.write(&v);
                let _ = f.read();
            } else if svc.starts_with("shell,v2,raw:sha256sum") {
                use sha2::Digest;
                let h: String = sha2::Sha256::digest(b"dex\n035\0fake").iter().map(|b| format!("{b:02x}")).collect();
                let _ = f.read();
                let line = format!("{h}  {DEX_DEVICE}\n");
                let mut v = vec![1];
                v.extend((line.len() as u32).to_le_bytes());
                v.extend(line.as_bytes());
                v.extend([3, 1, 0, 0, 0, 0]);
                f.write(&v);
            } else {
                assert!(svc.starts_with("exec:if [ \"$(id -u)\" = 0 ]"), "{svc}");
                let mut clip = String::from("old");
                f.write(&frame(b'H', "vroom-clip 1"));
                f.write(&frame(b'C', &clip));
                loop {
                    let h = f.read_n(5, &mut p);
                    let n = u32::from_be_bytes(h[1..5].try_into().unwrap()) as usize;
                    let t = String::from_utf8(f.read_n(n, &mut p)).unwrap();
                    match h[0] {
                        b'S' => clip = t,
                        b'G' => {
                            f.write(&frame(b'C', &clip));
                            break;
                        }
                        _ => panic!(),
                    }
                }
            }
            f.close();
            true
        });
        set(&mut d, &dex, "new text").unwrap();
        assert_eq!(get(&mut d, &dex).unwrap(), "old");
    }
}
