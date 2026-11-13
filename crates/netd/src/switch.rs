//! Internal networks: a switch inside netd. Frames go from one VM's port
//! to the others' and nowhere else: no host interface exists for them
//! (vmnet's isolated networks and a Linux bridge both give the host one).
//!
//! A port's MAC is its guest's (`pump` drops frames from any other), so
//! the switch knows every MAC up front: unicast goes to its port, unknown
//! unicast is dropped, broadcast and multicast go to all the others.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::Duration;

use crate::port::Port;

/// Frames a port holds for a guest that is behind; more are dropped, as
/// a full NIC queue would.
const QUEUE: usize = 512;
const MTU: u16 = 1500;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

struct Inbox {
    q: Mutex<VecDeque<Vec<u8>>>,
    ready: Condvar,
}

impl Inbox {
    fn put(&self, f: &[u8]) {
        let mut q = lock(&self.q);
        if q.len() < QUEUE {
            q.push_back(f.to_vec());
            self.ready.notify_one();
        }
    }
}

/// One internal network.
#[derive(Default)]
struct Switch {
    ports: Mutex<HashMap<[u8; 6], Arc<Inbox>>>,
}

impl Switch {
    fn send(&self, from: [u8; 6], f: &[u8]) {
        let ports = lock(&self.ports);
        let dst: [u8; 6] = f[0..6].try_into().expect("pump passes 14 bytes or more");
        if dst[0] & 1 == 0 {
            if let Some(p) = ports.get(&dst).filter(|_| dst != from) {
                p.put(f);
            }
            return;
        }
        for (mac, p) in ports.iter() {
            if *mac != from {
                p.put(f);
            }
        }
    }
}

/// The internal networks, by user and name.
#[derive(Default)]
pub struct Switches {
    nets: Mutex<HashMap<(u32, String), Weak<Switch>>>,
}

impl Switches {
    /// A port with MAC `mac` on user `uid`'s network `name`.
    pub fn join(&self, uid: u32, name: &str, mac: [u8; 6]) -> Result<SwitchPort, String> {
        let mut nets = lock(&self.nets);
        nets.retain(|_, w| w.strong_count() > 0);
        let key = (uid, name.to_string());
        let sw = match nets.get(&key).and_then(Weak::upgrade) {
            Some(s) => s,
            None => {
                let s = Arc::new(Switch::default());
                nets.insert(key, Arc::downgrade(&s));
                s
            }
        };
        let inbox = Arc::new(Inbox { q: Mutex::new(VecDeque::new()), ready: Condvar::new() });
        let mut ports = lock(&sw.ports);
        if ports.contains_key(&mac) {
            return Err(format!("another adapter on internal network {name:?} has this MAC"));
        }
        ports.insert(mac, inbox.clone());
        drop(ports);
        Ok(SwitchPort { sw, mac, inbox })
    }

    #[cfg(test)]
    fn count(&self) -> usize {
        lock(&self.nets).values().filter(|w| w.strong_count() > 0).count()
    }
}

pub struct SwitchPort {
    sw: Arc<Switch>,
    mac: [u8; 6],
    inbox: Arc<Inbox>,
}

impl Port for SwitchPort {
    fn mac(&self) -> [u8; 6] {
        self.mac
    }
    fn mtu(&self) -> u16 {
        MTU
    }
    fn send(&self, f: &[u8]) -> io::Result<()> {
        self.sw.send(self.mac, f);
        Ok(())
    }
    fn recv(&self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        let q = lock(&self.inbox.q);
        let (mut q, _) = self.inbox.ready.wait_timeout_while(q, timeout, |q| q.is_empty()).unwrap_or_else(|e| e.into_inner());
        match q.pop_front() {
            Some(f) => {
                let n = f.len().min(buf.len());
                buf[..n].copy_from_slice(&f[..n]);
                Ok(n)
            }
            None => Ok(0),
        }
    }
}

impl Drop for SwitchPort {
    fn drop(&mut self) {
        lock(&self.sw.ports).remove(&self.mac);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(dst: [u8; 6], src: [u8; 6], tag: u8) -> Vec<u8> {
        let mut f = dst.to_vec();
        f.extend_from_slice(&src);
        f.extend_from_slice(&[0x88, 0xb5, tag]);
        f
    }

    fn got(p: &SwitchPort) -> Option<u8> {
        let mut b = [0u8; 64];
        let n = p.recv(&mut b, Duration::from_millis(20)).unwrap();
        (n > 0).then(|| b[n - 1])
    }

    #[test]
    fn frames_stay_on_their_network() {
        let s = Switches::default();
        let (a, b, c) = ([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2], [2, 0, 0, 0, 0, 3]);
        let pa = s.join(501, "acme", a).unwrap();
        let pb = s.join(501, "acme", b).unwrap();
        // Same name, other user; other name, same user.
        let other_user = s.join(502, "acme", c).unwrap();
        let other_net = s.join(501, "beta", c).unwrap();
        assert!(s.join(501, "acme", a).is_err(), "a MAC twice on one network");
        pa.send(&frame(b, a, 1)).unwrap();
        assert_eq!(got(&pb), Some(1));
        assert_eq!(got(&pa), None, "unicast isn't echoed");
        pa.send(&frame([0xff; 6], a, 2)).unwrap();
        assert_eq!((got(&pb), got(&pa)), (Some(2), None));
        pa.send(&frame([2, 0, 0, 0, 0, 9], a, 3)).unwrap();
        assert_eq!(got(&pb), None, "unknown unicast is dropped");
        assert_eq!((got(&other_user), got(&other_net)), (None, None));
        assert_eq!(s.count(), 3);
        drop((pa, pb));
        assert_eq!(s.count(), 2, "gone with its last port");
        let pa = s.join(501, "acme", a).unwrap();
        assert_eq!(got(&pa), None, "a new network starts empty");
    }

    #[test]
    fn a_slow_guest_loses_frames_not_the_switch() {
        let s = Switches::default();
        let (a, b) = ([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
        let pa = s.join(1, "n", a).unwrap();
        let pb = s.join(1, "n", b).unwrap();
        for _ in 0..QUEUE + 10 {
            pa.send(&frame(b, a, 7)).unwrap();
        }
        assert_eq!(lock(&pb.inbox.q).len(), QUEUE);
    }
}
