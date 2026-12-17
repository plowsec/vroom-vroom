use std::time::Duration;

use super::fake::{self, Hello};
use super::wire::{Packet, WRTE};
use super::*;

const V2: &str = "device::ro.product.name=cf;ro.product.model=Cuttlefish;features=shell_v2,cmd,stat_v2\0";
const V1: &str = "device::ro.product.name=old;features=\0";
const T: Duration = Duration::from_secs(5);

fn v2(id: u8, d: &[u8]) -> Vec<u8> {
    let mut v = vec![id];
    v.extend_from_slice(&(d.len() as u32).to_le_bytes());
    v.extend_from_slice(d);
    v
}

#[test]
fn banner_and_features() {
    let (d, _t) = fake::device(Hello::Banner(V2), |_, _| false);
    assert!(d.banner().contains("Cuttlefish"));
    assert!(d.has_feature("shell_v2") && d.has_feature("stat_v2") && !d.has_feature("abb"));
}

#[test]
fn auth_is_a_clear_error() {
    let (r, _t) = fake::connect(Hello::Auth, |_, _| false);
    let e = r.unwrap_err();
    assert_eq!(e, Error::Auth);
    assert!(e.to_string().contains("wants adb authorization"));
}

#[test]
fn hang_up_while_connecting_is_not_ready() {
    let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
    drop(b);
    let e = Device::handshake(Box::new(a), Limits::default()).unwrap_err();
    assert_eq!(e, Error::NotReady);
}

#[test]
fn shell_v2_status_and_streams() {
    let (mut d, _t) = fake::device(Hello::Banner(V2), |svc, f| {
        assert_eq!(svc, "shell,v2,raw:echo hi; false");
        f.accept();
        assert_eq!(f.read().unwrap(), [4, 0, 0, 0, 0], "stdin closed");
        // Split across packets on purpose.
        let mut all = v2(1, b"hi\n");
        all.extend(v2(2, b"oops"));
        all.extend(v2(3, &[1]));
        for c in all.chunks(3) {
            f.write(c);
        }
        f.close();
        true
    });
    let o = d.shell("echo hi; false", T, 1024).unwrap();
    assert_eq!((o.status, o.stdout.as_slice(), o.stderr.as_slice(), o.truncated), (Some(1), &b"hi\n"[..], &b"oops"[..], false));
    assert!(o.ok().unwrap_err().to_string().contains("exit 1: oops"));
}

#[test]
fn shell_output_is_capped() {
    let (mut d, _t) = fake::device(Hello::Banner(V2), |_, f| {
        f.accept();
        f.read();
        f.write(&v2(1, &[b'x'; 3000]));
        f.write(&v2(3, &[0]));
        f.close();
        true
    });
    let o = d.shell("yes", T, 100).unwrap();
    assert_eq!((o.stdout.len(), o.truncated, o.status), (100, true, Some(0)));
}

#[test]
fn shell_v2_bad_exit_packet() {
    let (mut d, _t) = fake::device(Hello::Banner(V2), |_, f| {
        f.accept();
        f.read();
        f.write(&v2(3, &[0, 0]));
        f.close();
        true
    });
    assert!(matches!(d.shell("x", T, 100), Err(Error::Protocol(_))));
}

#[test]
fn shell_v1_marker() {
    let (mut d, _t) = fake::device(Hello::Banner(V1), |svc, f| {
        assert!(svc.starts_with("shell:ls /nope ; printf"));
        f.accept();
        f.write(b"ls: /nope: No such file\n\n\x1evroom-exit=2\n");
        f.close();
        true
    });
    let o = d.shell("ls /nope", T, 1024).unwrap();
    assert_eq!(o.status, Some(2));
    assert_eq!(o.stdout, b"ls: /nope: No such file\n");
}

#[test]
fn refused_service() {
    let (mut d, _t) = fake::device(Hello::Banner(V2), |_, _| false);
    assert!(matches!(d.open("bogus:thing"), Err(Error::Refused(s)) if s == "bogus:"));
}

#[test]
fn timeout_when_silent() {
    let (mut d, _t) = fake::device(Hello::Banner(V2), |_, f| {
        f.accept();
        f.read();
        std::thread::sleep(Duration::from_millis(800));
        true
    });
    assert!(matches!(d.shell("sleep 9", Duration::from_millis(200), 10), Err(Error::Timeout(_))));
}

#[test]
fn too_much_unread_data_is_refused() {
    let (mut d, _t) = fake::device(Hello::Banner(V2), |_, f| {
        f.accept();
        // Bypass OKAY waits: flood.
        for _ in 0..400 {
            f.raw(Packet::new(WRTE, 101, 1, &[0u8; 4096]));
        }
        true
    });
    let mut s = d.open("exec:cat /dev/zero").unwrap();
    // 1 MiB buffer in the fake's limits: reading by deadline fails cleanly.
    let r = s.read_exact(2 << 20, std::time::Instant::now() + T);
    assert!(matches!(r, Err(Error::Protocol(_))), "{r:?}");
}

#[test]
fn exec_out_binary_safe() {
    let (mut d, _t) = fake::device(Hello::Banner(V2), |svc, f| {
        assert_eq!(svc, "exec:screencap -p");
        f.accept();
        f.write(b"\x89PNG\r\n\x1a\n\0\0");
        f.close();
        true
    });
    let (v, all) = d.exec_out("screencap -p", T, 1 << 20).unwrap();
    assert_eq!((v.as_slice(), all), (&b"\x89PNG\r\n\x1a\n\0\0"[..], true));
}

fn sync_hdr(id: &[u8; 4], n: u32) -> Vec<u8> {
    let mut v = id.to_vec();
    v.extend_from_slice(&n.to_le_bytes());
    v
}

#[test]
fn push_pull_stat() {
    let (mut d, _t) = fake::device(Hello::Banner(V2), |svc, f| {
        assert_eq!(svc, "sync:");
        f.accept();
        let mut p = Vec::new();
        let h = f.read_n(8, &mut p);
        let len = u32::from_le_bytes(h[4..8].try_into().unwrap()) as usize;
        let arg = f.read_n(len, &mut p);
        match &h[..4] {
            b"SEND" => {
                assert_eq!(arg, b"/data/local/tmp/x,33188");
                let mut got = Vec::new();
                loop {
                    let h = f.read_n(8, &mut p);
                    let n = u32::from_le_bytes(h[4..8].try_into().unwrap());
                    if &h[..4] == b"DONE" {
                        break;
                    }
                    got.extend(f.read_n(n as usize, &mut p));
                }
                assert_eq!(got.len(), 100_000);
                f.write(&sync_hdr(b"OKAY", 0));
            }
            b"RECV" if arg == b"/nope" => {
                let mut v = sync_hdr(b"FAIL", 14);
                v.extend(b"No such file d");
                f.write(&v);
            }
            b"RECV" => {
                let mut v = sync_hdr(b"DATA", 5);
                v.extend(b"hello");
                v.extend(sync_hdr(b"DONE", 0));
                f.write(&v);
            }
            b"STA2" => {
                let mut v = b"STA2".to_vec();
                v.extend((if arg == b"/nope" { 2u32 } else { 0 }).to_le_bytes());
                v.extend([0u8; 16]);
                v.extend(0o100644u32.to_le_bytes());
                v.extend([0u8; 12]);
                v.extend(5u64.to_le_bytes());
                v.extend([0u8; 8]);
                v.extend(77u64.to_le_bytes());
                v.extend([0u8; 8]);
                assert_eq!(v.len(), 72);
                f.write(&v);
            }
            _ => panic!(),
        }
        let _ = f.read();
        f.close();
        true
    });
    assert_eq!(d.push_bytes(&vec![7u8; 100_000], "/data/local/tmp/x", 0o644).unwrap(), 100_000);
    assert_eq!(d.pull_bytes("/x", 100).unwrap(), b"hello");
    assert!(d.pull_bytes("/x", 3).unwrap_err().to_string().contains("bigger than 3"));
    assert_eq!(d.pull_bytes("/nope", 100).unwrap_err(), Error::Failed("No such file d".into()));
    assert_eq!(d.stat("/x").unwrap(), Some(sync::Stat { mode: 0o100644, size: 5, mtime: 77 }));
    assert_eq!(d.stat("/nope").unwrap(), None);
    assert!(d.stat("").is_err());
}

#[test]
fn pull_rejects_huge_block() {
    let (mut d, _t) = fake::device(Hello::Banner(V1), |_, f| {
        f.accept();
        let _ = f.read();
        f.write(&sync_hdr(b"DATA", 1 << 20));
        true
    });
    assert!(matches!(d.pull_bytes("/x", 1 << 30), Err(Error::Protocol(_))));
}

#[test]
fn stat_v1() {
    let (mut d, _t) = fake::device(Hello::Banner(V1), |_, f| {
        f.accept();
        let _ = f.read();
        let mut v = b"STAT".to_vec();
        v.extend(0o40755u32.to_le_bytes());
        v.extend(4096u32.to_le_bytes());
        v.extend(9u32.to_le_bytes());
        f.write(&v);
        let _ = f.read();
        true
    });
    let s = d.stat("/sdcard").unwrap().unwrap();
    assert!(s.is_dir() && s.size == 4096);
}

#[test]
fn install_single_and_split() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("base.apk");
    let b = dir.path().join("split.apk");
    std::fs::write(&a, vec![1u8; 10_000]).unwrap();
    std::fs::write(&b, vec![2u8; 300]).unwrap();
    let (mut d, _t) = fake::device(Hello::Banner(V2), |svc, f| {
        f.accept();
        let mut p = Vec::new();
        if svc == "exec:cmd package install -r -S 10000" {
            assert_eq!(f.read_n(10_000, &mut p), vec![1u8; 10_000]);
            f.write(b"Performing Streamed Install\nSuccess\n");
        } else if svc == "exec:cmd package install-create -r -S 10300" {
            f.write(b"Success: created install session [1234]\n");
        } else if let Some(rest) = svc.strip_prefix("exec:cmd package install-write -S ") {
            let n: usize = rest.split(' ').next().unwrap().parse().unwrap();
            assert!(rest.contains(" 1234 "));
            f.read_n(n, &mut p);
            f.write(b"Success: streamed bytes\n");
        } else if svc == "exec:cmd package install-commit 1234" {
            f.write(b"Success\n");
        } else {
            panic!("{svc}");
        }
        f.close();
        true
    });
    assert!(d.install(&[&a], &["-r"]).unwrap().contains("Success"));
    assert!(d.install(&[&a, &b], &["-r"]).is_ok());
    assert!(d.install(&[&a], &["; rm"]).is_err());
}

#[test]
fn install_failure_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a.apk");
    std::fs::write(&a, b"junk").unwrap();
    let (mut d, _t) = fake::device(Hello::Banner(V2), |_, f| {
        f.accept();
        let mut p = Vec::new();
        f.read_n(4, &mut p);
        f.write(b"Failure [INSTALL_PARSE_FAILED_NOT_APK]\n");
        f.close();
        true
    });
    assert!(d.install(&[&a], &[]).unwrap_err().to_string().contains("NOT_APK"));
}

#[test]
fn quoting() {
    assert_eq!(quote("a b"), "'a b'");
    assert_eq!(quote("it's"), "'it'\\''s'");
}
