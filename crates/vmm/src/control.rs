//! The VM's control socket (`vroom guest ...`): one request per
//! connection, as agent frames (ids unused).
//! - `Exec` -> `ExecDone`; one refused here comes back `Failed`, stderr
//!   says why.
//! - `UpdateBegin`, its `UpdateData`, then the caller's end of writing ->
//!   `UpdateDone`.
//! - `FilePut`, then its `size` bytes as they are (no frames) ->
//!   `FileDone`.
//! - `FileGet` -> `FileData`..., `FileDone`.
//!
//! Or one JSON line (first byte `{`): a `vroom_net::proxy::Request`
//! (`vroom proxy`), answered with a `Reply` line. No agent needed.
//! Or one viewer-protocol frame (`vroom android camera`): `ToVmm::Camera`
//! -> `ToViewer::CameraState`. Its type byte is never the agent frames'
//! magic.

use std::io::{BufRead, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use vroom_proto::{Decoder, ExecEnd, Message, FILE_CHUNK, MAGIC};

use crate::agent::{Agent, ExecReq};

/// Where the `vroom` command finds the socket: this file in the state dir.
pub const CONTROL_FILE: &str = "control";

/// The network adapters, once the machine has them.
pub(crate) type Nets = Arc<OnceLock<Arc<crate::net::NetPorts>>>;

pub(crate) fn serve(l: UnixListener, agent: Agent, nets: Nets) -> std::io::Result<()> {
    std::thread::Builder::new().name("control".into()).spawn(move || {
        for s in l.incoming().flatten() {
            let agent = agent.clone();
            let nets = nets.clone();
            let _ = std::thread::Builder::new().name("control-req".into()).spawn(move || {
                if let Err(e) = first(s, &agent, &nets) {
                    log::info!("control: {e}");
                }
            });
        }
    })?;
    Ok(())
}

fn file_done(r: Result<crate::agent::FileOut, String>) -> Message {
    match r {
        Ok(o) => Message::FileDone { id: 0, ok: true, size: o.size, sha256: o.sha256, why: String::new() },
        Err(why) => Message::FileDone { id: 0, ok: false, size: 0, sha256: [0; 32], why },
    }
}

/// Bytes written to it go out as `FileData` frames.
struct Framed(UnixStream);

impl Write for Framed {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let n = b.len().min(FILE_CHUNK);
        self.0.write_all(&Message::FileData { id: 0, data: b[..n].to_vec() }.encode())?;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A proxy request line, a camera frame or an agent frame, by its first
/// byte.
fn first(mut s: UnixStream, agent: &Agent, nets: &Nets) -> std::io::Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut b = [0u8; 1];
    s.read_exact(&mut b)?;
    if b[0] == b'{' {
        return proxy(s, nets);
    }
    if b[0] == CAMERA_FRAME {
        return camera(s);
    }
    one(s, b[0], agent)
}

/// One proxy request line, one reply line.
fn proxy(s: UnixStream, nets: &Nets) -> std::io::Result<()> {
    use vroom_net::proxy::{Reply, Request, LINE_MAX};
    let mut line = vec![b'{'];
    std::io::BufReader::new(s.try_clone()?).take(LINE_MAX as u64).read_until(b'\n', &mut line)?;
    let reply = match serde_json::from_slice::<Request>(&line) {
        Err(e) => Reply::Error { why: format!("not a proxy request: {e}") },
        Ok(req) => match nets.get() {
            Some(n) => n.proxy(req),
            None => Reply::Error { why: "the VM is still starting".into() },
        },
    };
    let mut out = serde_json::to_vec(&reply).map_err(std::io::Error::other)?;
    out.push(b'\n');
    let mut s = s;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    s.write_all(&out)
}

/// The first frame, read to its end and no further (what follows may be
/// for someone else), as bytes and decoded. Its first byte is read.
fn read_frame(s: &mut UnixStream, b0: u8) -> std::io::Result<(Vec<u8>, Message)> {
    let mut f = vec![b0; 8];
    s.read_exact(&mut f[1..])?;
    let len = u32::from_le_bytes([f[4], f[5], f[6], f[7]]) as usize;
    if f[..2] != MAGIC || len > 1 << 20 {
        return Err(std::io::Error::other("not a request"));
    }
    f.resize(8 + len, 0);
    s.read_exact(&mut f[8..])?;
    let mut d = Decoder::new(1 << 20);
    d.push(&f);
    let m = d.next().map_err(std::io::Error::other)?.ok_or_else(|| std::io::Error::other("not a request"))?;
    Ok((f, m))
}

/// A viewer-protocol frame's type for the camera.
const CAMERA_FRAME: u8 = 120;

/// `ToVmm::Camera` (its type byte read): answered with the camera's state.
fn camera(mut s: UnixStream) -> std::io::Result<()> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len)?;
    let n = u32::from_le_bytes(len) as usize;
    // A picture of the biggest size and its header.
    if n > vroom_display::CAMERA_PIXELS_MAX as usize * 3 + 64 {
        return Err(std::io::Error::other("camera: too big"));
    }
    s.set_read_timeout(Some(Duration::from_secs(60)))?;
    let mut f = Vec::with_capacity(5 + n);
    f.push(CAMERA_FRAME);
    f.extend_from_slice(&len);
    f.resize(5 + n, 0);
    s.read_exact(&mut f[5..])?;
    let mut d = vroom_display::Decoder::default();
    d.push(&f);
    let state = match d.next_to_vmm() {
        Ok(Some(vroom_display::ToVmm::Camera(c))) => crate::vcam::command(c),
        _ => vroom_display::CameraState { error: "not a camera command".into(), ..Default::default() },
    };
    s.write_all(&vroom_display::ToViewer::CameraState(state).encode())
}

fn one(mut s: UnixStream, b0: u8, agent: &Agent) -> std::io::Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    let (raw, m) = read_frame(&mut s, b0)?;
    // Reject after the request header, before reading bodies or creating a
    // transfer pipe, socket clone, or forwarding thread. A disconnected
    // service still follows the existing agent path below.
    if let Some(why) = agent.unavailable_reason() {
        let reply = match m {
            Message::Exec { .. } => Message::ExecDone {
                id: 0, end: ExecEnd::Failed, truncated: false,
                stdout: Vec::new(), stderr: why.as_bytes().to_vec(),
            },
            Message::FilePut { .. } | Message::FileGet { .. } => file_done(Err(why.into())),
            Message::UpdateBegin { .. } => Message::UpdateDone { id: 0, ok: false, why: why.into() },
            _ => return Err(std::io::Error::other("not a request")),
        };
        return s.write_all(&reply.encode());
    }
    let (shell, timeout_ms, max_out, command) = match m {
        Message::Exec { shell, timeout_ms, max_out, command, .. } => (shell, timeout_ms, max_out, command),
        Message::UpdateBegin { version, .. } => {
            log::info!("control: guest tools {version}");
            s.set_read_timeout(Some(Duration::from_secs(60)))?;
            // The update reads frames from a pipe to its end: this one,
            // then the rest of what the caller sends.
            let (mut a, b) = UnixStream::pair()?;
            let mut rest = s.try_clone()?;
            std::thread::Builder::new().name("control-update".into()).spawn(move || {
                if a.write_all(&raw).is_ok() {
                    let _ = std::io::copy(&mut rest, &mut a);
                }
            })?;
            let (ok, why) = match agent.update(b.into()) {
                Ok(()) => (true, String::new()),
                Err(e) => (false, e),
            };
            return s.write_all(&Message::UpdateDone { id: 0, ok, why }.encode());
        }
        Message::FilePut { size, path, .. } => {
            log::info!("control: file to the guest's {path}");
            s.set_read_timeout(Some(Duration::from_secs(60)))?;
            let r = agent.put(path, size, Box::new(s.try_clone()?.take(size)));
            return s.write_all(&file_done(r).encode());
        }
        Message::FileGet { path, .. } => {
            log::info!("control: the guest's {path}");
            s.set_write_timeout(Some(Duration::from_secs(60)))?;
            let r = agent.get(path, Box::new(Framed(s.try_clone()?)));
            return s.write_all(&file_done(r).encode());
        }
        _ => return Err(std::io::Error::other("not a request")),
    };
    log::info!("control: exec {command}");
    let r = agent.exec(ExecReq { shell, command, timeout: Duration::from_millis(timeout_ms as u64), max_out });
    let reply = match r {
        Ok(o) => Message::ExecDone { id: 0, end: o.end, truncated: o.truncated, stdout: o.stdout, stderr: o.stderr },
        Err(why) => Message::ExecDone { id: 0, end: ExecEnd::Failed, truncated: false, stdout: Vec::new(), stderr: why.into_bytes() },
    };
    s.write_all(&reply.encode())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::{spawn, Screen};
    use sha2::Digest;
    use vroom_proto::{features, Shell};

    #[test]
    fn unavailable_requests_fail_from_headers_without_transfer_bodies() {
        let why = "guest agent is unavailable on this board";
        let cases = [
            (Message::Exec { id: 9, shell: Shell::Default, timeout_ms: 60000, max_out: 64, command: "unused".into() },
             Message::ExecDone { id: 0, end: ExecEnd::Failed, truncated: false, stdout: Vec::new(), stderr: why.as_bytes().to_vec() }),
            (Message::FilePut { id: 9, size: 1024, path: "unused".into() }, file_done(Err(why.into()))),
            (Message::FileGet { id: 9, path: "unused".into() }, file_done(Err(why.into()))),
            (Message::UpdateBegin { id: 9, version: "0.1.0".into(), files: vec![vroom_proto::UpdateFile {
                path: "vroom-agent".into(), size: 1024, sha256: [0; 32],
            }] }, Message::UpdateDone { id: 0, ok: false, why: why.into() }),
        ];
        for (request, expected) in cases {
            let (mut client, server) = UnixStream::pair().unwrap();
            let agent = Agent::unavailable(why);
            let worker = std::thread::spawn(move || first(server, &agent, &Nets::default()));
            client.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            client.write_all(&request.encode()).unwrap();
            // No body and no write shutdown: unavailable must not wait for EOF.
            let mut b0 = [0u8; 1];
            client.read_exact(&mut b0).unwrap();
            let (_, reply) = read_frame(&mut client, b0[0]).unwrap();
            assert_eq!(reply, expected);
            // No transfer forwarder retains a clone of the request socket.
            assert_eq!(client.read(&mut [0]).unwrap(), 0);
            worker.join().unwrap().unwrap();
        }
    }

    #[test]
    fn proxy_lines_need_no_agent() {
        let ask = |nets: &Nets, line: &[u8]| {
            let (mut cli, vmm) = UnixStream::pair().unwrap();
            let n = nets.clone();
            let t = std::thread::spawn(move || first(vmm, &Agent::unavailable("no agent"), &n));
            cli.write_all(line).unwrap();
            let mut b = String::new();
            std::io::BufReader::new(&mut cli).read_line(&mut b).unwrap();
            t.join().unwrap().unwrap();
            serde_json::from_str::<vroom_net::proxy::Reply>(&b).unwrap()
        };
        let none = Nets::default();
        assert!(matches!(ask(&none, b"{\"op\":\"status\"}\n"), vroom_net::proxy::Reply::Error { why } if why.contains("starting")));
        let nets: Nets = Default::default();
        let _ = nets.set(crate::net::NetPorts::new(Vec::new(), None, Default::default(), Default::default(), false, false));
        assert!(matches!(ask(&nets, b"{\"op\":\"status\"}\n"), vroom_net::proxy::Reply::Status(s) if s.adapters.is_empty()));
        assert!(matches!(ask(&nets, b"{\"op\":\"nope\"}\n"), vroom_net::proxy::Reply::Error { .. }));
        match ask(&nets, b"{\"op\":\"set\",\"url\":\"http://127.0.0.1:8080\"}\n") {
            vroom_net::proxy::Reply::Error { why } => assert!(why.contains("no connections out"), "{why}"),
            r => panic!("{r:?}"),
        }
    }

    #[test]
    fn camera_commands_get_the_cameras_answer() {
        use vroom_display::{CameraCmd, ToViewer, ToVmm};
        let ask = |bytes: Vec<u8>| {
            let (mut client, server) = UnixStream::pair().unwrap();
            let agent = Agent::unavailable("none");
            let worker = std::thread::spawn(move || first(server, &agent, &Nets::default()));
            client.write_all(&bytes).unwrap();
            let mut b = Vec::new();
            client.read_to_end(&mut b).unwrap();
            let _ = worker.join().unwrap();
            let mut d = vroom_display::Decoder::default();
            d.push(&b);
            d.next_to_viewer().ok().flatten()
        };
        // No camera in this process: it says so (agent requests still work
        // the old way, see above).
        match ask(ToVmm::Camera(CameraCmd::Status).encode()) {
            Some(ToViewer::CameraState(st)) => assert!(!st.error.is_empty()),
            other => panic!("{other:?}"),
        }
        // A bad picture: refused with an error, no panic.
        let mut bad = ToVmm::Camera(CameraCmd::Image { width: 2, height: 1, rgb: vec![0; 6] }).encode();
        bad.truncate(bad.len() - 1);
        bad[1] -= 1;
        match ask(bad) {
            Some(ToViewer::CameraState(st)) => assert!(!st.error.is_empty()),
            other => panic!("{other:?}"),
        }
        // Too big a length: dropped without an answer.
        assert_eq!(ask(vec![CAMERA_FRAME, 0xff, 0xff, 0xff, 0x7f]), None);
    }

    #[test]
    fn a_request_reaches_the_agent_and_its_answer_comes_back() {
        let (host, mut guest) = UnixStream::pair().unwrap();
        let agent = spawn(host, Default::default(), None, Screen::default()).unwrap();
        guest.write_all(&Message::Hello { features: features::EXEC | features::UPDATE | features::FILES, agent: "t".into() }.encode()).unwrap();
        // The guest agent: answers what it is asked.
        std::thread::spawn(move || {
            let mut d = Decoder::new(1 << 20);
            let mut buf = [0u8; 4096];
            while let Ok(n @ 1..) = guest.read(&mut buf) {
                d.push(&buf[..n]);
                while let Ok(Some(m)) = d.next() {
                    match m {
                        Message::Exec { id, command, .. } => {
                            let done = Message::ExecDone { id, end: ExecEnd::Exited(2), truncated: true, stdout: command.into_bytes(), stderr: Vec::new() };
                            guest.write_all(&done.encode()).unwrap();
                        }
                        Message::FileGet { id, .. } => {
                            guest.write_all(&Message::FileData { id, data: b"abc".to_vec() }.encode()).unwrap();
                            let sha256 = sha2::Sha256::digest(b"abc").into();
                            guest.write_all(&Message::FileDone { id, ok: true, size: 3, sha256, why: String::new() }.encode()).unwrap();
                        }
                        Message::FileData { id, data } => {
                            let sha256 = sha2::Sha256::digest(&data).into();
                            guest.write_all(&Message::FileDone { id, ok: true, size: data.len() as u64, sha256, why: String::new() }.encode()).unwrap();
                        }
                        Message::UpdateData { id, data } => {
                            guest.write_all(&Message::UpdateDone { id, ok: data == b"agent", why: "bad".into() }.encode()).unwrap();
                        }
                        _ => {}
                    }
                }
            }
        });
        let talk = |ms: &[Message], raw: &[u8]| {
            let (mut cli, vmm) = UnixStream::pair().unwrap();
            let a = agent.clone();
            let t = std::thread::spawn(move || first(vmm, &a, &Nets::default()));
            for m in ms {
                cli.write_all(&m.encode()).unwrap();
            }
            cli.write_all(raw).unwrap();
            cli.shutdown(std::net::Shutdown::Write).unwrap();
            t.join().unwrap().unwrap();
            let mut b = Vec::new();
            cli.read_to_end(&mut b).unwrap();
            let mut d = Decoder::new(1 << 20);
            d.push(&b);
            std::iter::from_fn(|| d.next().unwrap()).collect::<Vec<_>>()
        };
        let ask = |ms: &[Message]| talk(ms, &[]).pop().unwrap();
        let exec = |command: &str| Message::Exec { id: 9, shell: Shell::Default, timeout_ms: 5000, max_out: 64, command: command.into() };
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(ask(&[exec("netsh")]), Message::ExecDone { id: 0, end: ExecEnd::Exited(2), truncated: true, stdout: b"netsh".to_vec(), stderr: Vec::new() });
        // Guest tools: the frames after the first reach the guest too.
        let files = vec![vroom_proto::UpdateFile { path: "vroom-agent".into(), size: 5, sha256: [0; 32] }];
        let update = [Message::UpdateBegin { id: 1, version: "0.1.0".into(), files }, Message::UpdateData { id: 1, data: b"agent".to_vec() }];
        assert_eq!(ask(&update), Message::UpdateDone { id: 0, ok: true, why: String::new() });
        // Files: raw bytes in, frames out.
        let sha = |b: &[u8]| -> [u8; 32] { sha2::Sha256::digest(b).into() };
        let put = talk(&[Message::FilePut { id: 0, size: 4, path: "/tmp/x".into() }], b"wxyz");
        assert_eq!(put, [Message::FileDone { id: 0, ok: true, size: 4, sha256: sha(b"wxyz"), why: String::new() }]);
        let get = talk(&[Message::FileGet { id: 0, path: "/tmp/x".into() }], &[]);
        assert_eq!(get, [Message::FileData { id: 0, data: b"abc".to_vec() }, Message::FileDone { id: 0, ok: true, size: 3, sha256: sha(b"abc"), why: String::new() }]);
        agent.send(crate::agent::AgentCmd::Stop);
    }
}
