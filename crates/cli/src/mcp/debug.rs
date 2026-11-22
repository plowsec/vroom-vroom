//! The debugger: a playground VM under `vroom-lab` (research/kernel)
//! instead of `vroom run`, behind the `debug_*` tools. The lab runs jailed
//! (`--jail`): its file arguments are names under the VM's exports folder,
//! and it has no fuzzer. Its VMM isn't sandboxed, so the host opts in
//! (`vroom mcp --debugger`).

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde_json::{json, Value};
use vroom_vmm::state::{hostile, StateLock};

use super::play::{clean, exe_name, random_hex, tail, wait_for, Playground, State, COPY_MAX};

/// Events shown when the client gave no `after`.
const RECENT: u64 = 20;

/// Characters of a command's summary in the short list.
const BRIEF: usize = 140;

/// Most bytes of one reply of the lab.
const REPLY_MAX: u64 = 64 << 20;

const NOTES: [&str; 7] = [
    "The VM starts paused: vm.resume runs it. Paused, the guest answers nothing (guest_exec, its network, its screen).",
    "cpu.*, memory.*, kernel.*, debug.* need a paused VM: vm.pause, or a stop (breakpoint, fault) that debug_events reports after vm.resume. vm.resume when done.",
    "Addresses are integers or \"0x...\" strings; results give integers.",
    "kernel.* and symbols are for a Windows ARM64 guest. Any guest: vm.*, cpu.*, memory.*, debug.* by address.",
    "A file argument is a name in this VM's exports folder (debug_files lists it, debug_get_file copies one into a guest).",
    "A long list comes as items + handle: debug_run results.page {handle, offset}.",
    "A slow command: debug_run jobs.start {command, args}, then jobs.status / jobs.result {handle}.",
];

/// `file` below `dir`: plain names only, no link on the way.
fn below(dir: &Path, file: &str) -> Option<PathBuf> {
    let rel = Path::new(file);
    if file.is_empty() || !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        return None;
    }
    let mut p = dir.to_path_buf();
    for c in rel.components() {
        p.push(c);
        if std::fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink()) {
            return None;
        }
    }
    Some(p)
}

/// One command of the lab's list, short: `args` marks required ones `*`.
fn brief(c: &Value) -> Value {
    let args: Vec<String> = c["params"].as_array().into_iter().flatten().map(|p| format!("{}{}", p["name"].as_str().unwrap_or("?"), if p["required"] == true { "*" } else { "" })).collect();
    // The first sentence or so: debug_commands with the name has it all.
    let does = c["summary"].as_str().unwrap_or("");
    let does = match does.char_indices().nth(BRIEF) {
        Some((cut, _)) => format!("{}…", does[..cut].trim_end()),
        None => does.to_string(),
    };
    let mut v = json!({ "name": c["name"], "args": args.join(", "), "does": does });
    if c["mutates"] == true {
        v["risk"] = c["risk"].clone();
    }
    if c["job_only"] == true {
        v["run_with"] = json!("jobs.start");
    }
    v
}

impl Playground {
    /// `name` runs under `vroom-lab`.
    pub(super) fn debugged(&self, name: &str) -> bool {
        self.state_dir(name).ok().and_then(|st| StateLock::holder(&st)).and_then(exe_name).as_deref() == Some("vroom-lab")
    }

    fn debugger_on(&self) -> Result<(), String> {
        if self.limits.debugger {
            return Ok(());
        }
        Err("the debugger is off here: the host turns it on with `vroom mcp --debugger`".into())
    }

    /// `vroom-lab`: `$VROOM_LAB`, as research/build.sh leaves it
    /// (`target/research/<profile>/`: signed; cargo's own beside a built
    /// `vroom` isn't, and gets HV_DENIED), or beside this `vroom`.
    fn lab_exe(&self) -> Result<PathBuf, String> {
        let beside = self.exe.with_file_name("vroom-lab");
        let built = self.exe.parent().and_then(|p| Some(p.parent()?.join("research").join(p.file_name()?).join("vroom-lab")));
        std::env::var_os("VROOM_LAB")
            .map(PathBuf::from)
            .into_iter()
            .chain(built)
            .chain([beside])
            .find(|p| p.is_file())
            .ok_or_else(|| "the host has no vroom-lab: research/build.sh --release, or VROOM_LAB=PATH".to_string())
    }

    /// Where the lab on `name` listens: derived from the state dir.
    fn lab_socket(&self, name: &str) -> Result<PathBuf, String> {
        hostile::socket_path(&self.state_dir(name)?, "lab").map_err(|e| e.to_string())
    }

    /// Remove the lab's log for `name` (`<socket>.log`, in our socket
    /// folder): while the VM's folder is still there to name it.
    pub(super) fn drop_lab_log(&self, name: &str) {
        let Ok(socket) = self.lab_socket(name) else { return };
        let log = PathBuf::from(format!("{}.log", socket.display()));
        if hostile::plain_file(&log) {
            let _ = std::fs::remove_file(&log);
        }
    }

    fn exports(&self, name: &str) -> Result<PathBuf, String> {
        Ok(self.state_dir(name)?.join("exports"))
    }

    fn scrub_value(&self, v: &mut Value) {
        match v {
            Value::String(s) => *s = self.scrub(s),
            Value::Array(a) => a.iter_mut().for_each(|x| self.scrub_value(x)),
            Value::Object(o) => o.values_mut().for_each(|x| self.scrub_value(x)),
            _ => {}
        }
    }

    /// One call to the lab on `name`: its result, host paths taken out.
    fn lab(&self, name: &str, method: &str, params: Value, patience: Duration) -> Result<Value, String> {
        self.debugger_on()?;
        self.running(name)?;
        if !self.debugged(name) {
            return Err(format!("{name} isn't under the debugger: vm_stop, then debug_start"));
        }
        let mut s = UnixStream::connect(self.lab_socket(name)?).map_err(|e| format!("the debugger doesn't answer: {e}"))?;
        s.set_read_timeout(Some(patience)).map_err(|e| e.to_string())?;
        let mut r = BufReader::new(s.try_clone().map_err(|e| e.to_string())?);
        let mut ask = |id: u32, method: &str, params: Value| -> Result<Value, String> {
            let mut line = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }).to_string();
            line.push('\n');
            s.write_all(line.as_bytes()).map_err(|e| format!("the debugger doesn't answer: {e}"))?;
            let mut reply = String::new();
            match (&mut r).take(REPLY_MAX).read_line(&mut reply) {
                Ok(0) => return Err("the debugger closed (the VM ended?): vm_info".into()),
                Ok(_) => {}
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                    return Err(format!("no answer in {} s: it may still be at it (debug_events, or start slow commands with jobs.start)", patience.as_secs()));
                }
                Err(e) => return Err(e.to_string()),
            }
            let mut reply: Value = serde_json::from_str(&reply).map_err(|e| format!("the debugger's answer: {e}"))?;
            match reply.get("error") {
                Some(e) if !e.is_null() => Err(self.scrub(e["message"].as_str().unwrap_or("failed"))),
                _ => {
                    let mut v = reply["result"].take();
                    self.scrub_value(&mut v);
                    Ok(v)
                }
            }
        };
        ask(0, "initialize", json!({ "actor": "mcp" }))?;
        ask(1, method, params)
    }

    pub fn debug_start(&self, name: &str, snapshot: Option<&str>) -> Result<Value, String> {
        self.debugger_on()?;
        let _g = self.lock();
        match self.known(name)? {
            State::Stopped => {}
            State::Suspended => return Err(format!("{name} is suspended: vm_start it and vm_stop it first, or vm_start with fresh")),
            State::Running => return Err(format!("{name} is running: vm_stop first")),
            s => return Err(format!("{name} is {}", s.as_str())),
        }
        self.audit(name)?;
        self.room_to_run()?;
        let lab = self.lab_exe()?;
        let st = self.state_dir(name)?;
        // The socket's name comes from the folder's real path: have it.
        hostile::ensure_dir(&st, 0o700).map_err(|e| self.scrub(&e.to_string()))?;
        let socket = self.lab_socket(name)?;
        // The lab appends to its log: this start's only.
        self.drop_lab_log(name);
        let mut cmd = Command::new(lab);
        cmd.arg(self.config(name)?);
        if let Some(s) = snapshot {
            if !self.snapshot_names(name)?.iter().any(|n| n == s) {
                return Err(format!("{name} has no snapshot {s:?} (vm_info lists them)"));
            }
            cmd.arg("--restore").arg(st.join("snapshots").join(s));
        }
        cmd.arg("--agent-socket").arg(&socket).args(["--jail", "--daemon"]);
        // `--daemon` returns once the lab listens, or failed.
        let out = cmd.env_remove("VROOM_NEW_PASSWORD").current_dir(self.dir(name)?).stdin(Stdio::null()).output().map_err(|e| format!("vroom-lab: {e}"))?;
        if !out.status.success() {
            return Err(format!("{name} didn't start under the debugger: {}", self.scrub(clean(&out.stderr).trim())));
        }
        let vm = self.lab(name, "vm.status", json!({}), Duration::from_secs(30)).unwrap_or(Value::Null);
        Ok(json!({
            "name": name, "state": "running", "debugger": true, "vm": vm,
            "next": "it is paused before its first instruction: debug_run vm.resume runs it. debug_commands lists what the debugger does",
        }))
    }

    pub fn debug_stop(&self, name: &str) -> Result<Value, String> {
        self.debugger_on()?;
        let _g = self.lock();
        self.running(name)?;
        if !self.debugged(name) {
            return Err(format!("{name} isn't under the debugger: vm_stop"));
        }
        let st = self.state_dir(name)?;
        let _ = self.lab(name, "vm.shutdown", json!({}), Duration::from_secs(30));
        if !wait_for(Duration::from_secs(20), || !StateLock::in_use(&st)) {
            self.force(name)?;
        }
        Ok(json!({ "name": name, "state": self.known(name)?.as_str() }))
    }

    /// The lab's commands, short; one command, or one category, in full.
    pub fn debug_commands(&self, name: &str, category: Option<&str>, command: Option<&str>) -> Result<Value, String> {
        let all = self.lab(name, "commands.list", json!({ "category": category.unwrap_or("") }), Duration::from_secs(30))?;
        let all = all.as_array().cloned().unwrap_or_default();
        if let Some(c) = command {
            return all.into_iter().find(|x| x["name"] == c).ok_or_else(|| format!("no command {c:?}: debug_commands lists them"));
        }
        if category.is_some() {
            if all.is_empty() {
                return Err("no such category: debug_commands without one lists them".into());
            }
            return Ok(json!(all));
        }
        let mut categories: Vec<&str> = all.iter().filter_map(|c| c["category"].as_str()).collect();
        categories.dedup();
        Ok(json!({
            "notes": NOTES,
            "categories": categories,
            "commands": all.iter().map(brief).collect::<Vec<_>>(),
            "more": "debug_commands with command (or category): each argument's type and meaning",
        }))
    }

    pub fn debug_run(&self, name: &str, command: &str, args: Option<&Value>, limit: Option<u64>) -> Result<Value, String> {
        let mut params = json!({ "command": command, "args": args.cloned().unwrap_or_else(|| json!({})) });
        if let Some(l) = limit {
            params["limit"] = json!(l);
        }
        self.lab(name, "commands.run", params, Duration::from_secs(600))
    }

    /// Events after number `after`. Each call is a connection of its own,
    /// so "from now on" (the lab's default) would lose what happened
    /// between two calls: without `after`, the last ones, at once.
    pub fn debug_events(&self, name: &str, after: Option<u64>, wait_ms: u64) -> Result<Value, String> {
        let poll = |after: u64, wait_ms: u64, limit: usize| self.lab(name, "events.poll", json!({ "after": after, "wait_ms": wait_ms, "limit": limit }), Duration::from_millis(wait_ms + 15_000));
        match after {
            Some(a) => poll(a, wait_ms.min(30_000), 100),
            None => {
                let latest = poll(0, 0, 1)?["latest"].as_u64().unwrap_or(0);
                poll(latest.saturating_sub(RECENT), 0, RECENT as usize)
            }
        }
    }

    /// What the lab wrote for `name` (dumps, screenshots, snapshots).
    pub fn debug_files(&self, name: &str) -> Result<Value, String> {
        self.debugger_on()?;
        self.known(name)?;
        let dir = self.exports(name)?;
        let mut rows: Vec<Value> = std::fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let m = std::fs::symlink_metadata(e.path()).ok()?;
                let name = e.file_name().to_string_lossy().into_owned();
                match () {
                    _ if m.is_file() => Some(json!({ "file": name, "bytes": m.len() })),
                    _ if m.is_dir() => Some(json!({ "file": name, "folder": true })),
                    _ => None,
                }
            })
            .collect();
        rows.sort_by(|a, b| a["file"].as_str().cmp(&b["file"].as_str()));
        Ok(json!({ "name": name, "files": rows }))
    }

    /// A file of `name`'s exports folder into a guest.
    pub fn debug_get_file(&self, name: &str, file: &str, to_vm: &str, to_path: &str) -> Result<Value, String> {
        self.debugger_on()?;
        self.known(name)?;
        let from = below(&self.exports(name)?, file).filter(|p| hostile::plain_file(p)).ok_or_else(|| format!("{file}: not a file of {name}'s exports folder (debug_files lists it)"))?;
        let to = self.guest(to_vm, true)?;
        let mut f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(&from).map_err(|e| format!("{file}: {e}"))?;
        let size = f.metadata().map_err(|e| e.to_string())?.len();
        if size > COPY_MAX {
            return Err(format!("{file}: larger than {} GiB", COPY_MAX >> 30));
        }
        let done = self.put(&to, to_path, &mut f, size)?;
        Ok(json!({ "from": file, "to": format!("{to_vm}:{to_path}"), "copied": done }))
    }

    /// The screen of a VM under the lab (the caller checked it is).
    pub(super) fn debug_screenshot(&self, name: &str) -> Result<Vec<u8>, String> {
        let file = format!("mcp-screen-{}.png", random_hex(6)?);
        let made = self.lab(name, "vm.screenshot", json!({ "path": file }), Duration::from_secs(30));
        // Ours, by the name we just made up.
        let path = self.exports(name)?.join(&file);
        let png = made.and_then(|_| hostile::read_small(&path, 64 << 20).map_err(|e| format!("no screenshot came: {e}")));
        if hostile::plain_file(&path) {
            let _ = std::fs::remove_file(&path);
        }
        png
    }

    /// The serial console of a VM under the lab.
    pub(super) fn debug_console(&self, name: &str, max: u64) -> String {
        match self.state_dir(name).map(|st| st.join("lab-serial.log")) {
            Ok(p) if hostile::plain_file(&p) => tail(&p, max),
            _ => String::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_names_stay_in_the_folder() {
        let dir = std::env::temp_dir().join(format!("vroom-mcp-debug-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/a.bin"), b"x").unwrap();
        std::os::unix::fs::symlink("/etc", dir.join("out")).unwrap();
        assert_eq!(below(&dir, "sub/a.bin"), Some(dir.join("sub/a.bin")));
        for bad in ["", "..", "../x", "/etc/passwd", "sub/../../x", "out/passwd", "out", "./sub"] {
            assert_eq!(below(&dir, bad), None, "{bad}");
        }
        // Only what this test made.
        std::fs::remove_file(dir.join("out")).unwrap();
        std::fs::remove_file(dir.join("sub/a.bin")).unwrap();
        std::fs::remove_dir(dir.join("sub")).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn a_command_is_listed_in_one_line() {
        let c = json!({ "name": "memory.read_virtual", "category": "memory", "summary": "Read", "mutates": false, "risk": "read", "job_only": false,
            "params": [{ "name": "address", "required": true }, { "name": "length", "required": false }] });
        assert_eq!(brief(&c), json!({ "name": "memory.read_virtual", "args": "address*, length", "does": "Read" }));
    }
}
