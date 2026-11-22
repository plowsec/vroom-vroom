//! The MCP tools: what a client can ask of the playground. Arguments are
//! VM names and guest paths; nothing takes a host path.

use base64::Engine;
use serde_json::{json, Value};

use super::play::{clean, Playground, Stop, FILE_MAX};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

const INSTRUCTIONS: &str = "vroom: virtual machines on the host, in a playground folder of their own. \
You make VMs (vm_create), run them (vm_start, vm_stop), and work in them through their guest agent: guest_exec runs a command as root (Linux, sh) or SYSTEM (Windows, cmd.exe), \
guest_write_file / guest_read_file / guest_copy move files. No SSH or network setup is needed. \
Typical run: playground_info, vm_create, vm_info until its state is stopped, vm_start, guest_exec with wait_s (a first boot takes minutes), work, vm_snapshot before risky steps, vm_stop, vm_delete when done. \
Each guest_exec is a new shell in /root (Linux) with no state kept between calls; a command that outlives timeout_s is killed, so start long jobs in the background (Linux: `systemd-run --unit NAME ...`) and poll. \
Guests reach the internet through NAT; they don't reach the host or each other.";

const DEBUGGER: &str = " A debugger is here too: debug_start runs a stopped VM under it, paused (debug_run vm.resume runs it); \
debug_commands lists its commands (CPU registers, guest memory, breakpoints, traces; on a Windows guest the kernel and its symbols), debug_run runs one, debug_events reports stops. \
guest_exec and the file tools work on a VM under the debugger while it isn't paused. debug_stop ends it.";

pub fn instructions(debugger: bool) -> String {
    format!("{INSTRUCTIONS}{}", if debugger { DEBUGGER } else { "" })
}

fn tool(name: &str, description: &str, props: Value, required: &[&str]) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": { "type": "object", "properties": props, "required": required, "additionalProperties": false },
    })
}

pub fn list(debugger: bool) -> Value {
    let vm = json!({ "type": "string", "description": "VM name (vm_list)" });
    let mut tools = json!([
        tool("playground_info", "The host, the limits (VMs, CPUs, memory, disk), installer ISOs for Windows, free disk space.", json!({}), &[]),
        tool("vm_list", "Every VM in the playground and its state: creating, failed, stopped, suspended, running.", json!({}), &[]),
        tool("vm_info", "One VM: state, account (user, password), size, snapshots, creation log or the tail of its serial console.", json!({ "name": vm }), &["name"]),
        tool(
            "vm_create",
            "Make a VM that installs itself with the guest tools: ubuntu (24.04 server; desktop: GNOME too) or windows (11 ARM64, from an ISO of playground_info's isos). Returns at once: vm_info shows the progress, then vm_start.",
            json!({
                "name": { "type": "string", "description": "letters, digits, '.', '_', '-'; at most 32" },
                "os": { "type": "string", "enum": ["ubuntu", "windows"] },
                "cpus": { "type": "integer", "minimum": 1 },
                "memory_mib": { "type": "integer", "minimum": 1024 },
                "disk_gib": { "type": "integer", "minimum": 8, "description": "default 32 (windows 64)" },
                "desktop": { "type": "boolean", "description": "ubuntu: install GNOME" },
                "iso": { "type": "string", "description": "windows: a file name from playground_info's isos" },
            }),
            &["name", "os"],
        ),
        tool(
            "vm_start",
            "Start a stopped VM, or resume a suspended one. With snapshot: from that snapshot instead (the VM as it was then, memory included).",
            json!({
                "name": vm,
                "snapshot": { "type": "string", "description": "a snapshot name from vm_info" },
                "fresh": { "type": "boolean", "description": "a suspended VM: drop the suspend image and boot" },
            }),
            &["name"],
        ),
        tool(
            "vm_stop",
            "Stop a running VM. shutdown (default): asks the guest, waits up to 90 s. poweroff: now, like pulling the plug. suspend: saves it; vm_start resumes.",
            json!({ "name": vm, "mode": { "type": "string", "enum": ["shutdown", "poweroff", "suspend"] } }),
            &["name"],
        ),
        tool("vm_reset", "Reset a running VM (the reset button).", json!({ "name": vm }), &["name"]),
        tool("vm_delete", "Delete a stopped VM: its disks and snapshots. Not undone.", json!({ "name": vm }), &["name"]),
        tool("vm_snapshot", "Snapshot a running VM (memory and disks; it keeps running). Returns the snapshot's name.", json!({ "name": vm }), &["name"]),
        tool("vm_snapshot_delete", "Delete a snapshot of a stopped VM.", json!({ "name": vm, "snapshot": { "type": "string" } }), &["name", "snapshot"]),
        tool("vm_screenshot", "The running VM's screen, as a PNG image.", json!({ "name": vm }), &["name"]),
        tool(
            "guest_exec",
            "Run a command line in a running VM: Linux `sh -c` as root in /root (a transient systemd service), Windows `cmd.exe /c` as SYSTEM (powershell: PowerShell; on Linux, pwsh). Returns exit_code, stdout, stderr.",
            json!({
                "vm": vm,
                "command": { "type": "string" },
                "powershell": { "type": "boolean" },
                "timeout_s": { "type": "integer", "minimum": 1, "maximum": 3600, "description": "killed after this (default 60)" },
                "wait_s": { "type": "integer", "minimum": 0, "maximum": 1800, "description": "keep trying this long while the guest agent isn't up yet (after vm_start; default 0)" },
                "max_output": { "type": "integer", "minimum": 1, "description": "bytes kept of stdout and of stderr (default 65536, at most 4194304)" },
            }),
            &["vm", "command"],
        ),
        tool(
            "guest_write_file",
            "Write a file in a running VM (made or replaced once whole; Linux: root's, mode 0644, folders made). Text in content, or bytes in content_base64.",
            json!({
                "vm": vm,
                "path": { "type": "string", "description": "the guest's path (Windows: C:\\...)" },
                "content": { "type": "string" },
                "content_base64": { "type": "string" },
            }),
            &["vm", "path"],
        ),
        tool(
            "guest_read_file",
            "Read a file of a running VM: its first max_bytes (default 65536). Text, or base64 if asked or if it isn't UTF-8.",
            json!({ "vm": vm, "path": { "type": "string" }, "max_bytes": { "type": "integer", "minimum": 1 }, "base64": { "type": "boolean" } }),
            &["vm", "path"],
        ),
        tool(
            "guest_copy",
            "Copy a file from one running VM to another, any size up to 4 GiB. `self` names your own VM when the host opened this with `vroom mcp tunnel`: the way to bring in what you built, and to take results out.",
            json!({
                "from_vm": { "type": "string", "description": "VM name, or self" },
                "from_path": { "type": "string" },
                "to_vm": { "type": "string", "description": "VM name, or self" },
                "to_path": { "type": "string" },
            }),
            &["from_vm", "from_path", "to_vm", "to_path"],
        ),
    ]);
    if debugger {
        let dbg = json!({ "type": "string", "description": "a VM under the debugger (debug_start)" });
        let more = json!([
            tool(
                "debug_start",
                "Run a stopped VM under the debugger instead of vm_start. It starts paused: debug_run vm.resume runs it. With snapshot: from that snapshot (a vm_snapshot name).",
                json!({ "name": vm, "snapshot": { "type": "string", "description": "a snapshot name from vm_info" } }),
                &["name"],
            ),
            tool("debug_stop", "Power off a VM under the debugger and end the debugger (the guest isn't asked: `sync`, or shut it down from inside, first if its disk matters).", json!({ "name": dbg }), &["name"]),
            tool(
                "debug_commands",
                "What the debugger does: its commands with their arguments (`*` = required), and how to use it. With command or category: the full description of each argument.",
                json!({ "name": dbg, "category": { "type": "string", "description": "e.g. vm, cpu, memory, debug, kernel, guest" }, "command": { "type": "string", "description": "e.g. memory.read_virtual" } }),
                &["name"],
            ),
            tool(
                "debug_run",
                "Run a debugger command (debug_commands lists them), e.g. vm.pause, vm.resume, cpu.registers, memory.read_virtual {address, length}. Most inspection needs a paused VM. Also: results.page {handle, offset}, jobs.start {command, args}, jobs.status / jobs.result {handle}.",
                json!({
                    "name": dbg,
                    "command": { "type": "string" },
                    "args": { "type": "object", "description": "the command's arguments; file arguments are names in the VM's exports folder" },
                    "limit": { "type": "integer", "minimum": 1, "description": "items of a list result in one answer (the rest: results.page)" },
                }),
                &["name", "command"],
            ),
            tool(
                "debug_events",
                "Debugger events: stops (breakpoint, step, fault), shutdown. Each has a number (seq). With after: those after that number, and wait_ms waits for one (at most 30000); pass the answer's `next` as the following call's after. Without after: the last 20.",
                json!({ "name": dbg, "after": { "type": "integer", "minimum": 0, "description": "`next` of your last debug_events" }, "wait_ms": { "type": "integer", "minimum": 0, "maximum": 30000 } }),
                &["name"],
            ),
            tool("debug_files", "The VM's exports folder: what debugger commands with a file argument wrote (memory and image dumps, snapshots).", json!({ "name": vm }), &["name"]),
            tool(
                "debug_get_file",
                "Copy a file of the VM's exports folder into a running VM (`self`: your own VM, with `vroom mcp tunnel`).",
                json!({
                    "name": vm,
                    "file": { "type": "string", "description": "a name from debug_files" },
                    "to_vm": { "type": "string", "description": "VM name, or self" },
                    "to_path": { "type": "string" },
                }),
                &["name", "file", "to_vm", "to_path"],
            ),
        ]);
        if let (Some(all), Value::Array(more)) = (tools.as_array_mut(), more) {
            all.extend(more);
        }
    }
    tools
}

/// A tool's arguments.
struct Args<'a>(&'a Value);

impl<'a> Args<'a> {
    fn opt_str(&self, k: &str) -> Result<Option<&'a str>, String> {
        match self.0.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s)),
            Some(_) => Err(format!("{k}: a string")),
        }
    }

    fn str(&self, k: &str) -> Result<&'a str, String> {
        self.opt_str(k)?.ok_or_else(|| format!("{k}: missing"))
    }

    fn int(&self, k: &str) -> Result<Option<u64>, String> {
        match self.0.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => v.as_u64().map(Some).ok_or_else(|| format!("{k}: a whole number, 0 or more")),
        }
    }

    fn flag(&self, k: &str) -> Result<bool, String> {
        match self.0.get(k) {
            None | Some(Value::Null) => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => Err(format!("{k}: true or false")),
        }
    }
}

fn text(v: Value) -> Vec<Value> {
    vec![json!({ "type": "text", "text": serde_json::to_string_pretty(&v).unwrap_or_default() })]
}

/// Run a tool: what it answers, as MCP content.
pub fn call(pg: &Playground, name: &str, args: &Value) -> Result<Vec<Value>, String> {
    let a = Args(args);
    Ok(text(match name {
        "playground_info" => pg.info(),
        "vm_list" => pg.list(),
        "vm_info" => pg.vm_info(a.str("name")?)?,
        "vm_create" => {
            let n = |k| a.int(k);
            let cpus = n("cpus")?.map(|c| c.min(u32::MAX as u64) as u32);
            pg.create(a.str("name")?, a.str("os")?, cpus, n("memory_mib")?, n("disk_gib")?, a.flag("desktop")?, a.opt_str("iso")?)?
        }
        "vm_start" => pg.start(a.str("name")?, a.opt_str("snapshot")?, a.flag("fresh")?)?,
        "vm_stop" => {
            let how = match a.opt_str("mode")? {
                None | Some("shutdown") => Stop::Shutdown,
                Some("poweroff") => Stop::PowerOff,
                Some("suspend") => Stop::Suspend,
                Some(_) => return Err("mode: shutdown, poweroff or suspend".into()),
            };
            pg.stop(a.str("name")?, how)?
        }
        "vm_reset" => pg.reset(a.str("name")?)?,
        "vm_delete" => pg.delete(a.str("name")?)?,
        "vm_snapshot" => pg.snapshot(a.str("name")?)?,
        "vm_snapshot_delete" => pg.snapshot_delete(a.str("name")?, a.str("snapshot")?)?,
        "vm_screenshot" => {
            let png = pg.screenshot(a.str("name")?)?;
            return Ok(vec![json!({ "type": "image", "data": B64.encode(png), "mimeType": "image/png" })]);
        }
        "guest_exec" => {
            let cap = |v: Option<u64>, default: u64, max: u64| v.unwrap_or(default).min(max) as u32;
            pg.exec(
                a.str("vm")?,
                a.str("command")?,
                a.flag("powershell")?,
                cap(a.int("timeout_s")?, 60, 3600),
                cap(a.int("max_output")?, 64 << 10, vroom_proto::EXEC_OUT_MAX as u64),
                a.int("wait_s")?.unwrap_or(0).min(1800),
            )?
        }
        "guest_write_file" => {
            let data = match (a.opt_str("content")?, a.opt_str("content_base64")?) {
                (Some(t), None) => t.as_bytes().to_vec(),
                (None, Some(b)) => B64.decode(b.trim()).map_err(|e| format!("content_base64: {e}"))?,
                _ => return Err("give content or content_base64, one of them".into()),
            };
            if data.len() as u64 > FILE_MAX {
                return Err(format!("at most {FILE_MAX} bytes here: guest_copy moves larger files"));
            }
            pg.write_file(a.str("vm")?, a.str("path")?, &data)?
        }
        "guest_read_file" => {
            let (data, whole) = pg.read_file(a.str("vm")?, a.str("path")?, a.int("max_bytes")?.unwrap_or(64 << 10).max(1))?;
            let mut v = json!({ "bytes": data.len(), "whole_file": whole });
            match std::str::from_utf8(&data) {
                Ok(_) if !a.flag("base64")? => v["content"] = json!(clean(&data)),
                _ => v["content_base64"] = json!(B64.encode(&data)),
            }
            v
        }
        "guest_copy" => pg.copy(a.str("from_vm")?, a.str("from_path")?, a.str("to_vm")?, a.str("to_path")?)?,
        "debug_start" => pg.debug_start(a.str("name")?, a.opt_str("snapshot")?)?,
        "debug_stop" => pg.debug_stop(a.str("name")?)?,
        "debug_commands" => pg.debug_commands(a.str("name")?, a.opt_str("category")?, a.opt_str("command")?)?,
        "debug_run" => {
            let args = args.get("args").filter(|v| !v.is_null());
            if args.is_some_and(|v| !v.is_object()) {
                return Err("args: an object, e.g. {\"address\": \"0x1000\"}".into());
            }
            pg.debug_run(a.str("name")?, a.str("command")?, args, a.int("limit")?)?
        }
        "debug_events" => pg.debug_events(a.str("name")?, a.int("after")?, a.int("wait_ms")?.unwrap_or(0))?,
        "debug_files" => pg.debug_files(a.str("name")?)?,
        "debug_get_file" => pg.debug_get_file(a.str("name")?, a.str("file")?, a.str("to_vm")?, a.str("to_path")?)?,
        _ => return Err(format!("no tool {name:?}")),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_debugger_is_listed_only_where_the_host_turned_it_on() {
        let names = |debugger| -> Vec<String> { list(debugger).as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_string()).collect() };
        assert!(!names(false).iter().any(|n| n.starts_with("debug_")));
        assert_eq!(names(true).iter().filter(|n| n.starts_with("debug_")).count(), 7);
        assert!(!instructions(false).contains("debug_") && instructions(true).contains("debug_start"));
    }
}
