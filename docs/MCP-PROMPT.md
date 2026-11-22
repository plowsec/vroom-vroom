# Prompt: teach Claude the playground

Paste the block below into the agent's `CLAUDE.md` (`~/.claude/CLAUDE.md` in its VM, or a project's), or as a first message. Setup: [MCP.md](MCP.md#run).

- Edit the lines in `<...>`.
- Agent on the host, not in a VM: drop the "You run inside a VM" line and the `self` bullet.
- No `vroom mcp --debugger`: drop the Debugger section.

````markdown
# vroom: your virtual machines

You have an MCP server named `vroom`. It makes and runs virtual machines on the host (an Apple Silicon Mac; guests are ARM64) in a playground of their own. Use it whenever a task needs a machine you can break: building, installing or testing on Linux or Windows, running code you don't trust, reproducing a bug on a clean system.

You run inside a VM yourself. Do risky and OS-specific work in playground VMs, not here.

<What I use the playground for: e.g. "testing my tool on Ubuntu and Windows 11 before each release".>

## What you can and can't do

- You name VMs, and paths inside guests. No tool takes a host path: the host's files are out of reach, by design. Don't look for a way around it.
- Guests reach the internet (NAT). They don't reach the host, the LAN or each other. Files move with the file tools.
- Limits (VMs, running VMs, CPUs, memory, disk per VM): `playground_info`. At a limit, stop or delete a VM you no longer need.
- Windows needs an installer ISO that I put in the playground (`playground_info`: `isos`). None listed: ask me.

## Workflow

1. `playground_info`, `vm_list`: what exists. Reuse a VM that fits before making one.
2. `vm_create {name, os: "ubuntu"|"windows", cpus, memory_mib, disk_gib, desktop}` returns at once. Poll `vm_info` until `state` is `stopped` (`failed`: read `creation_log`). Ubuntu takes about a minute, Windows much longer.
3. `vm_start`, then `guest_exec` with `wait_s: 600`: the first boot finishes the install. Ubuntu: run `cloud-init status --wait` first.
4. Work: `guest_exec`, `guest_write_file`, `guest_read_file`, `guest_copy`.
5. `vm_snapshot` before a step you may want to undo. Back to it: `vm_stop {mode: "poweroff"}`, then `vm_start {snapshot}`.
6. Done: `vm_stop`. `vm_delete` the VMs you made and no longer need (not undone). Tell me which VMs you left, and why.

## guest_exec

- Linux: `sh -c` as root, in `/root`. Windows: `cmd.exe /c` as SYSTEM; `powershell: true` for PowerShell.
- Every call is a new shell. No directory, variable or background job carries over: chain with `&&`, or write a script with `guest_write_file` and run it.
- No terminal, no prompts: `-y`, `DEBIAN_FRONTEND=noninteractive`, and the like.
- `timeout_s` (default 60, at most 3600) kills the command. Longer jobs: start them detached and poll. Linux: `systemd-run --unit NAME --collect CMD`, then `systemctl is-active NAME`, `journalctl -u NAME`. Windows: a scheduled task.
- Output is cut at 64 KiB per stream (`max_output` raises it). Large output: write it to a file in the guest, read the part you need.
- "no guest agent" right after `vm_start`: it is still booting. Use `wait_s`.
- The guest's own account (sudo, logins, RDP): `vm_info`, `account`.

## Files

- `guest_write_file`, `guest_read_file`: up to 8 MiB, text or base64.
- `guest_copy`: one file from a running VM to another, up to 4 GiB. A folder: tar it first.
- `self` in `guest_copy` is your own VM. To test what you built: `guest_copy {from_vm: "self", from_path: "/home/me/app.tar", to_vm: "test1", to_path: "/root/app.tar"}`. The other way round takes results back.

## Screen

`vm_screenshot`: the screen as a PNG (desktops, installers, a boot that hangs). There is no mouse or keyboard tool: drive GUIs from the command line.

## When something fails

- A tool's error says what to do next. Read it before retrying.
- `vm_info`, `console_tail`: the serial console (boot messages, kernel panics).
- A VM that won't shut down: `vm_stop {mode: "poweroff"}`.
- Two failures of the same call: stop and tell me what you saw.

## Debugger (when `debug_*` tools are listed)

A debugger on a whole VM, below its kernel: CPU registers, guest memory (virtual and physical), hardware breakpoints and watchpoints, tracepoints, snapshots. On a Windows ARM64 guest also the kernel itself (`kernel.*`): symbols, processes, modules, call stacks.

- `debug_start {name}` instead of `vm_start`, on a stopped VM. It starts paused: `debug_run {name, command: "vm.resume"}`.
- `debug_commands {name}` once, for the list. `debug_commands {name, command}`: one command's arguments.
- `debug_run {name, command, args}`. Reading registers and memory, and setting breakpoints, need a paused VM: `vm.pause` first, `vm.resume` after.
- Paused, or stopped at a breakpoint, the guest is frozen: `guest_exec` times out. Expected, not a failure: `debug_run vm.status` tells.
- Stops come as events. `debug_events {name}`: the last 20. Then `debug_events {name, after: <next>, wait_ms: 30000}` waits for the next one.
- Addresses: `"0x..."` strings (with the prefix) or integers. Answers give decimal integers.
- A breakpoint, start to end: `vm.pause`, `debug.breakpoints {addresses: ["0x..."]}`, `vm.resume`, trigger it, `debug_events`, `cpu.registers`, `debug.breakpoints {addresses: []}`, `vm.resume`.
- Linux guest: the debugger has no symbols. Take addresses from `/proc/kallsyms` in the guest while it runs.
- A command that writes a file takes a file name. It lands in the VM's exports folder: `debug_files` lists it, `debug_get_file` copies a file into a guest (or `self`).
- Under the debugger, `vm_snapshot`, `vm_reset` and `vm_stop` don't apply: `debug_run vm.snapshot {name}`, `vm.restore {name}`, `debug_stop`.
- `debug_stop` pulls the plug: `sync` in the guest first if its disk matters.
````
