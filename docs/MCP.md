# MCP: a playground for an agent

`vroom mcp` is an MCP server. An agent (Claude Code, Claude Desktop) makes, runs and drives VMs in one folder, the playground. It names VMs and guest paths, never host paths.

## Run

| The agent runs | Host | Agent |
|---|---|---|
| on this machine | nothing | `claude mcp add vroom -- /Applications/vroom.app/Contents/MacOS/vroom mcp` |
| in a vroom guest | `vroom mcp tunnel VM` (open while it runs) | `claude mcp add --transport http vroom http://127.0.0.1:7777/mcp` |
| elsewhere, your transport | `vroom mcp serve --socket PATH` | HTTP `POST /mcp` or JSON lines on that socket |

```bash
vroom mcp list                    # the playground's VMs and states
vroom mcp --root DIR ...          # another playground (default: <data>/playground)
vroom mcp --max-vms 8 --max-running 3 --max-cpus 8 --max-memory-mib 8192 --max-disk-gib 128 ...
vroom mcp --allow-lan ...         # guests reach your LAN too (default: internet only)
vroom mcp --debugger ...          # the debug_* tools (vroom-lab): see Debugger
```

Teach the agent: paste [MCP-PROMPT.md](MCP-PROMPT.md) into its `CLAUDE.md`.

`<data>`: `~/Library/Application Support/vroom` (Linux: `~/.local/share/vroom`).

## The agent in a guest

The agent's VM is one of yours (the app's, or a VM file), not a playground VM.

```bash
vroom new claude --os ubuntu --ready --desktop --ssh-key ~/.ssh/id_ed25519.pub   # or Windows: --os windows --iso WIN.iso
vroom-gui claude/claude.toml      # install Claude Code in it
vroom mcp tunnel claude/claude.toml            # the door: open until Ctrl-C
vroom mcp tunnel claude --user me --guest-port 7777 -i ~/.ssh/id_ed25519
```

In the guest, once:

```bash
claude mcp add --transport http vroom http://127.0.0.1:7777/mcp
```

- `tunnel` runs `ssh -N -R 127.0.0.1:7777:<socket>` to the guest's forwarded SSH port: the host dials the guest. The guest gets one loopback port that speaks MCP.
- Nothing on the host listens on a network. The guest holds no key to the host. No `allow_host_loopback`, no `host_ports`: the VM file is unchanged.
- Ctrl-C (or the VM stopping) closes it. VMs the agent started keep running: `vroom mcp list`.
- Claude Desktop's chat takes stdio servers only: `"command": "nc", "args": ["127.0.0.1", "7777"]` (JSON lines on the same port).
- New VM, same name: `ssh-keygen -R vroom-<name>` (the tunnel keeps a host key per VM name).

## Tools

| Tool | Does |
|---|---|
| `playground_info` | limits, Windows ISOs, free disk |
| `vm_list`, `vm_info` | states; account, snapshots, creation log, console tail |
| `vm_create` | Ubuntu 24.04 or Windows 11 ARM64, installed unattended with the guest tools |
| `vm_start`, `vm_stop`, `vm_reset` | start / resume / from a snapshot; shut down, power off, suspend |
| `vm_snapshot`, `vm_snapshot_delete` | memory and disks, while it runs |
| `vm_delete` | the VM, its disks and snapshots |
| `vm_screenshot` | the screen, PNG |
| `guest_exec` | a command as root / SYSTEM; `wait_s` waits for the guest agent |
| `guest_write_file`, `guest_read_file` | up to 8 MiB, inline |
| `guest_copy` | a file between two guests, up to 4 GiB; `self` = the agent's own VM (tunnel only) |
| `debug_*` | the debugger, with `--debugger` only ([below](#debugger)) |

- Windows: put the ISO in `<playground>/iso/` (a copy, not a link; `cp -c` clones on APFS).
- Linux guests: `guest_exec` and the file tools act as real root (a transient `systemd-run` service in `/root`), not in the guest agent's sandbox: network, `/root`, `/home`, the real `/tmp` all work. Same as `vroom guest exec`.
- A command is killed at `timeout_s` (≤3600). Longer jobs: start them in the background in the guest, poll.

## Debugger

`vroom mcp --debugger`: a playground VM under `vroom-lab` ([research/README.md](../research/README.md)) instead of `vroom run`. Off by default: **a VM under the lab runs with an unsandboxed VMM**.

```bash
research/build.sh --release       # target/research/release/vroom-lab (signed); or VROOM_LAB=PATH
vroom mcp --debugger ...          # any mode: stdio, serve, tunnel
```

| Tool | Does |
|---|---|
| `debug_start` | a stopped VM under the lab, paused; `snapshot`: from one of its snapshots |
| `debug_commands` | the lab's commands, short; one command or category in full |
| `debug_run` | a lab command: `vm.*`, `cpu.*`, `memory.*`, `debug.*`, `guest.*`, `kernel.*` (Windows ARM64), also `results.page`, `jobs.*` |
| `debug_events` | stops (breakpoint, step, fault); `after` + `wait_ms` waits for the next |
| `debug_files`, `debug_get_file` | the VM's exports folder; a file of it into a guest (or `self`) |
| `debug_stop` | power off, end the lab |

- The lab runs with `--jail`: a file argument is a name under `<vm>.state/exports`, `vm.restore` takes this VM's snapshots, no fuzzer (`fuzz.*`).
- `guest_exec`, the file tools and `vm_screenshot` work on a VM under the lab while it isn't paused. `vm_snapshot`, `vm_reset`, `vm_stop` (but `poweroff`) answer with the lab command to use.
- The VM file is checked as at `vm_start`; NAT, no LAN and no clipboard stay. The lab counts as a running VM.
- Linux guests: registers, memory, breakpoints by address (`/proc/kallsyms`). Symbols, processes, modules: Windows only.
- Log: `$TMPDIR/vroom/<hash>.lab.log`. Serial console: `vm_info`.

## What the agent gets

| | |
|---|---|
| VMs | only those in the playground, made from vroom's template: NAT, no LAN, sandboxed VMM (not under `--debugger`) |
| your VMs, the app's library | not reachable; the agent's own VM only as `self` in `guest_copy` |
| host files | none: no tool takes a host path; ISOs by name from `iso/` |
| host clipboard | not synced |
| VM settings | name, OS, CPUs, memory, disk, desktop. No shares, USB, port forwards, bridged, host loopback |
| limits | VMs, running VMs, CPUs, memory and disk per VM (flags above) |

- Checked again at every `vm_start`: a VM file with a share, USB device, the camera or microphone (`camera`, `[virtual_camera] mac`, `audio.input`), non-NAT network, host loopback, LAN access, the sandbox off or a disk outside its folder doesn't start. You can still edit a playground VM file by hand; anything outside the policy stops it from starting.
- A playground guest is as isolated as any vroom guest ([SECURITY.md](SECURITY.md#mcp-vroom-mcp)).

## Files

```text
<playground>/.vroom-playground   marks the folder (an existing folder without it must be empty)
<playground>/vms/<name>/         the VM: <name>.toml, disks, <name>.state/
<playground>/run/<name>.log      serial console and notes since the last start
<playground>/run/<name>.account  the guest's user and password (0600)
<playground>/iso/                Windows ISOs you put there
```

## Limits

- Debugger: opt-in, unsandboxed VMM, no fuzzer. Tested on an Ubuntu guest; `kernel.*` on Windows through MCP is not.
- No window on a playground VM while the agent runs it: `vm_screenshot`. Stopped, it opens like any VM (`vroom-gui <playground>/vms/x/x.toml`).
- NAT only: guests don't see each other. Files go through `guest_copy`.
- Disk use: VM count × disk size; a VM pauses when the host has under 2 GiB free. `run/<name>.log` grows with the serial console until the next start.
- Any process of the host user can use the socket (as with the control socket); any process in the agent's VM can use its loopback port. Browsers there are refused (`Origin`, `Host`, content type).

## Test

```bash
cargo test -p vroom-cli mcp
scripts/mcp-agent-smoke.py --key-file KEY --model MODEL "make an Ubuntu VM, run uname -a in it, delete it" -- target/release/vroom mcp --root /tmp/pg
```

`mcp-agent-smoke.py`: a model (OpenRouter) drives the stdio server; exit 0 when it reports `DONE`. Debugger: add `--debugger` after `mcp` and ask for a breakpoint in the task.
