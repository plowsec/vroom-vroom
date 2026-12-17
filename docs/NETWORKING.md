# Networking

## NAT

Unprivileged IPv4 NAT, one instance per adapter:

| Adapter | Network | Guest | Gateway | DNS |
|---|---|---|---|---|
| 1st | `10.0.2.0/24` | `.15` | `.2` | `.3` |
| 2nd | `10.0.3.0/24` | `.15` | `.2` | `.3` |
| nth | `10.0.(n+1).0/24` | | | |

- DHCP: address, route, DNS, 1500-byte MTU.
- Other addresses: `nat_guest`, `nat_gateway`, `nat_dns`, `nat_gateway_mac` in [`[identity]`](CONFIG.md#identity).
- smoltcp faces the guest; plain host sockets go out. A proxy, not a router: host routing and VPNs pick the path.

Supported:

- TCP (half-close, backpressure), TCP port forwards.
- UDP (DNS, QUIC); DNS over TCP through the same relay.
- ICMP echo via unprivileged datagram ping sockets (no raw sockets). Linux hosts: needs `net.ipv4.ping_group_range`; vroom doesn't change it.
- IPv4 fragment reassembly (out of order, overlaps rejected, capped); fragmentation of large replies.
- ICMP time-exceeded for expired TTLs; destination errors for refused echoes.

Policy:

- Blocked: loopback, link-local, multicast, the virtual subnets, the host's own addresses (LAN, VPN, bridge; checked per new flow, TCP/UDP/ping).
- `allow_host_loopback`: gateway = alias for host loopback (TCP/UDP); host's own addresses open too.
- `host_ports`: gateway alias only.
- `block_private`: also LAN and CGNAT.
- DNS alias forwards to the host's first IPv4 nameserver in `/etc/resolv.conf`.

`mirror`: guest IPv4 frames to that network come straight back, MACs and addresses swapped (checksums unchanged), fragments one by one. A guest client reaches the guest's own services as a remote peer, through the NIC's receive path.

## Intercepting proxy (Burp, mitmproxy)

One setting per NAT adapter. The NAT sends the guest's TCP on chosen ports to an HTTP proxy as `CONNECT name:port`. The guest needs no proxy setting and can't bypass it. Pentest workflow: [PENTEST.md](PENTEST.md#mobile-apps-through-burp).

```bash
vroom proxy VM set http://127.0.0.1:8080              # live + VM file; every NAT adapter
vroom proxy VM set http://127.0.0.1:8080 --ports all --nic 3 --quic allow --once
vroom proxy VM off                                    # file keeps the URL, enabled = false
vroom proxy VM status                                 # setting, counters, top failures
vroom proxy VM log [-f] [--failed] [--json] [-n 50]   # one line per connection
vroom proxy VM doctor [--json] [--site example.com]   # checks the proxy from the host + what the VM saw
```

| Step | What happens |
|---|---|
| Guest SYN to a proxied port | NAT connects to the proxy instead; proxy down: guest gets RST, logged `proxy_unreachable` |
| Guest's first bytes | held (≤20 KiB, ≤1 s): TLS ClientHello → SNI; HTTP request → `Host` |
| Name | SNI, else Host, else the name the guest's last DNS answer gave that address (our relay), else the IP |
| `CONNECT name:port` | 2xx: held bytes go on, then a plain tunnel. Other status: guest gets RST, logged with the status line |
| Port 80 | CONNECT too, plain HTTP inside: mitmproxy and Burp show it as HTTP flows |
| Guest half-close | held until the proxy is quiet 3 s (proxies drop a request whose client half-closed) |
| UDP to a proxied port (QUIC) | `quic = "block"` (default): ICMP admin-prohibited, client falls back to TCP. DNS (53) never |
| Other ports, gateway, DNS alias | as before (direct; `allow_host_loopback`, `host_ports` rules) |

- Live: set/off/ports/QUIC change new connections; open ones stay.
- Sandbox: the VMM connects to the proxy. Proxy on host loopback (or one of the host's addresses): its port must be in the VM file at start (`proxy`, on or off). Another port while it runs: `set` saves it for the next start and says the ports allowed now; no restart if the proxy listens on one of those. A LAN proxy: any time, if the VM started with a NAT adapter. Android VMs from `vroom new` start with 127.0.0.1:8080 allowed (off).
- Name lookups: the VMM can't resolve after start; `vroom proxy` resolves and sends the IP.
- Control: one JSON line on the VM's control socket (`vroom_net::proxy::Request` / `Reply`); the window: `ToVmm::Proxy` / `ToViewer::Proxy` (same JSON).

### Outcomes (`log`, `status`, `doctor`)

| Outcome | Means |
|---|---|
| `intercepted` | TLS finished and app data flowed (or an HTTP answer came back) |
| `cert_rejected` | TLS 1.2: client alert 42/43/44/45/46/48 (code shown). TLS 1.3: client closed or sent one short encrypted record right after the proxy's certificate (inferred) |
| `proxy_unreachable` | refused, timed out, no route, sandbox, no answer to CONNECT in 15 s |
| `proxy_refused` | CONNECT answered 407, 403, other (status line kept), or not HTTP |
| `upstream_failed` | 502/503/504; proxy hung up or sent a TLS alert after CONNECT |
| `tls_failed` | other client alert (40 handshake_failure...) |
| `not_tls` | not TLS on 443, tunneled as is |
| `tunneled`, `no_data` | other protocol passed through; closed with nothing exchanged |

Counters: `quic_blocked`, `direct` (TCP to ports not proxied, by port: "the app talks on 8443"), `dns_failures` (error rcodes, unsendable queries, last 16 names). Ring: 512 records per adapter; names 4096 addresses.

## Changing adapters while the VM runs

Bar's network button or settings page; both write the VM file.

| Change | Effect |
|---|---|
| cable out (`connected = false`) | link down (`NO-CARRIER`, "Network cable unplugged"), no frames; back in: guest re-DHCPs |
| another network | same device and MAC, new backend; link bounces 2 s, re-DHCP, old connections end |
| new adapter | PCI VMs (UEFI, or `virtio_transport = "pci"`): one of 4 PCIe hot plug slots, guest has it in seconds. virtio-mmio: next start |
| remove hot-plugged adapter | attention button, guest lets go (≤15 s, then forced) |
| remove start-time adapter | unplugged now, gone next start |
| new MAC, new port forwards | next start |

- vmnet passes only the MAC it picked: the VMM rewrites MACs both ways (Ethernet, ARP, DHCP, IPv6 ND). Guest keeps the VM file's MAC, at start too.
- DHCP replies: a MAC client ID (option 61) is set to the guest's. Mac Wi-Fi NATs MACs, the router answers with the Wi-Fi's; NetworkManager drops such offers (bridged got IPv6 only).
- NAT live: only if the VM started with a NAT adapter (sandbox allows outbound sockets only then).
- `lock_network = true`: none of this while it runs (menu greyed, control socket refuses).
- Port forwards need listening sockets the sandbox can't open: an adapter keeps its start-time NAT and forwards while on another network, gets them back on return.
- Next start: all adapters plain root-bus devices again.
- Resume: saved adapters in their slots, set up as the file says now. Adapters added while suspended: next start.
- Sandboxed VMM can't reach vroom-netd: the app gets the port from netd, hands the socket over the viewer connection ([SECURITY.md](SECURITY.md#network-changes-while-the-vm-runs)).

## Bridged, host-only, internal

Via `vroom-netd` (root): vmnet on macOS, tap + bridge on Linux. App sets it up; by hand: [GUIDE.md](GUIDE.md#the-root-helper-vroom-netd).

- Bridged tested on Mac Wi-Fi (`en0`): LAN address (networkd and NetworkManager guests), internet, Mac ↔ guest.
- netd: locally administered unicast MACs (`x2:`, `x6:`, `xA:`, `xE:`; default `02:...` is one); other source MACs refused, unless the interface is in `bridge_any_mac` (below); 64 connections, 32 ports per user.

### MAC cloning (`bridge_any_mac`)

A bridged adapter normally may send only as a locally administered MAC: netd drops other source MACs so a VM can't take a real device's address. An interface listed in `netd.toml`'s `bridge_any_mac` (same glob form, and also in `bridge_interfaces`) lifts that: a VM there sends as whatever unicast MAC its `[[net]] mac` says, a customer device's included (NAC / MAC-bypass on an authorized engagement).

```toml
# /etc/vroom/netd.toml
bridge_interfaces = ["en*"]
bridge_any_mac = ["en7"]       # the USB NIC you plug into the customer network
```
```toml
# the VM
[[net]]
mode = "bridged"
interface = "en7"
mac = "34:99:71:d5:73:ee"       # the MAC to send as
```

- The MAC is the guest's own, on the wire: macOS tells vmnet to use it (no allocation, no translation); Linux passes it through the tap. `vroom net` and the LAN see it.
- The guest still sends as exactly that one MAC (netd's per-port check is unchanged): a VM clones one address, it doesn't get free rein.
- Set at start. A live switch to a bridged adapter still forces a locally administered MAC; put the clone in the VM file and start it.
- App: bridged adapter → Any MAC on <iface> (admin password) edits `netd.toml`. netd re-reads both lists per request: no restart.
- macOS: untested against a real NAC switch (needs a customer cable); vmnet accepts and uses the MAC. See [PENTEST.md](PENTEST.md).
- Host-only: private network of host and VMs, no way out.
- Internal: VMs only. Not the host, no DHCP, no way out but through a VM on it.
- `vroom net`: every port, its address: DHCP lease (host-only), else the last IPv4 the guest's ARP requests gave (bridged, internal; replies ignored, so an ARP spoofer's claims don't show).

## Host-only

```toml
[[net]]
mode = "host-only"     # network = "lab", the default
```

| Network | Host | Guests (DHCP) |
|---|---|---|
| `lab` (default) | `192.168.77.1` | `.2` to `.254`, the same one per VM adapter |

```bash
vroom net                         # each running VM's address
ssh user@192.168.77.2
```

- macOS: vmnet host mode. vmnet makes a `bridgeN` with the host's address, serves DHCP (`bootpd`, leases in `/var/db/dhcpd_leases`). Host doesn't route or NAT for it.
- Linux: `bwh-<name>` bridge with the host's address; netd answers guest DHCP itself (no router, no DNS), keeps it off the bridge. Host firewall still decides what reaches the host.
- Lease follows the adapter's MAC (macOS: vmnet's MAC, fixed per VM name and adapter number). Linux: address from a hash of the MAC, stable across netd restarts; full pool reuses the address of a MAC silent for 1 h.
- VMs on one network reach each other; other networks = other subnets, other bridges.
- More networks: `/etc/vroom/netd.toml`; private ranges, /16 to /29, no overlaps; host = the address given, DHCP the rest above it:

  ```toml
  [[host_only]]
  name = "lab"
  gateway = "192.168.77.1/24"
  [[host_only]]
  name = "isolated"
  gateway = "10.77.0.1/24"
  ```

  No `[[host_only]]`: `lab` as above. Restart: `sudo launchctl kickstart -k system/org.vroom.netd` (Linux: `sudo systemctl restart vroom-netd`).
- Windows: unidentified public network, firewall drops ping and most inbound. `Set-NetConnectionProfile -NetworkCategory Private`, or allow the rule (OpenSSH Server adds its own for 22).
- macOS firewall with "Automatically allow built-in software" off: unblock `/usr/libexec/bootpd`, or no DHCP.
- Old netd (`vroom net` says so): no DHCP on host-only (macOS: isolated vmnet network, host not on it). Set it up again (app asks at VM start; Linux: reinstall).

## Internal

```toml
[[net]]
mode = "internal"
network = "acme"       # default "internal"
```

- Any name, no `netd.toml` entry. Made at the first port, gone with the last.
- Per user: another user's `acme` is another network.
- A switch inside netd, macOS and Linux alike: no host interface, so no host address (IPv4 or IPv6) to reach. (vmnet's isolated networks and a Linux bridge both give the host one.)
- No DHCP, no DNS: a VM on it serves those ([PENTEST.md](PENTEST.md)).
- Frames go to the port with that MAC; broadcast and multicast to all; unknown unicast dropped. One MAC per port: a VM can route between networks, not bridge them.
- 512 frames queued per port; a guest further behind loses frames.
- Gateway VM: one adapter on it, one out (bridged, NAT). `[gateway]` in its file: the app sets it up ([CONFIG.md](CONFIG.md#gateway-this-vm-routes-an-internal-network-out)). Scripts: `scripts/guest/gateway/vroom-gw.sh` (Linux, IPv4 + IPv6), `vroom-gw.ps1` (Windows ICS, IPv4; IPv6 per TCP port).
- IPv6 passes like any frame (RA, ND, DHCPv6 multicast to all ports).

## Limits

- NAT: IPv4 only. No IPv6, RA, DHCPv6, NAT64. Bridged, host-only and internal carry IPv6 (the LAN's, or a gateway VM's).
- Proxy: TCP only (QUIC blocked or around it). Names from DNS over TCP, DoH, DoT: not seen (SNI and Host still are). No proxy logins. TLS 1.3 rejections are inferred. Burp: CONNECT + plain HTTP on 80 untested here (mitmproxy tested).
- Port forwards: TCP only.
- ICMP: echo relay only. No remote ICMP errors, traceroute, guest path MTU discovery.
- DNS doesn't follow macOS scoped/split resolvers or host network changes.
- Fragments: 64 datagrams, 128 pieces each, 30 s. Echo probes: 64, 10 s.
- TCP connects time out at 15 s; UDP mappings idle out at 60 s.
- NAT connections don't survive a snapshot restore.
- virtio-net: one queue pair, no checksum/segmentation offloads.

## Tests

```sh
cargo test -p vroom-net                           # packets and localhost sockets
cargo test -p vroom-net -- --ignored --nocapture  # needs internet: sandboxed echo to 1.1.1.1
```

Guest smoke test (NAT): DHCP, DNS, HTTP, `ping -c 3 1.1.1.1`, `ping -c 2 -s 4001 1.1.1.1` (fragmented).
