# vroom-gw: make this Windows guest the gateway of an internal network,
# with Internet Connection Sharing (ICS).
#
#   vroom-gw.ps1 up <WAN> <LAN>                share WAN to LAN: LAN gets
#                                              192.168.137.1/24, DHCP and DNS
#   vroom-gw.ps1 fwd tcp|udp <port> <ip>[:<port>]   WAN:port -> ip:port on LAN
#   vroom-gw.ps1 unfwd tcp|udp <port>
#   vroom-gw.ps1 to6 <port> <ip6>|[<ip6>]:<port>   192.168.137.1:port -> IPv6
#   vroom-gw.ps1 unto6 <port>                      target (TCP)
#   vroom-gw.ps1 status
#   vroom-gw.ps1 down
#
# WAN, LAN: adapter names (Get-NetAdapter) or MACs. WAN: the customer
# VPN's adapter, or the NIC itself. Administrator. ICS is IPv4 only: LAN gets
# no IPv6; to6 reaches IPv6 targets per TCP port (netsh portproxy).
param([Parameter(Position = 0)][string]$Cmd, [Parameter(Position = 1, ValueFromRemainingArguments = $true)][string[]]$Rest)
$ErrorActionPreference = 'Stop'

$ics = New-Object -ComObject HNetCfg.HNetShare
# ICS's LAN address.
$lan4 = '192.168.137.1'

function Conns {
    foreach ($c in $ics.EnumEveryConnection) {
        [pscustomobject]@{ Name = $ics.NetConnectionProps.Invoke($c).Name; Cfg = $ics.INetSharingConfigurationForINetConnection.Invoke($c) }
    }
}

function Find($name) {
    if ($name -match '^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$') {
        $a = Get-NetAdapter | Where-Object MacAddress -eq ($name -replace ':', '-').ToUpper() | Select-Object -First 1
        if (-not $a) { throw "no adapter with MAC $name" }
        $name = $a.Name
    }
    $c = Conns | Where-Object Name -eq $name
    if (-not $c) { throw "no adapter '$name': $((Conns).Name -join ', ')" }
    $c
}

# The shared (public) side: ICS has one.
function Wan {
    $c = Conns | Where-Object { $_.Cfg.SharingEnabled -and $_.Cfg.SharingConnectionType -eq 0 }
    if (-not $c) { throw 'not up' }
    $c
}

# Listen ports of this script's v4tov6 proxies.
function Proxies {
    foreach ($l in netsh interface portproxy show v4tov6) {
        if ($l -match "^$([regex]::Escape($lan4))\s+(\d+)\s+(\S+)\s+(\d+)") {
            [pscustomobject]@{ Port = $Matches[1]; To = "[$($Matches[2])]:$($Matches[3])" }
        }
    }
}

function Down {
    foreach ($c in Conns) { if ($c.Cfg.SharingEnabled) { $c.Cfg.DisableSharing() } }
    foreach ($p in Proxies) { netsh interface portproxy delete v4tov6 listenaddress=$lan4 listenport=$($p.Port) | Out-Null }
    Get-NetFirewallRule -DisplayName 'vroom-gw *' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
}

function Up($wan, $lan) {
    if (-not $wan -or -not $lan) { throw 'up <WAN> <LAN>' }
    if ($wan -eq $lan) { throw 'WAN and LAN are the same adapter' }
    $w = Find $wan
    $l = Find $lan
    Down
    $w.Cfg.EnableSharing(0)
    $l.Cfg.EnableSharing(1)
    "vroom-gw: $lan $lan4/24 -> $wan; DHCP and DNS on $lan"
}

function Proto($p) {
    switch ($p) { 'tcp' { 6 } 'udp' { 17 } default { throw 'tcp or udp' } }
}

function Fwd($p, $port, $to) {
    if (-not $to) { throw 'fwd tcp|udp <port> <ip>[:<port>]' }
    $ip, $inner = $to -split ':'
    if (-not $inner) { $inner = $port }
    $w = Wan
    $name = "vroom-gw $p $port"
    $m = $w.Cfg.AddPortMapping($name, (Proto $p), [uint16]$port, [uint16]$inner, 0, $ip, 1)
    $m.Enable()
    New-NetFirewallRule -DisplayName $name -Direction Inbound -Protocol $p.ToUpper() -LocalPort $port -Action Allow | Out-Null
    "vroom-gw: $($w.Name) $p/$port -> ${ip}:$inner"
}

function Unfwd($p, $port) {
    if (-not $port) { throw 'unfwd tcp|udp <port>' }
    $w = Wan
    $name = "vroom-gw $p $port"
    foreach ($m in @($w.Cfg.EnumPortMappings(0))) {
        if ($m.Properties.Name -eq $name) { $m.Disable(); $w.Cfg.RemovePortMapping($m) }
    }
    Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
}

function To6($port, $to) {
    if (-not $to) { throw 'to6 <port> <ip6>|[<ip6>]:<port>' }
    if ($to -match '^\[(.+)\]:(\d+)$') { $ip = $Matches[1]; $inner = $Matches[2] } else { $ip = $to.Trim('[', ']'); $inner = $port }
    $null = Wan
    # portproxy runs in the IP Helper service.
    Set-Service iphlpsvc -StartupType Automatic
    Start-Service iphlpsvc
    netsh interface portproxy add v4tov6 listenaddress=$lan4 listenport=$port connectaddress=$ip connectport=$inner | Out-Null
    if ($LASTEXITCODE) { throw "netsh portproxy failed ($LASTEXITCODE)" }
    $name = "vroom-gw to6 $port"
    Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    New-NetFirewallRule -DisplayName $name -Direction Inbound -Protocol TCP -LocalAddress $lan4 -LocalPort $port -Action Allow | Out-Null
    "vroom-gw: ${lan4}:$port -> [$ip]:$inner (TCP)"
}

function Unto6($port) {
    if (-not $port) { throw 'unto6 <port>' }
    netsh interface portproxy delete v4tov6 listenaddress=$lan4 listenport=$port | Out-Null
    Get-NetFirewallRule -DisplayName "vroom-gw to6 $port" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
}

function Status {
    $on = Conns | Where-Object { $_.Cfg.SharingEnabled }
    if (-not $on) { 'down'; return }
    foreach ($c in $on) { "$(if ($c.Cfg.SharingConnectionType -eq 0) { 'WAN' } else { 'LAN' }) $($c.Name)" }
    foreach ($m in @((Wan).Cfg.EnumPortMappings(0))) {
        $p = $m.Properties
        if ($p.Name -like 'vroom-gw *') { "fwd: $($p.Name.Substring(9)) -> $($p.TargetIPAddress):$($p.InternalPort)" }
    }
    foreach ($p in Proxies) { "to6: tcp $($p.Port) -> $($p.To)" }
    # ICS keeps no lease list: the LAN guests the gateway has talked to.
    foreach ($c in $on | Where-Object { $_.Cfg.SharingConnectionType -eq 1 }) {
        Get-NetNeighbor -InterfaceAlias $c.Name -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { ($_.State -in @('Reachable', 'Stale', 'Delay', 'Probe')) -and ($_.IPAddress -ne $lan4) } |
            ForEach-Object { "lease: $($_.IPAddress) $(($_.LinkLayerAddress -replace '-', ':').ToLower())" }
    }
}

switch ($Cmd) {
    'up' { Up $Rest[0] $Rest[1] }
    'down' { Down }
    'fwd' { Fwd $Rest[0] $Rest[1] $Rest[2] }
    'unfwd' { Unfwd $Rest[0] $Rest[1] }
    'to6' { To6 $Rest[0] $Rest[1] }
    'unto6' { Unto6 $Rest[0] }
    'status' { Status; Get-NetAdapter | ForEach-Object { "iface: $($_.Name) $(if ($_.MacAddress) { ($_.MacAddress -replace '-', ':').ToLower() } else { '-' })" } }
    default { Get-Content $PSCommandPath | Select-Object -Skip 2 -First 10 | ForEach-Object { $_ -replace '^# ?', '' }; exit 2 }
}
