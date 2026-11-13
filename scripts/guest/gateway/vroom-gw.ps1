# vroom-gw: make this Windows guest the gateway of an internal network,
# with Internet Connection Sharing (ICS).
#
#   vroom-gw.ps1 up <WAN> <LAN>                share WAN to LAN: LAN gets
#                                              192.168.137.1/24, DHCP and DNS
#   vroom-gw.ps1 fwd tcp|udp <port> <ip>[:<port>]   WAN:port -> ip:port on LAN
#   vroom-gw.ps1 unfwd tcp|udp <port>
#   vroom-gw.ps1 status
#   vroom-gw.ps1 down
#
# WAN, LAN: adapter names (Get-NetAdapter). WAN: the customer VPN's
# adapter, or the NIC itself. Administrator.
param([Parameter(Position = 0)][string]$Cmd, [Parameter(Position = 1, ValueFromRemainingArguments = $true)][string[]]$Rest)
$ErrorActionPreference = 'Stop'

$ics = New-Object -ComObject HNetCfg.HNetShare

function Conns {
    foreach ($c in $ics.EnumEveryConnection) {
        [pscustomobject]@{ Name = $ics.NetConnectionProps.Invoke($c).Name; Cfg = $ics.INetSharingConfigurationForINetConnection.Invoke($c) }
    }
}

function Find($name) {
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

function Down {
    foreach ($c in Conns) { if ($c.Cfg.SharingEnabled) { $c.Cfg.DisableSharing() } }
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
    "vroom-gw: $lan 192.168.137.1/24 -> $wan; DHCP and DNS on $lan"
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

function Status {
    $on = Conns | Where-Object { $_.Cfg.SharingEnabled }
    if (-not $on) { 'down'; return }
    foreach ($c in $on) { "$(if ($c.Cfg.SharingConnectionType -eq 0) { 'WAN' } else { 'LAN' }) $($c.Name)" }
    foreach ($m in @((Wan).Cfg.EnumPortMappings(0))) {
        $p = $m.Properties
        if ($p.Name -like 'vroom-gw *') { "fwd: $($p.Name.Substring(9)) -> $($p.TargetIPAddress):$($p.InternalPort)" }
    }
}

switch ($Cmd) {
    'up' { Up $Rest[0] $Rest[1] }
    'down' { Down }
    'fwd' { Fwd $Rest[0] $Rest[1] $Rest[2] }
    'unfwd' { Unfwd $Rest[0] $Rest[1] }
    'status' { Status }
    default { Get-Content $PSCommandPath | Select-Object -Skip 2 -First 8 | ForEach-Object { $_ -replace '^# ?', '' }; exit 2 }
}
