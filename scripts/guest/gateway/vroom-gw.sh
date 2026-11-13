#!/bin/sh
# vroom-gw: make this Linux guest the gateway of an internal network.
#
#   vroom-gw up WAN LAN [ADDR/LEN]   route LAN out WAN (NAT); DHCP + DNS on LAN
#   vroom-gw fwd tcp|udp PORT IP[:PORT]   WAN:PORT -> IP:PORT on LAN
#   vroom-gw unfwd tcp|udp PORT
#   vroom-gw status
#   vroom-gw down
#
# WAN: the way out (bridged NIC, NAT NIC, a VPN's tun0/ppp0). LAN: the
# internal NIC. ADDR/LEN: this gateway on LAN, default 10.77.0.1/24.
# LAN traffic goes out WAN only: with WAN down (VPN dropped) it goes
# nowhere. DHCP and DNS need dnsmasq (apt install dnsmasq-base); without
# it give the other VMs static addresses, gateway ADDR.
# Root. iptables (legacy or nft backend).
set -eu

state=/run/vroom-gw.env
leases=/run/vroom-gw.leases
pid=/run/vroom-gw-dnsmasq.pid

die() { echo "vroom-gw: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root"
command -v iptables >/dev/null || die "needs iptables"

ipt() { iptables -w "$@"; }

# 10.77.0.1/24 -> network 10.77.0.0, DHCP .100-.199 of a /24 (or the
# next 100 addresses up from ADDR on anything else).
range() {
  addr=${1%/*}
  IFS=. read -r a b c d <<EOF
$addr
EOF
  echo "$a.$b.$c.$((d < 100 ? 100 : d + 1)),$a.$b.$c.$((d < 100 ? 199 : 254))"
}

# dnsmasq in a unit of its own where systemd runs: a caller's cgroup
# (ssh session, systemd-run) ending doesn't take it along.
systemd() { [ -d /run/systemd/system ] && command -v systemd-run >/dev/null; }

down() {
  systemd && systemctl stop vroom-gw-dnsmasq 2>/dev/null || true
  [ -f "$pid" ] && kill "$(cat "$pid")" 2>/dev/null || true
  rm -f "$pid" "$leases"
  ipt -D FORWARD -j VROOM-GW 2>/dev/null || true
  ipt -t nat -D POSTROUTING -j VROOM-GW-OUT 2>/dev/null || true
  ipt -t nat -D PREROUTING -j VROOM-GW-IN 2>/dev/null || true
  for c in "filter VROOM-GW" "nat VROOM-GW-OUT" "nat VROOM-GW-IN"; do
    set -- $c
    ipt -t "$1" -F "$2" 2>/dev/null || true
    ipt -t "$1" -X "$2" 2>/dev/null || true
  done
  if [ -f "$state" ]; then
    . "$state"
    ip addr del "$ADDR" dev "$LAN" 2>/dev/null || true
    ip6tables -w -D FORWARD -i "$LAN" -j DROP 2>/dev/null || true
    sysctl -qw net.ipv4.ip_forward="${FORWARD:-0}"
    rm -f "$state"
  fi
}

up() {
  [ $# -ge 2 ] || die "up WAN LAN [ADDR/LEN]"
  WAN=$1 LAN=$2 ADDR=${3:-10.77.0.1/24}
  [ -e "/sys/class/net/$LAN" ] || die "no interface $LAN"
  case $WAN in *+) ;; *) [ -e "/sys/class/net/$WAN" ] || echo "vroom-gw: $WAN isn't there yet: LAN goes nowhere until it is" >&2 ;; esac
  [ "$WAN" != "$LAN" ] || die "WAN and LAN are the same interface"
  down
  # NetworkManager would take LAN back.
  command -v nmcli >/dev/null && nmcli dev set "$LAN" managed no 2>/dev/null || true
  ip link set "$LAN" up
  ip addr add "$ADDR" dev "$LAN"
  FORWARD=$(sysctl -n net.ipv4.ip_forward)
  sysctl -qw net.ipv4.ip_forward=1
  # IPv6 from LAN goes nowhere (no v6 route out is set up here).
  ip6tables -w -C FORWARD -i "$LAN" -j DROP 2>/dev/null || ip6tables -w -I FORWARD -i "$LAN" -j DROP 2>/dev/null || true

  ipt -N VROOM-GW
  ipt -A VROOM-GW -i "$LAN" -o "$WAN" -j ACCEPT
  ipt -A VROOM-GW -i "$WAN" -o "$LAN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  ipt -A VROOM-GW -i "$WAN" -o "$LAN" -m conntrack --ctstate DNAT -j ACCEPT
  ipt -A VROOM-GW -i "$LAN" -j DROP
  ipt -A VROOM-GW -o "$LAN" -j DROP
  ipt -I FORWARD 1 -j VROOM-GW
  ipt -t nat -N VROOM-GW-OUT
  ipt -t nat -A VROOM-GW-OUT -o "$WAN" -s "$ADDR" -j MASQUERADE
  ipt -t nat -I POSTROUTING 1 -j VROOM-GW-OUT
  ipt -t nat -N VROOM-GW-IN
  ipt -t nat -I PREROUTING 1 -j VROOM-GW-IN
  printf 'WAN=%s\nLAN=%s\nADDR=%s\nFORWARD=%s\n' "$WAN" "$LAN" "$ADDR" "$FORWARD" >"$state"

  if command -v dnsmasq >/dev/null; then
    gw=${ADDR%/*}
    set -- --conf-file=/dev/null --interface="$LAN" --bind-interfaces --except-interface=lo \
      --listen-address="$gw" --dhcp-range="$(range "$ADDR"),12h" \
      --dhcp-option=3,"$gw" --dhcp-option=6,"$gw" --dhcp-authoritative \
      --dhcp-leasefile="$leases"
    if systemd; then
      systemd-run --quiet --collect --unit=vroom-gw-dnsmasq "$(command -v dnsmasq)" -k "$@"
    else
      dnsmasq "$@" --pid-file="$pid"
    fi
    echo "vroom-gw: $LAN $ADDR -> $WAN; DHCP $(range "$ADDR"), DNS $gw"
  else
    echo "vroom-gw: $LAN $ADDR -> $WAN; no dnsmasq: static addresses on LAN, gateway and DNS ${ADDR%/*}"
  fi
}

fwd() {
  [ $# -eq 3 ] || die "fwd tcp|udp PORT IP[:PORT]"
  [ -f "$state" ] || die "not up"
  . "$state"
  case $1 in tcp|udp) ;; *) die "tcp or udp" ;; esac
  to=$3
  case $to in *:*) ;; *) to=$to:$2 ;; esac
  ipt -t nat -A VROOM-GW-IN -i "$WAN" -p "$1" --dport "$2" -j DNAT --to-destination "$to"
  echo "vroom-gw: $WAN $1/$2 -> $to"
}

unfwd() {
  [ $# -eq 2 ] || die "unfwd tcp|udp PORT"
  [ -f "$state" ] || die "not up"
  . "$state"
  ipt -t nat -S VROOM-GW-IN | grep -- "-p $1 .*--dport $2 " | sed 's/^-A /-D /' | while read -r rule; do
    eval "iptables -w -t nat $rule"
  done
}

status() {
  [ -f "$state" ] || { echo "down"; return; }
  . "$state"
  echo "LAN $LAN $ADDR -> WAN $WAN"
  ipt -t nat -S VROOM-GW-IN | grep DNAT | sed 's/^-A VROOM-GW-IN /fwd: /' || true
  [ -f "$leases" ] && awk '{print "lease: " $3 " " $2 " " $4}' "$leases" || true
}

cmd=${1:-}
[ $# -gt 0 ] && shift
case $cmd in
  up) up "$@" ;;
  down) down ;;
  fwd) fwd "$@" ;;
  unfwd) unfwd "$@" ;;
  status) status ;;
  *) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
