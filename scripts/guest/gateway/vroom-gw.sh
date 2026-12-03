#!/bin/sh
# vroom-gw: make this Linux guest the gateway of an internal network.
#
#   vroom-gw up WAN LAN [ADDR/LEN] [ADDR6/64|off]   route LAN out WAN (NAT,
#                                     NAT66); DHCP, RA, DHCPv6, DNS on LAN
#   vroom-gw fwd tcp|udp PORT IP[:PORT]|IP6|[IP6]:PORT   WAN:PORT -> LAN
#   vroom-gw unfwd tcp|udp PORT       both families
#   vroom-gw status                   and this guest's interfaces (iface: NAME MAC [KEY=VALUE]...)
#   vroom-gw down
#
# WAN: the way out (bridged NIC, NAT NIC, a VPN's tun0/ppp0). LAN: the
# internal NIC. Either can be given as its MAC. ADDR/LEN: this gateway on LAN, default 10.77.0.1/24.
# ADDR6: its IPv6 address, default fd77::1/64; LAN's IPv6 leaves NATed to
# WAN's address (WAN needs one: customer RA/DHCPv6, the VPN's). off: none.
# LAN traffic goes out WAN only: with WAN down (VPN dropped) it goes
# nowhere. It has a routing table of its own (WAN's routes, copied at up
# and at every status): another NIC's better default route (a NAT
# adapter to reach the gateway from the host) doesn't take it. DHCP, RA and DNS need dnsmasq (apt install dnsmasq-base);
# without it give the other VMs static addresses, gateway ADDR / ADDR6.
# Root. iptables + ip6tables (legacy or nft backend).
set -eu

state=/run/vroom-gw.env
leases=/run/vroom-gw.leases
pid=/run/vroom-gw-dnsmasq.pid
c6=/proc/sys/net/ipv6/conf

die() { echo "vroom-gw: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root"
command -v iptables >/dev/null || die "needs iptables"
command -v ip6tables >/dev/null || die "needs ip6tables"

ipt() { iptables -w "$@"; }
ip6t() { ip6tables -w "$@"; }
# Kernel without IPv6 (ipv6.disable=1): no ip6tables either.
fams() { if [ -d "$c6" ]; then echo "ipt ip6t"; else echo ipt; fi; }

# 10.77.0.1/24 -> network 10.77.0.0, DHCP .100-.199 of a /24 (or the
# next 100 addresses up from ADDR on anything else).
range() {
  addr=${1%/*}
  IFS=. read -r a b c d <<EOF
$addr
EOF
  echo "$a.$b.$c.$((d < 100 ? 100 : d + 1)),$a.$b.$c.$((d < 100 ? 199 : 254))"
}

# A MAC (the VM file's) stands for the interface that has it.
ifname() {
  case $1 in
    [0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:*:*:*:*)
      m=$(echo "$1" | tr A-F a-f)
      for d in /sys/class/net/*; do
        [ "$(cat "$d/address" 2>/dev/null)" = "$m" ] && { echo "${d##*/}"; return; }
      done
      die "no interface with MAC $1" ;;
    *) echo "$1" ;;
  esac
}

# fd77::1/64 -> fd77::100,fd77::1ff
range6() { p=${1%/*}; p=${p%::*}; echo "$p::100,$p::1ff"; }

# dnsmasq in a unit of its own where systemd runs: a caller's cgroup
# (ssh session, systemd-run) ending doesn't take it along.
systemd() { [ -d /run/systemd/system ] && command -v systemd-run >/dev/null; }

# LAN's own routing table: WAN's routes in main, copied (`ip route show
# dev` leaves out "dev"; "expires 1790sec" can't be added back as is).
table=7277
routes() {
  fam=$1
  ip "$fam" route flush table "$table" 2>/dev/null || true
  ip "$fam" route show table main dev "$WAN" 2>/dev/null | sed 's/ linkdown//; s/ dead//; s/ expires [^ ]*//' | while read -r r; do
    ip "$fam" route replace table "$table" $r dev "$WAN" 2>/dev/null || true
  done
  # A tunnel (tun0, ppp0) without a default route of its own still is the way out.
  if [ -z "$(ip "$fam" route show table "$table" default 2>/dev/null)" ] && [ -e "/sys/class/net/$WAN" ] &&
    [ "$(cat "/sys/class/net/$WAN/type" 2>/dev/null)" != 1 ]; then
    ip "$fam" route replace table "$table" default dev "$WAN" 2>/dev/null || true
  fi
}
route_lan() {
  ip -4 rule del iif "$LAN" lookup "$table" 2>/dev/null || true
  ip -4 rule add iif "$LAN" lookup "$table" pref "$table"
  routes -4
  [ "$ADDR6" = off ] && return
  ip -6 rule del iif "$LAN" lookup "$table" 2>/dev/null || true
  ip -6 rule add iif "$LAN" lookup "$table" pref "$table"
  routes -6
}
unroute_lan() {
  for f in -4 -6; do
    while ip "$f" rule del lookup "$table" 2>/dev/null; do :; done
    ip "$f" route flush table "$table" 2>/dev/null || true
  done
}

down() {
  systemd && systemctl stop vroom-gw-dnsmasq 2>/dev/null || true
  [ -f "$pid" ] && kill "$(cat "$pid")" 2>/dev/null || true
  rm -f "$pid" "$leases"
  unroute_lan
  for t in $(fams); do
    $t -D FORWARD -j VROOM-GW 2>/dev/null || true
    $t -t nat -D POSTROUTING -j VROOM-GW-OUT 2>/dev/null || true
    $t -t nat -D PREROUTING -j VROOM-GW-IN 2>/dev/null || true
    for c in "filter VROOM-GW" "nat VROOM-GW-OUT" "nat VROOM-GW-IN"; do
      set -- $c
      $t -t "$1" -F "$2" 2>/dev/null || true
      $t -t "$1" -X "$2" 2>/dev/null || true
    done
  done
  # In a subshell: the old WAN, LAN, ADDR... mustn't replace those of an
  # `up` that calls this first (a changed way out stayed the old one).
  if [ -f "$state" ]; then
    (
      . "$state"
      ip addr del "$ADDR" dev "$LAN" 2>/dev/null || true
      sysctl -qw net.ipv4.ip_forward="${FORWARD:-0}"
      if [ "${ADDR6:-off}" != off ]; then
        ip -6 addr del "$ADDR6" dev "$LAN" 2>/dev/null || true
        echo "$FORWARD6" >"$c6/all/forwarding"
        [ -z "${ACCEPT_RA:-}" ] || [ ! -f "$c6/$WAN/accept_ra" ] || echo "$ACCEPT_RA" >"$c6/$WAN/accept_ra"
      fi
    )
    rm -f "$state"
  fi
}

up() {
  [ $# -ge 2 ] || die "up WAN LAN [ADDR/LEN] [ADDR6/64|off]"
  WAN=$(ifname "$1") LAN=$(ifname "$2") ADDR=${3:-10.77.0.1/24} ADDR6=${4:-fd77::1/64}
  [ -e "/sys/class/net/$LAN" ] || die "no interface $LAN"
  case $WAN in *+) ;; *) [ -e "/sys/class/net/$WAN" ] || echo "vroom-gw: $WAN isn't there yet: LAN goes nowhere until it is" >&2 ;; esac
  [ "$WAN" != "$LAN" ] || die "WAN and LAN are the same interface"
  if [ "$ADDR6" != off ]; then
    case $ADDR6 in *::*/64) ;; *) die "ADDR6: PREFIX::HOST/64 (fd77::1/64) or off" ;; esac
    if [ ! -d "$c6" ]; then
      echo "vroom-gw: IPv6 disabled in this kernel: IPv6 off" >&2; ADDR6=off
    elif ! ip6t -t nat -S >/dev/null 2>&1; then
      echo "vroom-gw: no IPv6 NAT in this kernel (ip6table_nat): IPv6 from LAN dropped" >&2; ADDR6=off
    fi
  fi
  down
  # NetworkManager would take LAN back.
  command -v nmcli >/dev/null && nmcli dev set "$LAN" managed no 2>/dev/null || true
  ip link set "$LAN" up
  ip addr add "$ADDR" dev "$LAN"
  FORWARD=$(sysctl -n net.ipv4.ip_forward)
  sysctl -qw net.ipv4.ip_forward=1
  FORWARD6= ACCEPT_RA=
  if [ "$ADDR6" != off ]; then
    echo 0 >"$c6/$LAN/disable_ipv6"
    # nodad: dnsmasq binds it right away.
    ip -6 addr add "$ADDR6" dev "$LAN" nodad
    # With forwarding on, the kernel drops RA-learned default routes and
    # ignores RAs unless accept_ra is 2: WAN keeps its address and route.
    # (accept_ra 0: networkd / NetworkManager take RAs themselves.)
    if [ -f "$c6/$WAN/accept_ra" ] && [ "$(cat "$c6/$WAN/accept_ra")" = 1 ]; then
      ACCEPT_RA=1
      echo 2 >"$c6/$WAN/accept_ra"
    fi
    FORWARD6=$(cat "$c6/all/forwarding")
    echo 1 >"$c6/all/forwarding"
  fi
  printf 'WAN=%s\nLAN=%s\nADDR=%s\nFORWARD=%s\nADDR6=%s\nFORWARD6=%s\nACCEPT_RA=%s\n' \
    "$WAN" "$LAN" "$ADDR" "$FORWARD" "$ADDR6" "$FORWARD6" "$ACCEPT_RA" >"$state"

  # Same rules both families; ADDR6 off: IPv6 from LAN dropped.
  for t in $(fams); do
    $t -N VROOM-GW
    if [ "$t" = ipt ] || [ "$ADDR6" != off ]; then
      $t -A VROOM-GW -i "$LAN" -o "$WAN" -j ACCEPT
      $t -A VROOM-GW -i "$WAN" -o "$LAN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
      $t -A VROOM-GW -i "$WAN" -o "$LAN" -m conntrack --ctstate DNAT -j ACCEPT
    fi
    $t -A VROOM-GW -i "$LAN" -j DROP
    $t -A VROOM-GW -o "$LAN" -j DROP
    $t -I FORWARD 1 -j VROOM-GW
  done
  nat ipt "$ADDR"
  route_lan
  [ "$ADDR6" = off ] || nat ip6t "$ADDR6"

  gw=${ADDR%/*} gw6=${ADDR6%/*}
  v6=
  [ "$ADDR6" = off ] || v6="; IPv6 $ADDR6 NAT66"
  if command -v dnsmasq >/dev/null; then
    set -- --conf-file=/dev/null --interface="$LAN" --bind-interfaces --except-interface=lo \
      --listen-address="$gw" --dhcp-range="$(range "$ADDR"),12h" \
      --dhcp-option=3,"$gw" --dhcp-option=6,"$gw" --dhcp-authoritative \
      --dhcp-leasefile="$leases"
    # RA: default route, SLAAC and DHCPv6 (fixed addresses for fwd), DNS.
    if [ "$ADDR6" != off ]; then
      set -- "$@" --listen-address="$gw6" --enable-ra --ra-param="$LAN,0,1800" \
        --dhcp-range="$(range6 "$ADDR6"),slaac,64,12h" --dhcp-option=option6:dns-server,"[$gw6]"
      v6="$v6, DHCPv6 $(range6 "$ADDR6"), DNS $gw6"
    fi
    if systemd; then
      systemd-run --quiet --collect --unit=vroom-gw-dnsmasq "$(command -v dnsmasq)" -k "$@"
    else
      dnsmasq "$@" --pid-file="$pid"
    fi
    echo "vroom-gw: $LAN $ADDR -> $WAN; DHCP $(range "$ADDR"), DNS $gw$v6"
  else
    echo "vroom-gw: $LAN $ADDR -> $WAN$v6; no dnsmasq: static addresses on LAN, gateway and DNS $gw${v6:+ / $gw6}"
  fi
}

# nat ipt|ip6t ADDR/LEN: masquerade LAN out WAN; VROOM-GW-IN for fwd.
nat() {
  $1 -t nat -N VROOM-GW-OUT
  $1 -t nat -A VROOM-GW-OUT -o "$WAN" -s "$2" -j MASQUERADE
  $1 -t nat -I POSTROUTING 1 -j VROOM-GW-OUT
  $1 -t nat -N VROOM-GW-IN
  $1 -t nat -I PREROUTING 1 -j VROOM-GW-IN
}

fwd() {
  [ $# -eq 3 ] || die "fwd tcp|udp PORT IP[:PORT]|IP6|[IP6]:PORT"
  [ -f "$state" ] || die "not up"
  . "$state"
  case $1 in tcp|udp) ;; *) die "tcp or udp" ;; esac
  case $3 in
    \[*\]:*) t=ip6t to=$3 ;;
    \[*\]) t=ip6t to=$3:$2 ;;
    *:*:*) t=ip6t to=[$3]:$2 ;;
    *:*) t=ipt to=$3 ;;
    *) t=ipt to=$3:$2 ;;
  esac
  [ "$t" = ipt ] || [ "$ADDR6" != off ] || die "IPv6 is off"
  $t -t nat -A VROOM-GW-IN -i "$WAN" -p "$1" --dport "$2" -j DNAT --to-destination "$to"
  echo "vroom-gw: $WAN $1/$2 -> $to"
}

unfwd() {
  [ $# -eq 2 ] || die "unfwd tcp|udp PORT"
  [ -f "$state" ] || die "not up"
  for t in $(fams); do
    $t -t nat -S VROOM-GW-IN 2>/dev/null | grep -- "-p $1 .*--dport $2 " | sed 's/^-A //' | while read -r rule; do
      eval "$t -t nat -D $rule"
    done
  done
}

status() {
  [ -f "$state" ] || { echo "down"; return; }
  . "$state"
  # WAN's routes change (DHCP, another Wi-Fi, a VPN reconnect): follow.
  route_lan
  if [ "$ADDR6" = off ]; then echo "LAN $LAN $ADDR -> WAN $WAN; IPv6 off"; else echo "LAN $LAN $ADDR $ADDR6 -> WAN $WAN"; fi
  for t in $(fams); do
    $t -t nat -S VROOM-GW-IN 2>/dev/null | grep DNAT | sed 's/^-A VROOM-GW-IN /fwd: /' || true
  done
  # v4: expiry mac ip name id; v6 (after the duid line): expiry iaid ip name id.
  [ -f "$leases" ] && awk '$1 == "duid" { next } { print "lease: " $3 " " ($3 ~ /:/ ? "" : $2 " ") $4 }' "$leases" || true
  # SLAAC addresses dnsmasq doesn't lease.
  [ "$ADDR6" = off ] || ip -6 neigh show dev "$LAN" | awk '$1 !~ /^fe80/ && $2 == "lladdr" { print "neigh6: " $1 " " $3 }'
}

# The app's "way out" list: every interface but lo, with its MAC (- for
# none: tun, ppp), then KEY=VALUE words: kind (wifi, ether, tunnel), driver,
# usb VID:PID and product (spaces as %20) for a USB device.
ifaces() {
  for d in /sys/class/net/*; do
    n=${d##*/}
    [ "$n" = lo ] && continue
    m=$(cat "$d/address" 2>/dev/null || true)
    case $m in ''|00:00:00:00:00:00) m=- ;; esac
    if [ -e "$d/wireless" ] || [ -e "$d/phy80211" ]; then k=wifi
    elif [ "$(cat "$d/type" 2>/dev/null)" = 1 ]; then k=ether
    else k=tunnel; fi
    x="kind=$k"
    drv=$(readlink "$d/device/driver" 2>/dev/null || true)
    [ -z "$drv" ] || x="$x driver=${drv##*/}"
    # The interface's device is a USB interface (1-1:1.0); the USB device above it has the ids.
    u=$(readlink -f "$d/device/.." 2>/dev/null || true)
    if [ -n "$u" ] && [ -f "$u/idVendor" ] && [ -f "$u/idProduct" ]; then
      x="$x usb=$(cat "$u/idVendor"):$(cat "$u/idProduct")"
      p=$(tr -d '\t\r\n' 2>/dev/null <"$u/product" | sed 's/%/%25/g; s/ /%20/g' || true)
      [ -z "$p" ] || x="$x product=$p"
    fi
    echo "iface: $n $m $x"
  done
}

cmd=${1:-}
[ $# -gt 0 ] && shift
case $cmd in
  up) up "$@" ;;
  down) down ;;
  fwd) fwd "$@" ;;
  unfwd) unfwd "$@" ;;
  status) status; ifaces ;;
  *) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
