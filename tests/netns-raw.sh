#!/bin/sh
# Raw IP paths (raw-ip-plan.md) without root: a tracker and two nodes in network namespaces of
# one unprivileged user namespace (which gives CAP_NET_RAW inside).
#
#        wan 203.0.113.0/24 (bridge)
#   tracker .1     node A .10     node C .20
#
# A drops all UDP to and from C (the tracker still works), so the nodes have to find a raw
# path. Both have a host firewall with "policy drop" and "ct state established accept":
#   A: firewall mode conntrack (the default): raw packets get in only because A sends its own
#      probes too;
#   C: firewall = "insert": dvpn puts its rule and a set of peers into C's chain (and removes a
#      leftover of an earlier run), and takes them out on exit.
#   1. UDP cut         -> the link comes up over ESP
#   2. ESP cut too     -> it moves to another raw kind (GRE or raw:253: all are tried at once)
#   3. UDP open again  -> back to UDP (udp_retry)
#   4. node D (.30) with UDP off ([transport] kinds without "udp"): the tracker and both peers
#      over raw IP only, not a single UDP packet on its wire
#   5. A loses UDP to the tracker -> the tracker session comes back over raw IP
#
#   tests/netns-raw.sh                    # debug build
#   DVPN=target/release/dvpn tests/netns-raw.sh
#   KEEP=1 tests/netns-raw.sh             # keep the work dir
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
D=${DVPN:-$ROOT/target/debug/dvpn}
case $D in /*) ;; *) D=$ROOT/$D ;; esac

if [ -z "${IN_NETNS:-}" ]; then
    [ -x "$D" ] || { echo "build dvpn first (cargo build): $D" >&2; exit 2; }
    W=$(mktemp -d "${TMPDIR:-/tmp}/dvpn-raw.XXXXXX")
    IN_NETNS=1 W=$W D=$D unshare -rnm "$0" && rc=0 || rc=$?
    if [ "$rc" -eq 0 ] && [ -z "${KEEP:-}" ]; then rm -rf "$W"; else echo "work dir: $W"; fi
    exit "$rc"
fi

cd "$W"
mount -t tmpfs none /run && mkdir -p /run/netns
ip link set lo up
PIDS=""
cleanup() { for p in $PIDS; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; }
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; for f in "$W"/*.log; do echo "--- tail $f"; tail -n 30 "$f"; done >&2; exit 1; }
ok() { echo "ok: $*"; }
wait_for() {
    t=$1; shift
    while [ "$t" -gt 0 ]; do
        if "$@" >/dev/null 2>&1; then return 0; fi
        sleep 1; t=$((t - 1))
    done
    return 1
}
nsx() { ns=$1; shift; ip netns exec "$ns" "$@"; }
bg() { name=$1; ns=$2; shift 2; ip netns exec "$ns" "$@" > "$W/$name.log" 2>&1 & PIDS="$PIDS $!"; }

for ns in wan a c d; do ip netns add $ns; nsx $ns ip link set lo up; done
nsx wan ip link add br0 type bridge
nsx wan ip addr add 203.0.113.1/24 dev br0
nsx wan ip link set br0 up
port() {
    ip link add "w-$1" type veth peer name wan0
    ip link set wan0 netns "$1"; ip link set "w-$1" netns wan
    nsx wan ip link set "w-$1" master br0 up
    nsx "$1" ip addr add "$2/24" dev wan0; nsx "$1" ip link set wan0 up
}
port a 203.0.113.10
port c 203.0.113.20
port d 203.0.113.30

# A: no UDP with C, and a switch for ESP
nsx a nft -f - <<'NFT'
table inet cut {
    chain out { type filter hook output priority 0; ip daddr 203.0.113.20 meta l4proto udp drop; }
    chain in { type filter hook input priority 0; ip saddr 203.0.113.20 meta l4proto udp drop; }
}
NFT
# A and C: like a host firewall, new connections only for the tracker's answers, pings and the
# tunnel
for n in a c; do nsx $n nft -f - <<'NFT'
table inet host {
    chain in {
        type filter hook input priority 0; policy drop;
        iif lo accept
        iifname "dnet" accept
        ct state established,related accept
        ip saddr 203.0.113.1 accept
        meta l4proto icmp accept
    }
}
NFT
done
# a rule of a dvpn that died: removed when C inserts its own
nsx c nft add rule inet host in meta l4proto 99 accept comment '"dvpn-raw"'

mkdir trk a c
bg tracker wan "$D" --dir "$W/trk" server -a 203.0.113.1 -p 6485
wait_for 10 grep -q '^public_key' trk/config.toml || fail "tracker did not write its key"
TKEY=$(sed -n 's/^public_key = "\(.*\)"/\1/p' trk/config.toml)
"$D" --dir "$W/a" show-key >/dev/null
printf '\n[servers.main]\naddr = "203.0.113.1"\nport = 6485\nkey = "%s"\n' "$TKEY" >> a/config.toml
"$D" --dir "$W/a" group create raw -a 10.10.44.1 -n a >/dev/null || fail "group create"
inv=$("$D" --dir "$W/a" group invite -n c -a 10.10.44.3 2>/dev/null) || fail "invite"
"$D" --dir "$W/c" group join "$inv" >/dev/null || fail "join"
for n in a c; do printf '\n[transport.raw]\nprobe_after = 2\nudp_retry = 15\n' >> $n/config.toml; done
printf 'firewall = "insert"\nfirewall_chain = "inet host in"\n' >> c/config.toml

for n in a c; do bg "node-$n" $n "$D" --dir "$W/$n" -a 127.0.0.1:9902; done
for n in a c; do wait_for 10 nsx $n ip -4 addr show dnet || fail "node $n: no tun"; done
ok "nodes up, UDP between them cut"

link_over() { grep -q "at new endpoint $2 " "$W/node-$1.log" || grep -q "at new endpoint $2 [0-9]" "$W/node-$1.log"; }
wait_for 40 nsx a ping -c1 -W1 10.10.44.3 || fail "a -> c: no ping over raw IP"
grep -q "Raw IP | sockets open" node-a.log || fail "a did not open raw sockets"
grep -Eq "at new endpoint esp 203\.0\.113\.20" node-a.log || fail "a is not on ESP: $(grep 'new endpoint' node-a.log | tail -n 3)"
grep -Eq "at new endpoint esp 203\.0\.113\.10" node-c.log || fail "c is not on ESP"
nsx a ping -c5 -i0.2 -W1 10.10.44.3 >/dev/null || fail "a -> c over ESP: loss"
nsx c ping -c3 -i0.2 -W1 10.10.44.1 >/dev/null || fail "c -> a over ESP: loss"
ok "UDP cut: the link runs over ESP, past both firewalls (A by conntrack, C by its rule)"
nsx c nft list chain inet host in | grep -q 'saddr @dvpn_raw4 .*accept comment "dvpn-raw"' || fail "c: no dvpn-raw rule in its chain"
nsx c nft list set inet host dvpn_raw4 | grep -q '203.0.113.10' || fail "c: a is not in the set of raw peers"
! nsx c nft list chain inet host in | grep -q 'l4proto 99' || fail "c: the leftover rule is still there"
ok "firewall = insert: C's chain has the rule, the set has A"
dv() { n=$1; shift; nsx "$n" "$D" --dir "$W/$n" -a 127.0.0.1:9902 "$@"; }
dv a status 2>&1 | grep -q 'raw IP    on, sockets open: esp, gre, raw:253' || fail "status: $(dv a status 2>&1)"
dv a neighbors 2>&1 | grep -q '| esp 203.0.113.20 ' || fail "neighbors: $(dv a neighbors 2>&1)"
ok "dvpn status and neighbors show the raw path"
if command -v iperf3 >/dev/null; then
    bg iperf c iperf3 -s -1 -B 10.10.44.3
    wait_for 5 nsx c sh -c 'ss -ltn | grep -q 10.10.44.3:5201' || fail "iperf3 server"
    nsx a iperf3 -c 10.10.44.3 -t 3 -f m > iperf.out 2>&1 || fail "iperf3 over ESP: $(tail -n 3 iperf.out)"
    ok "iperf3 a -> c over ESP: $(awk '/receiver/ {print $7, $8}' iperf.out)"
fi

# ESP cut too: the link dies (LINK_TIMEOUT), the probe finds GRE or 253, whichever answers first
nsx a nft add rule inet cut out ip daddr 203.0.113.20 meta l4proto esp drop
nsx a nft add rule inet cut in ip saddr 203.0.113.20 meta l4proto esp drop
wait_for 90 grep -Eq "at new endpoint (gre|raw:253) 203\.0\.113\.20" node-a.log || fail "a did not move to GRE or 253"
wait_for 10 nsx a ping -c1 -W1 10.10.44.3 || fail "a -> c over GRE/253: no ping"
ok "ESP cut as well: the link moved to $(grep -Eo 'at new endpoint (gre|raw:253)' node-a.log | tail -n 1 | cut -d' ' -f4)"

# UDP open again: back to UDP within udp_retry
nsx a nft flush table inet cut
wait_for 40 grep -Eq "at new endpoint 203\.0\.113\.20:[0-9]+" node-a.log || fail "a did not go back to UDP"
wait_for 10 nsx a ping -c1 -W1 10.10.44.3 || fail "a -> c back on UDP: no ping"
nsx a ping -c3 -i0.2 -W1 10.10.44.3 >/dev/null || fail "a -> c back on UDP: loss"
ok "UDP open again: back to UDP"

grep -q "Server | raw IP: esp, gre, raw:253" tracker.log || fail "the tracker has no raw IP sockets"
nsx d nft -f - <<'NFT'
table inet count {
    counter udp_out { }
    chain out { type filter hook output priority 0; oifname "wan0" meta l4proto udp counter name udp_out; }
}
NFT
mkdir d
inv=$("$D" --dir "$W/a" group invite -n d -a 10.10.44.4 2>/dev/null) || fail "invite d"
"$D" --dir "$W/d" group join "$inv" >/dev/null || fail "d: join"
printf '\n[transport]\nkinds = ["esp", "gre", "raw:253"]\n' >> d/config.toml
bg node-d d "$D" --dir "$W/d" -a 127.0.0.1:9902
wait_for 30 grep -Eq "Connection status connected via (esp|gre|raw:253) 203\.0\.113\.1" node-d.log \
    || fail "d did not reach the tracker over raw IP"
wait_for 40 nsx a ping -c1 -W1 10.10.44.4 || fail "a -> d: no ping"
wait_for 20 nsx c ping -c1 -W1 10.10.44.4 || fail "c -> d: no ping"
nsx d ping -c3 -i0.2 -W1 10.10.44.1 >/dev/null || fail "d -> a: loss"
sed 's/\x1b\[[0-9;]*m//g' node-a.log | grep -Eq "peer d\(.* at new endpoint (esp|gre|raw:253) 203\.0\.113\.30" \
    || fail "a does not reach d over raw IP"
n=$(nsx d nft list counter inet count udp_out | awk '/packets/ {print $2}')
[ "$n" -eq 0 ] || fail "d sent $n UDP packets with UDP off"
# no UDP socket outside: none on the wan address or a wildcard one (the local API and the DNS
# server on the tunnel address are not the transport)
nsx d ss -Huan | awk '{print $4}' | grep -Eq '^(\*|0\.0\.0\.0|\[::\]|203\.0\.113\.30):' \
    && fail "d has a UDP socket: $(nsx d ss -Huan)"
ok "d with UDP off: tracker over $(grep -Eo 'connected via [a-z0-9:]+' node-d.log | head -n1 | cut -d' ' -f3), peers over raw IP, 0 UDP packets, no UDP socket"

# A loses UDP to the tracker: after the tracker session times out it comes back over raw IP
nsx a nft -f - <<'NFT'
table inet cuttrk {
    chain out { type filter hook output priority 0; ip daddr 203.0.113.1 meta l4proto udp drop; }
    chain in { type filter hook input priority 0; ip saddr 203.0.113.1 meta l4proto udp drop; }
}
NFT
wait_for 90 sh -c "sed 's/\x1b\[[0-9;]*m//g' '$W/node-a.log' | grep -Eq 'Connection status connected via (esp|gre|raw:253) 203\.0\.113\.1'" \
    || fail "a did not reconnect to the tracker over raw IP"
ok "a lost UDP to the tracker: reconnected over raw IP"

for p in $PIDS; do kill "$p" 2>/dev/null || true; done
wait 2>/dev/null || true
PIDS=""
! nsx c nft list chain inet host in | grep -q dvpn-raw || fail "c: the dvpn-raw rule stayed after exit"
! nsx c nft list set inet host dvpn_raw4 >/dev/null 2>&1 || fail "c: the set stayed after exit"
ok "on exit the rule and the set are gone"
echo PASS
