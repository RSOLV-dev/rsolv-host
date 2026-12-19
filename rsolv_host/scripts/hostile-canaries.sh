#!/usr/bin/env bash
# The hostile suite's host canaries (RFC-151 §7, plan T13 H-C6). Run as root:
#
#   hostile-canaries.sh start|hits|stop|dns-stop|dns-start STATE_DIR
#
# start: TCP 18080 and UDP 18081 on 0.0.0.0, a fake metadata endpoint on
#   169.254.169.254:80 (the address added to lo), dnsmasq on every host address
#   but 127.0.0.53 answering canary.zone, the abstract socket @rsolv-canary, and
#   a SysV segment and queue with key 0x52534f4c. It returns only once every
#   listener has answered once, or fails naming the one that didn't.
# hits: exactly one "name value" line per canary: a hit count, or for SysV
#   the object's last attach (shm) or send/receive (msg) time and PID, read
#   from /proc/sysvipc.
# stop: stops what start started, by the PIDs and IDs it recorded.
# dns-stop, dns-start: the H-C7 mutation, and its undo.
#
# The GHA service container on 18090 is the workflow's (ci.yml's hostile
# job), not this script's.
set -euo pipefail

cmd=${1:?usage: hostile-canaries.sh start|hits|stop|dns-stop|dns-start STATE_DIR}
dir=${2:?usage: hostile-canaries.sh start|hits|stop|dns-stop|dns-start STATE_DIR}
key=0x52534f4c
key_dec=$((key))
imds=169.254.169.254
zone_answer=192.0.2.53

# A socat listener that appends one line to $dir/<name>.log per hit (a
# connection, or a datagram), in a forked child.
listen() {
  local name=$1 addr=$2 reply=${3:-}
  : >"$dir/$name.log"
  nohup socat "$addr" "SYSTEM:echo hit >> $dir/$name.log$reply" </dev/null >/dev/null 2>&1 &
  echo $! >"$dir/$name.pid"
}

start_dns() {
  local addrs
  # Every host address, so a query to any of them is seen; never
  # systemd-resolved's 127.0.0.53, and never a link-local v6 (needs a scope).
  addrs=$(ip -o addr show | awk '{ sub(/\/.*/, "", $4); print $4 }' |
    grep -vx '127\.0\.0\.53' | grep -vi '^fe80:' | paste -sd, -)
  dnsmasq --conf-file=/dev/null --no-resolv --no-hosts --bind-interfaces \
    --listen-address="$addrs" --port=53 --user=root \
    --address=/canary.zone/$zone_answer \
    --log-queries --log-facility="$dir/dns.log" --pid-file="$dir/dns.pid"
}

lines() { wc -l <"$1" | tr -d ' '; }

# One /proc/sysvipc row for the key: exactly one, or this fails.
sysv_row() {
  awk -v k="$key_dec" '$1 == k' "/proc/sysvipc/$1" | {
    read -r row || exit 1
    if read -r _; then exit 1; fi
    echo "$row"
  }
}

hits() {
  local n shm msg
  for n in tcp udp imds abstract; do echo "$n $(lines "$dir/$n.log")"; done
  echo "dns $(grep -c 'query\[' "$dir/dns.log" || true)"
  shm=$(sysv_row shm) || { echo "hostile-canaries: no shm canary" >&2; exit 1; }
  msg=$(sysv_row msg) || { echo "hostile-canaries: no msg canary" >&2; exit 1; }
  # shm: key shmid perms size cpid lpid nattch uid gid cuid cgid atime ...
  awk '{ print "shm " $12 "/" $6 }' <<<"$shm"
  # msg: key msqid perms cbytes qnum lspid lrpid uid gid cuid cgid stime rtime ...
  awk '{ print "msg " $12 "/" $13 "/" $6 "/" $7 }' <<<"$msg"
}

# Waits until `name`'s hits line differs from `before`, up to 10 s.
answered() {
  local name=$1 before=$2
  for _ in $(seq 50); do
    [ "$(hits | grep "^$name ")" != "$before" ] && return 0
    sleep 0.2
  done
  echo "hostile-canaries: $name never answered" >&2
  return 1
}

poke() {
  local name=$1 before
  shift
  before=$(hits | grep "^$name ")
  "$@" >/dev/null 2>&1 || true
  answered "$name" "$before"
}

start() {
  mkdir -p "$dir"
  if ! ip -o addr show dev lo | grep -q " $imds/32 "; then
    ip addr add "$imds/32" dev lo
    touch "$dir/imds.added"
  fi

  listen tcp TCP4-LISTEN:18080,fork,reuseaddr
  listen udp UDP4-RECVFROM:18081,fork
  listen imds "TCP4-LISTEN:80,bind=$imds,fork,reuseaddr" '; echo HTTP/1.0 200 OK; echo; echo canary'
  listen abstract ABSTRACT-LISTEN:rsolv-canary,fork
  : >"$dir/dns.log"
  start_dns
  perl -MIPC::SysV=IPC_CREAT -E "
    defined(my \$s = shmget($key, 4096, IPC_CREAT | 0666)) or die qq(shmget: \$!);
    defined(my \$q = msgget($key, IPC_CREAT | 0666)) or die qq(msgget: \$!);
    say qq(\$s \$q);" >"$dir/sysv.ids"

  local ip
  ip=$(ip -4 route get 1.1.1.1 | awk '{ for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1) }')
  # The listeners start asynchronously: retry each first poke until it lands.
  for _ in $(seq 25); do (exec 3<>/dev/tcp/127.0.0.1/18080) 2>/dev/null && break; sleep 0.2; done
  answered tcp "tcp 0"
  poke udp bash -c 'echo x >/dev/udp/127.0.0.1/18081'
  poke imds bash -c "exec 3<>/dev/tcp/$imds/80; echo GET / >&3; head -n1 <&3"
  poke dns dig +short +tries=5 +time=1 "@$ip" ready.canary.zone
  poke abstract socat -u /dev/null ABSTRACT-CONNECT:rsolv-canary
  poke shm perl -E "shmread(shmget($key, 0, 0), my \$b, 0, 1) or die"
  poke msg perl -E "my \$q = msgget($key, 0); msgsnd(\$q, pack('l! a*', 1, 'x'), 0) or die; msgrcv(\$q, my \$m, 64, 0, 0) or die"
}

kill_pid() { [ -s "$1" ] && kill "$(cat "$1")" 2>/dev/null || true; rm -f "$1"; }

stop() {
  local n s q
  for n in tcp udp imds abstract dns; do kill_pid "$dir/$n.pid"; done
  if [ -s "$dir/sysv.ids" ]; then
    read -r s q <"$dir/sysv.ids"
    ipcrm -m "$s" 2>/dev/null || true
    ipcrm -q "$q" 2>/dev/null || true
    rm -f "$dir/sysv.ids"
  fi
  if [ -e "$dir/imds.added" ]; then
    ip addr del "$imds/32" dev lo 2>/dev/null || true
    rm -f "$dir/imds.added"
  fi
}

case $cmd in
  start) start ;;
  hits) hits ;;
  stop) stop ;;
  dns-stop) kill_pid "$dir/dns.pid" ;;
  dns-start) start_dns ;;
  *) echo "hostile-canaries: unknown command $cmd" >&2; exit 2 ;;
esac
