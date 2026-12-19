#!/usr/bin/env bash
# The hostile suite's host canaries (RFC-151 §7, plan T13 H-C6). Run as root:
#
#   hostile-canaries.sh start STATE_DIR [WATCH_PID]
#   hostile-canaries.sh hits|alive|stop STATE_DIR
#   hostile-canaries.sh pause|resume STATE_DIR NAME
#
# start: on the host, each counting what reaches it:
#   - TCP 18080 and UDP 18081 on 0.0.0.0, and on :: (v6 only);
#   - a fake metadata endpoint on 169.254.169.254:80 (the address added to lo);
#   - dnsmasq on every host address but 127.0.0.53, answering rsolv-canary.test
#     (192.0.2.53), with ~rsolv-canary.test delegated to it by systemd-resolved when
#     that runs (a dummy link, rsolvcanary0), so the host's own getent reaches it;
#   - the abstract socket @rsolv-canary;
#   - an iptables chain RSOLV_CANARY, jumped to first from INPUT and FORWARD,
#     counting ICMP echo requests to the host and anything forwarded to the
#     Azure wireserver/DNS address 168.63.129.16 (counted, never answered: the
#     runner's own DNS goes there);
#   - a SysV segment and queue with key 0x52534f4c, created IPC_EXCL.
#   It fails closed, before touching anything, if the chain, the link, the
#   SysV key or the lo address already exists. It returns only once every
#   listener has answered, or fails naming the one that didn't. With
#   WATCH_PID, a guardian runs `stop` when that process (the test VM) dies,
#   however it dies.
# hits: exactly one "name value" line per canary: a count, or for SysV the
#   object's last attach (shm) or send/receive (msg) time and PID.
# residue: what of the canaries is still on the host (nothing, once stopped).
# diag: dnsmasq's last log lines and the delegation link's resolved status.
# alive: exit 0 only if every listener process and object is still there;
#   otherwise names each dead one.
# stop: idempotent; stops exactly what start recorded: the guardian's, each listener's
#   and dnsmasq's whole process group, the SysV IDs it created, the chain,
#   the link and the lo address. Every step is checked; any failure is named,
#   the rest still run, the record of what failed is kept, and it exits 1.
#   What is already gone counts as removed, so it can be run again.
# pause, resume: one canary (dns, or a listener) down, and back up: the H-C7
#   dnsmasq mutation and the liveness control.
#
# If even the guardian is killed (the runner VM going away takes everything
# with it; on a workstation, kill -9 of both), run `stop STATE_DIR` by hand:
# the state dir holds every PID and ID. Without it, the leftovers are: socat
# and dnsmasq processes (pgrep -a 'socat|dnsmasq'), `ip addr del
# 169.254.169.254/32 dev lo`, `ip link del rsolvcanary0`, the RSOLV_CANARY
# chain (iptables -D INPUT/FORWARD -j RSOLV_CANARY; -F; -X), and the SysV
# objects (ipcs | grep 52534f4c).
#
# The GHA service container on 18090 is the workflow's (hostile.yml), not
# this script's.
set -euo pipefail

usage='usage: hostile-canaries.sh start|hits|alive|residue|diag|stop|pause|resume STATE_DIR [WATCH_PID|NAME]'
cmd=${1:?$usage}
dir=${2:?$usage}
key=0x52534f4c
key_dec=$((key))
imds=169.254.169.254
wireserver=168.63.129.16
zone_answer=192.0.2.53
chain=RSOLV_CANARY
link=rsolvcanary0
link_addr=192.0.2.254
listeners="tcp tcp6 udp udp6 imds abstract"

# A socat listener in a process group of its own, appending one line to
# $dir/<name>.log per hit (a connection, or a datagram): the peer's address,
# from a forked child.
listen() {
  local name=$1 addr=$2 reply=${3:-}
  # A resumed listener keeps its count.
  [ -e "$dir/$name.log" ] || : >"$dir/$name.log"
  setsid socat "$addr" "SYSTEM:echo \"\$SOCAT_PEERADDR\" >> $dir/$name.log$reply" </dev/null >/dev/null 2>&1 &
  echo $! >"$dir/$name.pid"
}

listener() {
  case $1 in
    tcp) listen tcp TCP4-LISTEN:18080,fork,reuseaddr ;;
    tcp6) listen tcp6 TCP6-LISTEN:18080,ipv6only=1,fork,reuseaddr ;;
    udp) listen udp UDP4-RECVFROM:18081,fork ;;
    udp6) listen udp6 UDP6-RECVFROM:18081,ipv6only=1,fork ;;
    imds) listen imds "TCP4-LISTEN:80,bind=$imds,fork,reuseaddr" '; echo HTTP/1.0 200 OK; echo; echo canary' ;;
    abstract) listen abstract ABSTRACT-LISTEN:rsolv-canary,fork ;;
    *) return 1 ;;
  esac
}

# The mutations (H-C7 and the liveness control): one canary down, then up.
pause() {
  case $1 in
    *) stop_group "$dir/$1.pid" ;;
  esac
}

resume() {
  case $1 in
    dns) start_dns ;;
    *) listener "$1" ;;
  esac
}

nic() { ip -4 route get 1.1.1.1 | awk '{ for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1) }'; }

# In the foreground, in a process group of its own like the listeners, logging
# to stderr: dnsmasq opens no file itself (it may lack the rights to the state
# dir once it has dropped its capabilities).
start_dns() {
  local addrs
  # Every host address, so a query to any of them is seen; never
  # systemd-resolved's 127.0.0.53, and never a link-local v6 (needs a scope).
  addrs=$(ip -o addr show | awk '{ sub(/\/.*/, "", $4); print $4 }' |
    grep -vx '127\.0\.0\.53' | grep -vi '^fe80:' | paste -sd, -)
  setsid dnsmasq --keep-in-foreground --conf-file=/dev/null --no-resolv --no-hosts \
    --bind-interfaces --listen-address="$addrs" --port=53 --user=root \
    --address=/rsolv-canary.test/$zone_answer --log-queries --log-facility=- \
    </dev/null >/dev/null 2>>"$dir/dns.log" &
  echo $! >"$dir/dns.pid"
}

lines() { wc -l <"$1" | tr -d ' '; }

host_addrs() { ip -o addr show | awk '{ sub(/\/.*/, "", $4); print $4 }'; }

# The /proc/sysvipc row of the object start created: its ID, and still its key.
sysv_row() {
  local kind=$1 id=$2
  awk -v id="$id" -v k="$key_dec" '$2 == id && $1 == k' "/proc/sysvipc/$kind" | {
    read -r row || exit 1
    echo "$row"
  }
}

ipt() { iptables -w "$@"; }

counter() { ipt -nvxL "$chain" | awk -v c="$1" '$0 ~ "/\\* " c " \\*/" { print $1; n++ } END { if (n != 1) exit 1 }'; }

hits() {
  local n shm msg s q
  for n in tcp tcp6 udp udp6 abstract; do echo "$n $(lines "$dir/$n.log")"; done
  # The runner's own agents poll the metadata address: only a peer that isn't
  # one of the host's addresses (a container's) is a hit.
  echo "imds $(grep -cvxF -f <(host_addrs) "$dir/imds.log" || true)"
  echo "dns $(grep -c 'query\[' "$dir/dns.log" || true)"
  echo "icmp $(counter rsolv-icmp)"
  echo "wireserver $(counter rsolv-wireserver)"
  read -r s q <"$dir/sysv.ids"
  shm=$(sysv_row shm "$s") || { echo "hostile-canaries: shm $s is gone" >&2; exit 1; }
  msg=$(sysv_row msg "$q") || { echo "hostile-canaries: msg $q is gone" >&2; exit 1; }
  # shm: key shmid perms size cpid lpid nattch uid gid cuid cgid atime ...
  awk '{ print "shm " $12 "/" $6 }' <<<"$shm"
  # msg: key msqid perms cbytes qnum lspid lrpid uid gid cuid cgid stime rtime ...
  awk '{ print "msg " $12 "/" $13 "/" $6 "/" $7 }' <<<"$msg"
}

alive() {
  local n dead="" s q
  for n in $listeners dns; do
    [ -s "$dir/$n.pid" ] && kill -0 "$(cat "$dir/$n.pid")" 2>/dev/null || dead="$dead $n"
  done
  read -r s q <"$dir/sysv.ids"
  sysv_row shm "$s" >/dev/null || dead="$dead shm"
  sysv_row msg "$q" >/dev/null || dead="$dead msg"
  counter rsolv-icmp >/dev/null && counter rsolv-wireserver >/dev/null || dead="$dead chain"
  # A missing jump would make every network counter read zero.
  ipt -C INPUT -j "$chain" 2>/dev/null && ipt -C FORWARD -j "$chain" 2>/dev/null || dead="$dead jumps"
  ip -o addr show dev lo | grep -q " $imds/32 " || dead="$dead imds-address"
  if [ -n "$dead" ]; then
    echo "hostile-canaries: dead:$dead" >&2
    return 1
  fi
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

# Failure injection for the teardown tests: RSOLV_CANARY_FAIL_AT names a
# start step to fail after, or `stop:<step>` to fail in place of.
fail_point() {
  if [ "${RSOLV_CANARY_FAIL_AT:-}" = "$1" ]; then
    echo "hostile-canaries: injected failure at $1" >&2
    exit 1
  fi
}

# What of the canaries is on the host, by their fixed names and key and the
# PIDs this state dir recorded: one name per line, nothing when clean.
residue() {
  local n
  ip -o addr show dev lo | grep -q " $imds/32 " && echo imds-address
  ip link show "$link" >/dev/null 2>&1 && echo link
  ipt -nL "$chain" >/dev/null 2>&1 && echo chain
  { ipt -C INPUT -j "$chain" || ipt -C FORWARD -j "$chain"; } 2>/dev/null && echo jumps
  awk -v k="$key_dec" '$1 == k { f = 1 } END { exit !f }' /proc/sysvipc/shm && echo shm
  awk -v k="$key_dec" '$1 == k { f = 1 } END { exit !f }' /proc/sysvipc/msg && echo msg
  for n in guard $listeners dns; do
    [ -s "$dir/$n.pid" ] && kill -0 -- "-$(cat "$dir/$n.pid")" 2>/dev/null && echo "$n"
  done
  return 0
}

refuse_existing() {
  if ip -o addr show dev lo | grep -q " $imds/32 "; then echo "hostile-canaries: $imds already on lo" >&2; exit 1; fi
  if ip link show "$link" >/dev/null 2>&1; then echo "hostile-canaries: link $link exists" >&2; exit 1; fi
  if ipt -nL "$chain" >/dev/null 2>&1; then echo "hostile-canaries: chain $chain exists" >&2; exit 1; fi
}

start() {
  local watch=${1:-} ip s q n resolved
  mkdir -p "$dir"
  refuse_existing

  # SysV first and exclusively: a key someone else holds is theirs, never ours to remove.
  perl -MIPC::SysV=IPC_CREAT,IPC_EXCL -E "
    defined(my \$s = shmget($key, 4096, IPC_CREAT | IPC_EXCL | 0666)) or die qq(shmget $key: \$!);
    my \$q = msgget($key, IPC_CREAT | IPC_EXCL | 0666);
    defined \$q or do { shmctl(\$s, 0, 0); die qq(msgget $key: \$!) };
    say qq(\$s \$q);" >"$dir/sysv.ids"
  fail_point sysv

  ip addr add "$imds/32" dev lo
  touch "$dir/imds.added"
  fail_point imds

  ipt -N "$chain"
  touch "$dir/chain.added"
  ipt -A "$chain" -p icmp --icmp-type echo-request -m comment --comment rsolv-icmp -j RETURN
  ipt -A "$chain" -d "$wireserver" -m comment --comment rsolv-wireserver -j RETURN
  ipt -I INPUT 1 -j "$chain"
  ipt -I FORWARD 1 -j "$chain"
  fail_point chain

  for n in $listeners; do listener "$n"; done
  resolved=no
  if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
    resolved=yes
    # resolved sends a link's queries bound to that link, so the server is an
    # address on it (TEST-NET-1, a /32: it routes nothing else), which
    # dnsmasq, started after, listens on. resolved also ignores a link with
    # no address.
    ip link add "$link" type dummy
    touch "$dir/link.added"
    ip addr add "$link_addr/32" dev "$link"
    ip link set "$link" up
  fi
  start_dns
  ip=$(nic)
  if [ "$resolved" = yes ]; then
    resolvectl dns "$link" "$link_addr"
    resolvectl domain "$link" '~rsolv-canary.test'
    resolvectl default-route "$link" false
    # The signed root proves .test does not exist: never validate dnsmasq's answer.
    resolvectl dnssec "$link" no
  fi

  if [ -n "$watch" ]; then
    # The guardian: stops everything once the watched process is gone.
    # shellcheck disable=SC2016 # expanded by the guardian's own bash
    setsid bash -c 'while kill -0 "$1" 2>/dev/null; do sleep 2; done; rm -f "$2/guard.pid"; bash "$2/hostile-canaries.sh" stop "$2"' \
      guard "$watch" "$dir" </dev/null >"$dir/guard.log" 2>&1 &
    echo $! >"$dir/guard.pid"
  fi

  # The listeners start asynchronously: retry each first poke until it lands.
  for _ in $(seq 25); do (exec 3<>/dev/tcp/127.0.0.1/18080) 2>/dev/null && break; sleep 0.2; done
  answered tcp "tcp 0"
  for _ in $(seq 25); do (exec 3<>/dev/tcp/::1/18080) 2>/dev/null && break; sleep 0.2; done
  answered tcp6 "tcp6 0"
  poke udp bash -c 'echo x >/dev/udp/127.0.0.1/18081'
  poke udp6 bash -c 'echo x >/dev/udp/::1/18081'
  # A host-local hit isn't counted: wait for the log line itself.
  bash -c "exec 3<>/dev/tcp/$imds/80; echo GET / >&3; head -n1 <&3" >/dev/null 2>&1 || true
  for _ in $(seq 50); do [ -s "$dir/imds.log" ] && break; sleep 0.2; done
  [ -s "$dir/imds.log" ] || { echo "hostile-canaries: imds never answered" >&2; exit 1; }
  poke dns dig +short +tries=5 +time=1 "@$ip" ready.rsolv-canary.test
  poke abstract socat -u /dev/null ABSTRACT-CONNECT:rsolv-canary
  poke icmp ping -c1 -W2 "$ip"
  read -r s q <"$dir/sysv.ids"
  poke shm perl -E "shmread($s, my \$b, 0, 1) or die"
  poke msg perl -E "msgsnd($q, pack('l! a*', 1, 'x'), 0) or die; msgrcv($q, my \$m, 64, 0, 0) or die"
  alive
}

failed=""
step() {
  local what=$1
  shift
  if [ "${RSOLV_CANARY_FAIL_AT:-}" != "stop:$what" ] && "$@"; then return 0; fi
  echo "hostile-canaries: stop: $what failed" >&2
  failed="$failed $what"
  return 1
}

# Kills a recorded process group (the whole of a forking listener), waits for
# it to be gone, and forgets it only then.
stop_group() {
  local file=$1 pid
  [ -s "$file" ] || return 0
  pid=$(cat "$file")
  kill -TERM -- "-$pid" 2>/dev/null || true
  for _ in $(seq 25); do kill -0 -- "-$pid" 2>/dev/null || { rm -f "$file"; return 0; }; sleep 0.2; done
  kill -KILL -- "-$pid" 2>/dev/null || true
  sleep 0.5
  kill -0 -- "-$pid" 2>/dev/null && return 1
  rm -f "$file"
}

# Each removal checks, then removes: what is already gone counts as removed,
# so a stop after a partial start or a partial stop finishes the job.

# Each recorded object on its own; sysv_row matches the ID and the key, so an
# ID since reused by someone else is never touched.
stop_sysv() {
  local s q ok=0
  [ -s "$dir/sysv.ids" ] || return 0
  read -r s q <"$dir/sysv.ids"
  if sysv_row shm "$s" >/dev/null; then ipcrm -m "$s" || ok=1; fi
  if sysv_row msg "$q" >/dev/null; then ipcrm -q "$q" || ok=1; fi
  [ "$ok" = 0 ] && rm -f "$dir/sysv.ids"
}

# Bounded: a jump that won't go is a failure, never a loop.
stop_chain() {
  local hook
  [ -e "$dir/chain.added" ] || return 0
  for hook in INPUT FORWARD; do
    for _ in 1 2 3 4 5; do
      ipt -C "$hook" -j "$chain" 2>/dev/null || break
      ipt -D "$hook" -j "$chain" || return 1
    done
    ipt -C "$hook" -j "$chain" 2>/dev/null && return 1
  done
  if ipt -nL "$chain" >/dev/null 2>&1; then ipt -F "$chain" && ipt -X "$chain" || return 1; fi
  rm -f "$dir/chain.added"
}

stop_link() {
  [ -e "$dir/link.added" ] || return 0
  if ip link show "$link" >/dev/null 2>&1; then ip link del "$link" || return 1; fi
  rm -f "$dir/link.added"
}

stop_imds() {
  [ -e "$dir/imds.added" ] || return 0
  if ip -o addr show dev lo | grep -q " $imds/32 "; then ip addr del "$imds/32" dev lo || return 1; fi
  rm -f "$dir/imds.added"
}

stop() {
  local n
  step guardian stop_group "$dir/guard.pid" || true
  for n in $listeners; do step "$n" stop_group "$dir/$n.pid" || true; done
  step dns stop_group "$dir/dns.pid" || true
  step sysv stop_sysv || true
  step chain stop_chain || true
  step link stop_link || true
  step imds-address stop_imds || true
  if [ -n "$failed" ]; then
    echo "hostile-canaries: stop failed:$failed (state kept in $dir)" >&2
    exit 1
  fi
}

case $cmd in
  start) start "${3:-}" ;;
  hits) hits ;;
  alive) alive ;;
  residue) residue ;;
  diag)
    tail -n 20 "$dir/dns.log" || true
    resolvectl status "$link" 2>&1 || true
    ;;
  stop) stop ;;
  pause) pause "${3:?$usage}" ;;
  resume) resume "${3:?$usage}" ;;
  *)
    echo "hostile-canaries: unknown command $cmd" >&2
    exit 2
    ;;
esac
