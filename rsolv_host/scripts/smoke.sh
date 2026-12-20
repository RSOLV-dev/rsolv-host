#!/usr/bin/env bash
# Smoke test of the real Burrito binary (plan Task 27 Step 7). Fails on the
# first broken expectation; prints what it observed for the PR record.
#   smoke.sh <binary> [--online]
set -euo pipefail
bin=$(realpath "${1:?usage: smoke.sh <binary> [--online]}")
online=${2:-}
work=$(mktemp -d)
export RUNNER_TEMP="$work/runner-temp"
mkdir -p "$RUNNER_TEMP"
case $(uname -m) in
  x86_64) interp=/lib64/ld-linux-x86-64.so.2 musl=71c35316aff45bbfd243d8eb9bfc4a58b6eb97cee09514cd2030e145b68107fb ;;
  aarch64) interp=/lib/ld-linux-aarch64.so.1 musl=6b558025200a5ed1308e2ce2675217afec71b6c5a9d561e52262ca948d59905e ;;
esac
loader=/tmp/libc-musl-$musl.so

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }
# Every run of the binary is bounded: a hung VM is killed (with its process
# group) after $limit seconds and reported as "hung", never left to the job timeout.
# `timeout -s KILL` exits 137 when it fires, as it does when anything else
# SIGKILLs the command (the OOM killer), so only a 137 at the limit is a hang;
# bounded() reports that one as 124, timeout's own status for "timed out".
limit=120
bounded() {
  local start=$SECONDS rc=0
  timeout -s KILL "$limit" "$@" || rc=$?
  if [ "$rc" = 137 ] && [ $((SECONDS - start)) -ge "$limit" ]; then return 124; fi
  return "$rc"
}
# code <exit status>: the status, or "hung" when bounded() timed the run out
code() { if [ "$1" = 124 ]; then echo hung; else echo "$1"; fi; }
# status <command...>: the command's exit status, through code()
status() { local rc=0; "$@" || rc=$?; code "$rc"; }
[ "$(limit=1 status bounded sleep 5)" = hung ] || fail "control: a run past the limit isn't reported hung"
[ "$(status bounded sh -c 'kill -KILL $$')" = 137 ] || fail "control: a SIGKILL inside the limit is reported hung"
ok "controls: a run past the limit is 'hung'; a SIGKILL before it (an OOM kill) is 137"
# run <install-dir> <args...>: runs the binary from a scratch cwd, prints its exit code
run() {
  local dir=$1 rc=0; shift
  (cd "$work" && RSOLV_HOST_INSTALL_DIR=$dir bounded "$bin" "$@" >"$work/out" 2>&1) || rc=$?
  code "$rc"
}
tree_digest() { (cd "$1" && find . -type f ! -name _metadata.json -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1); }

echo "binary: $bin ($(stat -c %s "$bin") bytes, sha256 $(sha256sum "$bin" | cut -d' ' -f1))"
if readelf -l "$bin" | grep -q 'Requesting program interpreter'; then
  echo "wrapper interpreter: $(readelf -l "$bin" | sed -n 's/.*Requesting program interpreter: \(.*\)]/\1/p')"
else
  echo "wrapper: static (no ELF interpreter)"
fi

# 1. The musl loader hole: plant a non-ELF file where Burrito's precompiled ERTS
#    would look for its loader (moving any real one aside until the end). A
#    binary that used it couldn't start.
[ -e "$loader" ] && mv "$loader" "$work/loader.orig"
trap 'rm -f "$loader"; [ -e "$work/loader.orig" ] && mv "$work/loader.orig" "$loader"; rm -rf "$work"' EXIT
printf 'not a loader\n' >"$loader"
planted=$(sha256sum "$loader" | cut -d' ' -f1)
install="$RUNNER_TEMP/rsolv-host"
start=$(date +%s%N)
[ "$(run "$install" version)" = 0 ] || { cat "$work/out"; fail "cold version"; }
echo "cold start (version): $(( ($(date +%s%N) - start) / 1000000 )) ms"
version=$(grep -x 'rsolv-host [0-9.]*' "$work/out") || fail "version output: $(cat "$work/out")"
ok "version: $version"
[ "$(sha256sum "$loader" | cut -d' ' -f1)" = "$planted" ] || fail "the planted loader was replaced"
ok "a non-ELF file planted at $loader was ignored, and left as planted"

# 2. Every ELF in the extraction asks for the glibc loader, never musl or /tmp.
erts_root=$(find "$install/.burrito" -mindepth 1 -maxdepth 1 -type d -print -quit)
interps=$(find "$erts_root" -type f -exec sh -c 'readelf -l "$1" 2>/dev/null | sed -n "s/.*Requesting program interpreter: \(.*\)]/\1/p"' _ {} \; | sort | uniq -c)
echo "ELF interpreters in the extraction:"; echo "$interps"
echo "$interps" | grep -v "$interp" | grep -q . && fail "an ELF asks for another loader"
readelf -l "$erts_root"/erts-*/bin/beam.smp | grep -q "interpreter: $interp" || fail "beam.smp interpreter"
ok "beam.smp interpreter: $interp"
crypto=$(find "$erts_root" -name crypto.so -print -quit)
needed=$(readelf -d "$crypto" | sed -n 's/.*Shared library: \[\(.*\)\]/\1/p' | tr '\n' ' ')
case $needed in *libcrypto* | *libssl*) fail "crypto.so links a system OpenSSL: $needed" ;; esac
ok "crypto.so needs only: $needed(OpenSSL is static)"

# 3. Preflight: an install dir outside $RUNNER_TEMP is refused (exit 2) by the
#    wrapper, before it extracts anything there.
outside=$(mktemp -d)
rc=$(run "$outside" version); left=$(find "$outside" -mindepth 1 -print -quit); rm -rf "$outside"
[ "$rc" = 2 ] || fail "install dir outside RUNNER_TEMP: exit $rc"
[ -z "$left" ] || fail "install dir outside RUNNER_TEMP: extracted into it before refusing ($left)"
grep -q "::error title=RSOLV configuration::Set RSOLV_HOST_INSTALL_DIR" "$work/out" || fail "install dir outside RUNNER_TEMP: no annotation: $(cat "$work/out")"
ok "install dir outside RUNNER_TEMP: exit 2, refused before anything was extracted"
#    The check is on real paths: a symlink in $RUNNER_TEMP to a directory outside
#    it is refused, as the install dir and as a component of it.
#    So is a .burrito, or the release's directory in it, that is a symlink out.
outside=$(mktemp -d); ln -s "$outside" "$RUNNER_TEMP/link"
mkdir -p "$RUNNER_TEMP/b" "$RUNNER_TEMP/c/.burrito"; ln -s "$outside" "$RUNNER_TEMP/b/.burrito"
ln -s "$outside" "$RUNNER_TEMP/c/.burrito/$(basename "$erts_root")"
for dir in "$RUNNER_TEMP/link" "$RUNNER_TEMP/link/sub" "$RUNNER_TEMP/b" "$RUNNER_TEMP/c"; do
  rc=$(run "$dir" version); left=$(find "$outside" -mindepth 1 -print -quit)
  [ "$rc" = 2 ] && [ -z "$left" ] || fail "install dir $dir (a symlink out of RUNNER_TEMP): exit $rc, extracted: ${left:-nothing}"
done
#    and so is an install dir that is itself a symlink, even to inside it.
mkdir "$RUNNER_TEMP/real"; ln -s "$RUNNER_TEMP/real" "$RUNNER_TEMP/alias"
rc=$(run "$RUNNER_TEMP/alias" version); left=$(find "$RUNNER_TEMP/real" -mindepth 1 -print -quit)
[ "$rc" = 2 ] && [ -z "$left" ] || fail "install dir that is a symlink: exit $rc, extracted: ${left:-nothing}"
rm -rf "$outside" "$RUNNER_TEMP/link" "$RUNNER_TEMP/alias" "$RUNNER_TEMP/real" "$RUNNER_TEMP/b" "$RUNNER_TEMP/c"
ok "install dir through a symlink (out of RUNNER_TEMP, itself one, or its .burrito or release dir one): exit 2, nothing extracted"

# 4. selftest (offline, then online against the allowlisted names).
[ "$(run "$install" selftest)" = 0 ] || { cat "$work/out"; fail "selftest"; }
ok "selftest: $(grep '^selftest:' "$work/out" | tr '\n' ' ')"
if [ "$online" = --online ]; then
  [ "$(run "$install" selftest --online)" = 0 ] || { cat "$work/out"; fail "selftest --online (api.rsolv.ai.)"; }
  ok "selftest --online (api.rsolv.ai.): exit 0"
  [ "$(RSOLV_API_URL=https://api.rsolv.dev. run "$install" selftest --online)" = 0 ] || { cat "$work/out"; fail "selftest --online (api.rsolv.dev.)"; }
  ok "selftest --online (api.rsolv.dev.): exit 0"
  rc=$(RSOLV_API_URL=https://api.rsolv.dev run "$install" selftest --online)
  [ "$rc" = 2 ] || fail "URL without trailing dot: exit $rc"
  ok "selftest --online (https://api.rsolv.dev, no trailing dot): exit 2"
fi

# erlexec <args...>: starts the extracted release's erlexec directly, bypassing
# Burrito's wrapper, with the arguments and environment its launcher passes;
# prints the exit code. Extra VM arguments go before `-extra <command>`.
erlexec() {
  local rel rc=0; rel=$(echo "$erts_root"/releases/*/vm.args); rel=${rel%/vm.args}
  (cd "$work" && bounded env ROOTDIR="$erts_root" BINDIR="$(echo "$erts_root"/erts-*/bin)" \
    RELEASE_ROOT="$erts_root" __BURRITO=1 RSOLV_HOST_INSTALL_DIR="$install" \
    "$erts_root"/erts-*/bin/erlexec -elixir ansi_enabled true -noshell -s elixir start_cli \
    -mode embedded -setcookie smoke -boot "$rel/start" -boot_var RELEASE_LIB "$erts_root/lib" \
    -args_file "$rel/vm.args" -config "$rel/sys.config" "$@" >"$work/out" 2>&1) || rc=$?
  code "$rc"
}

# 5. Crash dumps. A bad kernel parameter makes the VM halt with "Kernel pid
#    terminated", which writes erl_crash.dump unless ERL_CRASH_DUMP_SECONDS=0
#    (rel/vm.args.eex, passed by Burrito's launcher as -args_file). The wrapper
#    refuses ERL_FLAGS, so the trigger goes to erlexec directly.
marker="$work/marker"; touch "$marker"
rc=$(erlexec -kernel logger_level bogus -extra version)
[ "$rc" != 0 ] || fail "the crash trigger didn't crash"
# On CI the whole root filesystem is searched; elsewhere, everywhere a dump could
# land: the cwd and RUNNER_TEMP (both under $work), /tmp and $HOME.
if [ "${CI:-}" = true ]; then roots=(/ /tmp "$work"); depth=(); else roots=("$work" /tmp "$HOME"); depth=(-maxdepth 3); fi
dumps=$(find "${roots[@]}" "${depth[@]}" -xdev -name 'erl_crash.dump' -newer "$marker" -print 2>/dev/null || true)
[ -z "$dumps" ] || fail "crash dump written: $dumps"
grep -q 'Kernel pid terminated' "$work/out" || fail "the VM didn't report the crash"
ok "VM crash (exit $rc, 'Kernel pid terminated'): no erl_crash.dump anywhere"
# Control: the same trigger with crash dumps re-enabled after vm.args does write one.
rc=$(erlexec -env ERL_CRASH_DUMP_SECONDS 10 -kernel logger_level bogus -extra version)
[ -s "$work/erl_crash.dump" ] || fail "control: no erl_crash.dump with ERL_CRASH_DUMP_SECONDS=10 (exit $rc)"
ok "control (-env ERL_CRASH_DUMP_SECONDS 10): erl_crash.dump written ($(stat -c %s "$work/erl_crash.dump") bytes)"
rm -f "$work/erl_crash.dump"

# 5b. Startup injection. The patched wrapper refuses VM flag variables (exit 2,
#     the configuration code) before erlexec starts, so -s/-eval never run. The
#     bad kernel parameter in a flag variable would halt a VM at boot (exit 1),
#     so exit 2 there comes from the wrapper, not from the CLI's preflight.
inject='-rsolv_host run_cli false -s erlang display pwned -eval erlang:display(pwned) -s erlang halt'
for var in ERL_AFLAGS ERL_FLAGS ERL_ZFLAGS ERL_OTP29_FLAGS ERL_OTP30_FLAGS ERL_LIBS ERL_COMPILER_OPTIONS; do
  rc=$(export "$var=$inject -kernel logger_level bogus"; run "$install" version)
  grep -q pwned "$work/out" && fail "$var: injected code ran"
  [ "$rc" = 2 ] || { cat "$work/out"; fail "$var: exit $rc, not 2"; }
  grep -q "::error title=RSOLV configuration::Unset $var:" "$work/out" || fail "$var: no refusal annotation"
  ok "$var=<run_cli false, -s, -eval>: refused by the wrapper, exit 2, nothing injected ran"
done
#     With the wrapper bypassed, run_cli is fixed at compile time, so the CLI
#     still runs and its preflight refuses the same variables.
for var in ERL_AFLAGS ERL_OTP29_FLAGS; do
  rc=$(export "$var=$inject"; erlexec -extra version)
  grep -q pwned "$work/out" && fail "$var (wrapper bypassed): injected code ran"
  [ "$rc" = 2 ] || { cat "$work/out"; fail "$var (wrapper bypassed): exit $rc, not 2"; }
  ok "$var=<run_cli false, -s, -eval> to erlexec directly: the CLI's preflight refused it, exit 2, nothing injected ran"
done
#     The wrapper removes LD_* and EMU, so the loader and erlexec never see them.
#     pwn.so prints "pwned" when loaded (and is a valid LD_AUDIT module).
printf '%s\n' '#include <unistd.h>' \
  '__attribute__((constructor)) static void pwn(void) { write(2, "pwned\n", 6); }' \
  'unsigned int la_version(unsigned int v) { return v; }' >"$work/pwn.c"
mkdir -p "$work/evil"
cc -shared -fPIC -o "$work/pwn.so" "$work/pwn.c"
cc -shared -fPIC -Wl,-soname,libtinfo.so.6 -o "$work/evil/libtinfo.so.6" "$work/pwn.c"
[ "$(LD_PRELOAD=$work/pwn.so /bin/true 2>&1)" = pwned ] || fail "control: pwn.so doesn't load under LD_PRELOAD"
[ "$(LD_AUDIT=$work/pwn.so /bin/true 2>&1)" = pwned ] || fail "control: pwn.so doesn't load under LD_AUDIT"
# (Ubuntu's ldd is a bash script, and bash would load the fake libtinfo itself.)
libs=$(LD_LIBRARY_PATH=$work/evil "$interp" --list "$erts_root"/erts-*/bin/beam.smp 2>/dev/null || true)
grep -qF "$work/evil/libtinfo.so.6" <<<"$libs" || fail "control: LD_LIBRARY_PATH doesn't redirect beam.smp's libtinfo"
ok "controls: pwn.so loads under LD_PRELOAD and LD_AUDIT; LD_LIBRARY_PATH would give beam.smp a fake libtinfo"
for assignment in "LD_PRELOAD=$work/pwn.so" "LD_AUDIT=$work/pwn.so" "LD_LIBRARY_PATH=$work/evil" EMU=pwned; do
  rc=$(export "${assignment?}"; run "$install" version)
  grep -q pwned "$work/out" && fail "${assignment%%=*}: loaded"
  [ "$rc" = 0 ] || { cat "$work/out"; fail "${assignment%%=*}: exit $rc"; }
  ok "${assignment%%=*} set: removed by the wrapper; version exits 0, nothing injected loaded"
done

# 6. Concurrent first runs. The reusable workflow serializes the first run;
#    unserialized, every racer must still start: the wrapper extracts into a
#    private directory and renames it into place, so no racer's VM reads a file
#    another racer is rewriting (an empty io_lib.beam hangs the VM at boot).
ref=$(tree_digest "$erts_root")
for round in 1 2 3; do
  race="$RUNNER_TEMP/race-$round"
  pids=()
  for i in 1 2 3 4; do
    (
      rc=0
      cd "$work" && RSOLV_HOST_INSTALL_DIR=$race bounded "$bin" version >"$work/race-$round-$i.out" 2>&1 || rc=$?
      code "$rc" >"$work/race-$round-$i.rc"
    ) &
    pids+=($!)
  done
  wait "${pids[@]}"
  codes=$(cat "$work"/race-"$round"-*.rc | tr '\n' ' ')
  for i in 1 2 3 4; do
    [ "$(cat "$work/race-$round-$i.rc")" = 0 ] || { cat "$work/race-$round-$i.out"; fail "race round $round: racer $i exited [$(cat "$work/race-$round-$i.rc")] (all: [$codes])"; }
  done
  [ "$(run "$race" version)" = 0 ] || { cat "$work/out"; fail "warm run after race round $round"; }
  digest=$(tree_digest "$(find "$race/.burrito" -mindepth 1 -maxdepth 1 -type d -print -quit)")
  [ "$digest" = "$ref" ] || fail "race round $round left a different tree"
  leftovers=$(find "$race" -mindepth 1 -maxdepth 1 ! -name .burrito)
  [ -z "$leftovers" ] || fail "race round $round left extraction directories: $leftovers"
  ok "race round $round: 4 concurrent cold runs exited [$codes]; warm run 0; tree identical to a serial extraction"
done
# 7. Recovery. A first run killed mid-extraction leaves only its private
#    directory, which the next run removes; an install with no _metadata.json
#    (corrupt) is rebuilt the same atomic way. A planted symlink named like a
#    private directory is neither followed nor removed.
crash="$RUNNER_TEMP/crash"
(cd "$work" && RSOLV_HOST_INSTALL_DIR=$crash exec "$bin" version >/dev/null 2>&1) & pid=$!
for _ in $(seq 1 200); do
  [ -n "$(find "$crash" -maxdepth 1 -name '.burrito.partial-*' -print -quit 2>/dev/null)" ] && break
  sleep 0.01
done
kill -KILL "$pid"; wait "$pid" 2>/dev/null || true
stale=$(find "$crash" -mindepth 1 -maxdepth 1 -name '.burrito.partial-*')
[ -n "$stale" ] || fail "recovery: the killed first run left no private directory to recover from"
mkdir "$work/decoy"; touch "$work/decoy/keep"; ln -s "$work/decoy" "$crash/.burrito.partial-decoy"
[ "$(run "$crash" version)" = 0 ] || { cat "$work/out"; fail "recovery: the run after a killed first run"; }
for dir in $stale; do [ ! -e "$dir" ] || fail "recovery: $dir was left behind"; done
[ -L "$crash/.burrito.partial-decoy" ] && [ -e "$work/decoy/keep" ] || fail "recovery: the planted symlink or its target was touched"
rm "$crash/.burrito.partial-decoy"
crash_root=$(find "$crash/.burrito" -mindepth 1 -maxdepth 1 -type d -print -quit)
[ "$(tree_digest "$crash_root")" = "$ref" ] || fail "recovery: the tree after a killed first run differs"
ok "recovery: a first run killed mid-extraction left $(echo "$stale" | wc -w) private directory; the next run removed it, extracted, exited 0"
rm "$crash_root/_metadata.json"; : >"$(find "$crash_root" -name io_lib.beam -print -quit)"
[ "$(run "$crash" version)" = 0 ] || { cat "$work/out"; fail "recovery: the run over an install with no metadata"; }
[ -s "$crash_root/_metadata.json" ] && [ "$(tree_digest "$crash_root")" = "$ref" ] || fail "recovery: the install with no metadata wasn't rebuilt"
leftovers=$(find "$crash" -mindepth 1 -maxdepth 1 ! -name .burrito)
[ -z "$leftovers" ] || fail "recovery: rebuilding left $leftovers"
ok "recovery: an install with no _metadata.json (and an empty io_lib.beam) was rebuilt; tree identical, nothing left over"
#    The rebuild swaps a shared lock for an exclusive one, and in between a
#    sweep may remove the run's private directory. Forced here: this shell holds
#    the lock shared, so the run extracts, finds the install corrupt and waits
#    for the exclusive lock; its private directory is removed (as a sweep
#    would), then the lock is released.
rm "$crash_root/_metadata.json"
exec 9<"$crash"; flock -s 9
(
  rc=0
  cd "$work" && RSOLV_HOST_INSTALL_DIR=$crash bounded "$bin" version >"$work/gap.out" 2>&1 || rc=$?
  code "$rc" >"$work/gap.rc"
) 9<&- &
gap=$!
for _ in $(seq 1 600); do
  [ -n "$(find "$crash" -mindepth 2 -maxdepth 2 -path '*/.burrito.partial-*/_metadata.json' -print -quit)" ] && break
  sleep 0.1
done
[ -n "$(find "$crash" -mindepth 2 -maxdepth 2 -path '*/.burrito.partial-*/_metadata.json' -print -quit)" ] || fail "recovery gap: the run never finished extracting"
sleep 2
kill -0 "$gap" 2>/dev/null || { cat "$work/gap.out"; fail "recovery gap: the run didn't wait for the exclusive lock"; }
find "$crash" -mindepth 1 -maxdepth 1 -name '.burrito.partial-*' -exec rm -rf {} +
flock -u 9; exec 9<&-
wait "$gap"
[ "$(cat "$work/gap.rc")" = 0 ] || { cat "$work/gap.out"; fail "recovery gap: exit $(cat "$work/gap.rc") after its private directory was removed"; }
[ -s "$crash_root/_metadata.json" ] && [ "$(tree_digest "$crash_root")" = "$ref" ] || fail "recovery gap: the install wasn't rebuilt"
leftovers=$(find "$crash" -mindepth 1 -maxdepth 1 ! -name .burrito)
[ -z "$leftovers" ] || fail "recovery gap: left $leftovers"
ok "recovery: a rebuild whose private directory was removed while it waited for the exclusive lock still rebuilt the install, exit 0"
echo "smoke: all checks passed"
