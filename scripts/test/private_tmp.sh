#!/bin/sh
# Runs a command with a private TMPDIR so parallel ctest processes never share
# std::filesystem::temp_directory_path(). Not exec'd, so the directory is removed on exit.
#
# A test listing (--gtest_list_tests: ctest's discovery, which gives it a few seconds) still running 2 s and 4 s after
# its start writes to stderr what the process and the machine are doing then (Linux; nothing elsewhere, and nothing
# for a listing that ends sooner). Discovery reads the listing's stdout alone, so these lines reach the job's log
# whole, even when the time limit then kills this script.
set -eu

base="${TMPDIR:-/tmp}"
TMPDIR="$(mktemp -d "${base%/}/pp-test.XXXXXX")"
export TMPDIR

child=""
watcher=""
cleanup() {
  # Waited for, so a shell that reports jobs ended by a signal (bash) has none to report.
  if [ -n "$watcher" ]; then
    { kill -KILL "$watcher" && wait "$watcher"; } 2>/dev/null || true
  fi
  rm -rf "$TMPDIR"
}
trap cleanup EXIT
trap '[ -z "$child" ] || kill -TERM "$child" 2>/dev/null; exit 143' TERM
trap '[ -z "$child" ] || kill -INT "$child" 2>/dev/null; exit 130' INT

listing=false
for arg in "$@"; do
  if [ "$arg" = "--gtest_list_tests" ]; then
    listing=true
  fi
done

# One sample of a listing that has not ended: its state, its threads' states, and the machine's load, memory and
# writeback.
sample() {
  pid=$1 at=$2 what=$3
  echo "pp-test: ${what} is still listing its tests ${at} s after its start (pid ${pid}):"
  echo "  process: $(grep -E '^(State|VmRSS|Threads|voluntary_ctxt_switches|nonvoluntary_ctxt_switches):' \
    "/proc/${pid}/status" 2>/dev/null | tr -s ' \t' ' ' | paste -sd ';' -)"
  states=""
  for task in /proc/"${pid}"/task/*; do
    if [ -r "${task}/stat" ]; then
      st=$(sed 's/^.*) //' "${task}/stat" | cut -d' ' -f1)
      wchan=$(cat "${task}/wchan" 2>/dev/null || true)
      states="${states} ${st}:${wchan:-?}"
    fi
  done
  echo "  threads (state:wait):${states:- none}"
  echo "  load: $(cat /proc/loadavg)"
  for p in cpu io memory; do
    if [ -r "/proc/pressure/${p}" ]; then
      echo "  pressure ${p}: $(paste -sd ' ' "/proc/pressure/${p}")"
    fi
  done
  echo "  memory: $(grep -E '^(MemAvailable|Dirty|Writeback):' /proc/meminfo | tr -s ' ' | paste -sd ';' -)"
  echo "  top CPU:"
  ps -eo pid=,stat=,pcpu=,rss=,comm= --sort=-pcpu 2>/dev/null | head -n 5 | sed 's/^/    /'
  echo "  kernel $(uname -r); cores $(nproc 2>/dev/null || echo '?');" \
    "mmap_rnd_bits $(cat /proc/sys/vm/mmap_rnd_bits 2>/dev/null || echo 'unreadable')"
}

# Samples at 2 s and 4 s while the listing lives. Its stdout is /dev/null and it writes to stderr only; it ends with
# the listing or after the second sample, whichever is first. This script stops it with KILL: a shell holding a trap
# for TERM may finish its sleep first, and it holds the listing's stderr all that time. Its sleep holds none of the
# pipes, so one left running keeps nothing waiting on them.
watch_listing() {
  for at in 2 4; do
    sleep 2 </dev/null >/dev/null 2>&1
    kill -0 "$1" 2>/dev/null || exit 0
    sample "$1" "$at" "$2" >&2
  done
}

"$@" &
child=$!
if [ "$listing" = true ] && [ -r /proc/loadavg ]; then
  watch_listing "$child" "${1##*/}" >/dev/null &
  watcher=$!
fi
# Exit code of the child is propagated; a trapped signal interrupts `wait`.
rc=0
wait "$child" || rc=$?
exit "$rc"
