#!/usr/bin/env bash
#
# e2e_remote.sh — end-to-end ICMP chat test over the LAN (direct mode).
#
# The full receive path needs a raw ICMP socket, so this script must run as
# root (sudo). Every host must run Linux: the macOS kernel answers echo requests
# itself and never passes them to a listener.
#
# Usage:
#   # Single-host self-delivery test (validates the receive path on one host):
#   sudo scripts/e2e_remote.sh <this-host-lan-ip> <name>
#
#   # Two-host test (run on host A; drives host B over ssh):
#   sudo scripts/e2e_remote.sh <host-b-ip> <name-A> <user@host-b>
#
# The two-host test needs Go on host B, ssh to it without a prompt as root, and
# sudo there without a password.
#
# It builds icmpchat and runs two rounds, one in cleartext and one with --key.
# Each round sends a short message and a long chunked one (in both directions
# with two hosts) and looks for them in the receiver's log. Exits non-zero on
# any failure.
set -euo pipefail

PEER="${1:?usage: e2e_remote.sh <peer-ip> <name> [user@host]}"
NAME="${2:?provide a name}"
REMOTE="${3:-}"
KEY="e2e-shared-key"

if [ "$(uname -s)" != "Linux" ]; then
  echo "e2e_remote.sh: direct mode can only receive on Linux" >&2
  exit 2
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
REMOTE_WORK=""
cleanup() {
  # Closing the inputs ends any chat that is still running.
  exec 3>&- 4>&-
  [ -n "$(jobs -p)" ] && kill $(jobs -p) 2>/dev/null || true
  [ -n "$REMOTE_WORK" ] && ssh "$REMOTE" "rm -rf '$REMOTE_WORK'" || true
  rm -rf "$WORK"
}
trap cleanup EXIT

pass=0
fail=0

# wait_for <needle> <file>: succeeds once the file contains needle, or gives up
# after 15 seconds.
wait_for() {
  local _
  for _ in $(seq 75); do
    grep -qF -- "$1" "$2" 2>/dev/null && return 0
    sleep 0.2
  done
  return 1
}

check() {
  local desc="$1" needle="$2" file="$3"
  if wait_for "$needle" "$file"; then
    echo "  ✓ $desc"
    pass=$((pass + 1))
  else
    echo "  ✗ $desc (did not find '${needle:0:60}')"
    fail=$((fail + 1))
  fi
}

LONG="$(printf 'x%.0s' $(seq 2500))"

echo "== building icmpchat =="
( cd "$ROOT_DIR" && go build -o "$WORK/icmpchat" . )

# single_round <label> [client flags...]
single_round() {
  local label="$1" log="$WORK/$1.log" in="$WORK/$1.in" pid
  shift
  mkfifo "$in"
  "$WORK/icmpchat" --peer "$PEER" --name "$NAME" "$@" <"$in" >"$log" 2>&1 &
  pid=$!
  exec 3>"$in"
  wait_for "payload encryption:" "$log" || true
  printf '%s short from %s\n%s\n' "$label" "$NAME" "$LONG" >&3
  check "$label: short message self-delivered" "$NAME: $label short from $NAME" "$log"
  check "$label: chunked message self-delivered" "$NAME: $LONG" "$log"
  exec 3>&-
  wait "$pid" || true
}

# two_host_round <label> [client flags...]; the flags must not contain spaces.
two_host_round() {
  local label="$1" local_log="$WORK/$1.local.log" remote_log="$WORK/$1.remote.log"
  local local_in="$WORK/$1.local.in" remote_in="$WORK/$1.remote.in" local_pid remote_pid
  shift
  mkfifo "$local_in" "$remote_in"
  # Start each reader before opening its FIFO for writing: opening a FIFO blocks
  # until the other end is open too.
  ssh "$REMOTE" "sudo '$REMOTE_WORK/icmpchat' --peer '$LOCAL_IP' --name remote $*" \
    <"$remote_in" >"$remote_log" 2>&1 &
  remote_pid=$!
  exec 4>"$remote_in"
  "$WORK/icmpchat" --peer "$PEER" --name "$NAME" "$@" <"$local_in" >"$local_log" 2>&1 &
  local_pid=$!
  exec 3>"$local_in"
  wait_for "payload encryption:" "$remote_log" || true
  wait_for "payload encryption:" "$local_log" || true

  printf '%s short from local\n%s\n' "$label" "$LONG" >&3
  printf '%s short from remote\n%s\n' "$label" "$LONG" >&4
  check "$label: remote received short message" "$NAME: $label short from local" "$remote_log"
  check "$label: remote received chunked message" "$NAME: $LONG" "$remote_log"
  check "$label: local received short message" "remote: $label short from remote" "$local_log"
  check "$label: local received chunked message" "remote: $LONG" "$local_log"

  exec 3>&- 4>&-
  wait "$local_pid" "$remote_pid" || true
}

if [ -z "$REMOTE" ]; then
  echo "== single-host self-delivery (peer=$PEER) =="
  single_round cleartext
  single_round encrypted --key "$KEY"
  check "encrypted: client reports encryption on" "payload encryption: on" "$WORK/encrypted.log"
else
  # The address this host uses to reach the peer, which the remote client must
  # send to and accept messages from.
  LOCAL_IP="$(ip -4 route get "$PEER" | sed -n 's/.* src \([0-9.]*\).*/\1/p')"
  echo "== two-host mode (local=$NAME via $LOCAL_IP, remote via $REMOTE, peer=$PEER) =="
  # Build on the remote host, which may have a different architecture.
  REMOTE_WORK="$(ssh "$REMOTE" 'mktemp -d')"
  ( cd "$ROOT_DIR" && tar -cf - go.mod go.sum *.go internal ) |
    ssh "$REMOTE" "cd '$REMOTE_WORK' && tar -xf - && go build -o icmpchat ."
  two_host_round cleartext
  two_host_round encrypted --key "$KEY"
  check "encrypted: remote reports encryption on" "payload encryption: on" "$WORK/encrypted.remote.log"
  check "encrypted: local reports encryption on" "payload encryption: on" "$WORK/encrypted.local.log"
fi

echo
echo "== result: $pass passed, $fail failed =="
[ "$fail" -eq 0 ]
