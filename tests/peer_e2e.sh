#!/usr/bin/env bash
# End-to-end test of `nat_check peer`: two processes on this host swap codes
# the way two people would (A reads B's code from stdin, B gets A's code with
# --code) and must reach each other. Both sides share a public IP here, so the
# LAN path is used. Needs internet access (STUN).
#
#   tests/peer_e2e.sh build/nat_check [extra peer options...]
set -euo pipefail

BIN=$(realpath "$1"); shift
OUT=$(mktemp -d)
trap 'exec 3>&- 2>/dev/null || true; kill $(jobs -p) 2>/dev/null || true; rm -rf "$OUT"' EXIT

waitcode() { # file
	for _ in $(seq 300); do
		grep -q "Your code" "$1" 2>/dev/null && { grep -o 'NC1-[0-9A-Z-]*' "$1" | head -1; return; }
		sleep 0.1
	done
	echo "timed out waiting for a code in $1" >&2; cat "$1" >&2; exit 1
}

mkfifo "$OUT/a.in"
"$BIN" peer --no-detect --pings 10 --punch-time 20 --json "$@" \
	< "$OUT/a.in" > "$OUT/a.json" 2> "$OUT/a.err" &
APID=$!
exec 3> "$OUT/a.in"
ACODE=$(waitcode "$OUT/a.err")

"$BIN" peer --no-detect --pings 10 --punch-time 20 --json --code "$ACODE" "$@" \
	> "$OUT/b.json" 2> "$OUT/b.err" &
BPID=$!
BCODE=$(waitcode "$OUT/b.err")
echo "$BCODE" >&3

rc=0
wait $APID || rc=$?
wait $BPID || rc=$?
for side in a b; do
	echo "── $side ──"
	cat "$OUT/$side.json"
	grep -q '"connected": true' "$OUT/$side.json" || { echo "side $side did not connect" >&2; cat "$OUT/$side.err" >&2; rc=1; }
done
exit $rc
