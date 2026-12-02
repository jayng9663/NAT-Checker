#!/usr/bin/env bash
# End-to-end test of `nat_check group` on this host, in both modes:
#   1. with an introduction server (`nat_check serve` on 127.0.0.1)
#   2. without one (the host coordinates, joiners use its NC1- group code)
# Three members each time, all staying for a fixed time (--duration); the
# host's last status must show every pair connected and measured.
# Needs internet access (STUN).
#
#   tests/group_e2e.sh build/nat_check [extra group options...]
set -euo pipefail

BIN=$(realpath "$1"); shift
OUT=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$OUT"' EXIT
OPTS=(--no-detect --punch-time 10 --no-color "$@")

waitfor() { # file pattern
	for _ in $(seq 300); do
		grep -q -- "$2" "$1" 2>/dev/null && return
		sleep 0.1
	done
	echo "timed out waiting for '$2' in $1" >&2; cat "$1" >&2; exit 1
}

check() { # mode-name
	local f="$OUT/host.json"
	if ! grep -q '"allConnected": true' "$f" || ! grep -q '"rttAbMs": [0-9]' "$f" \
		|| [ "$(grep -c '"label"' "$f")" != 3 ]; then
		echo "$1: the host did not see three members with every pair connected" >&2
		cat "$OUT"/*.json "$OUT"/*.err >&2
		return 1
	fi
	echo "$1: three members, every pair connected and measured"
	rm -f "$OUT"/*.json "$OUT"/*.err
}

run() { # mode-name, then the host's extra args; joiners get JOIN_ARGS
	"$BIN" group "${OPTS[@]}" --json --duration 20 -n host "${@:2}" \
		< /dev/null > "$OUT/host.json" 2> "$OUT/host.err" &
	local hpid=$!
	waitfor "$OUT/host.err" "$CODE_PATTERN"
	local code
	code=$(grep -o -- "$CODE_GREP" "$OUT/host.err" | head -1 | awk '{print $NF}')
	local pids=()
	for n in b c; do
		"$BIN" group "${OPTS[@]}" --json --duration 25 -n "$n" "${JOIN_ARGS[@]}" --join "$code" \
			< /dev/null > "$OUT/$n.json" 2> "$OUT/$n.err" &
		pids+=($!)
	done
	wait "$hpid" || true
	for p in "${pids[@]}"; do wait "$p" || true; done
	check "$1"
}

# 1. Through an introduction server.
PORT=$((20000 + RANDOM % 20000))
"$BIN" serve -l "$PORT" > "$OUT/server.log" 2>&1 &
waitfor "$OUT/server.log" "Listening"
CODE_PATTERN="Room code" CODE_GREP="Room code *: *[0-9A-Z-]*" JOIN_ARGS=(-S "127.0.0.1:$PORT")
run "server" -S "127.0.0.1:$PORT"

# 2. Without a server.
CODE_PATTERN="Group code" CODE_GREP="NC1-[0-9A-Z-]*" JOIN_ARGS=()
run "server-less"
