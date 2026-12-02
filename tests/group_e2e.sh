#!/usr/bin/env bash
# End-to-end test of `nat_check group` on this host, in both modes:
#   1. with an introduction server (`nat_check serve` on 127.0.0.1)
#   2. without one (the host coordinates, joiners use its NC1- group code)
# Three members each time; the host presses Enter once both others joined.
# Every member must report every pair connected. Needs internet access (STUN).
#
#   tests/group_e2e.sh build/nat_check [extra group options...]
set -euo pipefail

BIN=$(realpath "$1"); shift
OUT=$(mktemp -d)
trap 'exec 3>&- 2>/dev/null || true; kill $(jobs -p) 2>/dev/null || true; rm -rf "$OUT"' EXIT
OPTS=(--no-detect --pings 10 --punch-time 20 --no-color "$@")

waitfor() { # file pattern
	for _ in $(seq 300); do
		grep -q -- "$2" "$1" 2>/dev/null && return
		sleep 0.1
	done
	echo "timed out waiting for '$2' in $1" >&2; cat "$1" >&2; exit 1
}

check() { # mode-name
	local rc=0
	for f in "$OUT"/*.json; do
		if ! grep -q '"allConnected": true' "$f"; then
			echo "$1: $(basename "$f") did not connect every pair" >&2
			cat "$f" "${f%.json}.err" >&2
			rc=1
		fi
	done
	[ "$rc" = 0 ] && echo "$1: all members connected every pair"
	rm -f "$OUT"/*.json "$OUT"/*.err "$OUT"/host.in
	return $rc
}

run() { # mode-name, then the host's extra args; joiners get JOIN_ARGS
	mkfifo "$OUT/host.in"
	"$BIN" group "${OPTS[@]}" --json -n host "${@:2}" \
		< "$OUT/host.in" > "$OUT/host.json" 2> "$OUT/host.err" &
	local hpid=$!
	exec 3> "$OUT/host.in"
	waitfor "$OUT/host.err" "$CODE_PATTERN"
	local code
	code=$(grep -o -- "$CODE_GREP" "$OUT/host.err" | head -1 | awk '{print $NF}')
	local pids=()
	for n in b c; do
		"$BIN" group "${OPTS[@]}" --json -n "$n" "${JOIN_ARGS[@]}" --join "$code" \
			< /dev/null > "$OUT/$n.json" 2> "$OUT/$n.err" &
		pids+=($!)
	done
	waitfor "$OUT/host.err" "\[3/8\]"
	echo >&3
	exec 3>&-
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
