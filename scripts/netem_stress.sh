#!/usr/bin/env bash
set -euo pipefail

export PATH="$PATH:/sbin:/usr/sbin"

IFACE="${IFACE:-lo}"
DELAY="${DELAY:-50ms}"
JITTER="${JITTER:-10ms}"
LOSS="${LOSS:-1%}"
DURATION="${DURATION:-15}"

DRY_RUN=0
RUN_BENCH=0
USER_CMD=()

usage() {
	cat <<'EOF'
Usage: netem_stress.sh [--dry-run] [--bench] [-- <command>...]

Applies temporary Linux tc netem network impairment on loopback (default: lo)
and guarantees cleanup via EXIT/INT/TERM trap.

Environment variables:
  IFACE      Network interface (default: lo)
  DELAY      Base one-way delay (default: 50ms)
  JITTER     Delay jitter (default: 10ms)
  LOSS       Packet loss percentage (default: 1%)
  DURATION   Stress duration in seconds or sleep/timeout spec (default: 15)

Options:
  --dry-run  Print tc commands and verify configuration without modifying qdisc or requiring root
  --bench    Run Go benchmarks (./bench/...) under netem impairment
  -h, --help Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
	case "$1" in
	--dry-run)
		DRY_RUN=1
		shift
		;;
	--bench)
		RUN_BENCH=1
		shift
		;;
	-h | --help)
		usage
		exit 0
		;;
	--)
		shift
		USER_CMD=("$@")
		break
		;;
	*)
		echo "Error: unknown argument: $1" >&2
		usage >&2
		exit 2
		;;
	esac
done

QDISC_APPLIED=0

cleanup() {
	local rc=$?
	if [[ "$DRY_RUN" -eq 1 ]]; then
		echo "[dry-run] trap cleanup: tc qdisc del dev \"$IFACE\" root"
		exit "$rc"
	fi
	if [[ "$QDISC_APPLIED" -eq 1 ]]; then
		tc qdisc del dev "$IFACE" root 2>/dev/null || true
		QDISC_APPLIED=0
		echo "Cleaned up netem qdisc on $IFACE"
	fi
	exit "$rc"
}

trap cleanup EXIT INT TERM

has_cap_net_admin() {
	if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
		return 0
	fi
	if [[ -r /proc/self/status ]]; then
		local cap_eff_hex
		cap_eff_hex="$(awk '/^CapEff:/ {print $2}' /proc/self/status)"
		if [[ -n "$cap_eff_hex" ]]; then
			local cap_eff=$((16#$cap_eff_hex))
			if (((cap_eff & (1 << 12)) != 0)); then
				return 0
			fi
		fi
	fi
	return 1
}

if [[ "$(uname -s)" != "Linux" ]]; then
	if [[ "$DRY_RUN" -eq 1 ]]; then
		echo "[dry-run] warning: tc netem requires Linux (current OS: $(uname -s))"
	else
		echo "Error: tc netem stress testing is only supported on Linux" >&2
		exit 1
	fi
fi

TC_BIN="$(command -v tc || true)"
if [[ -z "$TC_BIN" ]]; then
	if [[ "$DRY_RUN" -eq 1 ]]; then
		echo "[dry-run] warning: 'tc' binary not found in PATH"
		TC_BIN="tc"
	else
		echo "Error: 'tc' (iproute2) is required but was not found in PATH" >&2
		exit 1
	fi
fi

if [[ "$DRY_RUN" -eq 0 ]] && ! has_cap_net_admin; then
	echo "Error: root privileges or CAP_NET_ADMIN are required to configure tc qdisc on $IFACE" >&2
	echo "Hint: run with sudo or pass --dry-run to inspect commands without root." >&2
	exit 1
fi

NETEM_ARGS=(delay "$DELAY")
if [[ -n "$JITTER" && "$JITTER" != "0" && "$JITTER" != "0ms" ]]; then
	NETEM_ARGS+=("$JITTER")
fi
if [[ -n "$LOSS" && "$LOSS" != "0" && "$LOSS" != "0%" ]]; then
	NETEM_ARGS+=(loss "$LOSS")
fi

echo "netem config: iface=$IFACE delay=$DELAY jitter=$JITTER loss=$LOSS duration=$DURATION"

if [[ "$DRY_RUN" -eq 1 ]]; then
	echo "[dry-run] tc=$TC_BIN"
	echo "[dry-run] apply: $TC_BIN qdisc add dev \"$IFACE\" root netem ${NETEM_ARGS[*]}"
	if [[ "$RUN_BENCH" -eq 1 ]]; then
		echo "[dry-run] exec: timeout \"$DURATION\" go test -bench=. -benchmem -benchtime=200ms -run='^$' ./bench/..."
	elif [[ ${#USER_CMD[@]} -gt 0 ]]; then
		echo "[dry-run] exec: timeout \"$DURATION\" ${USER_CMD[*]}"
	else
		echo "[dry-run] hold: sleep \"$DURATION\""
	fi
	exit 0
fi

if "$TC_BIN" qdisc show dev "$IFACE" | grep -q "qdisc netem"; then
	echo "Error: a netem qdisc is already present on $IFACE; remove it first with: tc qdisc del dev \"$IFACE\" root" >&2
	exit 1
fi

"$TC_BIN" qdisc add dev "$IFACE" root netem "${NETEM_ARGS[@]}"
QDISC_APPLIED=1
echo "Applied netem qdisc on $IFACE: ${NETEM_ARGS[*]}"

if [[ "$RUN_BENCH" -eq 1 ]]; then
	timeout "$DURATION" go test -bench=. -benchmem -benchtime=200ms -run='^$' ./bench/...
elif [[ ${#USER_CMD[@]} -gt 0 ]]; then
	timeout "$DURATION" "${USER_CMD[@]}"
else
	echo "Holding netem impairment for ${DURATION} (press Ctrl+C to abort and clean up)..."
	sleep "$DURATION"
fi
