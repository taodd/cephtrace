#!/bin/bash
#
# End-to-end functional test for rgwtrace.
#
# Always checks CLI validation (invalid args rejected, --help/--version/
# --list-embedded/--list succeed).  By default it then delegates full cluster
# provisioning and live tracing to tests/functional-test-cephadm-rgw.sh for
# the given release (default: squid).  Pass --existing with RGW_PID (and
# optional TRACE_SECONDS / RGW_DWARF_JSON / S3_ENDPOINT) to skip cluster setup
# and verify against an already-running radosgw.
#
# Usage:
#   sudo ./tests/functional-test-rgwtrace.sh [squid|tentacle|umbrella]
#   sudo ./tests/functional-test-rgwtrace.sh --existing

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
RGWTRACE="$PROJECT_ROOT/rgwtrace"

# shellcheck source=lib/log.sh
source "$SCRIPT_DIR/lib/log.sh"
# shellcheck source=lib/verify-trace-output.sh
source "$SCRIPT_DIR/lib/verify-trace-output.sh"

[ -x "$RGWTRACE" ] || { err "rgwtrace not built (run 'make rgwtrace' first)"; exit 1; }

info "=== Checking rgwtrace CLI validation ==="
"$RGWTRACE" --version >/dev/null
"$RGWTRACE" --help >/dev/null
"$RGWTRACE" --list-embedded >/dev/null
"$RGWTRACE" --list >/dev/null

for bad_args in \
    "-t 0" \
    "-t 10m" \
    "-p abc" \
    "-p 12x" \
    "-p 1,,2" \
    "-l -1" \
    "-a -p 1" \
    "unexpected_positional"; do
    # shellcheck disable=SC2086
    if "$RGWTRACE" $bad_args >/dev/null 2>&1; then
        err "expected rgwtrace $bad_args to fail, but it exited 0"
        exit 1
    fi
done
info "✓ rgwtrace CLI validation checks passed"

if [ "${1:-}" != "--existing" ]; then
    RELEASE="${1:-squid}"
    exec "$SCRIPT_DIR/functional-test-cephadm-rgw.sh" "$RELEASE"
fi

[ "$EUID" -eq 0 ] || { err "must run as root for --existing tracing"; exit 1; }
RGW_PID="${RGW_PID:-$(pgrep -x radosgw | head -1 || true)}"
[ -n "$RGW_PID" ] || { err "no running radosgw found (set RGW_PID)"; exit 1; }

TRACE_SECONDS="${TRACE_SECONDS:-20}"
LOG="/tmp/rgwtrace-existing.log"
BG_LOG="/tmp/rgwtrace-existing-bg.log"
CSV="/tmp/rgwtrace-existing.csv"
trap 'rm -f "$LOG" "$BG_LOG" "$CSV"' EXIT

import_args=()
if [ -n "${RGW_DWARF_JSON:-}" ]; then
    import_args=(-i "$RGW_DWARF_JSON")
fi

info "=== Tracing existing radosgw PID $RGW_PID for ${TRACE_SECONDS}s ==="
"$RGWTRACE" -B -p "$RGW_PID" "${import_args[@]}" -t "$TRACE_SECONDS" -o "$CSV" >"$LOG" 2>&1
verify_rgwtrace_output "$LOG" "$CSV" "$RGW_PID" "${MIN_RGW_ROWS:-1}"

info "=== Smoke-checking -b background-only mode ==="
"$RGWTRACE" -b -p "$RGW_PID" "${import_args[@]}" -t 4 >"$BG_LOG" 2>&1
info "✓ rgwtrace --existing functional test passed"
