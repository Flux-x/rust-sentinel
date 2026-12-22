#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
state="${SENTINEL_STATE_DIR:-$HOME/.local/state/rust-sentinel}"
panel="${SENTINEL_PANEL:-127.0.0.1:8787}"
mkdir -p "$state"
chmod 700 "$state"
cd "$here"
cargo build --release --workspace

collector_pid=''
agent_pid=''
cleanup() {
  if [[ -n "$agent_pid" ]]; then kill "$agent_pid" 2>/dev/null || true; wait "$agent_pid" 2>/dev/null || true; fi
  if [[ -n "$collector_pid" ]]; then kill "$collector_pid" 2>/dev/null || true; wait "$collector_pid" 2>/dev/null || true; fi
}
trap cleanup EXIT INT TERM

collector_args=(--socket "$state/events.sock" --db "$state/events.sqlite" --panel "$panel")
if [[ -n "${SENTINEL_RULES_FILE:-}" ]]; then
  collector_args+=(--rules "$SENTINEL_RULES_FILE")
fi
"$here/target/release/sentinel-collector" "${collector_args[@]}" &
collector_pid=$!
for _ in {1..50}; do
  [[ -S "$state/events.sock" ]] && break
  kill -0 "$collector_pid" 2>/dev/null || { echo 'collector stopped' >&2; exit 1; }
  sleep 0.1
done
[[ -S "$state/events.sock" ]] || { echo 'collector socket timeout' >&2; exit 1; }

agent_args=(--socket "$state/events.sock" --interval-ms 1000)
for watch in "$@"; do agent_args+=(--watch "$watch"); done
"$here/target/release/sentinel-agent" "${agent_args[@]}" &
agent_pid=$!
echo "Rust Sentinel running; panel: http://$panel/ ; state: $state ; Ctrl+C to stop"
wait "$agent_pid"
