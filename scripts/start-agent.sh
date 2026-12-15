#!/usr/bin/env sh
set -eu
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
CONFIG="$ROOT/agent.json"
if [ "$#" -gt 0 ]; then CONFIG="$1"; fi
if [ ! -f "$CONFIG" ]; then
  echo "Agent config not found: $CONFIG" >&2
  echo "Copy examples/agent.json.example to agent.json and edit it first." >&2
  exit 1
fi
exec python3 "$ROOT/eaglelink.py" agent --config "$CONFIG"
