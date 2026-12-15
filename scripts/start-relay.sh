#!/usr/bin/env sh
set -eu
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
CONFIG="$ROOT/relay.json"
if [ "$#" -gt 0 ]; then CONFIG="$1"; fi
if [ ! -f "$CONFIG" ]; then
  echo "Relay config not found: $CONFIG" >&2
  echo "Copy examples/relay.json.example to relay.json and edit it first." >&2
  exit 1
fi
exec python3 "$ROOT/eaglelink.py" relay --config "$CONFIG"
