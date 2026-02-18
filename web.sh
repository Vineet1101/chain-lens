#!/usr/bin/env bash
set -euo pipefail

###############################################################################
# web.sh — Bitcoin transaction web visualizer
###############################################################################

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BINARY="$SCRIPT_DIR/backend/target/release/chain-lens"
PORT="${PORT:-3000}"

if [[ ! -f "$BINARY" ]]; then
  echo "Error: chain-lens binary not found. Run setup.sh first." >&2
  exit 1
fi

exec "$BINARY" serve --port "$PORT"
