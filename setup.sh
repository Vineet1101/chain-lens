#!/usr/bin/env bash
set -euo pipefail

###############################################################################
# setup.sh — Install project dependencies
###############################################################################

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# Decompress block fixtures if not already present
for gz in fixtures/blocks/*.dat.gz; do
  dat="${gz%.gz}"
  if [[ ! -f "$dat" ]]; then
    echo "Decompressing $(basename "$gz")..."
    gunzip -k "$gz"
  fi
done

# Build Rust backend
echo "Building Rust backend (release mode)..."
cd "$SCRIPT_DIR/backend"
cargo build --release

echo "Setup complete"
