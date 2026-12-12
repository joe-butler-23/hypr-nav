#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --release --locked
if command -v lean >/dev/null; then
    lean -DwarningAsError=true proofs/HyprNav.lean
else
    nix shell nixpkgs#lean4 --command lean -DwarningAsError=true proofs/HyprNav.lean
fi
if (( $# )); then
    python3 -IB tests/live.py "$@"
fi
