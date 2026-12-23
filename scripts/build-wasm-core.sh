#!/usr/bin/env bash
# Build wasm/ecpqai-verify.wasm: the part of core/ that needs no device, for browsers and
# Node: verification, identities, one-shot envelopes, the log and policies.
# Requires the pinned Rust toolchain with the wasm32-unknown-unknown target, and Clang to
# compile the FrodoKEM reference code for that target.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# No ambient Cargo configuration reaches the build: see scripts/lib/isolated-cargo.sh.
source "${ROOT}/scripts/lib/isolated-cargo.sh"

isolated_cargo "${ROOT}/core" "CC_wasm32_unknown_unknown=${CC_wasm32_unknown_unknown:-clang}" -- \
  build --manifest-path "${ROOT}/core/Cargo.toml" --release --locked --lib \
  --no-default-features --features frodo --target wasm32-unknown-unknown
mkdir -p "${ROOT}/wasm"
cp "${ROOT}/core/target/wasm32-unknown-unknown/release/ecpqai_core.wasm" "${ROOT}/wasm/ecpqai-verify.wasm"
echo "Built ${ROOT}/wasm/ecpqai-verify.wasm"
