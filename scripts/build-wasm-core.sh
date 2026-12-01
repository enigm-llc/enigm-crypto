#!/usr/bin/env bash
# Build wasm/ecpqai-verify.wasm: the verifying part of core/ for browsers and Node.
# Requires the pinned Rust toolchain with the wasm32-unknown-unknown target.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOOLCHAIN="${ENIGM_RUST_TOOLCHAIN:-1.99.0}"

cargo "+${TOOLCHAIN}" build --manifest-path "${ROOT}/core/Cargo.toml" --release --locked --lib \
  --no-default-features --target wasm32-unknown-unknown
mkdir -p "${ROOT}/wasm"
cp "${ROOT}/core/target/wasm32-unknown-unknown/release/ecpqai_core.wasm" "${ROOT}/wasm/ecpqai-verify.wasm"
echo "Built ${ROOT}/wasm/ecpqai-verify.wasm"
