#!/usr/bin/env bash
# Build libecpqai_core.so for each Android ABI into android/src/main/jniLibs/<abi>/: 64-bit ARM,
# and x86-64 for emulators. Section 14 of docs/EC-PQAI.md supports Android 10 and later and needs
# AES instructions, so there is no build for 32-bit processes.
# A shared library keeps its Rust runtime and its SQLite private and exports only the C
# interface, so it coexists with any other Rust library in the host app. Segments are aligned
# for devices with 16 KB pages. Requires the Android NDK and the pinned toolchain with the
# two Android targets.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# No ambient Cargo configuration reaches the build: see scripts/lib/isolated-cargo.sh. The
# compiler, archiver, linker and the two link flags below are the only settings passed to it.
source "${ROOT}/scripts/lib/isolated-cargo.sh"
NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
API=29
if [ -z "${NDK}" ] || [ ! -d "${NDK}" ]; then
  echo "Set ANDROID_NDK_HOME to the NDK (27.1.12297006 is the version checked)." >&2
  exit 1
fi
HOST="$(uname -s | tr '[:upper:]' '[:lower:]')-x86_64"
BIN="${NDK}/toolchains/llvm/prebuilt/${HOST}/bin"

# ABI, Rust target, compiler prefix.
ABIS=(
  "arm64-v8a aarch64-linux-android aarch64-linux-android"
  "x86_64 x86_64-linux-android x86_64-linux-android"
)

for entry in "${ABIS[@]}"; do
  read -r abi target prefix <<<"${entry}"
  if [ -n "${ENIGM_ANDROID_ABIS:-}" ] && [[ " ${ENIGM_ANDROID_ABIS} " != *" ${abi} "* ]]; then
    continue
  fi
  variable="$(echo "${target}" | tr '[:lower:]-' '[:upper:]_')"
  isolated_cargo "${ROOT}/core" \
    "CC_${target//-/_}=${BIN}/${prefix}${API}-clang" \
    "AR_${target//-/_}=${BIN}/llvm-ar" \
    "CARGO_TARGET_${variable}_LINKER=${BIN}/${prefix}${API}-clang" \
    "CARGO_TARGET_${variable}_RUSTFLAGS=-C link-arg=-Wl,-soname,libecpqai_core.so -C link-arg=-Wl,-z,max-page-size=16384" \
    -- build --manifest-path "${ROOT}/core/Cargo.toml" --release --locked --lib --target "${target}"
  out="${ROOT}/android/src/main/jniLibs/${abi}"
  mkdir -p "${out}"
  "${BIN}/llvm-strip" --strip-unneeded -o "${out}/libecpqai_core.so" "${ROOT}/core/target/${target}/release/libecpqai_core.so"
  echo "Built android/src/main/jniLibs/${abi}/libecpqai_core.so"
done
