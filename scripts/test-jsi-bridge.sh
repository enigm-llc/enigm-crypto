#!/usr/bin/env bash
# Builds the shipped JSI binding (ios/EnigmCryptoJSI.h) into a macOS host program with a real
# Hermes runtime and the native engine, then runs test/native/jsi-bridge.test.js inside it.
# Requires macOS, Xcode command line tools and the pinned Rust toolchain. Downloads the official
# Hermes artifact for the pinned React Native version and verifies its SHA-256 before use.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOOLCHAIN="${ENIGM_RUST_TOOLCHAIN:-1.99.0}"
RN_VERSION=0.77.3
HERMES_SHA256=23427c0dd365c5543bc8bd1d9b4c6b250abf653e308e0307d98ed7de16440e6e
WORK="${ROOT}/native/target/jsi-bridge"
ARCHIVE="${WORK}/hermes-${RN_VERSION}.tar.gz"
URL="https://repo1.maven.org/maven2/com/facebook/react/react-native-artifacts/${RN_VERSION}/react-native-artifacts-${RN_VERSION}-hermes-ios-debug.tar.gz"

if [[ "$(uname -s)" != Darwin ]]; then
  echo "The JSI bridge test needs macOS (Hermes macOS framework)." >&2
  exit 1
fi
mkdir -p "${WORK}"
if [[ ! -f "${ARCHIVE}" ]]; then
  curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 -o "${ARCHIVE}.partial" "${URL}"
  mv "${ARCHIVE}.partial" "${ARCHIVE}"
fi
if [[ "$(shasum -a 256 "${ARCHIVE}" | cut -d' ' -f1)" != "${HERMES_SHA256}" ]]; then
  rm -f "${ARCHIVE}"
  echo "Hermes artifact checksum mismatch; refusing to build." >&2
  exit 1
fi
rm -rf "${WORK}/hermes"
mkdir -p "${WORK}/hermes"
tar -xzf "${ARCHIVE}" -C "${WORK}/hermes"
HERMES="${WORK}/hermes/destroot"

unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS
cargo "+${TOOLCHAIN}" build --manifest-path "${ROOT}/native/Cargo.toml" --release --locked --lib
ENGINE_DIR="${ROOT}/native/target/release"

c++ -std=c++20 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
  -I"${HERMES}/include" -I"${ROOT}/ios" -I"${ROOT}/native/include" \
  -F"${HERMES}/Library/Frameworks/macosx" -framework hermes \
  -L"${ENGINE_DIR}" -lenigm_crypto_native \
  -Wl,-rpath,"${HERMES}/Library/Frameworks/macosx" -Wl,-rpath,"${ENGINE_DIR}" \
  -o "${WORK}/jsi-bridge-harness" "${ROOT}/test/native/jsi-bridge-harness.cpp"

"${WORK}/jsi-bridge-harness" "${ROOT}/test/native/jsi-bridge.test.js"
