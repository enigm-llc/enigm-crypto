#!/usr/bin/env bash
# Builds cpp/EcpqaiJsi.cpp with the core for macOS and runs it in Hermes, without React
# Native around it, under AddressSanitizer and UndefinedBehaviorSanitizer. Needs macOS, the
# Xcode command line tools and the pinned Rust toolchain.
#
# The Hermes framework and the React Native package (for the JSI sources and the call
# invoker header) are the official artifacts of the pinned React Native version, downloaded
# once and checked against their SHA-256 before use. REACT_NATIVE and HERMES may point to
# local copies instead.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOOLCHAIN="${ENIGM_RUST_TOOLCHAIN:-1.99.0}"
RN_VERSION=0.77.3
HERMES_SHA256=23427c0dd365c5543bc8bd1d9b4c6b250abf653e308e0307d98ed7de16440e6e
HERMES_URL="https://repo1.maven.org/maven2/com/facebook/react/react-native-artifacts/${RN_VERSION}/react-native-artifacts-${RN_VERSION}-hermes-ios-debug.tar.gz"
RN_SHA256=f8883a0eb6eec82148af185d219414ebe43401d68ce64dc8fb2ee7434bac9010
RN_URL="https://registry.npmjs.org/react-native/-/react-native-${RN_VERSION}.tgz"
CACHE="${ROOT}/native/target/jsi-binding"

if [[ "$(uname -s)" != Darwin ]]; then
  echo "The JSI binding test needs macOS (Hermes macOS framework)." >&2
  exit 1
fi

# Downloads a pinned archive once and refuses it unless its SHA-256 matches.
fetch() {
  local url="$1" sha256="$2" archive="$3"
  if [[ ! -f "${archive}" ]]; then
    curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 -o "${archive}.partial" "${url}"
    mv "${archive}.partial" "${archive}"
  fi
  if [[ "$(shasum -a 256 "${archive}" | cut -d' ' -f1)" != "${sha256}" ]]; then
    rm -f "${archive}"
    echo "Checksum mismatch for ${url}; refusing to build." >&2
    exit 1
  fi
}

mkdir -p "${CACHE}"
if [[ -z "${HERMES:-}" ]]; then
  fetch "${HERMES_URL}" "${HERMES_SHA256}" "${CACHE}/hermes-${RN_VERSION}.tar.gz"
  rm -rf "${CACHE}/hermes"
  mkdir -p "${CACHE}/hermes"
  tar -xzf "${CACHE}/hermes-${RN_VERSION}.tar.gz" -C "${CACHE}/hermes"
  HERMES="${CACHE}/hermes/destroot"
fi
if [[ -z "${REACT_NATIVE:-}" ]]; then
  fetch "${RN_URL}" "${RN_SHA256}" "${CACHE}/react-native-${RN_VERSION}.tgz"
  rm -rf "${CACHE}/react-native"
  mkdir -p "${CACHE}/react-native"
  tar -xzf "${CACHE}/react-native-${RN_VERSION}.tgz" -C "${CACHE}/react-native" \
    package/ReactCommon/jsi package/ReactCommon/callinvoker
  REACT_NATIVE="${CACHE}/react-native/package"
fi

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS
cargo "+${TOOLCHAIN}" build --manifest-path "${ROOT}/core/Cargo.toml" --release --locked --lib
CORE="${ROOT}/core/target/release"
c++ -std=c++20 -O1 -g -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=all \
  -I"${REACT_NATIVE}/ReactCommon/jsi" -I"${REACT_NATIVE}/ReactCommon/callinvoker" \
  -I"${HERMES}/include" -I"${ROOT}/core/include" -I"${ROOT}/cpp" \
  "${ROOT}/cpp/EcpqaiJsi.cpp" "${ROOT}/test/native/ecpqai-jsi-harness.cpp" "${REACT_NATIVE}/ReactCommon/jsi/jsi/jsi.cpp" \
  -F"${HERMES}/Library/Frameworks/macosx" -framework hermes \
  -L"${CORE}" -lecpqai_core \
  -Wl,-rpath,"${HERMES}/Library/Frameworks/macosx" -Wl,-rpath,"${CORE}" \
  -o "${WORK}/harness"
"${WORK}/harness" "${WORK}/store.db"
