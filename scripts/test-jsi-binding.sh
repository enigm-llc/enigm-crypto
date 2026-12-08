#!/usr/bin/env bash
# Builds cpp/EcpqaiJsi.cpp with the core for macOS and runs it in Hermes, without React
# Native around it. Needs macOS, Xcode, the Rust toolchain, and a React Native checkout for
# the JSI and Hermes headers and the Hermes framework:
#
#   REACT_NATIVE=/path/to/node_modules/react-native \
#   HERMES=/path/to/ios/Pods/hermes-engine/destroot bash scripts/test-jsi-binding.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
: "${REACT_NATIVE:?path to node_modules/react-native}"
: "${HERMES:?path to hermes-engine/destroot}"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

cargo build --manifest-path "${ROOT}/core/Cargo.toml" --release --lib
CORE="${ROOT}/core/target/release"
clang++ -std=c++20 -O2 -Wall -Wextra -fsanitize=address,undefined \
  -I"${REACT_NATIVE}/ReactCommon/jsi" -I"${REACT_NATIVE}/ReactCommon/callinvoker" \
  -I"${HERMES}/include" -I"${ROOT}/core/include" -I"${ROOT}/cpp" \
  "${ROOT}/cpp/EcpqaiJsi.cpp" "${ROOT}/test/native/ecpqai-jsi-harness.cpp" "${REACT_NATIVE}/ReactCommon/jsi/jsi/jsi.cpp" \
  -F"${HERMES}/Library/Frameworks/macosx" -framework hermes \
  -L"${CORE}" -lecpqai_core \
  -Wl,-rpath,"${HERMES}/Library/Frameworks/macosx" -Wl,-rpath,"${CORE}" \
  -o "${WORK}/harness"
"${WORK}/harness" "${WORK}/store.db"
