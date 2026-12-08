#!/usr/bin/env bash
# Proves the scripts that build shipped binaries cannot inherit ambient Cargo configuration (macOS,
# Xcode and the pinned toolchain with iOS targets). Each hostile setting below would switch the
# shipped curve25519 backend or break the build if it reached cargo. Both iOS frameworks are built
# under a hostile environment; the WebAssembly and Android builds go through the same helper
# (scripts/lib/isolated-cargo.sh) and are checked for refusal, which happens before any toolchain
# they need is looked up.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRATCH="$(mktemp -d)"
PLANTED=""
cleanup() { rm -rf "${SCRATCH}"; [[ -n "${PLANTED}" ]] && rm -rf "${PLANTED}"; return 0; }
trap cleanup EXIT
fiat='rustflags = ["--cfg", "curve25519_dalek_backend=\"fiat\""]'
checks=0

expect_refusal() {
  local label="$1"; shift
  local output
  if output="$("$@" 2>&1)"; then
    echo "FAIL: ${label}: the build accepted hostile Cargo configuration" >&2
    exit 1
  fi
  grep -q "Refusing to build" <<<"${output}" || { echo "FAIL: ${label}: ${output}" >&2; exit 1; }
  echo "ok: ${label} refused"
  checks=$((checks + 1))
}

plant() {
  PLANTED="$1/.cargo"
  if [[ -e "${PLANTED}" ]]; then echo "FAIL: ${PLANTED} already exists" >&2; PLANTED=""; exit 1; fi
  mkdir -p "${PLANTED}"
  printf '[build]\n%s\n' "${fiat}" > "${PLANTED}/config.toml"
}

unplant() { rm -rf "${PLANTED}"; PLANTED=""; }

# 1. Configuration in the effective CARGO_HOME.
mkdir -p "${SCRATCH}/cargo-home"
printf '[build]\n%s\n' "${fiat}" > "${SCRATCH}/cargo-home/config.toml"
for build in build-ios-native build-ios-core build-wasm-core; do
  expect_refusal "${build}: CARGO_HOME/config.toml" \
    env CARGO_HOME="${SCRATCH}/cargo-home" bash "${ROOT}/scripts/${build}.sh"
done
# The Android build needs an NDK before it reaches cargo; an empty directory is enough to get past
# that check, and the refusal must come before any compiler in it is used.
mkdir -p "${SCRATCH}/ndk"
expect_refusal "build-android-core: CARGO_HOME/config.toml" \
  env CARGO_HOME="${SCRATCH}/cargo-home" ANDROID_NDK_HOME="${SCRATCH}/ndk" bash "${ROOT}/scripts/build-android-core.sh"

# 2. Configuration next to the crate (ancestors are checked the same way).
plant "${ROOT}/native"
expect_refusal "build-ios-native: native/.cargo/config.toml" bash "${ROOT}/scripts/build-ios-native.sh"
unplant
plant "${ROOT}/core"
expect_refusal "build-ios-core: core/.cargo/config.toml" bash "${ROOT}/scripts/build-ios-core.sh"
expect_refusal "build-wasm-core: core/.cargo/config.toml" bash "${ROOT}/scripts/build-wasm-core.sh"
expect_refusal "build-android-core: core/.cargo/config.toml" \
  env ANDROID_NDK_HOME="${SCRATCH}/ndk" bash "${ROOT}/scripts/build-android-core.sh"
unplant

# 3. Environment variables are dropped: a wrapper that always fails and a backend override.
# The fiat backend leaves fiat_* symbols in a framework; the default backend leaves none.
# Capture nm's output first: piping it into `grep -q` lets grep exit early, nm then dies of
# SIGPIPE and, under pipefail, a match would be read as "no match". A failing nm aborts (set -e).
for entry in "build-ios-native EnigmCryptoNative" "build-ios-core EcpqaiCore"; do
  read -r build name <<<"${entry}"
  rm -rf "${SCRATCH}/elsewhere"
  RUSTC_WRAPPER=/usr/bin/false \
  RUSTFLAGS='--cfg curve25519_dalek_backend="fiat"' \
  CARGO_BUILD_RUSTFLAGS='--cfg curve25519_dalek_backend="fiat"' \
  CARGO_ENCODED_RUSTFLAGS='--cfg' \
  CARGO_TARGET_AARCH64_APPLE_IOS_RUSTFLAGS='-C target-cpu=apple-a7' \
  CARGO_PROFILE_RELEASE_OPT_LEVEL=0 \
  CARGO_TARGET_DIR="${SCRATCH}/elsewhere" \
    bash "${ROOT}/scripts/${build}.sh" >/dev/null
  test -f "${ROOT}/ios/${name}.xcframework/Info.plist"
  test ! -e "${SCRATCH}/elsewhere"
  binaries=("${ROOT}"/ios/"${name}".xcframework/*/"${name}".framework/"${name}")
  test "${#binaries[@]}" -eq 2
  for binary in "${binaries[@]}"; do
    symbols="$(nm -a "${binary}")"
    test -n "${symbols}"
    if grep -qi fiat <<<"${symbols}"; then
      echo "FAIL: ${binary} was built with the fiat curve25519 backend" >&2; exit 1
    fi
  done
  echo "ok: ${build}: hostile environment ignored; framework built from Cargo.toml's release profile"
  checks=$((checks + 1))
done
echo "Native build isolation: ${checks}/${checks} checks passed"
