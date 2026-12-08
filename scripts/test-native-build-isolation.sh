#!/usr/bin/env bash
# Proves scripts/build-ios-native.sh cannot inherit ambient Cargo configuration (macOS, Xcode and
# the pinned toolchain with iOS targets). Each hostile setting below would switch the shipped
# curve25519 backend or break the build if it reached cargo.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="${ROOT}/scripts/build-ios-native.sh"
SCRATCH="$(mktemp -d)"
PLANTED="${ROOT}/native/.cargo"
cleanup() { rm -rf "${SCRATCH}"; [[ -n "${PLANTED_CREATED:-}" ]] && rm -rf "${PLANTED}"; return 0; }
trap cleanup EXIT
fiat='rustflags = ["--cfg", "curve25519_dalek_backend=\"fiat\""]'

expect_refusal() {
  local label="$1"; shift
  local output
  if output="$("$@" 2>&1)"; then
    echo "FAIL: ${label}: the build accepted hostile Cargo configuration" >&2
    exit 1
  fi
  grep -q "Refusing to build" <<<"${output}" || { echo "FAIL: ${label}: ${output}" >&2; exit 1; }
  echo "ok: ${label} refused"
}

# 1. Configuration in the effective CARGO_HOME.
mkdir -p "${SCRATCH}/cargo-home"
printf '[build]\n%s\n' "${fiat}" > "${SCRATCH}/cargo-home/config.toml"
expect_refusal "CARGO_HOME/config.toml" env CARGO_HOME="${SCRATCH}/cargo-home" bash "${BUILD}"

# 2. Configuration next to the crate (ancestors are checked the same way).
if [[ -e "${PLANTED}" ]]; then echo "FAIL: ${PLANTED} already exists" >&2; exit 1; fi
mkdir -p "${PLANTED}"; PLANTED_CREATED=1
printf '[build]\n%s\n' "${fiat}" > "${PLANTED}/config.toml"
expect_refusal "native/.cargo/config.toml" bash "${BUILD}"
rm -rf "${PLANTED}"; PLANTED_CREATED=

# 3. Environment variables are dropped: a wrapper that always fails and a backend override.
RUSTC_WRAPPER=/usr/bin/false \
RUSTFLAGS='--cfg curve25519_dalek_backend="fiat"' \
CARGO_BUILD_RUSTFLAGS='--cfg curve25519_dalek_backend="fiat"' \
CARGO_ENCODED_RUSTFLAGS='--cfg' \
CARGO_TARGET_AARCH64_APPLE_IOS_RUSTFLAGS='-C target-cpu=apple-a7' \
CARGO_PROFILE_RELEASE_OPT_LEVEL=0 \
CARGO_TARGET_DIR="${SCRATCH}/elsewhere" \
  bash "${BUILD}" >/dev/null
test -f "${ROOT}/ios/EnigmCryptoNative.xcframework/Info.plist"
test ! -e "${SCRATCH}/elsewhere"
# The fiat backend leaves fiat_* symbols in the framework; the default backend leaves none.
# Capture nm's output first: piping it into `grep -q` lets grep exit early, nm then dies of
# SIGPIPE and, under pipefail, a match would be read as "no match". A failing nm aborts (set -e).
binaries=("${ROOT}"/ios/EnigmCryptoNative.xcframework/*/EnigmCryptoNative.framework/EnigmCryptoNative)
test "${#binaries[@]}" -eq 2
for binary in "${binaries[@]}"; do
  symbols="$(nm -a "${binary}")"
  test -n "${symbols}"
  if grep -qi fiat <<<"${symbols}"; then
    echo "FAIL: ${binary} was built with the fiat curve25519 backend" >&2; exit 1
  fi
done
echo "ok: hostile environment ignored; framework built from Cargo.toml's release profile"
echo "Native build isolation: 3/3 checks passed"
