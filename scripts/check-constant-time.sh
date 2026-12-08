#!/usr/bin/env bash
# Checks that the selection at the end of FrodoKEM decapsulation stays free of conditional
# moves and selects on the secret comparison, for x86-64 and ARM64 and for every optimisation
# level, when the compiler may inline the helpers. Conditional moves and selects are what a
# compiler makes of a selection by mask once it knows the mask is all zeros or all ones;
# comparisons of addresses, which it adds to detect overlapping buffers, are not secret.
#
# Requires clang and llvm-objdump. For ARM64 it needs the C library headers of that target:
# set AARCH64_SYSROOT (default /usr/aarch64-linux-gnu, from libc6-dev-arm64-cross).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VENDOR="${ROOT}/core/vendor/frodokem"
SYSROOT="${AARCH64_SYSROOT:-/usr/aarch64-linux-gnu}"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

failed=0
for target in x86_64-linux-gnu aarch64-linux-gnu; do
  case "${target}" in
    x86_64-*) arch=-D_AMD64_; extra=() ;;
    aarch64-*) arch=-D_ARM_; extra=(--sysroot="${SYSROOT}") ;;
  esac
  for level in -O1 -O2 -O3 -Os -Oz; do
    object="${WORK}/${target}${level}.o"
    clang --target="${target}" "${extra[@]}" "${level}" "${arch}" -DNIX -D_FAST_GENERIC_ -D_AES128_FOR_A_ \
      -I"${VENDOR}/FrodoKEM/src" -I"${VENDOR}/common" -c "${ROOT}/core/tests/ct/pattern.c" -o "${object}"
    found="$(llvm-objdump -d --no-show-raw-insn "${object}" \
      | awk '/<ecpqai_ct_finish>:/{inside=1} inside&&/^$/{inside=0} inside' \
      | grep -E '\b(cmov[a-z]+|csel|csinc|csinv|csneg)\b' || true)"
    if [ -n "${found}" ]; then
      echo "FAIL ${target} ${level}:"
      echo "${found}"
      failed=1
    else
      echo "ok   ${target} ${level}"
    fi
  done
done
exit "${failed}"
