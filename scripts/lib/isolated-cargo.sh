# Sourced by every script that builds a shipped binary (iOS frameworks, Android libraries,
# WebAssembly). Allowed compiler flags: none beyond what the calling script passes explicitly.
# A release binary uses only Cargo.toml's [profile.release]; ambient flags (for example
# `--cfg curve25519_dalek_backend=...` or target-cpu/target-feature overrides) would change which
# cryptographic backend ships, so no ambient configuration is inherited:
# - cargo runs under `env -i` with an explicit allowlist, which drops RUSTFLAGS, RUSTC_WRAPPER and
#   every CARGO_* variable (Cargo reads CARGO_BUILD_*, CARGO_TARGET_*, CARGO_PROFILE_* as config);
# - cargo runs from the crate directory, and the build refuses if any .cargo/config(.toml) exists
#   there or in any ancestor directory, or in the effective CARGO_HOME.
#
# Usage: isolated_cargo <crate dir> [NAME=value ...] -- <cargo arguments>
# The NAME=value pairs are the only variables added to the allowlist (compilers, linkers and the
# flags a script sets on purpose).

ISOLATED_CARGO_TOOLCHAIN="${ENIGM_RUST_TOOLCHAIN:-1.99.0}"
ISOLATED_CARGO_HOME="${CARGO_HOME:-${HOME}/.cargo}"

refuse_cargo_config() {
  local dir="$1" config_dir name
  local config_dirs=("${ISOLATED_CARGO_HOME}")
  while :; do
    config_dirs+=("${dir}/.cargo")
    [[ "${dir}" == "/" ]] && break
    dir="$(dirname "${dir}")"
  done
  for config_dir in "${config_dirs[@]}"; do
    for name in config.toml config; do
      if [[ -e "${config_dir}/${name}" ]]; then
        echo "Refusing to build: ${config_dir}/${name} could inject compiler flags or profile overrides." >&2
        return 1
      fi
    done
  done
}

isolated_cargo() {
  local crate="$1"; shift
  local extra=()
  while [[ $# -gt 0 && "$1" != "--" ]]; do extra+=("$1"); shift; done
  [[ "${1:-}" == "--" ]] || { echo "isolated_cargo: missing -- before the cargo arguments" >&2; return 2; }
  shift
  refuse_cargo_config "${crate}" || return 1
  local clean_env=(
    env -i
    "PATH=${PATH}"
    "HOME=${HOME}"
    "TMPDIR=${TMPDIR:-/tmp}"
    "CARGO_HOME=${ISOLATED_CARGO_HOME}"
    "RUSTUP_HOME=${RUSTUP_HOME:-${HOME}/.rustup}"
  )
  [[ -n "${DEVELOPER_DIR:-}" ]] && clean_env+=("DEVELOPER_DIR=${DEVELOPER_DIR}")
  # ${extra[@]+...} keeps `set -u` quiet on an empty array in bash 3.2 (macOS).
  (cd "${crate}" && "${clean_env[@]}" ${extra[@]+"${extra[@]}"} cargo "+${ISOLATED_CARGO_TOOLCHAIN}" "$@")
}
