#!/usr/bin/env bash
# Build ios/EcpqaiCore.xcframework (dynamic) from core/ for device and simulator.
# A dynamic framework keeps its Rust runtime private, so it coexists with any other Rust
# static library linked into the host app. Requires macOS, Xcode and the pinned toolchain.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export IPHONEOS_DEPLOYMENT_TARGET=15.1
# No ambient Cargo configuration reaches the build: see scripts/lib/isolated-cargo.sh.
source "${ROOT}/scripts/lib/isolated-cargo.sh"
CORE="${ROOT}/core"
TARGETS=(aarch64-apple-ios aarch64-apple-ios-sim)
NAME=EcpqaiCore
VERSION="$(node -p "require('${ROOT}/package.json').version")"
WORK="${ROOT}/core/target/ios-frameworks"
OUT="${ROOT}/ios/${NAME}.xcframework"

rm -rf "${WORK}" "${OUT}"
mkdir -p "${WORK}"
args=()
for target in "${TARGETS[@]}"; do
  isolated_cargo "${CORE}" "IPHONEOS_DEPLOYMENT_TARGET=${IPHONEOS_DEPLOYMENT_TARGET}" -- \
    build --manifest-path "${CORE}/Cargo.toml" --release --locked --lib --target "${target}"
  framework="${WORK}/${target}/${NAME}.framework"
  mkdir -p "${framework}"
  cp "${ROOT}/core/target/${target}/release/libecpqai_core.dylib" "${framework}/${NAME}"
  install_name_tool -id "@rpath/${NAME}.framework/${NAME}" "${framework}/${NAME}"
  cat > "${framework}/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleExecutable</key><string>${NAME}</string>
  <key>CFBundleIdentifier</key><string>io.enigm.crypto.core</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>${NAME}</string>
  <key>CFBundlePackageType</key><string>FMWK</string>
  <key>CFBundleShortVersionString</key><string>${VERSION}</string>
  <key>CFBundleVersion</key><string>${VERSION}</string>
  <key>MinimumOSVersion</key><string>${IPHONEOS_DEPLOYMENT_TARGET}</string>
</dict>
</plist>
PLIST
  args+=(-framework "${framework}")
done
xcodebuild -create-xcframework "${args[@]}" -output "${OUT}" >/dev/null
echo "Built ${OUT}"
