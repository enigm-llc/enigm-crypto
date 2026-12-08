// Native binaries a release tarball must carry. They are built by the release workflow (never
// committed, never built on the installing machine): a package without one of them would fail to
// link in the app, or fall back to building cryptographic code from source outside our provenance.
export const ANDROID_ABIS = ['arm64-v8a', 'armeabi-v7a', 'x86_64', 'x86'];

const framework = name => [
  `ios/${name}.xcframework/Info.plist`,
  `ios/${name}.xcframework/ios-arm64/${name}.framework/${name}`,
  `ios/${name}.xcframework/ios-arm64/${name}.framework/Info.plist`,
  `ios/${name}.xcframework/ios-arm64-simulator/${name}.framework/${name}`,
  `ios/${name}.xcframework/ios-arm64-simulator/${name}.framework/Info.plist`,
];

export const REQUIRED_NATIVE_ARTIFACTS = Object.freeze([
  ...framework('EnigmCryptoNative'),
  ...framework('EcpqaiCore'),
  'wasm/ecpqai-verify.wasm',
  ...ANDROID_ABIS.map(abi => `android/src/main/jniLibs/${abi}/libecpqai_core.so`),
]);

/** Required native artifacts absent from a packed file list. */
export function missingNativeArtifacts(files) {
  const packed = new Set(files);
  return REQUIRED_NATIVE_ARTIFACTS.filter(file => !packed.has(file));
}
