import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { validateReleaseMetadata } from '../scripts/verify-release.mjs';
import { internalContent } from '../scripts/public-docs.mjs';
import { ANDROID_ABIS, REQUIRED_NATIVE_ARTIFACTS, missingNativeArtifacts } from '../scripts/native-artifacts.mjs';
const require=createRequire(import.meta.url);
const metadata=require('../package.json');
const lock=require('../package-lock.json');
test('release metadata binds package version, tag, public registry and locked root', () => {
 assert.doesNotThrow(()=>validateReleaseMetadata(metadata,lock,`v${metadata.version}`));
 for(const mutate of [
  (m:typeof metadata)=>{m.name='@other/crypto';},
  (m:typeof metadata)=>{m.publishConfig.registry='https://registry.example.test';},
  (m:typeof metadata)=>{m.publishConfig.access='restricted';},
  (m:typeof metadata)=>{m.publishConfig.tag='next';},
  (m:typeof metadata)=>{m.version='1.0.0-alpha.0';},
  (m:typeof metadata)=>{m.repository.url='git+https://github.com/other/crypto.git';},
  (m:typeof metadata)=>{m.scripts.postinstall='node collect.js';},
 ]) { const changed=structuredClone(metadata);mutate(changed);assert.throws(()=>validateReleaseMetadata(changed,lock,`v${changed.version}`)); }
 assert.throws(()=>validateReleaseMetadata(metadata,lock,'v0.2.1-alpha.0'),/tag/);
 const changedLock=structuredClone(lock);changedLock.packages[''].version='0.1.0';
 assert.throws(()=>validateReleaseMetadata(metadata,changedLock,`v${metadata.version}`),/lock/);
});

test('final release accepts matching stable metadata and rejects prerelease versions', () => {
 const finalMetadata=structuredClone(metadata);
 finalMetadata.version='1.0.0';finalMetadata.publishConfig.tag='latest';
 const finalLock=structuredClone(lock);finalLock.version='1.0.0';finalLock.packages[''].version='1.0.0';
 assert.doesNotThrow(()=>validateReleaseMetadata(finalMetadata,finalLock,'v1.0.0'));
 for(const version of ['0.2.0','1.0.0-alpha.0','01.0.0','1.00.0','1.0.0+build']) {
  const changed=structuredClone(finalMetadata);changed.version=version;
  const changedLock=structuredClone(finalLock);changedLock.version=version;changedLock.packages[''].version=version;
  assert.throws(()=>validateReleaseMetadata(changed,changedLock,`v${version}`),/final release versions/);
 }
});

test('npm staging consumes the protected release tarball without rebuilding it', () => {
 const workflow=readFileSync(new URL('../.github/workflows/publish.yml',import.meta.url),'utf8');
 assert.match(workflow,/test "\$DISPATCH_REF" = "refs\/tags\/\$RELEASE_TAG"/u);
 assert.match(workflow,/RELEASE_SHA: \$\{\{ github\.sha \}\}/u);
 assert.match(workflow,/gh release download "\$RELEASE_TAG" --repo "\$GH_REPO" --dir release/u);
 assert.match(workflow,/sha256sum --check --strict SHA256SUMS/u);
 assert.match(workflow,/gh attestation verify "\$1"[\s\S]*--predicate-type "https:\/\/slsa\.dev\/provenance\/v1"[\s\S]*--signer-workflow "\$GH_REPO\/\.github\/workflows\/release\.yml"[\s\S]*--source-ref "refs\/tags\/\$RELEASE_TAG"[\s\S]*--source-digest "\$RELEASE_SHA"/u);
 assert.match(workflow,/gh attestation verify "\$1"[\s\S]*--predicate-type "https:\/\/cyclonedx\.org\/bom"[\s\S]*--signer-workflow "\$GH_REPO\/\.github\/workflows\/release\.yml"[\s\S]*--source-ref "refs\/tags\/\$RELEASE_TAG"[\s\S]*--source-digest "\$RELEASE_SHA"[\s\S]*--format json/u);
 assert.match(workflow,/jq -S \. enigm-crypto\.cdx\.json[\s\S]*test "\$count" -ge 1[\s\S]*verificationResult\.statement\.predicate[\s\S]*cmp -s - /u);
 assert.doesNotMatch(workflow,/actions\/checkout|npm pack|build-ios-native/u);
 assert.equal(workflow.match(/name: npm-release/gu)?.length,2);
 assert.match(workflow,/set -- \.\/\*\.tgz[\s\S]*test -f "\$1"[\s\S]*npm stage publish "\$1"/u);
});

test('a release tarball must carry every native binary it declares', () => {
 assert.deepEqual(missingNativeArtifacts([...REQUIRED_NATIVE_ARTIFACTS,'package.json']),[]);
 for(const name of ['EnigmCryptoNative','EcpqaiCore']) for(const slice of ['ios-arm64','ios-arm64-simulator'])
  assert(REQUIRED_NATIVE_ARTIFACTS.includes(`ios/${name}.xcframework/${slice}/${name}.framework/${name}`));
 assert(REQUIRED_NATIVE_ARTIFACTS.includes('wasm/ecpqai-verify.wasm'));
 for(const abi of ['arm64-v8a','armeabi-v7a','x86_64','x86']) assert(REQUIRED_NATIVE_ARTIFACTS.includes(`android/src/main/jniLibs/${abi}/libecpqai_core.so`));
 assert.deepEqual(ANDROID_ABIS,['arm64-v8a','armeabi-v7a','x86_64','x86']);
 for(const file of REQUIRED_NATIVE_ARTIFACTS) {
  assert.deepEqual(missingNativeArtifacts(REQUIRED_NATIVE_ARTIFACTS.filter(item=>item!==file)),[file]);
  assert(metadata.files.some((root:string)=>file===root||file.startsWith(`${root}/`)),`not in package files: ${file}`);
 }
 const checker=readFileSync(new URL('../scripts/verify-public-package.mjs',import.meta.url),'utf8');
 assert.match(checker,/ENIGM_REQUIRE_NATIVE_ARTIFACTS === '1'\) \{\n  assert\.deepEqual\(missingNative, \[\]/u);
});

test('the package ships no build scripts and no test code', () => {
 for(const root of metadata.files as string[]) assert(!/(^|\/)(scripts|test|tests)(\/|$)/u.test(root),`internal path in package files: ${root}`);
 assert(!metadata.files.includes('cpp'),'cpp/ is listed whole: name the binding sources instead');
});

test('the release builds every native binary in CI and refuses a tarball without one', () => {
 const workflow=readFileSync(new URL('../.github/workflows/release.yml',import.meta.url),'utf8');
 for(const script of ['build-ios-native','build-ios-core','build-wasm-core','build-android-core']) assert.match(workflow,new RegExp(`run: bash scripts/${script}\\.sh`,'u'));
 assert.match(workflow,/build:\n    needs: \[ios-native, wasm-core, android-core\]/u);
 for(const [name,path] of [['ios-native','ios/EnigmCryptoNative.xcframework'],['ios-core','ios/EcpqaiCore.xcframework'],['wasm-core','wasm'],['android-core','android/src/main/jniLibs']]) {
  assert.match(workflow,new RegExp(`upload-artifact[^\\n]*\\n        with:\\n          name: ${name}\\n`,'u'));
  assert.match(workflow,new RegExp(`download-artifact[^\\n]*\\n        with:\\n          name: ${name}\\n          path: ${path}\\n`,'u'));
 }
 assert.match(workflow,/npm run release:check\n        env:\n(?:          [A-Z_]+: .*\n)*          ENIGM_REQUIRE_NATIVE_ARTIFACTS: '1'\n/u);
 assert.match(workflow,/NDK_VERSION: 27\.1\.12297006/u);
 assert.match(workflow,/cargo \+1\.99\.0 audit --file core\/Cargo\.lock/u);
});

test('every shipped-binary build runs cargo only through the isolation helper', () => {
 for(const script of ['build-ios-native','build-ios-core','build-wasm-core','build-android-core']) {
  const text=readFileSync(new URL(`../scripts/${script}.sh`,import.meta.url),'utf8');
  assert.match(text,/^source "\$\{ROOT\}\/scripts\/lib\/isolated-cargo\.sh"$/mu,script);
  const code=text.split('\n').filter(line=>!line.trimStart().startsWith('#')).join('\n');
  assert.doesNotMatch(code,/(^|[\s;(&|])cargo\s/mu,`${script} calls cargo directly`);
  assert.match(code,/isolated_cargo "\$\{(?:ROOT\}\/(?:native|core)|NATIVE|CORE)\}?"/u,script);
 }
});

test('shipped documents cite private names only inside a citation block', () => {
 const markers=['acmecorp'];
 const cite=(body:string)=>`# Doc\n\n## References\n\n- FIPS 203\n<!-- public-citations -->\n${body}<!-- /public-citations -->\n`;
 const entry='- Acmecorp. A result on lattices. November 2026.\n  https://example.test/paper.pdf\n';
 assert.equal(internalContent(cite(entry),markers),null);
 assert.equal(internalContent('Built with help from Acmecorp tooling.\n',markers),'private name outside a citation block');
 assert.equal(internalContent(cite(entry)+'Acmecorp wrote this section.\n',markers),'private name outside a citation block');
 assert.match(internalContent(cite(entry+'Acmecorp wrote this section.\n'),markers)!,/not a list item/u);
 assert.match(internalContent(cite('  continuation without an entry\n'),markers)!,/start with a list item/u);
 assert.equal(internalContent(cite(''),markers),'empty citation block');
 assert.match(internalContent('<!-- public-citations -->\n- Acmecorp. Paper. 2026\n',markers)!,/not closed/u);
 assert.match(internalContent('- Acmecorp. Paper.\n<!-- /public-citations -->\n',markers)!,/closed without being opened/u);
 assert.match(internalContent('<!-- public-citations -->\n- a\n<!-- public-citations -->\n- b\n<!-- /public-citations -->\n',markers)!,/opened twice/u);
 for(const leak of ['- Notes from ChatGPT. 2026.\n','- See /Users/someone/notes.md\n'])
  assert.equal(internalContent(cite(leak),markers),'internal tooling or local path');
 assert.equal(internalContent('Acmecorp is not a marker here.\n',[]),null);
});

test('private marker is confined to the protected release build', () => {
 const workflow = (name: string) => readFileSync(new URL(`../.github/workflows/${name}.yml`, import.meta.url), 'utf8');
 assert.doesNotMatch(workflow('ci'), /ENIGM_PRIVATE_MARKERS/u);
 const release = workflow('release');
 const build = release.split('\n  build:\n')[1]!.split('\n  attest:\n')[0]!;
 assert.match(build, /^    environment: release$/mu);
 assert.match(build, /secrets\.ENIGM_PRIVATE_MARKERS/u);
 assert.match(build, /ENIGM_REQUIRE_PRIVATE_MARKERS: '1'/u);
 assert.doesNotMatch(release, /pull_request/u);
});
