import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { validateReleaseMetadata } from '../scripts/verify-release.mjs';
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
