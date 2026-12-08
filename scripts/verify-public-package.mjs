import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { isAbsolute, join, dirname } from 'node:path';
import { missingNativeArtifacts } from './native-artifacts.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const npmCli = process.env.npm_execpath;
if (!npmCli || !isAbsolute(npmCli)) throw new Error('Run public package verification through npm.');
const manifest = JSON.parse(await readFile(join(root, 'package.json'), 'utf8'));
const description = JSON.parse(execFileSync(process.execPath,
  [npmCli, 'pack', '--dry-run', '--ignore-scripts', '--json'], { cwd: root, encoding: 'utf8' }));
const files = description[0].files.map(file => file.path);
const roots = new Set(manifest.files);
// Private names that must never ship are kept out of this public repository: CI passes them as
// the ENIGM_PRIVATE_MARKERS secret (comma-separated). Release workflows set
// ENIGM_REQUIRE_PRIVATE_MARKERS=1 so a missing secret fails closed instead of skipping the check.
const escapeRegExp = value => value.replace(/[.*+?^${}()|[\]\\/]/gu, '\\$&');
const privateMarkers = (process.env.ENIGM_PRIVATE_MARKERS ?? '')
  .split(',').map(value => value.trim()).filter(Boolean);
if (privateMarkers.length === 0) {
  if (process.env.ENIGM_REQUIRE_PRIVATE_MARKERS === '1') throw new Error('ENIGM_PRIVATE_MARKERS is required for release verification.');
  console.warn('ENIGM_PRIVATE_MARKERS is not set: private-name checks are skipped (allowed outside release workflows).');
}
const privateMarkerPattern = privateMarkers.map(escapeRegExp).join('|');
const privatePathPattern = privateMarkerPattern ? `|\\.?(?:${privateMarkerPattern})` : '';
const privateTextPattern = privateMarkerPattern ? `${privateMarkerPattern}|` : '';
for (const file of files) {
  assert(file === 'package.json' || [...roots].some(allowed => file === allowed || file.startsWith(`${allowed}/`)), `Unexpected public file: ${file}`);
  assert(!new RegExp(String.raw`(^|\/)(node_modules|\.git|\.env[^/]*|test|tests|scripts|superpowers|\.superpowers${privatePathPattern})(\/|$)`, 'iu').test(file), `Internal payload: ${file}`);
}
// Release workflows set ENIGM_REQUIRE_NATIVE_ARTIFACTS=1: the tarball must then carry every native
// binary it declares, built by the release jobs. Outside a release they are usually not built.
const missingNative = missingNativeArtifacts(files);
if (process.env.ENIGM_REQUIRE_NATIVE_ARTIFACTS === '1') {
  assert.deepEqual(missingNative, [], `Missing native artifacts: ${missingNative.join(', ')}`);
} else if (missingNative.length > 0) {
  console.warn(`Native artifacts not built (required only for a release): ${missingNative.length} missing.`);
}
for (const required of ['README.md', 'LICENSE', 'NOTICE', 'SECURITY.md', 'CHANGELOG.md', 'THIRD-PARTY-LICENSES.txt', 'docs/PRIVACY.md', 'docs/SECURITY-ASSESSMENT.md']) {
  assert(files.includes(required), `Missing public document: ${required}`);
}
const internalLanguage = new RegExp(String.raw`\b(?:${privateTextPattern}ChatGPT|OpenAI|superpowers|agentic|SKILL\.md)\b|\/Users\/|\/Desktop\/projects\/`, 'iu');
const documents = files.filter(file => file.endsWith('.md'));
await Promise.all(documents.map(async file => {
  const text = await readFile(join(root, file), 'utf8');
  assert(!internalLanguage.test(text), `Internal content in public documentation: ${file}`);
  for (const match of text.matchAll(/\[[^[\]]+\]\(([^()\s]+)(?:\s+"[^"]*")?\)/gu)) {
    const link = match[1].split('#')[0];
    if (!link || /^[a-z]+:/iu.test(link)) continue;
    const target = join(dirname(file), link).replaceAll('\\', '/');
    assert(files.includes(target) || files.some(item => item.startsWith(`${target}/`)), `Broken public link in ${file}: ${link}`);
  }
}));
const exampleFiles = (await readdir(join(root, 'examples'))).filter(file => file.endsWith('.ts'));
await Promise.all(exampleFiles.map(async file => {
  const text = await readFile(join(root, 'examples', file), 'utf8');
  assert(!/from\s+['"]\.\.\/src\//u.test(text), `Private source import in example: ${file}`);
}));
const notices = await readFile(join(root, 'THIRD-PARTY-LICENSES.txt'), 'utf8');
await Promise.all(Object.entries(manifest.dependencies).map(async ([dependency, version]) => {
  const license = await readFile(join(root, 'node_modules', dependency, 'LICENSE'), 'utf8');
  assert(notices.includes(`${dependency} ${version}`) && notices.includes(license.trim()), `Missing bundled license: ${dependency}`);
}));
console.log(`Public package verified: ${files.length} allowlisted files, local links, consumer examples and bundled licenses.`);
