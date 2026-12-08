import assert from 'node:assert/strict';
import test from 'node:test';
import { spawnSync } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';

test('cold core import and UTF-8 encoding work without web text APIs', async () => {
  // Bundle the module first: a TypeScript loader in the child would itself need the
  // APIs the test removes, so the child imports plain JavaScript with no loader.
  const directory = await mkdtemp(join(tmpdir(), 'enigm-utf8-'));
  try {
    const bundle = join(directory, 'bytes.mjs');
    await build({ entryPoints: ['src/core/bytes.ts'], outfile: bundle, bundle: true,
      format: 'esm', platform: 'neutral', target: 'es2022', logLevel: 'silent' });
    const result = spawnSync(process.execPath, ['--input-type=module', '-e', `
      import assert from 'node:assert/strict';
      const encoder = new TextEncoder();
      const values = ['', 'ASCII', 'español', '😀', '中文日本語', '\\0', '\\ud800', '\\udc00', '\\ud800A', '\\ud800\\ud800\\udc00'];
      const expected = values.map(value => encoder.encode(value));
      delete globalThis.TextEncoder;
      delete globalThis.TextDecoder;
      delete globalThis.Buffer;
      const api = await import(${JSON.stringify(pathToFileURL(bundle).href)});
      values.forEach((value, index) => assert.deepEqual(api.utf8(value), expected[index]));
      assert.equal(globalThis.TextEncoder, undefined);
      assert.equal(globalThis.TextDecoder, undefined);
      assert.equal(globalThis.Buffer, undefined);
    `], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
