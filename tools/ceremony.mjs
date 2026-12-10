#!/usr/bin/env node
// Root keys, the log key and the policy of an EC-PQAI deployment, from the command line.
// It uses no network: run it on a machine that has none. Secret files are created readable by
// their owner only and are never overwritten.
//
//   root-new <seed-file>                         a root key; prints its public key
//   root-public <seed-file>                      the public key of a root key
//   log-new <seed-file>                          the key of a transparency log
//   log-continue <ed25519-seed-file> <seed-file> the key of a log that witnesses already know: its
//                                                Ed25519 key stays, the post-quantum half is new
//   log-public <seed-file> <origin>              its public key, and the line witnesses need
//   policy-encode <policy.json> <policy-file>    the policy to be signed
//   policy-sign <seed-file> <policy-file> <signature-file>
//   policy-assemble <policy-file> <signed-file> <root index>=<signature-file> ...
//   policy-verify <signed-file> <roots.json>     as a client would, at the current time
//   root-set <roots.json>                        the identifier of the root set, as the service lists it
//
// policy.json: {"serial", "issued", "expires", "writeSuites", "readSuites",
// "minProtocolVersion", "deepStepDays", "logKeys": [{"origin", "key", "notBefore", "notAfter"}],
// "witnesses": [{"name", "operator", "type", "key"}], "quorum", "quorumPostQuantum",
// "quorumBoth"}; times in milliseconds or as ISO dates, keys in base64. roots.json: the five
// public root keys in base64, in order. A policy needs the signatures of three of them.
import {createHash, randomBytes} from 'node:crypto';
import {existsSync, readFileSync, writeFileSync} from 'node:fs';
import {dirname, join} from 'node:path';
import {fileURLToPath} from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const {Envelopes, LogOperator, PolicyAuthority, rootSetId, wasmBridge} = await import(join(here, '..', 'dist', 'messaging', 'index.js'));

const ROOT_SEED_BYTES = 160;
const LOG_SEED_BYTES = 64;
const base64 = bytes => Buffer.from(bytes).toString('base64');
const fromBase64 = text => new Uint8Array(Buffer.from(text, 'base64'));
const fingerprint = bytes => createHash('sha256').update(bytes).digest('hex').slice(0, 32).replace(/(.{4})(?=.)/g, '$1 ');
const time = value => (typeof value === 'number' ? value : Date.parse(value));
const fail = message => {
  process.stderr.write(`${message}\n`);
  process.exit(1);
};

function read(path, length) {
  if (!existsSync(path)) fail(`${path} does not exist`);
  const bytes = new Uint8Array(readFileSync(path));
  if (length !== undefined && bytes.length !== length) fail(`${path} is not ${length} bytes`);
  return bytes;
}

function writeNew(path, bytes, secret) {
  if (existsSync(path)) fail(`${path} exists already; nothing was written`);
  writeFileSync(path, bytes, {mode: secret ? 0o600 : 0o644, flag: 'wx'});
}

const core = await wasmBridge(readFileSync(join(here, '..', 'wasm', 'ecpqai-verify.wasm')));
const [authority, operator, verifier] = [new PolicyAuthority(core), new LogOperator(core), new Envelopes(core)];
const [command, ...args] = process.argv.slice(2);
const need = count => {
  if (args.length < count) fail(`${command} takes ${count} arguments; see the top of this file`);
};

const commands = {
  async 'root-new'() {
    need(1);
    const seeds = new Uint8Array(randomBytes(ROOT_SEED_BYTES));
    writeNew(args[0], seeds, true);
    await commands['root-public']();
  },
  async 'root-public'() {
    need(1);
    const publicKey = await authority.rootPublicKey(read(args[0], ROOT_SEED_BYTES));
    process.stdout.write(`public key: ${base64(publicKey)}\nfingerprint: ${fingerprint(publicKey)}\n`);
  },
  async 'log-new'() {
    need(1);
    writeNew(args[0], new Uint8Array(randomBytes(LOG_SEED_BYTES)), true);
    process.stdout.write(`written ${args[0]}\n`);
  },
  async 'log-continue'() {
    need(2);
    // Witnesses know a log by its origin and its Ed25519 key. Keeping that key keeps the log.
    writeNew(args[1], Buffer.concat([read(args[0], 32), randomBytes(32)]), true);
    process.stdout.write(`written ${args[1]}\n`);
  },
  async 'log-public'() {
    need(2);
    const signed = await operator.signCheckpoint(read(args[0], LOG_SEED_BYTES), args[1], 0, new Uint8Array(createHash('sha256').digest()), new Uint8Array(randomBytes(32)));
    process.stdout.write(`public key: ${base64(signed.publicKey)}\nfingerprint: ${fingerprint(signed.publicKey)}\nfor witnesses: ${signed.vkey}\n`);
  },
  async 'policy-encode'() {
    need(2);
    const fields = JSON.parse(readFileSync(args[0], 'utf8'));
    const policy = await authority.encode({
      ...fields,
      issued: time(fields.issued),
      expires: time(fields.expires),
      logKeys: fields.logKeys.map(key => ({origin: key.origin, key: fromBase64(key.key), notBefore: time(key.notBefore), notAfter: time(key.notAfter)})),
      witnesses: fields.witnesses.map(witness => ({...witness, key: fromBase64(witness.key)})),
    });
    writeNew(args[1], policy, false);
    process.stdout.write(`policy: ${policy.length} bytes\nfingerprint: ${fingerprint(policy)}\n`);
  },
  async 'policy-sign'() {
    need(3);
    const policy = read(args[1]);
    const signature = await authority.sign(read(args[0], ROOT_SEED_BYTES), policy, new Uint8Array(randomBytes(32)));
    writeNew(args[2], signature, false);
    process.stdout.write(`signed the policy with fingerprint ${fingerprint(policy)}\n`);
  },
  async 'policy-assemble'() {
    need(3);
    const signatures = args.slice(2).map(item => {
      const [index, path] = item.split('=');
      if (!/^[0-4]$/.test(index) || !path) fail(`"${item}" is not <root index>=<signature-file>`);
      return {root: Number(index), signature: read(path)};
    });
    writeNew(args[1], await authority.assemble(read(args[0]), signatures), false);
    process.stdout.write(`written ${args[1]} with ${signatures.length} signatures\n`);
  },
  async 'root-set'() {
    need(1);
    const roots = JSON.parse(readFileSync(args[0], 'utf8')).map(fromBase64);
    process.stdout.write(`root set: ${Buffer.from(rootSetId(roots)).toString('hex')}\n`);
  },
  async 'policy-verify'() {
    need(2);
    const roots = JSON.parse(readFileSync(args[1], 'utf8')).map(fromBase64);
    const accepted = await verifier.acceptPolicy(read(args[0]), roots, 0, Date.now()).catch(() => fail('the policy is NOT accepted: signatures, dates or content'));
    process.stdout.write(`accepted: serial ${accepted.serial}, expires ${new Date(accepted.expires).toISOString()}\n`);
  },
};

if (!commands[command]) fail(`unknown command; see the top of ${fileURLToPath(import.meta.url)}`);
try {
  await commands[command]();
} catch (error) {
  if (error?.status === 'input') {
    fail('refused: a value is outside what the protocol allows. A policy and each log key in it last at most 90 days; '
      + 'a policy has 1 to 4 log keys and 1 to 32 witnesses with distinct keys; the quorum cannot exceed the operators listed.');
  }
  if (error?.status === 'rejected') fail('refused: it does not verify');
  throw error;
}
