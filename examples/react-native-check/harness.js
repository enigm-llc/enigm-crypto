// What the on-device checks share: a service made of library calls (policy authority, log
// operator and one witness) and accounts in their own stores, all through the native module.
const {Envelopes, LogOperator, MessagingClient, PolicyAuthority, nativeBridge} = require('@enigm/crypto/messaging');
const {ed25519} = require('@noble/curves/ed25519.js');
const {sha256} = require('@noble/hashes/sha2.js');

export const DAY = 24 * 60 * 60 * 1000;
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
export const utf8 = text => Uint8Array.from(unescape(encodeURIComponent(text)), c => c.charCodeAt(0));
export const fromUtf8 = bytes => decodeURIComponent(escape(String.fromCharCode(...bytes)));
const concat = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let at = 0; for (const p of parts) { out.set(p, at); at += p.length; } return out; };
const base64 = bytes => { let out = ''; for (let i = 0; i < bytes.length; i += 3) { const n = (bytes[i] << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0); out += B64[n >> 18] + B64[(n >> 12) & 63] + (i + 1 < bytes.length ? B64[(n >> 6) & 63] : '=') + (i + 2 < bytes.length ? B64[n & 63] : '='); } return out; };
const compare = (a, b) => { for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] - b[i]; return 0; };
let counter = 0;
export const random = length => { const out = new Uint8Array(length); for (let at = 0; at < length; at += 32) out.set(sha256(utf8(`check ${Date.now()} ${counter++}`)).subarray(0, Math.min(32, length - at)), at); return out; };

/** The policy, the log and its witness, and the device lists the log records. */
export async function createService(now) {
  const core = nativeBridge();
  const [authority, operator, keys] = [new PolicyAuthority(core), new LogOperator(core), new Envelopes(core)];
  const origin = 'keys.example/v2';
  const rootSeeds = [random(160), random(160), random(160), random(160), random(160)];
  const roots = [];
  for (const seeds of rootSeeds) roots.push(await authority.rootPublicKey(seeds));
  const logSeeds = random(64);
  const logPublicKey = await keys.identityPublicKey(logSeeds);
  const witnessName = 'w.example/one';
  const witnessSecret = random(32);
  const witnessKey = ed25519.getPublicKey(witnessSecret);
  const cosign = (text, seconds) => {
    const id = sha256(concat(utf8(witnessName), utf8('\n'), Uint8Array.of(4), witnessKey)).subarray(0, 4);
    const time = new Uint8Array(8);
    new DataView(time.buffer).setBigUint64(0, BigInt(seconds));
    const signature = ed25519.sign(utf8(`cosignature/v1\ntime ${seconds}\n${text}`), witnessSecret);
    return `— ${witnessName} ${base64(concat(id, time, signature))}\n`;
  };
  const policy = await authority.encode({
    serial: 1, issued: now - DAY, expires: now + 60 * DAY, writeSuites: [1], readSuites: [1], minProtocolVersion: 1, deepStepDays: 0,
    logKeys: [{origin, key: logPublicKey, notBefore: now - DAY, notAfter: now + 60 * DAY}],
    witnesses: [{name: witnessName, operator: 1, type: 4, key: witnessKey}],
    quorum: 1, quorumPostQuantum: 0, quorumBoth: 0,
  });
  const signed = await authority.assemble(policy, [
    {root: 0, signature: await authority.sign(rootSeeds[0], policy, random(32))},
    {root: 2, signature: await authority.sign(rootSeeds[2], policy, random(32))},
    {root: 4, signature: await authority.sign(rootSeeds[4], policy, random(32))},
  ]);

  const leaves = [];
  let map = [];
  let lastEvent = new Uint8Array(32);
  const tags = new Map();
  return {
    signed,
    roots,
    keys,
    get size() { return leaves.length; },
    /** Records where an account's device list stands. */
    async record(accountId, entries) {
      const list = await keys.verifyDeviceList(entries);
      const hashes = await operator.hashes({accountId, era: list.era, seq: list.seq, entryHash: list.head, firstEntryHash: list.genesis});
      map = [...map.filter(entry => compare(entry.tag, hashes.tag) !== 0), {tag: hashes.tag, value: hashes.value}].sort((a, b) => compare(a.tag, b.tag));
      lastEvent = hashes.event;
      leaves.push(await operator.leaf(hashes.event, await operator.mapRoot(map)));
      tags.set(base64(accountId), hashes.tag);
    },
    /** The newest checkpoint, signed by the log and cosigned by the witness. */
    async checkpoint() {
      const root = await operator.treeRoot(leaves);
      const {note} = await operator.signCheckpoint(logSeeds, origin, leaves.length, root, random(32));
      const text = note.split('\n\n')[0] + '\n';
      const taken = await operator.witnessAnswer({origin, size: leaves.length, root}, witnessName, [{type: 4, key: witnessKey}], cosign(text, Math.floor(now / 1000) - 5));
      if (taken.lines.length !== 1) throw new Error('witness answer');
      return utf8(note + taken.lines.map(item => item.line + '\n').join(''));
    },
    consistency: fromSize => (fromSize === 0 ? Promise.resolve([]) : operator.consistencyProof(fromSize, leaves)),
    proof: accountId => operator.accountProof(map, tags.get(base64(accountId)), lastEvent, leaves),
  };
}

/** A new account with one device, in its own store, recorded in the log. */
export async function createUser(service, directory, run, tag, now) {
  const bridge = nativeBridge();
  const accountId = new Uint8Array(16).fill(tag);
  const options = {path: `${directory}/check-${run}-${tag}.db`, storageKey: new Uint8Array(32).fill(7), knownGeneration: 0, deviceSecret: new Uint8Array(32).fill(tag), accountId};
  const {client, created} = await MessagingClient.create(bridge, options, now);
  await service.record(accountId, [created.entry]);
  return {bridge, client, created, accountId, options, entries: [created.entry], peer: {accountId, deviceId: created.deviceId}};
}
