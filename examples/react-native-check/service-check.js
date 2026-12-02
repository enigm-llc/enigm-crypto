// Two phones write to each other through a service: one runs this as 'first', the other as
// 'second'. Each creates an account in the native core, publishes it, learns the other from
// the transparency log and exchanges a message in each direction. The service is the local
// one of the backend (tests/ecpqai/local-server.ts) or any deployment with the same API.
const {MessagingClient, ServiceClient, nativeBridge, frame, unframe} = require('@enigm/crypto/messaging');

const CONVERSATION = new Uint8Array(16).fill(0xc0);
const ACCOUNTS = {first: new Uint8Array(16).fill(0xa1), second: new Uint8Array(16).fill(0xb2)};
const utf8 = text => Uint8Array.from(unescape(encodeURIComponent(text)), c => c.charCodeAt(0));
const fromUtf8 = bytes => decodeURIComponent(escape(String.fromCharCode(...bytes)));
const hex = bytes => Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

// React Native's fetch does not carry binary bodies everywhere; XMLHttpRequest does.
const request = (method, url, body, session) => new Promise((resolve, reject) => {
  const xhr = new XMLHttpRequest();
  xhr.open(method, url);
  xhr.responseType = 'arraybuffer';
  xhr.setRequestHeader('content-type', 'application/octet-stream');
  if (session) xhr.setRequestHeader('x-test-session', session);
  xhr.onload = () => (xhr.status >= 200 && xhr.status < 300
    ? resolve(new Uint8Array(xhr.response ?? new ArrayBuffer(0)))
    : reject(Object.assign(new Error(`${method} ${url}: ${xhr.status}`), {status: xhr.status})));
  xhr.onerror = () => reject(Object.assign(new Error(`${method} ${url}: no answer`), {network: true}));
  xhr.send(body ? body.buffer.slice(body.byteOffset, body.byteOffset + body.byteLength) : null);
});

async function until(what, attempt, seconds = 180) {
  for (let waited = 0; waited < seconds; waited += 1) {
    try {
      const result = await attempt();
      if (result !== undefined) return result;
    } catch (error) {
      // A dropped connection is tried again; an answer the service gave is final only above 499.
      if (!error.network && (!error.status || error.status >= 500)) throw error;
    }
    await sleep(1000);
  }
  throw new Error(`timed out waiting for ${what}`);
}

export async function serviceCheck({role, url, directory, platform}, report = () => {}) {
  const other = role === 'first' ? 'second' : 'first';
  const accountId = ACCOUNTS[role];
  const now = () => Date.now();

  report('creating the account');
  const {client, created} = await MessagingClient.create(nativeBridge(), {
    path: `${directory}/service-check-${Date.now()}.db`, storageKey: new Uint8Array(32).fill(7), knownGeneration: 0,
    deviceSecret: new Uint8Array(32).fill(role === 'first' ? 1 : 2), accountId,
  }, now());
  const session = `${hex(accountId)}:${hex(created.deviceId)}`;
  const api = new ServiceClient((operation, body) => request('POST', `${url}/ecpqai/v1/${operation}`, body, session));
  await api.appendEntry(created.entry);
  await api.publishKey('setup', created.setupKey);
  await api.publishKey('receive', created.receiveKey);
  // A real application has the root keys compiled in.
  const roots = unframe(await request('GET', `${url}/dev/roots`));
  await client.usePolicy(await api.policy(), roots, now());
  await request('POST', `${url}/dev/conversation`, frame([CONVERSATION, ACCOUNTS.first, ACCOUNTS.second]));

  report('waiting for the other phone');
  await until('the other account', () => api.deviceList(ACCOUNTS[other]).then(list => (list.entries.length ? list : undefined)));
  let size = 0;
  const learn = async () => {
    await request('POST', `${url}/dev/publish`);
    const proved = await until('a proof', () => api.accountProof(ACCOUNTS[other]), 30);
    const checkpoint = await api.checkpoint();
    await client.useCheckpoint(checkpoint.note, await api.consistency(size, checkpoint.size), now());
    size = checkpoint.size;
    const {entries} = await api.deviceList(ACCOUNTS[other], 0, proved.seq + 1);
    await client.acceptList(ACCOUNTS[other], entries, proved.proof);
    const peers = await client.recipients([ACCOUNTS[other]]);
    for (const peer of peers) await client.acceptKeys(peer, await api.publishedKeys(peer), now());
    return peers;
  };
  // The log may grow between the proof and the checkpoint while both phones register.
  const peers = await until('the other account in the log', () => learn().catch(error => {
    if (error.status) throw error;
    return undefined;
  }), 30);

  const send = async body => {
    const sent = await client.send(CONVERSATION, [ACCOUNTS[other]], {contentType: 1, sentAt: now(), body: utf8(body)}, now());
    await api.putObject(sent.object, [ACCOUNTS[other]]);
    await api.putPackets(sent.messageId, sent.packets);
    if (sent.capsule) await api.putCapsule(sent.messageId, sent.capsule);
  };
  const receive = () => until('a message', async () => {
    for (const item of await api.queue()) {
      if (!item.messageId) {
        await client.receiveDetached(item.from, item.packet, now());
        await api.acknowledge(item.reference);
        continue;
      }
      const received = await client.receive({
        from: item.from, conversationId: item.conversationId, messageId: item.messageId, contentHash: item.contentHash,
        packet: item.packet, knownAccount: true,
      }, now());
      await api.acknowledge(item.reference, received.capsule);
      const content = await client.read(await api.object(item.messageId), item.conversationId, item.messageId, item.from);
      return fromUtf8(content.body);
    }
    return undefined;
  });

  let heard;
  if (role === 'first') {
    report('sending');
    for (const peer of peers) await client.prepareSession(peer, now());
    await send(`hello from ${platform}`);
    report('waiting for the answer');
    heard = await receive();
  } else {
    report('waiting for a message');
    heard = await receive();
    report('answering');
    for (const peer of peers) await client.prepareSession(peer, now());
    await send(`hello back from ${platform}`);
  }
  for (const accepted of await api.acceptances()) await client.accepted(accepted.device, accepted.epoch);
  return `heard "${heard}"`;
}
