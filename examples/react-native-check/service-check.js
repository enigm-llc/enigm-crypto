// Two phones write to each other through a service: one runs this as 'first', the other as
// 'second'. Each creates an account in the native core and publishes it; from there the
// library's driver does the work, as it does in an application: it learns the other account
// from the transparency log, sends, and empties the queue.
//
// It is written for a development service: one that takes the session from the header
// x-test-session ("<account hex>:<device hex>"), gives its root keys at GET /dev/roots, makes a
// checkpoint at POST /dev/publish and is told who is in a conversation at POST
// /dev/conversation. An application gets all of that from its login, its build and its
// service instead.
const {MessagingClient, MessagingDriver, ServiceClient, nativeBridge, frame, unframe} = require('@enigm/crypto/messaging');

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

// Tries again while there is no result, and after a dropped connection.
async function until(what, attempt, seconds = 180) {
  for (let waited = 0; waited < seconds; waited += 1) {
    try {
      const result = await attempt();
      if (result !== undefined) return result;
    } catch (error) {
      if (!error.network) throw error;
    }
    await sleep(1000);
  }
  throw new Error(`timed out waiting for ${what}`);
}

export async function serviceCheck({role, url, directory, platform}, report = () => {}) {
  const other = ACCOUNTS[role === 'first' ? 'second' : 'first'];
  const accountId = ACCOUNTS[role];

  report('creating the account');
  const {client, created} = await MessagingClient.create(nativeBridge(), {
    path: `${directory}/service-check-${Date.now()}.db`, storageKey: new Uint8Array(32).fill(7), knownGeneration: 0,
    deviceSecret: new Uint8Array(32).fill(role === 'first' ? 1 : 2), accountId,
  }, Date.now());
  const session = `${hex(accountId)}:${hex(created.deviceId)}`;
  const api = new ServiceClient((operation, body) => until('the service', () => request('POST', `${url}/ecpqai/v1/${operation}`, body, session), 20));
  await api.appendEntry(created.entry);
  await api.publishKey('setup', created.setupKey);
  await api.publishKey('receive', created.receiveKey);
  await request('POST', `${url}/dev/conversation`, frame([CONVERSATION, ACCOUNTS.first, ACCOUNTS.second]));

  const heard = [];
  const kept = new Map();
  const driver = new MessagingDriver(client, api, {accountId, deviceId: created.deviceId}, {
    now: () => Date.now(),
    // A real application has the root keys compiled in.
    roots: unframe(await request('GET', `${url}/dev/roots`)),
    // A real application writes the generation next to the storage key, in the Keychain or the Keystore.
    saveGeneration: async () => {},
    load: async name => kept.get(name),
    save: async (name, value) => { kept.set(name, value); },
    receiveBudget: {windowMs: 1000, perDevice: 100, perAccount: 50},
    onMessage: async message => { heard.push(fromUtf8(message.content.body)); },
  });

  report('waiting for the other phone');
  await until('the other account in the log', async () => {
    // The witness job of a deployment; here the local service makes a checkpoint when asked.
    await request('POST', `${url}/dev/publish`);
    return driver.learn(other);
  });

  const receive = () => until('a message', async () => ((await driver.pump()) && heard.length ? heard[heard.length - 1] : undefined));
  let result;
  if (role === 'first') {
    report('sending');
    await driver.send(CONVERSATION, [other], {contentType: 1, sentAt: Date.now(), body: utf8(`hello from ${platform}`)});
    report('waiting for the answer');
    result = await receive();
  } else {
    report('waiting for a message');
    result = await receive();
    report('answering');
    await driver.send(CONVERSATION, [other], {contentType: 1, sentAt: Date.now(), body: utf8(`hello back from ${platform}`)});
  }
  await driver.pump();
  await driver.maintain(true);
  return `heard "${result}"`;
}
