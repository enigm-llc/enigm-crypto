import assert from "node:assert/strict";
import test from "node:test";
import { generateIdentity, generateKemBundle } from "../src/index.ts";
import {
  AdapterConformanceError,
  verifyDeviceKeyStoreConformance,
  verifySecureStateStoreConformance,
  type DeviceKeyStore,
  type SecureStateStore,
} from "../src/sdk/index.ts";
import { encodeBase64 } from "../src/core/base64.ts";

const queuedStore = (): SecureStateStore & { rows: Map<string, string> } => {
  const rows = new Map<string, string>();
  const queues = new Map<string, Promise<unknown>>();
  return {
    rows,
    read: async (id) => rows.get(id) ?? null,
    write: async (id, value) => { rows.set(id, value); },
    delete: async (id) => { rows.delete(id); },
    exclusive: <T>(id: string, action: () => Promise<T>): Promise<T> => {
      const operation = (queues.get(id) ?? Promise.resolve()).catch(() => {}).then(action);
      queues.set(id, operation);
      return operation;
    },
  };
};

const failedChecks = async (run: Promise<unknown>): Promise<string[]> => {
  try {
    await run;
  } catch (error) {
    assert.ok(error instanceof AdapterConformanceError);
    return error.report.failed.map((item) => item.check);
  }
  return [];
};

test("a correct secure state store passes and leaves no records behind", async () => {
  const store = queuedStore();
  store.rows.set("real-account", "untouched");
  const report = await verifySecureStateStoreConformance(store, { namespace: "conformance-test", largeValueBytes: 64 * 1024 });
  assert.equal(report.failed.length, 0);
  assert.ok(report.passed.length >= 10);
  assert.deepEqual([...store.rows], [["real-account", "untouched"]]);
});

test("secure state store violations are reported by check", async () => {
  const cases: [string, (store: ReturnType<typeof queuedStore>) => SecureStateStore][] = [
    ["exclusive serializes operations for one account", (store) => ({ ...store, exclusive: (_id, action) => action() })],
    ["large records round-trip", (store) => ({ ...store, write: async (id, value) => { store.rows.set(id, value.slice(0, 32 * 1024)); } })],
    ["overwrites replace the whole record", (store) => ({
      ...store,
      write: async (id, value) => { const old = store.rows.get(id) ?? ""; store.rows.set(id, value + old.slice(value.length)); },
    })],
    ["missing records read as null", (store) => ({ ...store, read: async (id) => store.rows.get(id) ?? "" })],
    ["exclusive releases the lock after a failure", (store) => {
      let poisoned = new Set<string>();
      return {
        ...store,
        exclusive: async (id, action) => {
          if (poisoned.has(id)) return new Promise(() => {});
          try { return await action(); } catch (error) { poisoned = new Set([...poisoned, id]); throw error; }
        },
      };
    }],
  ];
  for (const [check, broken] of cases) {
    const failed = await failedChecks(
      verifySecureStateStoreConformance(broken(queuedStore()), { namespace: "broken", largeValueBytes: 64 * 1024 })
    );
    assert.ok(failed.includes(check), `${check} was not reported: ${failed.join(", ")}`);
  }
});

const deviceStore = (
  options: { shareBuffers?: boolean; aliasClassicKeys?: boolean; loseClaims?: boolean; implicitReserve?: boolean } = {}
): DeviceKeyStore => {
  const random = (length: number) => new Uint8Array(length).fill(3);
  const identity = generateIdentity(random);
  const state = {
    identity,
    bundles: [
      { bundle: generateKemBundle(identity, Date.now() + 600_000, random), lastResort: false },
      { bundle: generateKemBundle(identity, Date.now() + 600_000, (length) => new Uint8Array(length).fill(4)), lastResort: true },
    ],
  };
  const claims = new Map<string, string>();
  const consumed = new Set<string>();
  const claim = async (keyId: string, claimId: string) => {
    if (!state.bundles.some((item) => encodeBase64(item.bundle.keyId) === keyId)) throw new Error("unknown key");
    const existing = claims.get(keyId);
    if (existing !== undefined && existing !== claimId && !options.loseClaims) throw new Error("claimed by another session");
    claims.set(keyId, claimId);
  };
  // Distinct Uint8Array objects that still view the stored Ed25519/X25519 bytes.
  const view = (bytes: Uint8Array) => new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const aliased = () => {
    const copy = structuredClone(state);
    copy.identity.ed25519SecretKey = view(state.identity.ed25519SecretKey);
    copy.bundles.forEach((item, index) => { item.bundle.x25519SecretKey = view(state.bundles[index]!.bundle.x25519SecretKey); });
    return copy;
  };
  return {
    load: async () => (options.shareBuffers ? state : options.aliasClassicKeys ? aliased() : structuredClone(state)),
    consume: async (_account, keyId) => { consumed.add(keyId); },
    reserveForSession: async (_account, keyId, claimId) => claim(keyId, claimId),
    consumeForSession: async (_account, keyId, claimId) => {
      if (options.implicitReserve) await claim(keyId, claimId);
      else if (claims.get(keyId) !== claimId) throw new Error("no matching reservation");
      consumed.add(keyId);
    },
  };
};

test("a correct device key store passes", async () => {
  const report = await verifyDeviceKeyStoreConformance(deviceStore(), { accountId: "conformance" });
  assert.equal(report.failed.length, 0);
});

test("device key stores that share buffers or accept competing claims fail", async () => {
  assert.ok((await failedChecks(verifyDeviceKeyStoreConformance(deviceStore({ shareBuffers: true }), { accountId: "a" })))
    .includes("loads return independently owned private buffers"));
  assert.ok((await failedChecks(verifyDeviceKeyStoreConformance(deviceStore({ aliasClassicKeys: true }), { accountId: "a" })))
    .includes("loads return independently owned private buffers"));
  assert.ok((await failedChecks(verifyDeviceKeyStoreConformance(deviceStore({ loseClaims: true }), { accountId: "a" })))
    .includes("session claims are idempotent and exclusive"));
  assert.ok((await failedChecks(verifyDeviceKeyStoreConformance(deviceStore({ implicitReserve: true }), { accountId: "a" })))
    .includes("session claims are idempotent and exclusive"));
  const { reserveForSession: _reserve, consumeForSession: _consume, ...withoutClaims } = deviceStore();
  assert.ok((await failedChecks(verifyDeviceKeyStoreConformance(withoutClaims, { accountId: "a" })))
    .includes("session claims are idempotent and exclusive"));
});
