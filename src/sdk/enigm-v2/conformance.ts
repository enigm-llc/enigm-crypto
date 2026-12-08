import type { SecureStateStore } from "../../adapters/storage.js";
import type { DeviceKeyStore } from "../../adapters/device-keys.js";
import { assertWellFormedUtf16 } from "../../core/utf8.js";
import { equal } from "../../core/bytes.js";
import { encodeBase64 } from "../../core/base64.js";

/**
 * Host adapter conformance checks. Run them in the app's own test suite, on the target device,
 * against the production adapter, using a disposable account: they write, overwrite and delete
 * records and, for device keys, claim and consume one one-time key.
 *
 * They detect contract violations visible from one process (lost or merged writes, missing
 * serialization, shared private buffers, non-idempotent claims). They cannot prove crash
 * atomicity, cross-process locking or backup-rollback resistance: test those with the platform
 * procedures described in docs/ADAPTERS.md and keep the evidence with the release.
 */
export type AdapterConformanceReport = {
  passed: string[];
  failed: { check: string; reason: string }[];
};

export class AdapterConformanceError extends Error {
  constructor(public readonly report: AdapterConformanceReport) {
    super(
      `Adapter conformance failed: ${report.failed.map((item) => `${item.check} (${item.reason})`).join("; ")}`
    );
    this.name = "AdapterConformanceError";
  }
}

const runChecks = async (
  checks: readonly [string, () => Promise<void>][]
): Promise<AdapterConformanceReport> => {
  const report: AdapterConformanceReport = { passed: [], failed: [] };
  // Sequential on purpose: each check owns the records it touches.
  for (const [check, run] of checks) {
    try {
      await run();
      report.passed.push(check);
    } catch (error) {
      report.failed.push({ check, reason: error instanceof Error ? error.message : String(error) });
    }
  }
  if (report.failed.length) throw new AdapterConformanceError(report);
  return report;
};

const expect = (condition: boolean, reason: string): void => {
  if (!condition) throw new Error(reason);
};

const delay = (milliseconds: number) =>
  new Promise<void>((resolve) => setTimeout(resolve, milliseconds));

/**
 * Verifies a SecureStateStore. `namespace` prefixes every label and lock key used; choose one no
 * real account uses. All records written are deleted before returning.
 */
export const verifySecureStateStoreConformance = async (
  store: SecureStateStore,
  options: { namespace: string; largeValueBytes?: number }
): Promise<AdapterConformanceReport> => {
  assertWellFormedUtf16(options.namespace, "Conformance namespace");
  if (!options.namespace) throw new Error("A conformance namespace is required.");
  const largeValueBytes = options.largeValueBytes ?? 4 * 1024 * 1024;
  if (!Number.isSafeInteger(largeValueBytes) || largeValueBytes < 1)
    throw new Error("Invalid conformance value size.");
  const label = (name: string) => `${options.namespace}:${name}`;
  const used = new Set<string>();
  const key = (name: string) => {
    const value = label(name);
    used.add(value);
    return value;
  };
  try {
    return await runChecks([
      ["missing records read as null", async () => {
        expect((await store.read(key("missing"))) === null, "read of an unwritten label is not null");
      }],
      ["writes round-trip exact strings", async () => {
        // Session state is JSON; preserve every code point, including supplementary ones.
        const value = JSON.stringify({ text: "ñ 😀 \u0000  ", n: [1, 2, 3] });
        await store.write(key("exact"), value);
        expect((await store.read(key("exact"))) === value, "read value differs from written value");
      }],
      ["large records round-trip", async () => {
        const value = "x".repeat(largeValueBytes - 1) + "y";
        await store.write(key("large"), value);
        const read = await store.read(key("large"));
        expect(read === value, `a ${largeValueBytes}-byte value was truncated or altered`);
      }],
      ["overwrites replace the whole record", async () => {
        await store.write(key("overwrite"), "a".repeat(1024));
        await store.write(key("overwrite"), "b");
        expect((await store.read(key("overwrite"))) === "b", "overwrite kept stale bytes");
      }],
      ["labels are isolated", async () => {
        await store.write(key("left"), "left");
        await store.write(key("right"), "right");
        await store.delete(key("right"));
        expect((await store.read(key("left"))) === "left", "deleting one label affected another");
        expect((await store.read(key("right"))) === null, "deleted label still readable");
      }],
      ["deleting a missing record succeeds", async () => {
        await store.delete(key("never-written"));
      }],
      ["concurrent writes leave one complete value", async () => {
        const values = Array.from({ length: 16 }, (_, index) => `${index}:`.padEnd(64 * 1024, String.fromCharCode(97 + index)));
        await Promise.all(values.map((value) => store.write(key("race"), value)));
        const read = await store.read(key("race"));
        expect(read !== null && values.includes(read), "concurrent writes produced a merged or missing record");
      }],
      ["exclusive returns the operation result", async () => {
        const result = await store.exclusive(key("lock-result"), async () => 42);
        expect(result === 42, "exclusive did not return the operation result");
      }],
      ["exclusive serializes operations for one account", async () => {
        const lock = key("lock-serial");
        let active = 0;
        let overlap = false;
        const order: number[] = [];
        await Promise.all(Array.from({ length: 8 }, (_, index) =>
          store.exclusive(lock, async () => {
            active += 1;
            if (active > 1) overlap = true;
            await delay(5);
            order.push(index);
            active -= 1;
          })
        ));
        expect(!overlap, "two operations for the same account ran concurrently");
        expect(order.length === 8, "an exclusive operation did not run");
      }],
      ["exclusive read-modify-write loses no updates", async () => {
        const lock = key("lock-counter");
        const record = key("counter");
        await store.write(record, "0");
        await Promise.all(Array.from({ length: 20 }, () =>
          store.exclusive(lock, async () => {
            const current = Number(await store.read(record));
            await delay(1);
            await store.write(record, String(current + 1));
          })
        ));
        expect((await store.read(record)) === "20", "concurrent exclusive updates were lost");
      }],
      ["exclusive releases the lock after a failure", async () => {
        const lock = key("lock-failure");
        const failure = new Error("conformance failure");
        let rejectedWith: unknown;
        try {
          await store.exclusive(lock, async () => { throw failure; });
        } catch (error) {
          rejectedWith = error;
        }
        expect(rejectedWith === failure, "exclusive did not propagate the operation's rejection");
        let timer: ReturnType<typeof setTimeout> | undefined;
        const after = await Promise.race([
          store.exclusive(lock, async () => "released"),
          new Promise<string>((resolve) => { timer = setTimeout(() => resolve("deadlocked"), 5_000); }),
        ]).finally(() => clearTimeout(timer));
        expect(after === "released", "a failed operation kept the account lock");
      }],
    ]);
  } finally {
    await Promise.all([...used].map((value) => store.delete(value).catch(() => undefined)));
  }
};

type DeviceKeyLoad = Awaited<ReturnType<DeviceKeyStore["load"]>>;

/** Every private buffer the SDK wipes after using a load. */
const privateBuffers = (state: DeviceKeyLoad): Uint8Array[] => [
  state.identity.mlDsaSeed,
  state.identity.ed25519SecretKey,
  ...state.bundles.flatMap((item) => [item.bundle.mlKemSeed, item.bundle.x25519SecretKey]),
];

/** Copies of every private key, with bundles keyed by their key id. */
const privateKeyBytes = (state: DeviceKeyLoad): Map<string, Uint8Array[]> => {
  const keys = new Map<string, Uint8Array[]>([
    ["identity", [state.identity.mlDsaSeed.slice(), state.identity.ed25519SecretKey.slice()]],
  ]);
  for (const item of state.bundles) {
    const id = `bundle:${encodeBase64(item.bundle.keyId)}`;
    expect(!keys.has(id), "a load returned the same bundle key id twice");
    keys.set(id, [item.bundle.mlKemSeed.slice(), item.bundle.x25519SecretKey.slice()]);
  }
  return keys;
};

const sameKeyBytes = (actual: Map<string, Uint8Array[]>, expected: Map<string, Uint8Array[]>): boolean =>
  actual.size === expected.size &&
  [...expected].every(([id, buffers]) => {
    const other = actual.get(id);
    return other !== undefined && other.length === buffers.length &&
      buffers.every((buffer, index) => equal(other[index]!, buffer));
  });

/**
 * Verifies a DeviceKeyStore for a disposable `accountId` holding at least one one-time
 * (non-last-resort) bundle. One one-time key is claimed and consumed.
 */
export const verifyDeviceKeyStoreConformance = async (
  store: DeviceKeyStore,
  options: { accountId: string }
): Promise<AdapterConformanceReport> => {
  assertWellFormedUtf16(options.accountId, "Conformance account identifier");
  const load = () => store.load(options.accountId);
  let oneTimeKeyId: string | undefined;
  return runChecks([
    ["loads return independently owned private buffers", async () => {
      const first = await load();
      const second = await load();
      const original = privateKeyBytes(second);
      // The SDK wipes every private buffer of a load after each operation (device-keys.ts). That
      // must not change another load or the stored keys, whatever views the adapter returns.
      for (const buffer of privateBuffers(first)) buffer.fill(0);
      expect(sameKeyBytes(privateKeyBytes(second), original), "wiping one load changed another");
      expect(sameKeyBytes(privateKeyBytes(await load()), original),
        "wiping a load destroyed a stored identity or bundle key");
    }],
    ["a one-time bundle is available", async () => {
      const item = (await load()).bundles.find((candidate) => !candidate.lastResort);
      expect(item !== undefined, "the conformance account has no one-time bundle");
      // The SDK passes key ids to the store in base64.
      oneTimeKeyId = encodeBase64(item!.bundle.keyId);
    }],
    ["session claims are idempotent and exclusive", async () => {
      expect(oneTimeKeyId !== undefined, "no one-time key to claim");
      const keyId = oneTimeKeyId!;
      expect(typeof store.reserveForSession === "function" && typeof store.consumeForSession === "function",
        "reserveForSession and consumeForSession are required by the message SDK");
      // Consumption requires a matching reservation; it must not reserve implicitly.
      await expectRejection(() => store.consumeForSession!(options.accountId, keyId, "conformance-claim-a"),
        "consumeForSession accepted a key that was never reserved");
      await store.reserveForSession!(options.accountId, keyId, "conformance-claim-a");
      await store.reserveForSession!(options.accountId, keyId, "conformance-claim-a");
      await expectRejection(() => store.reserveForSession!(options.accountId, keyId, "conformance-claim-b"),
        "a second session claim reserved an already reserved key");
      await store.consumeForSession!(options.accountId, keyId, "conformance-claim-a");
      await store.consumeForSession!(options.accountId, keyId, "conformance-claim-a");
      await store.reserveForSession!(options.accountId, keyId, "conformance-claim-a");
      await expectRejection(() => store.consumeForSession!(options.accountId, keyId, "conformance-claim-b"),
        "another session claim consumed an already consumed key");
      await expectRejection(() => store.reserveForSession!(options.accountId, keyId, "conformance-claim-b"),
        "another session claim reserved an already consumed key");
    }],
  ]);
};

const expectRejection = async (operation: () => Promise<unknown>, reason: string) => {
  let rejected = false;
  try {
    await operation();
  } catch {
    rejected = true;
  }
  expect(rejected, reason);
};
