// Regenerates the transparency fields of hermes-binding.json (Hermes has no Buffer, so the
// runtime test reads precomputed proofs). Run: node --import tsx test/fixtures/generate-hermes-binding.ts
import { readFileSync, writeFileSync } from "node:fs";
import { generateIdentity } from "../../src/index.ts";
import { buildProof, witnessed, WITNESS_NOW_MS } from "./transparency.ts";

const path = new URL("./hermes-binding.json", import.meta.url);
const binding = JSON.parse(readFileSync(path, "utf8"));
const bob = generateIdentity((length) => new Uint8Array(length).fill(2));
const fixture = buildProof(1, 7, { accountId: "bob", deviceId: "bob-device", identityKey: bob.keyId });
const witness = witnessed(fixture);
binding.transparency = { origin: "keys.localhost/v1", nowMs: WITNESS_NOW_MS, witness, bobProof: fixture.proof };
writeFileSync(path, `${JSON.stringify(binding, null, 2)}\n`);
