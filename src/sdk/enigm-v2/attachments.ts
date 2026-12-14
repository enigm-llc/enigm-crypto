import { engine } from "../../core/engine.js";
import { sha256 } from "../../core/primitives.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { utf8, wipe, type RandomSource } from "../../core/index.js";
import {
  encodeBase64,
  encodeBase64Bytes,
  decodeBase64,
  decodeBase64Utf8,
} from "../../core/base64.js";
import {
  generateContentKey,
  encryptContent,
  decryptContent,
} from "../../protocols/payload.js";
export type EnigmAttachment = { version: 2; nonce: string; ciphertext: string };
export type EnigmAttachmentLimits = { maximumPlaintextBytes?: number };
const attachmentLimit = (limits: EnigmAttachmentLimits): number => {
  const maximum = limits.maximumPlaintextBytes ?? 8 * 1024 * 1024;
  if (!Number.isSafeInteger(maximum) || maximum < 1 || maximum > 128 * 1024 * 1024)
    throw new Error("Invalid attachment size limit.");
  return maximum;
};
const base64Length = (length: number): number => 4 * Math.ceil(length / 3);
const context = utf8("enigm-crypto-v2-attachment");
// Bound the string before converting it in JSI. The native codec handles only
// canonical ASCII. Preserve the strict parser, including legacy inner whitespace.
const decodeAttachment = (value: string | Uint8Array, maximum: number): Uint8Array => {
  if (value.length <= base64Length(maximum)) {
    const buffer = engine().attachmentCodec?.attachmentDecode(value, Math.min(maximum, 64 * 1024 * 1024 + 16));
    if (buffer !== undefined) return new Uint8Array(buffer);
  }
  return typeof value === "string" ? decodeBase64(value, maximum) : decodeBase64Utf8(value, maximum);
};

/** Existing Enigm attachments encrypt UTF-8 base64 text, not raw file bytes. */
export const encryptEnigmAttachment = (
  plaintext: Uint8Array,
  randomSource: RandomSource,
  limits: EnigmAttachmentLimits = {}
): {
  encrypted: EnigmAttachment;
  fileKey: string;
} => {
  const maximum = attachmentLimit(limits);
  if (plaintext.length > maximum) throw new Error("Attachment exceeds size limit.");
  const key = generateContentKey(randomSource);
  let encoded: Uint8Array | undefined;
  try {
    const codec = engine().attachmentCodec;
    encoded = codec ? new Uint8Array(codec.attachmentEncode(plaintext, false)) : encodeBase64Bytes(plaintext);
    const encrypted = encryptContent(
      key,
      encoded,
      context,
      randomSource
    );
    return {
      encrypted: {
        version: 2,
        nonce: encodeBase64(encrypted.nonce),
        ciphertext: codec?.attachmentEncode(encrypted.ciphertext, true) ?? encodeBase64(encrypted.ciphertext),
      },
      fileKey: encodeBase64(key),
    };
  } finally {
    wipe(key);
    if (encoded) wipe(encoded);
  }
};
export const decryptEnigmAttachment = (
  encrypted: EnigmAttachment,
  fileKey: string,
  expectedPlaintextSha256?: string,
  limits: EnigmAttachmentLimits = {}
): Uint8Array => {
  if (encrypted.version !== 2)
    throw new Error("Invalid EnigmV2 encrypted attachment.");
  if (typeof encrypted.ciphertext !== "string") throw new Error("Invalid attachment ciphertext.");
  const maximum = attachmentLimit(limits);
  const key = decodeBase64(fileKey, 32);
  let encoded: Uint8Array | undefined;
  let plaintext: Uint8Array | undefined;
  try {
    encoded = decryptContent(
      key,
      {
        version: 2,
        nonce: decodeBase64(encrypted.nonce, 12),
        ciphertext: decodeAttachment(encrypted.ciphertext, base64Length(maximum) + 16),
      },
      context
    );
    // Decode the legacy UTF-8 base64 payload without materializing whole strings.
    plaintext = decodeAttachment(encoded, maximum);
    if (
      expectedPlaintextSha256 !== undefined &&
      bytesToHex(sha256(plaintext)) !== expectedPlaintextSha256
    ) {
      throw new Error("Captured media integrity verification failed.");
    }
    const result = plaintext;
    plaintext = undefined;
    return result;
  } finally {
    wipe(key);
    if (encoded) wipe(encoded);
    if (plaintext) wipe(plaintext);
  }
};
