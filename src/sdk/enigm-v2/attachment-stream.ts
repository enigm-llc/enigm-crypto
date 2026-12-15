import { concat, u32, utf8, wipe } from "../../core/bytes.js";
import { decodeBase64, encodeBase64 } from "../../core/base64.js";
import type { RandomSource } from "../../core/types.js";
import { PROTOCOL_VERSION } from "../../core/types.js";
import { decryptContent, encryptContent, generateContentKey } from "../../protocols/payload.js";
import { attachmentLimit, type EnigmAttachmentLimits } from "./attachment-limits.js";

const BLOCK = 256 * 1024;
const LABEL = utf8("enigm-attachment-stream-v3");
const NONCE = 12;
const TAG = 16;

/** Short reads are allowed. Return null only at EOF. */
export type AttachmentReader = (maximum: number) => Promise<Uint8Array | null>;

/** Stage privately. Consume or copy each borrowed view before write resolves. */
export interface AttachmentSink {
  write(bytes: Uint8Array): Promise<void>;
  commit(): Promise<void>;
  abort(): Promise<void>;
}

async function take(read: AttachmentReader, size: number): Promise<Uint8Array> {
  const block = new Uint8Array(size);
  try {
    for (let offset = 0; offset < size;) {
      const part = await read(size - offset);
      if (!(part instanceof Uint8Array) || !part.length || part.length > size - offset)
        throw new Error("Invalid or truncated attachment stream.");
      block.set(part, offset);
      offset += part.length;
    }
    return block;
  } catch (error) {
    wipe(block);
    throw error;
  }
}

function checkLength(size: number, limit: number): void {
  if (!Number.isSafeInteger(size) || size < 0 || size > limit)
    throw new Error("Invalid attachment size or size limit exceeded.");
}

async function finish(read: AttachmentReader, sink: AttachmentSink): Promise<void> {
  if (await read(1) !== null) throw new Error("Trailing attachment data.");
  await sink.commit();
}

// A fresh file key binds all records. The context authenticates both order and
// the complete length, including the final partial record and the empty file.
const context = (size: number, index: number) => concat(LABEL, u32(size), u32(index));

/** Binary v3. Publish the returned key only through the application's protected channel. */
export async function encryptEnigmAttachmentStream(
  size: number, read: AttachmentReader, sink: AttachmentSink, randomSource: RandomSource,
  limits: EnigmAttachmentLimits = {},
): Promise<string> {
  let key: Uint8Array | undefined;
  try {
    checkLength(size, attachmentLimit(limits, "maximumSendBytes"));
    key = generateContentKey(randomSource);
    await sink.write(concat(Uint8Array.of(3), u32(size)));
    const records = Math.max(1, Math.ceil(size / BLOCK));
    for (let i = 0; i < records; i++) {
      const plain = await take(read, Math.min(BLOCK, size - i * BLOCK));
      try {
        const sealed = encryptContent(key, plain, context(size, i), randomSource);
        await sink.write(concat(sealed.nonce, sealed.ciphertext));
      } finally {
        wipe(plain);
      }
    }
    const fileKey = encodeBase64(key);
    await finish(read, sink);
    return fileKey;
  } catch (error) {
    await sink.abort();
    throw error;
  } finally {
    if (key) wipe(key);
  }
}

export async function decryptEnigmAttachmentStream(
  fileKey: string, read: AttachmentReader, sink: AttachmentSink,
  limits: EnigmAttachmentLimits = {},
): Promise<void> {
  let key: Uint8Array | undefined;
  try {
    const limit = attachmentLimit(limits, "maximumReceiveBytes");
    key = decodeBase64(fileKey, 32);
    if (key.length !== 32) throw new Error("Invalid attachment key.");
    const header = await take(read, 5);
    if (header[0] !== 3) throw new Error("Unsupported attachment stream version.");
    const size = new DataView(header.buffer).getUint32(1, false);
    checkLength(size, limit);
    const records = Math.max(1, Math.ceil(size / BLOCK));
    for (let i = 0; i < records; i++) {
      const record = await take(read, Math.min(BLOCK, size - i * BLOCK) + NONCE + TAG);
      const plain = decryptContent(key, {
        version: PROTOCOL_VERSION,
        nonce: record.subarray(0, NONCE),
        ciphertext: record.subarray(NONCE),
      }, context(size, i));
      try {
        await sink.write(plain);
      } finally {
        wipe(plain);
      }
    }
    await finish(read, sink);
  } catch (error) {
    await sink.abort();
    throw error;
  } finally {
    if (key) wipe(key);
  }
}
