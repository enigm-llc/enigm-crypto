const BASE64_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const alphabet = new Uint8Array(64);
const indices = new Int16Array(256).fill(-1);
for (let i = 0; i < 64; i++) {
  alphabet[i] = BASE64_ALPHABET.codePointAt(i)!;
  indices[alphabet[i]!] = i;
}
const base64Index = (character: number): number => indices[character] ?? -1;

// Base64 is ASCII. Produce wipeable UTF-8 bytes directly for the v2 envelope.
export const encodeBase64Bytes = (value: Uint8Array): Uint8Array => {
  const output = new Uint8Array(4 * Math.ceil(value.length / 3));
  let j = 0;
  for (let i = 0; i < value.length; i += 3) {
    const word = (value[i]! << 16) | ((value[i+1] ?? 0) << 8) | (value[i+2] ?? 0);
    output[j++] = alphabet[word >>> 18]!;
    output[j++] = alphabet[(word >>> 12) & 63]!;
    output[j++] = alphabet[(word >>> 6) & 63]!;
    output[j++] = alphabet[word & 63]!;
  }
  if (value.length % 3 !== 0) output[j-1] = 61;
  if (value.length % 3 === 1) output[j-2] = 61;
  return output;
};

export const encodeBase64 = (value: Uint8Array): string => {
  let output = "";
  for (let offset = 0; offset < value.length; offset += 3) {
    const first = value[offset] ?? 0;
    const second = value[offset + 1] ?? 0;
    const third = value[offset + 2] ?? 0;
    const packed = (first << 16) | (second << 8) | third;
    output += BASE64_ALPHABET[(packed >>> 18) & 63];
    output += BASE64_ALPHABET[(packed >>> 12) & 63];
    output +=
      offset + 1 < value.length ? BASE64_ALPHABET[(packed >>> 6) & 63] : "=";
    output += offset + 2 < value.length ? BASE64_ALPHABET[packed & 63] : "=";
  }
  return output;
};

const checkBase64Size = (encodedLength: number, maximumBytes?: number): void => {
  if (maximumBytes === undefined) return;
  if (!Number.isSafeInteger(maximumBytes) || maximumBytes < 0) throw new Error("Invalid base64 size limit.");
  if (encodedLength > 4 * Math.ceil(maximumBytes / 3)) throw new Error("Base64 value is too large.");
};

const base64Padding = (value: string): number => {
  if (value.endsWith("==")) return 2;
  return value.endsWith("=") ? 1 : 0;
};

const checkCanonicalPadding = (lastValue: number, padding: number): void => {
  if (
    (padding === 2 && (lastValue & 0x0f) !== 0) ||
    (padding === 1 && (lastValue & 0x03) !== 0)
  ) {
    throw new Error("Non-canonical base64 value.");
  }
};

export const decodeBase64 = (value: string, maximumBytes?: number): Uint8Array => {
  checkBase64Size(value.length, maximumBytes);
  if (value === "") return new Uint8Array();
  if (value.length % 4 !== 0) {
    throw new Error("Invalid base64 value.");
  }
  const padding = base64Padding(value);
  const dataLength = value.length - padding;
  let lastValue = -1;
  for (let offset = 0; offset < dataLength; offset += 1) {
    lastValue = base64Index(value.charCodeAt(offset));
    if (lastValue < 0) throw new Error("Invalid base64 value.");
  }
  for (let offset = dataLength; offset < value.length; offset += 1) {
    if (value.charCodeAt(offset) !== 0x3d)
      throw new Error("Invalid base64 value.");
  }
  checkCanonicalPadding(lastValue, padding);
  const length = (value.length / 4) * 3 - padding;
  if (maximumBytes !== undefined && length > maximumBytes) throw new Error("Base64 value is too large.");
  const output = new Uint8Array(length);
  decodeValidated(value, output);
  return output;
};

// Only called after validating every digit, the final padding bits and the size.
// A trailing '=' has index -1, so skip its corresponding output byte.
const decodeValidated = (value: string | Uint8Array, output: Uint8Array): void => {
  let j = 0;
  for (let i = 0; i < value.length; i += 4) {
    const a = indices[typeof value === "string" ? value.codePointAt(i)! : value[i]!]!;
    const b = indices[typeof value === "string" ? value.codePointAt(i+1)! : value[i+1]!]!;
    const c = indices[typeof value === "string" ? value.codePointAt(i+2)! : value[i+2]!]!;
    const d = indices[typeof value === "string" ? value.codePointAt(i+3)! : value[i+3]!]!;
    output[j++] = (a << 2) | (b >>> 4);
    if (c >= 0) output[j++] = (b << 4) | (c >>> 2);
    if (d >= 0) output[j++] = (c << 6) | d;
  }
};

const decodeAscii = (value: Uint8Array, maximum?: number): Uint8Array | undefined => {
  const n = value.length;
  if (n === 0 || n % 4 !== 0) return undefined;
  let padding = 0;
  if (value[n - 1] === 61) padding = value[n - 2] === 61 ? 2 : 1;
  const end = n - padding;
  // Whitespace and non-ASCII require the legacy UTF-8 parser.
  for (let i = 0; i < end; i++) {
    if (indices[value[i]!]! < 0) return undefined;
  }
  checkBase64Size(n, maximum);
  checkCanonicalPadding(indices[value[end-1]!]!, padding);
  const length = n / 4 * 3 - padding;
  if (maximum !== undefined && length > maximum) throw new Error("Base64 value is too large.");
  const output = new Uint8Array(length);
  decodeValidated(value, output);
  return output;
};

const UTF8_POINT_FACTOR = 0x200000;
const readUtf8Point = (value: Uint8Array, start: number): number => {
  const lead = value[start]!;
  let point: number;
  let remaining: number;
  let minimum: number;
  if (lead < 0x80) {
    point = lead;
    remaining = 0;
    minimum = 0;
  } else if (lead >= 0xc2 && lead <= 0xdf) {
    point = lead & 0x1f;
    remaining = 1;
    minimum = 0x80;
  } else if (lead >= 0xe0 && lead <= 0xef) {
    point = lead & 0x0f;
    remaining = 2;
    minimum = 0x800;
  } else if (lead >= 0xf0 && lead <= 0xf4) {
    point = lead & 0x07;
    remaining = 3;
    minimum = 0x10000;
  } else {
    throw new TypeError("Invalid UTF-8.");
  }
  let next = start + 1;
  if (next + remaining > value.length) throw new TypeError("Invalid UTF-8.");
  for (let count = 0; count < remaining; count += 1) {
    const byte = value[next++]!;
    if ((byte & 0xc0) !== 0x80) throw new TypeError("Invalid UTF-8.");
    point = (point << 6) | (byte & 0x3f);
  }
  if (point < minimum || point > 0x10ffff || (point >= 0xd800 && point <= 0xdfff))
    throw new TypeError("Invalid UTF-8.");
  return next * UTF8_POINT_FACTOR + point;
};

const isBase64Whitespace = (point: number): boolean =>
  (point >= 0x09 && point <= 0x0d) ||
  point === 0x20 ||
  point === 0xa0 ||
  point === 0x1680 ||
  (point >= 0x2000 && point <= 0x200a) ||
  point === 0x2028 ||
  point === 0x2029 ||
  point === 0x202f ||
  point === 0x205f ||
  point === 0x3000 ||
  point === 0xfeff;

/** Decodes UTF-8 base64 text while ignoring the whitespace accepted by JavaScript's `\\s`. */
export const decodeBase64Utf8 = (
  value: Uint8Array,
  maximumBytes?: number
): Uint8Array => {
  checkBase64Size(0, maximumBytes);
  const ascii = decodeAscii(value, maximumBytes);
  if (ascii) return ascii;
  let encodedLength = 0;
  let padding = 0;
  let lastValue = -1;
  for (let offset = 0; offset < value.length;) {
    const packedPoint = readUtf8Point(value, offset);
    const point = packedPoint % UTF8_POINT_FACTOR;
    offset = Math.floor(packedPoint / UTF8_POINT_FACTOR);
    if (isBase64Whitespace(point)) continue;
    encodedLength += 1;
    if (point === 0x3d) {
      padding += 1;
      if (padding > 2) throw new Error("Invalid base64 value.");
      continue;
    }
    lastValue = base64Index(point);
    if (lastValue < 0 || padding !== 0)
      throw new Error("Invalid base64 value.");
  }
  checkBase64Size(encodedLength, maximumBytes);
  if (encodedLength === 0) return new Uint8Array();
  if (encodedLength % 4 !== 0) throw new Error("Invalid base64 value.");
  checkCanonicalPadding(lastValue, padding);
  const length = (encodedLength / 4) * 3 - padding;
  if (maximumBytes !== undefined && length > maximumBytes)
    throw new Error("Base64 value is too large.");

  const output = new Uint8Array(length);
  let outputOffset = 0;
  let quantum = 0;
  let quantumLength = 0;
  for (let offset = 0; offset < value.length;) {
    const packedPoint = readUtf8Point(value, offset);
    const point = packedPoint % UTF8_POINT_FACTOR;
    offset = Math.floor(packedPoint / UTF8_POINT_FACTOR);
    if (isBase64Whitespace(point)) continue;
    quantum = (quantum << 6) | (point === 0x3d ? 0 : base64Index(point));
    quantumLength += 1;
    if (quantumLength !== 4) continue;
    if (outputOffset < output.length)
      output[outputOffset++] = (quantum >>> 16) & 0xff;
    if (outputOffset < output.length)
      output[outputOffset++] = (quantum >>> 8) & 0xff;
    if (outputOffset < output.length) output[outputOffset++] = quantum & 0xff;
    quantum = 0;
    quantumLength = 0;
  }
  return output;
};
