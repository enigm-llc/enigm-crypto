// Executed inside Hermes by test/native/jsi-bridge-harness.cpp with the real binding installed.
// Plain ES5-style script: the completion value (failure count) is the harness exit status.
var native = globalThis.__enigmCryptoNative;
var failures = 0;
var checks = 0;
function check(condition, label) {
  checks++;
  if (!condition) { failures++; print('FAIL ' + label); }
}
function hex(buffer) {
  var bytes = new Uint8Array(buffer), out = '';
  for (var i = 0; i < bytes.length; i++) out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
  return out;
}
function ascii(text) {
  var out = new Uint8Array(text.length);
  for (var i = 0; i < text.length; i++) out[i] = text.charCodeAt(i);
  return out;
}
function rejects(operation, code, label) {
  try { operation(); } catch (error) {
    check(String(error && error.message).indexOf(code) !== -1, label + ' threw ' + error);
    return;
  }
  check(false, label + ' was accepted');
}

check(native && native.abiVersion === 2, 'binding installed with ABI 2');
check(Object.isFrozen(native), 'binding is frozen');
var original = native.sha256;
try { native.sha256 = function () { return new ArrayBuffer(32); }; } catch (ignored) {}
check(native.sha256 === original, 'binding functions cannot be replaced');
try { globalThis.__enigmCryptoNative = {}; } catch (ignored) {}
check(globalThis.__enigmCryptoNative === native, 'global binding cannot be replaced');

// Known answers and genuine views.
var SHA256_ABC = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
var SHA256_EMPTY = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
check(hex(native.sha256(ascii('abc'))) === SHA256_ABC, 'sha256("abc")');
check(hex(native.sha256(new Uint8Array(0))) === SHA256_EMPTY, 'sha256 of an empty view');
var padded = ascii('xxabcyy');
check(hex(native.sha256(padded.subarray(2, 5))) === SHA256_ABC, 'subarray offset and length are honored');
check(hex(native.sha256(padded.subarray(7))) === SHA256_EMPTY, 'empty subarray at the end');

// Forged views: the audited defect and its neighbours. Each must fail before reaching native code.
var buffer = new ArrayBuffer(16);
var bad = [
  [NaN, 1, 'NaN offset'], [0, NaN, 'NaN length'], [NaN, NaN, 'NaN offset and length'],
  [Infinity, 0, 'infinite offset'], [0, Infinity, 'infinite length'], [-Infinity, 1, 'negative infinite offset'],
  [0.5, 1, 'fractional offset'], [0, 1.5, 'fractional length'], [5e-324, 0, 'denormal offset'],
  [-1, 1, 'negative offset'], [0, -1, 'negative length'],
  [17, 0, 'offset past the end'], [0, 17, 'length past the end'], [8, 9, 'range past the end'],
  [Math.pow(2, 53), 0, 'offset at 2^53'], [0, 1e300, 'huge length'], [1e19, 1e19, 'sum overflows size_t'],
];
for (var i = 0; i < bad.length; i++) {
  (function (offset, length, label) {
    rejects(function () { native.sha256({ buffer: buffer, byteOffset: offset, byteLength: length }); },
      'ENIGM_NATIVE_INPUT', label);
  })(bad[i][0], bad[i][1], bad[i][2]);
}
rejects(function () { native.sha256({ buffer: {}, byteOffset: 0, byteLength: 0 }); }, 'ENIGM_NATIVE_INPUT', 'non-ArrayBuffer buffer');
rejects(function () { native.sha256({ buffer: buffer, byteOffset: '0', byteLength: 1 }); }, 'ENIGM_NATIVE_INPUT', 'string offset');
rejects(function () { native.sha256(null); }, 'ENIGM_NATIVE_INPUT', 'null view');
rejects(function () { native.sha256(); }, 'ENIGM_NATIVE_INPUT', 'missing argument');
rejects(function () { native.sha256(ascii('a'), ascii('b')); }, 'ENIGM_NATIVE_INPUT', 'extra argument');
rejects(function () {
  native.sha256(new Proxy({}, { get: function (_target, name) { return name === 'buffer' ? buffer : NaN; } }));
}, 'ENIGM_NATIVE_INPUT', 'proxy reporting NaN');

// A forged but in-bounds view only reads its own buffer.
var source = ascii('zzabc');
check(hex(native.sha256({ buffer: source.buffer, byteOffset: 2, byteLength: 3 })) === SHA256_ABC,
  'in-bounds forged view reads exactly its range');

// Getters run once, before any pointer is taken: a later argument's getter that rewrites an
// earlier argument's claimed range cannot widen it after validation.
var key = new Uint8Array(32);
var message = ascii('message');
var reads = 0;
var tricky = { buffer: message.buffer };
Object.defineProperty(tricky, 'byteOffset', { get: function () { reads++; return 0; } });
Object.defineProperty(tricky, 'byteLength', { get: function () { reads++; return message.length; } });
native.hmacSha512(key, tricky);
check(reads === 2, 'each view property is read exactly once');

// Scalar arguments.
rejects(function () { native.hkdfSha512(key, key, key, NaN); }, 'ENIGM_NATIVE_INPUT', 'HKDF NaN length');
rejects(function () { native.hkdfSha512(key, key, key, 1.5); }, 'ENIGM_NATIVE_INPUT', 'HKDF fractional length');
rejects(function () { native.hkdfSha512(key, key, key, 0); }, 'ENIGM_NATIVE_INPUT', 'HKDF zero length');
rejects(function () { native.hkdfSha512(key, key, key, 255 * 64 + 1); }, 'ENIGM_NATIVE_INPUT', 'HKDF length above limit');
check(new Uint8Array(native.hkdfSha512(key, key, key, 42)).length === 42, 'HKDF honors a valid length');

// Authenticated decryption failures are reported as rejections, not input errors.
var nonce = new Uint8Array(12);
var sealed = new Uint8Array(native.aes256GcmEncrypt(key, nonce, new Uint8Array(0), ascii('secret')));
sealed[0] ^= 1;
rejects(function () { native.aes256GcmDecrypt(key, nonce, new Uint8Array(0), sealed); }, 'ENIGM_NATIVE_REJECTED', 'tampered AES-GCM ciphertext');
rejects(function () { native.aes256GcmDecrypt(key, nonce, new Uint8Array(0), new Uint8Array(15)); }, 'ENIGM_NATIVE_REJECTED', 'AES-GCM ciphertext shorter than its tag');

['Zg==', 'Zm8=', 'Zm9v', '//8='].forEach(function (text, i) {
  var bytes = [ascii('f'), ascii('fo'), ascii('foo'), new Uint8Array([255, 255])][i];
  var view = new Uint8Array(bytes.length + 3);
  view.set(bytes, 1);
  view = view.subarray(1, 1 + bytes.length);
  check(native.attachmentEncode(view, true) === text, 'text encode ' + text);
  check(hex(native.attachmentEncode(view, false)) === hex(ascii(text)), 'byte encode ' + text);
  check(hex(native.attachmentDecode(text, bytes.length)) === hex(bytes), 'string decode ' + text);
  check(hex(native.attachmentDecode(ascii(text), bytes.length)) === hex(bytes), 'byte decode ' + text);
  check(native.attachmentDecode(text, bytes.length - 1) === undefined, 'exact bound ' + text);
});
['Zh==', 'Zm9=', 'Z===', 'Zg', 'A=BC', '!!!!', 'Zm v', 'Zg==\n', 'Zg==\u0100'].forEach(function (text) {
  check(native.attachmentDecode(text, 100) === undefined, 'delegate invalid input ' + text);
});
[NaN, Infinity, -1, 1.5, 67108881].forEach(function (limit) {
  rejects(function () { native.attachmentDecode('AAAA', limit); }, 'ENIGM_NATIVE_INPUT', 'invalid bound');
});
rejects(function () {
  native.attachmentEncode({buffer: new ArrayBuffer(4), byteOffset: 2, byteLength: 3}, false);
}, 'ENIGM_NATIVE_INPUT', 'oversized codec view');

print('JSI bridge in Hermes: ' + (checks - failures) + '/' + checks + ' checks passed');
failures;
