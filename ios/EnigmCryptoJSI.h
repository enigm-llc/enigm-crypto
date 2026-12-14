// JSI installer for the @enigm/crypto native engine, shared by the iOS TurboModule
// (EnigmCrypto.mm) and the Hermes bridge test (test/native/jsi-bridge-harness.cpp), so the test
// exercises exactly the shipped binding code. Header-only and JSI-only: no Objective-C.
//
// Inputs are Uint8Array views read in place (no copies, no strings, so secrets stay in
// wipeable buffers). Outputs are fresh ArrayBuffers whose memory is zeroed when collected.

#pragma once

#include <jsi/jsi.h>

#if defined(__APPLE__)
#include <pthread.h>
#endif
#include <array>
#include <cstring>
#include <exception>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "EnigmCryptoBounds.h"
#include "enigm_crypto_native.h"

namespace enigm::jsi_bridge {

namespace jsi = facebook::jsi;

class ZeroizingBuffer final : public jsi::MutableBuffer {
 public:
  explicit ZeroizingBuffer(size_t size) : data_(new uint8_t[size]()), size_(size) {}
  ~ZeroizingBuffer() override {
    volatile uint8_t *bytes = data_;
    for (size_t index = 0; index < size_; index++) bytes[index] = 0;
    delete[] data_;
  }
  size_t size() const override { return size_; }
  uint8_t *data() override { return data_; }

 private:
  uint8_t *data_;
  size_t size_;
};

struct Bytes {
  const uint8_t *data;
  size_t size;
};

[[noreturn]] inline void fail(jsi::Runtime &rt, int32_t code) {
  throw jsi::JSError(rt, code == -2 ? "ENIGM_NATIVE_KEY_MISMATCH" : code == -4 ? "ENIGM_NATIVE_REJECTED" : "ENIGM_NATIVE_INPUT");
}

constexpr size_t kMaxVariableOutput = 64 * 1024 * 1024;

// A view's properties as read from JavaScript, before they are trusted.
struct View {
  jsi::ArrayBuffer buffer;
  double offset;
  double length;
};

// Reads `buffer`, `byteOffset` and `byteLength`. These reads may run JavaScript (getters,
// proxies), so nothing derived from them is used until every argument has been read.
inline View readView(jsi::Runtime &rt, const jsi::Value &value) {
  if (!value.isObject()) fail(rt, -1);
  jsi::Object view = value.getObject(rt);
  jsi::Value bufferValue = view.getProperty(rt, "buffer");
  if (!bufferValue.isObject()) fail(rt, -1);
  jsi::Object bufferObject = bufferValue.getObject(rt);
  if (!bufferObject.isArrayBuffer(rt)) fail(rt, -1);
  jsi::Value offsetValue = view.getProperty(rt, "byteOffset");
  jsi::Value lengthValue = view.getProperty(rt, "byteLength");
  if (!offsetValue.isNumber() || !lengthValue.isNumber()) fail(rt, -1);
  return {bufferObject.getArrayBuffer(rt), offsetValue.getNumber(), lengthValue.getNumber()};
}

// The memory guarantee does not rely on the object being a genuine Uint8Array: whatever it
// claims, the range must be a valid index range inside a real ArrayBuffer's current size.
inline Bytes resolve(jsi::Runtime &rt, View &view) {
  size_t offset = 0, length = 0;
  if (!enigm::checkedRange(view.offset, view.length, view.buffer.size(rt), offset, length)) fail(rt, -1);
  if (length == 0) return {nullptr, 0};
  return {view.buffer.data(rt) + offset, length};
}

// Reads every argument first and only then resolves pointers, so no JavaScript runs between
// taking a pointer and the native call (a later getter cannot detach or shrink an earlier buffer).
template <size_t N>
inline std::array<Bytes, N> inputs(jsi::Runtime &rt, const jsi::Value *args) {
  std::vector<View> views;
  views.reserve(N);
  for (size_t index = 0; index < N; index++) views.push_back(readView(rt, args[index]));
  std::array<Bytes, N> result{};
  for (size_t index = 0; index < N; index++) result[index] = resolve(rt, views[index]);
  return result;
}

inline void expectArguments(jsi::Runtime &rt, size_t count, size_t expected) {
  if (count != expected) fail(rt, -1);
}

inline jsi::Value output(jsi::Runtime &rt, size_t size, const std::function<int32_t(uint8_t *)> &operation) {
  auto buffer = std::make_shared<ZeroizingBuffer>(size);
  const int32_t code = operation(buffer->data());
  if (code != 0) fail(rt, code);
  return jsi::ArrayBuffer(rt, buffer);
}

inline void define(jsi::Runtime &rt, jsi::Object &target, const char *name, unsigned int arity, jsi::HostFunctionType body) {
  target.setProperty(rt, name, jsi::Function::createFromHostFunction(rt, jsi::PropNameID::forAscii(rt, name), arity, std::move(body)));
}

// Optional v2 attachment codec. Only ciphertext crosses the string boundary.
// Invalid or legacy text returns undefined for the existing strict TS parser.
constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

inline void encode64(Bytes input, uint8_t *dst) {
  for (size_t i = 0; i < input.size; i += 3) {
    uint32_t word = uint32_t(input.data[i]) << 16;
    if (i + 1 < input.size) word |= uint32_t(input.data[i + 1]) << 8;
    if (i + 2 < input.size) word |= input.data[i + 2];
    *dst++ = kAlphabet[word >> 18];
    *dst++ = kAlphabet[(word >> 12) & 63];
    *dst++ = i + 1 < input.size ? kAlphabet[(word >> 6) & 63] : '=';
    *dst++ = i + 2 < input.size ? kAlphabet[word & 63] : '=';
  }
}

inline jsi::Value decode64(jsi::Runtime &rt, Bytes input, size_t limit) {
  static const auto index = [] {
    std::array<uint8_t, 256> table{};
    table.fill(255);
    for (size_t i = 0; i < 64; ++i) table[static_cast<uint8_t>(kAlphabet[i])] = i;
    return table;
  }();
  const size_t n = input.size;
  const auto *p = input.data;
  if (!n || n % 4 || n > 4 * ((limit + 2) / 3)) return jsi::Value::undefined();
  const size_t pad = p[n - 1] != '=' ? 0 : (p[n - 2] == '=' ? 2 : 1);
  const size_t length = n / 4 * 3 - pad;
  if (length > limit) return jsi::Value::undefined();
  for (size_t i = 0; i < n - pad; ++i) {
    if (index[p[i]] == 255) return jsi::Value::undefined();
  }
  const auto last = index[p[n - pad - 1]];
  if ((pad == 1 && (last & 3)) || (pad == 2 && (last & 15))) return jsi::Value::undefined();
  return output(rt, length, [&](uint8_t *out) {
    size_t j = 0;
    for (size_t i = 0; i < n; i += 4) {
      const auto a = index[p[i]], b = index[p[i+1]], c = index[p[i+2]], d = index[p[i+3]];
      out[j++] = (a << 2) | (b >> 4);
      if (j < length) out[j++] = (b << 4) | (c >> 2);
      if (j < length) out[j++] = (c << 6) | d;
    }
    return 0;
  });
}

inline void installAttachmentCodec(jsi::Runtime &rt, jsi::Object &binding) {
  define(rt, binding, "attachmentEncode", 2, [](jsi::Runtime &rt, const jsi::Value &, const jsi::Value *args, size_t count) -> jsi::Value {
    expectArguments(rt, count, 2);
    if (!args[1].isBool()) fail(rt, -1);
    auto view = readView(rt, args[0]);
    const auto bytes = resolve(rt, view);
    if (bytes.size > kMaxVariableOutput + 16) fail(rt, -1);
    const size_t n = 4 * ((bytes.size + 2) / 3);
    if (args[1].getBool()) {
      std::string text(n, ' ');
      encode64(bytes, reinterpret_cast<uint8_t *>(text.data()));
      return jsi::String::createFromAscii(rt, text);
    }
    if (n > kMaxVariableOutput) fail(rt, -1);
    return output(rt, n, [&](uint8_t *dst) { encode64(bytes, dst); return 0; });
  });
  define(rt, binding, "attachmentDecode", 2, [](jsi::Runtime &rt, const jsi::Value &, const jsi::Value *args, size_t count) -> jsi::Value {
    expectArguments(rt, count, 2);
    if (!args[1].isNumber()) fail(rt, -1);
    const double limit = args[1].getNumber();
    if (!(limit >= 0 && limit <= kMaxVariableOutput + 16) || size_t(limit) != limit) fail(rt, -1);
    if (args[0].isString()) {
      const auto text = args[0].getString(rt).utf8(rt);
      return decode64(rt, {reinterpret_cast<const uint8_t *>(text.data()), text.size()}, size_t(limit));
    }
    auto view = readView(rt, args[0]);
    return decode64(rt, resolve(rt, view), size_t(limit));
  });
}

// Apple secondary threads can have only 512 KiB. ML-DSA expands its key
// on the stack. Keep JSI and the caller's views on the runtime thread and
// synchronously join the worker before using the result or releasing inputs.
template <typename Operation>
inline int32_t withDsaStack(Operation operation) {
#if defined(__APPLE__)
  struct Work {
    Operation &run;
    int32_t result;
  } work{operation, -1};
  pthread_attr_t attr;
  if (pthread_attr_init(&attr) != 0) return -1;
  pthread_t worker;
  const auto entry = [](void *opaque) noexcept -> void * {
    auto &job = *static_cast<Work *>(opaque);
    job.result = job.run();
    return nullptr;
  };
  const bool launched = pthread_attr_setstacksize(&attr, 4 * 1024 * 1024) == 0 &&
                        pthread_create(&worker, &attr, entry, &work) == 0;
  pthread_attr_destroy(&attr);
  if (!launched) return -1;
  // A joinable, privately owned thread cannot normally fail to join. Never
  // return to JS while the worker could still hold pointers into its buffers.
  if (pthread_join(worker, nullptr) != 0) std::terminate();
  return work.result;
#else
  return operation();
#endif
}

inline void install(jsi::Runtime &rt) {
  if (enigm_crypto_abi_version() != 2) return;
  jsi::Object binding(rt);
  binding.setProperty(rt, "abiVersion", 2);
  installAttachmentCodec(rt, binding);

  define(rt, binding, "mlDsa65PublicKey", 1, [](jsi::Runtime &rt, const jsi::Value &, const jsi::Value *args, size_t count) {
    expectArguments(rt, count, 1);
    auto [seed] = inputs<1>(rt, args);
    return output(rt, ENIGM_MLDSA65_PUBLIC_KEY, [&](uint8_t *out) {
      return withDsaStack([=] { return enigm_mldsa65_public_key(seed.data, seed.size, out); });
    });
  });
  define(rt, binding, "mlDsa65Sign", 5, [](jsi::Runtime &rt, const jsi::Value &, const jsi::Value *args, size_t count) {
    expectArguments(rt, count, 5);
    auto [seed, publicKey, message, context, entropy] = inputs<5>(rt, args);
    return output(rt, ENIGM_MLDSA65_SIGNATURE, [&](uint8_t *out) {
      return withDsaStack([=] {
        return enigm_mldsa65_sign(seed.data, seed.size, publicKey.data, publicKey.size, message.data, message.size,
                                context.data, context.size, entropy.data, entropy.size, out);
      });
    });
  });
  define(rt, binding, "mlDsa65Verify", 4, [](jsi::Runtime &rt, const jsi::Value &, const jsi::Value *args, size_t count) {
    expectArguments(rt, count, 4);
    auto [publicKey, message, context, signature] = inputs<4>(rt, args);
    const int32_t code = withDsaStack([=] {
      return enigm_mldsa65_verify(publicKey.data, publicKey.size, message.data, message.size, context.data,
                                              context.size, signature.data, signature.size);
    });
    if (code < 0) fail(rt, code);
    return jsi::Value(code == 1);
  });
  define(rt, binding, "mlKem768PublicKey", 1, [](jsi::Runtime &rt, const jsi::Value &, const jsi::Value *args, size_t count) {
    expectArguments(rt, count, 1);
    auto [seed] = inputs<1>(rt, args);
    return output(rt, ENIGM_MLKEM768_PUBLIC_KEY, [&](uint8_t *out) { return enigm_mlkem768_public_key(seed.data, seed.size, out); });
  });
  define(rt, binding, "mlKem768Encapsulate", 2, [](jsi::Runtime &rt, const jsi::Value &, const jsi::Value *args, size_t count) {
    expectArguments(rt, count, 2);
    auto [publicKey, entropy] = inputs<2>(rt, args);
    return output(rt, ENIGM_MLKEM768_CIPHERTEXT + ENIGM_SHARED_SECRET, [&](uint8_t *out) {
      return enigm_mlkem768_encapsulate(publicKey.data, publicKey.size, entropy.data, entropy.size, out);
    });
  });
  define(rt, binding, "mlKem768Decapsulate", 3, [](jsi::Runtime &rt, const jsi::Value &, const jsi::Value *args, size_t count) {
    expectArguments(rt, count, 3);
    auto [seed, publicKey, cipherText] = inputs<3>(rt, args);
    return output(rt, ENIGM_SHARED_SECRET, [&](uint8_t *out) {
      return enigm_mlkem768_decapsulate(seed.data, seed.size, publicKey.data, publicKey.size, cipherText.data,
                                        cipherText.size, out);
    });
  });
  define(rt, binding, "ed25519Verify", 3, [](jsi::Runtime &rt, const jsi::Value &, const jsi::Value *args, size_t count) {
    expectArguments(rt, count, 3);
    auto [publicKey, message, signature] = inputs<3>(rt, args);
    const int32_t code = enigm_ed25519_verify(publicKey.data, publicKey.size, message.data, message.size, signature.data,
                                              signature.size);
    if (code < 0) fail(rt, code);
    return jsi::Value(code == 1);
  });

  define(rt, binding, "ed25519PublicKey", 1, [](jsi::Runtime &rt, const jsi::Value &, const jsi::Value *args, size_t count) {
    expectArguments(rt, count, 1);
    auto [seed] = inputs<1>(rt, args);
    return output(rt, 32, [&](uint8_t *out) { return enigm_ed25519_public_key(seed.data, seed.size, out); });
  });
  define(rt, binding, "ed25519Sign", 2, [](jsi::Runtime &rt, const jsi::Value &, const jsi::Value *args, size_t count) {
    expectArguments(rt, count, 2);
    auto [seed, message] = inputs<2>(rt, args);
    return output(rt, 64, [&](uint8_t *out) { return enigm_ed25519_sign(seed.data, seed.size, message.data, message.size, out); });
  });
  define(rt, binding, "x25519PublicKey", 1, [](jsi::Runtime &rt, const jsi::Value &, const jsi::Value *args, size_t count) {
    expectArguments(rt, count, 1);
    auto [secret] = inputs<1>(rt, args);
    return output(rt, 32, [&](uint8_t *out) { return enigm_x25519_public_key(secret.data, secret.size, out); });
  });
  define(rt, binding, "x25519SharedSecret", 2, [](jsi::Runtime &rt, const jsi::Value &, const jsi::Value *args, size_t count) {
    expectArguments(rt, count, 2);
    auto [secret, publicKey] = inputs<2>(rt, args);
    return output(rt, 32, [&](uint8_t *out) {
      return enigm_x25519(secret.data, secret.size, publicKey.data, publicKey.size, out);
    });
  });
  define(rt, binding, "sha256", 1, [](jsi::Runtime &rt, const jsi::Value &, const jsi::Value *args, size_t count) {
    expectArguments(rt, count, 1);
    auto [data] = inputs<1>(rt, args);
    return output(rt, 32, [&](uint8_t *out) { return enigm_sha256(data.data, data.size, out); });
  });
  define(rt, binding, "sha512", 1, [](jsi::Runtime &rt, const jsi::Value &, const jsi::Value *args, size_t count) {
    expectArguments(rt, count, 1);
    auto [data] = inputs<1>(rt, args);
    return output(rt, 64, [&](uint8_t *out) { return enigm_sha512(data.data, data.size, out); });
  });
  define(rt, binding, "hmacSha512", 2, [](jsi::Runtime &rt, const jsi::Value &, const jsi::Value *args, size_t count) {
    expectArguments(rt, count, 2);
    auto [key, message] = inputs<2>(rt, args);
    return output(rt, 64, [&](uint8_t *out) { return enigm_hmac_sha512(key.data, key.size, message.data, message.size, out); });
  });
  define(rt, binding, "hkdfSha512", 4, [](jsi::Runtime &rt, const jsi::Value &, const jsi::Value *args, size_t count) {
    expectArguments(rt, count, 4);
    auto [ikm, salt, info] = inputs<3>(rt, args);
    if (!args[3].isNumber()) fail(rt, -1);
    const double length = args[3].getNumber();
    if (!(length >= 1 && length <= 255 * 64) || length != static_cast<double>(static_cast<size_t>(length))) fail(rt, -1);
    const size_t size = static_cast<size_t>(length);
    return output(rt, size, [&](uint8_t *out) {
      return enigm_hkdf_sha512(ikm.data, ikm.size, salt.data, salt.size, info.data, info.size, out, size);
    });
  });
  define(rt, binding, "aes256GcmEncrypt", 4, [](jsi::Runtime &rt, const jsi::Value &, const jsi::Value *args, size_t count) {
    expectArguments(rt, count, 4);
    auto [key, nonce, aad, plaintext] = inputs<4>(rt, args);
    if (plaintext.size > kMaxVariableOutput) fail(rt, -1);
    return output(rt, plaintext.size + 16, [&](uint8_t *out) {
      return enigm_aes256gcm_encrypt(key.data, key.size, nonce.data, nonce.size, aad.data, aad.size, plaintext.data,
                                     plaintext.size, out);
    });
  });
  define(rt, binding, "aes256GcmDecrypt", 4, [](jsi::Runtime &rt, const jsi::Value &, const jsi::Value *args, size_t count) {
    expectArguments(rt, count, 4);
    auto [key, nonce, aad, ciphertext] = inputs<4>(rt, args);
    if (ciphertext.size < 16) fail(rt, -4);
    if (ciphertext.size > kMaxVariableOutput + 16) fail(rt, -1);
    return output(rt, ciphertext.size - 16, [&](uint8_t *out) {
      return enigm_aes256gcm_decrypt(key.data, key.size, nonce.data, nonce.size, aad.data, aad.size, ciphertext.data,
                                     ciphertext.size, out);
    });
  });

  // Frozen and non-writable so later code cannot swap functions behind the self-test.
  jsi::Object objectConstructor = rt.global().getPropertyAsObject(rt, "Object");
  objectConstructor.getPropertyAsFunction(rt, "freeze").call(rt, binding);
  if (!rt.global().getProperty(rt, "__enigmCryptoNative").isUndefined()) return;
  jsi::Object descriptor(rt);
  descriptor.setProperty(rt, "value", std::move(binding));
  descriptor.setProperty(rt, "writable", false);
  descriptor.setProperty(rt, "configurable", false);
  descriptor.setProperty(rt, "enumerable", false);
  objectConstructor.getPropertyAsFunction(rt, "defineProperty")
      .call(rt, rt.global(), jsi::String::createFromAscii(rt, "__enigmCryptoNative"), descriptor);
}

}  // namespace enigm::jsi_bridge
