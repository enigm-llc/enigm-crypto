// Runs the binding in a real JavaScript engine (Hermes) on macOS, without React Native.
// Built and run by scripts/test-jsi-binding.sh.
//
// The call invoker here is a queue drained by the main thread, which stands for the
// JavaScript thread: answers computed on the binding's worker thread must come back through
// it and nowhere else.

#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <deque>
#include <mutex>
#include <string>
#include <thread>

#include <ReactCommon/CallInvoker.h>
#include <hermes/hermes.h>
#include <jsi/jsi.h>

#include "EcpqaiJsi.h"

using namespace facebook;

namespace {

class QueueInvoker final : public react::CallInvoker {
 public:
  void invokeAsync(react::CallFunc &&func) noexcept override {
    {
      std::lock_guard<std::mutex> lock(mutex_);
      queue_.push_back(std::move(func));
    }
    wake_.notify_one();
  }

  void invokeSync(react::CallFunc &&) override {}

  // Runs what has arrived, on the calling thread. Returns false if nothing came in time.
  bool drainOne(jsi::Runtime &runtime, std::thread::id jsThread) {
    react::CallFunc func;
    {
      std::unique_lock<std::mutex> lock(mutex_);
      if (!wake_.wait_for(lock, std::chrono::seconds(20), [this] { return !queue_.empty(); })) return false;
      func = std::move(queue_.front());
      queue_.pop_front();
    }
    if (std::this_thread::get_id() != jsThread) std::abort();
    func(runtime);
    return true;
  }

 private:
  std::mutex mutex_;
  std::condition_variable wake_;
  std::deque<react::CallFunc> queue_;
};

const char *kScript = R"JS(
// Outside React Native nothing schedules the continuations of promises: they are kept here
// and run by the harness.
globalThis.__immediates = [];
globalThis.setImmediate = (callback, ...args) => { globalThis.__immediates.push(() => callback(...args)); };
globalThis.__flush = () => { while (globalThis.__immediates.length > 0) globalThis.__immediates.shift()(); };
(function () {
  const native = globalThis.__ecpqai;
  const results = {done: 0, errors: []};
  const check = (condition, message) => { if (!condition) results.errors.push(message); };

  check(native && native.abiVersion === 1, 'the binding is installed');
  check(Object.isFrozen(native), 'the binding is frozen');
  try { globalThis.__ecpqai = {}; } catch (error) {}
  check(globalThis.__ecpqai === native, 'the binding cannot be replaced');

  const frame = (parts) => {
    let length = 0;
    for (const part of parts) length += 4 + part.length;
    const out = new Uint8Array(length);
    const view = new DataView(out.buffer);
    let offset = 0;
    for (const part of parts) { view.setUint32(offset, part.length); out.set(part, offset + 4); offset += 4 + part.length; }
    return out;
  };
  const unframe = (buffer) => {
    const data = new Uint8Array(buffer), view = new DataView(buffer), parts = [];
    let offset = 0;
    while (offset < data.length) { const length = view.getUint32(offset); parts.push(data.subarray(offset + 4, offset + 4 + length)); offset += 4 + length; }
    return parts;
  };
  const number = (value) => { const out = new Uint8Array(8); new DataView(out.buffer).setBigUint64(0, BigInt(value)); return out; };
  const call = (session, operation, parts) => new Promise((resolve, reject) => native.call(session, operation, frame(parts), resolve, reject));

  const session = native.open();
  const other = native.open();
  check(session !== other, 'sessions are distinct');
  const order = [];
  const seeds = new Uint8Array(64).fill(7);
  const pending = [];

  // An identity, and its signature verified: operations that need no store.
  pending.push(call(session, 7, [seeds]).then((buffer) => {
    order.push('identity');
    const identity = unframe(buffer)[0];
    check(identity.length === 2624, 'identity key has 2624 bytes, got ' + identity.length);
    const message = new Uint8Array([1, 2, 3]);
    const purpose = new Uint8Array([116, 101, 115, 116]);
    return call(session, 8, [seeds, purpose, message, new Uint8Array(32).fill(9)]).then((signed) => {
      const signature = unframe(signed)[0];
      check(signature.length === 4691, 'signature has 4691 bytes');
      return call(session, 2, [identity, purpose, message, signature]).then((answer) => {
        check(unframe(answer)[0][0] === 1, 'the signature verifies');
        return call(session, 2, [identity, purpose, new Uint8Array([9]), signature]);
      }).then((answer) => check(unframe(answer)[0][0] === 0, 'another message does not verify'));
    });
  }));

  // An error is delivered as a status, not as an exception.
  pending.push(call(session, 104, []).then(() => check(false, 'state without a store must fail'), (status) => { order.push('state'); check(status === 5, 'status 5 without a store, got ' + status); }));
  pending.push(call(session, 9999, []).then(() => check(false, 'unknown operation must fail'), (status) => check(status === 1 || status === 5, 'an unknown operation is refused, got ' + status)));

  // A store: created, used, and seen only by its own session.
  const utf8 = (text) => Uint8Array.from(text, (c) => c.charCodeAt(0));
  const store = [utf8(globalThis.__storePath), new Uint8Array(32).fill(1), number(0), new Uint8Array(32).fill(2), new Uint8Array(16).fill(3), number(1800000000000), number(0), new Uint8Array(64)];
  pending.push(call(session, 100, store).then((buffer) => {
    order.push('create');
    const parts = unframe(buffer);
    check(parts.length === 8 && parts[0].length === 16, 'create returns a device');
    return call(session, 104, []).then((state) => {
      check(unframe(state)[4].length === 2624, 'state returns the identity');
      return call(other, 104, []).then(() => check(false, 'the other session has no store'), (status) => check(status === 5, 'sessions do not share a store'));
    });
  }));

  // Many calls come back in the order they were made.
  const sequence = [];
  Array.from({length: 200}, (_, index) => index).forEach((index) => {
    pending.push(call(session, 1, [new Uint8Array(2624).fill(index)]).then((buffer) => { sequence.push(index); check(unframe(buffer)[0].length === 32, 'identifier has 32 bytes'); }));
  });

  // Wrong arguments throw at once.
  for (const bad of [() => native.call(session, 1), () => native.call(12345, 1, new Uint8Array(1), () => {}, () => {}), () => native.call(session, 70000, new Uint8Array(1), () => {}, () => {}), () => native.call(session, 1, 'text', () => {}, () => {})]) {
    let threw = false;
    try { bad(); } catch (error) { threw = true; }
    check(threw, 'a malformed call throws');
  }

  // Numbers from JavaScript are doubles: NaN passes every comparison, and converting it, an
  // infinity or a fraction to an integer is undefined. Views whose bounds are not exact
  // indexes inside their buffer, and operations that are not exact 16-bit integers, are
  // refused before any pointer is formed.
  const backing = new ArrayBuffer(16);
  const views = [
    {buffer: backing, byteOffset: NaN, byteLength: 4},
    {buffer: backing, byteOffset: 0, byteLength: NaN},
    {buffer: backing, byteOffset: NaN, byteLength: NaN},
    {buffer: backing, byteOffset: Infinity, byteLength: 0},
    {buffer: backing, byteOffset: 0, byteLength: Infinity},
    {buffer: backing, byteOffset: 1.5, byteLength: 1},
    {buffer: backing, byteOffset: 0, byteLength: 2.5},
    {buffer: backing, byteOffset: -1, byteLength: 1},
    {buffer: backing, byteOffset: 8, byteLength: 9},
    {buffer: backing, byteOffset: 17, byteLength: 0},
    {buffer: backing, byteOffset: 2 ** 64, byteLength: 0},
  ];
  for (const view of views) {
    let threw = false;
    try { native.call(session, 1, view, () => {}, () => {}); } catch (error) { threw = true; }
    check(threw, 'a view out of bounds throws: ' + view.byteOffset + ', ' + view.byteLength);
  }
  for (const operation of [NaN, Infinity, -1, 1.5, 65536, -0.5]) {
    let threw = false;
    try { native.call(session, operation, new Uint8Array(1), () => {}, () => {}); } catch (error) { threw = true; }
    check(threw, 'an operation that is not a 16-bit integer throws: ' + operation);
  }
  // A view of the whole buffer and an empty one at its end are fine.
  pending.push(call(session, 1, [new Uint8Array(2624)]).then(() => {}));
  pending.push(new Promise((resolve, reject) => native.call(session, 1, {buffer: backing, byteOffset: 16, byteLength: 0}, resolve, reject)).then(() => check(false, 'an empty identity must fail'), (status) => check(status === 1, 'an empty input is an input error, got ' + status)));

  Promise.all(pending).then(() => {
    check(sequence.length === 200 && sequence.every((value, index) => value === index), 'answers arrive in order: ' + sequence.length + ' answers, first ' + sequence.slice(0, 6).join(','));
    check(order.indexOf('identity') < order.indexOf('create'), 'operations of a session run in order');
    native.close(session);
    native.close(other);
    let threw = false;
    try { native.call(session, 1, new Uint8Array(1), () => {}, () => {}); } catch (error) { threw = true; }
    check(threw, 'a closed session cannot be used');
    results.done = 1;
  }, (error) => { results.errors.push('unexpected: ' + String(error)); results.done = 1; });

  globalThis.__results = results;
})();
)JS";

}  // namespace

int main(int argc, char **argv) {
  const std::string storePath = argc > 1 ? argv[1] : "/tmp/ecpqai-jsi-harness.db";
  const std::thread::id jsThread = std::this_thread::get_id();
  auto invoker = std::make_shared<QueueInvoker>();
  int failures = 0;
  {
    auto runtime = facebook::hermes::makeHermesRuntime();
    jsi::Runtime &rt = *runtime;
    rt.global().setProperty(rt, "__storePath", jsi::String::createFromUtf8(rt, storePath));
    ecpqai::install(rt, invoker);
    // Installing twice changes nothing.
    ecpqai::install(rt, invoker);
    rt.evaluateJavaScript(std::make_shared<jsi::StringBuffer>(kScript), "harness.js");

    jsi::Function flush = rt.global().getPropertyAsFunction(rt, "__flush");
    for (;;) {
      rt.drainMicrotasks();
      flush.call(rt);
      jsi::Object results = rt.global().getPropertyAsObject(rt, "__results");
      if (results.getProperty(rt, "done").getNumber() == 1) break;
      if (!invoker->drainOne(rt, jsThread)) {
        std::printf("FAIL: no answer within 20 seconds\n");
        return 1;
      }
    }
    jsi::Array errors = rt.global().getPropertyAsObject(rt, "__results").getPropertyAsObject(rt, "errors").asArray(rt);
    failures = static_cast<int>(errors.size(rt));
    for (size_t index = 0; index < errors.size(rt); index++) {
      std::printf("FAIL: %s\n", errors.getValueAtIndex(rt, index).asString(rt).utf8(rt).c_str());
    }
    // A call left in flight when the runtime goes away must not crash or leak a session.
    rt.evaluateJavaScript(std::make_shared<jsi::StringBuffer>("const s = globalThis.__ecpqai.open(); for (let i = 0; i < 50; i++) globalThis.__ecpqai.call(s, 7, new Uint8Array(68).fill(0), () => {}, () => {});"), "teardown.js");
  }
  std::printf(failures == 0 ? "binding: all checks passed\n" : "binding: %d checks failed\n", failures);
  return failures == 0 ? 0 : 1;
}
