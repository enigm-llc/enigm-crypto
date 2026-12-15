#include "EcpqaiJsi.h"

#include <pthread.h>

#include <cmath>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <functional>
#include <mutex>
#include <unordered_map>
#include <utility>
#include <vector>

#include "ecpqai.h"

using namespace facebook;

namespace ecpqai {
namespace {

// Erases a result when JavaScript lets go of it.
class ResultBuffer final : public jsi::MutableBuffer {
 public:
  ResultBuffer(uint8_t *data, size_t size) : data_(data), size_(size) {}
  ~ResultBuffer() override { ecpqai_buffer_free(data_, size_); }
  size_t size() const override { return size_; }
  uint8_t *data() override { return data_; }

 private:
  uint8_t *data_;
  size_t size_;
};

// One thread that runs calls in order. The post-quantum algorithms keep large values on
// the stack, more than the default of a secondary thread on Apple platforms (512 KB), so
// the thread is created with a stack of its own size.
class Worker {
 public:
  Worker() {
    pthread_attr_t attributes;
    pthread_attr_init(&attributes);
    pthread_attr_setstacksize(&attributes, kStackSize);
    started_ = pthread_create(&thread_, &attributes, &Worker::start, this) == 0;
    pthread_attr_destroy(&attributes);
  }

  ~Worker() {
    {
      std::lock_guard<std::mutex> lock(mutex_);
      stopping_ = true;
    }
    wake_.notify_one();
    if (started_) pthread_join(thread_, nullptr);
  }

  bool started() const { return started_; }

  void post(std::function<void()> task) {
    {
      std::lock_guard<std::mutex> lock(mutex_);
      tasks_.push_back(std::move(task));
    }
    wake_.notify_one();
  }

 private:
  static constexpr size_t kStackSize = 8 * 1024 * 1024;

  static void *start(void *self) {
    static_cast<Worker *>(self)->run();
    return nullptr;
  }

  void run() {
    for (;;) {
      std::function<void()> task;
      {
        std::unique_lock<std::mutex> lock(mutex_);
        wake_.wait(lock, [this] { return stopping_ || !tasks_.empty(); });
        if (tasks_.empty()) return;
        task = std::move(tasks_.front());
        tasks_.pop_front();
      }
      task();
    }
  }

  std::mutex mutex_;
  std::condition_variable wake_;
  std::deque<std::function<void()>> tasks_;
  bool stopping_ = false;
  bool started_ = false;
  pthread_t thread_{};
};

// Sessions of one runtime. Destroyed with the binding, after the worker has stopped.
class Sessions {
 public:
  ~Sessions() {
    for (auto &entry : sessions_) ecpqai_session_free(entry.second);
  }

  double open() {
    std::lock_guard<std::mutex> lock(mutex_);
    const double id = next_++;
    sessions_[id] = ecpqai_session_new();
    return id;
  }

  ecpqai_session *find(double id) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto found = sessions_.find(id);
    return found == sessions_.end() ? nullptr : found->second;
  }

  // The session is released by the worker, after the calls already queued for it.
  ecpqai_session *take(double id) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto found = sessions_.find(id);
    if (found == sessions_.end()) return nullptr;
    ecpqai_session *session = found->second;
    sessions_.erase(found);
    return session;
  }

 private:
  std::mutex mutex_;
  std::unordered_map<double, ecpqai_session *> sessions_;
  double next_ = 1;
};

// The functions that answer a call, kept until the answer is delivered. They belong to the
// runtime, so they are only touched on the JavaScript thread, and they are dropped there
// when the runtime goes away: an answer that arrives later finds nothing and does nothing.
class Callbacks {
 public:
  double add(jsi::Function resolve, jsi::Function reject) {
    const double id = next_++;
    pending_.emplace(id, std::make_pair(std::move(resolve), std::move(reject)));
    return id;
  }

  void answer(jsi::Runtime &runtime, double id, int32_t status, const std::shared_ptr<jsi::MutableBuffer> &result) {
    auto found = pending_.find(id);
    if (found == pending_.end()) return;
    auto callbacks = std::move(found->second);
    pending_.erase(found);
    if (status == 0) {
      callbacks.first.call(runtime, jsi::ArrayBuffer(runtime, result));
    } else {
      callbacks.second.call(runtime, jsi::Value(static_cast<double>(status)));
    }
  }

  void clear() { pending_.clear(); }

 private:
  std::unordered_map<double, std::pair<jsi::Function, jsi::Function>> pending_;
  double next_ = 1;
};

struct State {
  // Declared in this order so that the worker stops before the sessions are released.
  Sessions sessions;
  Worker worker;
  Callbacks callbacks;
};

// Lives as long as the runtime keeps the binding. When the runtime is torn down it lets go
// of everything that belongs to it.
class Lifetime final : public jsi::HostObject {
 public:
  explicit Lifetime(std::shared_ptr<State> state) : state_(std::move(state)) {}
  ~Lifetime() override { state_->callbacks.clear(); }

 private:
  std::shared_ptr<State> state_;
};

// JavaScript numbers arrive as doubles. Every comparison with NaN is false, and converting
// NaN, an infinity or a value out of range to an integer is undefined, so a number is used
// as an index only when it is finite, integral, not negative and exact.
bool isIndex(double value) {
  return std::isfinite(value) && value >= 0 && value <= 9007199254740991.0 && std::floor(value) == value;
}

std::vector<uint8_t> copyBytes(jsi::Runtime &rt, const jsi::Value &value) {
  if (!value.isObject()) throw jsi::JSError(rt, "ECPQAI_INPUT");
  jsi::Object view = value.getObject(rt);
  jsi::Value bufferValue = view.getProperty(rt, "buffer");
  if (!bufferValue.isObject() || !bufferValue.getObject(rt).isArrayBuffer(rt)) throw jsi::JSError(rt, "ECPQAI_INPUT");
  jsi::ArrayBuffer buffer = bufferValue.getObject(rt).getArrayBuffer(rt);
  jsi::Value offsetValue = view.getProperty(rt, "byteOffset");
  jsi::Value lengthValue = view.getProperty(rt, "byteLength");
  if (!offsetValue.isNumber() || !lengthValue.isNumber()) throw jsi::JSError(rt, "ECPQAI_INPUT");
  const double offsetNumber = offsetValue.getNumber();
  const double lengthNumber = lengthValue.getNumber();
  if (!isIndex(offsetNumber) || !isIndex(lengthNumber)) throw jsi::JSError(rt, "ECPQAI_INPUT");
  const size_t offset = static_cast<size_t>(offsetNumber);
  const size_t length = static_cast<size_t>(lengthNumber);
  // Every getter has run: the buffer's size and memory are taken only now.
  const size_t capacity = buffer.size(rt);
  if (offset > capacity || length > capacity - offset) throw jsi::JSError(rt, "ECPQAI_INPUT");
  const uint8_t *start = buffer.data(rt) + offset;
  return std::vector<uint8_t>(start, start + length);
}

void wipe(std::vector<uint8_t> &bytes) {
  volatile uint8_t *data = bytes.data();
  for (size_t index = 0; index < bytes.size(); index++) data[index] = 0;
}

void define(jsi::Runtime &rt, jsi::Object &target, const char *name, unsigned int arity, jsi::HostFunctionType body) {
  target.setProperty(rt, name, jsi::Function::createFromHostFunction(rt, jsi::PropNameID::forAscii(rt, name), arity, std::move(body)));
}

}  // namespace

void install(jsi::Runtime &rt, std::shared_ptr<react::CallInvoker> callInvoker) {
  if (!rt.global().getProperty(rt, "__ecpqai").isUndefined()) return;
  auto state = std::make_shared<State>();
  if (!state->worker.started()) return;
  jsi::Object binding(rt);
  binding.setProperty(rt, "abiVersion", 1);

  define(rt, binding, "open", 0, [state](jsi::Runtime &, const jsi::Value &, const jsi::Value *, size_t) {
    return jsi::Value(state->sessions.open());
  });

  define(rt, binding, "close", 1, [state](jsi::Runtime &rt, const jsi::Value &, const jsi::Value *args, size_t count) {
    if (count != 1 || !args[0].isNumber()) throw jsi::JSError(rt, "ECPQAI_INPUT");
    ecpqai_session *session = state->sessions.take(args[0].getNumber());
    if (session != nullptr) state->worker.post([session] { ecpqai_session_free(session); });
    return jsi::Value::undefined();
  });

  define(rt, binding, "call", 5, [state, callInvoker](jsi::Runtime &rt, const jsi::Value &, const jsi::Value *args, size_t count) {
    if (count != 5 || !args[0].isNumber() || !args[1].isNumber() || !args[3].isObject() || !args[4].isObject()) {
      throw jsi::JSError(rt, "ECPQAI_INPUT");
    }
    const double operationNumber = args[1].getNumber();
    if (!isIndex(operationNumber) || operationNumber > 65535) throw jsi::JSError(rt, "ECPQAI_INPUT");
    const uint16_t operation = static_cast<uint16_t>(operationNumber);
    const double sessionId = args[0].getNumber();
    auto input = std::make_shared<std::vector<uint8_t>>(copyBytes(rt, args[2]));
    // Copying a view can invoke JavaScript. Resolve the session only after that work.
    ecpqai_session *session = state->sessions.find(sessionId);
    if (session == nullptr) {
      wipe(*input);
      throw jsi::JSError(rt, "ECPQAI_INPUT");
    }
    const double id = state->callbacks.add(args[3].getObject(rt).getFunction(rt), args[4].getObject(rt).getFunction(rt));
    // The state is held weakly by work in flight, so that it is released with the runtime.
    std::weak_ptr<State> weak = state;

    state->worker.post([session, operation, input, id, weak, callInvoker] {
      uint8_t *output = nullptr;
      size_t length = 0;
      const int32_t status = ecpqai_call(session, operation, input->data(), input->size(), &output, &length);
      wipe(*input);
      // Owned from here on, so that the result is erased and released even if the answer
      // is never delivered because the runtime went away.
      std::shared_ptr<jsi::MutableBuffer> result = status == 0 ? std::make_shared<ResultBuffer>(output, length) : nullptr;
      // The invoker hands over the runtime on the JavaScript thread: nothing of it is
      // touched from this thread.
      callInvoker->invokeAsync([status, result, id, weak](jsi::Runtime &runtime) {
        if (auto alive = weak.lock()) alive->callbacks.answer(runtime, id, status, result);
      });
    });
    return jsi::Value::undefined();
  });

  binding.setProperty(rt, "lifetime", jsi::Object::createFromHostObject(rt, std::make_shared<Lifetime>(state)));

  // Frozen and not replaceable, like the primitive engine.
  jsi::Object objectConstructor = rt.global().getPropertyAsObject(rt, "Object");
  objectConstructor.getPropertyAsFunction(rt, "freeze").call(rt, binding);
  jsi::Object descriptor(rt);
  descriptor.setProperty(rt, "value", std::move(binding));
  descriptor.setProperty(rt, "writable", false);
  descriptor.setProperty(rt, "configurable", false);
  descriptor.setProperty(rt, "enumerable", false);
  objectConstructor.getPropertyAsFunction(rt, "defineProperty").call(rt, rt.global(), jsi::String::createFromAscii(rt, "__ecpqai"), descriptor);
}

}  // namespace ecpqai
