#include "EcpqaiJsi.h"

#include <condition_variable>
#include <cstring>
#include <deque>
#include <functional>
#include <mutex>
#include <thread>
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

// One thread that runs calls in order.
class Worker {
 public:
  Worker() : thread_([this] { run(); }) {}

  ~Worker() {
    {
      std::lock_guard<std::mutex> lock(mutex_);
      stopping_ = true;
    }
    wake_.notify_one();
    thread_.join();
  }

  void post(std::function<void()> task) {
    {
      std::lock_guard<std::mutex> lock(mutex_);
      tasks_.push_back(std::move(task));
    }
    wake_.notify_one();
  }

 private:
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
  std::thread thread_;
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

struct State {
  // Declared in this order so that the worker stops before the sessions are released.
  Sessions sessions;
  Worker worker;
};

std::vector<uint8_t> copyBytes(jsi::Runtime &rt, const jsi::Value &value) {
  if (!value.isObject()) throw jsi::JSError(rt, "ECPQAI_INPUT");
  jsi::Object view = value.getObject(rt);
  jsi::Value bufferValue = view.getProperty(rt, "buffer");
  if (!bufferValue.isObject() || !bufferValue.getObject(rt).isArrayBuffer(rt)) throw jsi::JSError(rt, "ECPQAI_INPUT");
  jsi::ArrayBuffer buffer = bufferValue.getObject(rt).getArrayBuffer(rt);
  jsi::Value offsetValue = view.getProperty(rt, "byteOffset");
  jsi::Value lengthValue = view.getProperty(rt, "byteLength");
  if (!offsetValue.isNumber() || !lengthValue.isNumber()) throw jsi::JSError(rt, "ECPQAI_INPUT");
  const double offset = offsetValue.getNumber();
  const double length = lengthValue.getNumber();
  if (offset < 0 || length < 0 || offset + length > static_cast<double>(buffer.size(rt))) throw jsi::JSError(rt, "ECPQAI_INPUT");
  const uint8_t *start = buffer.data(rt) + static_cast<size_t>(offset);
  return std::vector<uint8_t>(start, start + static_cast<size_t>(length));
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
    const double operation = args[1].getNumber();
    if (operation < 0 || operation > 65535) throw jsi::JSError(rt, "ECPQAI_INPUT");
    ecpqai_session *session = state->sessions.find(args[0].getNumber());
    if (session == nullptr) throw jsi::JSError(rt, "ECPQAI_INPUT");
    auto input = std::make_shared<std::vector<uint8_t>>(copyBytes(rt, args[2]));
    auto resolve = std::make_shared<jsi::Function>(args[3].getObject(rt).getFunction(rt));
    auto reject = std::make_shared<jsi::Function>(args[4].getObject(rt).getFunction(rt));

    state->worker.post([session, operation, input, resolve, reject, callInvoker, &rt] {
      uint8_t *output = nullptr;
      size_t length = 0;
      const int32_t status = ecpqai_call(session, static_cast<uint16_t>(operation), input->data(), input->size(), &output, &length);
      wipe(*input);
      callInvoker->invokeAsync([status, output, length, resolve, reject, &rt] {
        if (status == 0) {
          resolve->call(rt, jsi::ArrayBuffer(rt, std::make_shared<ResultBuffer>(output, length)));
        } else {
          reject->call(rt, jsi::Value(static_cast<double>(status)));
        }
      });
    });
    return jsi::Value::undefined();
  });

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
