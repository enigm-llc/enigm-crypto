// Android side of the EC-PQAI module: gives React Native the function that installs the
// shared binding (cpp/EcpqaiJsi.cpp) on the JavaScript runtime.

#include <memory>

#include <ReactCommon/BindingsInstallerHolder.h>
#include <ReactCommon/CallInvoker.h>
#include <fbjni/fbjni.h>
#include <jsi/jsi.h>

#include "EcpqaiJsi.h"

namespace {

using facebook::jni::alias_ref;
using facebook::jni::local_ref;
using facebook::react::BindingsInstallerHolder;

struct JEcpqaiModule : facebook::jni::JavaClass<JEcpqaiModule> {
  static constexpr auto kJavaDescriptor = "Lio/enigm/crypto/EcpqaiModule;";

  static local_ref<BindingsInstallerHolder::javaobject> bindingsInstaller(alias_ref<JEcpqaiModule>) {
    return BindingsInstallerHolder::newObjectCxxArgs(
        [](facebook::jsi::Runtime &runtime, const std::shared_ptr<facebook::react::CallInvoker> &callInvoker) {
          ecpqai::install(runtime, callInvoker);
        });
  }

  static void registerNatives() {
    javaClassStatic()->registerNatives({
        makeNativeMethod("getBindingsInstaller", JEcpqaiModule::bindingsInstaller),
    });
  }
};

}  // namespace

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *) {
  return facebook::jni::initialize(vm, [] { JEcpqaiModule::registerNatives(); });
}
