// Runs the shipped JSI binding (ios/EnigmCryptoJSI.h) inside a real Hermes runtime against the
// native engine, then evaluates test/native/jsi-bridge.test.js. Built and run by
// scripts/test-jsi-bridge.sh (macOS). Exit code 0 only when every JavaScript check passes.

#include <hermes/hermes.h>
#include <jsi/jsi.h>

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>

#include "../../ios/EnigmCryptoJSI.h"

int main(int argc, char **argv) {
  if (argc != 2) {
    std::fprintf(stderr, "usage: %s jsi-bridge.test.js\n", argv[0]);
    return 2;
  }
  std::ifstream file(argv[1]);
  std::stringstream source;
  source << file.rdbuf();
  if (!file) {
    std::fprintf(stderr, "cannot read %s\n", argv[1]);
    return 2;
  }

  auto runtime = facebook::hermes::makeHermesRuntime();
  auto &rt = *runtime;
  rt.global().setProperty(rt, "print",
    facebook::jsi::Function::createFromHostFunction(rt, facebook::jsi::PropNameID::forAscii(rt, "print"), 1,
      [](facebook::jsi::Runtime &rt, const facebook::jsi::Value &, const facebook::jsi::Value *args, size_t count) {
        if (count > 0) std::cout << args[0].toString(rt).utf8(rt) << std::endl;
        return facebook::jsi::Value::undefined();
      }));
  enigm::jsi_bridge::install(rt);
  try {
    facebook::jsi::Value result = rt.evaluateJavaScript(
      std::make_shared<facebook::jsi::StringBuffer>(source.str()), argv[1]);
    if (!result.isNumber() || result.getNumber() != 0) {
      std::fprintf(stderr, "JSI bridge checks failed\n");
      return 1;
    }
  } catch (const facebook::jsi::JSError &error) {
    std::fprintf(stderr, "uncaught JS error: %s\n", error.what());
    return 1;
  }
  return 0;
}
