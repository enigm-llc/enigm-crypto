// The EC-PQAI core as a JSI binding, shared by iOS and Android.
//
// Installs `globalThis.__ecpqai`:
//
//   abiVersion: 1
//   open(): number                      a session
//   close(session: number): void
//   call(session, operation, input: Uint8Array,
//        resolve: (result: ArrayBuffer) => void,
//        reject: (status: number) => void): void
//
// A call copies its input, runs on a worker thread of the binding and answers on the
// JavaScript thread, so that key establishment and writes to the store never block the
// interface. Calls are run one at a time, in the order they were made.

#pragma once

#include <memory>

#include <ReactCommon/CallInvoker.h>
#include <jsi/jsi.h>

namespace ecpqai {

void install(facebook::jsi::Runtime &runtime, std::shared_ptr<facebook::react::CallInvoker> callInvoker);

}  // namespace ecpqai
