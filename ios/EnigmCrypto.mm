// React Native module that installs the @enigm/crypto native primitive engine as a
// synchronous JSI binding (`globalThis.__enigmCryptoNative`, ABI 2). The library requests this
// TurboModule itself and falls back to its JavaScript engine if it is absent or fails the
// known-answer self-test; apps never call it directly.
//
// Inputs are Uint8Array views read in place (no copies, no strings, so secrets stay in
// wipeable buffers). Outputs are fresh ArrayBuffers whose memory is zeroed when collected.

#import <React/RCTBridgeModule.h>
#import <ReactCommon/RCTTurboModule.h>
#import <ReactCommon/RCTTurboModuleWithJSIBindings.h>
#include <jsi/jsi.h>

#include "EnigmCryptoJSI.h"

@interface EnigmCrypto : NSObject <RCTBridgeModule, RCTTurboModule, RCTTurboModuleWithJSIBindings>
@end

@implementation EnigmCrypto

RCT_EXPORT_MODULE(EnigmCrypto)

+ (BOOL)requiresMainQueueSetup
{
  return NO;
}

- (std::shared_ptr<facebook::react::TurboModule>)getTurboModule:
    (const facebook::react::ObjCTurboModule::InitParams &)params
{
  return std::make_shared<facebook::react::ObjCTurboModule>(params);
}

- (void)installJSIBindingsWithRuntime:(facebook::jsi::Runtime &)runtime
                          callInvoker:(const std::shared_ptr<facebook::react::CallInvoker> &)callInvoker
{
  enigm::jsi_bridge::install(runtime);
}

@end
