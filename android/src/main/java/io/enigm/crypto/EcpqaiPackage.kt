package io.enigm.crypto

import android.os.Build
import android.os.Process
import com.facebook.react.BaseReactPackage
import com.facebook.react.bridge.NativeModule
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.module.model.ReactModuleInfo
import com.facebook.react.module.model.ReactModuleInfoProvider

/**
 * Offers the EC-PQAI core on the systems that the specification supports: Android 10 and later,
 * in a 64-bit process. Anywhere else there is no module, so `nativeBridge()` throws, and the
 * rest of the package works as usual.
 */
class EcpqaiPackage : BaseReactPackage() {
  private val supported = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && Process.is64Bit()

  override fun getModule(name: String, reactContext: ReactApplicationContext): NativeModule? =
      if (name == EcpqaiModule.NAME && supported) EcpqaiModule(reactContext) else null

  override fun getReactModuleInfoProvider(): ReactModuleInfoProvider = ReactModuleInfoProvider {
    mapOf(
        EcpqaiModule.NAME to
            ReactModuleInfo(
                EcpqaiModule.NAME,
                EcpqaiModule::class.java.name,
                false, // canOverrideExistingModule
                false, // needsEagerInit
                false, // isCxxModule
                true, // isTurboModule
            ))
  }
}
