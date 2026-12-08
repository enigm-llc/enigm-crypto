package io.enigm.crypto

import com.facebook.proguard.annotations.DoNotStrip
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.turbomodule.core.interfaces.BindingsInstallerHolder
import com.facebook.react.turbomodule.core.interfaces.TurboModule
import com.facebook.react.turbomodule.core.interfaces.TurboModuleWithJSIBindings

/**
 * Installs the EC-PQAI core as a JSI binding (`globalThis.__ecpqai`). The library requests
 * this module itself; applications do not call it. It has no methods of its own.
 */
@DoNotStrip
class EcpqaiModule(context: ReactApplicationContext) :
    ReactContextBaseJavaModule(context), TurboModule, TurboModuleWithJSIBindings {

  override fun getName(): String = NAME

  @DoNotStrip external override fun getBindingsInstaller(): BindingsInstallerHolder

  companion object {
    const val NAME = "Ecpqai"

    init {
      System.loadLibrary("ecpqai")
    }
  }
}
