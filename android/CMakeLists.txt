cmake_minimum_required(VERSION 3.13)
project(ecpqai LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(ECPQAI_CORE "${CMAKE_CURRENT_SOURCE_DIR}/src/main/jniLibs/${ANDROID_ABI}/libecpqai_core.so")
if(NOT EXISTS "${ECPQAI_CORE}")
  message(FATAL_ERROR "${ECPQAI_CORE} is missing: release packages include it; in a source checkout run scripts/build-android-core.sh")
endif()

find_package(ReactAndroid REQUIRED CONFIG)
find_package(fbjni REQUIRED CONFIG)

add_library(ecpqai_core SHARED IMPORTED)
set_target_properties(ecpqai_core PROPERTIES IMPORTED_LOCATION "${ECPQAI_CORE}")

add_library(ecpqai SHARED
  src/main/cpp/OnLoad.cpp
  ../cpp/EcpqaiJsi.cpp
)
target_include_directories(ecpqai PRIVATE ../cpp ../core/include)
target_compile_options(ecpqai PRIVATE -Wall -Wextra -fvisibility=hidden -fstack-protector-strong)
target_link_libraries(ecpqai
  ecpqai_core
  ReactAndroid::jsi
  ReactAndroid::reactnative
  fbjni::fbjni
  log
)
# The binding exports JNI_OnLoad and nothing else.
target_link_options(ecpqai PRIVATE
  -Wl,--exclude-libs,ALL
  -Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/src/main/cpp/exports.map
  -Wl,--gc-sections
  -Wl,-z,max-page-size=16384
  -Wl,-z,relro,-z,now
)
