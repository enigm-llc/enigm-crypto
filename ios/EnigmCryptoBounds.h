// Bounds check for the JSI bridge in EnigmCrypto.mm, kept free of JSI so it can be unit-tested
// (test/native/bounds.test.cpp). JavaScript numbers reach native code as doubles: NaN, infinities,
// fractions and negatives must be rejected before any conversion to size_t, because every
// comparison with NaN is false and casting a non-finite or out-of-range double is undefined.

#pragma once

#include <cmath>
#include <cstddef>

namespace enigm {

// Largest integer a double represents exactly (Number.MAX_SAFE_INTEGER).
constexpr double kMaxSafeInteger = 9007199254740991.0;

// True when `value` is a non-negative integral double that fits a size_t exactly.
inline bool isIndex(double value) {
  return std::isfinite(value) && value >= 0 && value <= kMaxSafeInteger && std::floor(value) == value &&
         value <= static_cast<double>(static_cast<size_t>(-1));
}

// Accepts [offset, offset + length) only when it lies inside a buffer of `capacity` bytes.
// On success writes the converted values; on failure leaves them untouched.
inline bool checkedRange(double offset, double length, size_t capacity, size_t &outOffset, size_t &outLength) {
  if (!isIndex(offset) || !isIndex(length)) return false;
  const size_t start = static_cast<size_t>(offset);
  const size_t size = static_cast<size_t>(length);
  if (start > capacity || size > capacity - start) return false;
  outOffset = start;
  outLength = size;
  return true;
}

}  // namespace enigm
