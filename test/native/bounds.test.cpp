// Unit tests for the JSI bridge bounds check (ios/EnigmCryptoBounds.h).
// Run with `npm run test:bridge`.

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <limits>

#include "../../ios/EnigmCryptoBounds.h"

namespace {

int failures = 0;

void expectReject(double offset, double length, size_t capacity, const char *label) {
  size_t outOffset = 7, outLength = 7;
  if (enigm::checkedRange(offset, length, capacity, outOffset, outLength) || outOffset != 7 || outLength != 7) {
    std::fprintf(stderr, "FAIL accepted: %s\n", label);
    failures++;
  }
}

void expectAccept(double offset, double length, size_t capacity, size_t wantOffset, size_t wantLength,
                  const char *label) {
  size_t outOffset = 0, outLength = 0;
  if (!enigm::checkedRange(offset, length, capacity, outOffset, outLength) || outOffset != wantOffset ||
      outLength != wantLength) {
    std::fprintf(stderr, "FAIL rejected: %s\n", label);
    failures++;
  }
}

}  // namespace

int main() {
  const double nan = std::numeric_limits<double>::quiet_NaN();
  const double inf = std::numeric_limits<double>::infinity();

  // The audited defect: NaN made every comparison false and slipped through.
  expectReject(nan, 1, 32, "NaN offset");
  expectReject(0, nan, 32, "NaN length");
  expectReject(nan, nan, 32, "NaN offset and length");
  expectReject(-nan, 4, 32, "negative NaN offset");

  expectReject(inf, 0, 32, "infinite offset");
  expectReject(0, inf, 32, "infinite length");
  expectReject(-inf, 1, 32, "negative infinite offset");
  expectReject(0, -inf, 32, "negative infinite length");

  expectReject(0.5, 1, 32, "fractional offset");
  expectReject(0, 1.5, 32, "fractional length");
  expectReject(0, 31.999999, 32, "length just under capacity, fractional");
  expectReject(std::nextafter(0.0, 1.0), 0, 32, "denormal offset");

  expectReject(-1, 1, 32, "negative offset");
  expectReject(0, -1, 32, "negative length");

  expectReject(33, 0, 32, "offset past capacity");
  expectReject(0, 33, 32, "length past capacity");
  expectReject(16, 17, 32, "range one past the end");
  expectReject(32, 1, 32, "one byte at the end");
  expectReject(1, 0, 0, "offset in an empty buffer");
  expectReject(9007199254740992.0, 0, 32, "offset above 2^53 - 1");
  expectReject(0, 1e300, 32, "huge length");
  expectReject(1e19, 1e19, 32, "sum overflows size_t");
  expectReject(static_cast<double>(static_cast<size_t>(-1)), 1, static_cast<size_t>(-1), "SIZE_MAX offset");

  // Valid views, including subarrays and empty ones.
  expectAccept(0, 32, 32, 0, 32, "whole buffer");
  expectAccept(0, 0, 0, 0, 0, "empty view of an empty buffer");
  expectAccept(32, 0, 32, 32, 0, "empty view at the end");
  expectAccept(8, 16, 32, 8, 16, "subarray");
  expectAccept(31, 1, 32, 31, 1, "last byte");
  expectAccept(-0.0, 4, 32, 0, 4, "negative zero offset");
  expectAccept(4096, 64 * 1024 * 1024, 4096 + 64 * 1024 * 1024, 4096, 64 * 1024 * 1024, "large subarray");

  if (failures != 0) {
    std::fprintf(stderr, "%d bounds check(s) failed\n", failures);
    return EXIT_FAILURE;
  }
  std::printf("bridge bounds: all checks passed\n");
  return EXIT_SUCCESS;
}
