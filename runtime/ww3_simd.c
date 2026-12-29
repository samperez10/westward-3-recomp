/* All SIMD helpers are static inline in ww3_simd.h (with ARM64 NEON fast paths).
 * Keep a non-empty translation unit so CMake/ar archives stay clean across toolchains.
 */
#include "ww3_simd.h"

int ww3_simd_neon_enabled(void) {
    return WW3_HAVE_NEON;
}
