#if __GNUC__ >= 3 && defined(__x86_64__)
#define CRC32HW

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CPUID_FEATURES          (1)
#define SSE42_FEATURE_BIT       (1 << 20)

bool my_crc32c_sse42_supported(void);

uint32_t my_crc32c_sse42(const void *, size_t, uint32_t previousCrc32);
#endif
