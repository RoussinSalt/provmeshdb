#pragma once
#include <cstdint>
#include <cstring>
#include <cstddef>
#if defined(__SSE4_2__)
#include <nmmintrin.h>
#endif

// A block integrity checksum, not a cryptographic authentication mechanism.
inline uint32_t event_cache_crc32c(const char* data, size_t length) {
    uint32_t crc = 0;
#if defined(__SSE4_2__)
    while (length >= 8) {
        uint64_t value;
        std::memcpy(&value, data, sizeof(value));
        crc = uint32_t(_mm_crc32_u64(crc, value));
        data += 8;
        length -= 8;
    }
    while (length--) crc = _mm_crc32_u8(crc, static_cast<unsigned char>(*data++));
#else
    while (length--) {
        crc ^= static_cast<unsigned char>(*data++);
        for (unsigned i=0;i<8;++i) crc=(crc>>1) ^ (0x82f63b78U & (0U-(crc&1U)));
    }
#endif
    return crc;
}
