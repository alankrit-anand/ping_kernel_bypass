#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace pkb {

// RFC 1071 internet checksum, ready to drop straight into a header field.
// Run it over a header that already holds its checksum to verify: a valid
// header yields 0.
inline std::uint16_t inet_checksum(const void* data, std::size_t len) {
    const auto*   bytes = static_cast<const std::uint8_t*>(data);
    std::uint32_t sum   = 0;

    // Sum the data as 16-bit words.
    while (len > 1) {
        std::uint16_t word;
        std::memcpy(&word, bytes, 2);
        sum += word;
        bytes += 2;
        len -= 2;
    }
    if (len == 1)
        sum += *bytes;  // odd trailing byte, padded with zero

    // Fold the carry bits back into the low 16 bits.
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);

    return static_cast<std::uint16_t>(~sum);
}

}  // namespace pkb
