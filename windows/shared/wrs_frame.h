// WRS — named-pipe frame protocol shared between the Windows service and the
// (future) credential provider. See design.md §5.5 / §9.4.
#pragma once

#include <cstdint>

namespace wrs::frame {

// Pipe: \\.\pipe\WRS\Password
// Frame: magic(4) | type(1) | seq(4 LE) | payloadLen(4 LE) | payload(payloadLen)
constexpr uint32_t kMagic = 0x31535257; // "WRS1" little-endian

enum class Type : uint8_t {
    Empty    = 0x00,   // no password available
    Password = 0x01,   // payload = DPAPI blob (LOCAL_MACHINE)
    Ack      = 0x02,   // CP -> service: confirm seq, destroy blob
    LoginFailed = 0x03, // CP -> service: Windows rejected the submitted credentials
};

constexpr size_t kHeaderSize = 4 + 1 + 4 + 4; // 13 bytes

inline uint32_t ReadU32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
inline void WriteU32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
}

} // namespace wrs::frame
