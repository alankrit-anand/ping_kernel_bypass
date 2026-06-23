#pragma once

#include <array>
#include <cstdint>

// On-wire header layouts. All multi-byte fields are network byte order.

namespace pkb {

using MacAddr = std::array<std::uint8_t, 6>;

struct [[gnu::packed]] EthHeader {
    std::uint8_t  dst[6];
    std::uint8_t  src[6];
    std::uint16_t ethertype;
};

inline constexpr std::uint16_t kEtherTypeIPv4 = 0x0800;
inline constexpr std::uint16_t kEtherTypeArp  = 0x0806;

struct [[gnu::packed]] ArpPacket {
    std::uint16_t htype;  // 1 = Ethernet
    std::uint16_t ptype;  // 0x0800 = IPv4
    std::uint8_t  hlen;   // hardware address length (6)
    std::uint8_t  plen;   // protocol address length (4)
    std::uint16_t oper;   // 1 = request, 2 = reply
    std::uint8_t  sender_mac[6];
    std::uint32_t sender_ip;
    std::uint8_t  target_mac[6];
    std::uint32_t target_ip;
};

inline constexpr std::uint16_t kArpRequest = 1;
inline constexpr std::uint16_t kArpReply   = 2;

struct [[gnu::packed]] Ipv4Header {
    std::uint8_t  version_ihl;  // [version:4][IHL:4]
    std::uint8_t  tos;
    std::uint16_t total_length;
    std::uint16_t id;
    std::uint16_t flags_fragment;
    std::uint8_t  ttl;
    std::uint8_t  protocol;
    std::uint16_t checksum;
    std::uint32_t src_addr;
    std::uint32_t dst_addr;
};

inline constexpr std::uint8_t kIpProtoIcmp = 1;

struct [[gnu::packed]] IcmpEcho {
    std::uint8_t  type;  // 8 = request, 0 = reply
    std::uint8_t  code;
    std::uint16_t checksum;
    std::uint16_t id;
    std::uint16_t sequence;
};

inline constexpr std::uint8_t kIcmpEchoRequest = 8;
inline constexpr std::uint8_t kIcmpEchoReply   = 0;

}  // namespace pkb
