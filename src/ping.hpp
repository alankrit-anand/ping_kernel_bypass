#pragma once

#include <cstdint>

#include "protocol.hpp"
#include "rawnet.hpp"

namespace pkb {

// Send ICMP echo requests to `target_ip` via `dst_mac` and report replies.
// `count` is the number of pings to send, or 0 to run until Ctrl+C.
void ping_run(const RawSocket& sock, std::uint32_t target_ip, const MacAddr& dst_mac, int count);

}  // namespace pkb
