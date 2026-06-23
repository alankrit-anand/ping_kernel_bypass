#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include "protocol.hpp"

namespace pkb {

// A raw AF_PACKET socket bound to one interface. Owns the fd (closed on
// destruction) and caches the interface's address info.
class RawSocket {
public:
    RawSocket() = default;
    ~RawSocket();

    RawSocket(const RawSocket&)            = delete;
    RawSocket& operator=(const RawSocket&) = delete;

    // Open and bind the socket to `ifname`. Returns false on error
    // (message printed to stderr).
    bool open(const std::string& ifname);

    // Send a complete Ethernet frame. Returns bytes sent, or -1.
    int send(const std::uint8_t* frame, int len) const;

    // Receive one frame. Returns length, 0 on timeout, -1 on error.
    int recv(std::uint8_t* buf, int buflen) const;

    // Resolve `target_ip` (network byte order) to a MAC via ARP.
    std::optional<MacAddr> arp_resolve(std::uint32_t target_ip) const;

    const MacAddr& mac() const { return mac_; }
    std::uint32_t  ip() const { return ip_; }
    std::uint32_t  netmask() const { return netmask_; }

private:
    int           fd_      = -1;
    int           ifindex_ = 0;
    MacAddr       mac_{};
    std::uint32_t ip_      = 0;  // network byte order
    std::uint32_t netmask_ = 0;  // network byte order
};

// Default IPv4 gateway for `ifname` from the kernel routing table (network
// byte order), or 0 if there is none.
std::uint32_t default_gateway(const std::string& ifname);

}  // namespace pkb
