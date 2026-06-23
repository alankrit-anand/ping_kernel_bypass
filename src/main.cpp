#include "ping.hpp"
#include "rawnet.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>

#include <arpa/inet.h>

int main(int argc, char* argv[]) {
    if (argc < 3) {
        std::fprintf(stderr, "usage: %s <interface> <target-ip> [count]\n", argv[0]);
        std::fprintf(stderr, "  e.g. sudo %s eth0 192.168.1.1\n", argv[0]);
        return 1;
    }

    const char*   ifname = argv[1];
    std::uint32_t target_ip;
    if (inet_pton(AF_INET, argv[2], &target_ip) != 1) {
        std::fprintf(stderr, "invalid target IP: %s\n", argv[2]);
        return 1;
    }
    int count = (argc > 3) ? std::atoi(argv[3]) : 0;

    pkb::RawSocket sock;
    if (!sock.open(ifname))
        return 1;

    // Next hop is the target itself if it is on our subnet, otherwise the
    // default gateway.
    std::uint32_t nexthop;
    if ((target_ip & sock.netmask()) == (sock.ip() & sock.netmask())) {
        nexthop = target_ip;
    } else {
        nexthop = pkb::default_gateway(ifname);
        if (nexthop == 0) {
            std::fprintf(stderr, "no route to %s (off-subnet, no default gateway)\n", argv[2]);
            return 1;
        }
    }

    auto dst_mac = sock.arp_resolve(nexthop);
    if (!dst_mac) {
        std::fprintf(stderr, "ARP failed: next hop unreachable\n");
        return 1;
    }

    pkb::ping_run(sock, target_ip, *dst_mac, count);
    return 0;
}
