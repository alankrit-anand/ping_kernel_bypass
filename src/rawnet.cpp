#include "rawnet.hpp"

#include <cstdio>
#include <cstring>

#include <cerrno>
#include <unistd.h>

#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netpacket/packet.h>
#include <net/ethernet.h>  // ETH_P_ALL
#include <arpa/inet.h>

namespace pkb {

RawSocket::~RawSocket() {
    if (fd_ >= 0)
        ::close(fd_);
}

bool RawSocket::open(const std::string& ifname) {
    // ETH_P_ALL: hand us every frame on the wire, all protocols.
    int fd = ::socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) {
        std::perror("socket(AF_PACKET)");
        return false;
    }

    ifreq ifr{};
    std::strncpy(ifr.ifr_name, ifname.c_str(), IFNAMSIZ - 1);

    if (::ioctl(fd, SIOCGIFINDEX, &ifr) < 0) {
        std::perror("SIOCGIFINDEX");
        ::close(fd);
        return false;
    }
    ifindex_ = ifr.ifr_ifindex;

    if (::ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) {
        std::perror("SIOCGIFHWADDR");
        ::close(fd);
        return false;
    }
    std::memcpy(mac_.data(), ifr.ifr_hwaddr.sa_data, 6);

    if (::ioctl(fd, SIOCGIFADDR, &ifr) < 0) {
        std::perror("SIOCGIFADDR");
        ::close(fd);
        return false;
    }
    ip_ = reinterpret_cast<sockaddr_in*>(&ifr.ifr_addr)->sin_addr.s_addr;

    if (::ioctl(fd, SIOCGIFNETMASK, &ifr) < 0) {
        std::perror("SIOCGIFNETMASK");
        ::close(fd);
        return false;
    }
    netmask_ = reinterpret_cast<sockaddr_in*>(&ifr.ifr_netmask)->sin_addr.s_addr;

    // Bind to the interface so we only receive its frames.
    sockaddr_ll sll{};
    sll.sll_family   = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex  = ifindex_;
    if (::bind(fd, reinterpret_cast<sockaddr*>(&sll), sizeof sll) < 0) {
        std::perror("bind");
        ::close(fd);
        return false;
    }

    // 1 second receive timeout so recv() never blocks indefinitely.
    timeval tv{1, 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    fd_ = fd;
    return true;
}

int RawSocket::send(const std::uint8_t* frame, int len) const {
    sockaddr_ll sll{};
    sll.sll_family  = AF_PACKET;
    sll.sll_ifindex = ifindex_;
    sll.sll_halen   = 6;
    std::memcpy(sll.sll_addr, frame, 6);  // destination MAC

    int n = ::sendto(fd_, frame, len, 0, reinterpret_cast<sockaddr*>(&sll), sizeof sll);
    if (n < 0) {
        std::perror("sendto");
        return -1;
    }
    return n;
}

int RawSocket::recv(std::uint8_t* buf, int buflen) const {
    int n = ::recv(fd_, buf, buflen, 0);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
            return 0;  // timed out or interrupted
        std::perror("recv");
        return -1;
    }
    return n;
}

std::optional<MacAddr> RawSocket::arp_resolve(std::uint32_t target_ip) const {
    std::uint8_t frame[64] = {};

    EthHeader eth;
    std::memset(eth.dst, 0xFF, 6);  // broadcast
    std::memcpy(eth.src, mac_.data(), 6);
    eth.ethertype = htons(kEtherTypeArp);
    std::memcpy(frame, &eth, sizeof eth);

    ArpPacket arp{};
    arp.htype = htons(1);
    arp.ptype = htons(kEtherTypeIPv4);
    arp.hlen  = 6;
    arp.plen  = 4;
    arp.oper  = htons(kArpRequest);
    std::memcpy(arp.sender_mac, mac_.data(), 6);
    arp.sender_ip = ip_;
    arp.target_ip = target_ip;
    std::memcpy(frame + sizeof eth, &arp, sizeof arp);

    int frame_len = sizeof eth + sizeof arp;

    // Send the request and watch for the matching reply; retry a few times.
    for (int attempt = 0; attempt < 3; attempt++) {
        if (send(frame, frame_len) < 0)
            return std::nullopt;

        for (int i = 0; i < 100; i++) {
            std::uint8_t buf[2048];
            int          n = recv(buf, sizeof buf);
            if (n <= 0)
                break;  // timeout -> resend
            if (n < static_cast<int>(sizeof eth + sizeof arp))
                continue;

            EthHeader reh;
            std::memcpy(&reh, buf, sizeof reh);
            if (reh.ethertype != htons(kEtherTypeArp))
                continue;

            ArpPacket rarp;
            std::memcpy(&rarp, buf + sizeof eth, sizeof rarp);
            if (rarp.oper == htons(kArpReply) && rarp.sender_ip == target_ip) {
                MacAddr mac;
                std::memcpy(mac.data(), rarp.sender_mac, 6);
                return mac;
            }
        }
    }

    return std::nullopt;  // no reply
}

std::uint32_t default_gateway(const std::string& ifname) {
    std::FILE* f = std::fopen("/proc/net/route", "r");
    if (!f)
        return 0;

    char          line[256];
    std::uint32_t gateway = 0;

    // Skip the header line.
    if (!std::fgets(line, sizeof line, f)) {
        std::fclose(f);
        return 0;
    }

    while (std::fgets(line, sizeof line, f)) {
        char          iface[32];
        unsigned long dest, gw, flags;
        if (std::sscanf(line, "%31s %lx %lx %lx", iface, &dest, &gw, &flags) != 4)
            continue;
        // Destination 0.0.0.0 is the default route. The route file already
        // stores addresses in network byte order.
        if (dest == 0 && ifname == iface) {
            gateway = static_cast<std::uint32_t>(gw);
            break;
        }
    }

    std::fclose(f);
    return gateway;
}

}  // namespace pkb
