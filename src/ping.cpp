#include "ping.hpp"

#include "checksum.hpp"
#include "protocol.hpp"

#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <thread>

#include <unistd.h>
#include <arpa/inet.h>

namespace pkb {

namespace {

constexpr int kPayloadSize = 56;  // gives the classic 64-byte ICMP

volatile std::sig_atomic_t g_running = 1;

void on_sigint(int) {
    g_running = 0;
}

double now_ms() {
    using namespace std::chrono;
    auto t = steady_clock::now().time_since_epoch();
    return duration<double, std::milli>(t).count();
}

const char* ip_str(std::uint32_t ip_net) {
    static char buf[INET_ADDRSTRLEN];
    in_addr     a;
    a.s_addr = ip_net;
    inet_ntop(AF_INET, &a, buf, sizeof buf);
    return buf;
}

// Build a full Ethernet + IPv4 + ICMP echo request into `frame`.
// Returns the frame length.
int build_echo(const RawSocket& sock, std::uint32_t target_ip, const MacAddr& dst_mac, std::uint16_t id, std::uint16_t seq, std::uint8_t* frame) {
    int off = 0;

    EthHeader eth;
    std::memcpy(eth.dst, dst_mac.data(), 6);
    std::memcpy(eth.src, sock.mac().data(), 6);
    eth.ethertype = htons(kEtherTypeIPv4);
    std::memcpy(frame + off, &eth, sizeof eth);
    off += sizeof eth;

    Ipv4Header ip{};
    ip.version_ihl  = 0x45;  // version 4, 20-byte header
    ip.total_length = htons(sizeof(Ipv4Header) + sizeof(IcmpEcho) + kPayloadSize);
    ip.id           = htons(seq);
    ip.ttl          = 64;
    ip.protocol     = kIpProtoIcmp;
    ip.src_addr     = sock.ip();
    ip.dst_addr     = target_ip;
    ip.checksum     = inet_checksum(&ip, sizeof ip);
    std::memcpy(frame + off, &ip, sizeof ip);
    off += sizeof ip;

    IcmpEcho icmp;
    icmp.type     = kIcmpEchoRequest;
    icmp.code     = 0;
    icmp.checksum = 0;
    icmp.id       = htons(id);
    icmp.sequence = htons(seq);
    std::memcpy(frame + off, &icmp, sizeof icmp);

    for (int i = 0; i < kPayloadSize; i++)
        frame[off + sizeof icmp + i] = static_cast<std::uint8_t>(i);

    // ICMP checksum covers the ICMP header plus the payload.
    std::uint16_t csum = inet_checksum(frame + off, sizeof icmp + kPayloadSize);
    std::memcpy(frame + off + 2, &csum, 2);  // checksum sits at offset 2
    off += sizeof icmp + kPayloadSize;

    return off;
}

// Wait up to one second for the echo reply matching id/seq.
// Returns the round-trip time in ms, or -1 on timeout.
double wait_for_reply(const RawSocket& sock, std::uint32_t target_ip, std::uint16_t id, std::uint16_t seq, double send_ms, int& ttl_out) {
    double       deadline = send_ms + 1000.0;
    std::uint8_t buf[2048];
    int          min_len = sizeof(EthHeader) + sizeof(Ipv4Header) + sizeof(IcmpEcho);

    while (now_ms() < deadline) {
        int n = sock.recv(buf, sizeof buf);
        if (n <= 0 || n < min_len)
            continue;

        EthHeader eth;
        std::memcpy(&eth, buf, sizeof eth);
        if (eth.ethertype != htons(kEtherTypeIPv4))
            continue;

        Ipv4Header ip;
        std::memcpy(&ip, buf + sizeof eth, sizeof ip);
        if (ip.protocol != kIpProtoIcmp)
            continue;
        if (ip.src_addr != target_ip || ip.dst_addr != sock.ip())
            continue;

        int      ihl = (ip.version_ihl & 0x0F) * 4;
        IcmpEcho icmp;
        std::memcpy(&icmp, buf + sizeof eth + ihl, sizeof icmp);
        if (icmp.type != kIcmpEchoReply)
            continue;
        if (ntohs(icmp.id) != id || ntohs(icmp.sequence) != seq)
            continue;

        ttl_out = ip.ttl;
        return now_ms() - send_ms;
    }

    return -1.0;
}

}  // namespace

void ping_run(const RawSocket& sock, std::uint32_t target_ip, const MacAddr& dst_mac, int count) {
    std::signal(SIGINT, on_sigint);

    auto id          = static_cast<std::uint16_t>(::getpid());
    int  total_bytes = sizeof(Ipv4Header) + sizeof(IcmpEcho) + kPayloadSize;

    std::printf("PING %s %d(%d) bytes of data.\n", ip_str(target_ip), kPayloadSize, total_bytes);

    int    transmitted = 0, received = 0;
    double rtt_min = 0, rtt_max = 0, rtt_sum = 0;

    for (int seq = 1; g_running && (count == 0 || seq <= count); seq++) {
        std::uint8_t frame[1600];
        int          len = build_echo(sock, target_ip, dst_mac, id, static_cast<std::uint16_t>(seq), frame);

        double t0 = now_ms();
        if (sock.send(frame, len) < 0)
            break;
        transmitted++;

        int    ttl = 0;
        double rtt = wait_for_reply(sock, target_ip, id, static_cast<std::uint16_t>(seq), t0, ttl);
        if (rtt >= 0) {
            received++;
            if (received == 1 || rtt < rtt_min)
                rtt_min = rtt;
            if (rtt > rtt_max)
                rtt_max = rtt;
            rtt_sum += rtt;
            std::printf("%d bytes from %s: icmp_seq=%d ttl=%d time=%.3f ms\n", static_cast<int>(sizeof(IcmpEcho) + kPayloadSize), ip_str(target_ip), seq, ttl,
                        rtt);
        } else {
            std::printf("Request timed out for icmp_seq=%d\n", seq);
        }

        // Wait ~1s before the next ping, but stay responsive to Ctrl+C.
        for (int i = 0; i < 10 && g_running && (count == 0 || seq < count); i++)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    int loss = transmitted ? (transmitted - received) * 100 / transmitted : 0;
    std::printf("\n--- %s ping statistics ---\n", ip_str(target_ip));
    std::printf("%d packets transmitted, %d received, %d%% packet loss\n", transmitted, received, loss);
    if (received > 0)
        std::printf("rtt min/avg/max = %.3f/%.3f/%.3f ms\n", rtt_min, rtt_sum / received, rtt_max);
}

}  // namespace pkb
