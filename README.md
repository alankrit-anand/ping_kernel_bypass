# ping_kernel_bypass

A `ping` that does not use the kernel's networking stack. Instead of opening an
ICMP socket and letting the kernel build the IP/ICMP headers, this program
opens a raw `AF_PACKET` socket and does everything in user space:

- ARP to resolve the next hop's MAC address,
- builds the Ethernet + IPv4 + ICMP echo request byte by byte,
- computes the IP and ICMP checksums itself,
- reads raw frames back off the wire and parses the echo reply.

The kernel only moves frames between the NIC and the socket. All protocol
logic lives in this program.

## What "kernel bypass" means here

The kernel's TCP/IP stack is bypassed: it does no ARP, no IP routing, no ICMP
for our traffic. We hand it finished Ethernet frames and it puts them on the
wire; it hands us raw frames and we decode them.

This is the same idea HFT network stacks use to get packets in and out without
the kernel in the path. A production stack (DPDK, AF_XDP) goes further and maps
the NIC rings straight into user space for zero-copy and to skip the per-packet
copy that `AF_PACKET` still does. `AF_PACKET` is the simplest version of the
idea and needs no special driver or hardware.

This is the L2 counterpart to my [`tcp_ip_stack`](../tcp_ip_stack) project,
which builds a stack on a virtual TUN device at L3. Here we run on a real
interface and craft the Ethernet frame ourselves.

## Layout

```
src/
  main.cpp          argument parsing, next-hop selection
  rawnet.{hpp,cpp}  RawSocket: AF_PACKET socket, interface info, gateway, ARP
  ping.{hpp,cpp}    build/send echo requests, match replies, print stats
  checksum.hpp      RFC 1071 internet checksum (header-only)
  protocol.hpp      Ethernet / ARP / IPv4 / ICMP header layouts
Makefile
```

## Build

```sh
make
```

Produces `./ping_kb`. `make clean` removes build artifacts. Needs Linux and a
C++20 compiler (g++ 10+ / clang++ 10+); nothing else.

Code style is enforced by `.clang-format` (Google-based, 4-space indent):

```sh
make format        # reformat sources in place
make format-check  # fail if anything is unformatted
```

## Run

A raw packet socket needs `CAP_NET_RAW`, so run it with `sudo`. Pass the
interface to send on and the IPv4 address to ping:

```sh
sudo ./ping_kb wlp15s0 192.168.1.1
sudo ./ping_kb eth0 192.168.1.50 4     # stop after 4 pings
```

Find your interface and a target with `ip addr` and `ip route` (the default
gateway is an easy target since it always answers ARP).

Sample output:

```
PING 192.168.1.1 56(84) bytes of data.
64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=2.114 ms
64 bytes from 192.168.1.1: icmp_seq=2 ttl=64 time=1.903 ms
^C
--- 192.168.1.1 ping statistics ---
2 packets transmitted, 2 received, 0% packet loss
rtt min/avg/max = 1.903/2.009/2.114 ms
```

`Ctrl+C` stops the loop and prints the summary.

## How it works

1. **Open the socket** — `socket(AF_PACKET, SOCK_RAW, ETH_P_ALL)`, bound to the
   chosen interface. The interface's index, MAC, IP, and netmask come from
   `ioctl`s (`SIOCGIFINDEX`, `SIOCGIFHWADDR`, ...).
2. **Pick the next hop** — if the target is on our subnet we send straight to
   it; otherwise we send to the default gateway, read from
   `/proc/net/route`.
3. **ARP** — broadcast an ARP request for the next hop and wait for the reply
   to learn its MAC.
4. **Echo request** — fill in Ethernet, IPv4, and ICMP headers plus a 56-byte
   payload, compute both checksums, and `sendto()` the frame.
5. **Echo reply** — read frames until one matches our source/destination IP,
   ICMP id, and sequence number, then report the round-trip time.

## Notes and limitations

- IPv4 only. IPv6 frames seen on the interface are ignored.
- The target must be reachable over one ARP hop: a host on the local subnet, or
  the default gateway. There is no multi-hop routing of our own.
- Replies are matched on the ICMP id (the process PID) and sequence number, so
  running two copies at once won't confuse each other.
- The kernel still owns our IP address. When a reply arrives the kernel also
  sees it, finds no matching ping socket, and drops it — harmless, and we read
  the same frame independently through the raw socket.
- Wired Ethernet is the most predictable. Wi-Fi usually works because Linux
  presents `wlanX` as an Ethernet device, but some adapters are picky about
  injected frames.
