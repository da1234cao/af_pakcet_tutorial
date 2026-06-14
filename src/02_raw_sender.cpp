// 02_raw_sender.cpp
// ---------------------------------------------------------------------------
// L2 injection: build a complete Ethernet/IP/UDP frame with libtins, then send
// it straight out the NIC via an AF_PACKET raw socket with sendto() (bypassing
// the host stack's IP routing / neighbor resolution).
//
// Highlights:
//   - libtins frees you from hand-writing each header and checksum
//     (serialize() computes IP/UDP checksums automatically).
//   - sendto() + sockaddr_ll picks which interface to send from; because this
//   is
//     SOCK_RAW, the buffer we provide must be a complete frame starting at the
//     Ethernet header.
//
// Usage:  sudo ./02_raw_sender <iface> [count]
//   e.g.  sudo ./02_raw_sender ens33 5
// ---------------------------------------------------------------------------
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <tins/tins.h>

#include <cstdio>
#include <cstring>
#include <exception>

int main(int argc, char **argv) {
  setvbuf(stdout, nullptr, _IOLBF,
          0); // line-buffer: output shows up promptly when redirected
  if (argc < 2) {
    std::fprintf(stderr, "usage: %s <iface> [count]\n", argv[0]);
    return 1;
  }
  const char *ifname = argv[1];
  int count = (argc >= 3) ? std::atoi(argv[2]) : 1;

  int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
  if (fd < 0) {
    perror("socket(AF_PACKET) -- needs root/CAP_NET_RAW");
    return 1;
  }

  // libtins NetworkInterface wraps the interface lookup for us: it gives both
  // the kernel ifindex and the hardware MAC without any ioctl boilerplate.
  // The constructor throws if the interface name does not exist.
  unsigned int ifindex;
  Tins::HWAddress<6> src;
  try {
    Tins::NetworkInterface iface(ifname);
    ifindex = iface.id();     // replaces if_nametoindex()
    src = iface.hw_address(); // source MAC of the frame
  } catch (const std::exception &e) {
    std::fprintf(stderr, "interface %s: %s\n", ifname, e.what());
    close(fd);
    return 1;
  }

  // Build with libtins: Ethernet / IPv4 / UDP / payload.
  // EthernetII(dst, src) -- destination is broadcast so the test peer sees it.
  Tins::HWAddress<6> dst("ff:ff:ff:ff:ff:ff");
  Tins::EthernetII pkt = Tins::EthernetII(dst, src) /
                         Tins::IP("10.0.0.255", "10.0.0.1") / // IP(dst, src)
                         Tins::UDP(9999, 12345) / // UDP(dport, sport)
                         Tins::RawPDU("hello from af_packet sender");

  // serialize() produces the full frame bytes (and fills IP/UDP checksums
  // and length fields).
  Tins::PDU::serialization_type bytes = pkt.serialize();

  // sendto destination address: which interface to send out of.
  sockaddr_ll dest{};
  dest.sll_family = AF_PACKET;
  dest.sll_ifindex = static_cast<int>(ifindex);
  dest.sll_halen = 6;
  std::memcpy(dest.sll_addr, dst.begin(), 6);

  for (int i = 0; i < count; ++i) {
    ssize_t n = sendto(fd, bytes.data(), bytes.size(), 0,
                       reinterpret_cast<sockaddr *>(&dest), sizeof(dest));
    if (n < 0) {
      perror("sendto");
      break;
    }
    std::printf("sent frame %d, %zd bytes\n", i + 1, n);
  }

  close(fd);
  return 0;
}
