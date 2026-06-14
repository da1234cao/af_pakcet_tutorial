// 01_raw_sniffer.cpp
// ---------------------------------------------------------------------------
// The most basic AF_PACKET sniffer: raw socket + per-packet recvfrom + a
// hand-written parser.
//
// Purpose (teaching baseline):
//   - See how an AF_PACKET socket is created and bound to an interface.
//   - Parse Ethernet / IPv4 / TCP / UDP headers by hand to understand the byte
//     layout and network byte order (big-endian).
//   - Feel the cost of "one recvfrom syscall + one kernel->user copy per
//   packet",
//     which motivates PACKET_MMAP later (see example 03).
//
// Later examples stop parsing by hand and use the libtins library instead.
// Here everything is hand-written so you can see what the library does
// underneath.
//
// Usage:  sudo ./01_raw_sniffer <iface>
//   e.g.  sudo ./01_raw_sniffer ens33
// ---------------------------------------------------------------------------
#include <arpa/inet.h>       // ntohs / inet_ntop
#include <linux/if_ether.h>  // struct ethhdr, ETH_P_ALL
#include <linux/if_packet.h> // struct sockaddr_ll
#include <net/if.h>          // if_nametoindex
#include <netinet/in.h>      // IPPROTO_*
#include <netinet/ip.h>      // struct iphdr
#include <netinet/tcp.h>     // struct tcphdr
#include <netinet/udp.h>     // struct udphdr
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstring>

static volatile sig_atomic_t g_running = 1;
static void on_sigint(int) { g_running = 0; }

// Format a 6-byte MAC as aa:bb:cc:dd:ee:ff
static void mac_to_str(const uint8_t *mac, char *out) {
  std::sprintf(out, "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2],
               mac[3], mac[4], mac[5]);
}

// Parse and print one full Ethernet frame (frame points at the link header,
// len is the frame length).
static void dissect(const uint8_t *frame, size_t len) {
  if (len < sizeof(ethhdr))
    return;

  const ethhdr *eth = reinterpret_cast<const ethhdr *>(frame);
  char src[18], dst[18];
  mac_to_str(eth->h_source, src);
  mac_to_str(eth->h_dest, dst);
  uint16_t ethertype = ntohs(eth->h_proto); // big-endian -> host order

  // Only dig into IPv4; for other types (ARP / IPv6 / VLAN ...) just report
  // the EtherType.
  if (ethertype != ETH_P_IP) {
    std::printf("[L2] %s -> %s  ethertype=0x%04x  len=%zu\n", src, dst,
                ethertype, len);
    return;
  }

  const uint8_t *l3 = frame + sizeof(ethhdr);
  if (len < sizeof(ethhdr) + sizeof(iphdr))
    return;
  const iphdr *ip = reinterpret_cast<const iphdr *>(l3);

  // The IP header is variable length: ihl counts 4-byte words, min 5 (=20
  // bytes).
  size_t ip_hdr_len = static_cast<size_t>(ip->ihl) * 4;
  if (ip_hdr_len < sizeof(iphdr))
    return;

  char sip[INET_ADDRSTRLEN], dip[INET_ADDRSTRLEN];
  inet_ntop(AF_INET, &ip->saddr, sip, sizeof(sip));
  inet_ntop(AF_INET, &ip->daddr, dip, sizeof(dip));

  const uint8_t *l4 = l3 + ip_hdr_len;
  switch (ip->protocol) {
  case IPPROTO_TCP: {
    const tcphdr *tcp = reinterpret_cast<const tcphdr *>(l4);
    std::printf("[TCP] %s:%u -> %s:%u  len=%zu\n", sip, ntohs(tcp->source), dip,
                ntohs(tcp->dest), len);
    break;
  }
  case IPPROTO_UDP: {
    const udphdr *udp = reinterpret_cast<const udphdr *>(l4);
    std::printf("[UDP] %s:%u -> %s:%u  len=%zu\n", sip, ntohs(udp->source), dip,
                ntohs(udp->dest), len);
    break;
  }
  case IPPROTO_ICMP:
    std::printf("[ICMP] %s -> %s  len=%zu\n", sip, dip, len);
    break;
  default:
    std::printf("[IP] %s -> %s  proto=%u  len=%zu\n", sip, dip, ip->protocol,
                len);
    break;
  }
}

int main(int argc, char **argv) {
  setvbuf(stdout, nullptr, _IOLBF,
          0); // line-buffer: output shows up promptly when redirected
  if (argc != 2) {
    std::fprintf(stderr, "usage: %s <iface>\n", argv[0]);
    return 1;
  }
  const char *ifname = argv[1];

  // 1) Create an AF_PACKET raw socket.
  //    - AF_PACKET: send/receive link-layer frames directly.
  //    - SOCK_RAW: get the full Ethernet frame (incl. link header);
  //      SOCK_DGRAM would strip the link header.
  //    - htons(ETH_P_ALL): capture all protocols (the value is in network
  //    order).
  int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
  if (fd < 0) {
    perror("socket(AF_PACKET) -- needs root/CAP_NET_RAW");
    return 1;
  }

  // 2) Bind the socket to a specific interface (otherwise we get every iface).
  unsigned int ifindex = if_nametoindex(ifname);
  if (ifindex == 0) {
    std::fprintf(stderr, "interface %s not found\n", ifname);
    close(fd);
    return 1;
  }
  sockaddr_ll addr{};
  addr.sll_family = AF_PACKET;
  addr.sll_protocol = htons(ETH_P_ALL);
  addr.sll_ifindex = static_cast<int>(ifindex);
  if (bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0) {
    perror("bind");
    close(fd);
    return 1;
  }

  // -----------------------------------------------------------------------
  // 经典坑：这里用 std::signal 注册信号，在无流量时 Ctrl-C 退不出去。
  //
  // 描述：
  //   退出依赖「信号里置 g_running=0 + 主循环 while(g_running) 轮询」。但
  //   recvfrom 是一个「慢系统调用」(可能永久阻塞等数据)，g_running 只在它
  //   每次返回后才被检查一次。无流量时程序就卡在下面的 recvfrom 里。
  //
  //   按下 Ctrl-C 时：信号处理函数一定会执行，g_running 确实被置 0。但
  //   std::signal / signal() 在 glibc(Linux) 上默认采用 BSD 语义，即隐式带
  //   SA_RESTART —— 被信号打断的慢调用会被内核「透明地自动重启」，从用户
  //   代码看 recvfrom 这一行根本没返回，于是控制流回不到 while，也就没人去
  //   读那个已经是 0 的 g_running。
  //
  //   (注意：SA_RESTART 影响的不是「信号响不响应」，而是「处理函数返回后，
  //    被打断的 syscall 是重启还是返回 EINTR」。两件事相互独立。)
  //
  // 结论：
  //   无流量时 Ctrl-C 退不出去；下面 recvfrom 处的 `errno == EINTR` 分支成了
  //   死代码，因为带 SA_RESTART 的 recvfrom(未设超时)被打断后会被自动重启，
  //   永远不会返回 EINTR。
  //
  // 修复方向(本示例故意保留 bug，不修)：
  //   1) 改用 sigaction 且 sa_flags=0(去掉 SA_RESTART)，让 recvfrom 返回
  //   EINTR； 2) setsockopt(SO_RCVTIMEO) 设接收超时，周期性醒来检查 g_running；
  //   3) poll/epoll + signalfd 事件驱动。
  // -----------------------------------------------------------------------
  std::signal(SIGINT, on_sigint);
  std::printf("capturing on %s (per-packet recvfrom), Ctrl-C to stop\n",
              ifname);

  // 3) Receive loop: each recvfrom is one syscall + one kernel->user copy.
  uint8_t buf[65536];
  unsigned long count = 0;
  while (g_running) {
    ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, nullptr, nullptr);
    if (n < 0) {
      // 死代码：见上面信号注册处的说明。std::signal 默认带 SA_RESTART，
      // 未设超时的 recvfrom 被信号打断后会被内核自动重启，不会返回 EINTR，
      // 所以这个分支在当前写法下永远不会命中。
      if (errno == EINTR)
        break; // interrupted by Ctrl-C
      perror("recvfrom");
      break;
    }
    ++count;
    dissect(buf, static_cast<size_t>(n));
  }

  std::printf("\ncaptured %lu packets\n", count);
  close(fd);
  return 0;
}
