// 03_mmap_rx_v3.cpp
// ---------------------------------------------------------------------------
// High-performance capture: PACKET_MMAP + TPACKET_V3 memory-mapped ring buffer.
//
// Improvements over example 01 (per-packet recvfrom):
//   - The ring is mmap'd into user space; the kernel fills packets into the
//   ring
//     and user code reads them "in place", avoiding one recvfrom syscall per
//     packet and the extra user-space copy.
//   - TPACKET_V3 delivers in batches per "block": the kernel hands a whole
//   block
//     to user space once it is full (or times out), further cutting wakeups.
//     Packets within a block are variable-length and chained via
//     tp_next_offset.
//
// Be clear: AF_PACKET still keeps the in-kernel "skb -> ring" copy -- it is NOT
// zero-copy. True zero-copy is AF_XDP zero-copy / DPDK. mmap removes the
// "per-packet syscall + user-space second copy", not that copy.
//
// Parsing uses libtins, not hand-written code.
//
// Usage:  sudo ./03_mmap_rx_v3 <iface>
// ---------------------------------------------------------------------------
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

#include <tins/tins.h>

#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstring>

// Ring parameters: block size must be a multiple of PAGE_SIZE; blocks * block
// size = total mapped memory.
static constexpr unsigned BLOCK_SIZE = 1 << 22; // 4 MiB / block
static constexpr unsigned BLOCK_NUM = 8;        // 8 blocks = 32 MiB
static constexpr unsigned FRAME_SIZE = 1 << 11; // 2 KiB (V3: accounting only)
static constexpr unsigned BLOCK_TMO = 100;      // block retire timeout (ms)

static volatile sig_atomic_t g_running = 1;
static void on_sigint(int) { g_running = 0; }

static void print_summary(const uint8_t *data, uint32_t len) {
  try {
    Tins::EthernetII pkt(data, len);
    const Tins::IP *ip = pkt.find_pdu<Tins::IP>();
    if (!ip)
      return;
    if (const Tins::TCP *tcp = pkt.find_pdu<Tins::TCP>()) {
      std::printf("[TCP] %s:%u -> %s:%u  len=%u\n",
                  ip->src_addr().to_string().c_str(), tcp->sport(),
                  ip->dst_addr().to_string().c_str(), tcp->dport(), len);
    } else if (const Tins::UDP *udp = pkt.find_pdu<Tins::UDP>()) {
      std::printf("[UDP] %s:%u -> %s:%u  len=%u\n",
                  ip->src_addr().to_string().c_str(), udp->sport(),
                  ip->dst_addr().to_string().c_str(), udp->dport(), len);
    }
  } catch (const std::exception &) {
    // truncated / malformed packet, skip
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

  int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
  if (fd < 0) {
    perror("socket");
    return 1;
  }

  // 1) Select the TPACKET_V3 ABI.
  int ver = TPACKET_V3;
  if (setsockopt(fd, SOL_PACKET, PACKET_VERSION, &ver, sizeof(ver)) < 0) {
    perror("setsockopt(PACKET_VERSION)");
    close(fd);
    return 1;
  }

  // 2) Request the RX_RING (block/frame layout via tpacket_req3).
  tpacket_req3 req{};
  req.tp_block_size = BLOCK_SIZE;
  req.tp_block_nr = BLOCK_NUM;
  req.tp_frame_size = FRAME_SIZE;
  req.tp_frame_nr = (BLOCK_SIZE * BLOCK_NUM) / FRAME_SIZE;
  req.tp_retire_blk_tov = BLOCK_TMO;
  req.tp_feature_req_word = TP_FT_REQ_FILL_RXHASH;
  if (setsockopt(fd, SOL_PACKET, PACKET_RX_RING, &req, sizeof(req)) < 0) {
    perror("setsockopt(PACKET_RX_RING)");
    close(fd);
    return 1;
  }

  // 3) mmap the whole ring (all blocks at once, shared kernel/user memory).
  size_t ring_size = static_cast<size_t>(req.tp_block_size) * req.tp_block_nr;
  uint8_t *ring =
      static_cast<uint8_t *>(mmap(nullptr, ring_size, PROT_READ | PROT_WRITE,
                                  MAP_SHARED | MAP_LOCKED, fd, 0));
  if (ring == MAP_FAILED) {
    perror("mmap");
    close(fd);
    return 1;
  }

  // 4) Bind to the interface.
  unsigned int ifindex = if_nametoindex(ifname);
  if (ifindex == 0) {
    std::fprintf(stderr, "interface %s not found\n", ifname);
    munmap(ring, ring_size);
    close(fd);
    return 1;
  }
  sockaddr_ll addr{};
  addr.sll_family = AF_PACKET;
  addr.sll_protocol = htons(ETH_P_ALL);
  addr.sll_ifindex = static_cast<int>(ifindex);
  if (bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0) {
    perror("bind");
    munmap(ring, ring_size);
    close(fd);
    return 1;
  }

  std::signal(SIGINT, on_sigint);
  std::printf(
      "TPACKET_V3 capturing on %s (%u blocks x %u bytes), Ctrl-C to stop\n",
      ifname, BLOCK_NUM, BLOCK_SIZE);

  // 5) Receive loop: poll until a block is ready -> walk all packets in the
  //    block -> hand the block back to the kernel.
  pollfd pfd{};
  pfd.fd = fd;
  pfd.events = POLLIN;

  unsigned block_idx = 0; // current block being polled (ring)
  unsigned long total = 0;
  while (g_running) {
    // The block descriptor header sits at the start of the block.
    tpacket_block_desc *bd = reinterpret_cast<tpacket_block_desc *>(
        ring + static_cast<size_t>(block_idx) * BLOCK_SIZE);

    // Block still owned by the kernel (not ready) -> poll and wait.
    if ((bd->hdr.bh1.block_status & TP_STATUS_USER) == 0) {
      int r = poll(&pfd, 1, -1);
      if (r < 0) {
        if (errno == EINTR)
          continue; // interrupted (e.g. Ctrl-C); let while(g_running) decide
        perror("poll");
        break;
      }
      // fd-level errors are reported via revents, not errno; without this a
      // broken socket makes poll return immediately forever (100% CPU spin).
      if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
        std::fprintf(stderr, "poll: socket error (revents=0x%x)\n",
                     pfd.revents);
        break;
      }
      continue;
    }

    // Block ready: walk every packet. First packet is at offset_to_first_pkt.
    uint32_t num = bd->hdr.bh1.num_pkts;
    tpacket3_hdr *th = reinterpret_cast<tpacket3_hdr *>(
        reinterpret_cast<uint8_t *>(bd) + bd->hdr.bh1.offset_to_first_pkt);
    for (uint32_t i = 0; i < num; ++i) {
      const uint8_t *frame = reinterpret_cast<uint8_t *>(th) + th->tp_mac;
      print_summary(frame, th->tp_snaplen);
      ++total;
      // tp_next_offset points to the next packet's tpacket3_hdr in this
      // block (relative to this header).
      th = reinterpret_cast<tpacket3_hdr *>(reinterpret_cast<uint8_t *>(th) +
                                            th->tp_next_offset);
    }

    // Done with the block: write block_status back to KERNEL to return it.
    bd->hdr.bh1.block_status = TP_STATUS_KERNEL;
    block_idx = (block_idx + 1) % BLOCK_NUM;
  }

  std::printf("\nprocessed %lu packets\n", total);
  munmap(ring, ring_size);
  close(fd);
  return 0;
}
