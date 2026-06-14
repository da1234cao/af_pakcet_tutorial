// 06_l2_forward.cpp  -- the capstone example of this tutorial
// ---------------------------------------------------------------------------
// L2 forwarder / software bridge: forward Ethernet frames both ways between two
// interfaces A and B.
//   - Frames received on A are sent verbatim to B, and vice versa.
//   - Uses TPACKET_V3 RX rings to receive efficiently; promiscuous mode ensures
//     we receive frames whose destination MAC is not ours.
//   - Transmit uses sendto() (clear and simple); to cut overhead further, switch
//     to a TX ring (see example 04).
//
// This is the canonical shape of an AF_PACKET "fast-path data plane": grab full
// L2 frames in user space, forward / rewrite / filter, with no need to hand the
// packet to the host stack for routing. Note it is still not zero-copy (one
// skb<->ring copy each way); true zero-copy needs AF_XDP / DPDK.
//
// Test with the veth+netns topology from scripts/setup_test_env.sh:
//   sudo ./06_l2_forward fwd-a fwd-b
//   sudo ip netns exec ns1 ping -c3 10.0.0.2      # only works via the forwarder
//
// Usage:  sudo ./06_l2_forward <ifaceA> <ifaceB>
// ---------------------------------------------------------------------------
#include <arpa/inet.h>
#include <net/if.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <csignal>
#include <cerrno>
#include <thread>

static constexpr unsigned BLOCK_SIZE = 1 << 22;  // 4 MiB / block
static constexpr unsigned BLOCK_NUM  = 8;
static constexpr unsigned FRAME_SIZE = 1 << 11;
static constexpr unsigned BLOCK_TMO  = 50;

static std::atomic<bool> g_running{true};
static void on_sigint(int) { g_running.store(false); }

// One RX/TX port: an AF_PACKET socket plus its TPACKET_V3 RX ring.
struct Port {
    int fd = -1;
    uint8_t *ring = nullptr;
    size_t ring_size = 0;
    unsigned int ifindex = 0;
    unsigned block_idx = 0;
    const char *name = nullptr;
};

// Open a port: create socket, enable promisc, set up RX ring, mmap, bind.
static bool open_port(Port &p, const char *ifname) {
    p.name = ifname;
    p.fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (p.fd < 0) { perror("socket"); return false; }

    p.ifindex = if_nametoindex(ifname);
    if (p.ifindex == 0) { std::fprintf(stderr, "interface %s not found\n", ifname); return false; }

    int ver = TPACKET_V3;
    if (setsockopt(p.fd, SOL_PACKET, PACKET_VERSION, &ver, sizeof(ver)) < 0) {
        perror("setsockopt(PACKET_VERSION)"); return false;
    }

    // Promiscuous mode: a forwarder must accept all frames (including those whose
    // destination MAC is not this host).
    packet_mreq mr{};
    mr.mr_ifindex = static_cast<int>(p.ifindex);
    mr.mr_type = PACKET_MR_PROMISC;
    if (setsockopt(p.fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof(mr)) < 0) {
        perror("setsockopt(PACKET_MR_PROMISC)"); return false;
    }

    tpacket_req3 req{};
    req.tp_block_size = BLOCK_SIZE;
    req.tp_block_nr   = BLOCK_NUM;
    req.tp_frame_size = FRAME_SIZE;
    req.tp_frame_nr   = (BLOCK_SIZE * BLOCK_NUM) / FRAME_SIZE;
    req.tp_retire_blk_tov = BLOCK_TMO;
    if (setsockopt(p.fd, SOL_PACKET, PACKET_RX_RING, &req, sizeof(req)) < 0) {
        perror("setsockopt(PACKET_RX_RING)"); return false;
    }

    p.ring_size = static_cast<size_t>(BLOCK_SIZE) * BLOCK_NUM;
    p.ring = static_cast<uint8_t *>(
        mmap(nullptr, p.ring_size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_LOCKED, p.fd, 0));
    if (p.ring == MAP_FAILED) { perror("mmap"); p.ring = nullptr; return false; }

    sockaddr_ll addr{};
    addr.sll_family = AF_PACKET;
    addr.sll_protocol = htons(ETH_P_ALL);
    addr.sll_ifindex = static_cast<int>(p.ifindex);
    if (bind(p.fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0) {
        perror("bind"); return false;
    }
    return true;
}

static void close_port(Port &p) {
    if (p.ring && p.ring != MAP_FAILED) munmap(p.ring, p.ring_size);
    if (p.fd >= 0) close(p.fd);
}

// Stats counters (one set per direction).
struct Stats { std::atomic<unsigned long> pkts{0}, bytes{0}; };

// Drain the ready block from the src port and sendto each frame out the dst NIC.
// Returns the number of packets handled; returns -1 if the current block is not
// ready yet (leave it to poll).
static long drain_block(Port &src, int dst_fd, unsigned int dst_ifindex, Stats &st) {
    tpacket_block_desc *bd = reinterpret_cast<tpacket_block_desc *>(
        src.ring + static_cast<size_t>(src.block_idx) * BLOCK_SIZE);
    if ((bd->hdr.bh1.block_status & TP_STATUS_USER) == 0) return -1;

    sockaddr_ll dst{};
    dst.sll_family = AF_PACKET;
    dst.sll_ifindex = static_cast<int>(dst_ifindex);
    dst.sll_halen = ETH_ALEN;

    uint32_t num = bd->hdr.bh1.num_pkts;
    tpacket3_hdr *th = reinterpret_cast<tpacket3_hdr *>(
        reinterpret_cast<uint8_t *>(bd) + bd->hdr.bh1.offset_to_first_pkt);
    for (uint32_t i = 0; i < num; ++i) {
        const uint8_t *frame = reinterpret_cast<uint8_t *>(th) + th->tp_mac;
        uint32_t flen = th->tp_snaplen;
        // Destination MAC taken from the frame header (first 6 bytes); forward to dst NIC.
        std::memcpy(dst.sll_addr, frame, ETH_ALEN);
        ssize_t n = sendto(dst_fd, frame, flen, 0,
                           reinterpret_cast<sockaddr *>(&dst), sizeof(dst));
        if (n > 0) {
            st.pkts.fetch_add(1, std::memory_order_relaxed);
            st.bytes.fetch_add(static_cast<unsigned long>(n), std::memory_order_relaxed);
        }
        th = reinterpret_cast<tpacket3_hdr *>(
            reinterpret_cast<uint8_t *>(th) + th->tp_next_offset);
    }

    bd->hdr.bh1.block_status = TP_STATUS_KERNEL;   // return to kernel
    src.block_idx = (src.block_idx + 1) % BLOCK_NUM;
    return static_cast<long>(num);
}

int main(int argc, char **argv) {
    setvbuf(stdout, nullptr, _IOLBF, 0);  // line-buffer: output shows up promptly when redirected
    if (argc != 3) {
        std::fprintf(stderr, "usage: %s <ifaceA> <ifaceB>\n", argv[0]);
        return 1;
    }

    Port a{}, b{};
    if (!open_port(a, argv[1]) || !open_port(b, argv[2])) {
        close_port(a); close_port(b);
        return 1;
    }

    std::signal(SIGINT, on_sigint);
    std::printf("L2 forwarding: %s <-> %s, Ctrl-C to stop\n", a.name, b.name);

    Stats a2b, b2a;  // directions A->B and B->A

    // Background thread that prints throughput (pps) every second.
    std::thread reporter([&] {
        unsigned long pa = 0, pb = 0;
        while (g_running.load()) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
            unsigned long ca = a2b.pkts.load(), cb = b2a.pkts.load();
            std::printf("[stat] A->B %lu pps (total %lu) | B->A %lu pps (total %lu)\n",
                        ca - pa, ca, cb - pb, cb);
            pa = ca; pb = cb;
        }
    });

    // Main loop: poll both ports; whichever is ready, drain its block to the peer.
    pollfd pfds[2];
    pfds[0].fd = a.fd; pfds[0].events = POLLIN;
    pfds[1].fd = b.fd; pfds[1].events = POLLIN;

    while (g_running.load()) {
        // Drain ready blocks first (non-blocking); poll only when both idle.
        bool worked = false;
        while (drain_block(a, b.fd, b.ifindex, a2b) >= 0) worked = true;
        while (drain_block(b, a.fd, a.ifindex, b2a) >= 0) worked = true;
        if (worked) continue;

        int r = poll(pfds, 2, 200);
        if (r < 0) {
            if (errno == EINTR) continue; // let while(g_running) decide
            perror("poll"); break;
        }
        // fd-level errors surface in revents, not errno; bail out instead of
        // spinning at 100% CPU re-polling a broken socket.
        for (const pollfd &pf : pfds) {
            if (pf.revents & (POLLERR | POLLHUP | POLLNVAL)) {
                std::fprintf(stderr, "poll: socket error on %s (revents=0x%x)\n",
                             (pf.fd == a.fd ? a.name : b.name), pf.revents);
                g_running.store(false);
            }
        }
    }

    g_running.store(false);
    reporter.join();
    std::printf("\ntotal A->B %lu pkts / %lu bytes, B->A %lu pkts / %lu bytes\n",
                a2b.pkts.load(), a2b.bytes.load(), b2a.pkts.load(), b2a.bytes.load());
    close_port(a); close_port(b);
    return 0;
}
