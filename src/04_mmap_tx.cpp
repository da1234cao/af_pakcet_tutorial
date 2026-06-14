// 04_mmap_tx.cpp
// ---------------------------------------------------------------------------
// High-speed TX: PACKET_MMAP + TPACKET_V2 TX_RING + PACKET_QDISC_BYPASS.
//
// Idea: pre-fill frames into the mmap'd TX ring, mark each slot
// TP_STATUS_SEND_REQUEST, then a single send() lets the kernel transmit the
// whole batch. Compared to per-packet sendto this removes the per-packet
// syscall, which suits a traffic / load generator.
//
//   - The TX ring uses TPACKET_V2 (V3 TX support is incomplete; the convention
//     is RX with V3, TX with V2).
//   - PACKET_QDISC_BYPASS skips the kernel qdisc and goes straight to the driver.
//   - Note: still not zero-copy -- the kernel copies the ring slot data into a
//     newly allocated skb before sending.
//
// Usage:  sudo ./04_mmap_tx <iface> [total_packets]
//   e.g.  sudo ./04_mmap_tx ens33 1000000
// ---------------------------------------------------------------------------
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

#include <tins/tins.h>

#include <chrono>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <csignal>
#include <cerrno>
#include <exception>

static constexpr unsigned BLOCK_SIZE = 1 << 13;  // 8 KiB
static constexpr unsigned FRAME_SIZE = 1 << 11;  // 2 KiB / frame
static constexpr unsigned BLOCK_NUM  = 64;
static constexpr unsigned FRAME_NUM  = (BLOCK_SIZE * BLOCK_NUM) / FRAME_SIZE;

static volatile sig_atomic_t g_running = 1;
static void on_sigint(int) { g_running = 0; }

int main(int argc, char **argv) {
    setvbuf(stdout, nullptr, _IOLBF, 0);  // line-buffer: output shows up promptly when redirected
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <iface> [total_packets]\n", argv[0]);
        return 1;
    }
    const char *ifname = argv[1];
    unsigned long target = (argc >= 3) ? std::strtoul(argv[2], nullptr, 10) : 100000;

    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) { perror("socket"); return 1; }

    int ver = TPACKET_V2;
    if (setsockopt(fd, SOL_PACKET, PACKET_VERSION, &ver, sizeof(ver)) < 0) {
        perror("setsockopt(PACKET_VERSION)"); close(fd); return 1;
    }

    int one = 1;
    if (setsockopt(fd, SOL_PACKET, PACKET_QDISC_BYPASS, &one, sizeof(one)) < 0) {
        perror("setsockopt(PACKET_QDISC_BYPASS) -- not supported on old kernels, ignoring");
    }

    tpacket_req req{};
    req.tp_block_size = BLOCK_SIZE;
    req.tp_block_nr   = BLOCK_NUM;
    req.tp_frame_size = FRAME_SIZE;
    req.tp_frame_nr   = FRAME_NUM;
    if (setsockopt(fd, SOL_PACKET, PACKET_TX_RING, &req, sizeof(req)) < 0) {
        perror("setsockopt(PACKET_TX_RING)"); close(fd); return 1;
    }

    size_t ring_size = static_cast<size_t>(BLOCK_SIZE) * BLOCK_NUM;
    uint8_t *ring = static_cast<uint8_t *>(
        mmap(nullptr, ring_size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_LOCKED, fd, 0));
    if (ring == MAP_FAILED) { perror("mmap"); close(fd); return 1; }

    // libtins NetworkInterface gives both the kernel ifindex and the hardware
    // MAC without any ioctl boilerplate; the constructor throws on a bad name.
    unsigned int ifindex;
    Tins::HWAddress<6> src_mac;
    try {
        Tins::NetworkInterface iface(ifname);
        ifindex = iface.id();
        src_mac = iface.hw_address();
    } catch (const std::exception &e) {
        std::fprintf(stderr, "interface %s: %s\n", ifname, e.what());
        munmap(ring, ring_size); close(fd); return 1;
    }
    sockaddr_ll addr{};
    addr.sll_family = AF_PACKET;
    addr.sll_protocol = htons(ETH_P_ALL);
    addr.sll_ifindex = static_cast<int>(ifindex);
    if (bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0) {
        perror("bind"); munmap(ring, ring_size); close(fd); return 1;
    }

    // Pre-build the frame to send with libtins (one byte blob reused across slots).
    Tins::EthernetII tmpl = Tins::EthernetII(Tins::HWAddress<6>("ff:ff:ff:ff:ff:ff"), src_mac) /
                            Tins::IP("10.0.0.255", "10.0.0.1") /
                            Tins::UDP(9999, 12345) /
                            Tins::RawPDU("af_packet TX_RING load test");
    Tins::PDU::serialization_type frame = tmpl.serialize();

    // Each TX frame slot layout: [tpacket2_hdr][alignment pad][ethernet frame...]
    const size_t data_off = TPACKET_ALIGN(TPACKET2_HDRLEN);
    if (data_off + frame.size() > FRAME_SIZE) {
        std::fprintf(stderr, "frame too large for the frame slot\n");
        munmap(ring, ring_size); close(fd); return 1;
    }

    std::signal(SIGINT, on_sigint);
    std::printf("TPACKET_V2 sending on %s, target %lu packets, Ctrl-C to stop early\n",
                ifname, target);

    auto t0 = std::chrono::steady_clock::now();
    unsigned long sent = 0;
    unsigned frame_idx = 0;
    while (g_running && sent < target) {
        tpacket2_hdr *th = reinterpret_cast<tpacket2_hdr *>(
            ring + static_cast<size_t>(frame_idx) * FRAME_SIZE);

        // Slot still owned by the kernel (previous batch not drained) -> flush then retry.
        if (th->tp_status != TP_STATUS_AVAILABLE) {
            if (send(fd, nullptr, 0, 0) < 0) {
                if (errno == EINTR) continue; // let while(g_running) decide
                perror("send(flush)"); break;
            }
            continue;
        }

        // Copy the frame data into the slot, mark it as "send requested".
        std::memcpy(reinterpret_cast<uint8_t *>(th) + data_off, frame.data(), frame.size());
        th->tp_len = static_cast<uint32_t>(frame.size());
        th->tp_status = TP_STATUS_SEND_REQUEST;

        ++sent;
        frame_idx = (frame_idx + 1) % FRAME_NUM;

        // After filling a full lap, trigger one batched transmit.
        if (frame_idx == 0) {
            if (send(fd, nullptr, 0, 0) < 0) {
                if (errno == EINTR) continue; // let while(g_running) decide
                perror("send"); break;
            }
        }
    }
    // Flush any remaining unsent frames.
    send(fd, nullptr, 0, 0);

    auto t1 = std::chrono::steady_clock::now();
    double secs = std::chrono::duration<double>(t1 - t0).count();
    std::printf("\nsent %lu packets in %.3f s, ~%.0f pps\n",
                sent, secs, secs > 0 ? sent / secs : 0.0);

    munmap(ring, ring_size);
    close(fd);
    return 0;
}
