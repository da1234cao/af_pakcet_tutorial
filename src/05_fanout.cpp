// 05_fanout.cpp
// ---------------------------------------------------------------------------
// Multi-core scaling: PACKET_FANOUT spreads a single interface's RX load across
// multiple threads.
//
// Approach: start N threads, each opens its own AF_PACKET socket bound to the
// same interface, and joins the "same fanout group" (same group id) via
// PACKET_FANOUT. The kernel delivers each packet to exactly one socket in the
// group, using a chosen policy (here PACKET_FANOUT_HASH, hashing the flow tuple)
// -- so the same flow always lands on the same thread (ordering preserved) while
// different flows spread across cores.
//
// To keep the focus on fanout, RX here uses a simple poll() + blocking recvfrom
// (no mmap ring; the ring is shown in example 03, and the two can be combined).
// poll() with a timeout lets each thread block efficiently while still noticing
// Ctrl-C between packets. Each thread counts independently and prints the
// distribution on exit.
//
// Usage:  sudo ./05_fanout <iface> [num_threads]
//   e.g.  sudo ./05_fanout ens33 4
// ---------------------------------------------------------------------------
#include <arpa/inet.h>
#include <net/if.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <tins/tins.h>

#include <atomic>
#include <cstdio>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <csignal>
#include <thread>
#include <vector>

// Any fanout group id within this process; sockets in the same group share load.
static constexpr uint16_t FANOUT_GROUP_ID = 0x4321;

static std::atomic<bool> g_running{true};
static void on_sigint(int) { g_running.store(false); }

static void worker(int id, unsigned int ifindex,
                   std::atomic<unsigned long> *counter) {
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) { perror("socket"); return; }

    sockaddr_ll addr{};
    addr.sll_family = AF_PACKET;
    addr.sll_protocol = htons(ETH_P_ALL);
    addr.sll_ifindex = static_cast<int>(ifindex);
    if (bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0) {
        perror("bind"); close(fd); return;
    }

    // Key step: join the fanout group. Low 16 bits = group id, high 16 = policy.
    int fanout_arg = (FANOUT_GROUP_ID) | (PACKET_FANOUT_HASH << 16);
    if (setsockopt(fd, SOL_PACKET, PACKET_FANOUT, &fanout_arg, sizeof(fanout_arg)) < 0) {
        perror("setsockopt(PACKET_FANOUT)"); close(fd); return;
    }

    uint8_t buf[65536];
    unsigned long local = 0;
    pollfd pfd{};
    pfd.fd = fd;
    pfd.events = POLLIN;
    while (g_running.load()) {
        // Block until the socket is readable. No timeout is needed: poll() is
        // never auto-restarted after a signal (unlike SA_RESTART syscalls), so
        // SIGINT always wakes it with EINTR -- that's our exit signal.
        int pr = poll(&pfd, 1, -1);
        if (pr < 0) {
            if (errno == EINTR) continue; // signal (e.g. SIGINT) -- re-check g_running
            perror("poll"); break;
        }

        // poll() reported readable, so recvfrom returns the packet immediately.
        // Retry on transient, non-fatal errors: EAGAIN if poll gave a spurious
        // wakeup (a documented possibility), EINTR as cheap defensive handling.
        ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, nullptr, nullptr);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            perror("recvfrom"); break;
        }
        ++local;
        // Occasionally parse one to show each thread gets full, parseable packets.
        if ((local & 0x3ff) == 0) {
            try {
                Tins::EthernetII pkt(buf, static_cast<uint32_t>(n));
                if (const Tins::IP *ip = pkt.find_pdu<Tins::IP>())
                    std::printf("[t%d] sample %s -> %s\n", id,
                                ip->src_addr().to_string().c_str(),
                                ip->dst_addr().to_string().c_str());
            } catch (const std::exception &) {}
        }
    }
    counter->store(local);
    close(fd);
}

int main(int argc, char **argv) {
    setvbuf(stdout, nullptr, _IOLBF, 0);  // line-buffer: output shows up promptly when redirected
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <iface> [num_threads]\n", argv[0]);
        return 1;
    }
    const char *ifname = argv[1];
    int nthreads = (argc >= 3) ? std::atoi(argv[2]) : 4;
    if (nthreads < 1) nthreads = 1;

    unsigned int ifindex = if_nametoindex(ifname);
    if (ifindex == 0) { std::fprintf(stderr, "interface %s not found\n", ifname); return 1; }

    std::signal(SIGINT, on_sigint);
    std::printf("PACKET_FANOUT(HASH) on %s with %d threads, Ctrl-C to stop\n", ifname, nthreads);

    std::vector<std::atomic<unsigned long>> counters(nthreads);
    std::vector<std::thread> threads;
    for (int i = 0; i < nthreads; ++i) {
        counters[i].store(0);
        threads.emplace_back(worker, i, ifindex, &counters[i]);
    }
    for (auto &t : threads) t.join();

    unsigned long total = 0;
    std::printf("\nper-thread packet counts:\n");
    for (int i = 0; i < nthreads; ++i) {
        unsigned long c = counters[i].load();
        total += c;
        std::printf("  thread %d: %lu\n", i, c);
    }
    std::printf("total: %lu\n", total);
    return 0;
}
