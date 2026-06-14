# Linux AF_PACKET 教程（C++）—— 从原始套接字到二层转发器

用 C++ 循序渐进地掌握 Linux `AF_PACKET`：从最朴素的原始套接字逐包收发，到 `PACKET_MMAP` 内存映射环、`PACKET_FANOUT` 多核扩展，最后落到一个有实际意义的**二层转发器/软件网桥**。配套有可在单机复现的 veth + netns 测试拓扑。

> 报文解析与造包默认用 [libtins](https://libtins.github.io/) 库（示例 01 除外，它手写解析作教学对照）。每个示例都是**完全自包含的单文件**，可单独阅读、单独编译。

---

## 0. 先厘清一个关键误解：AF_PACKET 是「快速通道」，不是「内核旁路 / 零拷贝」

很多资料把 `AF_PACKET + PACKET_MMAP` 称作「内核旁路」「零拷贝」，这并不准确：报文仍然进入内核网络栈入口，由内核把数据 `memcpy` 进环（`skb → ring`），这一次拷贝在任何模式下都存在。`PACKET_MMAP` 真正省掉的是「每包一次系统调用」和「用户态那次额外拷贝」——环被 mmap 到用户态，内核填好后用户就地读/写，配合 `poll` 批量处理。

| 方式 | RX 载荷拷贝 | TX 载荷拷贝 | 每包系统调用 |
|---|---|---|---|
| 普通 `SOCK_RAW`（示例 01/02） | 1（skb→user） | 1（user→skb） | 有 |
| `PACKET_MMAP`（示例 03/04） | 1（skb→ring） | 1（ring→skb） | **无** |
| **AF_XDP** zero-copy | **0**（网卡 DMA 直入 UMEM） | **0** | 无 |
| **DPDK** | **0**（用户态轮询驱动直接 DMA） | **0** | 无 |

**真正的零拷贝 / 内核旁路**（网卡 DMA 直接落到用户可见内存、绕过 `skb`）只有 **AF_XDP 的 zero-copy 模式**和 **DPDK** 能做到。AF_PACKET 的定位是「高效的快速通道」，适合抓包、注入、软件网桥/转发等大多数场景，且无需特殊网卡/驱动支持，部署成本最低。

---

## 1. TPACKET 环的三个版本（V1 / V2 / V3）

`PACKET_MMAP` 的环形缓冲有三代 ABI，区别在内存布局与元数据：

| | 环的单位 | 包的摆放 | 一个包占用 | 关键卖点 | 典型用途 |
|---|---|---|---|---|---|
| **V1** | 定长 frame 槽数组 | 每槽一个包，超长截断 | 1 个定长 frame | 最早的 mmap 环 | 基本淘汰 |
| **V2** | 定长 frame 槽数组 | 每槽一个包，超长截断 | 1 个定长 frame | 纳秒时间戳 / VLAN / 32-64 位兼容 / **支持 TX** | **发送（TX_RING）** |
| **V3** | block（块）+ 变长帧 | 块内变长紧凑排列，`tp_next_offset` 串联 | 1 个变长帧 | 内存高效、按块批量交付、高 pps | **接收（RX_RING）** |

两个常见误区先说清：

- **「一个包会被拆到多个 frame 串联」——不存在。** 任何版本里一个包都只占一个 frame；V1/V2 里若包超过 `tp_frame_size` 会被**截断**，不会溢出到下一个 frame。
- **V3 的 frame「不是定长」。** `tpacket_req3` 里仍要传 `tp_frame_size`/`tp_frame_nr` 并通过内核校验（用于内存核算），但运行时 V3 是把包**变长紧凑**码进 block、用 `tp_next_offset` 串起**相邻的不同包**（不是同一个包的分片）。这正是 V3 内存利用率高、小包不浪费、高 pps 表现好的原因。

业界惯例（本教程也遵循）：**RX 用 V3、TX 用 V2**（V3 的 TX 支持不完善）。

V3 块内的遍历方式：

```
Block ┌───────────────────────────────────────────────┐
      │ tpacket_block_desc: block_status / num_pkts / … │
      ├───────────────────────────────────────────────┤
      │ pkt#0: tpacket3_hdr ─tp_next_offset─┐ + 帧数据   │
      │ ◄────────────────────────────────────┘          │
      │ pkt#1: tpacket3_hdr ─tp_next_offset─┐ + 帧数据   │
      │ ◄────────────────────────────────────┘          │
      │ pkt#2: tpacket3_hdr (tp_next_offset=0 → 块末尾)  │
      └───────────────────────────────────────────────┘
```

读包时：判 `block_status & TP_STATUS_USER` → 从 `offset_to_first_pkt` 取首包 → 按 `tp_next_offset` 遍历 `num_pkts` 个包 → 处理完把 `block_status` 写回 `TP_STATUS_KERNEL` 归还内核。

---

## 2. 环境与构建

- Linux（本教程在 Ubuntu 24.04 / 内核 6.8 上验证），需要 `root` 或 `CAP_NET_RAW`。
- 依赖：`libtins-dev`、`cmake`、`g++`、`ethtool`（测试脚本用）。

```bash
sudo apt install -y libtins-dev cmake g++ ethtool

cmake -B build
cmake --build build
# 可执行文件在 build/ 下：01_raw_sniffer … 06_l2_forward
```

---

## 3. 单机测试拓扑（veth + netns）

二层转发器需要两块网卡。脚本用 veth + 网络命名空间在单机搭出可复现的双口拓扑：

```
  ns1 (10.0.0.1/24) ──veth── fwd-a ┐
                                    ├─ 转发器在 fwd-a <-> fwd-b 间桥接
  ns2 (10.0.0.2/24) ──veth── fwd-b ┘
```

`fwd-a`/`fwd-b` 位于 root 命名空间、不配 IP、开混杂。`ns1` 与 `ns2` 逻辑同处一个二层网段，但物理上只能通过转发器互通——所以 `ping` 通不通就直接验证了转发器是否在工作。

```bash
sudo ./scripts/setup_test_env.sh     # 建拓扑
# ... 运行示例 ...
sudo ./scripts/teardown_test_env.sh  # 清理
```

---

## 4. 六个示例（循序渐进）

| 文件 | 机制 | 一句话 |
|---|---|---|
| `01_raw_sniffer.cpp` | `SOCK_RAW` + `recvfrom` | 最基础抓包，**手写**解析 Eth/IP/TCP/UDP |
| `02_raw_sender.cpp` | `sendto` + `sockaddr_ll` | libtins 造帧，二层注入 |
| `03_mmap_rx_v3.cpp` | `TPACKET_V3` RX 环 + BPF | 内存映射环高效抓包，内核侧过滤 |
| `04_mmap_tx.cpp` | `TPACKET_V2` TX 环 + QDISC_BYPASS | 高速发包/压测 |
| `05_fanout.cpp` | `PACKET_FANOUT` | 多线程按流分流，多核扩展 |
| `06_l2_forward.cpp` | RX 环 + 混杂 + `sendto` | ★ 综合实战：双向二层转发器 |

> 代码内的运行时输出为英文（便于移植）；下面贴的就是各程序实际打印的内容。

下面命令均以测试拓扑为前提（先 `setup_test_env.sh`）。为产生流量，可另开终端跑：

```bash
sudo ip netns exec ns1 ping 10.0.0.2                                # ICMP（需转发器在跑）
sudo ip netns exec ns1 bash -c 'echo hi > /dev/udp/10.0.0.2/9999'   # UDP
```

### 01 — 原始套接字抓包（手写解析）

```bash
sudo ./build/01_raw_sniffer fwd-a
```
```
capturing on fwd-a (per-packet recvfrom), Ctrl-C to stop
[ICMP] 10.0.0.1 -> 10.0.0.2  len=98
[UDP] 10.0.0.1:55258 -> 10.0.0.2:9999  len=45
```

要点：`socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL))` + `bind` 到网卡；每个包一次 `recvfrom`（一次系统调用 + 一次拷贝）。解析全部手写，让你看清字节布局与字节序（`ntohs`、变长 IP 头 `ihl`）。

### 02 — 二层注入（libtins 造帧）

```bash
sudo ./build/02_raw_sender fwd-a 3
```
```
sent frame 1, 69 bytes
sent frame 2, 69 bytes
sent frame 3, 69 bytes
```

用 libtins 链式构造 `EthernetII / IP / UDP / 负载` 并 `serialize()`（自动算校验和），再 `sendto` 发出。在 `fwd-a` 上用 `tcpdump -e -i fwd-a udp port 9999` 可看到广播 UDP 帧。

### 03 — TPACKET_V3 内存映射环抓包 + BPF 过滤

```bash
sudo ./build/03_mmap_rx_v3 fwd-a
```
```
TPACKET_V3 capturing on fwd-a (8 blocks x 4194304 bytes), Ctrl-C to stop
[UDP] 10.0.0.1:51311 -> 10.0.0.2:9999  len=45
```

要点：`PACKET_VERSION=TPACKET_V3` → `SO_ATTACH_FILTER`（只留 IPv4 TCP/UDP，**ICMP 被内核丢弃**，所以 ping 不会出现在输出里）→ `PACKET_RX_RING` → `mmap` → `poll` 后按块遍历。相比 01 省掉的是「每包系统调用 + 用户态二次拷贝」，**而非** `skb→ring` 那次拷贝。

> BPF 字节码由 `tcpdump -dd "ip and (tcp or udp)"` 生成，直接内嵌在源码里。

### 04 — TPACKET_V2 TX 环高速发包

```bash
sudo ./build/04_mmap_tx fwd-a 1000000
```
```
TPACKET_V2 sending on fwd-a, target 1000000 packets, Ctrl-C to stop early
sent 1000000 packets in 2.910 s, ~343577 pps
```

要点：`PACKET_VERSION=TPACKET_V2` + `PACKET_QDISC_BYPASS` + `PACKET_TX_RING`；把帧填进环 slot、标 `TP_STATUS_SEND_REQUEST`，一次 `send()` 批量下发。适合做流量发生器/压测。

### 05 — PACKET_FANOUT 多核分流

```bash
sudo ./build/05_fanout fwd-a 4
```
```
PACKET_FANOUT(HASH) on fwd-a with 4 threads, Ctrl-C to stop

per-thread packet counts:
  thread 0: 1234
  thread 1: 1180
  thread 2: 1207
  thread 3: 1195
total: 4816
```

要点：N 个套接字加入同一 fanout 组（`PACKET_FANOUT_HASH`），内核按流的哈希把每个包只投给组内一个套接字——同流保序、不同流分散到多核。流数很少时分布会不均，属正常。

### 06 — 二层转发器（综合实战 ★）

```bash
# 终端 A：启动转发器
sudo ./build/06_l2_forward fwd-a fwd-b

# 终端 B：经转发器 ping（停掉转发器后应 ping 不通）
sudo ip netns exec ns1 ping -c3 10.0.0.2
```
转发器侧输出：
```
L2 forwarding: fwd-a <-> fwd-b, Ctrl-C to stop
[stat] A->B 2 pps (total 3) | B->A 2 pps (total 2)
...
total A->B 4 pkts / 336 bytes, B->A 4 pkts / 336 bytes
```

要点：两块网卡各开一个 `TPACKET_V3` RX 环 + 混杂模式（`PACKET_MR_PROMISC`，否则收不到非本机 MAC 的帧）；`poll` 两个 fd，把一侧收到的帧 `sendto` 到另一侧。这就是 AF_PACKET 式「用户态数据面」的典型形态。要再降开销，可把发送侧也换成 TX 环（见示例 04）。

---

## 5. 一键验证（end-to-end）

```bash
sudo apt install -y libtins-dev cmake g++ ethtool
cmake -B build && cmake --build build
sudo ./scripts/setup_test_env.sh

# 转发器：另开终端跑，再 ping
sudo ./build/06_l2_forward fwd-a fwd-b
sudo ip netns exec ns1 ping -c3 10.0.0.2          # 应通；停掉转发器后不通

# 抓包：制造 UDP 流量后观察
sudo ./build/03_mmap_rx_v3 fwd-a

sudo ./scripts/teardown_test_env.sh
```

---

## 6. 进一步：什么时候该上 AF_XDP / DPDK？

- **AF_PACKET**：通用、零特殊依赖，抓包/注入/软件网桥够用；瓶颈在 `skb→ring` 拷贝与内核栈开销，单核大致到几十万~百万 pps 量级。
- **AF_XDP**：内核原生、真正零拷贝（UMEM），介于 AF_PACKET 与 DPDK 之间，需要网卡/驱动支持 XDP；适合要更高 pps 又想留在内核生态的场景。
- **DPDK**：用户态轮询驱动、独占网卡、最高性能，但部署最重（大页、绑核、网卡接管）。

需要的吞吐越高、越能接受部署复杂度，就越往 AF_XDP / DPDK 走。
