#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Build a single-host, reproducible two-port topology for testing
# 06_l2_forward (and the capture / send examples).
#
#   ns1 (10.0.0.1/24)  --veth--  fwd-a  ^
#                                        |-- forwarder bridges fwd-a <-> fwd-b
#   ns2 (10.0.0.2/24)  --veth--  fwd-b  v
#
# fwd-a / fwd-b live in the root namespace, have no IP, and run promiscuous.
# This way 10.0.0.1 and 10.0.0.2 are logically on the same L2 segment but
# physically disconnected -- they can only reach each other when the forwarder
# relays frames between fwd-a and fwd-b. So whether `ping` works directly tells
# you whether the forwarder is doing its job.
#
# Usage:   sudo ./setup_test_env.sh
# Cleanup: sudo ./teardown_test_env.sh
# ---------------------------------------------------------------------------
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "root required: sudo $0" >&2
  exit 1
fi

# Disable offloads that could interfere with observing forwarding (optional).
disable_offload() {
  ethtool -K "$1" gro off gso off tso off 2>/dev/null || true
}

echo "creating namespaces ns1 / ns2 ..."
ip netns add ns1
ip netns add ns2

echo "creating two veth pairs ..."
# ns1 side: veth-ns1  <->  root side: fwd-a
ip link add veth-ns1 type veth peer name fwd-a
# ns2 side: veth-ns2  <->  root side: fwd-b
ip link add veth-ns2 type veth peer name fwd-b

echo "moving one veth end into each namespace ..."
ip link set veth-ns1 netns ns1
ip link set veth-ns2 netns ns2

echo "configuring addresses inside the namespaces (same subnet 10.0.0.0/24) ..."
ip netns exec ns1 ip addr add 10.0.0.1/24 dev veth-ns1
ip netns exec ns1 ip link set veth-ns1 up
ip netns exec ns1 ip link set lo up

ip netns exec ns2 ip addr add 10.0.0.2/24 dev veth-ns2
ip netns exec ns2 ip link set veth-ns2 up
ip netns exec ns2 ip link set lo up

echo "bringing up root-side fwd-a / fwd-b, enabling promisc, disabling offloads ..."
ip link set fwd-a up
ip link set fwd-b up
ip link set fwd-a promisc on
ip link set fwd-b promisc on
disable_offload fwd-a
disable_offload fwd-b

cat <<'EOF'

topology ready:
  ns1: 10.0.0.1/24  (veth-ns1) <--> fwd-a (root)
  ns2: 10.0.0.2/24  (veth-ns2) <--> fwd-b (root)

next steps:
  1) start the forwarder: sudo ./build/06_l2_forward fwd-a fwd-b
  2) verify (other term):  sudo ip netns exec ns1 ping -c3 10.0.0.2     # should work
     stop the forwarder and ping again -> should fail, proving it relays.
  3) capture demo:         sudo ./build/03_mmap_rx_v3 fwd-a
  4) send demo:            sudo ./build/04_mmap_tx fwd-a 100000

cleanup: sudo ./scripts/teardown_test_env.sh
EOF
