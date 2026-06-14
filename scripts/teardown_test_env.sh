#!/usr/bin/env bash
# Clean up the test topology created by setup_test_env.sh.
# Usage: sudo ./teardown_test_env.sh
set -uo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "root required: sudo $0" >&2
  exit 1
fi

# Deleting a namespace also removes the veth end inside it; the root-side peer
# disappears with it.
ip netns del ns1 2>/dev/null || true
ip netns del ns2 2>/dev/null || true

# Fallback: in case a root-side veth lingers (namespace already gone), delete it.
ip link del fwd-a 2>/dev/null || true
ip link del fwd-b 2>/dev/null || true

echo "cleaned up ns1 / ns2 / fwd-a / fwd-b"
