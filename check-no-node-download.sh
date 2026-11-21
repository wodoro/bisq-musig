#!/usr/bin/env bash
# Fails if the daemon's build pulls in a crate that downloads or starts a Bitcoin node or electrs
# (RW-29: no Bisq build bundles, downloads or supervises a bitcoind). These crates belong to the
# test harness (testenv), a dev-dependency only. Normal and build dependencies are checked, for
# every target and feature, since a downloading build script runs at build time.
# Usage: ./check-no-node-download.sh [package], default rpc.
set -euo pipefail

PACKAGE=${1:-rpc}
# Exact package names, never substrings: bdk_bitcoind_rpc is the RPC client and stays allowed.
# A deny list fails open for a crate it does not name: add every new crate that downloads or
# starts a node, or that pulls one in, when it enters Cargo.lock.
DENIED=(
  bitcoind    # downloads and starts bitcoind; the earlier name of corepc-node
  corepc-node # the same, under its current name
  electrsd    # downloads and starts electrs and bitcoind
  testenv     # this workspace's regtest harness, built on the two above
)

TREE=$(cargo tree -p "$PACKAGE" -e no-dev --prefix none --locked --target all --all-features)
# A cargo error, a wrong package name or an empty tree must not pass as clean.
FIRST=$(head -n 1 <<<"$TREE" | cut -d ' ' -f 1)
if [ "$FIRST" != "$PACKAGE" ]; then
  echo "check-no-node-download: cargo tree did not list $PACKAGE first (got '${FIRST}')" >&2
  exit 1
fi

FOUND=$(cut -d ' ' -f 1 <<<"$TREE" | sort -u | grep -Fx -f <(printf '%s\n' "${DENIED[@]}") || true)
if [ -n "$FOUND" ]; then
  echo "check-no-node-download: $PACKAGE depends outside dev-dependencies on:" >&2
  echo "$FOUND" >&2
  exit 1
fi
echo "check-no-node-download: $PACKAGE pulls in no node-downloading crate"
