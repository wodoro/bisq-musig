# Mempool access over Tor, and the `mem` crate

Status: Proposed, needs maintainer ratification. Task: RW-26.

## Now

- The wallet syncs over compact block filters (CBF), which never show the mempool. An incoming payment appears when it confirms. The wallet records its own payments as unconfirmed when it sends them (`BMPWallet::record_unconfirmed_tx`), so its own spends and change show at once.
- `mem::stream_unconfirmed_tx` (`mem/src/lib.rs`) subscribes to bitcoind's ZMQ `rawtx`. No crate depends on it. It panics on a failed connect, on an unexpected frame and on a transaction that does not decode, all of which a remote or misbehaving node controls. It has no Tor support.
- ADR-0005 already decides that v1 does not access the mempool (follows maintainer position: #127, Discussion #138, `concept/chainaccess/mempool-with-ZMQ.md`).

## Options

- A: wire `mem` into the wallet for unconfirmed incoming payments. Needs a bitcoind with ZMQ reachable over Tor (a SOCKS-capable ZMQ transport, which the dependency set lacks), and the panics fixed.
- B: keep `mem` as an experiment outside the release build.
- C: remove the `mem` crate until a mempool design exists.

## Proposal

C, or B if a maintainer wants the code kept as a starting point. In either case `mem` must not be used as it is: its panics on node-supplied data would stop the daemon. A later mempool design should start from `mempool-with-ZMQ.md` and state how a Tor-only user reaches a node. Removing the crate changes the workspace manifest, so it is a maintainer change, not part of this note.

The user-visible gap is that an incoming payment shows only after one confirmation. The wallet event stream (`SubscribeWalletEvents`) says so in its contract, so the UI can explain the delay.
