# Mempool access over Tor, and the `mem` crate

Status: Decided by the effort 2026-11-21 (option C), awaiting maintainer ratification. Task: RW-26.

Code citations are at commit 4361cde.

## Now

- The wallet syncs over compact block filters (CBF), which never show the mempool. An incoming payment appears when it confirms, as the contract of `SubscribeWalletEvents` in `rpc/src/main/proto/bmp_wallet.proto` says. The wallet records its own payments as unconfirmed when it sends them (`BMPWallet::record_unconfirmed_tx`), so its own spends and change show at once. A payment that never reaches the network stays recorded until it is rebroadcast or abandoned ([wallet-api-tracking.md](wallet-api-tracking.md), #230).
- The `mem` crate is removed. It held one function, `stream_unconfirmed_tx`, which subscribed to bitcoind's ZMQ `rawtx`. No crate depended on it, its `zeromq` dependency was built with the TCP transport only and nothing in the crate used a proxy, so it had no Tor path, and it panicked on a failed connect, on an unexpected frame and on a transaction that did not decode, all of which a remote or misbehaving node controls. The removal is commit ab32c4c, merged as b45dd5a; it drops `zeromq` and the crates only it pulled in, and changes no other package version. Its parent e9b0ab8 is the last commit that holds `mem/`.
- [ADR-0005](../decisions/0005-chain-observation-broadcast.md) already decides that v1 does not access the mempool (D3 (d) and (e); follows maintainer position: #127, Discussion #138, [mempool-with-ZMQ.md](../chainaccess/mempool-with-ZMQ.md)). A mempool view of the Bitcoin Core backend feeds broadcast outcomes only, never trade state.
- `testenv::enable_zmq` (`testenv/src/lib.rs`) still starts a regtest bitcoind with ZMQ. Nothing outside its own test uses it; it stays as dormant test tooling.

## Options

- A: wire `mem` into the wallet for unconfirmed incoming payments. Needs a bitcoind with ZMQ reachable over Tor (a ZMQ connection through a SOCKS proxy, which `mem` did not have), and the panics fixed.
- B: keep `mem` as an experiment outside the release build.
- C: remove the `mem` crate until a mempool design exists.

## Decision

- No mempool access in the first version. The first version accepts waiting for one confirmation for incoming payments. This is the maintainers' position on Discussion #138; #127 and #129 stay open as post-MVP work. Funding a trade needs confirmed coins anyway, and a mempool feed would add an untrusted input to a key-holding daemon for a display benefit.
- Option C: the crate is removed by ab32c4c, merged as b45dd5a. It is one commit, so a maintainer who wants the crate back can revert it, or take the removal upstream as its own pull request. The design input stays in [mempool-with-ZMQ.md](../chainaccess/mempool-with-ZMQ.md); git keeps the code at e9b0ab8. The code there must not be wired as written.
- Rule for any later mempool or other node, socket or peer feed: no `expect`, `assert` or `unwrap`, and no unchecked indexing, on data that a node, a socket or a peer supplies. A failure is a typed error and the daemon keeps running.
- The user-visible gap is that an incoming payment shows only after one confirmation. The wallet event contract states it; the bisq2 receive screen is to get a one-line hint saying so (a bisq2 change under RW-26, not landed at this commit).

## Revisit when

- the wallet gets a Bitcoin Core backend on the user's own node (ADR-0005 D3 (d) already allows a mempool view there, for broadcast outcomes only);
- someone operates a Tor-reachable ZMQ proxy for a bitcoind and a SOCKS-capable ZMQ library is chosen (the list in the #129 comment);
- a P2P transaction-relay listener, which watches `inv` announcements from peers, is wanted (raised on Discussion #138).

None of these needs the removed crate. A later design starts from [mempool-with-ZMQ.md](../chainaccess/mempool-with-ZMQ.md), states how a Tor-only user reaches a node, and follows the rule above.
