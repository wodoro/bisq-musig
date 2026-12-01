# A bundled pruned bitcoind

Status: Decided by the effort 2026-11-21, awaiting maintainer ratification.

Code citations are at commit 4361cde.

## Now

- The wallet syncs over compact block filters (CBF) from the `--wallet-peer` peers on every network. That is the wallet's view of its own coins, not the watch of open trades.
- The trade chain engine runs on CBF on regtest only. `genesis_sync_is_cheap` (`rpc/src/bin/musigd.rs:189-191`) allows it there only, because `bip157` 0.6.3 keeps no headers on disk and its node would download every header and filter from genesis at each start; `chain_backend` (`rpc/src/bin/musigd.rs:195-203`) picks Bitcoin Core RPC with `--chain-watch`, else CBF on regtest when a `--wallet-peer` is given, else nothing. Trades are allowed on regtest, signet, testnet and testnet4 (`trades_allowed_on`, `rpc/src/server.rs:909-914`), and off regtest nothing watches open trades without `--chain-watch` (`unwatched_warning`, `rpc/src/bin/musigd.rs:206-223`). bisq2's `MusigdLauncher` does not pass `--chain-watch`.
- [ADR-0005](../decisions/0005-chain-observation-broadcast.md) makes CBF the release default (D3 (a)) and keeps a Bitcoin Core RPC backend for regtest and for users with their own node (D3 (d)). CBF off regtest needs persisted headers or a trusted checkpoint and, for mainnet, the filter quorum of D3 (b).
- With `--chain-watch` the node is the whole trade watcher. musigd refuses at start, with exit code 78, a node on another network than the wallet or a node that prunes (`check_node`, `rpc/src/bin/musigd.rs:159-174`, from `getblockchaininfo` in `node_chain`, `rpc/src/chain_backend.rs:55-63`): the engine fetches every block from the oldest open trade's start height (ADR-0005 D4). The check runs at start only.
- Nothing in the repository downloads, verifies or starts a bitcoind outside the test harness. The node-downloading crates live in `testenv`, a dev-dependency only, and `check-no-node-download.sh` fails CI if one enters the normal or build dependencies of `rpc`.

## Options

- A: no bundled node; CBF by default, an optional user-run Bitcoin Core.
- B: bundle a pruned bitcoind. Gives mempool access and exact broadcast feedback, at the cost of the initial block download (hours to days), several GB of disk even when pruned, binary verification and updates in the distribution, and the pruned-node problem below.

## Decision

A for v1. No Bisq build downloads, verifies, starts or updates a bitcoind. A user-run, unpruned Bitcoin Core with `--chain-watch` stays supported (`--bitcoin-rpc-url` plus `--bitcoin-rpc-credentials-file`); until persisted headers or a trusted checkpoint land for CBF, it is the only way to watch trades off regtest, so it is load-bearing, not a side note. A first release that needs no user-run node depends on those persisted headers or that checkpoint and, for mainnet, on the ADR-0005 D3 (b) quorum gate. Bundling stays a possible later distribution feature, reopened only by the conditions below.

Unwatched trades: at this head trades are refused on mainnet (`trades_allowed_on`), and on signet, testnet and testnet4 they run unwatched unless `--chain-watch` is given, with the start warning above. Mainnet trades with nothing watching them are a release blocker. The mainnet arm of `trades_allowed_on` opens only under [ADR-0008](../decisions/0008-limits-deposits-activation.md) D5 criteria 2 and 8, once ADR-0005 is implemented with its release gates; for CBF that is persisted headers or a trusted checkpoint, which blocks the release. On the bisq2 side `MusigdLauncher` has no caller yet; the musigd launch, with the per-OS bundling of musigd, is still to be done and also blocks the release. Whether the launcher passes `--chain-watch` for a user's own node is left to that launch work. This note does not decide whether unwatched trades on the test networks should be refused.

## Why

1. A second binary to download, verify and update with the same supply-chain care as musigd ([ADR-0009](../decisions/0009-daemon-transport-errors-distribution.md) D7; its Open point 12 on signers is unresolved), and a second long-running process for bisq2 to supervise next to musigd (ADR-0009 D8).
2. A pruned node cannot serve the rescan that ADR-0005 D4 asks for. By code reading, `ChainWatcher::sync` runs `rescan_pending` before it scans new blocks (`chain/src/observe.rs:291-305`), a failed rescan keeps its watches pending (`chain/src/observe.rs:360-385`), and the Core backend fetches each scanned block with `getblock` (`rpc/src/chain_backend.rs:261`), which a pruned node refuses below its prune height. A rescan below it would fail every sync and leave every trade unwatched. A restored trade's watch start height is exactly that rescan, so a pruned bundled node hits it by construction; musigd refuses such a node today.
3. Core's RPC has no TLS, so its credentials would become a secret that Bisq manages. musigd refuses credentials in the URL (`rpc/src/bin/musigd.rs:380-385`) and only warns when they go to a host that is not this machine (`rpc/src/bin/musigd.rs:387-392`).
4. One bundled node is one peer set: its view of the chain comes from whichever peers it connects to. ADR-0005 D3 (b) deliberately raises the trust in CBF with a quorum of two peers from distinct network groups, which a single bundled node would not add.
5. It adds release work (installer size, signing, an update channel, user disk) that none of the release criteria of [ADR-0008](../decisions/0008-limits-deposits-activation.md) asks for, for a mempool view that the first version does not use (ADR-0005 D3 (d), Discussion #138).

## Reopen only if all of these hold

1. A product requirement for mempool access or exact broadcast feedback that CBF and a user-run node cannot meet.
2. A verified pin, a signer and an update path for a second binary.
3. A design for a rescan below the prune height, or a default that does not prune.
4. A bisq2 launcher that already supervises musigd in the release.

A delay of the persisted headers or checkpoint blocks the release and does not reopen bundling: persisted headers or a checkpoint is a much smaller change than shipping and supervising a node.

## Not claimed

- No CBF resource numbers on mainnet (headers, filters, restore scan time) were measured, so this note claims no low resource use.
- How a pruned node serves compact block filters to CBF peers (`-blockfilterindex`, `-peerblockfilters`) was not checked.
- A pruned user-run node with `--chain-watch` is not supported. Its stall is found by code reading and is not verified by a test; musigd refuses such a node at start, it does not cope with one. A node that starts unpruned and is restarted with pruning while musigd runs is not noticed until the next musigd start.
- Whether a node started from an assumeutxo snapshot, which reports itself unpruned but lacks older blocks, passes the start check was not checked.

## Upstream issues

- bisq-musig#128 ("install bitcoind with bisq and reduce resource consumption"): its goal, low resource use, is what CBF is for in ADR-0005 once persisted headers land; at present the trade chain engine runs CBF on regtest only. Answered by ADR-0005 and the staged work, not by a bundled node.
- bisq-musig#61 ("access to the blockchain"): realized by the `chain` crate (the CBF node and its `Broadcaster`, `chain/src/cbf.rs:738`), the Bitcoin Core RPC backend (`rpc/src/chain_backend.rs`) and ADR-0005. The remaining work is ADR-0005's: persisted headers or a trusted checkpoint for CBF, the quorum gate and health status.
