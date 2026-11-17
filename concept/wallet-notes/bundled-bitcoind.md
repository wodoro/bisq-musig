# A bundled pruned bitcoind

Status: Proposed, needs maintainer ratification. Task: RW-29.

## Now

- The daemon reaches the chain through CBF (`chain::CBFScanner`, `bip157`) for the wallet, and through bitcoind RPC for broadcasting (`BitcoinCoreChainApi`). ADR-0005 makes CBF the release default and keeps a Bitcoin Core RPC backend for regtest and for users with their own node (D3 (a) and (d)).
- Nothing in the repository downloads, verifies or starts a bitcoind.

## Options

- A: no bundled node; CBF by default, an optional user-run Bitcoin Core.
- B: bundle a pruned bitcoind. Gives mempool access and exact broadcast feedback, at the cost of the initial block download (hours to days), several GB of disk even when pruned, binary verification and updates in the distribution (ADR-0009 distribution), and a rescan story for imported keys on a pruned node.

## Proposal

A for v1, as ADR-0005 decides. Track B as a separate distribution question after v1. A pruned node cannot rescan below its prune height, so B would also need a rule for keys imported after their funding block, which the wallet now covers by seeding a new imported key from the transactions it already knows (see `BMPWallet::import_private_key`).
