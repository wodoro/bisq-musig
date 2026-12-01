# Wallet API tracking issue #180

Status: Account, no decision. Task: RD-12 (RW-14 is its duplicate).

This page is an account, not a decision. It maps each sub-issue of bisq-musig#180 ("Wallet API") to what the MuSig completion effort's branch holds and to the task that owns it. The branch is unmerged, unaudited and regtest only, so nothing here describes upstream `main`. Each owning task keeps its own decision; closing an issue is the call of its assignee.

Snapshot: the sub-issue list is `gh api repos/bisq-network/bisq-musig/issues/180/sub_issues` as read on 2026-11-21, 17 sub-issues, 8 closed and 9 open. Branch state and code citations are at commit 4361cde. Both rot: compare the table with the API before relying on it.

## Sub-issues of #180

| Issue | Title | Upstream | Branch state | Owning task | What stays open |
|---|---|---|---|---|---|
| #181 | getNewAddress vs getunusedAddress | closed, completed | `GetUnusedAddress` is the address RPC of `bmp_wallet.proto`; `GetNewAddress` is gone from it | no task row | nothing |
| #182 | isEncrypted() is that still useful? | closed, completed | the wallet is always password-protected, and `IsWalletEncrypted` is gone from `bmp_wallet.proto` | no task row | nothing |
| #183 | seedwords needs password | closed, completed (sdmg15) | `GetSeedWords` takes the wallet password | RD-06 | nothing |
| #184 | Why do we need spawn_connection in the rpc wallet | open (ChrisSon15) | the legacy `walletrpc.Wallet` service and its node polling run only with `--dev-legacy-wallet-rpc` (`rpc/src/bin/musigd.rs:548`); the BMP wallet sync loop `BMPWalletServiceImpl::connect` takes no Bitcoin Core client | RD-15 | closing, the assignee's call |
| #185 | global guard for the wallet | open (sdmg15) | three asks. A singleton, rpc-only guard: the daemon serializes wallet access through the service's wallet lock; not re-verified as a singleton. A lock for protocol coins: reservations exist, and `lock_utxo` refuses an outpoint the wallet does not hold (`wallet/src/bmp_wallet.rs:1718-1726`). The lock across a sync: `sync_once` still holds the wallet lock across the compact block filter scan (`rpc/src/bmp_wallet_service.rs:456-461`) | RW-13 | a scan without the wallet lock, re-taken only to apply the update |
| #186 | Make broadcasting a transaction and persisting it to the DB atomic | open (sdmg15) | decided under RW-07: a trade tx goes through the write-ahead outbox of ADR-0005 D8, queued before it is sent and resent until final or refused; a payment is recorded before it is sent, taken back with `BroadcastRejected` when the node definitely refuses it, and kept with `BroadcastFailed` when the outcome is unknown, for which `RebroadcastTransaction` is the recovery (`BmpWalletService::send_to_address`) | RW-07 | whether this closes #186, sdmg15's call |
| #187 | A stuck transaction needs RBF, we need methods in BMPWallet for that | open (ChrisSon15) | the Redirect Tx and its fee-bump child are TRUC (ADR-0003 D6); wallet payments are not; a manual `BumpFee` of the Redirect Tx is refused (`TODO(ADR-0003 D4 (h))`, `rpc/src/server.rs:2493`) | RW-25 | fee bumping of wallet payments, the manual Redirect bump |
| #188 | should musigd fail if it has no chainaccess? | open (unassigned) | musigd starts without a chain engine and warns where trades are allowed (`unwatched_warning`, `rpc/src/bin/musigd.rs:206-223`); trades are refused on networks where `trades_allowed_on` is false (`rpc/src/server.rs:909-914`) | RW-18, RD-16 | closing, the triager's call |
| #189 | BMPWalletServiceImpl::connect() should not have rpc as parameter | closed, completed | `connect` takes no Bitcoin Core client (`rpc/src/bmp_wallet_service.rs:489-531`) | RD-05 | nothing |
| #190 | One transient sync error kills background sync forever | open (sdmg15) | a failed sync is logged (`SyncFailures`, `rpc/src/bmp_wallet_service.rs:937`) and `connect` retries it at the fixed poll period, never returning (`rpc/src/bmp_wallet_service.rs:489-531`); there is no backoff. `ready` is only ever set (`rpc/src/bmp_wallet_service.rs:411`, `rpc/src/bmp_wallet_service.rs:508`), so a wallet whose syncs fail after the first one still reports ready, with a stale tip and balance | RW-05 | a backoff, and a stale-sync signal |
| #191 | All load failures masquerade as "invalid password" | closed, completed (sdmg15) | delivered upstream; not re-checked at 4361cde | RD-03 | nothing |
| #193 | wallet-peer rejects hostnames | open (ChrisSon15, coldhardcrash) | `CBFScanner::from_hostnames` takes hostnames and returns a typed `PeerAddressError` for a bad peer, which musigd turns into a configuration failure. Since then mainnet, whose quorum is more than one peer (`chain::required_peers`), refuses a host name as `--wallet-peer` at start with exit code 78 and asks for an IP address with its port (`distinct_peers` in `rpc/src/bin/musigd.rs`): a host name can resolve to several addresses of one node, which would then make up the whole quorum. Other networks still take host names, so the issue's ask holds there only | RD-10, RD-11 | closing, the assignees' call |
| #194 | optimize check_password compares derived keys with == (non-constant-time) | closed, not planned | not delivered: closed as not planned | no task row | nothing |
| #195 | Move the implementations from crate rpc to crate wallet, if they are wallet logic. | open (ChrisSon15) | a plan only ([crate-layout.md](crate-layout.md)); nothing moved | RW-15, RD-13 | the move |
| #196 | BitcoinCoreChainApi should be moved to crate chain | open (ChrisSon15) | not moved: `BitcoinCoreChainApi` is still in `rpc/src/bmp_wallet_service.rs:977` | RW-15, RD-13 | the move |
| #197 | update README accordingly | closed, completed (ChrisSon15) | closed upstream | DS-15 | nothing |
| #214 | seed words needs its own type | closed, completed (busayo-od) | closed upstream; not re-checked at 4361cde | no task row | nothing |

## Attributed by the task list, not sub-issues

The task list attributed four more issues to #180. GitHub does not list them as its sub-issues; they are kept here so nothing is lost.

| Issue | Title | Upstream | Branch state | Owning task |
|---|---|---|---|---|
| #192 | Imported-key funds reported inconsistently | closed, completed | balance, coins, transaction list and coin selection cover imported keys | RW-10 |
| #229 | Payments that spend only imported coins and have no change are missing from the transaction list | closed, completed | fixed on the branch | RW-11 |
| #230 | A payment that is not broadcast leaves its coins marked as spent, with no way to release them | open | answered by #235 (`RebroadcastTransaction`, `AbandonTransaction`); #235 is open upstream and merged only into the effort's branch (ccb66f0), not into upstream `main` | RW-06 |
| #232 | lock_utxo accepts unknown outpoints | closed, completed | fixed by #236, merged upstream on 2026-11-18 and on the branch | RW-12 |

## Delivered on the branch

- Restore: the `RestoreWallet` RPC and `BMPWallet::restore`. Imported payout keys are not part of the seed and are not restored.
- Events: the `SubscribeWalletEvents` server stream.
- Imported keys in all views: balance, coins, coin selection, transaction list and signing cover imported payout keys, also when a key is imported after its funding is known.
- Protocol reservations (ADR-0003 D4 (a)): the protocol API reserves a new index for every address and key it takes, the receive address never cycles to a reserved index, and an unused index can be released.
- Payment recovery: `RebroadcastTransaction` and `AbandonTransaction` (#235, on the branch only).

## Closing rule

A rule proposed to the assignees, not decided here: close #180 when each open sub-issue is closed or moved by its assignee to a named post-MVP issue. The first-launch wallet scope is ChrisSon15's call (on #235, 2026-11-17: a complete rescan for the MVP wallet, rebroadcast and abandon not for the first launch), so whether #187, #195 and #196 move to post-MVP is theirs to say.
