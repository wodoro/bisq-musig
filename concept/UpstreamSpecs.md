# Upstream specs and the implemented protocol

Two documents outside this repository describe the MuSig trade protocol: the original proposal [proposals#456](https://github.com/bisq-network/proposals/issues/456) and the bisq2 spec of the mediated custom payout. This page relates both to the implemented protocol of this branch of bisq-musig and to the ADRs in [decisions](decisions/README.md) that decide each point. It was re-checked after the end-to-end tests were merged: no row changed; in scope, only `CustomPayoutStatus.sendState` changed, which now survives a restart (ADR-0006 A6). Every ADR is Proposed and needs maintainer ratification, so the right-hand column says what the code does and which proposal decides it, not what is agreed.

## proposals#456, Single Transaction Multisig Protocol (2024)

The proposal was opened on 2024-07-11 by ChrisSon15, and its initial post is [SingleTxOverview.md](SingleTxOverview.md). The discussion ran until 2024-09-28; the comment of 2024-08-02 ([sequential description](https://github.com/bisq-network/proposals/issues/456#issuecomment-2265261766)) is the base of [API.md](API.md) and `OverallProtocol.drawio`. The issue is still open.

| Point raised in the proposal | Implemented protocol at 8996871 | Decided by |
|---|---|---|
| Key backup (pazza83, 2024-07-19): can a trader who completed a trade but lost the disk recover an unspent payout from the seed phrase alone? ChrisSon15 answered no: the random key must be backed up, as it is not derived from the seed | Still no. The key shares are random, kept in the daemon's trade store, and the full payout key is imported into the wallet at the close; seed words restore neither. Backup is the close, stream and reopen flow of the wallet and trade store files. Seed-derived shares are an open question | ADR-0004 D10 and Q10 (option A, random shares), Open point 8 |
| Fee collection (left by the proposal for another post; HenrikJannsen hoped to remove the fee payment for Bisq 2) | At most one plain trade fee output of the Deposit Tx to one burningman address, funded by the seller's half. Silent payments and decoupled fees stay open for a later version | ADR-0007 D1 and its Open point 1 |
| Input privacy (HenrikJannsen, 2024-07-13): several inputs per trader instead of a prepared input, maybe random outputs | Each trader funds its half of the Deposit Tx from its own wallet coins with change; the inputs and outputs of the Deposit Tx are shuffled (`psbt::set_payouts_and_shuffle` in `protocol/src/psbt.rs`). The cooperative close spends the payouts on the key path and reveals no script | ADR-0001 (transaction set); the shuffle is an implementation choice, not an ADR decision |
| Arbitrator key in the dispute outputs | Dropped, as HenrikJannsen and ChrisSon15 agreed in the thread: the arbitrator holds no key and signs nothing. The warned trader's Redirect Tx pays the burningmen, and arbitration pays out of band | ADR-0006 D8 |
| Absolute or relative time for the Warning Tx (stejbac suggested an absolute lock, ChrisSon15 objected on 2024-07-19) | Height-based BIP68 relative locks only, nLockTime 0 on every prepared tx; the lock values are in ADR-0002 | ADR-0002 D1, D2 |
| `SIGHASH_NONE` signatures for a segwit v0 variant (a side note of the initial post) | Not used: no production signature of the protocol uses `SIGHASH_NONE`; the MuSig2 signatures use the default Taproot sighash | none needed |
| Two Swap Txs, one per trader | One Swap Tx, the seller's. The seller builds it; it spends the seller's DepositTx payout SP (key Q') to a fresh seller wallet address, and its adaptor signature reveals the seller's share of P' when it is broadcast (stejbac, 2024-07-18). The buyer signs it blind, as it does not see its outputs: before it signs, it recomputes the sighash of its input SP from SP and the seller's sha_outputs, so it checks that it signs a spend of SP (ADR-0001 D3 (d)). SingleTxOverview.md still has the buyer build it and is left as posted | ADR-0001 D3 |
| Warning escrow keys R' and S' (comment of 2024-08-02) | No separate escrow keys: the seller's Warning escrow is P' and the buyer's is Q', each tweaked with its claim leaf, so the key share handed over for a payout also opens the matching escrow and enables the Penalty Tx | ADR-0001; see the notation note in [API.md](API.md) |
| Dispute, distribution and claim transactions (renamed after proposals#421 to Warning, Redirect and Claim) | Warning, Redirect and Claim Txs as named there, plus the Penalty Tx; the Claim Tx is presigned on the key path, with a script-path claim as fallback | ADR-0001 D1 (Claim Tx), D2 (Redirect delay) |

The messages and calls of the implemented protocol are in [TradeMessages.md](TradeMessages.md). Whether proposals#456 is closed, updated or kept open as the record of the design is the author's decision; it can link to this page and to the ADR set once ADR-0001 is ratified.

## bisq2 spec of the mediated custom payout

The spec lives in the bisq2 repository under `docs/specs/trade/mu_sig/mediation` (`README.md`, `custom-payout-interface.md`, `custom-payout-settlement.md`). It reached bisq2 `main` with [bisq2#4987](https://github.com/bisq-network/bisq2/pull/4987) (content commit f832784519, merge a4113aaa7a, 2026-09-17). Two earlier draft PRs of the same author are still open: [bisq2#4919](https://github.com/bisq-network/bisq2/pull/4919), an earlier "proposed" version of the spec (head f3180659dc, 2026-08-12) that #4987 reworded to the implemented state without dropping a section, and [bisq2#4924](https://github.com/bisq-network/bisq2/pull/4924), persistence and P2P messages. The issue [bisq2#4888](https://github.com/bisq-network/bisq2/issues/4888) tracks the feature.

| Topic | Where it is decided for the daemon |
|---|---|
| Signing order and binding to the mediation result; the states in which the daemon takes a signature | ADR-0006 D1, amended by A2 |
| Preview of a split before anyone signs (`PreviewCustomPayoutTx`) | ADR-0006 A1 |
| Finalization: verify, store, send, then close | ADR-0006 D5, amended by A3 |
| A custom payout that conflicts with a Warning Tx or the Swap Tx on chain | ADR-0006 A4 |
| No custom payout or arbitration substates in the daemon; Redirect receivers come from the client | ADR-0006 A5 |
| What `TradeStatus.customPayout` and its `sendState` report | ADR-0006 A6 |
| Peer PSBT after message F | ADR-0006 D7 |
| Arbitration after a rejected result | ADR-0006 D8 |
| bisq2 changes measured against the merged spec | ADR-0006 Open point 7 |

The amendments are listed in the [decisions index](decisions/README.md).
