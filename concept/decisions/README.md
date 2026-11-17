# Architecture decision records

Decision records for the bisq-musig trade protocol and its integration. Each ADR contains:

- Context, with file:line evidence at a stated commit.
- The positions maintainers have already stated, each with its source.
- The options considered, and the decision for each sub-question, marked "follows maintainer position" or "new proposal".
- Consequences for the other ADRs, and executable invariants (`INV-NNNN-xx`) precise enough for a unit or regtest test.

An ADR stays "Proposed (needs maintainer ratification)" until maintainers accept it. No ADR is ratified yet. ADR-0001 is tier 1: every other ADR builds on it. ADR-0002 to ADR-0009 are tier 2.

All nine ADRs were reconciled with each other on 2026-11-17. Their bisq-musig code citations are at commit 41ba6e0 (`feat/musig-completion`, WP-01 merged), their bisq2 citations at 2f866427ae. Each ADR has a revision note that lists what the reconciliation changed.

Task IDs refer to the MuSig completion task list, which is kept outside this repository.

## Index

| Number | Title | Status | Depends on | Tasks it decides |
|---|---|---|---|---|
| [0001](0001-transaction-set-model.md) | Final transaction-set model: ClaimTx, RedirectTx delay, SwapTx signing, PenaltyTx, CSV leaves, pinning | Proposed (needs maintainer ratification) | none (tier 1). Cites by name: ADR-0002 (W, R, C, `swap_due`), ADR-0004 (durability, erasure), ADR-0005 (`FINAL_DEPTH`), ADR-0008 (supported version set), ADR-0009 (cookie token) | RP-11, SR-15, RP-09; parts of SR-17 (Redirect lock), RW-31 (package rule, TRUC Redirect), RP-10 (Penalty re-signing), RP-13 (builder hardening: erroring write-once setters and the standard-weight check), SR-44 (claim-leaf key argument) |
| [0002](0002-timelocks.md) | Timelock values, seller release cutoff and response timing per network | Proposed (needs maintainer ratification) | ADR-0001. Cites: ADR-0003, ADR-0004, ADR-0005, ADR-0006, ADR-0008, ADR-0009 | RP-08 (SR-17 is merged into it, except the Redirect lock), RP-07 (timing parts) |
| [0003](0003-fees.md) | Fees and fee-rate sourcing | Proposed (needs maintainer ratification) | ADR-0001. Cites: ADR-0002, ADR-0004, ADR-0005, ADR-0006, ADR-0007, ADR-0008, ADR-0009 | RW-01, BT-21, RP-14 (fee-rate bounds); parts of RP-10 (fee sourcing, CPFP funding) and RW-31 (CPFP child, reserve, escalation); the TRUC question of #187 |
| [0004](0004-trade-state-persistence.md) | Trade state and key persistence in the daemon | Proposed (needs maintainer ratification) | ADR-0001. Cites: ADR-0002, ADR-0003, ADR-0005, ADR-0006, ADR-0007, ADR-0008, ADR-0009 | RP-03, RP-05, RW-08; parts of RP-04 (state side: `TradeErrorState`) and RP-07 (key import, closure commitments) |
| [0005](0005-chain-observation-broadcast.md) | Chain observation and broadcast API: watchers, confirmation depth, reorgs, package broadcast and response selection | Proposed (needs maintainer ratification) | ADR-0001. Cites: ADR-0002, ADR-0003, ADR-0004, ADR-0006, ADR-0008, ADR-0009 | RW-02, RP-02, RD-19 (RW-24 is its duplicate), RW-06, RW-07; parts of RP-04 (chain side) and RP-07 (SwapTx broadcast) |
| [0006](0006-dispute-custom-payouts.md) | Dispute and custom payouts: mediated custom payout, arbitration through the Redirect, payout validation and evidence | Proposed (needs maintainer ratification) | ADR-0001. Cites: ADR-0002, ADR-0003, ADR-0004, ADR-0005, ADR-0007, ADR-0008, ADR-0009 | DR-01, DR-02, DR-08, DR-12, DR-22, RP-17; part of RP-07 (CustomPayoutTx commitment) |
| [0007](0007-trade-fee-burningman.md) | Trade fee and burningman receivers | Proposed (needs maintainer ratification) | ADR-0001. Cites: ADR-0003, ADR-0004, ADR-0005, ADR-0006, ADR-0008, ADR-0009 | DS-01, BT-17 (BI-25 is its duplicate), BT-20, RP-18, PM-12 |
| [0008](0008-limits-deposits-activation.md) | Trade limits, security deposits and the MuSig activation gate | Proposed (needs maintainer ratification) | ADR-0001. Cites: ADR-0002 to ADR-0007 and ADR-0009 (its release criteria need all of them) | PM-01 (BI-26 is its duplicate), PM-02, BT-24, DR-04 (BT-18 is its duplicate) |
| [0009](0009-daemon-transport-errors-distribution.md) | Daemon transport, errors and distribution | Proposed (needs maintainer ratification) | ADR-0001. Cites: ADR-0002 to ADR-0008 | SR-23, SR-06, RD-22, RD-24, PM-90 |

## Task mapping notes

Duplicates, each closed with its original:

- RW-24 is a duplicate of RD-19 (ADR-0005).
- BI-26 is a duplicate of PM-01 (ADR-0008).
- BT-18 is a duplicate of DR-04 (ADR-0008).
- BI-25 is a duplicate of BT-17 (ADR-0007).

Single owners where two ADRs touch one task:

- DR-04 belongs to ADR-0008 D3 only. ADR-0006 D2 cites it for its pot check and decides nothing about it.
- DR-08 belongs to ADR-0006 D7.
- BT-21 belongs to ADR-0003 D7 only. ADR-0006 D3 cites it and keeps the fee bound and the payout checks.

Split tasks. Each one closes only when every part is ratified:

| Task | Parts |
|---|---|
| SR-17 | ADR-0001 D2 fixes the Redirect lock (1 block). ADR-0002 D2 sets the warning and claim locks and documents the race; there it is merged into RP-08. |
| RP-04 | ADR-0004 D6 owns the state side (`TradeErrorState`, edges, closure-type changes). ADR-0005 D2, D4 and D7 own the chain side (spend classes, reorgs, response selection). |
| RP-07 | ADR-0002 D4 and D6 own the timing (`swap_due`, zones, unsupported closure types). ADR-0004 D4 and D8 own the durability and the key import. ADR-0005 D7 and D8 own the SwapTx broadcast and "seen on the network". ADR-0006 D5 owns the CustomPayoutTx commitment. |
| RP-10 | ADR-0001 D4 owns Penalty re-signing at broadcast time. ADR-0003 D1 to D4 own fee sourcing, agreement, CPFP and its funding. |
| RW-31 | ADR-0001 D6 (d) and (e) own the package rule and the TRUC Redirect. ADR-0003 D4 owns the CPFP child, the reserve and the escalation. ADR-0005 D6 supplies the broadcast path. |
| RP-13 | One task with two parts, both needed: erroring write-once setters (ADR-0001 D3 (b) and INV-0001-14 for the signature inputs; the builder setters that ADR-0004 D7 and ADR-0006 D4 rely on) and the standard-weight check (ADR-0001 INV-0001-15). |

Partly done in code at 41ba6e0 (WP-01): RP-01 (real trade wallet), RD-19 (deposit broadcast, real tip and confirmation stream; SwapTx and custom payout broadcast are open), RW-05 (sync retry; backoff is open), RW-08 (import persists; the error split is open), RD-23 (key-share log redaction).

## Single owners of shared names

A value or rule that several ADRs use is defined in one place and cited by name elsewhere.

| Name | Owner |
|---|---|
| W, R, C, swap_margin, g_wait, response_margin, message_grace, `swap_due`, t_cut, t_resp, `SETUP_TTL`, `DEPOSIT_TIMEOUT_BLOCKS` | ADR-0002 D2, D4, D5 (R = 1 is fixed by ADR-0001 D2) |
| `FEE_RATE_FLOOR`, `FEE_RATE_CAP`, the fee budgets, `URGENT_WINDOW_BLOCKS`, `BUMP_INTERVAL_BLOCKS`, the reservation model (`reserve`, `release`, `build_cpfp_child`), the custom payout fee rate | ADR-0003 Constants, D4 (e), D7 |
| Committed trade, the durability table, the `InitTrade` duplicate rule, erasure, `GetTradeStatus` and `ReconcileTrade` | ADR-0004 D3, D4, D5, D10, D7 |
| `FINAL_DEPTH`, `first_submit_tip` and `retry_at_tip`, spend classes and watch retirement, `AckObligations`, `GetTxStatus`, the outbox | ADR-0005 D4, D2, D7, D9, D8 |
| Custom payout validation, the arbitration payout gate | ADR-0006 D2 to D5, D9 |
| The fee mapping and the rule for mapped versus contract values, the receiver cap of 229 | ADR-0007 D2, D6 |
| `MuSigSecurityDeposits.compute` and `MIN_DEPOSIT_SATS`, the supported version set and the pinned version, activation phases, halt and deferral | ADR-0008 D3, D5, D6 |
| Error reasons with code and outcome, the ordered `InitTrade` preconditions, the replay rule and its step table, API 1.0, the proto field registry, the daemon launch condition, the panic policy | ADR-0009 D3, D4, D5, D7, D8 |
