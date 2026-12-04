# Architecture decision records

Decision records for the bisq-musig trade protocol and its integration. Each ADR contains:

- Context, with file:line evidence at a stated commit.
- The positions maintainers have already stated, each with its source.
- The options considered, and the decision for each sub-question, marked "follows maintainer position" or "new proposal".
- Consequences for the other ADRs, and executable invariants (`INV-NNNN-xx`) precise enough for a unit or regtest test.

An ADR stays "Proposed (needs maintainer ratification)" until maintainers accept it. No ADR is ratified yet. ADR-0001 is tier 1: every other ADR builds on it. ADR-0002 to ADR-0009 are tier 2.

All nine ADRs were reconciled with each other on 2026-11-17. Their bisq-musig code citations describe the code of that day (with the real trade wallet wired in), their bisq2 citations the bisq2 code of that day. In every ADR, a statement about the bisq-musig code "at HEAD" describes that state, as each revision note says, not the code of this branch; amendments say what changed. For example, ADR-0001 gives the Redirect lock as ZERO in its transaction table and has the Redirect rows of INV-0001-07 fail at HEAD; the lock is one block in this branch, which `the_redirect_lock_is_one_block_and_shorter_than_the_claim_lock_on_every_network` in `protocol/src/transaction.rs` asserts on every network. Likewise INV-0006-01 is tagged "fails at HEAD", but since ADR-0006 A3 `CustomCloseTrade` checks the peer's PSBT in full. Each ADR has a revision note that lists what the reconciliation changed.

After the reconciliation, the implementation added provisional decisions and notes to seven ADRs. They are listed under [Amendments and provisional decisions](#amendments-and-provisional-decisions). Each is Proposed and needs the same ratification as the ADR it changes. This index was last checked against this branch with the end-to-end tests merged.

## In brief

The nine ADRs below are proposals. No maintainer has approved any of them yet. Together they are about 120,000 words, so each ADR now starts with a short "In brief" section of under 1,000 words:

- **What it decides**, in one or two sentences.
- **Decisions**: one row per decision, with why, whether it follows a maintainer's stated position or is new, and **Built**: what the code of this branch does for it (Yes, Partly, Not yet).
- **Questions for maintainers**: the choices the authors could not settle. "Today" says what the code does now. Please reply "keep", or name the option you want.
- The full ADR text follows below the brief, unchanged in substance.

To approve an ADR, or an ADR except some decisions, say so on the pull request and name the decision numbers (D1, D2, ...).

| ADR | What it decides, in one line |
|---|---|
| [0001](0001-transaction-set-model.md) | The trade transactions: Deposit, Swap, Warning, Redirect, Claim and Penalty Tx, how each is signed and locked, and how a peer is kept from blocking a defensive transaction. |
| [0002](0002-timelocks.md) | Lock lengths (10 days for the Warning and Claim locks on mainnet, 1 block for the Redirect), fixed per network and protocol version, and when musigd acts on its own. |
| [0003](0003-fees.md) | Where fee rates come from, how both traders agree on them, how stuck transactions get a fee-paying child (CPFP), and who pays which fee. |
| [0004](0004-trade-state-persistence.md) | musigd keeps trades, keys and signed transactions in an encrypted store keyed from the wallet seed; every trade step is safe to repeat after a crash. |
| [0005](0005-chain-observation-broadcast.md) | musigd watches the chain itself (compact block filters by default) and sends every chain-triggered transaction, including the answer to a peer's Warning Tx, with no bisq2 connected. |
| [0006](0006-dispute-custom-payouts.md) | A mediator's split becomes a payout both traders sign once; arbitration is the Warning Tx answered by the Redirect Tx, and the arbitrator pays results outside the trade. |
| [0007](0007-trade-fee-burningman.md) | The trade fee is one output of the Deposit Tx to one burningman, picked from the oracle-signed burningman list that both traders agree on. |
| [0008](0008-limits-deposits-activation.md) | Trade limits (1,000 USD in beta, 10,000 USD in general availability), equal security deposits, and one gate that switches MuSig on for mainnet. |
| [0009](0009-daemon-transport-errors-distribution.md) | bisq2 talks to musigd over 127.0.0.1 with a token, errors say whether a retry is safe, and how musigd is built, signed, shipped and started. |

Main parts that are designed but not built yet, from the Built columns:

- bisq2 does not start musigd; the user starts it by hand (ADR-0009 D8). There is no release build of musigd (ADR-0009 D7).
- bisq2 has no fee-rate source and sends no estimate; musigd uses a fixed rate on regtest (ADR-0003 D1).
- Trade fee rates are 0, and the oracle publishes no burningman list yet; regtest uses a fixed developer list (ADR-0007 D1, D2, D4).
- No consent step and no activation date, so a release build keeps MuSig off (ADR-0008 D5).
- Keys are not yet erased after a trade is final (ADR-0004 D9, D10).
- No chain check for arbitrators (`GetTxStatus`), so nothing pays an arbitration result yet (ADR-0005 D9, ADR-0006 D8, D9).

## Index

| Number | Title | Status | Depends on |
|---|---|---|---|
| [0001](0001-transaction-set-model.md) | Final transaction-set model: ClaimTx, RedirectTx delay, SwapTx signing, PenaltyTx, CSV leaves, pinning | Proposed (needs maintainer ratification) | none (tier 1). Cites by name: ADR-0002 (W, R, C, `swap_due`), ADR-0004 (durability, erasure), ADR-0005 (`FINAL_DEPTH`), ADR-0008 (supported version set), ADR-0009 (cookie token) |
| [0002](0002-timelocks.md) | Timelock values, seller release cutoff and response timing per network | Proposed (needs maintainer ratification) | ADR-0001. Cites: ADR-0003, ADR-0004, ADR-0005, ADR-0006, ADR-0008, ADR-0009 |
| [0003](0003-fees.md) | Fees and fee-rate sourcing | Proposed (needs maintainer ratification) | ADR-0001. Cites: ADR-0002, ADR-0004, ADR-0005, ADR-0006, ADR-0007, ADR-0008, ADR-0009 |
| [0004](0004-trade-state-persistence.md) | Trade state and key persistence in the daemon | Proposed (needs maintainer ratification) | ADR-0001. Cites: ADR-0002, ADR-0003, ADR-0005, ADR-0006, ADR-0007, ADR-0008, ADR-0009 |
| [0005](0005-chain-observation-broadcast.md) | Chain observation and broadcast API: watchers, confirmation depth, reorgs, package broadcast and response selection | Proposed (needs maintainer ratification) | ADR-0001. Cites: ADR-0002, ADR-0003, ADR-0004, ADR-0006, ADR-0008, ADR-0009 |
| [0006](0006-dispute-custom-payouts.md) | Dispute and custom payouts: mediated custom payout, arbitration through the Redirect, payout validation and evidence | Proposed (needs maintainer ratification) | ADR-0001. Cites: ADR-0002, ADR-0003, ADR-0004, ADR-0005, ADR-0007, ADR-0008, ADR-0009 |
| [0007](0007-trade-fee-burningman.md) | Trade fee and burningman receivers | Proposed (needs maintainer ratification) | ADR-0001. Cites: ADR-0003, ADR-0004, ADR-0005, ADR-0006, ADR-0008, ADR-0009 |
| [0008](0008-limits-deposits-activation.md) | Trade limits, security deposits and the MuSig activation gate | Proposed (needs maintainer ratification) | ADR-0001. Cites: ADR-0002 to ADR-0007 and ADR-0009 (its release criteria need all of them) |
| [0009](0009-daemon-transport-errors-distribution.md) | Daemon transport, errors and distribution | Proposed (needs maintainer ratification) | ADR-0001. Cites: ADR-0002 to ADR-0008 |

## Amendments and provisional decisions

Every entry is Proposed (needs maintainer ratification). An ADR that names a commit for its citations keeps it. Later commits revised several entries in place, so the ADR text is the source.

| ADR | Entry | Where in the ADR |
|---|---|---|
| ADR-0001 | The 720 block claim lock in the transaction table is marked as superseded by ADR-0002 | Context, Transaction set at HEAD |
| ADR-0002 | `DEPOSIT_TIMEOUT_BLOCKS`: both roles count from their own `SignDepositTx` commit | D2, profile table |
| ADR-0002 | Regtest `swap_margin` is 1, so that cooperative closes release in zone A | D2, policy columns |
| ADR-0002 | Implementation of the seller's Swap Tx rule (`swap_due`, `swap_due_tip`, the chain driver), and its test coverage | D4, Implementation and Coverage |
| ADR-0002 | Provisional decision on the seller's wait for G | Open point 3 |
| ADR-0003 | Implementation note: `SetFeeRateEstimate`, `FEE_ESTIMATE_STALE`, the fee rate negotiation of D2 and `BumpFee`, with the deviations listed in the mainnet gate | Context, after the revision note |
| ADR-0003 | Implementation note on the Redirect reserve, points (i) onwards | D4 (e) |
| ADR-0003 | Fee cap of a re-signed Penalty Tx | Open point 11 |
| ADR-0004 | A `degraded` trade still takes chain-driven closes (the buyer's close on a Swap Tx, the seller's keyless forced close) | D3 `degraded`, INV-0004-16 |
| ADR-0005 | Implementation of the seller's Swap Tx rule and the deposit deadline, with its provisional choices | D7, Implementation bullet |
| ADR-0005 | Deposit timeout residuals | Open point 15 |
| ADR-0005 | The in-memory send outcome and INV-0005-11, the wallet record of trade txs as a display aid, the abandon guard (INV-0005-16), the payment path, and the effort decision on #186 and #235 | D8, Executable invariants, Open point 10 |
| ADR-0005 | `CloseTradeRequest.swapTx` refused in every build | Implementation step 4 |
| ADR-0001, ADR-0004, ADR-0008, ADR-0009 | The passages on the client-supplied SwapTx match its refusal | ADR-0001 implementation step 5, ADR-0004 D7 table, ADR-0008 Context, ADR-0009 D4 table |
| ADR-0005 | Limits of the payment path's refusal rule (same txid, -25) | D8, payment path |
| ADR-0005 | Bound and record of the maker's payload release | Open point 8 |
| ADR-0005, ADR-0009 | The maker's `PublishDepositTx` would be a rebroadcast at bisq2 HEAD and is not implemented | ADR-0005 D6 and Open point 8, ADR-0009 D4 table |
| ADR-0004, ADR-0001 | `TradeStatus.warningObligationsEnded`, the D6 table against `record_peers_warning`, client data retention | ADR-0004 D6, ADR-0001 D4 |
| ADR-0004 | Residuals of a client that erases data on `warningObligationsEnded` (non-monotonic reading, reorg deeper than `FINAL_DEPTH`) | D6 implementation note |
| ADR-0009 | Open point 13 binds any FSM that drives musigd | Open point 13 |
| ADR-0009 | The owner-only wallet directory and files | D2, INV-0009-41 |
| ADR-0009 | Behaviour changes of `SendToAddress` and `CloseTrade`; field registry rows for `TradeStatus` field 10 and the kept `CloseTradeRequest` field 3 | D5 |
| ADR-0008 | Effort decision on the BETA values, the date rule, release criteria 9 to 11 and the consent step criterion of bisq2 `activation.md` (cited by content, as that file has no number for it yet) | Open point 1 |
| ADR-0007 | Until a remainder receiver is ratified, the legacy donation addresses are not MuSig receivers, and the funds they hold are an operational matter (roles#80) | D7, Open point 4 |
| ADR-0007 | The bisq2 section on the legacy donation addresses is named as not written yet, the `FeeReceiverService` statement as a source search, and the marker as awaiting maintainer ratification | D7, Open point 4 |
| ADR-0005 | The limits of the payment refusal rule as the harness node answers them in a test, the take-back of every other RPC error answer; the release case of the abandon guard; the bisq2 commit for "no client sends swapTx" | D8, INV-0005-16, Implementation step 4 |
| ADR-0004 | The tested and the reasoned part of the daemon's answer after a deep reorg, and the named E2E tests | D6 implementation note |
| ADR-0009 | The mode change warning, the way forward when a mode cannot be set, the trust in a directory others could write; the -27 answer of `SendToAddress` and the bisq2 commit read | D2, D5 |
| ADR-0005 | The bound of a payment take-back (a retry from other coins can pay twice) and the question of narrowing the take-back codes | D8, Open point 16 |
| ADR-0004 | The Redirect reserve released at the same final spend, and the question of when to release it | D6 implementation note, Open point 13 |
| ADR-0004, ADR-0002, ADR-0005, ADR-0009 | The abort of a setup that `SignDepositTx` did not commit and the release of its coins by the new `AbortTradeSetup`, at `SETUP_TTL` and at a restart; the client contract of the call; the new reason `TRADE_COMMITTED`; the divergence of D5's record order; ADR-0004 Open point 10 answered with a proposal | ADR-0004 D5 implementation note, D7, INV-0004-04, Open point 10; ADR-0002 D2; ADR-0005 D7; ADR-0009 D3, D4, D5 |
| ADR-0008 | BETA and GA allow BTC/fiat markets only, DEV every market with a Bitcoin leg; GA altcoin markets stay excluded for now; the bisq2 code follows the GA half; why DEV may stay open | D1, INV-0008-07, Open point 12, Implementation note 1 |
| ADR-0008 | Bisq2 `take-offer.md` is cited by section, not by line | Context, Already stated by maintainers, Q4, D1, D4 |
| ADR-0008 | Where each D4 factor is read, the Bisq 1 signed witness system, the Fiat Payment Witness and burned BSQ not adopted, the read Discussion #4164 comments, the rejected Q4 option E, the questions to the owner, and the objection to a rate limit that passes when no oracle answers | D4, Q4, Already stated by maintainers, Open point 3 |
| ADR-0008 | Proposals#478 and bisq-musig#4 as inputs; no rail-specific rule until the tiers are ratified | Open point 3 |
| ADR-0002 | Proposals#297 and discussion #3582 as inputs, and what a per-market W would need | Open point 1 |
| ADR-0006 | Why Q6 option B does not exist on this contract, with the daemon tests of both directions, for an unmodified seller daemon | D7 |
| ADR-0006 A1 | `PreviewCustomPayoutTx` and the readjustment of the payout amounts to the actual fee before the signature | Amendments |
| ADR-0006 A2 | D1 in the daemon: the states and chain conditions in which a signature is taken | Amendments |
| ADR-0006 A3 | D5 order and storage: verify, store, queue, send, then close | Amendments |
| ADR-0006 A4 | Conflicting spends: `ConflictingCustomPayout` and `ConflictingSwap` | Amendments |
| ADR-0006 A5 | No new `TradeState` substates; Redirect receivers come from the client, also in the test-only driver | Amendments |
| ADR-0006 A6 | `TradeStatus.customPayout` and its `sendState`, whose last known submission outcome the trade record keeps across a restart (`TradeRecord.custom_payout_last_send`) | Amendments |
| ADR-0006 | Custom payout fee floor | Open point 10 |
| ADR-0009 | `BumpFee` in the replay table, error rows for the fee wire, `FEES_TOO_HIGH`, `DEPOSIT_RECLAIMING`, the proto field registry (`feeRateNegotiation`, `reserveShortfall`) and INV-0009-10 | D3, D4, D5, Executable invariants |
| ADR-0006, ADR-0008 | The D7 exclusion holds for a daemon that keeps its state (a restored seller is the A4 case), the devMode residual before the `GetInfo` report, criterion 8 of `activation.md` must list the consent step, an oracle quorum for a pass in Open point 3 (e) and its (b) lead-in, and the rule 7 scope of the `ProtocolSubStates.md` note | ADR-0006 D7, ADR-0008 D1, Open points 1 and 3 |
| ADR-0006, ADR-0004, ADR-0009 | The 60 s in which a `SignCustomPayoutTx` may make a new signature and what a status without a payout tells, with the premises; the status `unsettled`, what settles it, the restart that is needed and the one that does harm; API minor 1 and the required minor | ADR-0006 D4, ADR-0004 D7, ADR-0009 D3 and D5, Executable invariants of ADR-0004 and ADR-0006 |
| ADR-0004, ADR-0005 | No answer and no due tx of the engine waits for the commit of a chain fact: the commit rule, the restart that is needed and what does not wait for it with its limits, INV-0004-28; the reclaim that a restart can bring while the stop of the deposit clock is refused | ADR-0004 D3 and D7, ADR-0005 D4 and D7, Executable invariants of ADR-0004 and ADR-0005 |
| ADR-0004, ADR-0008, ADR-0009, ADR-0005 | A trade past the write-ahead marker stays until the daemon gives its word that nothing was committed (the status `aborted`, the answer `SETUP_ABORTED` of a step or the answer OK of `AbortTradeSetup`): the status `setup` is no such word, the abort call is made before the client gives the trade up, and the word of R1 may move it to `FAILED`; the mark that the Deposit Tx was seen in a block lives in one run, and the reclaim test binds "in one run" to the stop of the deposit clock | ADR-0004 D7 and INV-0004-28, ADR-0008 D6, ADR-0009 D3 R1 and INV-0009-13, INV-0005-26, the `AbortTradeSetup` and `depositDeadline` comments of `rpc.proto` |
| ADR-0004 | A stored row that cannot be read quarantines its own trade and no other (the setup row, the record in another trade's row, the number of a setup row, the outbox, the txid in the log, a row kept beside its tx queued anew, the child of a Redirect Tx queued anew, the Redirect reserve, the retry of an open, the answer for an unknown id): its coins, the trade id that is not known, what of it is still sent, and the faults that still fail the open of the store; the log says that the restart over a newer row loads no queued tx whose row cannot be read | ADR-0004 D3 implementation note, D5 implementation note, D7, INV-0004-14, INV-0004-16, the `TradeStatus` and `AbortTradeSetup` comments of `rpc.proto` |
| ADR-0009, ADR-0004, ADR-0006 | A call waits for the wallet at most 50 s from its arrival and is then refused with nothing done (with the text of the refusal); a setup sweep has one such limit and ends at its first refusal; the daemon logs how long a sync and a password change hold the wallet. What is bound, what is not, and what a client loses by it | ADR-0009 D3 and D4, INV-0009-42, ADR-0004 D5 and D7, ADR-0006 D4 |
| ADR-0005 | The chain driver sends every tx that needs no wallet first and waits for the wallet at most once per sync, 30 s, for the wallet work of all its trades, housekeeping alone included, checked again with the wallet held (with the format of one line and the test of a presigned Redirect Tx of another trade; review fixes: tests, the count of missed syncs and the hold in the log, docs, a derive dropped, a test anchor, a warning on a long housekeeping streak; housekeeping alone waits as other wallet work, which drops that warning); what a busy wallet still delays, that its wallet work has no progress guarantee under back-to-back holds, and the first sync after a restart, which is not covered | ADR-0005 D8 lock order, INV-0005-33 |
| ADR-0005, ADR-0004, ADR-0009 | After a restart the trade store loads without waiting for the wallet: the trades are served and watched and the outbox is resubmitted while the wallet is held, and the coin steps of the restart (the locks of queued child txs, the reserve holds, the release of aborted setups and the stray sweep) run first and once at the first trade-side use of the wallet, the chain driver's wallet work and the setup sweep included, reading the outbox and the trades as they are then (with the format of one line, a test with a row that does not load, the log of a hold that the stray sweep ends after a release); the trade store key is kept, zeroised on drop, from the wallet's open to its close; the stray sweep of a restart keeps a reserve hold that a queued tx spends; review fixes: tests, the kept key wiped where it lives at the close, the trade store keyed without unwiped copies of the key, the shared log text of a released hold, the store and the coin steps of a load set under one mutex, and the residual of a non-trade wallet call before the reconciliation named in INV-0005-34 and its effect on a trade past the deposit stated | ADR-0005 D7, D8, INV-0005-33, INV-0005-34, ADR-0004 D2, D3, D5, ADR-0009 D4, INV-0009-42 |
| ADR-0001 | Each peer partial signature is verified under the peer's key share and nonce before it is stored; the verification bullet, the rationale and the open point on the fake key forgery remark say so | Keys and tweaks at HEAD, Rationale, Open points |
| ADR-0003 | Accepted risk: the half-deposit fee prices each peer input by its script type and trusts the weight of its real witness; the deposit reclaim of ADR-0005 D7 is the backstop | D2, last bullet |
| ADR-0002 | A release whose commit failed keeps its tip, which a retry in the same run records as t_F, if its row may be on disk, and drops it if the commit provably wrote nothing; why, and the cost (a shorter wait for G, never a later SwapTx); a refused release records no tip; a release that read no tip and finds the kept one dropped meanwhile is refused for a retry | D4, Obligation bullet |
| ADR-0003 | The accepted risk on the peer's input weight also names the peer's option on the price while the DepositTx waits, the pinning that keeps the coins past `DEPOSIT_TIMEOUT_BLOCKS`, and a fee rate check at publish as a follow-up | D2, last bullet |
| ADR-0004 | A repeated commit that finds its row, and a repeated abort that finds its `aborted` row, writes it again so that it answers only after a sync; the load of the store syncs it before a trade call is answered from a row | D5 implementation note (Record), implementation note on a stored row in doubt (What settles it) |
| ADR-0005 | Sends through one compact block filter peer that drops under load: what the daemon answers and when it sends again, the peer count question, and the client's retry of a maybe-applied answer | Open point 17 |
| ADR-0004 | A load while the sync fails: a restarted daemon loads, watches and resubmits every trade, and serves no trade call until a sync succeeds, retried at most once per 5 s and by the chain driver alone where it runs; a setup abort that fails at the load leaves the setup aborted in memory with its coins locked until a retry writes it; what the driver still does from a row that is not durable yet; the residual of a failed fsync below SQLite | Implementation note on a stored row in doubt (A load while that sync fails, A residual below SQLite), D5 (Record) |
| ADR-0005 | A client cannot yet tell an unknown send outcome from a definite refusal, as only the message text names it; it retries every maybe-applied answer, and a typed outcome in the error detail is a follow-up | Open point 17 |

`git log -- concept/decisions/<file>` shows the history of each ADR. A ratification that reviews by commit needs the log of every ADR listed above.

ADR-0007 and ADR-0008 had no decision change since the reconciliation; their stale statements about the code were corrected later. The restart rule of provisional decision A6 of ADR-0006: the last known submission outcome of the custom payout (sent or refused) is stored in the trade record (`TradeRecord.custom_payout_last_send`, field 21 of `rpc/proto/trade_store.proto`), so after a restart `sendState` reads as before it, with an outcome of the running daemon first; before, the outcome was kept in the engine's memory only, and a restarted daemon reported `QUEUED`, or `SENT` once closed, until the next resubmission. The fixes of stale paths in ADR-0003, ADR-0004 and ADR-0006 and the wording on the refused `CloseTradeRequest.swapTx` in the ADR-0005 implementation plan were made on this branch after the reconciliation and change no decision.

## Topics split across ADRs

A topic that two or more ADRs decide in parts is settled only when every part is ratified:

| Topic | Parts |
|---|---|
| Redirect lock and the other locks | ADR-0001 D2 fixes the Redirect lock (1 block). ADR-0002 D2 sets the warning and claim locks and documents the race. |
| Conflicting and replaced transactions | ADR-0004 D6 owns the state side (`TradeErrorState`, edges, closure-type changes). ADR-0005 D2, D4 and D7 own the chain side (spend classes, reorgs, response selection). |
| Forced and custom closures | ADR-0002 D4 and D6 own the timing (`swap_due`, zones, unsupported closure types). ADR-0004 D4 and D8 own the durability and the key import. ADR-0005 D7 and D8 own the SwapTx broadcast and "seen on the network". ADR-0006 D5 owns the CustomPayoutTx commitment. |
| Penalty re-signing and fees | ADR-0001 D4 owns Penalty re-signing at broadcast time. ADR-0003 D1 to D4 own fee sourcing, agreement, CPFP and its funding. |
| Package relay and CPFP | ADR-0001 D6 (d) and (e) own the package rule and the TRUC Redirect. ADR-0003 D4 owns the CPFP child, the reserve and the escalation. ADR-0005 D6 supplies the broadcast path. |
| Builder hardening | Erroring write-once setters (ADR-0001 D3 (b) and INV-0001-14 for the signature inputs; the builder setters that ADR-0004 D7 and ADR-0006 D4 rely on) and the standard-weight check (ADR-0001 INV-0001-15). |
| Deposit amounts and the pot check | ADR-0008 D3 decides the deposit amounts. ADR-0006 D2 cites them for its pot check and decides nothing about them. |
| Fee bound of payouts | ADR-0003 D7 decides it. ADR-0006 D3 cites it and keeps the fee bound and the payout checks. |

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
