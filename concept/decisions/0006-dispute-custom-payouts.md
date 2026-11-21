# ADR-0006: Dispute and custom payouts: mediated custom payout, arbitration through the Redirect, payout validation and evidence

Status: Proposed (needs maintainer ratification). Date: 2026-11-17. Depends on: ADR-0001. Tasks: DR-01, DR-02, DR-12, DR-22, RP-17, DR-08; part of RP-07 (CustomPayoutTx commitment) (DR-04 is owned by ADR-0008 D3 and only cited by the pot check of D2; BT-21 is owned by ADR-0003 D7 and cited in D3).

## Context

This ADR settles the mediated custom payout (`SignCustomPayoutTx`, `CustomCloseTrade`), its validation and stall handling, and the arbitrator's role once the 2-of-2 is unresolvable and the escrow went to the burningmen (BM). Transactions, locks and the WarningTx response are ADR-0001's. Code was read, not built or run, at bisq-musig `feat/musig-completion` 54a56de (re-read at 41ba6e0, see the revision note) and bisq2 `feat/musig-completion` 2f866427ae, with dependencies at the `Cargo.lock` versions (bitcoin 0.32.102, bdk_wallet 3.1.0, miniscript 12.3.7). "Fails at HEAD" means expected from reading, not run. Chats and issues are cited as data. Notation follows ADR-0001 (BP, SP, messages E, F, G). The bisq2 specs `docs/specs/trade/mu_sig/mediation/custom-payout-settlement.md` and `custom-payout-interface.md` are cited as `settlement.md` and `interface.md`.

Revision note (cross-ADR reconciliation, 2026-11-17): this revision reconciles the ADR with ADR-0001 to ADR-0005 and ADR-0007 to ADR-0009; it is not a maintainer review. bisq-musig citations and HEAD statements were re-read at 41ba6e0 (WP-01 merged), so "HEAD" below means 41ba6e0 for bisq-musig. Changed: the task line (DR-04, BT-21), the HEAD facts on `close_trade`, `custom_close_trade` and the wallet that signs (Defect 1), the pot check and the not-buildable fallback (D2), the fee source citation (D3), `FINAL_DEPTH` by name (D5), the arbitrator's chain view and the source of the protocol version (D9), error reasons by ADR-0009 D3 name, INV-0006-01 and -08, and Open points 2, 5 and 8, with 9 added. No decision changed its option.

### Two dispute layers at HEAD

- Mediation is Java only. The mediator signs a `MuSigMediationResult` (contract hash, type, gross buyer and seller amounts) with no Bitcoin key. For every type except `NO_PAYOUT` the amounts add up to the pot (trade amount plus both deposits), with a floor of 5% of the trade amount per side (bisq2 `MuSigMediatorService.java:235-249`, `MuSigMediationPayoutResolver.java:33`).
- Arbitration on the Java side is a signed record. A trader can request it only from `MEDIATION_CLOSED` (`MuSigTradeDisputeService.java:101-108`). The arbitrator checks the mediation result's contract hash and signature but not its amounts (`MuSigArbitratorService.java:448-479`). Its result gives the trade amount and own deposit to one side, or is a `CUSTOM_PAYOUT` of at most the pot (`MuSigArbitrationPayoutResolver.java:62-114`). The trader verifies only signature and contract hash (`MuSigTradeDisputeService.java:414-433`). Nothing consumes the result, and no request carries on-chain evidence.
- Arbitration on the chain is the WarningTx followed by the peer's RedirectTx to the BM receivers (`concept/SingleTxOverview.md:144-153`). No RPC broadcasts either, and `close_trade` returns `UnsupportedClosureType` for those closures (`rpc/src/protocol.rs:842`). The receiver list comes from the client; bisq2 has only a hard-coded stub (`PartialSignaturesRequestUtil.java:26-42`).
- Both agent services start only in developer mode, because any peer can create a contract with its own traders and mediator (bisq2 87c95066ec, `docs/specifications/support/mu-sig-dispute-agents.md:8-20`).

### Custom payout at HEAD

| Step | Rust (`musigd`) | bisq2 |
|---|---|---|
| Build | Spends BP and SP through the deposit multisig leaf to the claim payout addresses fixed at setup. Only the seller's gross amount is passed: seller output = gross minus floor(fee/2), buyer output = BP + SP minus seller output minus fee, at 1182 wu; dust or underflow is an error (`protocol/src/transaction.rs:39,625-678`). The fee rate is taken from the request (`rpc/src/server.rs:433-434`), although the model holds the prepared rate agreed at setup (`rpc/src/protocol.rs:266`). | Passes the mediator's seller amount and a process-wide fee rate, default 10 sat/vB (`MediationResultAcceptedEventHandler.java:61-70`, `MuSigFeeRateProvider.java:24-40`); no rate is stored with the trade. |
| Sign | Sets amount and fee, builds, signs, then calls `update_state(CustomPayoutSigned)` (`rpc/src/server.rs:426-446`). Setters are write-once and silently ignore a second value (`protocol/src/transaction.rs:89`). `update_state` returns `Ok(false)` unchecked when the state is already at or above the target (`rpc/src/protocol.rs:234-237`). | Allowlist `DEPOSIT_TX_CONFIRMED`, `BUYER_INITIATED_PAYMENT`, `SELLER_RECEIVED_INITIATED_PAYMENT_MESSAGE`, serialized with the F boundary (`settlement.md:95-130`). Response checks: PSBT size and txid; the amount bounds are commented out (`MediationResultAcceptedEventHandler.java:117-130`) and two tests are `@Disabled`. |
| Finalize | `custom_close_trade` combines the peer PSBT, signs again, sets `TradeClosed(Custom)`, extracts the tx, returns it and logs a warning that it was not broadcast (`rpc/src/server.rs:448-465`; RD-19 is open for this path). | The first peer PSBT is kept, a different later one ignored (`MuSigCustomPayoutPsbtMessageHandler.java:81-92`). `CustomPayoutFinalizationEventHandler` calls the RPC when both PSBTs claim the same txid; the trade becomes `CUSTOM_PAYOUT_CLOSED_TRADE` (final). In all four protocols this event is the only way into that state. |

State facts (`protocol/src/state.rs:87-145`): `CustomPayoutSigned` is entered from `Deposit` or `BuyerReadyToRelease`. It leads to both Warning states, `TradeClosed(Custom)`, and for the buyer `TradeClosed(Forced)`, but not to `SellerReadyToRelease` or `TradeClosed(Cooperative)`. `TradeClosed(Custom)` is incomparable with both Warning states, so a trader closed by custom payout cannot record a WarningTx.

Seller-side drop (DR-08): in `SELLER_CONFIRMED_PAYMENT_RECEIPT` both seller protocols consume a peer custom payout PSBT without a handler (`MuSigSellerAsMakerProtocol.java:161-163`, test `MuSigProtocolTest.java:472-489`). A buyer in `CUSTOM_PAYOUT_SIGNED` logs and ignores a late message F (`PaymentReceivedMessage_F_AfterCustomPayoutHandler.java:37-41`).

### Defects at HEAD that this decision must close

All were found by reading; none is reproduced by a test.

1. The finalized custom payout is never verified, and finalization data from the peer is trusted. `Psbt::combine` copies the peer's `final_script_witness` into an empty slot and extends `tap_script_sigs` and `tap_scripts` with the peer's entries, replacing an own signature under the same key (bitcoin `src/psbt/map/input.rs:377-404`). Nothing then checks a taken value: the BDK signer and the miniscript finalizer skip a finalized input (bdk_wallet `src/wallet/signer.rs:331-335`, miniscript `src/psbt/finalizer.rs:441-445`), the live `TradeModel` signs through the BMP wallet that `MusigImpl` passes per call since WP-01 (`rpc/src/server.rs:453-457`), whose handling of an input that already carries peer finalization data was not re-read at 41ba6e0 (the `cfg(test)` mock wallet builds the witness from whatever signatures are present, `protocol/src/mocks.rs:120-150`), and `extract_signed_tx` checks only that witnesses exist (`protocol/src/psbt.rs:301-310`). Attack: a modified client sends a PSBT with invalid finalization data; the victim's daemon closes on an invalid transaction and cannot record the attacker's later WarningTx, whose claim takes the whole escrow. INV-0006-01 re-establishes this against the BMP wallet path. One related panic is gone at 41ba6e0: the wallet's `sign()` returns `SignerError::MissingWitnessUtxo` for a PSBT input without `witness_utxo` (`wallet/src/bmp_wallet.rs:1197-1204`), which matters because the peer's PSBT is untrusted input.
2. The custom payout pot differs from the mediator's. Setup passes fixed 30,000 sat deposits (`NonceSharesRequestUtil.java:45-53`), the mediator uses the contract's `CollateralOption`, Rust derives the buyer output as the remainder, and the bound checks are disabled (DR-04, `settlement.md:245-249`).
3. `SignCustomPayoutTx` is neither atomic nor state-checked before it signs. (a) The seller amount is stored before the fee rate is validated, and a later call with other values silently signs the first split (bisq-musig#204). (b) After a dust or underflow error both values stay set, so every retry fails. (c) The wallet signs before the transition is checked, and in the states above `CustomPayoutSigned` (Warning states, `TradeClosed(Forced)`, Redirect and Claim closures) `update_state` reports success; only a later access check withholds the PSBT.
4. The fee rate is a process-wide default, so two clients with different settings build different transactions and the settlement stalls (`settlement.md:234-239`).
5. A closed but unconfirmed custom payout signals RBF (ADR-0001 INV-0001-07). After the warning lock a WarningTx with a CPFP child can replace it, and the trader in `TradeClosed(Custom)` cannot record that (the gap ADR-0001 D3 (e) names for `TradeClosed(Forced)`).
6. A nonzero arbitration result needs no proof that the escrow reached the BM, that its amounts match the contract, or that the requester is a party of the on-chain trade it names. The identifiers such a proof starts from are not kept: bisq2 receives `ContractualTxIds` (deposit, Warning and Redirect txids) at setup but never persists them, and `MuSigTrade.depositTxId` is the placeholder "TODO depositTxId" (`MuSigTrade.java:58`).
7. bisq2 sends its own PSBT although it holds a peer PSBT for a different txid; it only logs a warning (`MediationResultAcceptedEventHandler.java:87-102`, documented in `settlement.md:237-239`).
8. bisq2 lacks paths for outcomes the daemon must report. An exception from either RPC moves the trade to the final `FAILED` although the daemon may have signed (`interface.md:276-281`), and a first signer whose peer finalizes without sending its PSBT never reaches `CUSTOM_PAYOUT_CLOSED_TRADE`.

## Already stated by maintainers

- stejbac, bisq2 bce3b2a0f5 (2026-07-03), which added both RPCs: the fee rate "needs to be agreed with the trade peer in advance, or say just use the 'preparedTxFeeRate' parameter agreed at the trade start"; the first trader's Rust service "should then pick it up from the network and automatically close the trade"; the construction is "single shot" "(though it should be possible to change this)".
- stejbac, bisq2#4888 comment 5073498878 (2026-07-24): the interface assumes "only that the payout split and tx feerate are fixed and immutable, with both sides matching". The second trader closes "there and then". "the gRPC methods should be idempotent, with exactly the same signed Custom Payout Tx produced and broadcast regardless of the order", and duplicate broadcasts "should not result in an error".
- The merged bisq2 specification (KimStrand, PR #4987, merged by HenrikJannsen, a4113aaa7a): a payout result distributes the full pot (`settlement.md:224-228`); the PSBT message is the only positive response (`interface.md:91-97`); a successful `CustomCloseTrade` means the backend "accepted that transaction for broadcast or reported that the identical transaction was already known" (`:71-76`); "Java does not reproduce service-side fee or script-specific dust calculations" (`settlement.md:251`); the prepared rate is "a temporary implementation assumption" and the fee source is deferred (`:235,343`); stalls and rejections change nothing automatically (`:313-316`).
- stejbac, Matrix chat 2026-08-21, on the race where the buyer accepts a custom payout while the seller completes the trade:
  - 13:17: once a Custom Payout PSBT is signed and released, "the Custom Payout Tx could appear at any time".
  - 13:21: the signer can still broadcast a WarningTx, and seeing the Custom Payout Tx moves it from `CustomPayoutSigned` to `TradeClosed(Custom)`.
  - 13:26: "there's no possibility of a cooperative closure once either side has signed a Custom Payout PSBT".
  - 13:33: a seller holding the buyer's PSBT should not force close, but the buyer cannot stop it, "so the buyer has to watch for the Swap Tx even after signing".
  - 13:41: if the buyer signs before starting the fiat payment, the seller must accept or escalate by broadcasting its own WarningTx.
- stejbac, bisq-musig#204 comment 5768366737 (2026-09-21): parameters are "write-once by design"; erroring setters are "a bit awkward and I'm not 100% sure it's the most principled approach, though it likely is"; the best fix is "to make all the write-once setters return an error if retried with inconsistent values, rather than attempt to make the API fully transactional"; protocol and `rpc::server` changes go through them.
- ChrisSon15, `concept/SingleTxOverview.md:144-153`: after the RedirectTx an arbitrator can "look on the problems and reimburse the traders based on the case".
- HenrikJannsen, proposals#456 comment 2226815430 (2024-07-13), on ChrisSon15's concept proposal for this protocol, which then had an arbitrator signature on the outputs: a third party "in partial control of users funds" causes legal and regulatory risks "and we prefer to avoid that".
- KimStrand, arbitrator specification (bisq2 `support/.../arbitration/mu_sig/specification.md:175-183`, e50b1e5381, merged by HenrikJannsen in #4709): `CUSTOM_PAYOUT` payouts "may add up to less than `totalPayoutAmount`"; the resolver test encodes it. No maintainer comment on the rule is recorded.
- HenrikJannsen, 87c95066ec (2026-10-11), `mu-sig-dispute-agents.md:24-30`: the agents stay in developer mode until the arbitrator requires an authorized bonded mediator other than the traders and the arbitrator, and the other trader confirms the contract hash.

## Decision drivers

1. Fund safety. No message, signature or state change may let a peer, mediator or modified client take funds, or make an honest trader stop answering a confirmed WarningTx (ADR-0001 driver 1). A signature for one payout must not be usable for another.
2. No agent in the funds path. Dispute agents sign instructions and hold no key in any script. This is this ADR's driver, built on HEAD and on the preference HenrikJannsen stated in 2024.
3. Fail closed, as early as possible: before the daemon signs where the failure can be known then, otherwise before a signature leaves the trader's own processes.
4. Liveness without the peer. A stalled or hostile peer can delay a trader but never strand its funds; the exit is the WarningTx path of ADR-0001.
5. Small, testable changes, one owner per parameter, RPC schemas unchanged where possible. MuSig is developer-mode only, so versioned wire changes are acceptable.

## Options considered

### Q1 Signing order and binding (DR-01 questions 1 and 2)

- A: both traders exchange acceptance first, then sign (bisq2#4888 body). Con: an extra round, and one signer still releases first.
- B: each trader signs on its own acceptance; the result-bound PSBT message is the acceptance (merged flow). Pro: works with an offline peer. Con: a released signature cannot be revoked.
- C: the mediator collects both PSBTs. Con: an agent in the transaction path.

### Q2 Fee rate and split (DR-01 question 3)

- A: the prepared rate agreed at setup. Pros: the daemon holds it; no wire change. Con: days to weeks old; a stale rate needs CPFP.
- B: a rate in the signed mediation result. Pro: current. Cons: wire change; the mediator influences the fee.
- C: each client's live setting (HEAD), or a per-payout negotiation. Cons: Defect 4, or another message round.

### Q3 Readjusting a custom payout (RP-17)

- A: single shot; a conflicting retry is an error and a failed request leaves no state. Pro: at most one custom payout signature per trade.
- B: allow re-signing with a new split or rate, or only a new rate. Con: the peer keeps every signed version and broadcasts the one it prefers; for the rate alone there is no gain over CPFP.

### Q4 Finalization, broadcast and completion (DR-01 question 5, DR-02)

- A: HEAD. Con: Defects 1 and 5.
- B: verify only the peer's signatures, finalize and verify locally, persist, broadcast, then close; keep watching BP and SP until the spend is final. A trader that did not finalize closes when the tx confirms. Pro: closes Defects 1 and 5. Con: the traders close at different moments.
- C: as B, but both close only on confirmation. Pro: one rule; the unconfirmed window uses the existing edges to the Warning states. Cons: departs from HEAD and from "there and then"; a reorg still needs a closed-but-responding state.

### Q5 Payout validation (DR-12 first part; the pot check of DR-04 is owned by ADR-0008 D3)

- A: after the RPC, each returned output at most its gross amount (the commented code). Con: bounds neither fee nor pot.
- B: after the RPC, exact equality with the 1182 wu constant in Java. Con: copies the daemon's arithmetic against `settlement.md:251`. Like A, it runs after the daemon signed.
- C: pot equality in Java before the RPC, every transaction check in the daemon before it signs, and a post-check without weight, rounding or dust constants. Pro: fails before signing; one owner of the arithmetic.

### Q6 Peer PSBT reaching a seller after message F (DR-08)

- A: drop it (HEAD, tested). Pro: one exit for an honest seller. Con: does not bind a modified seller.
- B: store and sign it. Con: an honest client would choose between two outcomes after confirming the payment.

### Q7 Stalled, rejected or mismatching custom payout (DR-02)

- A: wait, or a timeout that posts the WarningTx. Cons: no exit, or an automated irreversible step.
- B: the user may post the own WarningTx after the warning lock.

### Q8 Arbitration mechanics when the 2-of-2 is unresolvable (DR-22)

- A: execute the result as a custom payout. Con: needs the missing second signature.
- B: WarningTx, RedirectTx to the BM, reimbursement outside the trade's transactions. Pro: needs neither the peer nor an agent key. Con: needs evidence (Q9).
- C: an arbitrator key in the escrow scripts. Con: disfavoured by HenrikJannsen ("we prefer to avoid that") and absent from HEAD.

### Q9 Evidence and gating of an arbitration payout

- A: the mediation result only (HEAD). Con: Defect 6.
- B: a confirmed Redirect, checked by the arbitrator on chain: structure, BM receivers, amounts, a cap by what the BM received. Con: it does not bind the Redirect to the requester.
- C: B plus identifiers reported or co-signed by both traders. Cons: a veto for the loser; both parties of a fabricated contract can report a stranger's Redirect.
- D: B plus a proof by each payee that it controls a key the trade's on-chain transactions commit to. Pro: binds the claim without the peer. Con: no such proof exists yet.

### Q10 Undistributed funds in an arbitration result (DR-12 second part)

- A: allow buyer plus seller below the pot. Pro: specified and tested at HEAD. Con: where the remainder stays is undefined.
- B: require the full pot. Con: cannot penalise the loser.

## Decision

Markers as in ADR-0001: "follows maintainer position (settled)", "follows maintainer position (contested)", "new proposal". Every bullet needs ratification.

### D1 Signing order and binding: Q1 option B

- A trader signs on its own acceptance; its result-bound `MuSigCustomPayoutPsbtMessage` is the acceptance; rejection is explicit and one-way. Marker: follows maintainer position (settled) (stejbac 5073498878; `interface.md:91-128`).
- Binding stays: the P2P message carries the mediation result hash and the txid; the RPC is selected by `tradeId`. Marker: follows maintainer position (settled) (`interface.md:78-87`).
- Java send conditions stay: the allowlist and its serialization with the F boundary. Marker: follows maintainer position (settled) (`settlement.md:95-130`).
- Rust send conditions: `SignCustomPayoutTx` signs only when the state is exactly `Deposit` or `BuyerReadyToRelease` (an explicit match, not `update_state`), the DepositTx is confirmed in the daemon's chain view, and BP and SP are unspent, all checked before the wallet is asked. In `CustomPayoutSigned` and `TradeClosed(Custom)` it only replays (D4); in every other state it is refused. Marker: new proposal (Defect 3 (c); chain view from ADR-0005).
- If a stored peer PSBT names another txid than the local signing response, bisq2 stores the local PSBT, sends no message and shows the mismatch; the exit is D6. Marker: new proposal (Defect 7); it changes `settlement.md:237-239`.
- Named residual risk: a released signature cannot be revoked, and the peer can complete the payout while BP and SP are unspent. A buyer who signs after starting the fiat payment gives a seller who then receives it the choice between the mediated split and the normal completion, and a modified seller takes the better one. No handling of message F removes this, because such a seller withholds F. The client says so before a buyer accepts in `BUYER_INITIATED_PAYMENT`. Marker: the risk follows maintainer position (settled) (the window of `settlement.md:95-114`; stejbac 13:33); the warning is a new proposal. Narrowing the window is Open point 3.

### D2 Payout eligibility and validation: Q5 option C

- Only a mediation result whose type is not `NO_PAYOUT` and whose gross amounts add up to exactly the contract pot reaches `SignCustomPayoutTx`; no arbitration result ever does. Marker: follows maintainer position (settled) (`settlement.md:224-228`). The RPC takes only the seller amount, so a shortfall would silently go to the buyer.
- Before the RPC, bisq2 also requires that the amounts it passed to the daemon at setup, after the fee mapping of ADR-0007 D2, add up to the contract pot: (B + f_b) + (T - f_b) + S = B + S + T, with B and S from `MuSigSecurityDeposits.compute(contract)` (ADR-0008 D3, the single owner of DR-04) and T the contract's trade amount. The check names no literal sat value; checks against the chain use the mapped musigd values and checks against the contract use B, S and T (ADR-0007 D2). BP is the trade amount plus the buyer deposit and SP the seller deposit (`protocol/src/transaction.rs:318-325`), so BP + SP then equals the mediator's sum, and Defect 2 is refused before the daemon signs. Marker: new proposal. A build without ADR-0008 D3 still passes fixed deposits of 30,000 sat each at setup, so there the check refuses every trade whose contract deposits differ. That fail-closed interim ends when ADR-0008 D3 lands and must not reach a release.
- The daemon owns every check on the transaction and runs it before it signs (D3, D4): dust, underflow and fee rate. Java computes no fee and no dust limit. Marker: follows maintainer position (settled) for Java (`settlement.md:251`); the daemon's checks before signing are new proposals.
- After the RPC, as defence in depth, bisq2 checks the response before it stores or sends anything. With f_b and f_s the proposed gross amount minus the returned output of buyer and seller: f_s is not negative, f_b - f_s is 0 or 1, and f_b + f_s is within D3's fee bound. This restores the two commented checks and pins split and outputs without a weight, rounding or dust constant in Java; `MuSigCustomPayoutValidation` owns the rule. A conforming daemon never fails it. If it fails, nothing is stored or sent; the daemon is then already in `CustomPayoutSigned`, and the exit is D6. Marker: follows maintainer position (settled) for restoring the bounds (`settlement.md:245-249`); the form is a new proposal. bisq2 trusts its own daemon's response fields and does not parse the PSBT.
- When the daemon refuses a result as not buildable (reason `PAYOUT_NOT_BUILDABLE`, ADR-0009 D3: an output would be dust or negative after its fee share), bisq2 records no acceptance, keeps the trade state and shows the reason. It can happen for a result within the mediation floor: at small trade amounts 5% of the trade amount is below the fee share plus dust (ADR-0008 INV-0008-06 tests the most skewed split and records where it stops building). The explicit fallback, instead of a dead end, is a new result in which the mediator merges the sub-dust amount into the other side's payout (Open point 9). The other exits are rejection with an arbitration request (`MuSigTradeService.java:618-638`), the normal trade flow, or D6. Marker: new proposal.
- The arbitrator re-validates a mediation result's amounts with the mediator's resolver, and the trader an arbitration result with the arbitrator's. Marker: new proposal (DR-12).

### D3 Fee rate and split: Q2 option A

- One fee rate applies to a trade's custom payout. It is fixed before the first signature and equal for both traders, and the daemon signs with no other value. Marker: follows maintainer position (settled) for the requirement (stejbac 5073498878); enforcing it in the daemon is a new proposal.
- Source: ADR-0003 D7 is the single owner of BT-21 and decides Q2 option A, the prepared rate persisted at setup. This ADR cites that decision and keeps only the fee bound and the payout checks. The daemon builds with the prepared rate it stored at setup and returns `FEE_RATE_MISMATCH` (ADR-0009 D3) when the request's `feeRate` differs; bisq2 sends the rate it persisted for that trade, never a process-wide setting. Marker: as ADR-0003 D7, follows maintainer position (contested) (stejbac bce3b2a0f5 names it as one of two ways; the merged spec reserves the production source, `settlement.md:235,343`). With a mediator-signed rate (Q2 B) the request would carry that rate, checked against ADR-0003's floor and cap, and nothing else here would change (Open point 2).
- Fee bound: at the agreed rate the fee of 1182 wu is below the WarningTx plus ClaimTx fees, which ADR-0003 D2 limits at setup to `PRESIGNED_FEE_BUDGET_BPS` (5%) of BP + SP. D2's post-check uses that share of the pot. Marker: new proposal (ADR-0008 expects this ADR to bound that fee).
- The split stays: the seller pays floor(fee/2), the buyer the rest. Marker: follows maintainer position (settled) (HEAD, bce3b2a0f5).
- A payout whose rate is too low is bumped by CPFP from the trader's own output; nobody re-signs. Marker: new proposal (mechanics in ADR-0003 and ADR-0005). Below the mempool minimum this needs package submission, which no backend has been verified for (ADR-0001).

### D4 Single shot: Q3 option A

- At most one custom payout signature per trade is ever produced. Marker: follows maintainer position (settled) (bce3b2a0f5; #204 closed as intended).
- A retry with different parameters is a typed error. Marker: follows maintainer position (settled) (stejbac #204 comment 5768366737, with the hedge quoted above; not implemented; as in ADR-0001 D3 (b)).
- A retry with identical parameters returns the stored PSBT and txid; the daemon does not sign again. Marker: new proposal (the idempotency of stejbac 5073498878).
- A request that fails changes nothing. The handler checks the state, D1's preconditions and the rate, and builds the unsigned transaction from local values (dust, underflow) before any setter runs or the wallet signs. Marker: new proposal (Defect 3). It clones no model, but goes further than the fix stejbac preferred (Open point 1).
- No readjustment is added. Marker: follows maintainer position (settled) for single shot at HEAD; not taking up the aside of bce3b2a0f5 is a new proposal (Open point 1). Fund-safety reason: every further signed version is a payout the peer can still broadcast.

### D5 Finalization and completion: Q4 option B

- `CustomCloseTrade` never combines an untrusted PSBT. It parses the peer PSBT (at most 4,096 bytes), requires an equal unsigned tx, and takes only the peer's two `tap_script_sigs` (peer multisig script key, deposit leaf hash, one per input, default sighash), each verified against the script-path sighash it computes from BP and SP. All other fields are ignored. It then finalizes locally and verifies the complete transaction (expected leaf and control block per input, both signatures valid) before any state change. Marker: new proposal (Defect 1).
- Success means the exact finalized transaction was accepted for broadcast or is already known; both traders may call it, and a second call is not an error. Marker: follows maintainer position (settled) (`interface.md:71-76`, stejbac 5073498878). The order inside the call is verify, persist the signed tx (ADR-0004), broadcast (ADR-0005), then set `TradeClosed(Custom)`. Marker: new proposal.
- Both traders produce the same signed tx, byte for byte, in either call order. Marker: follows maintainer position (settled) (stejbac 5073498878). Each own signature is therefore created once and stored; the second signing pass (`rpc/src/server.rs:456-457`) never replaces it.
- Closing rule. A trader whose `CustomCloseTrade` succeeded is in `TradeClosed(Custom)` from then on. Marker: follows maintainer position (settled) (HEAD; "there and then"). A trader that did not call it moves there from `CustomPayoutSigned` when the custom payout txid has one confirmation. Marker: follows maintainer position (settled) for the transition (stejbac 13:21); the threshold is a new proposal that applies ADR-0001 D6 (c). The difference is deliberate: the first transition is caused by the trader's own call, like the forced closure of ADR-0001 D3 (e), while D6 (c) governs observed transactions.
- A closed custom payout stays watched until a spend of BP and SP is final at ADR-0005 D4 `FINAL_DEPTH`; a WarningTx that confirms instead is answered as ADR-0001 D6 (c) requires. Marker: new proposal (the representation is the `TradeClosed(Custom)` row of ADR-0004 D6).
- bisq2 closure paths. Marker for all three: new proposal (Defect 8); they change `interface.md:276-283`.
  - A chain event "custom payout confirmed" from the daemon moves `CUSTOM_PAYOUT_SIGNED` to `CUSTOM_PAYOUT_CLOSED_TRADE`. The event and a peer PSBT may arrive in either order; the later one changes nothing.
  - No daemon error from either RPC moves the trade to `FAILED` (general rule: ADR-0009 D3). A peer PSBT the daemon rejects as invalid is discarded, so a valid one for the same txid can still be stored; the trade stays `CUSTOM_PAYOUT_SIGNED`, with rejection and D6 available.
  - `CUSTOM_PAYOUT_CLOSED_TRADE` does not end the daemon's watch. Until the payout is final the client shows it as unconfirmed, asks the user to stay online, and still shows a later WarningTx event.
- No final-publication P2P message is added. Marker: follows maintainer position (settled) (`interface.md:130-135`).
- Named residual risk: the offline trader of ADR-0001 D4 also exists in `TradeClosed(Custom)`. While the payout is unconfirmed and the warning lock has expired, the peer's WarningTx can replace it, and a trader who is offline for the claim window loses the escrow. The payout is version 2 without an anchor, so the peer can also hinder the trader's CPFP with descendants of its own output. Marker: new proposal; acceptable only within ADR-0008's trade limits.

### D6 Stall, rejection and mismatch: Q7 option B

- Nothing changes the payout automatically, and no timeout signs or broadcasts anything. Marker: follows maintainer position (settled) (`settlement.md:313-316`).
- A trader whose custom payout stalls, whose peer rejected, or whose txids do not match escalates by broadcasting its own WarningTx once the warning lock has expired. Marker: follows maintainer position (settled) (stejbac 13:21 and 13:41). The client offers the action from that height on and shows the height before. Marker: new proposal. It is also the seller's recovery in `CustomPayoutSigned` (the "seller-side recovery gap" of `settlement.md:351-352`).
- A trader that released a custom payout signature keeps watching BP and SP while both are unspent: the custom payout can appear at any time and, for a buyer that signed after message E, a SwapTx too. Marker: follows maintainer position (settled) (stejbac 13:17 and 13:33).
- The answer to a peer's confirmed WarningTx is automatic. Marker: follows maintainer position (settled) as cited in ADR-0001 D6 (c).
- Restart: the signed PSBT is durable before it is returned (ADR-0004 D4), so a repeated `SignCustomPayoutTx` returns the same PSBT (D4), after ADR-0004's reconcile step. This closes the ambiguity of `interface.md:285-287`. Marker: new proposal.

### D7 Peer PSBT after message F: Q6 option A

- The seller in `SELLER_CONFIRMED_PAYMENT_RECEIPT` keeps dropping a peer custom payout PSBT. Marker: follows maintainer position (settled) (HEAD and its test; `settlement.md:268-270`). The race can only start after message E, so an honest seller holds the completed swap signature and exits by the SwapTx of ADR-0001 D3 (e), the outcome of the trade both started. The drop does not bind a modified seller; that case is D1's residual risk.
- The buyer in `CUSTOM_PAYOUT_SIGNED` keeps ignoring message F for closure: no message G, no cooperative closure. Marker: follows maintainer position (settled) (stejbac 13:26; HEAD).
- Not decided: whether the buyer verifies and keeps the key share from a late message F (Open point 4).

### D8 Arbitration mechanics: Q8 option B

- On chain, arbitration is the WarningTx followed by the warned trader's RedirectTx to the BM; without it the poster's claim pays the poster. Marker: follows maintainer position (settled) (`concept/SingleTxOverview.md:144-153`, ADR-0001 D6 (c)).
- The arbitrator holds no key in any script and signs no transaction. Marker: follows maintainer position (settled) (HEAD scripts; `concept/SingleTxOverview.md:146`; HenrikJannsen 2024-07-13).
- The `MuSigArbitrationResult` is a reimbursement instruction paid outside the trade's transactions. Marker: new proposal (a reading of `concept/SingleTxOverview.md:146`); who pays and how is Open point 5.
- The Rust `TradeState` gets no arbitration substates: a redirected trade ends in a Redirect closure, and the arbitration process lives in the Java dispute states. Marker: new proposal.

### D9 Evidence and gating: Q9 options B and D

- bisq2 persists the `ContractualTxIds` of each trade when setup returns them and sets the real deposit txid. Marker: new proposal.
- An arbitration request carries the requester's deposit, Warning and Redirect txids. The trade's protocol version, which ADR-0007 D8 (c) needs, comes from signed data in the `Contract` that the request already carries (bisq2 `support/src/main/proto/support.proto:179`): the new `MuSigContract` field `tradeProtocolVersion` (field 11, ADR-0009 D5 field registry), which is the trade's pinned version (ADR-0008 D5). The offer's field of that name is excluded from the contract hash (`@ExcludeForHash`, bisq2 `offer/src/main/java/bisq/offer/Offer.java:74-76`) and is not evidence. No unsigned version field is added to the request. No report from the other trader is required: the arbitrator walks the chain from the deposit txid, and a differing report is an issue for it to weigh, not a block. Missing evidence means a zero payout. Marker: new proposal (wire change).
- The arbitrator may sign a nonzero payout only when all of the following hold, each checked with its own chain view and data; otherwise both payouts are zero. The chain view is the arbitrator's own musigd in watch-only mode through `GetTxStatus` (ADR-0005 D9; ADR-0008 D5 lets arbitrator nodes run it), with the arbitrator's own Bitcoin Core node as backend where it has one. Confirmation data supplied by a trader is never accepted. Until that source exists the gate is closed: no nonzero arbitration payout. Marker: new proposal.
  1. A RedirectTx is final at ADR-0005 D4 `FINAL_DEPTH` and spends output 0 of a WarningTx that spends both payout outputs of the named DepositTx.
  2. The Redirect's receiver outputs equal the list the arbitrator recomputes itself (ADR-0007 D8 (c), INV-0007-12).
  3. The values of BP and SP equal the contract's.
  4. Buyer plus seller payout is at most the sum the Redirect paid to the receivers, and at most the contract pot.
  5. Each payee has proven control of a key the trade's on-chain transactions commit to, in a statement covering the contract hash and the payee. Without it, the parties of any contract, also a fabricated one, can claim a stranger's Redirect. A candidate is a signature by the wallet key of the WarningTx or RedirectTx anchor (ADR-0001 INV-0001-10). HEAD has no such proof.
  6. No other case has used that deposit txid.
- The gate gets no work item before Open point 5 (the reimbursement mechanism and item 5) is decided, ADR-0007 is ratified and the chain source above exists. Until then no arbitration result is paid. Marker: new proposal.
- The conditions of `mu-sig-dispute-agents.md:28-29` stay prerequisites for leaving developer mode. Marker: follows maintainer position (settled) (HenrikJannsen 87c95066ec).
- Not decided: arbitration without a mediation result (Open point 6).

### D10 Undistributed funds: Q10 option A

- An arbitration `CUSTOM_PAYOUT` may pay buyer plus seller less than the pot, never more. Marker: follows maintainer position (settled) (HEAD resolver and test; merged specification e50b1e5381; no other position is recorded).
- The fixed types pay the losing side nothing, and D9 caps every result by what the BM received. What is not awarded is not paid out. Marker: new proposal; where it stays depends on Open point 5.

## Rationale

Defect 1 decides most of D5. Java delegates the authoritative check to `CustomCloseTrade`, and the daemon delegates it to library code that keeps the finalization data it is given. Verifying the final transaction, instead of sanitizing fields one by one, fails closed against every variant of the attack. Taking only the peer's two signatures and storing the own ones makes the result independent of the call order.

D2 to D4 move every failure in front of the signature. The pot is the only input the daemon cannot check from the RPC, so Java checks it before the call. Everything else is checked by the daemon before it signs and without leaving state, so a refused request costs nothing.

D1 and D7 name what option B costs: a released signature is an option for the peer until BP or SP is spent. The buyer's protection against a seller who was paid is not to accept a split that returns funds to the seller once the payment is on its way.

D8 to D10 keep the arbitrator out of the funds path. An arbitration result is then a claim on funds outside the trade, and D9 guards against paying for an escrow that never reached the BM, paying more than arrived, paying twice, or paying someone who was not in the trade. The last needs a proof HEAD lacks, so the gate stays closed. A second report from the peer would add a veto, not evidence.

## Consequences

### Other ADRs

- ADR-0001: no change. This ADR relies on D3 (e), D4, D6 (c) and (e), INV-0001-07, INV-0001-10 (P2TR claim payout addresses, which are the custom payout addresses; anchors from the broadcaster's wallet) and INV-0001-12.
- ADR-0002: D6's earliest escalation height is the warning lock.
- ADR-0003: owns the fee source (its D7, as D3), the persisted per-trade rate in bisq2, floor and cap, the setup budget, and CPFP for the CustomPayoutTx outputs.
- ADR-0004: persists the custom payout builder, PSBT and signed tx before they leave the process (its D4) and represents "closed, still responding" for `TradeClosed(Custom)` (its D6). Its gates must leave D6's escalation and, once a trade is reconciled, D4's replay possible.
- ADR-0005: DepositTx confirmation, BP and SP spend checks, the `CustomPayout` spend class, `FINAL_DEPTH`, broadcast with an "already known" outcome, a daemon that acts without a connected client, the chain event for bisq2, the arbitrator's chain query `GetTxStatus` (its D9), and the Rust side of DR-22 (Warning and Redirect broadcast and closure).
- ADR-0007: the receiver list and the check of its D8 (c). It expects a snapshot that stays retrievable for open disputes and the protocol version from signed data, which is `MuSigContract.tradeProtocolVersion` in the signed contract (D9).
- ADR-0008: the contract-derived deposits (its D3, the single owner of DR-04), and its INV-0008-06, which tests the most skewed split that the mediation floor allows and records where it stops building (its Open point 2).
- ADR-0009: the typed error carrier and the rule that no daemon error after the deposit moves a trade to `FAILED` (its D3). D4 and D5 are the replay definitions its D4 asks for. It expects a dispute path for a trade parked by a daemon problem; this ADR has mediation and D6, which both need the daemon's keys, and nothing for lost keys.

### Proto and wire

- No `rpc.proto` schema change. Typed error reasons, named in the ADR-0009 D3 table: `ILLEGAL_STATE` (state not allowed), `CONFLICTING_REPLAY`, `FEE_RATE_MISMATCH`, `PAYOUT_NOT_BUILDABLE` and `PEER_PSBT_INVALID`.
- bisq2 `support.proto`: `MuSigArbitrationRequest` gets an evidence message as field 9 (1 to 8 are released in v2.1.15). The type lives in `support`, because `trade` depends on `support` and not the reverse (`trade/build.gradle.kts:17`). Its txids are validated as 64 hex characters. In Java it is an `Optional`; absent means a zero payout, never a placeholder. Whether it is excluded from equality like `requester` and `peer` is decided with the field.
- bisq2 `trade.proto`: `MuSigTrade` gets the persisted `ContractualTxIds` as optional field 4 (1 to 3 are released). Both numbers are recorded in the ADR-0009 D5 field registry.
- An old arbitrator ignores the new field and an old trader sends none; both end in a zero payout. No migration is needed in developer mode.

### bisq2

- Implementation notes 3 and 4. The two specifications change where D1, D2 and D5 say so. The DR-08 transitions stay.

### Migration and rollback

- No production trades exist. Each work item is revertible on its own; D4 and D5 only make the RPCs stricter. D9's gate stays closed.

## Executable invariants

Layers as in ADR-0001: unit (Rust crate, or Java; the mock wallets are `cfg(test)` fixtures of the protocol crate since WP-01, so rpc-level tests use a test `ProtocolWalletApi` or a real BMP wallet), regtest (bitcoind through `testenv`), runtime (production code also checks and fails with a typed error). Tags, all from reading, not run: "fails at HEAD", "new" (no such behaviour yet), "guard" (expected to hold at HEAD). INV-0006-09, 10 and the chain parts of 07, 11 and 15 need ADR-0005's chain mock; the restore case needs ADR-0004; INV-0006-06 and 07 need DR-04's setup fix.

- INV-0006-01 (unit, rpc; runtime; fails at HEAD except the unsigned-tx case): `CustomCloseTrade` returns a typed error, stays in `CustomPayoutSigned` and returns no tx when the peer PSBT has any of: a `final_script_witness` or `final_script_sig`; a `tap_script_sigs` entry under the own key; a peer signature that does not verify for the locally computed sighash, or has an explicit sighash type; an added `tap_scripts` entry; a different unsigned tx; more than 4,096 bytes. It runs with a test `ProtocolWalletApi` and with the BMP wallet that the live path uses since WP-01.
- INV-0006-02 (unit, rpc; regtest; new): for both call orders and either role first, both `CustomCloseTrade` calls return byte-identical transactions. The txid is the one `SignCustomPayoutTx` returned, both inputs verify under the deposit leaf with `Prevouts::All` of BP and SP, each witness carries the signatures the two `SignCustomPayoutTx` calls returned, and a repeated call returns the same bytes without error. Regtest: the transaction passes `testmempoolaccept` and confirms, and a copy with one witness signature altered is rejected.
- INV-0006-03 (unit, rpc; runtime; fails at HEAD):
  - A request with an out-of-range fee rate, or a seller amount that makes an output dust or underflows, fails and leaves the builder empty; a later valid request signs its own values.
  - A second request with identical values returns the stored PSBT bytes with one signing call recorded in total, also after a save, restore and ADR-0004's `ReconcileTrade`; one with a different amount or rate returns the conflict error and changes nothing.
  - Outside `Deposit` and `BuyerReadyToRelease` no signing call is recorded: `CustomPayoutSigned` and `TradeClosed(Custom)` replay or return the conflict error, and every other state, including the Warning states, `TradeClosed(Forced)` and the Redirect and Claim closures, returns the state error.
- INV-0006-04 (unit, rpc; runtime; fails at HEAD): the built transaction pays the fee of the trade's rate, which is at most 5% of BP + SP for every setup the daemon accepts; a request value that differs returns the mismatch error and signs nothing.
- INV-0006-05 (unit, protocol; property; guard): over the valid range of rates and seller amounts s, seller output = s - floor(F/2) and buyer output = BP + SP - seller output - F, with F = ceil(rate in sat/kwu x 1182 / 1000); output 0 pays the buyer's and output 1 the seller's claim payout scriptPubKey from setup. Dust or underflow returns a typed error and builds no PSBT.
- INV-0006-06 (unit, bisq2; fails at HEAD):
  - Before the RPC, a `NO_PAYOUT` result, one whose gross amounts do not add up to the contract pot, and a trade whose setup amounts do not add up to it (fixed 30,000 sat deposits) are refused with zero gRPC calls.
  - After the RPC, a response with a returned output above its gross amount, with f_b - f_s outside {0, 1}, or with a total fee above the bound is neither stored nor sent; a correct one passes. The tests at `MediationResultAcceptedEventHandlerTest.java:141,151` are enabled and pass.
  - A "not buildable" error leaves the trade state, stores nothing and keeps rejection available.
- INV-0006-07 (unit, rpc and bisq2; regtest; fails at HEAD): the deposits passed at setup equal the contract's, and BP + SP equals trade amount plus both deposits. `SignCustomPayoutTx` fails with an unconfirmed DepositTx and with BP or SP spent.
- INV-0006-08 (unit, protocol; guard), over `TradeState::VALUES` and both roles: `CustomPayoutSigned` is reachable only from `Deposit` and `BuyerReadyToRelease` and has no transition to `SellerReadyToRelease` or `TradeClosed(Cooperative)`; only the buyer reaches `TradeClosed(Forced)` from it; `TradeClosed(Custom)` is reachable only from it. `TradeClosed(Custom)` is incomparable with the Warning states except through the explicit closure-type changes of ADR-0004 D6 (its `Custom` row, INV-0004-09), which are the only moves out of it and do not exist at HEAD.
- INV-0006-09 (unit, rpc; regtest; fails at HEAD): after `TradeClosed(Custom)` with the payout not final, the watch on BP and SP stays registered. Regtest: a low-fee custom payout broadcast after the warning lock is replaced by the peer's WarningTx with a CPFP child, and the closed trader's ADR-0001 response confirms before the claim matures.
- INV-0006-10 (unit, rpc; new): a model in `CustomPayoutSigned` that observes one confirmation of the custom payout txid moves to `TradeClosed(Custom)`; an unconfirmed sighting changes nothing. A WarningTx, a SwapTx or another spend of SP is never classified as a custom payout.
- INV-0006-11 (unit, bisq2, mocked daemon; fails at HEAD): in all four protocols,
  - the chain event "custom payout confirmed" moves `CUSTOM_PAYOUT_SIGNED` to `CUSTOM_PAYOUT_CLOSED_TRADE`, in both orders relative to a peer PSBT message, with at most one `CustomCloseTrade` call;
  - no typed error of either RPC leads to `FAILED`; after "invalid peer PSBT" a valid PSBT for the same txid is stored and finalized;
  - in `CUSTOM_PAYOUT_CLOSED_TRADE` a later WarningTx event from the daemon is still processed and shown.
- INV-0006-12 (unit, bisq2; the first case fails at HEAD, the others are guards):
  - with a stored peer PSBT for another txid, the local PSBT is stored and no `MuSigCustomPayoutPsbtMessage` is sent;
  - a duplicate peer message changes nothing; one with another mediation result hash, another trade ID or an oversized PSBT is ignored, live or replayed at startup;
  - after a crash between the `SignCustomPayoutTx` response and its commit, the repeated acceptance stores and sends the same PSBT;
  - when the message F boundary and an acceptance race, exactly one of the normal-close RPC and `SignCustomPayoutTx` is called.
- INV-0006-13 (unit, bisq2; guard): a seller in `SELLER_CONFIRMED_PAYMENT_RECEIPT` neither stores a peer PSBT nor calls an RPC for it; a buyer in `CUSTOM_PAYOUT_SIGNED` answers message F with no message G and no cooperative close RPC.
- INV-0006-14 (unit, bisq2; fails at HEAD, the last sentence is a guard): despite valid signatures, the arbitrator ignores a request whose mediation result fails the mediation resolver's `checkPayoutAmounts`, and the trader ignores an arbitration result that fails the arbitration resolver's. An arbitration `CUSTOM_PAYOUT` below the pot is accepted, one above it is rejected, and handling any arbitration result records zero MuSig gRPC calls.
- INV-0006-15 (unit, bisq2, mock chain view; fails at HEAD): the arbitrator cannot sign a nonzero result, but can sign a zero result, in each of these cases:
  - no evidence, or no final Redirect for it;
  - a Redirect that does not spend output 0 of a WarningTx spending both payout outputs of the named deposit;
  - receiver outputs that differ from the recomputed list, or BP or SP values that differ from the contract's;
  - a total above the sum paid to the receivers, or above the contract pot;
  - a payee without the proof of D9 item 5, as when the request names the Redirect of another trade;
  - a deposit txid another case already used.
  A nonzero result within the cap is allowed when all checks pass, whether or not the other trader reported.
- INV-0006-16 (unit, bisq2; fails at HEAD): `ContractualTxIds` and the real deposit txid survive a persistence round trip; no trade after setup has a "TODO" deposit txid; the arbitration request carries the persisted ids, and ids other than 64 hex characters are rejected.

## Implementation notes

Ordered work items. Rust protocol and `rpc::server` changes are run through stejbac first (#204 comment 5768366737).

0. Land the failing tests that need no chain: INV-0006-01, 03 and 04 (Rust), 06, 12 and 14 (bisq2). Then add ADR-0005's chain mock interface, which INV-0006-09, 10, 11 and 15 need.
1. `protocol/src/transaction.rs` (`CustomPayoutTxBuilder`, `:600-695`): replace `combine_psbts` with a method that verifies and inserts the peer's two signatures; verify the finalized tx; keep `sign_partial` from replacing an own signature; compute the unsigned tx before storing its arguments.
2. `rpc/src/protocol.rs` (`:878-914`) and `rpc/src/server.rs` (`:426-465`): D1's state match and preconditions, D3's checks, D4's replay rules, D5's order in `custom_close_trade`. Persistence and broadcast wait for ADR-0004 and ADR-0005; the verification alone closes Defect 1.
3. bisq2 trade: persist `ContractualTxIds` and the deposit txid at setup; pass the trade's fee rate; D2's checks in `MuSigCustomPayoutValidation`, together with DR-04's deposit fix; D1's mismatch rule; D5's closure paths; the re-validation in `MuSigTradeDisputeService.isArbitrationResultMessageValid`.
4. bisq2 support: the re-validation in `MuSigArbitratorService.isMediationResultValid`; the evidence field. The arbitrator gate only after Open point 5.

## Amendments (Proposed, WP-09, 2026-11-20)

Provisional decisions taken while implementing the daemon side (WP-09). Each is Proposed and needs the same maintainer ratification as the rest of this ADR; the evidence is the tests and commits that introduced each one (53659a1 and the commits listed under Amendments and provisional decisions in the [decisions index](README.md)).

- A1, RP-17 readjustment before the signature (amends D3, D4 and Open point 1, and departs from ADR-0003 D7, which owns BT-21 and decides the prepared rate; INV-0006-03 and -04 read accordingly). A new read-only RPC `PreviewCustomPayoutTx` returns the txid, both outputs and the fee for any seller amount and fee rate; it signs and stores nothing and may be called any number of times. `SignCustomPayoutTx` builds before anything is stored, so a refused request (dust, underflow, a rate outside ADR-0003's floor and cap, or a fee above the presigned budget of 5% of BP + SP) leaves nothing, and a corrected one signs its own values. The rate is the request's, required explicitly, and not the prepared rate of D3: the client and the mediator agree on it before either trader signs, so both build the same txid. Once a trader signed, D4 holds unchanged: the same values replay the stored PSBT, also after a restart and in any later state, and any other values are `CONFLICTING_REPLAY`, as every further signed version would be a payout the peer can still broadcast. This departs from INV-0006-03's "state error in the Warning states" for a trade that signed before its Warning: the step store of ADR-0009 D4 replays a completed step within one run anyway, and the record now gives the same answer after a restart; the replay signs nothing new. Reason: the stale prepared rate is the cost Q2 option A names, and only an unsigned draft can change without giving the peer a second payout to choose from. If the maintainers keep D3's prepared rate, the request check becomes "equal to the prepared rate" and nothing else changes. The rate bounds are ADR-0003's floor (`FEE_RATE_FLOOR`, 250 sat/kwu) and cap (`FEE_RATE_CAP`, 250,000 sat/kwu), and the fee may not exceed the budget of 5% of BP + SP: a buggy or hostile rate that both clients accept costs at most that budget, so the budget, not the cap, is the real ceiling. The daemon also refuses, with `FEE_TOO_LOW` (field `feeRate`), a rate below its node's relay floor, both in the preview and for a new signature, never for a replay of a signed version. A rate at the relay floor still only relays: a payout that stays unconfirmed while the mempool minimum rises cannot be bumped by either trader, and no client-side CPFP exit is claimed here. Each client should preview the agreed values before signing and compare the txid with the one the mediator's result names (INV-0006-12): two nodes with different floors, or two clients with different rates, are otherwise found out only after one side released its signature. An optional expected txid in `SignCustomPayoutTx` would let the daemon refuse a mismatch before signing; it is left to the bisq2 sync (WP-12e) as an additive proto change.
- A2, D1 in the daemon. A new signature is taken only in `Deposit` and `BuyerReadyToRelease` without an error state; `CustomPayoutSigned` and `TradeClosed(Custom)` replay; every other state is `ILLEGAL_STATE`. With a chain engine the step also needs the Deposit Tx in a block (`TX_NOT_YET_VALID` before) and BP and SP unspent and the deposit not conflicted (`INPUTS_SPENT`, also for a spent peer deposit input with the Deposit Tx in no block). Past the deposit deadline (ADR-0005 D7), while `TradeStatus.depositTimeout` reads `RECLAIMING`, a new signature is `DEPOSIT_RECLAIMING`, retryable, as the peer may still get the Deposit Tx mined, and the same request then signs; once it reads `RECLAIMED` it is `DEPOSIT_TIMED_OUT`, permanent. Without an engine the chain checks are skipped, as the daemon has no chain view; `trades_allowed_on` names this as a mainnet gate. A chain status the engine marked stale (`STALE_ALERT`) is no evidence that BP and SP are unspent and is refused with `CHAIN_BACKEND_UNAVAILABLE`. The checks read the engine's last sync, so a spend that lands between that sync and the signature is not seen: such a signature is useless, not unsafe, as its inputs are gone, but it uses the trade's single signed version. A wallet signature that does not verify (one valid default-sighash signature per input under our key) is `INTERNAL_ERROR` and stores nothing, so a wallet fault does not use the single shot.
- A3, D5 order and storage. `CustomCloseTrade` verifies the peer's two signatures, stores the finalized tx in the trade record (`TradeRecord.custom_payout_signed_tx`, field 22, verified against the own PSBT when the record loads), queues it in the outbox, broadcasts it, and only then closes. A failed broadcast leaves the trade in `CustomPayoutSigned`; the retry, or the payout's first confirmation, closes it, and the chain driver resubmits a stored payout that no outbox entry holds while BP and SP are unspent. The step's replay digest covers only the unsigned tx and the peer's script signatures (ADR-0009 D4). A trader that posted its Warning Tx between the step and the close stays in its Warning state: the chain decides. Likewise a finalized payout already queued stays queued when its trader then posts its own Warning Tx: the two spend the same outputs, so at most one confirms, and the trade follows the one that does (A4 for the payout, ADR-0004 for the Warning). Dropping the queued payout would not make the Warning Tx win, as the peer holds the same payout and may send it; it would only stop our daemon from resending it. Before the step's replay may answer, `CustomCloseTrade` checks the trade wallet's network gate, refuses a degraded trade, and checks the peer's PSBT in full against our signed PSBT, so a tampered PSBT is refused with the same reason within a run and after a restart. A degraded trade keeps no exemption for this step: it stores a new tx, which the degraded gate refuses for every step, and its trader still has the Warning path.
- A4, conflicting spend (amends INV-0006-08). A trader in its own Warning state whose Warning Tx loses to the custom payout gets the error state `ConflictingCustomPayout { own_txid, confirmed_txid, block }` and moves once to `TradeClosed(Custom)`, as `ConflictingWarning` authorises one move in ADR-0004 D6. This is the only move into `TradeClosed(Custom)` from a state other than `CustomPayoutSigned`. Likewise a buyer in `TradeClosed(Custom)` whose payout lost to the seller's Swap Tx takes the seller's key share from the Swap Tx, imports its payout key, and gets `ConflictingSwap { own_txid, confirmed_txid, block }` with the one move to `TradeClosed(Forced)`; without the share BP, which the Swap Tx leaves unspent, would stay locked. With the key import, the buyer's wallet forgets the payout tx it recorded at the broadcast, since the payout spends BP too and no compact block filter sync reports it evicted: the wallet would otherwise count BP spent by it for good. That is local bookkeeping; a payout that confirms after a reorg is canonical again from its block. The same holds for any trader that sent its payout and then saw another spend of BP or SP confirm (the peer's Warning Tx, as INV-0006-09 runs it, its own, or another payout): the chain driver has the wallet forget the payout at each sync until the wallet takes it. An honest seller that signed the payout cannot force-close, so this needs a seller that broadcasts its signed Swap Tx anyway. The seller's own status is deliberately not changed when its Swap Tx beats the payout: only a seller that ran a backup from before its payout signature, or a modified daemon, gets there, and its trade's funds are already its own (the Swap Tx pays the seller). A modified seller that signed and sent the payout then stays in `TradeClosed(Custom)` with a finalized payout that never confirms, so a client reads the outcome from `SubscribeTradeChainStatus`, not from the state. The other direction, the buyer's payout beating a restored seller's Swap Tx, leaves that seller in `TradeClosed(Forced)` with no error state: it knows no payout, its share reached its own address all the same, its queued Swap Tx is dropped with an alert once the payout is final, and its Redirect reserve goes then. A confirmed payout whose txid is not that of our signed PSBT still closes a trade in `CustomPayoutSigned` on it, with a log line: a script path spend of both BP and SP needs our signature, so it is a payout of this trade, and once BP and SP are spent nothing else could close it. A trade in any other state stays in it, the own Warning state aside: a trade restored from a backup taken before its signature (`Deposit`, `BuyerReadyToRelease`, or `TradeClosed(Forced)` as above) is not detected as stale (ADR-0004), so it stays open, or closed as it was, while its reserve goes by the chain facts. A newer conflict replaces an older error state in the one slot of ADR-0004 D6; the replaced value is logged.
- A5, D8 and DR-22. No `TradeState` substates are added. The daemon already takes the Redirect receivers (the DAO's payout addresses) from the client (`redirectionReceivers`); the test-only prototype driver (`protocol_musig_adaptor.rs`) now takes them from its caller as well, as a required argument of `BMPContext::new`; the BMP test service, whose requests carry no receivers, passes two fixed regtest receivers explicitly.
- A6, status. `TradeStatus.customPayout` (field 9) reports the signed payout's txid, both outputs, the fee rate and whether the finalized tx is stored, so a client that lost a response can see what its daemon signed. Its `sendState` (field 6, RD-20) tells where the payout stands: `SIGNED` (our signature only), `QUEUED` (finalized, not known sent), `SENT` (in the chain, taken by a node or peer at its last submission, or closed on it), `REFUSED` (refused at its last submission and still resubmitted, which may pass), `BEATEN` (another spend of BP or SP is in a block, so the payout can never confirm unless a reorg undoes it). A submission whose outcome is unknown keeps the last known one; `SENT` includes a payout only handed to P2P peers. The last known submission outcome (sent or refused) is stored in the trade record (`TradeRecord.custom_payout_last_send`, SR-57), so a restart reads as before it; an outcome of the running daemon comes first. A client treats an unknown value as `QUEUED`.

## Open points for maintainers

1. Defect 1, D4 and D5 (stejbac), with Amendments A1 and A3: confirm the reading of the finalization path, verifying only the peer's signatures instead of combining its PSBT, the build-before-store order in the one handler, the closing rule (the finalizer closes at broadcast, the other trader at one confirmation; Q4 option C is the alternative), and that the aside in bce3b2a0f5 on readjustment is not taken up.
2. Fee source (BT-21): owned by ADR-0003 D7, where a mediator-signed rate stays open (its Open point 8). This ADR works with either.
3. Signing after the fiat payment started (D1 residual risk): accept it with a client warning, or close the buyer's signing window in `BUYER_INITIATED_PAYMENT`, which leaves most payment disputes with arbitration only.
4. Late message F (DR-08). Should the buyer in `CustomPayoutSigned` verify and persist the seller's key share from a late F, without a state transition? It could then answer a SellersWarningTx with the Penalty instead of the Redirect, and sweep BP. This needs a Rust setter outside the state gate and touches stejbac's "no possibility of a cooperative closure". If accepted, it is required before release.
5. Reimbursement after a Redirect (DR-22). The sources give the goal, not a mechanism. Undecided: who pays (an arbitrator fronting funds, or a DAO process); the proof of D9 item 5 and the payee address it authenticates; whether the Redirect's CPFP costs are refunded (ADR-0003 leaves it here); where undistributed amounts stay (D10); and how double reimbursement across arbitrators is prevented.
6. Arbitration without mediation. HEAD requires `MEDIATION_CLOSED`, but a Redirect can follow an unmediated WarningTx, and then no Java path leads to arbitration. Proposal: allow the request once a Redirect of the trade is final and D9's checks exist.
7. bisq2 changes against the merged specification (KimStrand, HenrikJannsen): no PSBT message on a known mismatch (D1), the checks of D2, and the closure paths of D5.
8. Task mapping and cross-ADR assumptions. Reconciled in the cross-ADR pass: [README.md](README.md) lists DR-08 here and DR-04 under ADR-0008 only; INV-0008-06 tests the most skewed split; the protocol version comes from the signed contract; the arbitrator's chain view is ADR-0005 D9. Without a task ID: Defects 1, 7 and 8, D9 item 5 and the watch-only arbitrator daemon. Unmet today: the expectation of ADR-0009 named under "Other ADRs", a dispute path for a trade whose daemon keys are lost.
9. Sub-dust mediation results (D2). Confirm that a result the daemon refuses with `PAYOUT_NOT_BUILDABLE` may be re-issued by the mediator with the sub-dust amount merged into the other side's payout, which needs a custom payout with one output in the builder and a second result in the mediation flow; or keep rejection, the normal flow and D6 as the only exits.
10. Custom payout fee floor (A1, D5 residual risk, WP-09 review r1). The daemon refuses a rate below its node's relay floor, but a payout at that floor can stay unconfirmed until a peer's Warning Tx and claim win against an offline trader. Before mainnet, decide one of: a minimum from the live fee estimate (for example the trade's prepared rate), a status or alert when a closed payout is unconfirmed past the warning lock, or the ratified residual risk within ADR-0008's trade limits. The same choice decides whether a payout can win against a Swap Tx: once the seller holds the buyer's swap signature (from `BuyerReadyToRelease`), a payout replaces a Swap Tx in a mempool only if it pays more fee and a higher rate than the Swap Tx under the node's replacement rules, and loses otherwise, with `ConflictingSwap` as the only signal. The daemon does not compare the two, as the Swap Tx may come later at any fee, so the agreed rate is the clients' choice to make with that in mind.
