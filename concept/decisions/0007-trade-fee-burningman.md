# ADR-0007: Trade fee and burningman receivers

Status: Proposed (needs maintainer ratification). Date: 2026-11-17. Depends on: ADR-0001.

## In brief

**What it decides:** how the trade fee is paid, which burningman (BM, a DAO contributor paid from fees and redirected escrows) gets it, and how both traders agree on the BM list the Redirect Tx pays.

### Decisions

| | Decision | Why | Origin | Built |
|---|---|---|---|---|
| D1 | The trade fee is at most one plain output of the Deposit Tx, paying one BM, funded by the seller's half. | Paid with the trade, already in the Rust code. Cost: as in Bisq 1, the tx is recognisable. | Follows a maintainer; others proposed alternatives | Partly: fee rates are 0, so no fee output yet |
| D2 | Maker and taker each pay a fee, as in Bisq 1, from one bisq2 function of the contract amount. bisq2 moves the buyer's fee into musigd's inputs (more buyer deposit, less trade amount), so the escrow outputs stay as without a fee. | Maintainers' model, no Rust change. Mediators keep using contract amounts. | Follows a maintainer; mapping rules new | Partly: rates are 0 |
| D3 | The fee receiver is a weighted pick by BM share, from a seed of the snapshot hash and the trade ID. | Anyone can check it. A BM taker with a modified client can steer the fee of its own trades to itself; traders lose nothing. | New | Yes |
| D4 | The only BM source is the oracle-signed list from the Bisq 1 bridge. A list is unusable if empty, malformed, too old, or its kept shares sum too low; two different oracle lists for one height make that height unusable. Without a usable list there are no MuSig trades. | Fail closed. Maintainers accepted oracle trust. | Oracle source follows a maintainer; rules new | Partly: the oracle publishes no lists yet; regtest uses a fixed developer list |
| D5 | The taker puts the snapshot height and hash into the contract. The maker accepts only the same list at one of its two newest heights; on a mismatch the taker retries once with its second newest. Snapshot, fees and receiver are fixed at take time. Java computes the Redirect list; Rust checks the total. | Peers and arbitrator use the same data. | Java computation follows a maintainer; rest new | Partly: the taker does not retry |
| D6 | At most 229 Redirect receivers, so the Redirect stays under 40,000 weight units (the limit for TRUC, version 3, transactions) with a one-byte output count. musigd refuses longer lists before signing. | A long list could make the Redirect non-standard. | Check follows a maintainer; values new | Yes |
| D7 | Included shares must sum to at least a minimum, or the setup is refused. A remainder receiver takes the gap once maintainers name one. The legacy BM donation addresses are not MuSig receivers. | Spreading the gap without limit lifts every BM above its cap. | Mixed: maintainers differ on a hard-coded bin | Yes |
| D8 | BMs may trade; the design assumes a peer may control a Redirect or fee output. Before a nonzero arbitration payout the arbitrator recomputes the receivers from its own snapshot and the confirmed Redirect. | Addresses carry no identity, so exclusion cannot be enforced. | New | Not yet: the check exists, but nothing calls it |

### Questions for maintainers

For each question, "Today" says what the PR does now. Please reply "keep", or name the option you want; the last column says what changes then.

| | Question | Today | Other options, and what they change |
|---|---|---|---|
| 1 | Which fee mechanism, and is a fee needed in the first release (2.2.0)? | A fee output in the Deposit Tx; with rates of 0 no fee is charged yet | Silent payments (no code yet); fee txs outside the trade (need coin reservation first); or no fee in 2.2.0 |
| 2 | Fee rates, floor and cap: protocol constants or DAO parameters? | bisq2 constants: rates 0, floor 546 sat, total fee bound 0 | Set rates (a protocol version bump); or DAO parameters from the oracle |
| 3 | Accept that a BM taker can steer its own trades' fees? | Yes, the seeded pick | A commit-reveal seed (reorders setup); or split the fee over all BMs (many tiny outputs) |
| 4 | Should a remainder receiver exist, with which address? | None on any network | A bisq2 constant per network (a maintainer's suggestion); or oracle data the DAO can change. Without one, a large share gap blocks mainnet |
| 5 | Which share minimum? Refusing some small trades: acceptable? | 0.9; real bridge output not measured | Lower passes more lists but lifts BMs further above their cap |
| 6 | Snapshot age and rollout | Lists older than 7 days are unusable. The oracle does not publish the lists yet; regtest uses a fixed developer list | Another age; a chain-height bound; a minimum client version before publishing |
| 7 | Oracle trust: one key or two, and halt on conflict? | One key is enough; conflicting lists stop that height | Require two matching oracle lists; or no halt |
| 8 | Snapshot hash format? | A byte format of its own | Add floating point to bisq2's canonical encoding |

### Depends on

ADR-0001 (the transaction set and the TRUC Redirect); also ADR-0003, ADR-0004 and ADR-0008. ADR-0006 uses the receiver check.

## Context

This ADR settles how a MuSig trade pays its trade fee, where the burningman (BM) receiver list for the RedirectTx and for the trade fee comes from in bisq2, how both peers derive identical outputs from it, which caps apply, and whether a BM may trade. ADR-0001 leaves these points to this ADR (its Open point 7). Code was read at bisq-musig `feat/musig-completion` (re-read at the reconciliation, see the revision note) and bisq2 `feat/musig-completion` as of the reconciliation. Unprefixed paths are bisq-musig paths. Chats and issues are cited as data. No code was built or run.

Revision note (cross-ADR reconciliation, 2026-11-17): this revision reconciles the ADR with ADR-0001 to ADR-0006, ADR-0008 and ADR-0009; it is not a maintainer review. bisq-musig citations and HEAD statements were re-read at the reconciliation, so "HEAD" below means the code at the reconciliation for bisq-musig. Changed: the facts on the protocol version in signed data and on the unbuilt Redirect changes, the setup guard and the rule for mapped versus contract values (D2), the reservation wording (Q1, D1), the DepositTx bump reference (D1), the error reason of the D6 checks, the coordinated version bump with the new contract field 11 (`tradeProtocolVersion`), INV-0007-08 and -13, and Open points 5 and 7. No decision changed its option.

### Trade fee at HEAD

- The client passes one optional fee receiver per trade in `NonceSharesRequest.tradeFeeReceiver` (`rpc/src/main/proto/rpc.proto:34-37,69`). `TradeModel::set_trade_fee_receiver` checks only the network (`rpc/src/protocol.rs:281-290`), and the server sets it from each peer's own request (`rpc/src/server.rs:230`).
- The output lives in the seller's half PSBT only, after the placeholder (`protocol/src/psbt.rs:27-58,89-92`; `protocol/src/transaction.rs:267-303`). At the merge the seller's half is checked against the receiver that the checking peer's own client supplied (`protocol/src/psbt.rs:154-161`, `protocol/src/transaction.rs:305-315`), so a buyer rejects a differing fee output with an opaque `InvalidPsbt`. No test names this check.
- bisq2 supplies a fixed regtest address and 5,000 sat (`trade/src/main/java/bisq/trade/mu_sig/messages/network/handler/NonceSharesRequestUtil.java:55-70`), the maker at message A (`.../handler/maker/SetupTradeMessage_A_Handler.java:119`) and the taker at message B (`.../handler/taker/BaseSetupTradeMessage_B_Handler.java:93`). The NOTE at `:56-62` describes how both traders could pay; the TODO at `:64` asks to "pick address non-uniformly at random from oracle-provided BM list".
- The take-offer review shows `N/A` for the fee (bisq2 `docs/specifications/offer/mu-sig/take-offer.md:428-435`; balag3, bisq2#4996, open). Neither repository has silent-payment code.

### Burningman receivers at HEAD

- The Redirect receivers come from each peer's client in `PartialSignaturesRequest.redirectionReceivers` (`rpc/src/main/proto/rpc.proto:92`). Rust checks the network and that the total cost lies within 999 msat of the available amount (`rpc/src/protocol.rs:490-519`). The weight is checked only in `compute_signed_tx`, against the 400,000 wu standard limit, after partial signatures exist (`protocol/src/transaction.rs:197-203,520-525`). Nothing bounds the number of receivers before signing.
- bisq2 computes the list with `DelayedPayoutTxReceiverService.computeReceivers` (`trade/src/main/java/bisq/trade/mu_sig/DelayedPayoutTxReceiverService.java:49-107`). It sorts by share only (`:54`), divides each share by the total of the included shares (`:62-65,89`) and drops outputs below max(1000 sat, 256 wu at the fee rate) (`:34-37,109-111`). It sizes an address by regular expressions without a checksum, witness-version or network check, and throws on any other string (`:39-41,118-130`). bisq2 has no checksum-validating Bitcoin address decoder (`common/.../validation/BitcoinAddressValidation.java:34-35` is a regular expression too).
- The Rust twin `Receiver::compute_receivers_from_shares` (`protocol/src/receiver.rs:56-139`) is used only by the test driver (`protocol/src/protocol_musig_adaptor.rs:376-383`).
- The input in bisq2 is a hard-coded map of three regtest addresses (`trade/.../handler/PartialSignaturesRequestUtil.java:26-42`). The taker computes at message B (`BaseSetupTradeMessage_B_Handler.java:102`) and the maker at message C (`maker/BaseSetupTradeMessage_C_Handler.java:67`), each from whatever data it holds then.
- `AuthorizedBurningmanListByBlock` carries a block height and a list of `(receiverAddress, cappedBurnAmountShare)`, has a 100-day TTL and fewer than 1000 entries (bisq2 `burningman/src/main/java/bisq/burningman/AuthorizedBurningmanListByBlock.java:48-49,83`). `BurningmanService` accepts it only when an ORACLE_NODE key signed it (`BurningmanService.java:68-74,90-92`); while `onlyStaticOracleNodes` is on, that means a static key of the release (bisq2 `docs/specifications/bonded-roles/authorized-data.md` rule 10). `BurningmanData.verify()` checks only the address length (`BurningmanData.java:51`), and nothing checks the shares. Neither class has a class-level `@EqualsAndHashCode`, so removal from the set compares object identity. `publishDate` is copied from the add request (`network/.../AuthenticatedDataStorageService.java:174`).
- The oracle does not publish it. `burningmanGrpcService.initialize()` is commented out with "v.2.1.7 does not know AuthorizedBurningmanListByBlock" (bisq2 `apps/oracle-node-app/.../bisq1_bridge/Bisq1BridgeService.java:185-186,204-205`, HenrikJannsen 99f8e7366a, 2025-11-04). The oracle copies address and share from the bridge unchanged (`.../grpc/services/BurningmanGrpcService.java:102-109`); the bridge source is not in this workspace.
- `FeeReceiverService.getAddress()` returns the legacy BM address 38bZBj5peYS3Husdz7AH3gEUiUbYRD951t when it holds no list, and `null` otherwise (`burningman/.../fee/FeeReceiverService.java:36,86-120`). Its comment (`:94-95`, HenrikJannsen 70bab1ae11, 2025-07-28) says: "It might be that we do not reach 100% if some entries had a cappedBurnAmountShare. In that case we fill up the gap to 100% with the legacy BM." Nothing in the MuSig path calls it.

### Facts this ADR relies on

- RedirectTx weight. `SIGNED_REDIRECT_TX_BASE_WEIGHT` is 444 wu and includes the 330 sat P2TR anchor (`protocol/src/transaction.rs:35-38`, ADR-0001 INV-0001-15). One output weighs 4 x (8 + 1 + scriptPubKey length): P2WPKH 124 wu, P2SH 128 wu, P2PKH 136 wu, P2WSH and P2TR 172 wu. ADR-0001 D6 (e) caps the signed Redirect at 40,000 wu. With 172 wu per receiver, 229 receivers give 39,832 wu and 230 give 40,004 wu.
- Receiver count boundary. The output count is a CompactSize: one byte up to 252, three bytes from 253. `total_output_cost_msat` counts the anchor and adds 8 wu above 252 outputs (`protocol/src/receiver.rs:35-52`), that is from the 252nd receiver on. `compute_receivers_from_shares` charges 11 instead of 9 bytes at index 251, also the 252nd receiver (`:64-67`), and so does Java (`DelayedPayoutTxReceiverService.java:113-116`). The defect is a magic constant that assumes exactly one non-receiver output.
- The trade ID is a hash of offer ID, taker pubkey hash and `takeOfferDate` (bisq2 `contract/src/main/java/bisq/contract/TradeId.java:62-67`). The taker chooses the date, between two hours before the offer date (`MuSigTakeOfferRequestValidator.java:171`) and two hours ahead of now (`common/.../NetworkDataValidation.java:48-52`).
- `MuSigContract` has fields 1 to 8 (bisq2 `contract/src/main/proto/contract.proto:92-101`). A trade knows its protocol version (bisq2 `trade/.../Trade.java:80`), but no signed data carries it. `MuSigContract` has no version field, and the offer inside the `Contract` has `tradeProtocolVersion` (bisq2 `offer/src/main/proto/offer.proto:134`), but that field is excluded from the contract hash (`@ExcludeForHash`, bisq2 `offer/src/main/java/bisq/offer/Offer.java:74-76`). `MuSigArbitrationRequest` carries the `Contract` and no version of its own (`support/src/main/proto/support.proto:177-186`). The cross-ADR pass therefore adds `tradeProtocolVersion` to `MuSigContract` (field 11, Proto and wire), which is the trade's pinned version (ADR-0008 D5).
- Bisq 1 precedent. The taker sends its burning man selection height, and the maker validates it and uses the taker's height (bisq#7395, alvasw, 2025-02-14). Peers one block apart can sit on adjacent grid heights: a trader at block height 134 selects height 120, and a trader at 135 selects 130 (bisq#7393 body, alvasw, 2025-02-13). bisq#7691 (HenrikJannsen, 2026-05-07) is known by its title only, "Do not allow 0 for burningManSelectionHeight".
- Unbuilt dependency. At the reconciliation every prepared tx is built with `Version::TWO` and the Redirect lock is zero (`protocol/src/transaction.rs:25-31`). ADR-0001 D2 and D6 (e) are not in code yet; its implementation note 9 now says so (planned, behind constants, release-gated).

## Already stated by maintainers

- ChrisSon15, bisq-musig #27 (2025-03-27): "for fee payment we dropped the idea with payment channels", and "current plan is to add a utxo to deposit tx and use silent payment for better privacy".
- ChrisSon15, `concept/silentpayment/SPDepositTx.md:13-14` (acb73ab, 2025-06-20): the fee is "another UTXO of `DepositTx`", "suggested by Hendrik lately as this is a simple solution for now". The document does not say who "Hendrik" is.
- stejbac, ccd256d (2025-08-02), 345e66e and 2049d25: the `tradeFeeReceiver` field and the fee output in the seller's half PSBT.
- stejbac, bisq2#3856 body (2025-09-09, f4a9206639): added the Java receiver calculation. "No further capping or sanity checking post-filtering is being done, however, as there is no designated Legacy BM in the oracle data to act as a bin for any surplus funds in the event that caps or sanity checks prevent the adjusted shares from summing to 100%." Moving it to Rust "may lead to issues with strict cross-platform floating-point determinism".
- HenrikJannsen, bisq2#3856 comment 3273219782 (2025-09-10): on the missing legacy BM bin, "We can just use it hardcoded in Bisq 2 code." On Java computing and Rust not double-checking: "As its based on oracle data, this is likely anyways the weak spot but cannot be resolved without running a bisq 1 node itself."
- stejbac, bisq2#3856 comment 3273373984 (2025-09-10): no obvious risk in leaving the calculation in Java, as Rust checks the total; "an extremely large number of outputs could be added to make the Redirect Tx nonstandard, which I haven't included a check on the Rust side yet for."
- HenrikJannsen, bisq2#3856 review comment r2335488662 (2025-09-10): "From a user perspective I think we stick with same fee model as in Bisq 1, so both traders pay their fee", by raising the buyer deposit and lowering the trade amount. stejbac, r2335559613 (2025-09-10): "A fifth (buyer-trade-fee) DoF could be added to the Musig API, but I think it would be technically redundant".
- stejbac, bisq#6949 body (2023-11-26): Bisq 1 caps and redistributes in unlimited rounds, "alleviating the security risk of giving too much to the LBM (who is necessarily uncapped)". bisq#7203 body (2024-07-15): a BM with an unparsable receiver address gets a zero cap so that DPT creation does not fail, which is "a little more robust than simply filtering out such candidates".
- Discussion #165 (ChrisSon15, 2026-07-03): per-BM addresses in the DepositTx reveal Bisq trades; the proposal is silent payments.
- Discussion #166 (pazza83, 2026-07-05, contributor): pre-signed fee transactions outside the trade. HenrikJannsen (2026-07-05): "At a quick read that looks like a good idea". ChrisSon15 (2026-07-06): "I am for it as the possible damage is limited and affects only the DAO itself not third parties". No decision is recorded.
- Contributor, as data: MwithM (bisq1-dev chat 2026-07-03 20:53) says a BM may create self trades for arbitration, which is why a BM "can't have more than 11% of the burn share" (proposals#390, cited there).
- roles#80: pazza83 (2025-02-08) calls the legacy BM role inactive and says the funds should be burnt "once the move to MuSig is complete as by then the addresses should not continue to receive funds from trades". HenrikJannsen (2025-02-09) lists the old BM addresses, among them 38bZ... and 34VL...

## Decision drivers

1. Fund safety. No value that moves trader funds or DAO-bound funds may come from the peer. A peer may name shared data, but each side derives every amount and address itself, from data it already holds and verifies. Disagreement aborts the setup before any partial signature. The TRUC Redirect of ADR-0001 D6 (e) must fit its weight cap for every input.
2. Determinism. Both peers, and later an arbitrator, compute byte-identical outputs from the same inputs, independent of message timing, data arrival order or platform.
3. Accountability of DAO-bound funds. Redirect outputs and trade fees go only to receivers named by signed DAO data or ratified by maintainers, and none gets materially more than its DAO share. Without an authorized list there is no trade and no fallback address.
4. Privacy and fee cost. Fewer and smaller outputs, and no worse than Bisq 1 today.
5. Implementation risk. Reuse what exists (`computeReceivers`, the Rust total check, the oracle data type), with one production implementation per rule.
6. Compatibility. Wire changes are acceptable if they are versioned and fail closed (ADR-0001 driver 5).

## Options considered

### Q1 Trade fee mechanism

- A: a plain output in the DepositTx paying one BM address (HEAD). Atomic with the trade, implemented, no enforcement by mediators. But every DepositTx pays a reused, public BM address and is recognisable as Bisq (#165), and while the DepositTx is unconfirmed the selected BM, a third party, can hang descendants on the fee output and hinder a trader's fee bump.
- B: a silent-payment output in the DepositTx (#27, `SPDepositTx.md`). A's atomicity without address reuse. But both traders contribute ECDH shares with proofs over all inputs (`SPDepositTx.md:27-36,83-95`), BMs need receiving wallets, and no code exists.
- C: a payment channel per user (`concept/tradefees/tradefeepayment.md`). Dropped by its author (#27).
- D: pre-signed fee transactions outside the trade (#166). A clean DepositTx with no third-party output. But it adds a transaction per trade, needs owned, releasable UTXO reservation (#59, #185; at the reconciliation only ownerless locks taken at coin selection exist) and inputs disjoint from the DepositTx, and moves enforcement to mediation, where a trader's deposit is the penalty for a fee that may be missing through a wallet fault or a peer's broadcast.
- E: no trade fee in the first release. No DAO revenue; a product decision.

### Q2 Fee amount and payer

- A: the seller pays one fee (HEAD semantics). No mapping, but it departs from the model the maintainers want (r2335488662).
- B: Bisq 1 model, maker and taker each owe a fee. Java maps the buyer's part into the musigd parameters: buyer deposit plus f_b, trade amount minus f_b, one fee output of f_b + f_s in the seller half. No Rust or wire change, but musigd parameters differ from the contract, so every caller must use the same mapping.
- C: B with an explicit buyer fee field in the Rust API. musigd parameters equal the contract, but stejbac calls the field redundant (r2335559613).
- D: fold f_b into the deposit function of ADR-0008, so that mediators see the adjusted values. A mediated refund would then return the buyer's fee at the seller's cost.

### Q3 Trade fee receiver selection

- A: the payer's client picks a BM and the peer only checks membership in the agreed snapshot. A modified client always picks a BM it controls, and nobody can audit the distribution.
- B: a deterministic weighted pick from a seed both peers compute (snapshot hash and trade ID). Verifiable by the peer and by any snapshot holder, unbiased for honest clients, but grindable by the taker, who fixes the trade ID last.
- C: split the fee over all BMs by share. Exact and not grindable, but many outputs in every DepositTx, and most BMs fall below the minimum output at typical fee sizes.
- D: B with randomness from both sides. A maker nonce in message B, or a pick per offer, gives the last move to the maker. A commit-reveal needs the taker's reveal in message C, after the maker built its half PSBT with the fee output at message A. A nonce committed in the offer is revealed by the first aborted take.

### Q4 Receiver data source

- A: oracle-authorized `AuthorizedBurningmanListByBlock` from the Bisq 1 bridge (bisq2#3542). Type, signature check and bridge exist and the data follows the DAO; the cost is trust in oracle keys.
- B: each client runs a Bisq 1 DAO node. No oracle trust. HenrikJannsen names it as the only way to resolve the oracle weak spot (3273219782); no maintainer proposes it.
- C: a list shipped with releases. Stale between releases.

### Q5 Peer agreement on the data

- A: each peer uses its newest list when it needs it (HEAD shape). A list arriving between messages B and C makes the trade fail at aggregation.
- B: the taker names a snapshot (height plus content hash) in the contract, and the maker accepts only an identical authorized list it holds itself, within a tolerance (Bisq 1 precedent). Early, explicit failure and an auditable reference, for two contract fields and a version bump.
- C: the peer sends the list. It violates driver 1.

### Q6 Caps and the varint boundary (ADR-0001 D6 (e))

- A: a weight check only, in Rust. Exact, but peers could truncate differently.
- B: a count cap in Java's deterministic algorithm, derived from the worst-case output weight, plus the real-weight check in Rust before signing. Lists of light outputs are cut earlier than needed.

### Q7 Remainder of shares, and the legacy BM

The capped shares of the listed BMs need not sum to 1 (70bab1ae11 comment, bisq#6949), and filtering removes more.

- A: renormalise over the included receivers (HEAD). No bin, but every share inflates by 1 / (sum of included shares), which breaks the share cap.
- B: a remainder entry hard-coded in bisq2 (HenrikJannsen 3273219782). Shares never inflate and no data change is needed; a release is needed to change it, and the legacy addresses belong to a role that roles#80 records as inactive.
- C: a remainder entry delivered with the oracle list. The DAO can change it without a release; it needs a field in the data type or a bridge convention.
- D: A with a bound: the setup is refused when the included shares sum to less than a threshold.

### Q8 May a burningman trade

- A: forbid it. Unenforceable: addresses carry no identity.
- B: allow it and design for a counterparty who controls a receiver output, as Bisq 1 does.

## Decision

Markers follow ADR-0001: "follows maintainer position (settled)", "follows maintainer position (contested)" or "new proposal". Bisq 1 precedent that no maintainer restated for MuSig counts as a new proposal. Every bullet needs ratification.

### D1 Trade fee mechanism: Q1 option A for the first release

- The trade fee is at most one plain output of the DepositTx, paying one BM address. The seller half funds it, and the seller pays its mining weight (HEAD). An absent fee receiver remains valid and means no fee. Marker: follows maintainer position (contested). It is the first step of the plan in #27 and `SPDepositTx.md:13-14` and is implemented in Rust (stejbac ccd256d, 345e66e, 2049d25). The positions that differ are #165 (silent payments) and #166 (fees outside the trade, favourable first reactions, no decision). #166 is not adopted now for the fund-safety reason under Q1 option D: trader deposits would enforce an obligation that depends on owned, releasable coin reservation that does not exist yet (#59, #185). At the reconciliation trade funding coins are locked at coin selection (`psbt::reserve_inputs`, `protocol/src/psbt.rs:118-137`), but without an owner, a release or a reconciliation; ADR-0003 D4 (e) proposes the full model.
- Silent payments (Q1 B) and decoupled fees (Q1 D) stay open for a later protocol version (Open point 1); channels are not pursued. Marker: follows maintainer position (settled) for channels (#27); the deferral is a new proposal.
- The fee output is one of the "remaining DepositTx outputs" of ADR-0001 INV-0001-01 and must differ from BP, SP, E_B and E_S. Marker: new proposal (inherits INV-0001-01).
- Accepted residual: the selected BM can attach descendants to the fee output of an unconfirmed DepositTx. This costs liveness, not funds: nothing happens before confirmation (ADR-0001 D6 (c)), and the counterparty has the same lever through its own change output. ADR-0003 D4 (e) covers the bump: the DepositTx is bumped only through a trader's own change child, and the fallback is the reclaim of ADR-0005 D7 after `DEPOSIT_TIMEOUT_BLOCKS`. Marker: new proposal.

### D2 Fee amount and payer: Q2 option B

- Maker and taker each owe a fee (Bisq 1 model). Marker: follows maintainer position (settled) (HenrikJannsen r2335488662; stejbac r2335559613).
- One pure bisq2 function, `MuSigTradeFee.compute(MuSigOffer, long)`, called with the contract's offer and BTC amount, returns maker and taker fee in sats from the contract's actual BTC amount, in integer arithmetic. The schedule (rates, floor, optional cap) is a set of trade protocol constants, so the fees are derived and not stored in the contract. A non-zero fee output is at least 546 sat (the highest dust limit of the allowed address types), f_b is below T, and f_b + f_s is at most a fraction of T that the schedule states. Values are not set here (Open point 2). Marker: new proposal. The actual amount, not the offer maximum, is used (`take-offer.md:428-435`), because only it is fixed in the signed contract.
- Mapping. f_b and f_s are the buyer's and seller's fees, B and S the deposits of `MuSigSecurityDeposits.compute` (ADR-0008 D3), T the trade amount. musigd gets buyer deposit B + f_b, trade amount T - f_b, seller deposit S and one fee output of f_b + f_s. Then BP = B + T and SP = S, as without a fee, so mediators, payout bounds and the UI keep using B, S and T, and a cancelled trade leaves each trader down by exactly their own fee. Marker: follows maintainer position (settled) (`NonceSharesRequestUtil.java:56-62`, r2335488662).
- Setup guard. `MuSigDepositParams.fromContract` refuses a contract unless f_b < T and T - f_b is above the dust limit, so musigd never gets a zero, negative or dust trade amount. The refusal comes before `InitTrade`, and so before any key or nonce. Marker: new proposal.
- Mapped and contract values, stated once for every ADR. A check that compares with the chain or with musigd uses the mapped values B + f_b, T - f_b and S: BP and SP, the coverage and buildability checks of ADR-0008 (INV-0008-05, -06 and -16), and the arbitrator's recomputation of D8 (c). A check that compares with the contract uses B, S and T: the pot sum of ADR-0006 D2, the mediator's and arbitrator's payout bounds and the UI. Both views agree on BP = B + T and SP = S. Marker: new proposal.
- One value type, `MuSigDepositParams.fromContract(MuSigContract)`, is the only way to obtain the four musigd amounts, and the request builder of both setup handlers accepts only that type. Marker: new proposal.
- The mapping stays outside `MuSigSecurityDeposits.compute`. The equality that protects payouts is BP = B + T and SP = S, which holds, while Q2 option D would shift f_b between the traders in mediated outcomes. ADR-0008 D3 accepts the mapping on that ground and sends every other adjustment through `compute` (its Open point 6). If maintainers want musigd parameters equal to the contract, the alternative is Q2 option C. Marker: new proposal.
- The review and the trade details show the result of `compute`, which closes the display part of #4996. Marker: follows maintainer position (settled) (#4996, balag3).

### D3 Trade fee receiver: Q3 option B

- Weights are w_i = floor(cappedBurnAmountShare_i x 10,000) over the usable entries of the agreed snapshot, plus the remainder entry of D7 with the gap to 10,000, as the commented Bisq 1 port does (`FeeReceiverService.java:94-117`). seed = SHA-256(UTF-8 "bisq-musig/trade-fee-receiver/v1" || snapshot hash || UTF-8 trade ID). target = (the first 8 seed bytes as an unsigned big-endian integer) mod W, where W is the sum of the weights. The receiver is the first entry, in the computation order of D4, whose running weight sum exceeds target. Marker: new proposal (it implements the TODO at `NonceSharesRequestUtil.java:64`).
- Accepted residual: the taker fixes the trade ID last and can grind `takeOfferDate` or a fresh profile at one hash per try. A BM that takes offers with a modified client can route f_b + f_s of every trade it takes to itself. For that taker the pick is no better than Q3 option A, and its fee income is not bound by the share cap. The loss falls on the other BMs and is limited to the fees of the grinder's own trades; traders lose nothing. Honest clients stay unbiased and every fee output stays auditable. No variant of Q3 option D removes the last mover without reordering the setup rounds. Marker: new proposal (Open point 3).

### D4 Receiver data source: Q4 option A

- The only source for the Redirect list and the fee receiver is an `AuthorizedBurningmanListByBlock` authorized by an oracle key, published by the bisq2 oracle from the Bisq 1 bridge. Marker: follows maintainer position (settled) (HenrikJannsen, bisq2#3542, closed 2025-10-26; 3273219782 and stejbac 3273373984 accept oracle trust).
- Publication is a release gate with three preconditions: content-based equality on both data classes, so that removal works; a minimum version enforced in the network, so that no node meets a type it cannot resolve (99f8e7366a); and a measurement of real bridge output (count, share sum, address types). Marker: new proposal.
- Address decoding. bisq2 gets one checksum-validating decoder (Base58Check; bech32 and bech32m as BIP 350 defines them) that returns the network and the scriptPubKey, and one classifier that names the script type or none. It is new code without a new dependency, pinned by the BIP test vectors, and replaces the regular expressions of `DelayedPayoutTxReceiverService`. Marker: new proposal.
- Entry rule. An entry is excluded if its share is zero, its address does not decode for the client's network, or its script is not P2PKH, P2SH, P2WPKH, P2WSH or P2TR. Entries with the same scriptPubKey are merged and their shares added. The computation order is share descending, then scriptPubKey bytes ascending. Marker: new proposal. One bad address must not stop trading (bisq#7203); see D7 for the limit of that.
- List rule. A list is unusable if it has no entries, if any share is NaN, infinite or negative, if the weights of D3 sum to more than 10,000, if they sum, with the remainder entry, to less than `MIN_INCLUDED_SHARE_SUM` x 10,000 (D7), or if its `publishDate` is older than `MAX_SNAPSHOT_AGE`. The age bound covers an oracle that stopped publishing, not a stalled bridge, and its value depends on the publication cadence, which is undocumented (Open point 5). Marker: new proposal.
- Conflict rule. If two authorized lists for one height have different snapshot hashes (D5), that height is unusable. This gives every oracle key holder a switch that stops new MuSig trades. Unlike a BM, an oracle key is trusted and can already misdirect every Redirect and fee by signing a wrong list; disagreement between oracles is the only signal of that, so it stops trading. Marker: new proposal (Open point 6).
- No usable list means no MuSig offer can be created, taken or accepted, with a reason. There is no fallback address, and the MuSig path never calls `FeeReceiverService.getAddress()`. Hard-coded lists exist only as a developer fixture on non-mainnet networks. Marker: new proposal (fail closed, driver 3).

### D5 Agreement: Q5 option B

- The taker selects its newest usable list and puts a reference into the contract: `burningmanSnapshotHeight` and `burningmanSnapshotHash`. The hash is SHA-256 over UTF-8 "bisq-musig/bm-snapshot/v1", height as u32 big-endian, entry count as u16 big-endian, then for each raw entry, ordered by address bytes and then share bits, the address length (u8), the address as UTF-8 and the share as IEEE-754 binary64 bits, big-endian. It covers the raw list before any exclusion, so it needs no address decoding, and two oracles that publish the same set in another order agree. Marker: new proposal. It is a format of its own, because the bisq2 `Canonical` framework has no floating-point support and its rules say to report that, not to work around it (bisq2 `.agents/skills/canonical-encoding/SKILL.md:33-36`; Open point 8).
- `MuSigContract.verify()` requires a height above 0 and a hash of 32 bytes. Marker: new proposal (as bisq#7691 does by its title).
- The maker accepts only if it holds a usable list at that height with the same hash and the height is one of its two newest usable heights. The check is one step of `MuSigTakeOfferRequestValidator`, before `InitTrade`. Two heights cover peers on adjacent publications, the case of bisq#7393. Marker: new proposal (Bisq 1 precedent: bisq#7393, #7395).
- A mismatch is an expected race, not an error. The maker rejects with a specific, retryable reason, and the taker's client retries once with its second-newest usable height before it asks the user to try later. Marker: new proposal.
- The snapshot, the fee amounts and the fee receiver are fixed at take time, persisted with the trade (ADR-0004), and used for both RedirectTxs and the fee output. Nothing after setup reads newer data. Marker: new proposal.
- Everything in D2 to D7 that produces amounts or addresses (schedule, mapping, decoder, entry and list rules, hash, pick, receiver algorithm and its constants) is frozen per `MuSigProtocol.VERSION`. A behaviour change bumps the version, and whoever recomputes later uses the implementation of the trade's version. Marker: new proposal. The Java calculation has changed once already (stejbac 7832fbf23c, 2025-10-26).
- The Redirect list and the fee receiver stay computed in Java. Each peer passes its own result to musigd, and Rust keeps its total check. Marker: follows maintainer position (settled) (stejbac #3856 body and 3273373984; HenrikJannsen 3273219782).

### D6 Caps and the varint boundary: Q6 option B

- `MAX_REDIRECT_RECEIVERS = 229`, which is floor((40,000 - 444) / 172). Any list of allowed address types then stays within the 40,000 wu of ADR-0001 D6 (e), the output count stays one byte, and the fallback of D6 (g) gets the cap it asks for. Marker: new proposal (ADR-0001 Consequences asks ADR-0007 for this cap).
- `computeReceivers` uses the computation order of D4 and stops including receivers at the count cap as well as at the existing economic limits. The remainder entry counts as a receiver. Marker: new proposal.
- Before `sign_partial`, Rust rejects with a typed error (reason `INVALID_RECEIVER_LIST`, ADR-0009 D3): a receiver list that is empty or longer than 229, a receiver address of another type, a receiver amount below `min_output_amount(fee_rate)`, a computed signed weight above 40,000 wu, and a fee receiver whose amount is below its dust limit. The checks run in `check_redirect_tx_params` and `set_trade_fee_receiver` (`rpc/src/protocol.rs:281-290,506-519`). Marker: follows maintainer position (settled) for adding the check (stejbac 3273373984); the values are a new proposal.
- Varint boundary: the boundary in Rust and Java is correct for one anchor. Replace `index == 251` and `num > 252` with named constants (`MAX_ONE_BYTE_COMPACT_SIZE = 252`, `NON_RECEIVER_OUTPUTS = 1`) in `DelayedPayoutTxReceiverService.java`, and `REDIRECT_TX_EXTRA_OUTPUTS` and `MAX_OUTPUTS_WITH_ONE_BYTE_COUNT` in `receiver.rs` (`protocol/src/receiver.rs:15,17`), and pin the boundary by tests (INV-0007-06). Marker: new proposal.
- Java's `computeReceivers` is the one production implementation. `compute_receivers_from_shares` stays a test oracle: it gets the named constants and no cap, order or remainder logic. Marker: new proposal.

### D7 Remainder and legacy addresses: Q7 option D, with a remainder entry once one is named

- Bound. A snapshot's weights must sum to at least `MIN_INCLUDED_SHARE_SUM` x 10,000, and the shares of the receivers included in a Redirect to at least `MIN_INCLUDED_SHARE_SUM`. Otherwise the list is unusable, or the setup is refused with a reason before any partial signature. Renormalisation over the included receivers stays (HEAD), so no receiver gets more than its share divided by the bound. Marker: new proposal. The value is not set here; tests are parameterised and use 0.9 (Open point 4). The cost: a small escrow at a high prepared rate is refused when the receivers below the minimum output hold more than the allowed rest.
- Remainder entry. If `REMAINDER_RECEIVER` is set for the network, every usable snapshot gets one more entry with that address and the weight 10,000 minus the sum of the usable weights; its Redirect share is that weight divided by 10,000. It takes the cap gap of Bisq 1 and the shares of excluded entries, is used for the Redirect and the fee pick alike, and is otherwise an ordinary entry. Marker: follows maintainer position (contested). HenrikJannsen would hard-code a bin (3273219782; the gap fill in 70bab1ae11); stejbac's HEAD renormalises because the oracle data has none (#3856 body); pazza83 expects the legacy addresses to stop receiving trade funds (roles#80).
- `REMAINDER_RECEIVER` is a per-network protocol constant in bisq2 `burningman`, covered by the version freeze of D5. This ADR names no mainnet address: the constant is empty there until maintainers ratify one or choose to deliver it with the oracle data (Q7 C). Until then the bound alone decides, with two consequences that make the question a release gate. If the cap gap of real lists exceeds 1 minus the bound, no mainnet trade is possible. And excluded entries count against the bound, so a BM with a large share could stop trading with an address that Bisq 1 accepts and this decoder excludes; whether such an address exists is unverified. Marker: new proposal (Open point 4).
- Legacy donation addresses. Until maintainers ratify a remainder receiver under Open point 4, the legacy donation addresses (the old burningman addresses HenrikJannsen lists on roles#80, 2025-02-09, among them 38bZ... and 34VL...) are not MuSig receivers: no MuSig path pays them through a constant, and nothing in the MuSig path uses `FeeReceiverService` (found by a source search of the bisq2 MuSig branch; the bisq2 guard tests for it are not merged yet). What happens to the funds they already hold is operational, a matter of the role holder and the DAO on roles#80, not of protocol code. The bisq2 side is to be described in a section "Legacy donation addresses" of bisq2 `docs/specifications/trade/mu-sig/burningman-receivers.md`, not written yet. Marker: new proposal (2026-11-21, awaiting maintainer ratification).

### D8 Burningmen may trade: Q8 option B

- No protocol rule excludes a BM. The protocol assumes that the counterparty may control receiver outputs of the Redirect and the fee output. Marker: new proposal; in the Bisq 1 status quo (MwithM, bisq1-dev chat 2026-07-03) the defence is the share cap, not exclusion.
- Conditions, all fund-safety:
  - (a) The TRUC Redirect of ADR-0001 D6 (e) and INV-0001-24 bound a receiver-controlled pin. Without them a trading BM is exactly the attacker of D6 (g), so D8 inherits ADR-0001 Open point 6 as a release gate. If maintainers reject TRUC, a trading BM is the residual of the D6 (g) fallback, which only trade limits bound (ADR-0008).
  - (b) The peer never supplies receivers, shares or amounts (D4, D5), and D7 bounds what filtering can add to a share.
  - (c) Before a nonzero arbitration result (ADR-0006 D9), the arbitrator checks that the escrow reached the receivers. In a self-trade both clients are modified, so the check trusts nothing a trader supplies. The snapshot is the arbitrator's own authorized copy of the named one, or signed `AuthorizedData` kept in the dispute record. The escrow E is the input value of the confirmed Redirect. The rate is derived from that tx: with F = E - 330 - (sum of receiver amounts) and W = 444 + (sum of receiver output weights), the candidates are the integers r, in sat/kwu, with r x W <= 1000 x F <= r x W + 999, at most two since W is at least 568, and each must lie within the bounds of ADR-0003. The check passes if, for one candidate, the list recomputed with the trade's protocol version from the available amount (E - 330) x 1000 - r x 444 (`protocol/src/transaction.rs:488-496`) equals the receiver outputs in order, script and amount. The same data verifies the fee output of the DepositTx against D3.
  - Marker: new proposal. The check cannot see the grinding of D3 or inflation within the bound of D7.

## Rationale

Driver 1 shapes D4 and D5. ADR-0001 already fails closed on a list mismatch (INV-0001-19), but only at aggregation and without a reason. What remains is a list both peers agree on that pays the wrong party, through wrong data (oracle trust, which maintainers accepted) or two modified clients (D8 (c)). Binding the snapshot into the contract gives an early check and gives the arbitrator its input.

D1 keeps the fee where it cannot be skipped. The output touches neither the escrow outputs nor any presigned tx, so it adds no path to trader funds. Its costs are privacy (as in Bisq 1 today), 31 to 43 vB for the seller, and the residual named in D1.

D2 follows the maintainers' model and fixes the weak spot its NOTE names, musigd parameters "slightly different to those presented to the user", with one function, one type and an invariant that BP and SP are unchanged. Deriving the fees keeps the peer-supplied contract fields to the two that cannot be derived.

D7 does not keep HEAD's unbounded renormalisation. Capping leaves a gap that Bisq 1 gives to the legacy BM. Renormalising that gap, or the shares of filtered receivers, raises every BM above its cap, which is the defence against self trades for arbitration (D8), and the arbitrator's recomputation reproduces the inflation. So the bound is decided here, and a remainder entry removes the gap without inflating anyone. Its address concerns DAO funds and an inactive role, so mainnet has none until maintainers name it. The size of the gap in real bridge output is unverified.

## Consequences

### Other ADRs

- ADR-0001: D6 (e) and INV-0001-24 are preconditions for D8. INV-0001-18's property test runs up to the cap of D6, so the 252/253 step is covered by INV-0007-06. INV-0001-01 includes the fee output. INV-0001-19 stays the last barrier.
- ADR-0003: the agreed prepared rate (its D2) is an input to the Redirect list. With the cap of D6 no signed Redirect weighs more than 39,832 wu, an upper bound for its Redirect reserve (its D4 (e)). Its D4 (e) also says how a DepositTx whose fee output carries foreign descendants is bumped (D1).
- ADR-0004: persist the snapshot (reference and content), the fee terms, the fee receiver, the receiver list and the protocol version with the trade. A restored trade never recomputes them from newer data.
- ADR-0006: D8 (c) is item 2 of its D9 gate. The signed snapshot must stay retrievable for open disputes beyond the 100-day TTL, and the arbitrator learns the trade's protocol version from signed data: `MuSigContract.tradeProtocolVersion` (field 11) in the contract that its arbitration request carries (ADR-0006 D9).
- ADR-0008: its D3 accepts the D2 mapping. Trade limits also bound the D6 (g) fallback, and D7's bound can refuse small trades.

### Proto and wire

- bisq2 `contract.proto` `MuSigContract`: add `sint32 burningmanSnapshotHeight = 9; bytes burningmanSnapshotHash = 10;`, and for the signed pinned version of ADR-0008 D5 `string tradeProtocolVersion = 11;`. Fields 1 to 8 exist in bisq2 as of the reconciliation, and the numbers are recorded in the ADR-0009 D5 field registry. This changes the contract hash, so it is part of the one coordinated `MuSigProtocol.VERSION` bump for the BETA release, and the first setup handler rejects versions outside the supported set (ADR-0001 "Proto and wire", ADR-0008 D5).
- `rpc.proto` and `AuthorizedBurningmanListByBlock`: no field change. The D6 checks use the new reason `INVALID_RECEIVER_LIST` (ADR-0009 D3).

### bisq2

- The review shows the computed fee and the payer split.
- Oracle trust: one oracle key can sign a wrong list that every peer and the arbitrator accept, or stop new trades through the conflict rule or by not publishing. A list accepted earlier must be dropped when its key loses authorization.

### Migration and rollback

- No production trades exist. Developer-mode trades across the version bump fail at the version check.
- Rollback: schedule rates of 0 remove the fee output with no wire change. Reverting D5 reverts the contract fields and the version together. If the oracle stops publishing, new trades stop after `MAX_SNAPSHOT_AGE`, and open trades keep their persisted snapshot.

## Executable invariants

Layers follow ADR-0001. bisq2 unit tests are Java; "runtime" means production code performs the check and aborts with a typed error or a rejection reason. INV-0007-11 and 13 need the version 3 Redirect of ADR-0001, which is not in code yet.

- INV-0007-01 (unit, bisq2; runtime): snapshot validation. A list with no entries, or with a NaN, infinite or negative share, is unusable. An entry with share 0 or -0, an address for another network, a bad checksum, a mixed-case bech32 string or a witness version above 1 is excluded, and the rest stays usable. Two entries with one scriptPubKey are merged. Weights above 10,000 or below the bound of D7, and a `publishDate` older than `MAX_SNAPSHOT_AGE`, make the list unusable. With no usable list the lookups return empty, create, take and accept are refused with a reason, and no MuSig code path returns a hard-coded mainnet address. Two authorized lists at one height with different hashes make that height unusable; the same set in two orders does not.
- INV-0007-02 (unit and KAT, bisq2): the snapshot hash matches a fixed known-answer vector. Changing the height, one address byte or one share bit changes the hash; reordering the entries does not.
- INV-0007-03 (unit, bisq2; runtime): the maker accepts the taker's snapshot reference only if it holds a usable list at that height with the same hash and the height is one of its two newest usable heights. Otherwise `MuSigTakeOfferRequestValidator` rejects with the retryable reason, and no musigd call is made. With usable heights h1 < h2 < h3, a taker holding {h1, h2} and a maker holding {h2, h3}: h2 is accepted and h1 rejected. `MuSigContract.verify()` rejects height 0, a negative height and a hash that is not 32 bytes.
- INV-0007-04 (unit and property, bisq2): `computeReceivers` is pure. For random usable snapshots up to 999 entries of all allowed types, random amounts and fee rates, the result has at most 229 receivers, its weight 444 + sum of output weights is at most 40,000 wu, every amount is at least max(1000, ceil(256 x rate / 1000)), and the total cost is within 999 msat of the available amount. The result is invariant under permutation of the input list. 230 equal-share P2TR entries with ample funds give exactly 229 receivers, and the dropped one is the last in the computation order.
- INV-0007-05 (unit, rpc; runtime): with each other input valid, `get_partial_signatures` returns a typed error and produces no partial signature for 0 or 230 receivers, a receiver amount one sat below `min_output_amount`, a non-allowed script type, and a list whose computed signed weight is 40,001 wu or more. 229 P2TR receivers are accepted, and the signed RedirectTx then weighs 39,832 wu. `set_trade_fee_receiver` rejects an amount below the address's dust limit.
- INV-0007-06 (unit, protocol and bisq2): the constants are named and shared by `total_output_cost_msat` and `compute_receivers_from_shares`. For receiver counts 251, 252 and 253 with one anchor, the cost in msat equals the fee rate times (the real signed weight of the built RedirectTx minus 444 wu) plus the amounts, exactly. A variant with `NON_RECEIVER_OUTPUTS = 2` moves the step to 251 receivers. The Java test asserts the same vectors.
- INV-0007-07 (KAT, protocol and bisq2): one shared vector file (entries, available msat, fee rate, expected receivers) without share ties, below the count cap and without a remainder entry is asserted by the Java `computeReceivers` and the Rust test oracle. Ties, the cap and the remainder entry are Java vectors. The files are frozen per released `MuSigProtocol.VERSION`; a new version adds files.
- INV-0007-08 (unit and property, bisq2): `MuSigTradeFee.compute` and `MuSigDepositParams.fromContract`.
  - Integers only, deterministic; zero rates give no fee output.
  - A non-zero f_b + f_s is at least 546 sat and at most the stated fraction of T, 0 <= f_b < T, and T - f_b is above the dust limit; other contracts are rejected before `InitTrade`.
  - For every contract, B' = B + f_b, T' = T - f_b and the fee output equals f_b + f_s, so BP = B' + T' = B + T and SP = S. The seller funds T + S + f_s and the buyer B + f_b.
  - Refund equivalence: a payout of B to the buyer and T + S to the seller leaves the buyer down by f_b and the seller by f_s, before mining fees.
  - The `NonceSharesRequest` of the maker handler and of the taker handler carries exactly the values of `fromContract`, and the request builder has no overload that takes raw amounts.
- INV-0007-09 (unit, bisq2; runtime): the contract carries the snapshot reference. Both peers derive the same fees and the same `tradeFeeReceiver` (address and amount) from the contract and the snapshot and pass them to musigd. A setup message with another `MuSigProtocol.VERSION` is rejected before any musigd call.
- INV-0007-10 (unit and KAT, bisq2): the fee receiver selection matches fixed known-answer vectors (seed bytes, target, index). For every entry, the targets cumulative weight - 1 and cumulative weight select that entry and the next one. With a remainder entry W is 10,000. A chi-square test over a fixed set of 100,000 synthetic trade IDs is a smoke test.
- INV-0007-11 (regtest, rpc): in a full trade with a fixture snapshot, the confirmed DepositTx has exactly one output to the selected address with f_b + f_s sat. Both RedirectTxs pay exactly the computed list, and a version 3 RedirectTx with 229 P2TR receivers is accepted by `testmempoolaccept` once its WarningTx is confirmed.
- INV-0007-12 (unit, bisq2 arbitration; ADR-0006): the arbitrator's check uses an authorized copy of the named snapshot, the confirmed Redirect's input value and the rate candidates of D8 (c), and nothing a trader reports. It accepts only if the recomputed list equals the receiver outputs in order, script and amount. Flagged, with no nonzero result: one receiver paid 1 sat more; an address not in the snapshot; a list that is correct only for a rate the Redirect did not pay; a snapshot copy without a valid oracle signature; a derived rate outside the bounds of ADR-0003. A one-receiver Redirect with two rate candidates is accepted when either reproduces it.
- INV-0007-13 (regtest, rpc; extends the version 3 Redirect cases of INV-0001-24, that is its sibling-eviction case and its case (a), and asserts nothing about the version 2 WarningTx of case (b)): the counterparty's wallet controls one receiver address and attaches a child to its receiver output of the unconfirmed version 3 Redirect. The redirecting trader's anchor child with a higher fee and fee rate evicts it, and the Redirect confirms before the poster's ClaimTx matures.
- INV-0007-14 (unit, bisq2; ADR-0004): a trade persisted after setup and restored while a newer snapshot exists uses the persisted snapshot, fee terms, fee receiver and receiver list.
- INV-0007-15 (unit and KAT, bisq2 and protocol): address decoding, in two layers. Encoding: the decoder accepts every valid and rejects every invalid test vector of BIP 350, and Base58Check vectors for each network; a version 0 program with a bech32m checksum and a version 1 program with a bech32 checksum are rejected. Type: of the validly encoded vectors, only P2PKH, P2SH, P2WPKH, P2WSH and P2TR are classified as allowed; witness versions 2 to 16 and a version 1 program that is not 32 bytes are not. A shared vector file is also asserted in Rust: a string decodes exactly when rust-bitcoin parses it for the network, the scriptPubKey equals `Address::script_pubkey`, and the classifier agrees with the allowed-type predicate of D6.
- INV-0007-16 (unit, protocol and rpc): the buyer's model returns `InvalidPsbt` from `compute_unsigned_tx`, and produces no nonce use and no signature, for a seller half whose fee output pays another address, pays 1 sat more or less, is missing, or is not at index 1. With equal receivers the DepositTx is built, and with none there is no fee output. A seller half with a fee output the buyer does not expect is pinned at HEAD's behaviour, with the buyer's funding amount unchanged.
- INV-0007-17 (unit and property, bisq2): share bound and remainder, parameterised by `MIN_INCLUDED_SHARE_SUM`.
  - With a remainder receiver the weights sum to exactly 10,000, and the entry's weight equals the cap gap plus the weights of excluded entries.
  - Without one, a list whose weights sum below the bound is unusable.
  - `computeReceivers` refuses when the included shares sum below the bound.
  - Every amount it returns is at most max(minimum output amount, share x available sats / bound + 1).
  - Each non-empty `REMAINDER_RECEIVER` decodes for its network as an allowed type. The mainnet value is empty; this is a gate marker that changes only with a ratified address.

## Implementation notes

Ordered work items. Steps 1 to 5 need no wire change and can land separately; step 6 is the wire change; step 7 is an oracle rollout of its own. The Rust changes run through stejbac, who asks that protocol changes are left to them or run through them first (#204 comment 5768366737).

1. Tests first: INV-0007-06, 07 and 16 against HEAD, then INV-0007-04, 05 and 17 as failing tests.
2. bisq-musig `protocol/src/receiver.rs`: the constants of D6 and an allowed-script-type predicate. `rpc/src/protocol.rs`: the D6 checks in `check_redirect_tx_params` and `set_trade_fee_receiver`, with new `ProtocolErrorKind` variants.
3. bisq2 `common`: the address decoder (INV-0007-15).
4. bisq2 `burningman`: content equality; a `BurningmanSnapshot` value type (height, usable entries, remainder entry, hash); validation, conflict detection and a lookup of the usable snapshots.
5. bisq2 `trade`: `computeReceivers` with the decoder, order, count cap, bound and named constants; `MuSigTradeFee`, `MuSigDepositParams` and the fee receiver selection. `NonceSharesRequestUtil` and `PartialSignaturesRequestUtil` read the trade's persisted terms and keep the hard-coded values only as the non-mainnet fixture.
6. bisq2 `contract.proto` fields 9 and 10 with `verify()`, the validator step, the retry, and the `MuSigProtocol.VERSION` bump.
7. bisq2 oracle: enable `burningmanGrpcService` once the preconditions of D4 hold.
8. Desktop: review and trade details show the fees; offers are blocked without data; `take-offer.md` is updated in the same change.
9. Arbitration check of INV-0007-12 (with ADR-0006).
10. Regtest INV-0007-11 and 13, after the version 3 Redirect exists.

## Open points for maintainers

1. Trade fee mechanism beyond the first release: silent payments (#27, #165) or decoupled fees (#166). Is a fee required for 2.2.0 at all (Q1 option E)?
2. The fee schedule values (maker and taker rates, floor, cap) and whether they are protocol constants or DAO parameters from the oracle. In the second case the contract needs a reference to the parameter set.
3. Accept the grinding residual of D3 (a BM taker collects the fees of its own trades), reorder the setup rounds for a commit-reveal seed, or split the fee over all BMs (Q3 option C).
4. Remainder and share bound (D7):
   - Should a remainder receiver exist? If so, which mainnet address, given roles#80, and is it a bisq2 constant (HenrikJannsen 3273219782) or oracle data the DAO can change? Without one the two limits of D7 apply.
   - The value of `MIN_INCLUDED_SHARE_SUM`, and whether refusing small trades is acceptable.
   - Real bridge output: do the shares sum below 1, and by how much? It was not measured here.
   - Legacy donation addresses: until a remainder receiver is ratified here, the legacy donation addresses are not MuSig receivers, and handling the funds they hold is operational (roles#80); see D7 and the section "Legacy donation addresses" of bisq2 `docs/specifications/trade/mu-sig/burningman-receivers.md`, not written yet.
5. Staleness and rollout: the oracle's publication cadence, the value of `MAX_SNAPSHOT_AGE`, an absolute bound that needs a trusted chain height (ADR-0005; at the reconciliation `InitTrade` reports the trade wallet's synced tip, `rpc/src/server.rs:180-186`), and the minimum version before publication is enabled.
6. Oracle trust: should a snapshot need matching lists from two oracle keys? Is a halt on conflicting lists (D4) wanted, next to the halt powers of ADR-0008?
7. Cross-ADR assumptions, checked against the final texts in the cross-ADR pass:
   - ADR-0003 delivers one agreed and persisted prepared rate with a floor and a cap. Its D4 (e) now covers a DepositTx whose fee output carries foreign descendants (own change child only, fallback the reclaim).
   - ADR-0006 keeps the check of D8 (c) in its D9 gate with the chain-derived rate, keeps the signed snapshot for open disputes, and reads the trade's protocol version from the signed contract (its D9).
   - ADR-0008 keeps accepting the D2 mapping in its D3 and keeps no minimum trade amount beyond the 10 USD of HEAD (its D1), so D7's bound refuses per trade.
   - ADR-0001 D2 and D6 (e) land in code; its implementation note 9 now says they are planned, which matches the reconciliation state.
8. The snapshot hash is a byte format of its own (D5). Should the `Canonical` framework get floating-point support instead?
