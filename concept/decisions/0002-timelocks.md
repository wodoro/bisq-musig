# ADR-0002: Timelock values, seller release cutoff and response timing per network

Status: Proposed (needs maintainer ratification). Date: 2026-11-17. Depends on: ADR-0001.

## In brief

**What it decides:** how long each lock on the prepared transactions is, how both traders agree on those values, and when musigd acts on its own after the trade ends or after a peer posts a Warning Tx.

### Decisions

| | Decision | Why | Origin | Built |
|---|---|---|---|---|
| D1 | All locks count blocks (relative, BIP68). No time-based or absolute locks. | Simple and predictable; matches the existing code. | Follows a maintainer | Yes |
| D2 | Mainnet and public testnets: Warning lock W = 1440 blocks (about 10 days), Redirect lock R = 1 block, Claim lock C = 1440 blocks. Regtest: 5, 1, 5. | C goes up from the old 720: with 720, a trader who checks Bisq once a week could miss the window and lose the escrow. An uncontested claim then takes W + C, about 20 days. | W follows a maintainer placeholder; C is new | Yes |
| D3 | The values come from the network and the protocol version only. Peers never send or adopt them; any change bumps the protocol version. A peer with other values cannot finish setup. Each trade stores its values, so a restored trade keeps them. | Nothing to negotiate means nothing to attack or get wrong. | New (derivation from the network follows a maintainer) | Yes |
| D4 | After the seller releases its key share (message F), its musigd sends the Swap Tx itself if the buyer's key share (G) does not arrive within about a day (144 blocks), and at the latest about a day before the buyer could post a Warning Tx. A late release is still allowed; the Swap Tx then goes out at once. Release is refused once a peer's Warning Tx has confirmed or the trader decided to post its own. | The seller gets paid even if the buyer disappears, and the rule survives a restart because it lives in musigd, not in a bisq2 timer. | New; replaces bisq2's 24 h in-memory timer | Yes |
| D5 | When the peer's Warning Tx confirms: the Penalty Tx goes out at once if the trader holds the key for it. Otherwise the Redirect Tx goes out after a short grace for pending messages (6 blocks, or sooner when bisq2 says all messages are processed), and at the latest about a day before the peer can claim. The poster's own Claim Tx goes out at the first block it is valid. | A late key share can still turn the answer into a Penalty, while the Redirect is never too late. | New | Partly: no bisq2 signal yet, so the Redirect always waits the 6 blocks |
| D6, D7 | Housekeeping: unknown closure types return a typed error; test-only lock values stay test-only. | None needed | New | Yes |

### Questions for maintainers

For each question, "Today" says what the PR does now. Please reply "keep", or name the option you want; the last column says what changes then.

| | Question | Today | Other options, and what they change |
|---|---|---|---|
| 1 | How long is the Warning lock W? | 1440 blocks (about 10 days) on every market | 1728 blocks; or a value per market, as in Bisq 1 (needs the market type passed to musigd and a protocol version bump) |
| 2 | How long is the Claim lock C? Is "a trader checks Bisq at least once a week" the assumption we design for? | 1440 blocks, safe for a weekly check | 720 blocks (only safe if traders check at least every 4 days); or 2016 for more slack. Either is a one-constant change |
| 3 | Who waits for the buyer's key share G after the seller releases F? | musigd, with the wait stored on disk | bisq2's existing 24 h timer (lost on restart); or send the Swap Tx with every F (no cooperative close any more) |
| 4 | Which values do public test networks use? | The mainnet values | A shorter test profile, for faster test trades |
| 5 | Which bisq2 event tells musigd "all pending trade messages are processed"? | None yet: musigd waits 6 blocks instead | Name an event; musigd then answers sooner after a restart |
| 6 | Trade messages expire after 10 days, about as long as W. Should bisq2 re-send its last trade message when it reconnects? | Partly: bisq2 re-sends the account data and the taker's deposit message, but not the later messages E, F and G | Re-send the last message of every step on reconnect, in bisq2 only (no change to musigd) |

### Depends on

ADR-0001 (the transaction set). Fees (ADR-0003), persistence (ADR-0004) and chain watching (ADR-0005) must support these timings.

## Context

This ADR sets the relative lock values of the prepared transactions per `Network` variant, the local timing policy on top of them (when the seller's SwapTx is due after message F, the response margin and the grace for pending trade messages), and how the values are agreed and checked between peers. It builds on [ADR-0001](0001-transaction-set-model.md): the 1-block Redirect lock (D2), the seller's exits after F (D3 (e)) and the confirmed-only response to a peer WarningTx (D4, D6 (c)). Fees are ADR-0003, persistence ADR-0004, chain observation and broadcast ADR-0005, limits ADR-0008 (see [README.md](README.md)).

Code was read at branch `feat/musig-completion` at the same state as ADR-0001 (the commits in between only add and edit ADR-0001 and the decision index), and re-read at the reconciliation for the cross-ADR pass (second revision note below). bisq2 was read at branch `feat/musig-completion` as of the reconciliation. Paths are relative to the bisq-musig root unless they name bisq2 or a dependency. Chats, issues and reports are cited as data. No code was built or run.

Revision note (setup abort and coin release, 2026-11-22): the D2 row of `SETUP_TTL` names its implementation; an agent change, not a maintainer review. No decision changed its option.

Revision note: this revision resolves the findings of three internal role-based reviews, none of which is a maintainer review or an approval. All code claims were re-read at the commits above.

Revision note (cross-ADR reconciliation, 2026-11-17): this revision reconciles the ADR with ADR-0001 and ADR-0003 to ADR-0009; it is not a maintainer review. Code citations and HEAD statements were re-read at bisq-musig as of the reconciliation, so "HEAD" below means that state unless a sentence names the first reading. Changed: the Context facts that the reconciliation state made stale (network of the live `TradeModel`, real tip, `close_trade`), `swap_due` named as the single due rule (D4), the deadline constants `SETUP_TTL` and `DEPOSIT_TIMEOUT_BLOCKS` and the meaning of response_margin (D2), `FINAL_DEPTH` cited by name, the Consequences, and Open points 2, 8 and 9. No decision changed its option.

### Notation

- h_D is the height of the block that contains the DepositTx in the current best chain, h_W the same for a WarningTx. Both are re-read on every block, so they follow reorgs in either direction.
- t is the tip height the trader's daemon has seen. t_F is the tip at which the seller's daemon first produced message F. t_start is the tip at which the daemon last started.
- W, R and C are the warning, redirect and claim locks in blocks, all BIP68 height-based relative locks.
- BIP68 validity: a tx whose input has relative lock n and spends an output confirmed at height h can be mined at height h + n or later, so a node accepts it into its mempool once its tip is h + n - 1. Hence a WarningTx can be mined from h_D + W, a RedirectTx from h_W + 1 and a ClaimTx from h_W + C. A response to a WarningTx must be mined at height h_W + C - 1 at the latest.

### Lock values and where they are read

| Lock | Mainnet constant | Regtest | Consumers |
|---|---|---|---|
| W, both inputs of both WarningTxs | `MAINNET_WARNING_LOCK_TIME` = 144 * 10 = 1440 (`protocol/src/transaction.rs:29`) | 5 (`:24`) | `rpc/src/protocol.rs:219` |
| R, RedirectTx input | `LockTime::ZERO` (`:31`), encoded as 0xFFFFFFFD (`:209-214`) | ZERO (`:25`) | `rpc/src/protocol.rs:220` |
| C, ClaimTx input and claim leaf CSV operand | 144 * 5 = 720 (`:33`) | 5 (`:26`) | `rpc/src/protocol.rs:221` (nSequence), `:359-360` through `protocol/src/script_paths.rs:18-23,80-89` (leaf) |

- Each constant carries a "TODO: Consider further" (`protocol/src/transaction.rs:28,30,32`); the one on W adds "we may want different delays for fiat & altcoin trades".
- `TradeModel::new(trade_id, my_role, network)` reads W, R and C from the network it is given (`rpc/src/protocol.rs:204-226`, lock times at `:218-222`) and the claim lock again for the escrow merkle roots (`:359-360`): two reads of one source. At the reconciliation `MusigImpl` passes the network of the daemon's BMP wallet, which is `musigd --wallet-network`, default regtest (`rpc/src/server.rs:186-190`, `rpc/src/bin/musigd.rs:48-50`). The daemon's trades use the real wallet, and the mock wallet is a `cfg(test)` fixture only. So regtest trades run 5, ZERO and 5, while signet, testnet and testnet4 trades run the mainnet values (W 1440, R ZERO, C 720); mainnet trades are refused by `trades_allowed_on` (`rpc/src/server.rs:129-151`).
- R is still ZERO at the reconciliation (`protocol/src/transaction.rs:25,31`). ADR-0001 implementation note 9 now says the same: nSequence 1 is planned behind a constant and release-gated.
- `bitcoin::Network` in the pinned bitcoin 0.32.102 has five variants (Bitcoin, Testnet, Testnet4, Signet, Regtest) and is not `#[non_exhaustive]` (`src/network.rs:70-87`), so a match without a wildcard is possible today. At HEAD `_ =>` arms map Testnet, Testnet4 and Signet to the mainnet values (`protocol/src/transaction.rs:53,60,67`); since the reconciliation these are, with regtest, the networks on which trades can run. `relative::LockTime::from_height` takes a `u16`.
- No lock value is on the wire (`rpc/src/main/proto/rpc.proto`). Its only height fields (`:56,126`) are real at the reconciliation: `InitTrade` reports the trade wallet's synced tip (`rpc/src/server.rs:180-186`), and the confirmation streams follow the wallet's view of the deposit (`rpc/src/server.rs:495-511`). Reorg handling is still open (a TODO at `rpc/src/server.rs:472-473`).
- The claim leaf pushes its operand with `push_sequence` (`protocol/src/script_paths.rs:86`): 5 compiles to `OP_5`, 720 and 1440 to a 2-byte push.

### Closure and state code at HEAD

- `set_seller_ready_to_release` (`rpc/src/protocol.rs:798-808`) carries the NOTE at `:799-803` (stejbac, 7a80148, 2026-08-03): closing "near to (or after) the timelock expiry of the buyer's Warning Tx" is "somewhat unsafe", because a forced SwapTx "could then be replaced by it, without the seller realising, but the seller won't have a signed Penalty Tx in that case", and "TODO: Consider adding a protection against such late closures."
- `close_trade` (`:810-845`, 7f46619) has TODOs for committing to the SwapTx broadcast (`:818`), having seen the SwapTx on the network (`:835`) and committing to the CustomPayoutTx broadcast (`:839-840`). At the reconciliation the cooperative branch imports the payout key into the wallet (`:820-829`, with a TODO that neither the close nor the key release checks the deposit's confirmation), the forced branch still carries the import TODO (`:830-832`), and any other closure type returns `ProtocolErrorKind::UnsupportedClosureType` before the state changes (`:842`), where the first reading had `todo!("unimplemented closure type")`. A forced closure moves to `TradeClosed(Forced)` at once and logs a warning that the SwapTx was not broadcast (`rpc/src/server.rs:403-409`).
- A key share is readable only in `SellerReadyToRelease` and `TradeClosed(Cooperative)` (`rpc/src/protocol.rs:742-745`). The own-Warning states are entered at decision time: "we have persisted our decision not to close the trade normally and broadcast our Warning Tx instead. It may or may not have successfully broadcast or confirmed yet" (`protocol/src/state.rs:26-33`, stejbac, e57137a). `BuyersWarning` (0x01b) and `SellersWarning` (0x02b) are incomparable with `SellerReadyToRelease` (0x007) and `TradeClosed(Cooperative)` (0x047) (`:128-143`). So at HEAD a trader in its own Warning state cannot release its share, and a seller that has released F cannot record a BuyersWarningTx (INV-0001-21 (b) fails at HEAD). Neither is asserted by a test.

### bisq2 timing at HEAD

- A 24-hour in-memory `Scheduler` drives both forced closures (bisq2 `trade/src/main/java/bisq/trade/mu_sig/MuSigTradeService.java:771-777`). The seller starts it after producing F (`.../events/seller/PaymentReceiptConfirmedEventHandler.java:48`), inside `process()`, before `commit()` and the send; the buyer after E (`.../events/buyer/PaymentInitiatedEventHandler.java:50`). It is a wall-clock inline literal, not persisted, and stopped on shutdown (`MuSigTradeService.java:315-316`).
- On expiry the seller calls `CloseTrade` with no arguments (`.../events/seller/SellersCloseTradeTimeoutEventHandler.java:36-49`), the forced SwapTx path. The buyer's handler is a stub that only logs (`.../events/buyer/BuyersCloseTradeTimeoutEventHandler.java:35-58`).
- MuSig trade messages are mailbox messages with a 10-day TTL counted from creation (`.../messages/network/MuSigTradeMessage.java:39`).
- `PendingTradeMessages` holds messages that arrived before their trade protocol existed, in memory, cleared on shutdown (`MuSigTradeService.java:170,319,542`). No "mailbox processed since startup" signal exists.
- Payment rails declare a `TradeDuration` from 24 hours to 8 days (bisq2 `account/src/main/java/bisq/account/payment_method/TradeDuration.java:26-34`). Only `CASH_BY_MAIL` has 8 days (`.../fiat/FiatPaymentRail.java:331`); `SEPA` has 6 (`:356`). Nothing under `trade/.../mu_sig` reads it, so the period is not enforced. The trade screen counts it from the take-offer date (bisq2 `apps/desktop/desktop/.../mu_sig/trade/pending/trade_state/MuSigTradePhaseBox.java:133-143`).
- Each trade message carries `MuSigProtocol.VERSION = "1.0.0"` (bisq2 `trade/src/main/java/bisq/trade/mu_sig/protocol/MuSigProtocol.java:32`); `verify()` does not compare it (ADR-0001, Proto and wire). A filter-driven gate `verifyMinVersionForTrading` exists (`MuSigTradeService.java:1007-1012`). MuSig activates only in `DevMode` (bisq2 `mu-sig/src/main/java/bisq/mu_sig/MuSigService.java:166`).

## Already stated by maintainers

- stejbac, 329b3b0 (2025-08-31), which introduced `NetworkParams`: "Currently, this is a flat 10-day (1440-block) Warning Tx delay and a 5-day (720-block) Claim Tx delay, which may need further consideration." The constants are "the default prepared-tx locktimes on networks besides Regtest".
- stejbac, 7a80148: the NOTE on late seller closure quoted above. stejbac, 7f46619: the `close_trade` TODOs. stejbac, e57137a: the own-Warning state is a persisted decision made before the broadcast.
- stejbac, PR #174 review comment 3783310378 (2026-08-14), as cited in ADR-0001: the buyer should not wait for SwapTx finality, "which is just a line in the sand", before marking the trade closed, and still needs its Penalty because the SwapTx can be replaced.
- stejbac, `rpc/musig-trade-protocol-messages.txt:35-37`: G is a courtesy message that "should be sent as soon as the buyer goes online and picks up message F".
- ChrisSon15, `concept/SingleTxOverview.md:144-153` (1c0c0ae): the Redirect delay t1 "gives Bob some time to use Option 1 (the key spend)"; the longer ClaimTx delay t2 covers an inactive trader.
- ChrisSon15, `concept/API.md:3` (73a324e): Rust keeps "all cryptogrphy and blockchain access inside rust, but not more. All other logic shall be implemented in Java Protocol". `:13-14`: a timeout on the seller's side broadcasts the SwapTx, and a button releases at once; neither is assigned to a layer. `:17-20`: with no key, "set a timer to wait until t1 expires"; the Redirect and Claim broadcasts are "Rust automatic".
- ChrisSon15, `concept/ProtocolSubStates.md:32`: a WarningTx counts once confirmed, "seeing in mempool is not enough". `concept/pinningattack.md:77-86` (#208): a 1-block Redirect delay "is negligible compared to the `ClaimTx` delay"; respond "before the `ClaimTx` delay expires".
- ChrisSon15, `concept/watchtower/OverviewWatchTowers.md` (f049e95): a mobile app "would need to check the status every week or so" (`:40`); users should withdraw "within (claim TX timelock)" (`:52-53`); to start, "a service on the operating system, which does a check once a week" would be sufficient (`:90-93`). This is one author's first-version proposal; no other maintainer is on record agreeing.
- Taken from ADR-0001 and not re-verified here: Discussion #138 (ChrisSon15, no mempool access in the first version) and the chat of 2026-09-25 on the 1-block Redirect delay with stejbac's unnamed reservation (ADR-0001 D2, Open point 1).

HEAD behaviour that is not a stated position on timelocks:

- bisq2 15c5aaf4b4 (HenrikJannsen, 2025-05-16, "Complete WIP trade process") introduced the 24-hour close timeout; 134cb5f01e (HenrikJannsen, 2026-02-18) added `TradeDuration` for the progress bar.
- Predecessor: Bisq 1 `core/src/main/java/bisq/core/btc/wallet/Restrictions.java`, `getLockTime`: "10 days for altcoins, 20 days for other payment methods", for its delayed payout tx.

## Decision drivers

1. Fund safety. Every value must leave an honest trader that is online, or checks at the documented cadence, enough blocks to get its response confirmed under a fee spike. No value may let one trader take the other's funds. Avoiding the Redirect for an honest trade counts too, because it moves both deposits and the trade amount into arbitration.
2. Correct arithmetic. Every rule is a predicate over block heights with defined off-by-one behaviour, on all five `Network` variants.
3. One source of truth per value. No value is adopted from the client or the peer. A mismatch fails closed before the deposit is signed (INV-0001-19).
4. Liveness cost. Long locks keep funds locked when a peer is unresponsive. The time to an uncontested claim is W + C.
5. Compatibility and scope. No production trades exist, so values can change now, with a trade protocol version bump (ADR-0001). Prefer the smaller change where safety does not need the larger one.

## Options considered

### Q1 Lock unit

- A: BIP68 height-based locks (HEAD). Pros: exact and testable on regtest; the chain observer counts blocks too. Cons: wall-clock time varies with the block rate, so sizing needs an allowance.
- B: BIP68 time-based locks. Pros: closer to wall-clock periods. Cons: median-time-past lags the tip, regtest needs mocked time, and the rules would mix two clocks.

### Q2 Warning lock W on mainnet

The sizing uses a 15 percent block-rate allowance for blocks that arrive faster than every 10 minutes. It is a policy knob, not a measurement. In blocks with the allowance: 6 days 994, 7 days 1160, 8 days 1325.

- A: 1440 flat (HEAD placeholder). Pros: its author's starting value; the smallest change; equal to the mailbox TTL at the nominal rate; shortest wait before escalating against a vanished peer. With the cutoff of D4 (h_D + 1295) every rail up to 7 days releases in zone A under the allowance, as does the 8-day rail at the nominal rate (1152). Cons: on the 8-day rail with a fast chain, a seller who confirms in the last hours releases in zone B, 114 blocks before the BuyersWarningTx can enter a mempool, and closes on chain: a fee and privacy cost, not a safety one.
- B: 1728 flat (12 days). Pros: the 8-day rail stays in zone A under the allowance. Cons: two more days on every sad path of every rail, to cover one rail whose period is a display value that nothing enforces; presigned fee rates age longer; W passes the mailbox TTL.
- C: per trade type, as in Bisq 1 (10 days for crypto, 20 for fiat), or per rail from `TradeDuration` (the TODO at `protocol/src/transaction.rs:28`). Pros: short locks for fast rails, more time for mediation on slow ones. Cons: the type must reach Rust, both peers must derive the same value, more cases to test. A later version (Open point 1).
- D: asymmetric W (longer on the BuyersWarningTx only). Not pursued: both sides need the trade period to elapse first.

### Q3 Claim lock C on mainnet

- A: 720 (HEAD placeholder). Pros: shorter wait for a poster whose peer is unresponsive. Cons: the usable response window is C - 1 - response_margin - message_grace = 569 blocks, under 4 days, which is shorter than the weekly check that `concept/watchtower/OverviewWatchTowers.md:40,90-93` proposes. A trader on that cadence can lose the escrow to a breaching WarningTx.
- B: 1440. Pros: 1289 usable blocks against 1160 for one week with the allowance (slack 129 blocks, under a day); the leaf operand stays a 2-byte push. Cons: five more days before an uncontested claim; a trader away for more than about 8 days is still exposed.
- C: 2016. Pros: 1865 usable blocks, about 11 days with the allowance. Cons: four more days again, for a cadence nobody has proposed.

### Q4 Public test networks and regtest

- A: Testnet, Testnet4 and Signet use the mainnet values through an explicit, exhaustive mapping; regtest keeps 5 and 5. Pros: what is tested is what ships, including long-running behaviour; follows 329b3b0; fast regtest suite. Cons: a sad path on a public test network takes about 20 days; the 5-block regtest profile never exercises the mainnet leaf shape or sequences.
- B: a short staging profile (for example W 144, C 144) on public test networks. Pros: sad paths in two days. Cons: differs from mainnet exactly where timing bugs live.

### Q5 Agreement between peers

- A: no negotiation. The values are a function of the network and the protocol version; the version check is the explicit check, MuSig2 aggregation the backstop. Pros: nothing to adopt; no wire change; complete, because every lock enters a sighash both peers sign. Cons: the version check does not exist yet (INV-0001-27); without it a mismatch fails only at aggregation, with a generic error.
- B: exchange the values or a digest in the setup messages. Pros: an early, specific error. Cons: a new field in both repos; diagnostic only.
- C: the maker proposes values. Rejected: a peer-chosen claim lock of 1 block is a theft window unless every value is bounded.

### Q6 When the seller's SwapTx goes out after F

- A: no rule (HEAD). Rejected: the hazard in the NOTE at `rpc/src/protocol.rs:799-803`.
- B: refuse release after a cutoff. Cons: an honest seller who was paid could then end the trade only through arbitration.
- C: a cutoff with three zones, the SwapTx due at the cutoff only. Pros: an honest seller can always release. Cons: a seller who sends F and goes offline must be back in the one day before the BuyersWarningTx matures, up to ten days later; otherwise only the Redirect remains.
- D: the bisq2 24-hour timer as the only trigger. Rejected as safety trigger: not persisted, blind to the lock height.
- E: broadcast the SwapTx together with F in every zone. Pros: no presence needed after F. Cons: a second on-chain transaction on every trade, against the single-tx close (ADR-0001 drivers 2 and 3).
- F: option C plus a persisted wait for G in Rust: the SwapTx is due at the earlier of t_F + g_wait and the cutoff, and after a restart it first waits a bounded grace for a pending G. Pros: any start of the daemon after the wait triggers the broadcast, so the presence window is days, not one day; no sizing depends on an unpinned bisq2 literal. Cons: moves a wait that bisq2 holds today into Rust, where `concept/API.md:3` wants "not more" than cryptography and chain access.
- G: in zones B and C broadcast the SwapTx first and send F later. Rejected: the broadcast SwapTx already reveals the adaptor secret to a buyer who sees it, so withholding F protects nothing and only delays the buyer.

### Q7 Grace for pending trade messages before the Redirect

- A: none (ADR-0001 D6 (d) read literally). Cons: a trader coming online may redirect before a pending F or G gave it the Penalty key.
- B: a fixed block count after h_W. Cons: a trader that was offline past the count redirects at once on startup.
- C: wait for a signal that the trade's pending messages were processed since startup, or for a bounded number of blocks from the later of h_W and t_start, never past a hard deadline. Pros: covers the offline-then-online case; bounded. Cons: needs a signal that bisq2 does not have yet.

## Decision

Markers follow ADR-0001: "follows maintainer position" names its source; "new proposal" means no maintainer stated it. Every item needs ratification.

### D1 Lock unit: height-based BIP68 locks only

All three locks are `relative::LockTime::Blocks` values between 1 and 65535. No time-based relative lock and no absolute lock is used: nLockTime stays 0 on every prepared tx (INV-0001-07). The heights of D4 and D5 are computed locally and never committed in a transaction. Marker: follows maintainer position (329b3b0; nLockTime 0 at `protocol/src/transaction.rs:429,508,573,666`).

### D2 Profile values

| Network | W | R | C | swap_margin | g_wait | response_margin | message_grace |
|---|---|---|---|---|---|---|---|
| Bitcoin, Testnet, Testnet4, Signet | 1440 (nSequence 0x000005A0) | 1 (0x00000001) | 1440 (0x000005A0) | 144 | 144 | 144 | 6 |
| Regtest | 5 (0x00000005) | 1 | 5 (0x00000005) | 1 | 1 | 2 | 1 |

- R = 1 on every network is fixed by ADR-0001 D2 and is not a tunable here.
- W = 1440 on mainnet (Q2 option A). Marker: follows maintainer position (329b3b0, a placeholder its author marked for "further consideration"). This ADR did that consideration and found no fund-safety reason to change it: with D4 a late seller can always release, at worst on chain. Costs and alternatives: Q2, Open point 1.
- C = 1440 on mainnet (Q3 option B). Marker: new proposal. It deviates from the 720 placeholder of 329b3b0. Named fund-safety reason: the only stated offline model is ChrisSon15's weekly check, and 720 leaves under 4 usable days, so a trader on that cadence can lose the whole escrow. With 1440 the exposure starts at about 8 days of absence (7.8 with the allowance, 9 at the nominal rate). Open point 2.
- Testnet, Testnet4 and Signet use the mainnet values. Marker: follows maintainer position (329b3b0). The match is exhaustive, with no wildcard arm (new proposal). If a later bitcoin crate makes `Network` non-exhaustive, the forced wildcard arm must make `TradeModel` construction fail with a typed error and never return mainnet values.
- Regtest keeps W 5 and C 5. Marker: follows maintainer position (stejbac, 3355191 and a820cb1).
- The time to an uncontested claim on mainnet becomes W + C = 2880 blocks (about 20 days), against 2160 at HEAD.
- The four policy columns are local (D4, D5). Their values are a new proposal; the regtest ones are chosen so that every window is non-empty. Regtest swap_margin is 1 (Proposed): with 2 the cutoff was h_D + 2, the tip at which the cooperative regtest flows release F after 3 confirmations, so a due SwapTx raced their cooperative close; with 1 it is h_D + 3 and they release in zone A. W, R, C and the mainnet values are unchanged, and `URGENT_WINDOW_BLOCKS` (1 on regtest) still fits.
- response_margin includes the time to bring the daemon back: a relaunch by the ADR-0009 D8 launcher plus a wallet unlock, because the trade store is locked until the wallet is open (ADR-0004 D2) and the daemon reacts only while bisq2 runs with the wallet unlocked (ADR-0001 driver 1). 144 blocks is sized for a user who must be asked for the password, not for a process restart alone. The bisq2 UI warns before close or lock while a trade has an obligation that falls due inside its margin. Marker: new proposal.
- Setup and deposit deadlines are owned here and cited by name elsewhere. Marker: new proposal for every value (Open point 11).

| Constant | Bitcoin, Testnet, Testnet4, Signet | Regtest | Meaning and users |
|---|---|---|---|
| `SETUP_TTL` | 24 hours, wall clock | 24 hours (tests inject the clock) | A setup that has not committed `SignDepositTx` after this time is aborted and its reservations released. It never applies after that commit (ADR-0003 D4 (e) ordering rule). It is the setup timeout of ADR-0004 D5 and of ADR-0009 D3 R3. Implemented: `rpc::server::SETUP_TTL`, measured from `InitTrade` on an injectable wall clock and checked every 60 s by musigd; a restart aborts every setup at once (ADR-0004 D5 implementation note). |
| `DEPOSIT_TIMEOUT_BLOCKS` | 144 | 3 | Blocks after which the daemon reclaims the own inputs of a DepositTx that it never saw confirmed (ADR-0005 D7). The count starts for both roles at the tip of their own `SignDepositTx` commit (ADR-0005 D7), not at the first submission; the taker signs second, so its deadline is later than the maker's by the bisq2 round trip at most, and a taker that publishes between the two deadlines races the maker's reclaim, which the chain decides. So it is also the timeout that ends a maker whose taker never publishes (ADR-0009 D3 R1), and no committed trade keeps its inputs reserved without an end. |

- ADR-0003 owns `URGENT_WINDOW_BLOCKS` and `BUMP_INTERVAL_BLOCKS` for both profiles, under the constraint `URGENT_WINDOW_BLOCKS` <= min(swap_margin, response_margin) on every network (ADR-0003 Constants, INV-0003-09).

### D3 Agreement, checking and storage

- (a) No negotiation. W, R and C are a pure function of the trade wallet's `Network` and of the protocol version. `TradeModel` derives them once, at construction, into one `TimelockParams` value that every consumer reads: the three builders, the claim leaf, and the functions of D4 and D5. No RPC field, no setter reachable from `rpc::server` and no peer message sets them. A lock value that a later version carries on the wire is only compared with the local one, never adopted. Marker: follows maintainer position for deriving from the network (329b3b0); the no-adoption rule is a new proposal.
- (b) Explicit check before the nonce round: the version check of ADR-0001 (Proto and wire, INV-0001-27: the supported set of ADR-0008 D5 for setup messages, the trade's pinned version afterwards). It does not exist at HEAD, so it is a precondition of the D2 value change (Implementation note 6). Every change to W, R or C of any profile bumps `MuSigProtocol.VERSION`, in the bisq2 change that adopts the new daemon; the BETA release makes one coordinated bump for ADR-0001, 0002, 0003, 0007 and 0008. A Rust golden test and a bisq2 test pin the table (INV-0002-06); the coupling across the two repositories stays a human step that they make visible. bisq2's `minRequiredVersionForTrading` filter keeps old clients from taking offers. No new wire field. Marker: new proposal.
- (c) Backstop: a peer with other values cannot complete setup, because aggregation fails in `aggregate_partial_signatures` before `sign_deposit_psbt` (INV-0001-19). Marker: follows ADR-0001.
- (d) The policy values appear in no transaction and are not negotiated or checked. They decide when a trader acts for its own protection, so a peer with other values harms only itself. Marker: new proposal.
- (e) The `TimelockParams` of a trade are persisted with the trade (ADR-0004). A restored trade uses its stored values, never the profile of the running binary. Marker: new proposal.
- (f) A constructor with explicit `TimelockParams` and policy exists behind a cargo feature that is not a default feature and that only dev-dependencies enable, like `unimock` (`rpc/Cargo.toml:40`). Integration tests under `rpc/tests` need it and cannot see `cfg(test)` items. Marker: new proposal.

### D4 Seller release after F (ADR-0001 D3 (e))

- Cutoff tip: t_cut = h_D + W - 1 - swap_margin. A SwapTx broadcast at tip t_cut has swap_margin blocks (heights t_cut + 1 to h_D + W - 1) before a BuyersWarningTx can be mined. h_D is re-read on every block, so t_cut follows a reorg in either direction.
- Obligation: from the moment F is produced the model holds a SwapTx obligation. It stores t_F, write-once: a retry of `set_seller_ready_to_release` returns the same share and keeps the first t_F. It ends when G has been processed or when a terminal spend of SP is final at ADR-0005 D4 `FINAL_DEPTH` (ADR-0001 D4 defines terminal spends and now cites the same depth). It is durable before F leaves the process (ADR-0004). Implementation note (Proposed): a release whose commit failed (`STORE_FAILURE`, maybe applied) keeps its tip in memory if its row may be on disk, and a retry in the same run of the daemon records that tip as t_F. Right after the failure the daemon reads the trade's row through the connection that committed (`journal_mode=DELETE`, D2 of ADR-0004): the tip is kept if the row is the one the commit wrote, or if it cannot be read, and dropped if the commit provably wrote nothing, as on a full disk where SQLite rolls the transaction back; the retry then reads a new tip. Only a failed commit of the record that holds the tip decides this: one of another change, such as a chain fact, leaves the tip kept. A later tip over a written row would make another record than that row, which the store refuses, and would postpone the SwapTx. The cost of a kept tip is a shorter wait for G after a late retry, which ends the trade on chain sooner (fees, privacy), never a later SwapTx: the bound by t_cut holds, and a restart in between drops the kept tip. A release that the seller's state refuses records no tip: the key share is read before it. The tip is read before the trade is locked, and none is read while the trade keeps one; a release that read none and finds, under the lock, that a failed commit dropped the kept tip meanwhile is refused with `DAEMON_NOT_READY`, so its retry reads a new tip rather than record none, which would leave the SwapTx due only at t_cut.
- Due rule, named `swap_due`. It is the single source for when the seller's SwapTx goes out: ADR-0001 D3 (e) and INV-0001-22, ADR-0003 D4 (d), ADR-0004 D6, ADR-0005 D7 and ADR-0008 D6 cite it by name and define no rule of their own. While the obligation is open, the SwapTx is due at tip t if
  - t >= t_cut, or
  - t >= t_F + g_wait and (the messages-processed signal of D5 was given since the last start, or t >= t_start + message_grace), or
  - the client asks for a forced closure (`CloseTrade` without arguments: the user's release button, `concept/API.md:14`).
- Once due, the SwapTx is broadcast, rebroadcast on every block and fee-bumped (ADR-0003, ADR-0005) until the obligation ends. The due tip is derived on every block, never stored. The broadcast is never earlier than `swap_due` and never deferred past it: an emergency halt does not block it (ADR-0008 D6), and ADR-0003's urgent escalation is measured against the absolute deadline h_D + W. If Open point 3 drops g_wait, `swap_due` collapses to t_cut and the citations stay valid.
- Zones by t_F:
  - Zone A, t_F < t_cut: F is sent; the SwapTx becomes due after g_wait if G has not arrived, at t_cut at the latest.
  - Zone B, t_cut <= t_F < h_D + W - 1: release is allowed; the SwapTx is due at once, and the client tells the user that the trade closes on chain.
  - Zone C, t_F >= h_D + W - 1: the BuyersWarningTx can be in the next block. Release works as in zone B. The client tells the user that the buyer can still escalate and that the trade may then end in arbitration. The Redirect of ADR-0001 D6 (c) stays armed until a spend of SP is final.
- Release is refused in two cases, for both roles:
  - a peer WarningTx is confirmed (the response of D5 applies instead);
  - the trader has decided to broadcast its own WarningTx. From then on it never releases its key share, whether or not that WarningTx has confirmed. Otherwise the peer would hold the full key of the escrow that WarningTx pays into and take it with a Penalty. This is the converse of INV-0001-21 (a). It holds at HEAD because the own-Warning state is persisted before the broadcast (`protocol/src/state.rs:26-33`) and is incomparable with the releasing states; INV-0002-13 asserts it. What a buyer in `BuyersWarning` does with a late F (spending BP with the full key cancels both WarningTxs) belongs to the planned `TradeErrorState` and ADR-0004.
- Dependency: zones B and C and the armed Redirect need the seller to record a BuyersWarningTx after F, which is not on HEAD (INV-0001-21 (b)). The cutoff logic must not ship before that transition.
- Presence assumption, to be shown to the user: after confirming receipt the seller's daemon must run at least once between t_F + g_wait and t_cut, long enough for the SwapTx to confirm. A seller who stays offline past h_D + W can find a confirmed BuyersWarningTx and then has only the Redirect, within the window of D5.
- Markers: the cutoff follows ADR-0001 D3 (e) and answers the TODO of 7a80148 (stejbac) without refusing a late release. The zones, the due rule, asserting the refusal rule and holding the wait for G in Rust are new proposals. The g_wait value takes over bisq2's 24 hours (HEAD behaviour). A client-initiated SwapTx at any time follows `concept/API.md:13-14` (ChrisSon15).
- This replaces the NOTE and TODO at `rpc/src/protocol.rs:799-803`, and it is the commitment that the TODO at `:818` asks for.
- Implementation (Proposed until Open point 3 is ratified). `protocol::timelocks::swap_due` and `swap_due_tip` are the pure rule; the chain driver (`rpc/src/chain_driver/timeouts.rs`) evaluates it on every sync while the obligation is open (F released, no G, a seller in `SellerReadyToRelease`) and the Deposit Tx is in a block. t_F is the tip stored write-once with the release (`TradeRecord.seller_released_tip`); a record without it, from an older daemon, is due at t_cut only. t_start is the first tip the run's driver saw. With no `AckObligations` call yet the grace ends by block count. Once due, the Swap Tx is queued in the outbox first and the trade then closes `Forced`, as `CloseTrade` without a share closes it, so a crash in between still sends it and the next sync completes the close; degraded and error states send it too. A payout spent in a block stops it. `TradeStatus.swapDueTip` reports the due tip without the restart grace. Two provisional choices go with it. The Swap Tx has no anchor, but its one output is the seller's own wallet address, so it is fee-bumped as the Redirect Tx is (ADR-0003 D4 (f)): while a relay floor is known and its presigned rate is below the target, it goes in a package with a CPFP child of that output (and wallet coins if needed), within the spend cap of SP, at the due send and, looked at once per block, for a Swap Tx queued alone by the driver or by `CloseTrade`, until a payout is spent in a block. The child is built once, at the target of the block it is built in, and nothing bumps it again: `BumpFee` has no Swap Tx kind (and bumps no Redirect Tx yet), so a market that keeps rising after the child is built is a residual, listed as a mainnet release gate in `rpc/src/server.rs`. Without a relay floor (a backend that gives none) the SwapTx goes alone at its presigned rate. A child lifts the SwapTx over a node's mempool minimum only: Bitcoin Core 29 refuses a non-TRUC parent below its static `-minrelaytxfee` also inside a package. A regtest test confirms the SwapTx and its child on Bitcoin Core with the seller's wallet; the driver's sending of the package is covered on the mock chain only. A release of F at or after t_cut (zones B and C) can lose the seller's funds: the SwapTx races the BuyersWarningTx, and a BuyersWarningTx that wins leaves only the Redirect, which pays the redirection receivers, so bisq2 warns before such a release. The outbox resubmits it, and swap_margin blocks of slack remain before the BuyersWarningTx can be mined. A G that arrives after the forced close is refused with `ILLEGAL_STATE`, as `Forced` and `Cooperative` are incomparable: the Swap Tx is already queued and reveals the seller's share to the buyer, so no funds depend on G any more. bisq2 should treat that answer for a late G as done.

### D5 Response timing and the grace for pending messages (ADR-0001 D6 (c))

For a peer WarningTx confirmed at h_W (re-read on every block, so every height below follows a reorg):

- Penalty: if the full key of that escrow is held, at the first tip t >= h_W, with no grace. Marker: follows ADR-0001 D4 and D6 (c).
- Redirect: at the first tip t >= h_W at which the messages-processed signal was given since the last start, or t >= max(h_W, t_start) + message_grace. In every case at the latest at the response deadline t_resp = h_W + C - 1 - response_margin, which leaves response_margin blocks before the ClaimTx can be mined. Marker: new proposal. The nearest precedent is the t1 wait of `concept/API.md:17-19` and `concept/SingleTxOverview.md:144-146`, which ADR-0001 D2 reduced to one block. ADR-0001 D6 (d), "the first block where it is valid", is read as the first valid block after the grace.
- Late key: a key processed while an own Redirect is unconfirmed makes the Penalty replace it (ADR-0001 D6 (c), INV-0001-20), before or after t_resp, for as long as the escrow is unspent. A replacement must pay more than what it replaces, so it does not lower the chance of a confirmed response. The fee is ADR-0003's. Marker: follows ADR-0001 D6 (c); making no exception near the deadline is a new proposal.
- Messages-processed signal: bisq2 reports for a trade that, since its last start, the network is bootstrapped, the initial mailbox data has arrived and every stored message of that trade was handed to its handler (a key share reaches Rust through `CloseTrade`). bisq2 has no such signal at HEAD; `PendingTradeMessages` is not one. ADR-0005 D7 defines the call, `AckObligations(tradeId, revision)`: bisq2 gives it only for a revision at which every message it has received for the trade has been passed to the daemon, and never with a received F or G unapplied. Under a restriction bisq2 holds a received F or G until the restriction ends and does not pass it to the daemon (ADR-0008 D6 as amended), so it gives no signal for such a trade and the grace runs to its end (amended 2026-11-30 to follow ADR-0008 D6; the earlier text had the signal given also while a halt deferred messages; Proposed (needs maintainer ratification)). musigd offers no such call yet (`SwapDueInput::messages_processed` and `ResponseInput::messages_processed` in `protocol/src/timelocks.rs`). Without the signal the grace ends by block count, the weaker path: about an hour after startup on mainnet the Redirect goes out even if mailbox data is still arriving. The worst case is arbitration where a Penalty was possible; no funds go to the peer. Marker: new proposal.
- The poster's own claim is broadcast at the first tip at which it is valid, h_W + C - 1, with no margin. Marker: follows `concept/API.md:20` and ADR-0001 D1.

### D6 Other closure TODOs

Only the timing items are decided here; persistence, broadcast and key export belong to ADR-0004, 0005 and 0006, so the closure TODOs are settled when all are ratified.

- Unsupported closure types (`rpc/src/protocol.rs:842`): `close_trade` accepts only `Cooperative`, `Forced` and `Custom`; any other closure type returns a typed error and leaves the state unchanged. This is implemented at the reconciliation: `ProtocolErrorKind::UnsupportedClosureType` (`rpc/src/protocol.rs:1006-1007`) replaced the first reading's `todo!()` and is returned before `update_state`; it maps to gRPC `INTERNAL` (`rpc/src/pb/convert.rs:339-342`) until ADR-0009 D3 gives it the reason `ILLEGAL_STATE`. The other closures are reached through the chain triggers of ADR-0005. Marker: new proposal, already on HEAD.
- Seen on the network (`:835`): the buyer may enter `TradeClosed(Forced)` as soon as it has extracted a secret matching P_s from a SwapTx spending SP, without waiting for finality, and its Penalty watch stays armed (ADR-0001 D4, INV-0001-26). In the first version it learns the SwapTx from a block (Discussion #138). Marker: follows maintainer position (stejbac, PR #174 review comment 3783310378).
- Key export is ADR-0004 and ADR-0001 Open point 4. At the reconciliation the cooperative close already imports the payout key (`:820-829,848-877`), and the forced close does not (`:830-832`). The CustomPayoutTx commitment (`:839-840`) is ADR-0006.

### D7 Test-only driver literals

The test-only driver hardcodes Warning ZERO, Redirect 1 and Claim 2 (`protocol/src/protocol_musig_adaptor.rs:569,385,447`). The literals stay until the fate of the driver is decided (ADR-0001 implementation note 8) and must never become production values. If the driver is kept, it reads the regtest profile. Marker: follows ADR-0001.

### Clocks at a glance

W (anchor h_D), R and C (anchor h_W) are agreed through the presigned transactions and the escrow scriptPubKeys. Every other clock is local. Values are mainnet / regtest, in blocks.

| Clock | Anchor | Owner | HEAD | Decided |
|---|---|---|---|---|
| swap_margin | h_D + W | Rust, cutoff | none | 144 / 1 |
| g_wait | t_F | Rust, due rule | 24 h in bisq2 memory | 144 / 1, with t_F persisted |
| response_margin | h_W + C | Rust, response deadline | none | 144 / 2 |
| message_grace | t_start, h_W | Rust, with the bisq2 signal | none | 6 / 1 |

## Rationale

Why the implicit check is complete. W is the nSequence of both inputs of both WarningTxs and enters their BIP341 sighashes; R is the nSequence of both RedirectTxs. C is the CSV operand of both claim leaves, so it changes both escrow scriptPubKeys, which enter the WarningTx sighashes through the outputs and the RedirectTx and ClaimTx sighashes through the spent scriptPubKey. A peer that differs in any one value computes different messages, so its partial signatures do not aggregate and setup aborts before the deposit is signed. Each peer signs only messages computed from its own values, so nobody can be made to sign a weaker lock.

Why W stays 1440. W is the time before either trader can escalate alone. The cutoff is at h_D + 1295. Rails up to 7 days reach their last day before it even with the allowance, and rails up to 6 days also get the full g_wait (994 + 144 = 1138). Only the 8-day rail on a chain running more than 12 percent fast pushes a last-hour seller into zone B, where the release still works and the SwapTx has 114 blocks. That is a fee and privacy cost for one rail in a rare case and does not justify two more days on every sad path. A longer or per-type W may still be wanted for other reasons, such as more time for mediation before a trader can escalate alone, as in Bisq 1. That is a maintainer decision, not a fund-safety finding (Open point 1).

Why C = 1440. A breaching WarningTx after F and G (ADR-0001 D4) or after F alone (D3 (e)) must be answered within C - 1 blocks, and the attacker picks the moment. The victim's check interval plus the confirmation time must fit. One week is 1160 blocks with the allowance; adding response_margin and message_grace gives 1310, which fits in 1439 and not in 719. The slack is thin: one missed weekly check is outside the window. C = 1440 moves the failure threshold from about 4 days to about 8 and does not remove it. The complements are the sweep that ADR-0001 D4 recommends (its Open point 4), trade limits (ADR-0008) and a clear user warning.

Why margins of 144 blocks. The SwapTx and the responses can be bumped through their own output or anchor (ADR-0001 D6 (b), (d)), so a day of blocks is enough to outbid a fee spike. The margin is not a reorg defence: a SwapTx mined at h_D + W - 1 and lost in a one-block reorg competes with the BuyersWarningTx again. The defences are the rebroadcast on every block and the armed Redirect, which stay until the spend of SP is final.

Why zones instead of a refusal. A refusal after the cutoff would force an honest trade into arbitration, the outcome the cutoff is meant to avoid. F is irrevocable once it leaves and the SwapTx confirms later, so the two are not atomic. But in zones B and C sending F costs the seller only its own-WarningTx option, for which a seller who has received the payment has no honest use: F gives the buyer P', which spends only BP, and a buyer who spends BP removes both WarningTxs.

Why the wait for G is held in Rust. With the cutoff as the only persisted trigger, a seller who releases and closes the application would have to be back on one specific day, up to ten days later; the bisq2 timer does not survive a restart. With t_F + g_wait persisted, any later start of the daemon makes the SwapTx due, and the post-restart grace lets a G that waits in the mailbox end the trade cooperatively first. It extends Rust beyond `concept/API.md:3`, hence a new proposal (Open point 3).

Why the grace has a signal, a count and a cap. A confirmed Redirect is irreversible, and it is the worse outcome whenever a pending F or G would have given the trader the Penalty key. Counting from the later of h_W and t_start covers a trader that comes online after h_W. The cap at t_resp guarantees that the grace never costs the response.

## Consequences

### ADR-0001

- D2 (R = 1) and D3 (e) are taken as given; D6 (c) gets its grace bound from D5. Reconciled in the cross-ADR pass: ADR-0001 cites W, R and C from the D2 profile by name instead of literal block counts, its INV-0001-22 reads "no later than t_cut and not before `swap_due`", and its "until a spend is confirmed" phrases cite ADR-0005 D4 `FINAL_DEPTH`.

### ADR-0003 fees

- The SwapTx must be mineable within swap_margin blocks and a response within response_margin blocks, with CPFP from wallet funds, including for a trader whose other coins are locked. Otherwise the margins grow. A Penalty that replaces a Redirect and its anchor child must be affordable. Escalation windows need regtest values that fit C = 5: ADR-0003 owns `URGENT_WINDOW_BLOCKS` and `BUMP_INTERVAL_BLOCKS` per network under the constraint named in D2.

### ADR-0004 persistence

- Persist per trade: `TimelockParams` and the policy values, t_F (write-once), the open SwapTx obligation, and the own-Warning decision before its broadcast. h_D and h_W are re-read from the chain, not trusted from the store.
- Crash between the Rust call that produces F and the bisq2 commit: Rust holds the obligation, F was never sent. On restart bisq2 reads the Rust trade state and sends F again (the replayed call returns the same share). If it does not, the SwapTx still goes out when due and the buyer learns the secret from the chain.

### ADR-0005 chain observation and broadcast

- Supplies the real tip height and the current h_D and h_W on every block (at the reconciliation the tip and a real confirmation count already come from the wallet sync, `rpc/src/server.rs:180-186,495-511`; reorg handling is open), and evaluates then: the due rule of D4, the response chooser of D5, and the poster's claim at h_W + C - 1.
- Defines the messages-processed signal, `AckObligations(tradeId, revision)` (ADR-0005 D7), and applies it to both the Redirect and the seller's SwapTx.
- Owns `FINAL_DEPTH` (ADR-0005 D4), the depth that ends a watch and the obligation. This ADR cites it by name and puts no bound on it.
- Owns the reclaim that `DEPOSIT_TIMEOUT_BLOCKS` (D2) triggers.

### ADR-0004 and ADR-0009 liveness

- The daemon reacts only while bisq2 runs with the wallet unlocked (ADR-0009 D8, ADR-0004 D2). response_margin covers a relaunch and an unlock (D2); `SETUP_TTL` (D2) is the setup timeout of both. Always-on watching stays open (ADR-0001 Open point 4).

### ADR-0006 and ADR-0008

- W is the earliest height for a unilateral escalation; mediation has W minus the elapsed trade period before that.
- Trade limits bound the residuals: a victim away for more than about 8 days, and a seller who goes offline after F past h_D + W.

### Proto and wire

- No new field. C = 1440 changes both escrow scriptPubKeys, so every WarningTx, RedirectTx and ClaimTx txid changes and old peers fail at aggregation. One coordinated `MuSigProtocol.VERSION` bump for the BETA release covers this and the wire-breaking steps of ADR-0001, 0003, 0007 and 0008 (ADR-0001 "Proto and wire", ADR-0008 D5).

### bisq2

- Nothing relies on the seller's 24-hour `Scheduler` any more. It may go, or stay as a redundant call that starts in `commit()`, not in `process()`.
- New: the messages-processed signal, and reconciliation with the Rust trade state on restart (ADR-0004).
- The UI shows estimated dates derived from block counts and labelled as approximate, not heights: when the SwapTx will go out, that a release in zones B and C closes on chain (naming the arbitration risk in zone C), and the response deadline after a peer WarningTx. The trade-period bar keeps its own clock. The WarningTx button appears only after the trade's pending messages were processed.

### Migration, gating and rollback

- No production trades exist (ADR-0001 driver 5). Since the reconciliation the real network is wired, so a change to the lock values is live for every trade a daemon runs on regtest, signet, testnet or testnet4; mainnet trades are refused by `trades_allowed_on` (`rpc/src/server.rs:129-151`) until the gates listed there are met. Every non-regtest network maps to the mainnet values (`protocol/src/transaction.rs:49-70`), so signet and testnet trades run W 1440, R ZERO and C 720 today. The code change of C to 1440 (`protocol/src/transaction.rs:33` still has 144 * 5) is tracked under this ADR, with INV-0002-06 pinning the pair of version and timelock digest. MuSig runs only in `DevMode`, and new bisq2 behaviour stays behind the MuSig activation flag.
- Rollback: revert the constant and bump the version again; trades keep their persisted values (D3 (e)).

## Executable invariants

Layers as in ADR-0001: unit (Rust crate or bisq2 Java), regtest (bitcoind through `testenv`), compile-time (a `const` assertion), build (a CI step).

- INV-0002-01 (unit, protocol): for each of the five `Network` variants the profile returns the values of D2 as `LockTime::Blocks`, and `to_sequence()` gives 0x000005A0, 0x00000001 and 0x000005A0 for Bitcoin, Testnet, Testnet4 and Signet, and 0x00000005, 0x00000001 and 0x00000005 for Regtest. `#[deny(clippy::wildcard_enum_match_arm)]` on the profile function keeps it free of a wildcard arm.
- INV-0002-02 (compile-time and unit, protocol): every profile satisfies 1 <= W, C <= 65535; R = 1 < C; 1 <= swap_margin <= W - 2 (zone A is non-empty); g_wait >= 1; 1 <= message_grace <= g_wait (without a restart the grace never delays the SwapTx); response_margin >= 1; message_grace + response_margin <= C - 1. A `const` assertion per profile fails the build on a violation; a unit test iterates the variants.
- INV-0002-03 (unit, protocol): the mainnet sizing holds: W - 1 - swap_margin >= 994 + g_wait (6 days with the 15 percent allowance, plus the full wait for G); W - 1 - swap_margin > 1152 (8 days at the nominal rate release in zone A); C - 1 - response_margin - message_grace >= 1160 (one week with the allowance).
- INV-0002-04 (unit, rpc; build): a `TradeModel` holds one `TimelockParams`, set at construction from the `Network` passed to `TradeModel::new` (directly testable since the reconciliation). For a model built for each `Network` variant, the WarningTx inputs, the RedirectTx input and the ClaimTx input carry the D2 sequences, and the CSV operand parsed from both escrow tap trees equals C. No request message of `rpc.proto` and no method called from `rpc::server` changes it. Build: a CI step runs `cargo tree -e features` without dev-dependencies for `musigd` and fails if the feature of D3 (f) is enabled.
- INV-0002-05 (unit, rpc): three cases built with the constructor of D3 (f): two models whose W, R or C differ by one block, fed with each other's messages, fail in `aggregate_partial_signatures` or earlier with a typed error, and no deposit signature or PSBT is produced. This is the lock part of INV-0001-19, which covers the other mismatch kinds. A fourth case, two models that differ only in the four policy values, completes setup with identical `ContractualTxIds`.
- INV-0002-06 (unit, protocol; unit, bisq2): a Rust golden test hashes the canonical encoding of (network, W, R, C) for all five variants and compares it with a constant; its failure message says that `MuSigProtocol.VERSION` must be bumped too. A bisq2 test pins the pair (`MuSigProtocol.VERSION`, that digest), so that changing only one shows in review.
- INV-0002-07 (unit, rpc): `swap_due(h_D, t_F, t_start, signal, tip)` implements the due rule of D4. Table-driven for both profiles:
  - without a restart, due exactly from min(t_F + g_wait, t_cut) in zone A, and at t_F in zones B and C (t_F = t_cut, h_D + W - 2, h_D + W - 1, h_D + W + 10);
  - never due once G is processed; due at once on a forced closure;
  - after a restart with t_F + g_wait already passed: not due before the signal or t_start + message_grace, due at the first of them, and due at t_cut regardless;
  - h_D moved by a reorg to h_D + 1 and to h_D - 1: the result follows the new h_D;
  - a second `set_seller_ready_to_release` at a later tip returns the same share and leaves t_F unchanged.
- INV-0002-08 (regtest, rpc), extending INV-0001-22 with the zone boundaries. Regtest profile (W 5, swap_margin 1, g_wait 1, so t_cut = h_D + 3). Where two transactions conflict, the test picks the winner with `generateblock` and an explicit transaction list.
  - Zone A: F at tip h_D and no G. No SwapTx is broadcast at tip h_D; it is broadcast at tip h_D + 1 and mined by height h_D + 4. Afterwards both WarningTxs are rejected for missing inputs.
  - Zone B: F at tip h_D + 3. The SwapTx is broadcast in the same step and mined at h_D + 4.
  - Zone C: F at tip h_D + 4, and the BuyersWarningTx is mined at h_D + 5 instead of the SwapTx. The seller's model records it, the SellersRedirectTx is accepted at tip h_W and mined before height h_W + C. Needs INV-0001-21 (b).
  - Reorg: a SwapTx mined at h_D + 4 loses its block through `invalidateblock`, and the BuyersWarningTx is mined at h_D + 5. The seller's model answers with the Redirect, and it confirms.
  - Coverage (Proposed): zone A on regtest end to end (`a_due_swap_tx_is_sent_and_confirmed_with_exact_amounts_across_a_restart`, and the cooperative flows, which release at h_D + 2 and must mine no block between F and G, as one block makes the SwapTx due: `a_block_mined_between_a_regtest_release_and_g_makes_the_swap_tx_due`); zone B, zone C and the reorg case on the mock chain only (`a_seller_that_released_at_the_cutoff_sends_the_swap_tx_at_once`, `a_due_swap_tx_that_loses_to_the_buyers_warning_is_answered_with_the_redirect_tx` with and without a reorg of the SwapTx's block). The regtest tests of zone C and the reorg need INV-0001-21 (b).
- INV-0002-09 (regtest, rpc), pinning the off-by-one of INV-0001-08 and INV-0001-09, mining one block at a time:
  - The WarningTx is rejected with "non-BIP68-final" at tip h_D + W - 2 and accepted at tip h_D + W - 1. The ClaimTx is rejected at tip h_W + C - 2 and accepted at h_W + C - 1.
  - A RedirectTx first broadcast at t_resp is mined at a height of at most h_W + C - 1, after which the ClaimTx is rejected for a spent input.
  - These cases run with the regtest profile and once with the mainnet profile through the constructor of D3 (f), so that the 2-byte leaf operand and the 0x000005A0 sequences are exercised on chain, together with the script-path claim of INV-0001-17.
- INV-0002-10 (unit, rpc): the response chooser, with inputs key held, h_W, t_start, the signal and the tip. Table-driven for both profiles:
  - It returns the Penalty at tip h_W whenever the key is held.
  - Without the key it returns the Redirect at tip h_W if the signal was given; otherwise it waits until max(h_W, t_start) + message_grace.
  - With t_start so late that the grace would pass t_resp, it returns the Redirect at t_resp. It never returns "wait" at a tip of t_resp or later.
  - A key processed during the wait, or at t_resp - 1, t_resp or t_resp + 1 with an own Redirect unconfirmed, makes the next evaluation return the Penalty.
  - After h_W moves by one block in either direction, t_resp and the claim tip follow it.
- INV-0002-11 (unit, rpc): `close_trade` with each `ClosureType` other than `Cooperative`, `Forced` and `Custom` returns the typed error and leaves the state and all stored transactions unchanged; no input panics.
- INV-0002-12 (unit, rpc; applies once ADR-0004 lands):
  - When the seller's response carrying its key share is returned, the persisted model already contains the obligation with t_F.
  - A model restored at a tip past t_cut requests the SwapTx at once; one restored between t_F + g_wait and t_cut requests it after the signal or the grace.
  - A model persisted with one `TimelockParams` and restored by a binary whose profile differs keeps the stored values and the same `ContractualTxIds`.
- INV-0002-13 (unit, protocol and rpc; regtest):
  - Unit, table-driven over `TradeState::VALUES` and both roles: from `BuyersWarning` the buyer, and from `SellersWarning` the seller, has no transition to a state in which `my_private_key_share_for_peer_output` is readable, and `CloseTrade` with a peer share and `SignSwapTx(seller_ready_to_release)` return a typed error without yielding a share. By the bit patterns this holds at HEAD.
  - Unit: the own-Warning state is set and persisted before the WarningTx is handed to the broadcaster (with ADR-0004).
  - Regtest: with the buyer's own WarningTx unconfirmed in the mempool, F arrives; the buyer returns no G. Whichever of the SwapTx and the BuyersWarningTx is mined, the seller never obtains the buyer's share and no Penalty against the buyer is valid.

## Implementation notes

1. `protocol/src/transaction.rs`: replace the six constants (`:24-33`) with one `TimelockParams { warning, redirect, claim }` and one `TimingPolicy { swap_margin, g_wait, response_margin, message_grace }` per profile, from one exhaustive profile function; the three `NetworkParams` methods (`:49-70`) stay and read it, as INV-0001-07 uses them; add the `const` assertions and the tests of INV-0002-01, 02, 03 and 06.
2. `protocol/src/script_paths.rs`: `warning_escrow_merkle_root` and `warning_escrow_tap_tree` (`:18-23,43-49`) take the claim `LockTime` instead of a `NetworkParams`, so the leaf reads the same value as the builders.
3. `rpc/src/protocol.rs`: store `TimelockParams` in `TradeModel` at construction (`:204-226`) and pass its claim value to the escrow roots (`:359-360`); add the feature-gated constructor, and `swap_due` and the response chooser as pure functions of heights and flags; record t_F and the obligation in `set_seller_ready_to_release` (`:798-808`), replacing the NOTE and TODO; keep the typed error that replaced the `todo!()` (`:842`, done at the reconciliation) and point the other TODOs at ADR-0004, 0005 and 0006.
4. `rpc/src/server.rs`: no lock logic; the real tip height is in place at the reconciliation (`:180-186,495-511`), and its reorg handling is ADR-0005. stejbac asked in #204 comment 5768366737 (cited in ADR-0001) that changes to the protocol code and `rpc::server` run through them first; everything here is a proposal in that sense.
5. bisq2: the version bump and the pin test of INV-0002-06; later the signal, restart reconciliation and UI texts.
6. Order, as small stacked changes:
   - 1. The `TimelockParams` refactor with HEAD values and the typed error: INV-0002-04, 05 and 11.
   - 2. The D2 values with INV-0002-01, 02, 03 and 06 and the version bump, only once INV-0001-27 rejects a version mismatch, and with ADR-0001 migration step 2 if possible.
   - 3. The seller's due rule and obligation: INV-0002-07, 12 and 13, after INV-0001-21 (b) and with ADR-0004.
   - 4. The response grace: INV-0002-10, with the signal from ADR-0005.
   - 5. INV-0002-08 and 09 once the live-path regtest harness exists.

## Open points for maintainers

1. Warning lock. Ratify W = 1440 flat for the first version, or choose 1728 flat (Q2 option B), or a value per trade type as in Bisq 1 and the TODO at `protocol/src/transaction.rs:28` (Q2 option C; keyed on fiat versus crypto or on `TradeDuration`; both peers derive it, a received value is only compared). Inputs that may change: the 15 percent allowance, whether 8 days is a hard maximum for a rail (HenrikJannsen wrote the enum), and how much time mediation needs before W (ADR-0006).

    Prior proposals as inputs (agent note, not a maintainer review): proposals#297 (shorter delayed payout locks of 5 and 12 days, closed after stalling twice) and bisq2 discussion #3582 (altcoins 5 days, fiat 20 days; no reply at 2026-11-21). In this note's reading, the Bisq 1 delayed payout lock maps to W (exactly W + R, with R = 1), the time before a trader can escalate alone through the WarningTx and the Redirect, and not W + C, which is the time to an uncontested claim. W is 1440 for every market today, so neither request is met: fiat gets 10 days instead of 20 and altcoins 10 instead of 5; the about 20 days of W + C are another quantity. C stays 1440 for every market: it is the offline response window of a trader who checks weekly (Q3, `concept/watchtower/OverviewWatchTowers.md`), and an altcoin trader holds the same BTC escrow.

    Market scope: BETA allows BTC/fiat markets only (bisq2 `MuSigOfferPolicy.isMarketAllowed`) and ADR-0008 D1 restricts GA to them too (the bisq2 code follows with the market policy change), so outside DEV no trade can use an altcoin lock; altcoin markets at GA are ADR-0008 Open point 12.

    Cost of a per-market W (Q2 option C): the market type must reach Rust as a typed input that both peers derive alike, the profile digest `TIMELOCK_PROFILE_DIGEST` and its bisq2 copy in `MuSigTimelocksTest` change, bisq2 `MuSigTimelocks.java` mirrors the new table, and `MuSigProtocol.VERSION` is bumped (D3 (b)). The release-window test `the_mainnet_profile_fits_the_trade_periods_and_a_weekly_check` (`protocol/src/timelocks.rs:496`) asserts for the one mainnet profile that W - 1 - swap_margin is at least 994 + g_wait and exceeds the 1152 blocks of the 8-day rail, so a W of 720 fails both assertions as written and the test would be split by market. How much mediation time comes before W is a policy choice for the maintainers (Rationale). Revisit when altcoin markets open at GA (ADR-0008 Open point 12), together with this Open point 1.
2. Claim lock. Ratify C = 1440, or keep 720 and state a check cadence under four days, or take 2016 for more slack. ChrisSon15's weekly check is the only stated cadence; is it the project's? ADR-0001 cites C by name since the cross-ADR pass, so on ratification only the code constant changes.
3. Seller's wait for G. Ratify that Rust holds the wait (g_wait, persisted with t_F) and the due rule of D4; or keep the wait in bisq2 and accept the one-day presence window of Q6 option C; or broadcast the SwapTx with every F (Q6 option E) and give up the single-tx close. Provisional decision (Proposed): Q6 option F, implemented as D4 describes, because it is the only option whose presence window survives a restart and whose sizing depends on no bisq2 literal. bisq2's own 24-hour timer can stay; it only makes the same Swap Tx go out earlier through `CloseTrade`.
4. Public test networks: mainnet values (D2) or a short staging profile (Q4 option B).
5. Messages-processed signal (D5): which bisq2 event can serve, and whether 6 blocks is the right fallback grace when it is missing.
6. Mailbox TTL (10 days) against W (10 days at the nominal rate). A message that waits longer is lost. Fund safety does not depend on F and G (the SwapTx replaces them), but without E the seller cannot release. Recommended, not decided here: bisq2 re-sends its latest outgoing trade message idempotently on reconnect, which needs no network-wide TTL change.
7. Who drives the evaluations on each block, Rust alone or bisq2 calling Rust (ADR-0005). The predicates of D4 and D5 stay in Rust either way.
8. ADR-0001:
   - its Open point 1 (stejbac's reservation on nSequence 1): if the lock is withdrawn, only R in D2 and INV-0002-01 and 02 change;
   - reconciled: its INV-0001-22 now reads "no later than t_cut and not before `swap_due`" (D4); if Open point 3 keeps the wait in bisq2, `swap_due` collapses to t_cut and the text still holds;
   - reconciled: its implementation note 9 now says that nSequence 1 and version 3 are planned behind constants and release-gated, which matches `protocol/src/transaction.rs:25,31` at the reconciliation;
   - assumed here and best stated there: the own-Warning state is entered before the broadcast, so "state changes only on confirmation" (D6 (c)) refers to observed peer transactions; the converse of INV-0001-21 (a) (INV-0002-13); INV-0001-21 (b) and INV-0001-27 as preconditions.
9. Cross-ADR assumptions made here and not decided here (checked against the final texts in the cross-ADR pass):
   - ADR-0003: fees and CPFP that fit the two margins, also on regtest;
   - ADR-0004: durable t_F, obligation, `TimelockParams` and own-Warning decision; restart reconciliation with bisq2;
   - ADR-0005: the real tip, current h_D and h_W per block, a response at one confirmation, the signal, and `FINAL_DEPTH` (its D4, cited by name);
   - ADR-0008: trade limits that bound the residuals;
   - ADR-0009: its D8 launcher relaunches musigd, and asks for the password, within response_margin.
10. Closure TODOs handed off (D6): the SwapTx broadcast mechanism (ADR-0004, ADR-0005), the key export (ADR-0004, ADR-0001 Open point 4) and the CustomPayoutTx commitment (ADR-0006).
11. Deadline constants (D2): confirm `SETUP_TTL` = 24 hours and `DEPOSIT_TIMEOUT_BLOCKS` = 144 (3 on regtest), and that the deposit reclaim is the only exit of a maker whose taker never publishes (ADR-0005 Open point 12, ADR-0009 Open point 5).
