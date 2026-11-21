# ADR-0004: Trade state and key persistence in the daemon

Status: Proposed (needs maintainer ratification). Date: 2026-11-17. Depends on: ADR-0001. Tasks: RP-03 (persist `TradeModel` state and key material), RP-05 (`TradeState` refactor: one Penalty closure type, `SellerReadyToRelease` to `BuyersWarning`), RW-08 (persist imported keys at import); parts of RP-04 (state side: `TradeErrorState`, D6) and RP-07 (key import and closure commitments), split in [README.md](README.md).

## Context

This ADR settles where musigd keeps per-trade state, keys, signatures and presigned txs, how that store is encrypted and kept consistent across crashes, how conflicting chain events are represented (`TradeErrorState`), how the stored form is versioned, and what bisq2 keeps. Chain observation and broadcast stay with ADR-0005. Code was read at musig 54a56de (re-read at 41ba6e0, see the revision note) and bisq2 2f866427ae (`feat/musig-completion`); paths are relative to the musig root unless they start with `bisq2`. Nothing was built or run.

Revision note (MAINT review rounds 1 and 2, 2026-11-21): the SR-21 passages now match the refusal of `CloseTradeRequest.swapTx` in every build (ADR-0005 implementation step 4), and the BT-40 note under D6 names the residuals of a client that erases data on `warningObligationsEnded`, what is and is not tested of the daemon's answer after a deep reorg, and its E2E tests (round 2), and the Redirect reserve released at the same final spend, with Open point 13 (second review of round 2); an agent correction, not a maintainer review. No decision changed its option.

Revision note (MAINT BT-40, 2026-11-21): an implementation note under the D6 table on `warningObligationsEnded` and on a divergence between the table and the code; an agent correction, not a maintainer review. No decision changed its option.

Revision note (cross-ADR reconciliation, 2026-11-17): this revision reconciles the ADR with ADR-0001 to ADR-0003 and ADR-0005 to ADR-0009; it is not a maintainer review. musig citations and HEAD statements were re-read at 41ba6e0 (WP-01 merged: real trade wallet, key import at cooperative close, persisted imports, log redaction, no `InitTrade` overwrite), so "HEAD" below means 41ba6e0. Changed: the Context facts, the definition of a committed trade (D3), the panic requirement (D3), the `InitTrade` and reservation rules (D5), the `TradeClosed(Custom)` rows (D6), the replay rule owner and the two status reads (D7), the import order (D8), error reasons by ADR-0009 D3 name, and Open points 2, 5, 9, 10 and 12. No decision changed its option.

### Daemon at HEAD

- Trade models live in memory only, in a store that each `MusigImpl` owns (`rpc/src/protocol.rs:33-44`, `rpc/src/server.rs:44`); the process-global map of 54a56de is gone. `add_trade_model` returns `false` for an existing id and never overwrites (`rpc/src/protocol.rs:26-31,35-44`). `InitTrade` rejects an empty id with `INVALID_ARGUMENT`, and an existing id with `ALREADY_EXISTS` before a wallet key is taken and again at insert (`rpc/src/server.rs:156-206`), so a repeated `InitTrade` no longer replaces live keys. A concurrent init of the same id can still take a wallet key first (TODO(RP-04) at `rpc/src/server.rs:177-178`). HEAD answers `ALREADY_EXISTS` for every repeated id; D5 changes that for an identical retry.
- `update_state` sets the state in memory and carries `FIXME: Persist the trade model together with its updated state. Assuming asynchronous persistence, we must ensure that the old state continues to be observed meanwhile` (`rpc/src/protocol.rs:233-248`, 7f46619). It returns `Ok(false)` silently when the state is at or past the requested one.
- Handlers mutate the model in place under the per-trade mutex; a failing step leaves earlier steps applied. At 41ba6e0 `MusigImpl::handle_musig_request` serves the handlers that need no wallet and the async `handle_musig_wallet_request` the others (`rpc/src/server.rs:77-118`); the lock order is wallet, then trade model (`rpc/src/trade_wallet.rs:16`). A poisoned trade lock is no longer unwrapped: `lock_trade_model` answers `INTERNAL`, "trade state is unusable after an earlier failure" (`rpc/src/server.rs:121-127`, 3a4a34a). The `unwrap()` on the store map lock remains (`rpc/src/protocol.rs:37,47`).
- `sign_deposit_psbt` signs the wallet inputs and moves to `Deposit` under the comment "It is CRITICAL that we don't share the PSBT or signed tx until the trade state has successfully advanced past `Init` to `Deposit`" (`rpc/src/protocol.rs:681-703`); `deposit_psbt()` is gated on the in-memory state only (`:705-707`).
- `CloseTrade` stores the received share, signs the Penalty and then calls `close_trade(Cooperative)` (`rpc/src/server.rs:390-395`), which is illegal from the peer's Warning state, so the call fails. At 41ba6e0 the cooperative branch imports the aggregated payout key into the wallet before the state transition (`rpc/src/protocol.rs:820-829`), so such a failing call has already imported the key; D8 puts the import after the state check.
- `TradeState` doc comments define the durability points: `Init` is "safe to abandon without persisting any of its state"; the seller in `BuyerReadyToRelease` has the buyer's partial "persisted"; the Warning states "persisted our decision" and "persisted its full signature"; a closed trade "will not reopen" (`protocol/src/state.rs:7-36`).
- `ClosureType` still has `BuyersPenaltyTx` and `SellersPenaltyTx` (`protocol/src/state.rs:41-51`). The order is a bit-subset order (`:99-101,126-160`, changed once in b9d6d8a) under which the edges this ADR needs are incomparable.
- Secrets in memory: random own payout shares (TODO: a nondeterministic share may not be wanted, `protocol/src/multisig.rs:68-72`); a wallet-derived multisig script key (`rpc/src/protocol.rs:307-309`); secret nonces, taken once and never redrawn (`protocol/src/multisig.rs:222-257`), all nine consumed before `Deposit` (`rpc/src/server.rs:286-290`).
- At 41ba6e0 a cooperative `CloseTrade` imports the full payout key into the wallet with the deposit payout tap tree, after `check_payout_key` verified that it controls the own payout output; `DuplicateKey` counts as success, so a retried close works (`rpc/src/protocol.rs:820-829,848-877,979-992`). The forced closure still carries the import TODO (`:830-836`), the custom closure imports nothing, and the key cannot be derived from the seed words (TODO(RW-27) at `:869-870`). The request and response logs redact the key-share fields of F and G (`rpc/build.rs:59-61,75-80`, `rpc/src/pb/convert.rs:44-57`, 837dbeb; RD-23 is done).
- `--wallet-dir` is optional (`rpc/src/bin/musigd.rs:41-47`), but without it `MusigImpl` has no trade wallet and every trade RPC returns `FAILED_PRECONDITION`, "no trade wallet configured" (`rpc/src/server.rs:56-61`; `rpc/src/bin/musigd.rs:127-128` warns at start). Trades run on the same BMP wallet that serves `wallet.Wallet`, which the client must open first; RP-01 is done at 41ba6e0 and `TradeModel` uses no mock. Mainnet trades are refused until, among other gates, this ADR's store exists (`trades_allowed_on`, `rpc/src/server.rs:129-151`).

### Wallet at HEAD

- The wallet database is SQLCipher (`Cargo.toml:24`), keyed with an Argon2 key from the password and a salt file (`wallet/src/bmp_wallet.rs:900-908`); a password change rekeys it (`:591-615`). It stores the mnemonic, which is seeded with an empty BIP39 passphrase (`:149,181`).
- `import_private_key` persists before it returns `Ok`, and also before it returns `DuplicateKey`. If saving fails the key stays in memory, and the next successful persist or a retried import saves it, so a caller may read `DuplicateKey` as "on disk" (`wallet/src/bmp_wallet.rs:234-257`). `persist()` writes imported keys, staged changes and sub-wallets in separate steps (`:1171-1195`). `record_unconfirmed_tx` records a tx in every graph and persists (`:671-686`); `TradeWallet::publish` uses it. `lock_utxo` persists inside the call (`:1019-1041`). `persist` is not in `ProtocolWalletApi` (`wallet/src/protocol_wallet_api.rs:29-75`). A second import of the same script or internal key returns `DuplicateKey` (`:422-430`).
- Sub-wallet databases `bmp_<internal key>.db3` are opened without a key (`wallet/src/bmp_wallet.rs:849-883`): the payout's BDK state is plaintext, under a name that is the output's internal key.
- Merged in 41ba6e0 (`wp/01-walking-skeleton`): persistence inside `import_private_key` (072d388, a4e3f58), redaction of the key-share log fields (837dbeb) and the real trade wallet (RP-01). Not done: the split of the duplicate error; only `DuplicateKey` exists.

### bisq2 at HEAD

- `MuSigTradeStore` is plain protobuf (bisq2 `trade/src/main/java/bisq/trade/mu_sig/MuSigTradeService.java:220-221`). `closeTrade` calls `removeTrade`, which deletes the trade and its messages ("just temp", `:574-577,642-643`).
- `MuSigTradeParty` persists every daemon response and peer message, the shares exchanged at F and G included (`mySwapTxSignatureResponse`, `peersSwapTxSignature`, `myCloseTradeResponse`, `peersOutputPrvKeyShare`; bisq2 `trade/.../mu_sig/MuSigTradeParty.java:52-65`).
- `persist()` drops calls within one second of the last write (bisq2 `persistence/.../RateLimitedPersistenceClient.java:55-60`).
- A handler runs `verify`, `process` (the daemon RPC), `commit` (memory) (bisq2 `trade/.../protocol/handler/TradeMessageHandler.java:35-40`); the F and G handlers store the received share only in `commit()` (bisq2 `PaymentReceivedMessage_F_Handler.java:50-75`, `CooperativeClosureMessage_G_Handler.java:47-72`). A decrypted mailbox message is not sent again (bisq2 `docs/specifications/trade/queued-trade-messages.md`, rule 1).

### Consequences of HEAD for fund safety

A restart after `Deposit` loses shares, presigned txs and the adaptor pre-signature, so the trader can neither close nor answer a WarningTx; a restart after a cooperative closure keeps the imported payout key in the wallet but loses the escrow key and with it the Penalty; nothing detects bisq2 being ahead of or behind the daemon. This is why the daemon refuses mainnet trades at 41ba6e0 (`trades_allowed_on` names RP-03 first).

## Already stated by maintainers

- stejbac, PR #170 body: `TradeState` exists "to mark each time that critical trade data needs persisting"; conflicting states "will likely need to be represented with a separate `TradeErrorState` struct/enum or similar (not yet implemented), and then illegal jumps between states might be possible"; the trade "never reopens once moved to one of the `TradeClosed(_)` states."
- stejbac, 2693220 "Avoid passing secrets to the Java Musig client to hold": secrets are "held securely by the Rust server".
- stejbac, #147 comment 4217078673: Bisq2 instances "will be persisting past trades (which need to be watched for breaches)". ChrisSon15, #147 comment 4225576583: "one base directory for wallet and protocol should be enough".
- chrisson15, chat 2026-08-17 15:07 to 15:11 (not implemented): for backup the rpc module closes the wallet database "(and protocol)", streams the files and reopens.
- Chat 2026-08-21: sub-wallets "have no secrets" (chrisson15, sdmg15), their privacy stayed open; two passwords "could be a bit confusing" (stejbac). Chat 2026-10-20: mnemonics stay without a passphrase (chrisson15).
- stejbac, chat 2026-08-28 13:11: one `Penalty` closure type "(since we never expect to see the peer's Penalty Tx used)" and a missing `SellerReadyToRelease` to `BuyersWarning` transition. Not on HEAD (RP-05).
- #186 (ChrisSon15, open, title only): "Make broadcasting a transaction and persisting it to the DB atomic".
- stejbac, chat 2026-09-25 13:39, hedged: "I was just thinking that perhaps the wallet should not persist its dirty state while a mutable reference is held on it, unless told to do so explicitly", and could persist when the async mutex is released. chrisson15 agreed.
- stejbac, chat 2026-09-25 13:44, about mempool conflicts: "some separate struct, like `TradeErrorState` or similar ... but I'll have to give it some more thought."
- stejbac, chat 2026-10-09 13:22: "If there are any proposed changes to `ProtocolWalletApi`, I would like to see them first"; the API "should be kept small".
- stejbac, #204 comment 5768366737: parameters are write-once by design; erroring on a different value is "likely" the most principled fix, "I'm not 100% sure"; a fully transactional API is "difficult to do in a non-half-baked way". Protocol and `rpc::server` changes go through them.

## Decision drivers

1. Fund safety. A crash at any instruction leaves every open closure path completable; no restart causes a nonce reuse, a second key set, or an own WarningTx after a released share.
2. Confidentiality. Secrets at rest are encrypted under a key that needs the wallet password; no secret leaves the daemon except the shares released at F and G.
3. Recoverability. Loss or restore of one store is detected where the other can prove it; the rest is named (Residual risks).
4. Simplicity. Reuse SQLCipher, Argon2 and rust-bitcoin; no change to `ProtocolWalletApi` by this ADR (ADR-0003 D4 (e) and (h) own the one addition: `reserve`, `release` and `build_cpfp_child`).
5. Compatibility. No production trades exist; the format is versioned from the first release and migrated forward only.

## Options considered

### Q1 Who holds the trade state

- A: bisq2 persists everything. Cons: secrets cross gRPC on every call; its store is plaintext and may drop writes.
- B: the daemon persists all protocol state and secrets. Pros: matches #147, 2693220 and the `TradeState` docs. Cons: two stores that can diverge.

### Q2 Storage engine and layout

- A: tables inside the wallet's SQLCipher file. Cons: commits queue behind the wallet mutex, which a sync holds for long (#185).
- B: a separate SQLCipher file in the same directory. Pros: no new crate, own migrations. Cons: a second key.
- C: a file per trade, redb or sled. Cons: new crates, hand-written encryption or fsync handling.

### Q3 Key of the trade store

- A: Argon2 from the password with its own salt. Cons: a password change must rekey two files, and a crash in between splits them.
- B: a random data key in a wallet table. Cons: lost with the wallet file.
- C: derived from the wallet's BIP32 master at a dedicated hardened path. Pros: no second rekey, one password, no new crate. Cons: a seed holder can read the store (they can already spend the wallet).
- D: a separate trade password. Cons: against one password (stejbac 2026-08-21).

### Q4 Record form and commit granularity

- A: one snapshot row per trade, replaced in one transaction per mutating call.
- B: an append-only event log. Cons: replay must reproduce derived data exactly.
- C: commit inside `update_state` only. Cons: misses changes without a transition (a share received in a Warning state, outbox entries).

### Q5 Setup phase (`Init`)

- A: persist nothing; a restart aborts. B: persist secret nonces; rejected, a restored copy could sign twice with one nonce. C: A plus a setup record without secrets, so duplicate ids are refused and reservations freed.

### Q6 Conflicting chain events and RP-05

- A: new `TradeState` variants per conflict; breaks the partial order. B: edges or closure-type changes where a conflict has one honest successor, a persisted `TradeErrorState` for the rest. C: recompute from the chain at start; loses own decisions.

### Q7 bisq2 behind or ahead of the daemon

- A: a getter that returns secrets for recovery. Rejected: against ADR-0001 D4.
- B: bisq2 behind: idempotent replay. Daemon behind (restored store): bisq2 proves what it holds, and the daemon refuses offensive actions until then.
- C: detect nothing. Cons: a seller restored to before its release may post its WarningTx and lose its escrow to the buyer's Penalty.

### Q8 RW-08 imported keys

- A: `import_private_key` persists before it returns, as `lock_utxo` does. Pros: no trait change; a caller cannot forget. Implemented at 41ba6e0.
- B: the caller calls an explicit `persist()`. Cons: `persist` must join `ProtocolWalletApi`.
- C: the wallet persists when its mutex guard is released (the 13:39 suggestion). Cons: the error cannot reach the caller.

### Q9 Schema versioning and migration

- A: one store version, forward-only migrations at open. B: per-record versions migrated lazily; mixed-version stores. C: A plus a `record_version` and a per-trade `protocol_version`, so a trade keeps its rules.

### Q10 Recovery after total loss of the daemon store

- A: random own shares (HEAD). A store lost after `Deposit` leaves only a cooperative payout through the deposit's multisig leaf.
- B: shares derived from the seed and the trade id. Pros: seed plus bisq2's stored messages restore a trade. Cons: a reuse hazard if an id repeats; a protocol change.

## Decision

Markers as in ADR-0001: "follows maintainer position (settled)", "follows maintainer position (contested)" (also where the maintainer hedged), or "new proposal". Every bullet needs ratification.

### D1 Ownership: the daemon is the source of truth (Q1 option B)

- musigd persists every datum needed to complete a closure path: keys, signatures, presigned and signed txs, trade parameters, `TradeState`, `TradeErrorState`, watches and pending actions. Marker: follows maintainer position (settled) (#147; `protocol/src/state.rs:7-36`; 2693220).
- bisq2 keeps its trade, contract, messages and `MuSigTradeState`, and the shares exchanged at F and G as evidence and recovery source (D7). Marker: new proposal; it departs from the direction of 2693220, though HEAD already stores them.

### D2 Store: a separate SQLCipher database (Q2 option B), keyed from the seed (Q3 option C)

- File `musig_trades.db3` in the daemon's data directory beside `bmp_bdk_wallet.db3`, opened through the wallet crate's `DBStorage` (`rpc/src/trade_store.rs`). Marker: follows maintainer position (settled) for one base directory (#147 comment 4225576583); the separate file is a new proposal.
- Key: from the BIP32 master the wallet builds from its mnemonic (`wallet/src/bmp_wallet.rs:149`), the private key at `m/1299534695'/c'/0'` (0x4d755367, "MuSg"; c is 0 on mainnet, 1 elsewhere), hashed with a tagged SHA-256 (tag `bisq-musig/trade-store/v1`) and used as raw SQLCipher key. A `BMPWallet` method outside `ProtocolWalletApi` derives it when the wallet opens; it is zeroised after use and never written. A change to how the master is seeded (a BIP39 passphrase) must rekey the store. Marker: new proposal. Named reason: Q3 A breaks the single-file rekey, B loses the store with the wallet file, D adds a password.
- Until the wallet is open every `Musig` call returns `StoreLocked` (reason `STORE_LOCKED`, the first of the ordered `InitTrade` preconditions of ADR-0009 D3), never "trade not found". Without a data directory `Musig` is not served; tests use an in-memory `TradeStore`. Marker: new proposal.
- One writer: the store is opened only under the data-directory lock of ADR-0009 D2. Marker: new proposal.
- Durability settings are normative: `journal_mode=DELETE`, `synchronous=EXTRA`, `fullfsync=ON`, `secure_delete=ON`, file mode 0600 and directory 0700 on Unix. The store reads the pragmas back at open and refuses to run if one differs. One writer needs no WAL. The values come from the SQLite documentation and were not run here. Marker: new proposal.

### D3 Record and commit rule (Q4 option A, protobuf)

- One row per trade: `trade_id` (primary key), `role`, `protocol_version`, `network`, `state` and `error_state` (stable names such as `TradeClosed:Penalty`, never `TradeState::bits()`), `state_seq` (incremented per commit), `status` (`setup`, `live`, `aborted`, `void`, `erased`) and `record` (a `prost` message from a new `trade_store.proto` with a `record_version`). An `outbox` table holds pending broadcasts and wallet imports (D8); `PRAGMA user_version` versions the schema. Marker: new proposal.
- The record holds every item of ADR-0001 Consequences "ADR-0004", the escrow tap trees (leaf scripts, control blocks, output keys) and the full escrow key once derived included, with secret parts only for own shares, a received peer share and that full key. It also holds a peer WarningTx seen on chain, the fields ADR-0002, 0003, 0005, 0006 and 0007 ask for, and for each completed step the request digest and response bytes (D7; the setup steps are written with the `SignDepositTx` commit). Marker: follows maintainer position (settled) for the durability points (`protocol/src/state.rs:7-36`); the field set is a new proposal.
- No secret nonce is ever written; the transition to `Deposit` asserts that all nine contexts consumed theirs. A restored context has none, so `sign_partial` returns `NonceReuse` for a new message and the cached signature for the stored one. Marker: follows maintainer position (settled) for not persisting `Init` (`protocol/src/state.rs:7-8`); the rest is a new proposal (ADR-0001).
- Commit rule. A mutating `Musig` call or engine step runs under the per-trade mutex and commits in one transaction before its response leaves the process or its tx is broadcast, so the old state stays observable until the commit returns. It branches on the state before the call:
  - From `Deposit` on: if the logic or the commit fails, the model is reloaded from the store, so memory is never ahead of disk and nothing is cloned per call.
  - In `Init`, `SignDepositTx` included: the model holds the unused secret nonces and cannot be reloaded. It is marked uncommitted before the handler mutates it, and only a successful commit clears the mark. An uncommitted model returns no payload and broadcasts nothing, and the next call commits first, so a `SignDepositTx` retry commits before it returns the PSBT. A restart yields `SetupAborted` (D5).
  - A received secret (the scalar of F or G, or the one extracted from a SwapTx) that matches the peer's public share is committed in a step of its own before any transition is tried. No error and no reload discards it.
  - Store errors are typed (`StoreFailure`), never `unwrap` or `expect`.
  - Panics. Requirement, stated in the same words in ADR-0009 D8: after any panic either every trade's watch and outbox keep running, or the process exits and the ADR-0009 D8 launcher restarts it within ADR-0002's response_margin, with all trades reloaded before it serves (ADR-0005 D7). Proposed: `panic = "abort"` plus that relaunch, because unwinding can leave a shared task (chain loop, outbox) dead while the process looks healthy. Crash-loop breaker: before each step the daemon durably marks the trade it is about to process; after `PANIC_QUARANTINE_THRESHOLD` (proposed 3) consecutive aborts on the same mark that trade starts `quarantined` while the others load and respond. The choice stays ADR-0009 Open point 3.
  - The commit is synchronous on the handler thread. The wallet handlers are async at 41ba6e0 (`handle_musig_wallet_request`, `rpc/src/server.rs:95-118`), so the commit runs there under `spawn_blocking` or `block_in_place`.
  - Marker: follows maintainer position (settled) for persisting the model with its state (7f46619). The synchronous commit departs from the FIXME's "assuming asynchronous persistence", and the reload is a middle path between write-once setters and the transactionality #204 calls difficult; both are new proposals.
- Committed. A trade is *committed* from the commit of `SignDepositTx`: state `Deposit`, status `live`. This is the one definition; ADR-0008 D6 and ADR-0009 D3 R1 cite it. It is the earliest point at which an own deposit signature can leave the process, so it precedes and covers the taker's `PublishDepositTx` and the maker's hand-over of message D. bisq2 writes its write-ahead marker before it calls `SignDepositTx` (ADR-0008 D6), and for bisq2 unknown means committed. Marker: new proposal.
- Integrity on load. Unsigned txs, tap trees and full keys are recomputed and compared with the stored ones, and every own presigned signature is checked against its prevout (INV-0001-03 (b)). Load health is reported, not stored:
  - `degraded`: a comparison or check failed, or the binary lacks the trade's `protocol_version`. The stored values are used, the trade stays watched and its stored signed RedirectTx, ClaimTx and closure-time Penalty are still broadcast as responses, but no new signature is made. Chain-driven closes still run: a SwapTx seen on chain closes the buyer's trade, with the closure-time Penalty signed by the full key the SwapTx revealed and the payout key imported. Of the client's calls only the seller's keyless forced close is served, as it queues the stored SwapTx and its share left at F; every other call that signs, releases a key share or decides to post the WarningTx fails with `TRADE_DEGRADED`. A replayed call is answered only within the run that completed it, which a trade degraded at load never has. Marker: WP-06 fix round 2, new proposal.
  - `quarantined`: the record does not decode, or the crash-loop breaker of the commit rule tripped for it. Nothing runs for it, the row is kept, and `InitTrade` is refused while one exists.
  - The other trades run. Both conditions raise a permanent alert (ADR-0009); the ways out are a newer binary, a restored backup followed by D7, or a cooperative payout (Q10).
  - Marker: new proposal; it departs from bisq2's skipping of invalid entries, because a skipped trade is an unwatched trade.

### D4 Durability per call

Each row says what is committed before the response leaves or the tx is broadcast.

| Call (`rpc/src/server.rs`) | State after | Durable before the response or broadcast |
|---|---|---|
| `InitTrade`, `GetNonceShares`, `GetPartialSignatures` in setup (`:156-270`) | `Init` | setup record without secrets: id, role, creation time, the intended reservations before the wallet locks (D5) |
| `SignDepositTx` (`:279-299`) | `Deposit` | the full record, with the deposit PSBT and the own signatures |
| `PublishDepositTx` (`:304-332`), called by each role (ADR-0005 D6, ADR-0009 D4) | `Deposit` | combined signed deposit tx, outbox entry. At 41ba6e0 the handler broadcasts before it returns and keeps the peer's signatures only if the node accepted the tx (`:316-324`); with the outbox the combined tx is stored first |
| `GetPartialSignatures`, `buyer_ready_to_release` (`:256-257`); `SignSwapTx`, buyer's partial (`:371-376`) | `BuyerReadyToRelease` | state; for the seller the buyer's partial and the aggregated swap signature |
| `SignSwapTx`, `seller_ready_to_release` (`:364-369`) | `SellerReadyToRelease` | signed SwapTx, state, SwapTx obligation (ADR-0002); p_s leaves in this response |
| `CloseTrade`, peer share, ready state (`:390-395`) | `TradeClosed(Cooperative)` | first the received scalar; then full key, state, closure-time Penalty, import entry, payout watch (INV-0001-26); the own share leaves in this response |
| `CloseTrade`, peer share, peer's Warning state | unchanged | first the received scalar; then full key and an outbox entry with the Penalty, which replaces an unconfirmed Redirect (ADR-0001 D6 (c)); no own share is returned |
| engine: the seller's SwapTx in a block (`close_on_swap_tx`; a `CloseTrade` with a SwapTx is refused since SR-21, ADR-0005 implementation step 4) | `TradeClosed(Forced)` (buyer) | first the extracted scalar; then as the cooperative row |
| `CloseTrade`, forced by the seller (`:403-409`) | `TradeClosed(Forced)` (seller) | state, outbox entry with the SwapTx, watch on SP |
| `SignCustomPayoutTx` (`:426-446`) | `CustomPayoutSigned` | PSBT with own signatures, state |
| `CustomCloseTrade` (`:448-466`) | `TradeClosed(Custom)` | finalised tx, state, outbox entry (ADR-0006) |
| engine: own WarningTx | own Warning state | state, outbox entry |
| engine: peer WarningTx confirmed | peer's Warning state, or `TradeErrorState` (D6) | the full peer tx and the block evidence |
| engine: Redirect, Claim, Penalty | unchanged until confirmed | outbox entry with the signed tx; closure type after confirmation |

Marker: follows maintainer position (settled) for the durability points the code documents: `SignDepositTx` (`rpc/src/protocol.rs:695-696`), the release, custom payout and Warning rows (`protocol/src/state.rs:14-33`) and the seller's forced closure (`rpc/src/protocol.rs:818`). The setup row, the late-share row, the outbox (#186 names the goal only) and the payout watch are new proposals. The own shares first become durable with `SignDepositTx`: no deposit can exist without the own input signatures. ADR-0001's Consequences now cite this table as the normative rule in place of "before the matching message leaves" (Open point 2).

### D5 Setup phase (Q5 option C)

- A restart in `Init` aborts the setup: on load the record becomes `aborted`, its reservations are released, and later calls for that id return `SetupAborted`. Marker: follows maintainer position (settled) for the abort (`protocol/src/state.rs:7-8`); the setup record is a new proposal.
- `InitTrade` checks and inserts in one step under the map lock. Same id, same role and an identical request, while the record's status is `setup` (a setup live in this process) or `live`: it returns the stored response byte-identical and creates no key. Same id with another role or a differing request, or a `void` or `erased` trade: `AlreadyExists` (reason `TRADE_ALREADY_EXISTS`). An `aborted` one: `SetupAborted` (reason `SETUP_ABORTED`). ADR-0009 D4 ratifies the same rule. It changes HEAD, which at 41ba6e0 answers `ALREADY_EXISTS` for every repeated id (`rpc/src/server.rs:167-176,199-201`; that already closed the overwrite TODO of 54a56de). Named fund-safety reason: a lost `InitTrade` response does not fail the setup, and no second key set or nonce is ever made for one trade id. Marker: new proposal.
- Reservations: ADR-0003 D4 (e) owns the reservation model and its release rules, and this ADR mirrors each reservation in the trade record. The intent is committed to the setup record, then the wallet reservation is taken (at 41ba6e0 an ownerless lock at coin selection, `protocol/src/psbt.rs:118-137`, which nothing releases); release is idempotent, so a crash between the two leaves no reservation without a record. A setup that has not committed `SignDepositTx` within `SETUP_TTL` (ADR-0002 D2) is aborted and released. Neither `SETUP_TTL` nor a setup abort releases anything after that commit: the deposit inputs then stay reserved until the DepositTx or a conflicting spend is final (ADR-0003 D4 (e) ordering rule). `aborted` rows are deleted after 30 days. Marker: new proposal.

### D6 State representation, RP-05 and `TradeErrorState` (Q6 option B)

- RP-05: one `ClosureType::Penalty` replaces `BuyersPenaltyTx` and `SellersPenaltyTx`, and `SellerReadyToRelease` precedes `BuyersWarning` for the seller. Marker: follows maintainer position (settled) (stejbac, chat 2026-08-28 13:11). D9 maps both old names to `TradeClosed:Penalty`.
- The bit patterns of `protocol/src/state.rs:126-145` are redefined with RP-05 so that every edge and closure-type change below satisfies `<`; if no subset encoding fits, the edge table defines the order. A requested edge never ends in the silent `Ok(false)` of `update_state`; a `TradeErrorState` jump has its own function. Marker: new proposal; the encoding is stejbac's to choose.
- Rule: `TradeState` only moves forward and a closed trade never reopens; only its closure type may change (`protocol/src/state.rs:34-36`, PR #170). A conflict with one honest successor gets an edge or a closure-type change. `TradeErrorState` is a separate persisted field for conflicts without an edge; it records the evidence and authorises exactly one jump, to the state that matches the confirmed chain. Marker: follows maintainer position (contested) for a separate type (PR #170 "likely", chat 2026-09-25 13:44 "more thought", both about mempool conflicts, which ADR-0001 D6 (c) removes); variants, jump rule and blocking rule are new proposals.

| Case | Representation | Marker |
|---|---|---|
| Seller in `SellerReadyToRelease`, buyer's WarningTx confirms | edge to `BuyersWarning`, then `TradeClosed(SellersRedirect)` | follows maintainer position (settled) (chat 2026-08-28 13:11) |
| Seller in `TradeClosed(Forced)`, SwapTx unconfirmed, buyer's WarningTx confirms | closure-type change `Forced` to `SellersRedirect`, or to `BuyersClaim` if the claim confirms | new proposal; pattern of `Cooperative` to `BuyersClaim` |
| Buyer in `TradeClosed(Forced)`, SwapTx replaced or reorged out, seller's WarningTx confirms | closure-type change `Forced` to `Penalty`, or to `SellersClaim` | need: follows maintainer position (settled) (PR #174 review comment 3783310378); shape: new proposal |
| Trader in `TradeClosed(Custom)`, custom payout not final, the peer's WarningTx confirms | closure-type change `Custom` to the matching response closure, with the response in the outbox: the own Redirect closure (`SellersRedirect` for the seller, `BuyersRedirect` for the buyer), or `Penalty` if the full key of that escrow is held; or to the peer's Claim closure if its claim confirms | new proposal (ADR-0001 D6 (c), ADR-0006 D5); pattern of the `Forced` rows |
| A trader in the peer's Warning state receives the released share late | the share is stored (D4); edge to `TradeClosed(Penalty)` when the Penalty confirms | new proposal (ADR-0001 D6 (c)) |
| Own WarningTx posted, the peer's WarningTx confirms instead | `TradeErrorState::ConflictingWarning { own_txid, confirmed_txid, block }`, the jump between `BuyersWarning` and `SellersWarning` | new proposal |
| A confirmed tx behind the current state is reorged out | `TradeErrorState::Reorged { txid, block }`; the state does not move back, outbox entries are resent (INV-0001-25) | new proposal |
| The store lacks a fact that bisq2 or the peer proved (D7) | `TradeErrorState::StaleStore { missing_facts }` | new proposal |

- Implementation note (BT-40, 2026-11-21; no decision option changes). `GetTradeStatus.warningObligationsEnded` (field 10 of `TradeStatus`, additive) tells a client when a closed trade's closure can no longer be replaced by a Warning path closure: true only while a SwapTx, a custom payout or a key-path payout sweep spends BP or SP at ADR-0005 D4 `FINAL_DEPTH` and the chain status has no alert, false otherwise (also while both payouts are unspent, and on a daemon without a chain engine). The outbox and deep-reorg alerts live in memory only, so a restart can turn a false reading true; a true reading always rests on the final spend. It is the ADR-0005 D2 retirement condition, the terminal spends of ADR-0001 D4 and the payout arm of the chain driver's `reserve_release_due` (`TradeChainStatus::warning_obligations_ended`, `rpc/src/chain_engine.rs`). Divergence for the maintainers: the table above changes a closed trade's closure type, with the response in the outbox, when the peer's WarningTx confirms; the code keeps the closure until the escrow spend confirms (`record_peers_warning` returns without a change for a closed trade, `rpc/src/protocol.rs:1883-1887`, and `close_on_escrow_spend`, `:1950`), so a client reads a clean closure during the answer window. Which one is meant is the maintainers' call; the new field is false in that window either way. Residuals for a client that erases data once the field reads true (the bisq2 redaction of BT-40), for the maintainers: (a) the field is not monotonic within a run: it can read true in the sync in which the spend turns final and false once the resubmission adds an outbox drop alert, and a memory-only alert reads false until a restart and true after it; every true reading rests on a final terminal spend, so each flip is in the fail-closed direction. (b) A true reading assumes that no reorg is deeper than `FINAL_DEPTH` (6 blocks, ADR-0005 D4); after one the field reads false with the deep-reorg alert, and a peer's WarningTx can confirm again, which a client that already erased cannot undo. At this branch the daemon keeps tracking the trade after such a reorg (the (xvii) E2E reads the alert, on both chain engines), and the trade store has no call that deletes a trade or its keys (it deletes outbox entries only), so the daemon is expected to answer such a WarningTx from its own store (ADR-0001 D6) and what the client lost is its evidence for a dispute, not the answer. No test confirms a WarningTx after such a reorg, so that answer is reasoned, not tested. What the daemon does give up at the same final spend is the Redirect reserve: the payout arm of `reserve_release_due` (`rpc/src/chain_driver.rs`) lets it go once a payout spend that ends the warning obligations is at `FINAL_DEPTH`, the release is committed before the wallet's hold ends, and no reorg takes the hold back. The reserve is the Redirect child's input besides the parent's output, and outside the urgent window its only one (ADR-0003 D4 (b)). So after a reorg deeper than `FINAL_DEPTH` a trader whose answer is the Redirect Tx (one that does not hold the peer's key share; a trader that does answers with the Penalty Tx) may have no reserve coin to bump it while the relay floor is above the presigned rate, and the Redirect may miss its deadline (Open point 13). A daemon that ends the watch and the key retention at the same final spend, as ADR-0001 D4 and ADR-0005 D2 allow, has the same residual for the answer. Questions: should a client take the first true reading as a one-way latch, with the deep-reorg alert as the only reason to look again; should it erase later than the daemon's reading; or should the daemon persist the outbox and deep-reorg alerts? Tests, E2E in `rpc/tests/test_trade_e2e.rs`: (ix) Forced as buyer and Custom with the key held in `a_sellers_warning_that_beats_a_reorged_swap_tx_is_penalised_by_the_forced_buyer` and `a_sellers_warning_that_replaces_a_custom_payout_is_penalised_by_the_buyer_with_the_key`; (xvii) in `deep_reorg_of_a_final_sweep`, run by both variants of `a_trade_goes_on_across_kills_of_both_daemons`; the restart flip in `swap_tx_beats_the_refused_payout_and_a_reorg_onto_it`.

- While any `TradeErrorState` is set, the own WarningTx and a custom payout signature are refused, except the one call that restores a missing fact. The defensive responses (Redirect, Penalty, own claims, the seller's SwapTx when due under ADR-0002 D4 `swap_due`) and the catch-up of D7 stay possible. `ConflictingWarning` and `Reorged` clear when the confirmed chain matches the state at ADR-0005's `FINAL_DEPTH`; `StaleStore` clears when the record holds every proven fact, and rightly stays if one cannot be restored. Marker: new proposal.

### D7 bisq2 boundary (Q7 option B)

- Replay. ADR-0009 D4 owns the one replay rule and its step table; this ADR stores what the rule needs. Every mutating `Musig` call is idempotent: a request that equals the stored one in every field the step uses returns the stored encoded response byte-identical and leaves `state_seq` unchanged; one that differs in a used field returns the conflict error (reason `CONFLICTING_REPLAY`) and changes nothing. The step rows of ADR-0009 D4 list the ignored fields, starting with those the release calls ignore since 2693220. `InitTrade` follows D5. A streaming call returns a fresh stream that starts with the current status and never broadcasts outside the outbox. Marker: follows maintainer position (contested) for errors on inconsistent retries (#204 comment 5768366737, "not 100% sure"; needs INV-0001-14 and RP-13); stored responses are a new proposal that matches ADR-0009 D4.
- Reconcile gate. New call `ReconcileTrade(trade_id, client_facts)`, with `GetTradeStatus(trade_id)` as its read-only twin; both return status, health, `TradeState`, `TradeErrorState`, `state_seq` and the daemon's own facts, and no secret. `GetTradeStatus` is the authoritative unary read: reconciliation (ADR-0009 D3 R3) and the committed check of ADR-0008 D6 use it, never a stream snapshot. ADR-0005 D5's `SubscribeTradeChainStatus` is the chain view; each of its snapshots carries the current `state_seq`, so bisq2 can detect a lagging stream. A trade loaded from disk is unreconciled until one `ReconcileTrade` was accepted for it in this process. Until then the own WarningTx, a custom payout signature and a share release are refused with `TradeUnreconciled`; defensive responses run regardless. Marker: new proposal. Named reason: an opt-in check lets a restored store post a WarningTx first.
- Facts carry evidence that the daemon checks: buyer's swap partial released (the partial signature), own share released (the scalar, equal to the stored one), peer share received (the scalar, matching the peer's public share), custom payout signed (the PSBT with a valid own signature). Failing evidence returns `InvalidEvidence` and sets nothing, so a wrong client cannot freeze a trade. A verified fact the record lacks sets `StaleStore`; a verified peer share is stored at once, also when `CloseTrade` delivers it before the own release, which the peer only answers. Marker: new proposal.
- Catch-up replays the existing calls in protocol order with the inputs bisq2 stored (INV-0004-11); the seller's release call returns the same p_s. Marker: new proposal.
- bisq2 prerequisites. Marker: new proposal.
  - A received trade message is written synchronously before the daemon call that consumes it, so a crash between the daemon's commit and bisq2's write reruns the handler, which replays the call and sends the next message.
  - Received and own released shares stay in the bisq2 store until the daemon reports `erased`, also after the user closed the trade, so `removeTrade` must become the closed-trade store its TODO announces. Cost: the plaintext bisq2 store holds one half of each payout key; the other half stays in the daemon.
  - A daemon call failing with `UNAVAILABLE` or `StoreLocked` leaves the message queued and is retried instead of raising `FsmErrorEvent`.
- These rules assume that only the local bisq2 can call the daemon (ADR-0009 D2 cookie). Marker: new proposal.

### D8 Wallet effects and RW-08 (Q8 option A)

- RW-08: `import_private_key` persists before it returns `Ok`, as `lock_utxo` does, without a rollback: if saving fails the call fails and a retry saves the key. The trait does not change. The wallet error is split into "already imported" (same script) and a conflict (same internal key, other tap tree). Marker: new proposal. The first part is implemented at 41ba6e0 (072d388, a4e3f58) with one difference: a failed save leaves the key in memory, and a retried import returns `DuplicateKey` only once the wallet is saved. The error split is not done. It departs from the hedged 13:39 suggestion (Open point 9).
- The full payout key is imported with the deposit tap tree through an outbox entry written in the closing commit and marked done only after the import returned `Ok` or "already imported". The import therefore follows the state check and the closing commit. At 41ba6e0 the cooperative close imports directly and before the transition, so that a failed import leaves the trade open for a retry (`rpc/src/protocol.rs:820-829,848-877`), and the forced and custom closes do not import. With the outbox a failed import leaves a pending entry instead, and a `CloseTrade` that is illegal in the current state imports nothing. At every open the engine imports again for each trade that is not `erased` if the wallet lacks the key, which covers a wallet restored from its seed words. Marker: follows maintainer position (settled) for the export (HEAD, `rpc/src/protocol.rs:820-829`); the outbox and the order are new proposals (Open point 9).
- Broadcasts use the same outbox: committed before sending, resent after a restart until a spend of the input is final (ADR-0005). A tx that supersedes an entry (a re-signed Penalty) is committed before it is sent. Marker: new proposal; #186 names the goal.
- Sub-wallet files stay as at HEAD: plaintext BDK state under a name that reveals the internal key, never removed. Recommended, not decided: key them with the D2 scheme under another tag, name them by a random id, delete them at erasure (Open point 6). Marker: follows maintainer position (contested) (chat 2026-08-21).

### D9 Versioning and migration (Q9 option C)

- `user_version` versions the schema, `record_version` the record, and `protocol_version` per trade is the trade's pinned version (the `tradeProtocolVersion` of the signed `MuSigContract`, ADR-0008 D5), which `InitTrade` carries as `PubKeySharesRequest.tradeProtocolVersion` (ADR-0009 D3 and D5 field registry). Migrations run forward only, in one transaction at open, after a copy of the file was written; the copy is deleted once every record passed the load checks. A newer `user_version` is refused without a write (ADR-0009 exit 65). A trade whose `protocol_version` the binary lacks is `degraded` (D3). Marker: new proposal.
- Before the first release development stores are recreated; the RP-05 name mapping is the one migration written from day one. Marker: new proposal.

### D10 Custody and erasure

- Secret holders keep having no `Debug`, `Display` or `Serialize`; store types are generated without serde; store errors carry no record bytes; secret buffers use `Zeroizing` where possible (`musig2::secp::Scalar` unverified). The log redacts the share fields (RD-23); INV-0001-16 owns the wire-field test, INV-0004-18 the store types and errors. Marker: new proposal (ADR-0001 D4).
- Erasure. A trade's secrets are erased when its own payout outpoint and every confirmed escrow are spent at ADR-0005's `FINAL_DEPTH`, or when the trade is `void`. A final spend of only the peer's payout erases nothing: until the own payout has moved, the store is the only copy of its key besides the wallet's import table, which seed words do not restore. A public summary stays. Erasure is logical: `secure_delete` overwrites live pages, but journal remnants, backups and flash wear levelling keep older ciphertext under a key that cannot be rotated. Marker: new proposal. ADR-0001 D4 now defers to this rule. A confirmed peer WarningTx is a spend of BP and SP but erases nothing: its escrow must itself be spent at `FINAL_DEPTH`.
- `void`: a trade whose deposit can never confirm, because a conflicting spend of one of its inputs is final (ADR-0005 `CONFLICTED`), becomes `void`; its reservations are released and its secrets erased. Marker: new proposal.
- Backup is the close, stream and reopen flow of chat 2026-08-17 for the wallet database, its salt file, the trade store and the sub-wallet files; after any restore every open trade is unreconciled (D7). Marker: follows maintainer position (settled) for the flow (a chat proposal); the rest is a new proposal.
- Q10: random shares stay (option A). Marker: new proposal; option B is Open point 8.

## Rationale

The fund-safety boundary is `Init` to `Deposit`. Before it no deposit signature has left the process, so dropping everything is safe, and stored secret nonces would only add a reuse hazard. After it all nine nonces are spent and the Penalty and script-path claim need none, so the model can be restored any number of times. Only at the commit of `SignDepositTx` is memory necessarily ahead of disk; the uncommitted mark covers it with the rule the CRITICAL comment states.

bisq2 calls the daemon before its own commit and its write can be dropped, so the daemon must be durable before it answers, and bisq2 must still hold the input to replay (the write-ahead rule). A daemon behind bisq2 comes from lost or restored daemon data; bisq2's stored answers prove what the daemon once committed, and because that proof arrives late the daemon refuses offensive actions until it has it.

## Consequences

### ADR-0001

- Stores every item of its Consequences "ADR-0004" list, refines one requirement (own shares durable before the deposit PSBT leaves, D4) and keeps secrets longer than the lower bound of its D4 (D10); both are mirrored there since the cross-ADR pass: its Consequences cite the D4 table, and its D4 ends retention only on a terminal spend at ADR-0005 D4 `FINAL_DEPTH` and by D10. INV-0001-23 and INV-0001-26 become implementable; INV-0001-14 and RP-13 are prerequisites of D7.

### Residual risks

- Both stores restored to one older point (a disk image): undetectable. A seller restored to before its release can post a WarningTx and be penalised. User rule: restore only the newest backup, then take no offensive action in an open trade before the peer's state is known (Open point 11).
- Total loss of the daemon store after `Deposit`: the random shares and every unilateral path are gone. A cooperative payout through the deposit's multisig leaf remains, with a seed-derived key; no tool for it exists (Open point 8).
- A bisq2 store older than the daemon: a lost G leaves the seller to its SwapTx when due (ADR-0002 D4 `swap_due`), fund-safe at a fee cost.
- The daemon watches and responds only while bisq2 runs and the wallet is open (Open point 5). ADR-0001 driver 1 states this as the liveness assumption, and ADR-0002 D2 sizes response_margin for a relaunch and an unlock.
- Power loss: the kill tests cover process crashes only; beyond that, durability rests on the D2 pragmas and on disks that do not acknowledge unwritten data.

### ADR-0002, ADR-0003, ADR-0007

- Lock values, fee rates, fee terms and the receiver list are stored per trade at setup; a later default never changes an open trade. The record carries what ADR-0002 (`TimelockParams`, deposit height, F time, SwapTx obligation) and ADR-0003 (last fee, target and reservations per tx) ask for. ADR-0002's response windows must assume a daemon that is locked while bisq2 is not running.

### ADR-0005, ADR-0006

- ADR-0005's outbox, watch set, block evidence and obligation acks are the D8 outbox and D3 fields of this store; ADR-0006's custom payout PSBT and signed tx are record fields. Assumptions: Open point 12.

### ADR-0009

- Its D3 table is the single source of reasons, and this ADR's error kinds map to it by name: `StoreLocked` is `STORE_LOCKED`, `StoreFailure` is `STORE_FAILURE` (outcome unknown: call `GetTradeStatus` and reconcile before any retry), `SetupAborted` is `SETUP_ABORTED`, `AlreadyExists` is `TRADE_ALREADY_EXISTS`, the conflict error is `CONFLICTING_REPLAY`, `TradeUnreconciled` is `TRADE_UNRECONCILED`, `InvalidEvidence` is `INVALID_EVIDENCE`, and the health values are `TRADE_DEGRADED` and `TRADE_QUARANTINED` with its cause. Its D4 owns the replay rule and its D8 the relaunch after a panic.

### Proto and wire

- `rpc.proto` and its bisq2 mirror (`trade/src/main/proto/rpc.proto`, with the Java DTOs): new `ReconcileTrade` and `GetTradeStatus`; `state_seq` is `uint64`, facts and `TradeErrorState` are `oneof`s, evidence, ids and txids are `bytes`. No existing message and no trade message changes. A client that never calls `ReconcileTrade` completes trades within one daemon run; after a restart the gated calls return `TradeUnreconciled`.
- New `trade_store.proto`, local only, never sent.

### bisq2

- The D7 prerequisites; `ReconcileTrade` at start, on reconnect and after a wallet open; a blocking warning on `StaleStore`, `degraded`, `quarantined` or a locked store with open trades; redaction of both shares once the daemon reports `erased`.

### Migration and rollback

- No production data exists. A binary without persistence is unsupported once a trade reached `Deposit`; an older binary with persistence must support the store version.

## Executable invariants

Layers: unit is a Rust unit test in the named crate (a test `ProtocolWalletApi`, since the mock wallets are `cfg(test)` fixtures of the protocol crate at 41ba6e0; in-memory or fault-injecting `TradeStore`) or a Java unit test for bisq2; integration is a Rust test with a real SQLCipher file or a restarted process, in its own temp directory; regtest runs against bitcoind through `testenv`. Crash points are failpoints in a `TradeStore` wrapper, compiled only with `test-utils`. All must hold before release unless marked conditional.

- INV-0004-01 (unit, rpc): for every row of D4 a failing commit returns `StoreFailure` and none of the row's payload. From `Deposit` on the model then equals the last committed record. In `Init`, while the store keeps failing no call returns or broadcasts a deposit PSBT or tx; once it works, the identical `SignDepositTx` retry commits and then returns the PSBT.
- INV-0004-02 (integration, rpc): for every row of D4 the process stops at a failpoint (a) before the commit and (b) after it and before the response, and restarts on the same files. In (a) the old state is stored: a row from `Deposit` on can be retried, a row from `Init` yields `SetupAborted`. In (b) the new state is stored and the retry returns the byte-identical response with no new signature.
- INV-0004-03 (unit, protocol and rpc): `update_state(Deposit)` fails with a typed error unless all nine contexts consumed their secret nonce. The decrypted store contains no context's serialised `SecNonce`. A restored model returns `NonceReuse` for `sign_partial` with a new message and the cached partial signature for the stored one.
- INV-0004-04 (unit, rpc): after a restart a `setup` trade is `aborted`, every call for it returns `SetupAborted`, and its recorded reservations are unlocked (`BMPWallet::unlock_utxo`, or the `release` of ADR-0003 D4 (e); at 41ba6e0 the daemon never unlocks a trade's coins). A crash between the reservation commit and the wallet lock leaves no lock without a record. `InitTrade` with the id, role and identical request of a live setup or a `live` trade returns the byte-identical response; two concurrent ones create one key set; another role or a differing request gives `TRADE_ALREADY_EXISTS`. At 41ba6e0 the no-overwrite part holds and the same-response part fails. A setup older than `SETUP_TTL` is aborted and unlocked, unless `SignDepositTx` has committed.
- INV-0004-05 (integration, rpc and wallet): the store file and its `-journal` contain none of the trade's secret scalars, public keys, txids, addresses or its id in plaintext. A wrong key fails with a typed error and leaves the file unchanged. Known answer: a fixed mnemonic and network give a fixed store key. The store opens after a wallet password change and after a wallet restore from seed words (BI-13).
- INV-0004-06 (unit, rpc): for every mutating `Musig` call an identical retry after success returns the byte-identical response and leaves `state_seq` unchanged, also when the state has advanced since. Two concurrent identical requests produce one commit. A retry that differs in a used field returns the conflict error; record and model are unchanged.
- INV-0004-07 (unit, protocol and rpc): every value of `TradeState::VALUES` and of `TradeErrorState` survives a round trip through its stored name; both old Penalty names load as `TradeClosed:Penalty`; an unknown name makes the record `quarantined`. No stored field is derived from `TradeState::bits()`.
- INV-0004-08 (integration, rpc): a newer `user_version` is refused with no write. An older one is migrated in one transaction after a copy was written; the copy is gone after the verified open, and a stop mid-migration leaves the old or the new version. A trade with an unsupported `protocol_version` is `degraded` while the others respond.
- INV-0004-09 (unit, protocol): table-driven over both roles. Every edge and closure-type change of D6, the `TradeClosed(Custom)` row included, changes the state (`Ok(true)`) and satisfies `partial_cmp == Less`; no transition leads from a `TradeClosed` state to an open one; `SellerReadyToRelease` precedes `BuyersWarning` for the seller only; the only moves outside the order are `TradeErrorState` jumps, each to its single target and with evidence.
- INV-0004-10 (unit, rpc): with any `TradeErrorState` set, the own WarningTx and a custom payout signature fail with a typed error, while the response chooser of INV-0001-20 still returns the Penalty or the Redirect, the seller's SwapTx is still requested when due (ADR-0002 D4 `swap_due`), and the D7 catch-up calls succeed.
- INV-0004-11 (unit, rpc):
  - (a) A trade loaded from disk refuses the own WarningTx, a custom payout signature and a share release with `TradeUnreconciled` until `ReconcileTrade` was accepted, yet answers a confirmed peer WarningTx.
  - (b) A seller restored from its `BuyerReadyToRelease` snapshot and given the evidenced fact "own share released" sets `StaleStore`; `SignSwapTx(seller_ready_to_release)` returns the same p_s, `CloseTrade` with the G share reaches `TradeClosed(Cooperative)`, and `StaleStore` clears. From its `Deposit` snapshot it reaches the same end after replaying the buyer's partial from message E.
  - (c) A buyer restored from its `Deposit` snapshot replays `GetPartialSignatures(buyer_ready_to_release)` and `CloseTrade` with the F share and holds the same full key as before.
  - (d) A fact with wrong evidence returns `InvalidEvidence` and sets nothing; facts the record holds never set `StaleStore`.
- INV-0004-12 (integration, wallet): after `import_private_key` returned `Ok` the wallet is dropped without another call and reopened: the key and its sub-wallet are present and a PSBT spending the imported output is signed. With a failing save the call returns an error and a retry succeeds or reports "already imported". The same internal key with another tap tree is a conflict.
- INV-0004-13 (integration, rpc and wallet): an import entry interrupted before the import returned runs again at start and is marked done; "already imported" counts as done; a conflict fails the entry and is reported. After a wallet restore from seed words (BI-13), opening the store imports the payout key of every closed trade that is not `erased`.
- INV-0004-14 (unit, rpc): every broadcast of an own tx follows a committed outbox entry with the same signed tx; after a restart every pending entry is sent again until a spend of its input is final; a superseding tx is committed before it is sent.
- INV-0004-15 (integration, rpc): a second musigd on the same data directory never opens the store (ADR-0009 INV-0009-05); musigd started without a data directory does not serve `Musig`.
- INV-0004-16 (integration, rpc): an undecodable record is `quarantined`; one whose recomputed txids, tap trees or presigned signatures do not match is `degraded`. The other trades respond. For the `degraded` trade a confirmed peer WarningTx on the mock chain leads to a broadcast of its stored signed Redirect or Penalty, a SwapTx on chain closes the buyer's trade, and every signing call fails except the seller's keyless forced close, which queues its stored SwapTx. `InitTrade` is refused while a record is `quarantined`. `GetTradeStatus` reports both.
- INV-0004-17 (integration, rpc): with only the peer's payout spent and final nothing is erased. With the peer's WarningTx confirmed at any depth and its escrow unspent nothing is erased either, and the Penalty key is present. Once the own payout and every confirmed escrow are spent at `FINAL_DEPTH`, the status is `erased`, the public summary remains, and neither the decrypted store file nor a pre-migration copy contains a secret scalar of the trade.
- INV-0004-18 (unit, rpc): no type holding a secret share, full key or store record implements `Debug`, `Display` or `serde::Serialize` (compile-time check); a trace-level log of a full trade driven over gRPC with real BMP wallets on regtest (as `rpc/tests/test_trade_e2e.rs`), store error paths included, contains no secret scalar and no released share.
- INV-0004-19 (unit, rpc): before the store is open every `Musig` call returns `StoreLocked`; after `OpenOrCreateWallet` the same call succeeds.
- INV-0004-20 (unit, bisq2): a handler whose daemon call fails with `UNAVAILABLE` or `StoreLocked` leaves the trade state unchanged and the message queued, and a later retry completes. With a crash injected after the daemon call and before `commit()` in the F and G handlers, the restarted node still has the message, replays `CloseTrade`, and the buyer sends G. Both shares stay stored until the daemon reports `erased`, also after the user closed the trade.
- INV-0004-21 (regtest, rpc): musigd is stopped with SIGKILL at the failpoint after each committed row of D4 and restarted on the same files; the trade completes on the cooperative path and, in a second run, on the Warning then Redirect path.
- INV-0004-22 (unit, rpc): a seller in `BuyersWarning`, and a buyer in `SellersWarning`, receives `CloseTrade` with the peer's share: share and full key are committed although no closure transition is legal, no own share is returned, and after a reload the response chooser of INV-0001-20 returns the Penalty. The share survives a failing later step. A valid peer share delivered before the own release is stored and sets `StaleStore`.
- INV-0004-23 (integration, rpc): after open the four pragmas of D2 read back with their D2 values, and the store refuses to run when one differs (injected). On Unix the file has mode 0600 and the directory 0700.
- INV-0004-24 (unit, rpc): when the mock chain reports a final conflicting spend of a deposit input, the trade becomes `void`, its reservations are unlocked and its secrets erased; before finality nothing changes.
- INV-0004-25 (unit, protocol and rpc): for every `TradeState` from `Deposit` on, the tap trees, control blocks, output keys and full keys recomputed from a restored model equal the stored ones. With the recomputation altered through a test hook the stored values are used, the script-path claim and the Penalty built from them verify against their prevouts, and the trade is `degraded`.
- INV-0004-26 (regtest, rpc; conditional on Open point 8): with the daemon store deleted after the deposit confirmed, both traders restore their wallets from the seed words, rebuild the deposit output from bisq2's stored setup messages and confirm a payout through the multisig leaf.

## Implementation notes

Ordered; changes to `protocol` and `rpc::server` go through stejbac first (#204 comment 5768366737). This ADR proposes no `ProtocolWalletApi` change; ADR-0003 D4 (e) and (h) own the one addition (chat 2026-10-09 13:22).

1. Failing tests first: INV-0004-03, INV-0004-04 (the same-response `InitTrade`; the overwrite is already fixed at 41ba6e0), INV-0004-09, INV-0004-12, INV-0004-22.
2. Done at 41ba6e0: log redaction in `rpc/build.rs` (RD-23, 837dbeb). INV-0004-18 and INV-0001-16 gate the release.
3. `protocol`: RP-05, the D6 edges with new bit patterns and the regenerated DOT graph (`protocol/src/state.rs:172-209`), `TradeErrorState` with its jump function; export and import of `KeyCtx`, `SigCtx` (without `sec_nonce`) and builder state as plain structs without serde.
4. `rpc`: `trade_store.proto` without serde attributes; a store module (planned as store.rs) with a `TradeStore` trait (load, commit, abort, outbox), a SQLCipher implementation on `DBStorage`, an in-memory one and the failpoint wrapper, replacing `TradeModelMemoryStore` (`rpc/src/protocol.rs:33-44`). Implemented as the struct `TradeStore` in `rpc/src/trade_store.rs`; `TradeModelMemoryStore` remains as the in-memory map of live models, which `rpc/src/durable_trades.rs` uses beside the store.
5. `rpc/src/server.rs`: the commit rule in `MusigImpl::handle_musig_request` and `handle_musig_wallet_request` (`:77-118`), the uncommitted mark, stored responses, `CloseTrade` split into "store the share" and "choose the transition" (`:390-402`), the two new calls. `rpc/src/protocol.rs`: the nonce assertion in `sign_deposit_psbt`, outbox entries and key import at closure (`:810-845`), the load checks.
6. Wallet: the split duplicate error and the store-key method on `BMPWallet` with its known-answer test. Persistence inside `import_private_key` and the real trade wallet (RP-01) are merged in 41ba6e0, so the seed-derived key uses the real wallet.
7. bisq2: the D7 prerequisites and client calls.

## Open points for maintainers

1. Store key (D2): confirm the seed-derived key with path `m/1299534695'/c'/0'` and tag `bisq-musig/trade-store/v1`, or choose a random data key in the wallet database (Q3 option B) and accept that the store is lost with the wallet file.
2. Durability of own key shares: this ADR makes them durable with the `SignDepositTx` commit, and ADR-0001's Consequences now cite the D4 table for it. Confirm, or require durability at `InitTrade`, which matters only if setups were to survive restarts.
3. Should `Deposit` be split as the PR #170 TODO considers? A split changes stored names.
4. `TradeErrorState` (D6) and the reconcile gate (D7): confirm the three variants, the new bit patterns, and that after a restart the own WarningTx, a custom payout signature and a share release wait for `ReconcileTrade`. Confirm the synchronous commit against the FIXME's "asynchronous persistence".
5. Locked store (D2): the daemon cannot respond while bisq2 is down or the wallet is locked. Is a password-free watch store (public txids and presigned Redirects only) wanted? Not proposed; it costs privacy. This is the liveness assumption of ADR-0001 driver 1, and a decision on always-on watching is a GA criterion of ADR-0008 D5.
6. Sub-wallet files (D8): encrypt, rename and prune them at erasure, or keep them as they are. Pruning needs a wallet call that removes an imported key (RW-19).
7. bisq2 retention (D7): confirm that bisq2 keeps both F and G shares until `erased`, against the direction of 2693220, and that the write-ahead persist and the closed-trade store land before release. HenrikJannsen's compatibility rule (bisq2 `.agents/instructions/80-security-and-compatibility.md`) applies once a MuSig store was released.
8. Recovery after total loss (Q10): deterministic shares (`protocol/src/multisig.rs:69-70` TODO), and whether a seed-only recovery tool with INV-0004-26 is part of the first release.
9. RW-08 mechanism (D8): persistence inside `import_private_key`, an explicit `persist()` on the trait, or persistence at mutex release. The outbox works with each as long as it gets a result. Also confirm that the import follows the closing commit (D8), where 41ba6e0 imports before the transition.
10. Setup deadline (D5): `SETUP_TTL` is owned by ADR-0002 D2 (its Open point 11). Here: whether bisq2 gets an explicit abort call for a setup it gave up (ADR-0009 service surface).
11. Both stores restored (Residual risks): is a state counter in the trade messages, a wire change, wanted so that the peer's next message reveals a stale trader?
12. Assumptions about other ADRs, checked against the final texts in the cross-ADR pass:
    - ADR-0001: its Open point 4 (who holds the escrow key, and how long) can move the erasure trigger of D10.
    - ADR-0002: its windows assume a locked daemon while bisq2 is down; it names what ends a trade whose deposit is never broadcast.
    - ADR-0005: confirmed events carry block hash and height; `FINAL_DEPTH` (its D4, cited by name) clears error states and triggers erasure; `CONFLICTED` is its evidence for `void`; its engine may supersede an outbox entry. Both status reads stay: `GetTradeStatus` is the authoritative unary read, and its stream carries `state_seq` for lag detection (D7, ADR-0005 D5).
    - ADR-0006: a `TradeClosed(Custom)` trade that must still respond uses the explicit `Custom` row of D6.
    - ADR-0009: cookie authentication and the data-directory lock exist before D7 is relied on; `panic = "abort"` with relaunch, now proposed in both ADRs (its Open point 3); exit 65; its D4 owns the replay rule (byte-identical stored response, a conflict only on a used field) and its D3 the reason names listed under Consequences.
13. Redirect reserve after a deep reorg (D6 implementation note, residual (b); ADR-0003 D4 (b)). The daemon releases the Redirect reserve at the same final payout spend at which `warningObligationsEnded` reads true, so after a reorg deeper than `FINAL_DEPTH` a trader whose answer is the Redirect Tx may lack the coin that bumps it while the relay floor is above the presigned rate. Accept this as part of the `FINAL_DEPTH` residual, release the reserve later than `FINAL_DEPTH`, or hold it again on a deep-reorg alert? A maintainer decision, like the latch question of the same note; the code is unchanged.
