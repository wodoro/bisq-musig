# MuSig trade messages and daemon calls

This document lists every message the two traders exchange in a MuSig trade, every field it carries, and the `musigd` call (service `musigrpc.Musig` in [rpc.proto](https://github.com/bisq-network/bisq-musig/blob/main/rpc/src/main/proto/rpc.proto)) that produces or consumes each field. It also lists the actions that `musigd` takes on its own from the chain, which have no peer message.

It was checked against this branch of bisq-musig (`rpc/src/main/proto/rpc.proto`, `rpc/src/server.rs`, `rpc/src/protocol.rs`, `rpc/src/chain_driver.rs`, `rpc/src/chain_driver/timeouts.rs` and the cooperative trade of `rpc/tests/test_trade_e2e.rs`) and against the bisq2 branch `feat/musig-completion` as of the check, where the peer messages live in `trade/src/main/java/bisq/trade/mu_sig/messages/network`. It was re-checked after the end-to-end tests were merged: no message, field or call changed, and `CustomPayoutStatus.sendState` now survives a restart (ADR-0006 A6); the seller's `swapTx` case and the outbox exits below were traced then. Where this document and that code disagree, the code wins. The GitHub links on this page point at `main`, which at the time of writing (7a322e9) does not contain this branch and has an older `rpc.proto`; the file paths name what the page was checked against. It replaces the earlier sketch [musig-trade-protocol-messages.txt](https://github.com/bisq-network/bisq-musig/blob/main/rpc/musig-trade-protocol-messages.txt), which predates the proto: it has another A to D layout and no SwapTx sighash hand-over, `ContractualTxIds`, Claim Tx nonces or Penalty Tx.

Lock values and response timing are defined in [ADR-0002](decisions/0002-timelocks.md), the transaction set in [ADR-0001](decisions/0001-transaction-set-model.md), and the custom payout in [ADR-0006](decisions/0006-dispute-custom-payouts.md). All three are proposals that still need maintainer ratification.

## Who talks to whom

Each trader runs its own bisq2 and its own `musigd`. Peer messages go from bisq2 to bisq2 over the P2P network. Every `musigd` call is local, from a trader's bisq2 to its own daemon. Setup is described by maker and taker, the rest by buyer and seller; either side can be the maker.

Every peer message of this page is a `MuSigTradeMessage`, and so a `MailboxMessage` with one storage policy (`MuSigTradeMessage.createMetaData`: `TTL_10_DAYS`, `StoragePriority.HIGH`). bisq2 sends each one encrypted to the receiver's key and signed by the sender (`confidentialSend`): directly while a connection to the peer exists, and otherwise into the mailbox of the P2P network, where other nodes store it for up to 10 days until the receiver fetches it. So the receiver may be offline for any message, and the confidentiality of F and G, which carry secret key shares, is that of the mailbox encryption. Besides the fields listed below, every message carries the header of `TradeMessage`: `id` (the message id), `tradeId`, `protocolVersion`, `sender` and `receiver` (network ids).

The mailbox does not keep the order of messages and can deliver a copy again. bisq2 keeps a message that the current state of the trade cannot process yet in the trade's event queue, stores it with the trade, and applies it after each change of the state; it drops a copy with the same message id, and does not queue a later message of a type that already changed the state when it cannot process that message now, so a second E or F with another message id is dropped once the first one moved the trade on (rules 1 and 6 of bisq2 `docs/specifications/trade/queued-trade-messages.md`, recorded types). That bound does not cover three types that the protocol can process without a change of the state: `MuSigCustomPayoutPsbtMessage`, `MuSigMediationResultRejectionMessage` and, for the buyer, `PaymentReceivedMessage_F`. The peer can send copies of them with other message ids, and bisq2 queues each one and stores it with the trade until the trade reaches the state that processes them (the same spec, known limitation "Types with an internal transition"); it is a bisq2 limitation, not a daemon one. An E that reaches the seller before its bisq2 saw the Deposit Tx confirmed, for example, waits in the queue until then. The arrows below give the order in which the steps take effect, not the order of arrival.

Key names follow ADR-0001: P' is the MuSig2 key of the buyer's DepositTx payout and Q' that of the seller's payout. The seller's WarningTx escrow is P' and the buyer's is Q', each tweaked with its claim leaf. "Share" means a trader's own part of such a key.

## Sequence

```
 Taker (bisq2 + musigd)                                 Maker (bisq2 + musigd)

 InitTrade (own fee rate ranges)
        ----------------- SetupTradeMessage_A ----------------->
                                                        InitTrade (taker's ranges, agreed rates)
                                                        GetNonceShares
        <---------------- SetupTradeMessage_B ------------------
 GetNonceShares
 GetPartialSignatures
        ----------------- SetupTradeMessage_C ----------------->
                                                        GetPartialSignatures
                                                        SignDepositTx
        <---------------- SetupTradeMessage_D ------------------
 SignDepositTx
 PublishDepositTx
        ------- SendAccountPayloadAndDepositTxMessage --------->
        <------------- SendAccountPayloadMessage ---------------

 both: SubscribeTradeChainStatus until the Deposit Tx is confirmed

 Buyer                                                  Seller
 (fiat sent)
 GetPartialSignatures (buyerReadyToRelease)
        ---------------- PaymentInitiatedMessage_E ------------>
                                                        SignSwapTx (buyer's Swap Tx partial signature)
                                                        (fiat received)
                                                        SignSwapTx (sellerReadyToRelease)
        <--------------- PaymentReceivedMessage_F --------------
 CloseTrade (seller's share of P')
        --------------- CooperativeClosureMessage_G ----------->
                                                        CloseTrade (buyer's share of Q')
```

A client pushes its fee estimate with `SetFeeRateEstimate`, which is not a trade step; `InitTrade` refuses to start a trade without a fresh estimate (`FEE_ESTIMATE_STALE`), except that a daemon with `--chain-watch` asks its Bitcoin Core node and a regtest daemon has a fixed estimate at the floor. bisq2 as of the check does not call `SetFeeRateEstimate` yet. `GetTradeStatus` and `SubscribeTradeChainStatus` can be called at any time; bisq2 uses them to compare its view with the daemon's after a restart and to follow the chain.

## Setup messages

### SetupTradeMessage_A, taker to maker

The taker calls `InitTrade` (`PubKeySharesRequest`: `tradeId`, `myRole`, `feeRateNegotiation` without the peer's ranges; its optional `maxFeeRate` lowers the top of the own ranges, and bisq2 as of the check leaves it unset) and gets a `PubKeySharesResponse`.

| Field of A | Taken from | Used by the maker in |
|---|---|---|
| `contract`, `contractSignatureData` | bisq2 (the signed `MuSigContract`) | bisq2 contract check |
| `pubKeyShares.buyerOutputPubKeyShare` | `PubKeySharesResponse.buyerOutputPubKeyShare` (taker's share of P') | `NonceSharesRequest.buyerOutputPeersPubKeyShare` |
| `pubKeyShares.sellerOutputPubKeyShare` | `PubKeySharesResponse.sellerOutputPubKeyShare` (taker's share of Q') | `NonceSharesRequest.sellerOutputPeersPubKeyShare` |
| `pubKeyShares.multisigScriptKey` | `PubKeySharesResponse.multisigScriptKey` (the taker's key in the script leaf of both DepositTx payouts) | `NonceSharesRequest.peersMultisigScriptKey` |
| `depositTxFeeRateRange` | `PubKeySharesResponse.depositTxFeeRateRange` | `PubKeySharesRequest.feeRateNegotiation.peersDepositTxFeeRateRange` |
| `preparedTxFeeRateRange` | `PubKeySharesResponse.preparedTxFeeRateRange` | `PubKeySharesRequest.feeRateNegotiation.peersPreparedTxFeeRateRange` |

`PubKeySharesResponse.currentBlockHeight` is the daemon's synced tip and stays local. The rate fields `depositTxFeeRate` and `preparedTxFeeRate` are empty in a taker's response (ADR-0003 D2).

### SetupTradeMessage_B, maker to taker

The maker calls `InitTrade` with the taker's two ranges in `feeRateNegotiation` and gets its own key shares and the agreed `depositTxFeeRate` and `preparedTxFeeRate` (sat/kwu). It then calls `GetNonceShares` (`NonceSharesRequest`: the taker's three keys from A, both agreed rates, `tradeAmount`, `buyersSecurityDeposit`, `sellersSecurityDeposit`, the optional `tradeFeeReceiver` and the required `redirectReceiverBound`) and gets a `NonceSharesMessage`. The bound is the most receivers the Redirect Tx may have, 1 to 229 (ADR-0007 D6); it sizes the trader's Redirect reserve (ADR-0003 D4 (e)), and 0, the unset value, or a bound above 229 is `INVALID_REQUEST`. The taker later passes the same values to its own `GetNonceShares`; a rate that differs is `FEE_RATE_MISMATCH`.

| Field of B | Taken from | Used by the taker in |
|---|---|---|
| `contract`, `contractSignatureData` | bisq2 | bisq2 contract check |
| `pubKeyShares` (three keys) | maker's `PubKeySharesResponse`, as in A | taker's `NonceSharesRequest`, as in A |
| `nonceShares` | maker's `NonceSharesMessage`, see below | taker's `PartialSignaturesRequest.peersNonceShares` |
| `depositTxFeeRate`, `preparedTxFeeRate` | maker's `PubKeySharesResponse.depositTxFeeRate` and `.preparedTxFeeRate` | taker's `NonceSharesRequest.depositTxFeeRate` and `.preparedTxFeeRate` |

The `nonceShares` of B and C carry these fields of `NonceSharesMessage`:

| Field | Meaning |
|---|---|
| `warningTxFeeBumpAddress` | anchor address of the sender's own Warning Tx |
| `redirectTxFeeBumpAddress` | anchor address of the sender's own Redirect Tx |
| `claimTxPayoutAddress` | where the sender's Claim Tx and Penalty Tx pay |
| `halfDepositPsbt` | the sender's funding inputs and change, its Redirect reserve output when it needs one (ADR-0003 D4 (e)) and, in the seller's half only, the trade fee output; the funding coins are locked in the sender's wallet |
| `swapTxInputNonceShare` | nonce share for the Swap Tx input |
| `buyersWarningTxBuyerInputNonceShare`, `buyersWarningTxSellerInputNonceShare`, `sellersWarningTxBuyerInputNonceShare`, `sellersWarningTxSellerInputNonceShare` | nonce shares for the two inputs of each Warning Tx |
| `buyersRedirectTxInputNonceShare`, `sellersRedirectTxInputNonceShare` | nonce shares for each Redirect Tx input |
| `buyersClaimTxInputNonceShare`, `sellersClaimTxInputNonceShare` | nonce shares for each presigned Claim Tx input |

All three addresses must be P2TR: the receiving daemon refuses another type with `INVALID_PEER_DATA` (`set_peer_addresses`). This is a protocol rule, not a standardness limit: the weight constants and so the fees of the prepared txs assume 34-byte P2TR outputs (ADR-0001 Context item 6, INV-0001-15), and each anchor is a P2TR output of its broadcaster's own address, not P2A or another anyone-can-spend script (INV-0001-10).

`NonceSharesMessage.redirectionAmountMsat` is not sent. Each trader's bisq2 uses its own value to compute the burningman receivers of the Redirect Tx and passes them as `PartialSignaturesRequest.redirectionReceivers`; both daemons compute the same amount, and the receivers must match on both sides or the signatures do not verify.

### SetupTradeMessage_C, taker to maker

The taker calls `GetNonceShares` (as the maker did) and then `GetPartialSignatures` (`PartialSignaturesRequest`: `peersNonceShares` from B, `redirectionReceivers`, `buyerReadyToRelease` false). A `redirectionReceivers` list longer than the `redirectReceiverBound` of `GetNonceShares` is `INVALID_RECEIVER_LIST`. The second call builds the Deposit Tx and every prepared tx and signs the peer's ones.

| Field of C | Taken from | Used by the maker in |
|---|---|---|
| `nonceShares` | taker's `NonceSharesMessage` (without `redirectionAmountMsat`) | maker's `PartialSignaturesRequest.peersNonceShares` |
| `partialSignatures` | taker's `PartialSignaturesMessage` (without `contractualTxIds`), see below | maker's `DepositTxSignatureRequest.peersPartialSignatures` |

The `partialSignatures` of C and D carry these fields of `PartialSignaturesMessage`:

| Field | Meaning |
|---|---|
| `peersWarningTxBuyerInputPartialSignature`, `peersWarningTxSellerInputPartialSignature` | the sender's partial signatures on the receiver's Warning Tx |
| `peersRedirectTxInputPartialSignature` | the sender's partial signature on the receiver's Redirect Tx |
| `peersClaimTxInputPartialSignature` | the sender's partial signature on the receiver's presigned Claim Tx |
| `swapTxInputPartialSignature` | set only in the seller's message: its adaptor partial signature on the Swap Tx. The buyer's message leaves it out; the buyer's partial signature goes in E |
| `swapTxInputSighash`, `swapTxOutputsHash` | the seller's Swap Tx sighash and its BIP341 sha_outputs; the buyer computes the sighash it signs from them (ADR-0001 D3 (d)) and bisq2 checks both before it stores the message |

`PartialSignaturesMessage.contractualTxIds` is not sent. It is returned only while the trade is in `Init` and holds the txids both daemons computed (`depositTxId`, `buyersWarningTxId`, `sellersWarningTxId`, `buyersRedirectTxId`, `sellersRedirectTxId`); bisq2 stores the deposit txid from it.

### SetupTradeMessage_D, maker to taker

The maker calls `GetPartialSignatures` with the taker's `nonceShares` from C, then `SignDepositTx` (`DepositTxSignatureRequest.peersPartialSignatures` from C). `SignDepositTx` aggregates the peer's signatures into the maker's own signed Warning, Redirect and Claim txs, signs the maker's Deposit Tx inputs and returns a `DepositPsbt`. From this call on the trade is committed: it survives a restart, and the daemon watches it and starts the deposit timeout (ADR-0005 D7).

| Field of D | Taken from | Used by the taker in |
|---|---|---|
| `partialSignatures` | maker's `PartialSignaturesMessage` (without `contractualTxIds`) | taker's `DepositTxSignatureRequest.peersPartialSignatures` |
| `depositPsbt` | maker's `DepositPsbt.depositPsbt` | taker's `PublishDepositTxRequest.peersDepositPsbt` |

For a buyer, `SignDepositTx` also computes the buyer's partial signature on the Swap Tx from the seller's `swapTxInputSighash` and `swapTxOutputsHash`, and keeps it until E.

### Deposit and payment accounts

The taker calls `SignDepositTx` with the maker's `partialSignatures` from D, then `PublishDepositTx` with the maker's `depositPsbt`. The daemon combines both halves, broadcasts the Deposit Tx and answers with a `TxConfirmationStatus` stream (`tx`, `currentBlockHeight`, `numConfirmations`), of which bisq2 reads only the first message.

| Message | Fields | Effect at the receiver |
|---|---|---|
| `SendAccountPayloadAndDepositTxMessage`, taker to maker | `depositTx` (the taker's own `DepositPsbt.depositPsbt` from `SignDepositTx`), `accountPayload` | bisq2 stores both; no daemon call |
| `SendAccountPayloadMessage`, maker to taker | `accountPayload` | bisq2 stores it; no daemon call |

Both traders then follow the deposit with `SubscribeTradeChainStatus` (`TradeChainStatus.depositConfirmations`) until it confirms, and only then may the buyer start the payment. `SubscribeTxConfirmationStatus` gives the same `TxConfirmationStatus` stream as `PublishDepositTx`; bisq2 does not use it.

### Setup calls repeated after a restart

Within one daemon run an identical request gets the stored response. A restart forgets the stored responses, as they are not yet kept with the trade (ADR-0004 D3), so a repeated setup-mode `GetPartialSignatures` or `SignDepositTx` runs again on the trade as it is then. While the trade is in `Deposit` it signs nothing new, commits nothing and sends no tx, but the answer differs from the first one in these fields:

| Repeated call in `Deposit` | Differs from its first answer in |
|---|---|
| `GetPartialSignatures` with `buyerReadyToRelease` false | no `contractualTxIds` (they come in `Init` only); the buyer's answer has the seller's `swapTxInputSighash`, which the buyer holds since its `SignDepositTx` and which a seller's `SignDepositTx` does not read but which counts for its replay. A D that a buyer maker makes from it has one field more than its first D, and a seller taker that completed `SignDepositTx` for the first D answers `CONFLICTING_REPLAY` to a D with the extra field in the same daemon run |
| `SignDepositTx` of the trader that did not publish | nothing: the PSBT is byte-equal |
| `SignDepositTx` of the trader that published | once its `PublishDepositTx` answered, the PSBT is combined with the peer's whole PSBT, not only with its signatures of the Deposit Tx |

In `BuyerReadyToRelease` too, the buyer's answer to a repeated setup-mode `GetPartialSignatures` leaves out its `swapTxInputPartialSignature`: the request's mode decides and not the trade's state, so the signature goes out only in the answer to a call with `buyerReadyToRelease` true, as in the first run. The `partialSignatures` of a buyer's C or D leave it out as well.

A client that stored its first answers uses those, above all the `contractualTxIds`, and sends a message again from them. One that lost a first answer gets the same signatures again while the trade is in `Deposit`, and the deposit txid from `TradeChainStatus.depositTxId`. The Warning and Redirect txids come with `contractualTxIds` only; after a restart no repeated setup call returns them, and a client that lost them learns one only once the tx is sent (`PublishWarningTxResponse.warningTx`, for its own Warning Tx) or is seen on chain (`TradeChainStatus.spends`).

## Payment and release: E, F and G

| Message | Field | Produced by | Consumed by |
|---|---|---|---|
| `PaymentInitiatedMessage_E`, buyer to seller | `swapTxInputPartialSignature` | buyer: `GetPartialSignatures` with `buyerReadyToRelease` true, which moves the buyer to `BuyerReadyToRelease` and returns `PartialSignaturesMessage.swapTxInputPartialSignature` | seller: `SignSwapTx` (`SwapTxSignatureRequest.swapTxInputPeersPartialSignature`, `sellerReadyToRelease` false), which aggregates the Swap Tx signature and moves the seller to `BuyerReadyToRelease`; the response is empty |
| `PaymentReceivedMessage_F`, seller to buyer | `swapTxSignature.peerOutputPrvKeyShare` | seller: `SignSwapTx` with `sellerReadyToRelease` true, which completes the signed Swap Tx, moves the seller to `SellerReadyToRelease`, records the release tip for the Swap Tx due rule (ADR-0002 D4) and returns `SwapTxSignatureResponse.peerOutputPrvKeyShare`, the seller's secret share of P' | buyer: `CloseTrade` (`CloseTradeRequest.myOutputPeersPrvKeyShare`), which gives the buyer the full key of its payout and of the seller's Warning escrow, imports the payout key into the wallet and closes `TradeClosed:Cooperative` |
| `CooperativeClosureMessage_G`, buyer to seller | `peerOutputPrvKeyShare` | buyer: `CloseTradeResponse.peerOutputPrvKeyShare` of that `CloseTrade`, the buyer's secret share of Q' | seller: `CloseTrade` with it, which closes `TradeClosed:Cooperative` and imports the seller's payout key |

`CloseTradeRequest` has `tradeId`, `myOutputPeersPrvKeyShare`, `swapTx` and `penaltyTxFeeRate`. `swapTx` is refused in every build: a request that sets it is `INVALID_ARGUMENT` with reason `INVALID_REQUEST`, before the replay lookup and any change of the trade (`refuse_supplied_swap_tx` in `rpc/src/server.rs`). The buyer's daemon reads the seller's share of P' from the Swap Tx it sees on chain itself (`close_on_swap_tx` in `rpc/src/protocol.rs`), also after a restart. Before that refusal, a seller that held the buyer's share from an earlier failed `CloseTrade` and called again with only `swapTx` closed `TradeClosed:Forced` with a Swap Tx on chain where a key-path cooperative close was possible. The field stays in the message so that a client that sets it is refused rather than served a close without it, as a daemon drops an unknown field. `CloseTradeResponse` has `peerOutputPrvKeyShare` (the caller's share for the peer, so that a retry can resend G), `swapTx` (only on the seller's forced close) and `penaltyTx`: the Penalty Tx that spends the peer's Warning escrow with the full key just obtained, for bisq2 to keep. The daemon itself answers a peer Warning Tx with a Penalty Tx; see the Warning path below.

A seller that signed a custom payout cannot release F: `SignSwapTx` with `sellerReadyToRelease` is `ILLEGAL_STATE`. A buyer that signed a custom payout ignores a late F (ADR-0006 D7).

### Closing without G

| Situation | What happens | Call |
|---|---|---|
| Seller released F, G does not come | The daemon sends the seller's Swap Tx itself once it is due (`TradeStatus.swapDueTip`, ADR-0002 D4) and closes `TradeClosed:Forced`. bisq2's own close timeout calls `CloseTrade` with no share, which closes Forced, returns `swapTx` and sends it | none, or `CloseTrade` |
| G arrives after the daemon closed Forced | The share is stored, the close is `ILLEGAL_STATE` | `CloseTrade` |
| Buyer, the seller's Swap Tx is on chain | The chain engine sees the spend of the seller's payout, reads the seller's share of P' from the adaptor signature and closes the buyer's trade `TradeClosed:Forced` | none |

## Mediated custom payout (ADR-0006)

| Step | Call or message | Fields |
|---|---|---|
| Try a split | `PreviewCustomPayoutTx` (`CustomPayoutPsbtRequest`) | request `sellersPayoutAmountExcludingFee`, `feeRate`; response `CustomPayoutPreview` with `txId`, `buyersPayoutAmountIncludingFee`, `sellersPayoutAmountIncludingFee`, `fee`. Nothing is signed or stored |
| Accept the mediation result | `SignCustomPayoutTx` (`CustomPayoutPsbtRequest`) | response `CustomPayoutPsbt` with `psbt`, `txId`, `buyersPayoutAmountIncludingFee`, `sellersPayoutAmountIncludingFee`; the trade moves to `CustomPayoutSigned`. One payout per trade: a repeat with the same values returns the stored PSBT, other values are `CONFLICTING_REPLAY`. A new signature is made only within 60 s of the call's arrival, after that the call signs nothing and is `DAEMON_NOT_READY`, if nothing else refuses it |
| Send it | `MuSigCustomPayoutPsbtMessage`, each trader to the other | `mediationResultHash`, `txId`, `psbt` (the `CustomPayoutPsbt.psbt`) |
| Finalize | `CustomCloseTrade` (`CustomCloseTradeRequest.peersCustomPayoutPsbt`, the peer's `psbt`) | response `CustomCloseTradeResponse.customPayoutTx`; the daemon verifies the peer's two signatures, stores and sends the tx, and closes `TradeClosed:Custom` once it reached the network |
| Reject | `MuSigMediationResultRejectionMessage` | `mediationResultHash`; no daemon call |

`TradeStatus.customPayout` reports the signed payout and its `sendState`. When a status without it is final for a call whose answer was lost, and why its `status` can be `unsettled`, is in ADR-0006 D4 and ADR-0004 D7.

## Error report

| Message | Fields | Sent by | Effect at the receiver |
|---|---|---|---|
| `MuSigReportErrorMessage`, either trader to the other | `errorMessage` (at most 500 characters), `stackTrace` (at most 2000), `tradeProtocolFailure` | bisq2's `MuSigFsmErrorEventHandler` when a step of the trade fails, and the maker's `MuSigTradeService` with an empty `stackTrace` when it refuses the take-offer request in A | depends on the commit point, see below; no daemon call |

`tradeProtocolFailure` is the bisq2 enum `TradeProtocolFailure` (`trade.proto`), with 13 values as of the check: `UNKNOWN`, the one value marked unexpected, and `PRICE_DEVIATION`, `NO_MATCHING_OFFER_FOUND`, `MEDIATORS_NOT_MATCHING`, `OFFER_NOT_AVAILABLE`, `CHANNEL_DATA_MISMATCH`, `SELLER_REPUTATION_TOO_LOW`, `BURNINGMAN_SNAPSHOT_NOT_ACCEPTED`, `PROTOCOL_VERSION_MISMATCH`, `SETUP_ALREADY_PENDING`, `FEE_RATE_NOT_AGREED`, `DEPOSIT_TIMED_OUT`, `INSUFFICIENT_FUNDS`. A receiver reads an unset value, or one it does not know, as `UNKNOWN` (`TradeProtocolFailure.fromProto` with the fallback of `ProtobufUtils.enumFromProto`), so a value added later reaches an older receiver as `UNKNOWN` and does not fail the message; a new value is still a change of the peer protocol.

No `musigd` call produces or consumes it, and it carries no key, nonce or signature. It is the one peer message whose content is free text chosen by the peer: the receiver checks only the two lengths (`NetworkDataValidation.validateText`), logs both texts with line breaks and other control characters replaced, and does not parse them. Only the trade peer can deliver one, as the handler requires the trade id and the peer's network id. What an honest sender puts in: for a failed `musigd` call the reason and the outcome of the daemon's error, not its description, which can name local wallet or host state; for a failed protocol check its message; for any other failure `Local failure: ` and the class name. The stack trace holds class names and line numbers only (`ExceptionUtil.getSafeStackTraceAsString`).

The effect depends on the commit point, which a trader passes with the write-ahead marker it stores right before its first `SignDepositTx` (the maker on C, the taker on D):

- before it, the trade ends in `FAILED_AT_PEER`; no own deposit signature has left;
- from it on, the state does not change, because the peer may already hold a Deposit Tx it can publish. bisq2 records the first report as the peer's error data and logs later ones at debug level only; the open trade view does not show it as a peer problem yet.

This is bisq2's `docs/specifications/trade/mu-sig/peer-error-reports.md`, which implements ADR-0009 D3 R4 and INV-0009-29 and is Proposed as well.

## Warning path: chain only

No peer message belongs to the Warning path. A trader posts its Warning Tx by a call; everything after that is the chain and the daemon's chain driver, which acts on each sync from the trade's chain status. bisq2 follows it with `GetTradeStatus` and `SubscribeTradeChainStatus`. In bisq2 as of the check no production code calls `PublishWarningTx` or `BumpFee` yet.

| Trigger | Daemon action | Closure |
|---|---|---|
| The trader decides to post its Warning Tx | `PublishWarningTx` (`tradeId`): the trade moves to its own Warning state (`BuyersWarning` or `SellersWarning`), which ends every normal close, and the Warning Tx goes out with a CPFP child of its anchor if it pays less than the bump target. Response `PublishWarningTxResponse` with `warningTx` and `cpfpChildTx`. Refused (`TX_NOT_YET_VALID`) until the Deposit Tx is confirmed and the Warning lock (ADR-0002) has ended | none yet |
| The posted Warning Tx is stuck | `BumpFee` (`txKind` `TX_KIND_WARNING`, `targetFeeRate`): a new CPFP child; response `BumpFeeResponse` with `parentTx` and `cpfpChildTx`. `TX_KIND_REDIRECT` is `ILLEGAL_STATE`: the chain driver bumps a Redirect Tx itself | none |
| The peer's Warning Tx is confirmed and this trader holds the full key of its escrow (it got the peer's share in F or G) | sends the Penalty Tx, which takes the whole escrow, re-signed at a higher rate when it is stuck | `TradeClosed:Penalty` |
| The peer's Warning Tx is confirmed and this trader has no such key | after the Redirect lock (ADR-0001 D2) and the grace for pending messages (ADR-0002 D5), at the response deadline at the latest, sends its presigned Redirect Tx to the burningmen, with a CPFP child paid from the trade's Redirect reserve or from wallet coins. Arbitration follows in bisq2 (ADR-0006 D8) | `TradeClosed:BuyersRedirect` or `TradeClosed:SellersRedirect` |
| The trader's own Warning Tx is confirmed, its escrow unspent once the Claim lock (ADR-0002) has ended | sends the Claim Tx: the presigned key-path Claim Tx, or the script-path claim when that one pays too little | `TradeClosed:BuyersClaim` or `TradeClosed:SellersClaim` |
| F or G arrives while the trade is in a Warning state | bisq2 passes the share with `CloseTrade`; the daemon stores it before any state change (ADR-0004 D3) and refuses the cooperative close. With the share it holds the full key of the peer's Warning escrow, so its answer to a peer Warning Tx is the Penalty Tx | none |

Each trigger is derived again from the best chain at every sync. A Warning Tx counts from its first confirmation (`TRIGGER_DEPTH`), not from a mempool sighting, and one that a reorg takes out of the best chain is no longer a trigger at the next sync (ADR-0002 D5, ADR-0005 D4). A Penalty or Redirect Tx already sent on that trigger is not withdrawn: it stays in the outbox and is resubmitted at every block, and as it spends the Warning Tx it cannot confirm unless that Warning Tx confirms again. An entry leaves the outbox in these cases only (`rpc/src/chain_engine.rs` and its callers): once it or a competing spend of one of its inputs is final (`FINAL_DEPTH`); when the node calls it invalid, where a package keeps its parent queued alone; when the chain driver replaces it with a fee-bumped or re-signed version (the replaced entry goes, at once or once a node took the new one, and a new one the node did not take goes instead); at the deposit timeout, where the Deposit Tx goes once its reclaim is queued and a queued reclaim goes once the Deposit Tx is in a block; and for the Deposit Tx when the node refuses the broadcast in `PublishDepositTx` that queued it, as its peer signatures may be bad. A refusal for missing inputs does not drop an entry (ADR-0005 D4, D8). A stored entry that no longer decodes when the daemon starts stays in the trade store but is not loaded, so it is not sent (an error is logged). Both traders can post their Warning Tx, but both Warning Txs spend the same two deposit payouts, so at most one confirms. A trader whose own Warning Tx lost that race answers the peer's confirmed one as in the rows above: the chain driver records `ConflictingWarning` and moves the trade from its own Warning state to the peer's (ADR-0004 D6).

Preconditions, without which the Warning path is not armed:

- A chain engine: `--chain-watch` on a Bitcoin Core node, or compact block filters with a `--wallet-peer` on regtest. Without one, `PublishWarningTx` and `BumpFee` are refused, and nothing answers a peer Warning Tx or sends the Claim Tx. An engine for every open trade on the default compact filter backend is a mainnet gate in `rpc/src/server.rs`.
- A daemon that runs and is synced inside the Claim lock after a peer Warning Tx confirms; otherwise it cannot answer it in time. This is the offline victim residual of ADR-0001 D4, sized by the `response_margin` of ADR-0002 D2 and D5.
- For the seller after F: a daemon that runs at least once between t_F + g_wait and t_cut, long enough for the Swap Tx to confirm (the presence assumption of ADR-0002 D4).
- For `PublishWarningTx` further: no other tx has spent a deposit payout (`INPUTS_SPENT` otherwise), and the node gives a relay floor (`CHAIN_BACKEND_UNAVAILABLE` otherwise).

After F and before G the seller holds no Penalty and must not post its own Warning Tx, as the buyer then holds P'; its exit is the Swap Tx at `swap_due` (ADR-0002 D4, ADR-0001 D3 (e)). A buyer that got F and withholds G can post its Warning Tx once the Warning lock has ended; if it confirms before the Swap Tx, the seller lacks the buyer's share of Q' for a Penalty, and the peer Warning row above leaves only the Redirect, which pays the redirection receivers and leads to arbitration (ADR-0001 D3 rationale). So a release at or after t_cut (zone B or C of ADR-0002 D4) can lose the seller's funds, as the Swap Tx then races the buyer's Warning Tx, and ADR-0002 D4 has the client warn the user before such a release. Open point: bisq2 as of the check shows the due block only after the release (`MuSigState3bSellerWaitForBuyerToCloseTrade`); no such warning before the release was found in its seller confirmation screen (`MuSigState3aSellerConfirmPaymentReceipt`) or its texts, and before F the daemon reports no cutoff tip (`TradeStatus.swapDueTip` is 0 without the obligation).

Two more actions need no peer message: the seller's due Swap Tx (above) and the deposit timeout. A Deposit Tx that is in no block by `TradeStatus.depositDeadline` makes the daemon send a reclaim of the trader's own deposit inputs; `TradeStatus.depositTimeout` reads `RECLAIMING` and then `RECLAIMED` (ADR-0005 D7). A trader that moved the trade on by its own step (its own E or F, a custom payout, its Warning Tx) has no deadline from then on.

## Checks on peer data

Who checks each field a peer supplies, and how a failed check is refused. bisq2 checks the contract and, before it stores C or D, the Swap Tx hashes; the receiving daemon checks the rest.

| Peer data | Check | Refusal |
|---|---|---|
| `contract`, `contractSignatureData` (A, B) | bisq2 contract check | the trade fails in bisq2 |
| fee rate ranges (A) and agreed rates (B) | `InitTrade` and `GetNonceShares` against the own ranges | `INVALID_PEER_DATA` for a malformed range, `FEE_RATE_MISMATCH` |
| `pubKeyShares` (A, B) | key aggregation; the output scripts they yield must differ from each other | `INVALID_PEER_DATA` |
| the three addresses of `nonceShares` (B, C) | P2TR, see above | `INVALID_PEER_DATA` |
| `halfDepositPsbt` (B, C), `depositPsbt` (D) | parsed and checked as untrusted PSBTs | `PEER_PSBT_INVALID` |
| `partialSignatures` (C, D), E | each partial signature verified on the tx the receiving daemon built itself | `PEER_SIGNATURE_INVALID` |
| `swapTxInputSighash`, `swapTxOutputsHash` (C, D) | the buyer recomputes the sighash from SP and `sha_outputs` (ADR-0001 D3 (d)); bisq2 checks both first | `INVALID_PEER_DATA` |
| key share in F or G | must match the peer's public share, before it is stored | `INVALID_PEER_DATA` |
| peer's custom payout `psbt` | its two signatures verified, the signed tx verified in full | `PEER_PSBT_INVALID`, `PEER_SIGNATURE_INVALID` |
| `MuSigReportErrorMessage` | lengths only (`NetworkDataValidation.validateText`); the text is logged and never parsed | over-long text is refused at parsing; otherwise the effect depends on the commit point, see Error report |

No field carries the txids of the trade. That both sides built the same Deposit Tx and prepared txs rests on the partial signatures: a peer's signature verifies only on the tx that the receiving daemon built from its own data, and every prepared tx spends the Deposit Tx or a tx that spends it. `contractualTxIds` stays local; bisq2 takes the deposit txid from it, and a record of all the txids that a mediator can check is INV-0006-16 of ADR-0006.

## Status, fee and helper messages

These messages of `rpc.proto` are not carried by any peer message. They are listed so that every message of the proto appears here.

| Message | Fields | Use |
|---|---|---|
| `ReceiverAddressAndAmount` | `address`, `amount` (sats) | one receiver of `NonceSharesRequest.tradeFeeReceiver` and of `PartialSignaturesRequest.redirectionReceivers` |
| `FeeRateNegotiation` | `peersDepositTxFeeRateRange`, `peersPreparedTxFeeRateRange`, `maxFeeRate` | `PubKeySharesRequest.feeRateNegotiation`, see A and B |
| `FeeRateBounds` | `minSatPerKwu`, `maxSatPerKwu` | a fee rate range, as sent in A |
| `SetFeeRateEstimateRequest`, `SetFeeRateEstimateResponse` | `satPerKwu`, `observedAtUnixSecs`; empty response | the client's fee estimate, see the sequence above |
| `GetTradeStatusRequest` and `TradeStatus` | request `tradeId`; `tradeId`, `status`, `state`, `errorState`, `stateSeq`, `depositDeadline`, `depositTimeout`, `swapDueTip`, `customPayout` | the daemon's view of one trade |
| `CustomPayoutStatus` | `txId`, `buyersPayoutAmountIncludingFee`, `sellersPayoutAmountIncludingFee`, `feeRate`, `finalized`, `sendState` | `TradeStatus.customPayout` |
| `SubscribeTradeChainStatusRequest` and `TradeChainStatus` | request `tradeId`; `tipHeight`, `depositTxId`, `depositConfirmations`, `spends`, `alerts`, `revision` | the chain view of one trade, streamed |
| `TradeOutputSpend` | `watchedOutput`, `spendClass`, `txId`, `numConfirmations` | one entry of `TradeChainStatus.spends`: which tx spent a watched output of the trade |
| `SubscribeTxConfirmationStatusRequest` | `tradeId` | the deposit confirmation stream |
| `PublishWarningTxRequest`, `BumpFeeRequest` | `tradeId`; `tradeId`, `txKind`, `targetFeeRate` | the Warning path |

## Fields that never leave the daemon's client

| Field | Why it stays local |
|---|---|
| `PubKeySharesResponse.currentBlockHeight` | the daemon's own synced tip |
| `NonceSharesMessage.redirectionAmountMsat` | input of the client's own receiver computation |
| `PartialSignaturesMessage.contractualTxIds` | each side computes the txids itself |
| `CloseTradeResponse.penaltyTx`, `CloseTradeResponse.swapTx` | the trader's own txs |
| `CustomPayoutPsbt.txId` and the two amounts | shown to the user and checked against the mediation result; the `txId` also travels in `MuSigCustomPayoutPsbtMessage` |
