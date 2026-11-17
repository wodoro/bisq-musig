use std::fmt::{Display, Formatter};
use std::future::{self, Future};
use std::marker::{Send, Sync};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};

use bdk_wallet::bitcoin::{Amount, FeeRate, Network, Psbt, Txid, consensus};
use bdk_wallet::chain::ChainPosition;
use bdk_wallet::serde_json;
use drop_stream::DropStreamExt as _;
use futures_util::stream::{BoxStream, Stream, StreamExt as _, TryStream, TryStreamExt as _};
use protocol::state::ClosureType;
use serde::Serialize;
use tonic::{Request, Response, Result, Status};
use tracing::{Span, debug, error, instrument, trace, warn};
use wallet::protocol_wallet_api::ProtocolWalletApi;

use crate::bmp_wallet_service::status_from;
use crate::pb::convert::{CheckInSignedRange as _, SentNonceShares, TryProtoInto};
pub use crate::pb::musigrpc::musig_server::MusigServer;
use crate::pb::musigrpc::{
    CloseTradeRequest, CloseTradeResponse, CustomCloseTradeRequest, CustomCloseTradeResponse,
    CustomPayoutPsbt, CustomPayoutPsbtRequest, DepositPsbt, DepositTxSignatureRequest,
    NonceSharesMessage, NonceSharesRequest, PartialSignaturesMessage, PartialSignaturesRequest,
    PubKeySharesRequest, PubKeySharesResponse, PublishDepositTxRequest,
    SubscribeTxConfirmationStatusRequest, SwapTxSignatureRequest, SwapTxSignatureResponse,
    TxConfirmationStatus, musig_server,
};
pub use crate::pb::walletrpc::wallet_server::WalletServer;
use crate::pb::walletrpc::{
    ConfEvent, ConfRequest, ListUnspentRequest, ListUnspentResponse, NewAddressRequest,
    NewAddressResponse, WalletBalanceRequest, WalletBalanceResponse, wallet_server,
};
use crate::protocol::{ExchangedKeys, TradeModel, TradeModelMemoryStore, TradeModelStore as _};
use crate::trade_wallet::TradeWallet;
use crate::wallet::{TxConfidence, WalletService};

/// The `Musig` trade-protocol service. Its trades are funded from, signed by and paid out to
/// the trade wallet; without one (see [`Self::with_trade_wallet`]), or with one on a network
/// where [`trades_allowed_on`] is false, every trade fails with `FAILED_PRECONDITION`.
#[derive(Default)]
pub struct MusigImpl {
    trade_models: TradeModelMemoryStore,
    trade_wallet: Option<Arc<dyn TradeWallet>>,
}

impl MusigImpl {
    pub fn with_trade_wallet(trade_wallet: Arc<dyn TradeWallet>) -> Self {
        Self {
            trade_models: TradeModelMemoryStore::default(),
            trade_wallet: Some(trade_wallet),
        }
    }

    fn trade_wallet(&self) -> Result<&Arc<dyn TradeWallet>> {
        let trade_wallet = self.trade_wallet.as_ref().ok_or_else(|| {
            Status::failed_precondition(
                "no trade wallet configured; start musigd with --wallet-dir",
            )
        })?;
        let network = trade_wallet.network();
        if !trades_allowed_on(network) {
            return Err(Status::failed_precondition(format!(
                "MuSig trades are disabled on {network}: open trades do not survive a restart yet"
            )));
        }
        Ok(trade_wallet)
    }

    fn trade_model(&self, trade_id: &str) -> Result<Arc<Mutex<TradeModel>>> {
        self.trade_models
            .get_trade_model(trade_id)
            .ok_or_else(|| Status::not_found(format!("missing trade with id: {trade_id}")))
    }

    fn handle_musig_request<Req, Res, F>(
        &self,
        request: Request<Req>,
        handler: F,
    ) -> Result<Response<Res>>
    where
        Req: MusigRequest,
        Res: Serialize,
        F: FnOnce(Req, &mut TradeModel) -> Result<Res>,
    {
        handle_request(request, move |request| {
            let trade_model = self.trade_model(request.trade_id())?;
            let response = handler(request, &mut *lock_trade_model(&trade_model)?)?;

            Ok(response)
        })
    }

    /// As [`Self::handle_musig_request`], for handlers that use the trade wallet. The wallet is
    /// locked before the trade model and stays locked for the whole handler.
    async fn handle_musig_wallet_request<Req, Res, F>(
        &self,
        request: Request<Req>,
        handler: F,
    ) -> Result<Response<Res>>
    where
        Req: MusigRequest + Send,
        Res: Serialize,
        F: FnOnce(Req, &mut TradeModel, &mut dyn ProtocolWalletApi) -> Result<Res> + Send,
    {
        handle_request_async(request, |request| async move {
            let trade_wallet = self.trade_wallet()?;
            // Looked up first, so that a request for an unknown trade fails without waiting
            // for the wallet, which a sync may hold for long.
            let trade_model = self.trade_model(request.trade_id())?;
            let mut wallet = trade_wallet.lock().await.map_err(|e| status_from(&e))?;
            let response = handler(request, &mut *lock_trade_model(&trade_model)?, &mut *wallet)?;

            Ok(response)
        })
        .await
    }
}

/// Locks a trade model. One whose lock was poisoned by a panicking handler may be half updated,
/// so it is refused rather than used.
fn lock_trade_model(trade_model: &Mutex<TradeModel>) -> Result<MutexGuard<'_, TradeModel>> {
    trade_model
        .lock()
        .map_err(|_| Status::internal("trade state is unusable after an earlier failure"))
}

/// Whether trades may run on `network`. Only test networks: a restart after the deposit is
/// published strands the deposit, so real coins must not get in yet.
///
/// Do not allow [`Network::Bitcoin`] until:
/// - a trade's state survives a restart (RP-03);
/// - the reserved coins of an aborted, abandoned or lost trade can be released, by the daemon or
///   through an RPC (RP-04); no RPC unlocks a coin today;
/// - a replaced or dropped deposit is noticed, reported to the client, and its wallet record and
///   coin reservation released (RW-02);
/// - forced and custom closes broadcast what they sign, or are refused (RD-19), and the
///   client-supplied `swap_tx` of `CloseTrade` is no longer accepted in a release build (SR-21);
/// - the gRPC port is authenticated (SR-23);
/// - the daemon checks the deposit's confirmation before it releases a key share, or the protocol
///   ADR records that the client owns that check (BT-01);
/// - trade funding uses only confirmed coins and does not force in imported ones (RW-09), and trade
///   addresses are never handed out twice (RW-03, RW-04);
/// - the network of the Bitcoin Core node is checked against the wallet's;
/// - ADR-0001 open points 1 and 6 are signed off (Redirect Tx nSequence 1 and version 3), the
///   fee-bumping child of the Redirect Tx anchor is built as a TRUC child (version 3, at most 1000
///   vB), and the daemon checks at runtime that its node relays TRUC txs (Bitcoin Core 28+) and the
///   prepared tx fee floor (`MIN_FEE_RATE`);
/// - a peer's confirmed Warning Tx is answered by the chain watcher (WP-06) from every state, so
///   the known gaps of INV-0001-21 (b)(d) in `protocol::state` are closed (ADR-0004);
/// - bisq2 sends the Swap Tx outputs hash (`PartialSignaturesMessage` field 8, WP-10), without
///   which a buyer refuses every trade.
pub const fn trades_allowed_on(network: Network) -> bool {
    matches!(
        network,
        Network::Regtest | Network::Signet | Network::Testnet | Network::Testnet4
    )
}

#[tonic::async_trait]
impl musig_server::Musig for MusigImpl {
    #[instrument(skip_all)]
    async fn init_trade(
        &self,
        request: Request<PubKeySharesRequest>,
    ) -> Result<Response<PubKeySharesResponse>> {
        handle_request_async(request, |request| async move {
            let trade_wallet = self.trade_wallet()?;
            // Checked before waiting for the wallet, and so before taking a key from it. (The
            // store still rejects a concurrent init of the same trade below.)
            if request.trade_id.is_empty() {
                return Err(Status::invalid_argument("trade id must not be empty"));
            }
            if self
                .trade_models
                .get_trade_model(&request.trade_id)
                .is_some()
            {
                return Err(Status::already_exists(format!(
                    "trade already exists: {}",
                    request.trade_id
                )));
            }
            // TODO(RP-04): A concurrent init of the same id still takes a key before the store
            //  refuses it, and nothing caps the number of trades or the id length.
            let mut wallet = trade_wallet.lock().await.map_err(|e| status_from(&e))?;
            let current_block_height = trade_wallet.tip_height().ok_or_else(|| {
                Status::unavailable(
                    "the trade wallet has not synced with the chain yet (musigd syncs it only \
                     with a --wallet-peer)",
                )
            })?;
            let mut trade_model = TradeModel::new(
                request.trade_id,
                request.my_role.try_proto_into()?,
                trade_wallet.network(),
            );
            trade_model.init_my_key_shares(&mut *wallet)?;
            let my_key_shares = trade_model.my_key_shares()?;
            let response = PubKeySharesResponse {
                buyer_output_pub_key_share: my_key_shares.buyer_payout.serialize().into(),
                seller_output_pub_key_share: my_key_shares.seller_payout.serialize().into(),
                multisig_script_key: my_key_shares.multisig_script.serialize().into(),
                current_block_height,
            };
            if !self.trade_models.add_trade_model(trade_model) {
                return Err(Status::already_exists("trade already exists"));
            }

            Ok(response)
        })
        .await
    }

    #[instrument(skip_all)]
    async fn get_nonce_shares(
        &self,
        request: Request<NonceSharesRequest>,
    ) -> Result<Response<NonceSharesMessage>> {
        self.handle_musig_wallet_request(request, move |request, trade_model, wallet| {
            trade_model.set_peer_key_shares(&ExchangedKeys {
                buyer_payout: request.buyer_output_peers_pub_key_share.try_proto_into()?,
                seller_payout: request.seller_output_peers_pub_key_share.try_proto_into()?,
                multisig_script: request.peers_multisig_script_key.try_proto_into()?,
            })?;
            trade_model.aggregate_key_shares()?;
            trade_model.set_trade_amount(
                Amount::from_sat(request.trade_amount.check_in_signed_range()?))?;
            trade_model.set_buyers_security_deposit(
                Amount::from_sat(request.buyers_security_deposit.check_in_signed_range()?))?;
            trade_model.set_sellers_security_deposit(
                Amount::from_sat(request.sellers_security_deposit.check_in_signed_range()?))?;
            trade_model.set_deposit_tx_fee_rate(
                FeeRate::from_sat_per_kwu(request.deposit_tx_fee_rate.check_in_signed_range()?))?;
            trade_model.set_prepared_tx_fee_rate(
                FeeRate::from_sat_per_kwu(request.prepared_tx_fee_rate.check_in_signed_range()?))?;
            trade_model.set_trade_fee_receiver(request.trade_fee_receiver.try_proto_into()?)?;
            trade_model.init_my_addresses(wallet)?;
            trade_model.init_my_half_deposit_psbt(wallet)?;
            trade_model.init_my_nonce_shares()?;

            let redirection_amount_msat = trade_model.redirection_amount_msat()?
                .check_in_signed_range()?;
            Ok(SentNonceShares {
                addresses: trade_model.my_addresses()?,
                half_deposit_psbt: trade_model.my_half_deposit_psbt()?,
                redirection_amount_msat,
                nonces: trade_model.my_nonce_shares()?,
            }
            .into())
        })
        .await
    }

    #[instrument(skip_all)]
    async fn get_partial_signatures(
        &self,
        request: Request<PartialSignaturesRequest>,
    ) -> Result<Response<PartialSignaturesMessage>> {
        self.handle_musig_request(request, move |request, trade_model| {
            if request.buyer_ready_to_release {
                trade_model.set_buyer_ready_to_release()?;
            } else {
                let peer_nonce_shares = request.peers_nonce_shares
                    .ok_or_else(|| Status::not_found("missing request.peers_nonce_shares"))?;
                trade_model.set_peer_half_deposit_psbt((&peer_nonce_shares.half_deposit_psbt[..]).try_proto_into()?)?;
                trade_model.compute_unsigned_deposit_tx()?;
                trade_model.set_redirection_receivers(request.redirection_receivers.into_iter().map(TryProtoInto::try_proto_into))?;
                trade_model.check_redirect_tx_params()?;
                let (addresses, nonce_shares) = peer_nonce_shares.try_proto_into()?;
                trade_model.set_peer_addresses(addresses)?;
                trade_model.compute_unsigned_prepared_txs()?;
                trade_model.set_peer_nonce_shares(nonce_shares)?;
                trade_model.aggregate_nonce_shares()?;
                trade_model.sign_partial()?;
            }
            let my_partial_signatures = trade_model.my_partial_signatures_on_peer_txs()?;

            Ok(my_partial_signatures.into())
        })
    }

    #[instrument(skip_all)]
    async fn sign_deposit_tx(
        &self,
        request: Request<DepositTxSignatureRequest>,
    ) -> Result<Response<DepositPsbt>> {
        self.handle_musig_wallet_request(request, move |request, trade_model, wallet| {
            let peers_partial_signatures = request.peers_partial_signatures
                .ok_or_else(|| Status::not_found("missing request.peers_partial_signatures"))?;
            if trade_model.am_buyer() {
                let sighash = peers_partial_signatures.swap_tx_input_sighash.as_ref()
                    .ok_or_else(|| Status::not_found("missing request.peers_partial_signatures.swap_tx_input_sighash"))?;
                let outputs_hash = peers_partial_signatures.swap_tx_outputs_hash.as_deref()
                    .map(TryProtoInto::try_proto_into).transpose()?;
                trade_model.sign_swap_tx_input_partial((&sighash[..]).try_proto_into()?, outputs_hash)?;
            }
            trade_model.set_peer_partial_signatures_on_my_txs(&peers_partial_signatures.try_proto_into()?)?;
            trade_model.aggregate_partial_signatures()?;
            trade_model.compute_my_signed_prepared_txs()?;
            trade_model.sign_deposit_psbt(wallet)?;
            let deposit_psbt = trade_model.deposit_psbt()?;

            Ok(DepositPsbt { deposit_psbt: deposit_psbt.serialize() })
        }).await
    }

    type PublishDepositTxStream = TracedResultStream<TxConfirmationStatus>;

    #[instrument(skip_all)]
    async fn publish_deposit_tx(
        &self,
        request: Request<PublishDepositTxRequest>,
    ) -> Result<Response<Self::PublishDepositTxStream>> {
        handle_request_async(request, |request| async move {
            let trade_wallet = self.trade_wallet()?;
            let trade_model = self.trade_model(&request.trade_id)?;
            let peers_deposit_psbt: Psbt = request
                .peers_deposit_psbt
                .ok_or_else(|| Status::not_found("missing request.peers_deposit_psbt"))?
                .deposit_psbt
                .try_proto_into()?;
            let deposit_tx = lock_trade_model(&trade_model)?
                .signed_deposit_tx_with(peers_deposit_psbt.clone())?;
            // Broadcast before returning, as the client need not consume the stream.
            let txid = trade_wallet
                .publish(&deposit_tx)
                .await
                .map_err(|e| status_from(&e))?;
            // Only signatures the network accepted are kept.
            lock_trade_model(&trade_model)?.combine_deposit_psbts(peers_deposit_psbt)?;

            Ok(
                tx_confirmation_status_stream(Arc::clone(trade_wallet), request.trade_id, txid)
                    .box_traced(),
            )
        })
        .await
    }

    type SubscribeTxConfirmationStatusStream = TracedResultStream<TxConfirmationStatus>;

    #[instrument(skip_all)]
    async fn subscribe_tx_confirmation_status(
        &self,
        request: Request<SubscribeTxConfirmationStatusRequest>,
    ) -> Result<Response<Self::SubscribeTxConfirmationStatusStream>> {
        handle_request(request, move |request| {
            // Checked before the trade, as no trade can exist without the wallet.
            let trade_wallet = self.trade_wallet()?;
            // Keyed on the txid: the maker never needs the fully signed tx, and its wallet picks
            // the tx up from the chain.
            let txid = lock_trade_model(&*self.trade_model(&request.trade_id)?)?.deposit_txid()?;

            Ok(
                tx_confirmation_status_stream(Arc::clone(trade_wallet), request.trade_id, txid)
                    .box_traced(),
            )
        })
    }

    #[instrument(skip_all)]
    async fn sign_swap_tx(
        &self,
        request: Request<SwapTxSignatureRequest>,
    ) -> Result<Response<SwapTxSignatureResponse>> {
        self.handle_musig_request(request, move |request, trade_model| {
            if trade_model.am_buyer() {
                return Err(Status::failed_precondition("operation only available for seller"));
            }
            if request.seller_ready_to_release {
                trade_model.compute_signed_swap_tx()?;
                trade_model.set_seller_ready_to_release()?;
                let prv_key_share = trade_model.my_private_key_share_for_peer_output()?;

                Ok(SwapTxSignatureResponse { peer_output_prv_key_share: Some(prv_key_share.serialize().into()) })
            } else {
                trade_model.set_swap_tx_input_peers_partial_signature(
                    request.swap_tx_input_peers_partial_signature.try_proto_into()?)?;
                trade_model.aggregate_swap_tx_partial_signatures()?;
                trade_model.set_buyer_ready_to_release()?;

                Ok(SwapTxSignatureResponse::default())
            }
        })
    }

    #[instrument(skip_all)]
    async fn close_trade(
        &self,
        request: Request<CloseTradeRequest>,
    ) -> Result<Response<CloseTradeResponse>> {
        self.handle_musig_wallet_request(request, move |request, trade_model, wallet| {
            let penalty_tx_fee_rate = request.penalty_tx_fee_rate.map(u64::check_in_signed_range).transpose()?;
            trade_model.set_penalty_tx_fee_rate(penalty_tx_fee_rate.map(FeeRate::from_sat_per_kwu))?;
            trade_model.compute_unsigned_penalty_tx()?;
            if let Some(peer_prv_key_share) = request.my_output_peers_prv_key_share.try_proto_into()? {
                // Trader receives the private key share from a cooperative peer, closing our trade.
                trade_model.set_peer_private_key_share_for_my_output(peer_prv_key_share)?;
                trade_model.aggregate_private_keys_for_my_output()?;
                trade_model.compute_signed_penalty_tx()?;
                trade_model.close_trade(ClosureType::Cooperative, wallet)?;
            } else if let Some(swap_tx) = request.swap_tx.try_proto_into()? {
                // Buyer supplies a signed swap tx to the Rust server, to close our trade. (Mainly for
                // testing -- normally the tx would be picked up from the bitcoin network by the server.)
                trade_model.recover_seller_private_key_share_for_buyer_output(&swap_tx)?;
                trade_model.aggregate_private_keys_for_my_output()?;
                trade_model.compute_signed_penalty_tx()?;
                trade_model.close_trade(ClosureType::Forced, wallet)?;
            } else {
                // Peer unresponsive -- force-close our trade by publishing the swap tx. For seller only.
                trade_model.close_trade(ClosureType::Forced, wallet)?;
                trade_model.signed_swap_tx()?;

                // TODO: Implement broadcast (RD-19). Until then only the response carries the tx.
                warn!("Forced close: the swap tx was NOT broadcast.");
            }
            let my_prv_key_share = trade_model.my_private_key_share_for_peer_output().ok();
            // We could use `oneof` in the proto for these fields, instead of a (wire-compatible)
            // pair of optionals, but that makes the Prost bindings awkward to use:
            let swap_tx = trade_model.signed_swap_tx().ok();
            let penalty_tx = trade_model.signed_penalty_tx().ok().filter(|_| swap_tx.is_none());

            Ok(CloseTradeResponse {
                peer_output_prv_key_share: my_prv_key_share.map(|s| s.serialize().into()),
                swap_tx: swap_tx.map(consensus::serialize),
                penalty_tx: penalty_tx.map(consensus::serialize),
            })
        }).await
    }

    #[instrument(skip_all)]
    async fn sign_custom_payout_tx(
        &self,
        request: Request<CustomPayoutPsbtRequest>,
    ) -> Result<Response<CustomPayoutPsbt>> {
        self.handle_musig_wallet_request(request, move |request, trade_model, wallet| {
            trade_model.set_sellers_custom_payout_amount_excluding_fee(
                Amount::from_sat(request.sellers_payout_amount_excluding_fee.check_in_signed_range()?))?;
            trade_model.set_custom_payout_tx_fee_rate(
                FeeRate::from_sat_per_kwu(request.fee_rate.check_in_signed_range()?))?;
            trade_model.compute_custom_payout_tx()?;
            trade_model.sign_custom_payout_psbt(wallet)?;
            let psbt = trade_model.custom_payout_psbt()?;

            Ok(CustomPayoutPsbt {
                psbt: psbt.serialize(),
                tx_id: psbt.unsigned_tx.compute_txid().to_string(),
                buyers_payout_amount_including_fee: psbt.unsigned_tx.output[0].value.to_sat(),
                sellers_payout_amount_including_fee: psbt.unsigned_tx.output[1].value.to_sat(),
            })
        }).await
    }

    #[instrument(skip_all)]
    async fn custom_close_trade(
        &self,
        request: Request<CustomCloseTradeRequest>,
    ) -> Result<Response<CustomCloseTradeResponse>> {
        self.handle_musig_wallet_request(request, move |request, trade_model, wallet| {
            let peers_psbt = request.peers_custom_payout_psbt.try_proto_into()?;
            trade_model.combine_custom_payout_psbts(peers_psbt)?;
            // Sign custom payout PSBT again to finalize it:
            trade_model.sign_custom_payout_psbt(wallet)?;
            trade_model.close_trade(ClosureType::Custom, wallet)?;
            let custom_payout_tx = trade_model.signed_custom_payout_tx()?;

            // TODO: Implement broadcast (RD-19). Until then only the response carries the tx.
            warn!("Custom close: the custom payout tx was NOT broadcast.");

            Ok(CustomCloseTradeResponse { custom_payout_tx: consensus::serialize(&custom_payout_tx) })
        }).await
    }
}

/// The trade wallet's view of `txid`, as a stream of statuses that ends only when the client
/// drops it. Nothing is sent while the wallet doesn't know the tx.
///
/// TODO(RW-02): A reorg can take `num_confirmations` back to 0, and a tx the wallet drops (say,
///  evicted or replaced) just stops producing events. Clients must not read silence as pending.
fn tx_confirmation_status_stream(
    trade_wallet: Arc<dyn TradeWallet>,
    trade_id: String,
    txid: Txid,
) -> impl Stream<Item = Result<TxConfirmationStatus>> {
    trade_wallet
        .tx_confidence_stream(txid)
        .filter_map(move |confidence| {
            future::ready(
                confidence
                    .and_then(|confidence| {
                        tx_confirmation_status(&confidence, trade_wallet.tip_height())
                    })
                    .map(Ok),
            )
        })
        .on_drop(move || debug!(trade_id, %txid, "Tx confirmation status stream has been dropped."))
}

/// The status of a tx at the current block height: that of its confirming block plus any later
/// blocks if confirmed, else the wallet's tip (`None` while unknown).
fn tx_confirmation_status(
    confidence: &TxConfidence,
    tip_height: Option<u32>,
) -> Option<TxConfirmationStatus> {
    let current_block_height = match confidence.wallet_tx.chain_position {
        ChainPosition::Confirmed { anchor, .. } => anchor
            .block_id
            .height
            .checked_add(confidence.num_confirmations.checked_sub(1)?)?,
        ChainPosition::Unconfirmed { .. } => tip_height?,
    };
    Some(TxConfirmationStatus {
        tx: consensus::serialize(&*confidence.wallet_tx.tx),
        current_block_height,
        num_confirmations: confidence.num_confirmations,
    })
}

pub struct WalletImpl {
    pub wallet_service: Arc<dyn WalletService + Send + Sync>,
}

#[tonic::async_trait]
impl wallet_server::Wallet for WalletImpl {
    #[instrument(skip_all)]
    async fn wallet_balance(&self, request: Request<WalletBalanceRequest>) -> Result<Response<WalletBalanceResponse>> {
        handle_request(request, |_request| Ok(self.wallet_service.balance().into()))
    }

    #[instrument(skip_all)]
    async fn new_address(&self, request: Request<NewAddressRequest>) -> Result<Response<NewAddressResponse>> {
        handle_request(request, |_request| {
            let address = self.wallet_service.reveal_next_address();

            Ok(NewAddressResponse {
                address: address.address.to_string(),
                derivation_path: format!("m/86'/1'/0'/0/{}", address.index),
            })
        })
    }

    #[instrument(skip_all)]
    async fn list_unspent(&self, request: Request<ListUnspentRequest>) -> Result<Response<ListUnspentResponse>> {
        handle_request(request, |_request| {
            let utxos: Vec<_> = self.wallet_service.list_unspent().into_iter()
                .map(Into::into)
                .collect();

            Ok(ListUnspentResponse { utxos })
        })
    }

    type RegisterConfidenceNtfnStream = TracedResultStream<ConfEvent>;

    #[instrument(skip_all)]
    async fn register_confidence_ntfn(
        &self,
        request: Request<ConfRequest>,
    ) -> Result<Response<Self::RegisterConfidenceNtfnStream>> {
        handle_request(request, move |request| {
            let txid = request.tx_id.try_proto_into()?;
            let conf_events = self.wallet_service.get_tx_confidence_stream(txid)
                .map(|o| Ok(o.map_or_default(Into::into)))
                .box_traced();

            Ok(conf_events)
        })
    }
}

struct LazyJson<T>(T);

impl<T: Serialize> Display for LazyJson<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let s = if f.alternate() {
            serde_json::to_string_pretty(&self.0)
        } else {
            serde_json::to_string(&self.0)
        };
        write!(f, "{}", s.as_deref().unwrap_or("<<SERIALIZATION ERROR>>"))
    }
}

#[derive(Serialize)]
pub struct TracedResultStream<T> {
    #[serde(skip)]
    inner: BoxStream<'static, Result<T>>,
    #[serde(skip)]
    span: Span,
}

impl<T> Stream for TracedResultStream<T> {
    type Item = Result<T>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        let _enter = this.span.enter();
        Pin::new(&mut this.inner).poll_next(cx)
    }
}

pub trait TracedResultStreamExt<T: Serialize>: TryStream<Ok = T, Error = Status> + Sized + Send + 'static {
    fn box_traced(self) -> TracedResultStream<T> {
        TracedResultStream {
            inner: Box::pin(self.inspect_ok(move |event| {
                let message = LazyJson(event);
                trace!(%message, "Streaming event.");
            })),
            span: Span::current(),
        }
    }
}

impl<S> TracedResultStreamExt<S::Ok> for S
    where S: TryStream<Error = Status> + Sized + Send + 'static,
          S::Ok: Serialize {}

trait MusigRequest: Serialize {
    fn trade_id(&self) -> &str;
}

macro_rules! impl_musig_req {
    ($request_type:ty) => {
        impl MusigRequest for $request_type {
            fn trade_id(&self) -> &str { &self.trade_id }
        }
    };
}

impl_musig_req!(PartialSignaturesRequest);
impl_musig_req!(NonceSharesRequest);
impl_musig_req!(DepositTxSignatureRequest);
impl_musig_req!(PublishDepositTxRequest);
impl_musig_req!(SubscribeTxConfirmationStatusRequest);
impl_musig_req!(SwapTxSignatureRequest);
impl_musig_req!(CloseTradeRequest);
impl_musig_req!(CustomPayoutPsbtRequest);
impl_musig_req!(CustomCloseTradeRequest);

fn handle_request<Req, Res, F>(request: Request<Req>, handler: F) -> Result<Response<Res>>
    where Req: Serialize,
          Res: Serialize,
          F: FnOnce(Req) -> Result<Res> {
    let message = LazyJson(request.get_ref());
    debug!(%message, "Got a request.");

    let response = handler(request.into_inner())
        .inspect_err(|e| error!("Error response: {e}"))?;

    let message = LazyJson(&response);
    trace!(%message, "Sending response.");
    Ok(Response::new(response))
}

/// As [`handle_request`], but for handlers that need to await — e.g. anything taking an async
/// lock on the wallet.
pub(crate) async fn handle_request_async<Req, Res, F, Fut>(
    request: Request<Req>,
    handler: F,
) -> Result<Response<Res>>
where
    Req: Serialize,
    Res: Serialize,
    F: FnOnce(Req) -> Fut,
    Fut: Future<Output = Result<Res>>,
{
    let message = LazyJson(request.get_ref());
    debug!(%message, "Got a request.");

    let response = handler(request.into_inner())
        .await
        .inspect_err(|e| error!("Error response: {e}"))?;

    let message = LazyJson(&response);
    trace!(%message, "Sending response.");
    Ok(Response::new(response))
}

#[cfg(test)]
mod tests {
    use bdk_wallet::bitcoin::absolute::LockTime;
    use bdk_wallet::bitcoin::hashes::Hash as _;
    use bdk_wallet::bitcoin::transaction::Version;
    use bdk_wallet::bitcoin::{BlockHash, Transaction};
    use bdk_wallet::chain::{BlockId, ConfirmationBlockTime};

    use super::*;
    use crate::protocol::Role;
    use crate::wallet::WalletTx;

    fn confidence(
        chain_position: ChainPosition<ConfirmationBlockTime>,
        num_confirmations: u32,
    ) -> TxConfidence {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![],
        };
        TxConfidence {
            wallet_tx: WalletTx {
                txid: tx.compute_txid(),
                tx: Arc::new(tx),
                chain_position,
            },
            num_confirmations,
        }
    }

    fn confirmed_at(height: u32) -> ChainPosition<ConfirmationBlockTime> {
        ChainPosition::Confirmed {
            anchor: ConfirmationBlockTime {
                block_id: BlockId {
                    height,
                    hash: BlockHash::all_zeros(),
                },
                confirmation_time: 0,
            },
            transitively: None,
        }
    }

    #[test]
    fn a_trade_model_poisoned_by_a_panicking_handler_is_refused() {
        let trade_model = Mutex::new(TradeModel::new(
            "poisoned".to_owned(),
            Role::SellerAsMaker,
            Network::Regtest,
        ));
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = trade_model.lock().unwrap();
            panic!("a handler failed halfway through an update");
        }));
        assert!(panicked.is_err() && trade_model.is_poisoned());

        let Err(status) = lock_trade_model(&trade_model) else {
            panic!("a poisoned trade model must not be handed out");
        };
        assert_eq!(status.code(), tonic::Code::Internal);
    }

    #[test]
    fn confirmation_status_reports_the_height_the_confirmations_were_counted_at() {
        let unconfirmed = ChainPosition::Unconfirmed {
            first_seen: Some(1),
            last_seen: Some(1),
        };
        let height = |position, confirmations, tip| {
            tx_confirmation_status(&confidence(position, confirmations), tip)
                .map(|s| (s.current_block_height, s.num_confirmations))
        };

        // Unconfirmed: the wallet's tip, and nothing while the tip is unknown.
        assert_eq!(height(unconfirmed, 0, Some(120)), Some((120, 0)));
        assert_eq!(height(unconfirmed, 0, None), None);
        // Confirmed: the confirming block plus the blocks on top of it, whatever the tip says.
        assert_eq!(height(confirmed_at(100), 1, Some(150)), Some((100, 1)));
        assert_eq!(height(confirmed_at(100), 3, None), Some((102, 3)));
        // A confirmed tx without confirmations is inconsistent, so it is not reported.
        assert_eq!(height(confirmed_at(100), 0, Some(100)), None);
    }
}
