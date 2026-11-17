use std::fmt::{Display, Formatter};
use std::future::{self, Future};
use std::marker::{Send, Sync};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::Duration;

use bdk_wallet::bitcoin::hashes::Hash as _;
use bdk_wallet::bitcoin::{Amount, FeeRate, Network, Psbt, Transaction, Txid, consensus};
use bdk_wallet::chain::ChainPosition;
use bdk_wallet::serde_json;
use chain::observe::Submission;
use drop_stream::DropStreamExt as _;
use futures_util::stream::{self, BoxStream, Stream, StreamExt as _, TryStream, TryStreamExt as _};
use protocol::chain_watch::{Party, SpendClass, WatchedOutput};
use protocol::state::ClosureType;
use serde::Serialize;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tonic::{Request, Response, Result, Status};
use tracing::{Span, debug, error, instrument, trace};
use wallet::protocol_wallet_api::ProtocolWalletApi;

use crate::bmp_wallet_service::{BroadcastRejected, status_from};
use crate::chain_driver::ChainDriver;
use crate::chain_engine::{ChainEngine, OutboxEntry, TradeChainStatus};
use crate::pb::convert::{CheckInSignedRange as _, SentNonceShares, TryProtoInto};
pub use crate::pb::musigrpc::musig_server::MusigServer;
use crate::pb::musigrpc::{
    CloseTradeRequest, CloseTradeResponse, CustomCloseTradeRequest, CustomCloseTradeResponse,
    CustomPayoutPsbt, CustomPayoutPsbtRequest, DepositPsbt, DepositTxSignatureRequest,
    NonceSharesMessage, NonceSharesRequest, PartialSignaturesMessage, PartialSignaturesRequest,
    PubKeySharesRequest, PubKeySharesResponse, PublishDepositTxRequest,
    SubscribeTradeChainStatusRequest, SubscribeTxConfirmationStatusRequest, SwapTxSignatureRequest,
    SwapTxSignatureResponse, TradeChainStatus as TradeChainStatusProto, TradeOutputSpend,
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
    trade_models: Arc<TradeModelMemoryStore>,
    trade_wallet: Option<Arc<dyn TradeWallet>>,
    chain_engine: Option<Arc<ChainEngine>>,
}

impl MusigImpl {
    pub fn with_trade_wallet(trade_wallet: Arc<dyn TradeWallet>) -> Self {
        Self {
            trade_models: Arc::default(),
            trade_wallet: Some(trade_wallet),
            chain_engine: None,
        }
    }

    /// Adds the daemon's chain engine (ADR-0005): trades are tracked from `SignDepositTx`, the
    /// txs the daemon broadcasts go through its outbox first, and a task syncs the engine every
    /// `interval` and acts on what it sees. Must be called inside a multi-threaded Tokio runtime,
    /// as the task's key import blocks, like the trade wallet's publish. The task runs
    /// until the runtime ends, so its handle ends only if it panicked: a daemon should stop then,
    /// rather than serve trades that nothing watches.
    pub fn with_chain_engine(
        mut self,
        engine: Arc<ChainEngine>,
        interval: Duration,
    ) -> (Self, JoinHandle<()>) {
        let driver = ChainDriver {
            engine: Arc::clone(&engine),
            trade_models: Arc::clone(&self.trade_models),
            trade_wallet: self.trade_wallet.clone(),
        };
        let task = tokio::spawn(driver.run(interval));
        self.chain_engine = Some(engine);
        (self, task)
    }

    /// Has the engine, if any, watch a trade that `SignDepositTx` did not track, from the
    /// engine's base height: the deposit may be in a block already, and no tx of a trade of this
    /// run is below the base. Idempotent. `FAILED_PRECONDITION` before the trade has its txs.
    fn track_trade(&self, trade_id: &str) -> Result<()> {
        let Some(engine) = &self.chain_engine else {
            return Ok(());
        };
        let trade_model = self.trade_model(trade_id)?;
        if engine.is_tracking(trade_id) {
            return Ok(());
        }
        let tracked = lock_trade_model(&trade_model)?
            .tracked_trade(engine.base_height())
            .map_err(|e| {
                Status::failed_precondition(format!("the trade has no deposit to watch yet: {e}"))
            })?;
        engine.track(trade_id, tracked);
        Ok(())
    }

    /// The tip to track a trade from at `SignDepositTx`: `None` without an engine or if the trade
    /// is tracked already, `UNAVAILABLE` if the chain backend gives no tip.
    async fn tracking_tip(&self, trade_id: &str) -> Result<Option<u32>> {
        let Some(engine) = &self.chain_engine else {
            return Ok(None);
        };
        if engine.is_tracking(trade_id) {
            return Ok(None);
        }
        let tip = engine
            .tip_height()
            .await
            .map_err(|e| Status::unavailable(format!("chain backend unavailable: {e}")))?;
        Ok(Some(tip))
    }

    fn track_trade_from(&self, trade_id: &str, tip: u32) -> Result<()> {
        let Some(engine) = &self.chain_engine else {
            return Ok(());
        };
        let tracked = lock_trade_model(&*self.trade_model(trade_id)?)?
            .tracked_trade(engine.watch_start(tip))?;
        engine.track(trade_id, tracked);
        Ok(())
    }

    /// Broadcasts a signed trade tx: into the engine's outbox first if there is an engine
    /// (write-ahead, ADR-0005 D8), then through the trade wallet, which records it. The error
    /// goes to the client, which may retry. A tx the node refused
    /// ([`BroadcastRejected`]) leaves the outbox again only if `forget_if_refused`: the deposit,
    /// whose peer signatures may be bad. Any other error leaves it queued, as the tx may be on the
    /// network. A closing tx always stays queued, as the trade is already closed and the engine
    /// must keep submitting it.
    async fn broadcast_trade_tx(
        &self,
        trade_id: &str,
        tx: &Transaction,
        forget_if_refused: bool,
    ) -> Result<Txid> {
        let trade_wallet = self.trade_wallet()?;
        let entry = OutboxEntry {
            trade_id: trade_id.to_owned(),
            submission: Submission::Single(tx.clone()),
            parent_fee_rate: None,
        };
        // A tx already queued stays as it is until the network takes a version of it: a retry
        // with other witnesses has the same txid, and must neither replace nor, if refused,
        // remove the entry of the one that may have gone out.
        let engine = match &self.chain_engine {
            Some(engine) if !engine.is_queued(entry.txid()) => Some(engine),
            _ => None,
        };
        if let Some(engine) = engine {
            engine
                .enqueue(&entry)
                .map_err(|e| Status::internal(format!("outbox: {e}")))?;
        }
        let published = trade_wallet.publish(tx).await;
        let refused =
            matches!(&published, Err(e) if e.downcast_ref::<BroadcastRejected>().is_some());
        if let (true, Some(engine), true) = (refused, engine, forget_if_refused) {
            engine.forget(entry.txid());
        }
        if let (Ok(txid), Some(engine)) = (&published, &self.chain_engine) {
            // The version to resubmit is the one the node took, not a first one whose
            // broadcast had an unknown outcome and whose witnesses may be bad.
            if let Err(e) = engine.requeue(&entry) {
                error!(trade_id, %txid, error = %e, "The accepted tx could not be requeued.");
            }
        }
        published.map_err(|e| status_from(&e))
    }

    /// Puts a closing tx into the engine's outbox, if there is an engine and it is not queued
    /// yet. Called in the step that closes the trade, under its lock: a request cancelled after
    /// that step must not leave a closed trade whose tx nothing resubmits (ADR-0005 D8).
    fn queue_closing_tx(
        engine: Option<&ChainEngine>,
        trade_id: &str,
        tx: &Transaction,
    ) -> Result<()> {
        let Some(engine) = engine else {
            return Ok(());
        };
        let entry = OutboxEntry {
            trade_id: trade_id.to_owned(),
            submission: Submission::Single(tx.clone()),
            parent_fee_rate: None,
        };
        if engine.is_queued(entry.txid()) {
            return Ok(());
        }
        engine
            .enqueue(&entry)
            .map_err(|e| Status::internal(format!("outbox: {e}")))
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
/// - the client-supplied `swap_tx` of `CloseTrade` is no longer accepted in a release build
///   (SR-21);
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
/// - a chain engine watches every open trade on the default compact-filter backend (ADR-0005 D3
///   (a)), not only behind `--chain-watch` on a Bitcoin Core node, and its outbox survives a
///   restart (D8, WP-03);
/// - the Warning Tx can be fee-bumped by a CPFP child from a reserved coin (RW-31, ADR-0003);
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
        let trade_id = request.get_ref().trade_id.clone();
        // The tip is read before the trade changes, so a chain backend without one fails the
        // call with nothing done. The trade is tracked from it once signed, on both sides, before
        // the client can publish the deposit (the side that does not publish never calls
        // PublishDepositTx, and a later tip would miss the deposit's block).
        let tracking_tip = self.tracking_tip(&trade_id).await?;
        let response = self.handle_musig_wallet_request(request, move |request, trade_model, wallet| {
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
        }).await?;
        if let Some(tip) = tracking_tip {
            // The trade is signed, so the response must reach the client. A failure here is a
            // bug; PublishDepositTx and SubscribeTradeChainStatus track the trade from the
            // engine's base height instead.
            if let Err(e) = self.track_trade_from(&trade_id, tip) {
                error!(trade_id, error = %e, "The signed trade could not be tracked.");
            }
        }
        Ok(response)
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
            self.track_trade(&request.trade_id)?;
            let txid = self
                .broadcast_trade_tx(&request.trade_id, &deposit_tx, true)
                .await?;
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

    type SubscribeTradeChainStatusStream = TracedResultStream<TradeChainStatusProto>;

    #[instrument(skip_all)]
    async fn subscribe_trade_chain_status(
        &self,
        request: Request<SubscribeTradeChainStatusRequest>,
    ) -> Result<Response<Self::SubscribeTradeChainStatusStream>> {
        handle_request_async(request, |request| async move {
            let engine = self.chain_engine.as_ref().ok_or_else(|| {
                Status::failed_precondition(
                    "no chain engine configured; start musigd with --chain-watch",
                )
            })?;
            self.track_trade(&request.trade_id)?;
            let statuses = engine.subscribe(&request.trade_id);
            let trade_id = request.trade_id;

            Ok(chain_status_stream(statuses)
                .on_drop(move || debug!(trade_id, "Trade chain status stream has been dropped."))
                .box_traced())
        })
        .await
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
        let trade_id = request.get_ref().trade_id.clone();
        let engine = self.chain_engine.clone();
        let response = self.handle_musig_wallet_request(request, move |request, trade_model, wallet| {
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
                Self::queue_closing_tx(engine.as_deref(), &request.trade_id, trade_model.signed_swap_tx()?)?;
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
        }).await?;
        if response.get_ref().swap_tx.is_some() {
            // The seller's forced close: the Swap Tx, queued as the trade closed, goes out now,
            // after the wallet lock is released, as publishing takes it. A retry of the close
            // broadcasts it again.
            let swap_tx = lock_trade_model(&*self.trade_model(&trade_id)?)?
                .signed_swap_tx()?
                .clone();
            self.broadcast_trade_tx(&trade_id, &swap_tx, false).await?;
        }
        Ok(response)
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
        let trade_id = request.get_ref().trade_id.clone();
        let engine = self.chain_engine.clone();
        let response = self.handle_musig_wallet_request(request, move |request, trade_model, wallet| {
            let peers_psbt = request.peers_custom_payout_psbt.try_proto_into()?;
            trade_model.combine_custom_payout_psbts(peers_psbt)?;
            // Sign custom payout PSBT again to finalize it:
            trade_model.sign_custom_payout_psbt(wallet)?;
            trade_model.close_trade(ClosureType::Custom, wallet)?;
            let custom_payout_tx = trade_model.signed_custom_payout_tx()?;
            if let Some(engine) = &engine {
                engine.set_custom_payout(&request.trade_id, custom_payout_tx.compute_txid());
            }
            Self::queue_closing_tx(engine.as_deref(), &request.trade_id, &custom_payout_tx)?;

            Ok(CustomCloseTradeResponse { custom_payout_tx: consensus::serialize(&custom_payout_tx) })
        }).await?;
        let custom_payout_tx =
            lock_trade_model(&*self.trade_model(&trade_id)?)?.signed_custom_payout_tx()?;
        self.broadcast_trade_tx(&trade_id, &custom_payout_tx, false)
            .await?;
        Ok(response)
    }
}

/// The engine's snapshots of a trade's chain status, the latest at once, then one per sync that
/// changed it, until the client drops the stream (ADR-0005 D5). Nothing is sent before the first
/// sync after the trade was tracked.
fn chain_status_stream(
    mut statuses: watch::Receiver<Option<TradeChainStatus>>,
) -> impl Stream<Item = Result<TradeChainStatusProto>> {
    statuses.mark_changed();
    stream::unfold(statuses, |mut statuses| async move {
        loop {
            statuses.changed().await.ok()?;
            let status = statuses
                .borrow_and_update()
                .as_ref()
                .map(chain_status_proto);
            if let Some(status) = status {
                return Some((Ok(status), statuses));
            }
        }
    })
}

fn chain_status_proto(status: &TradeChainStatus) -> TradeChainStatusProto {
    TradeChainStatusProto {
        revision: status.revision,
        tip_height: status.tip_height,
        deposit_tx_id: status.deposit.txid.to_byte_array().to_vec(),
        deposit_confirmations: status.deposit.confirmations,
        spends: status
            .spends
            .iter()
            .map(|spend| TradeOutputSpend {
                watched_output: watched_output_name(spend.watched).to_owned(),
                spend_class: spend_class_name(spend.class).to_owned(),
                tx_id: spend.txid.to_byte_array().to_vec(),
                num_confirmations: spend.confirmations,
            })
            .collect(),
        alerts: status.alerts.clone(),
    }
}

/// The wire name of a watched output, which clients match on: never derived from Rust names.
const fn watched_output_name(watched: WatchedOutput) -> &'static str {
    match watched {
        WatchedOutput::DepositInput => "DepositInput",
        WatchedOutput::BuyerPayout => "BuyerPayout",
        WatchedOutput::SellerPayout => "SellerPayout",
        WatchedOutput::Escrow(Party::Buyer) => "Escrow(Buyer)",
        WatchedOutput::Escrow(Party::Seller) => "Escrow(Seller)",
    }
}

/// The wire name of a spend class, which clients match on: never derived from Rust names.
const fn spend_class_name(class: SpendClass) -> &'static str {
    use Party::{Buyer, Seller};
    match class {
        SpendClass::Deposit => "Deposit",
        SpendClass::DepositConflicted => "DepositConflicted",
        SpendClass::Warning(Buyer) => "Warning(Buyer)",
        SpendClass::Warning(Seller) => "Warning(Seller)",
        SpendClass::CustomPayout => "CustomPayout",
        SpendClass::Swap => "Swap",
        SpendClass::PayoutSweep(Buyer) => "PayoutSweep(Buyer)",
        SpendClass::PayoutSweep(Seller) => "PayoutSweep(Seller)",
        SpendClass::Redirect(Buyer) => "Redirect(Buyer)",
        SpendClass::Redirect(Seller) => "Redirect(Seller)",
        SpendClass::Claim(Buyer) => "Claim(Buyer)",
        SpendClass::Claim(Seller) => "Claim(Seller)",
        SpendClass::Penalty(Buyer) => "Penalty(Buyer)",
        SpendClass::Penalty(Seller) => "Penalty(Seller)",
        SpendClass::UnknownSpend => "UnknownSpend",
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
    use bdk_wallet::bitcoin::transaction::Version;
    use bdk_wallet::bitcoin::{BlockHash, Transaction};
    use bdk_wallet::chain::{BlockId, ConfirmationBlockTime};

    use super::*;
    use crate::bmp_wallet_service::{BroadcastFailed, RecordFailed};
    use crate::chain_engine::{MemoryOutbox, Outbox as _};
    use crate::pb::musigrpc::musig_server::Musig as _;
    use crate::protocol::Role;
    use crate::trade_wallet::TradeWalletGuard;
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

    /// Makes a `publish` error from the txid.
    type PublishError = fn(Txid) -> anyhow::Error;

    /// A trade wallet whose `publish` fails with the error its function makes from the txid.
    struct FailingPublish(PublishError);

    #[tonic::async_trait]
    impl TradeWallet for FailingPublish {
        async fn lock(&self) -> anyhow::Result<TradeWalletGuard<'_>> {
            anyhow::bail!("no wallet in this test")
        }

        fn network(&self) -> Network {
            Network::Regtest
        }

        fn tip_height(&self) -> Option<u32> {
            None
        }

        async fn publish(&self, tx: &Transaction) -> anyhow::Result<Txid> {
            Err((self.0)(tx.compute_txid()))
        }

        fn tx_confidence_stream(&self, _: Txid) -> BoxStream<'static, Option<TxConfidence>> {
            stream::empty().boxed()
        }
    }

    /// A trade wallet whose `publish` checks that the tx is queued in the engine first.
    struct QueuedFirst(Arc<ChainEngine>);

    #[tonic::async_trait]
    impl TradeWallet for QueuedFirst {
        async fn lock(&self) -> anyhow::Result<TradeWalletGuard<'_>> {
            anyhow::bail!("no wallet in this test")
        }

        fn network(&self) -> Network {
            Network::Regtest
        }

        fn tip_height(&self) -> Option<u32> {
            None
        }

        async fn publish(&self, tx: &Transaction) -> anyhow::Result<Txid> {
            let txid = tx.compute_txid();
            anyhow::ensure!(
                self.0.is_queued(txid),
                "{txid} published before it was queued"
            );
            Ok(txid)
        }

        fn tx_confidence_stream(&self, _: Txid) -> BoxStream<'static, Option<TxConfidence>> {
            stream::empty().boxed()
        }
    }

    #[tokio::test]
    async fn a_trade_tx_is_in_the_outbox_before_the_wallet_publishes_it() {
        // INV-0005-11 on the path musigd takes for the deposit and every closing tx.
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![bdk_wallet::bitcoin::TxIn::default()],
            output: vec![],
        };
        for forget_if_refused in [true, false] {
            // A fresh engine each time, so that the tx is not queued already.
            let chain = Arc::new(chain::mock::MockChain::new());
            let engine = Arc::new(ChainEngine::new(
                Arc::clone(&chain) as _,
                chain,
                Arc::new(MemoryOutbox::default()),
                0,
            ));
            let musig = MusigImpl {
                trade_models: Arc::default(),
                trade_wallet: Some(Arc::new(QueuedFirst(Arc::clone(&engine)))),
                chain_engine: Some(Arc::clone(&engine)),
            };
            let published = musig
                .broadcast_trade_tx("trade", &tx, forget_if_refused)
                .await;
            assert_eq!(published.ok(), Some(tx.compute_txid()));
            assert!(
                engine.is_queued(tx.compute_txid()),
                "stays queued until final"
            );
        }
    }

    fn chain_error() -> chain::ChainApiError {
        chain::ChainApiError::backend(std::io::Error::other("node error"))
    }

    #[tokio::test]
    async fn a_deposit_leaves_the_outbox_only_if_the_node_refused_it() {
        // INV-0005-11: a tx that may be on the network stays queued for resubmission.
        let cases: [(PublishError, bool); 3] = [
            (
                |txid| {
                    BroadcastRejected {
                        txid,
                        source: chain_error(),
                    }
                    .into()
                },
                false,
            ),
            (
                |txid| {
                    BroadcastFailed {
                        txid,
                        source: chain_error(),
                    }
                    .into()
                },
                true,
            ),
            (
                |txid| {
                    RecordFailed {
                        txid,
                        source: wallet::error::WalletErrorKind::TransactionNotFound(txid),
                    }
                    .into()
                },
                true,
            ),
        ];
        for (error, stays_queued) in cases {
            let chain = Arc::new(chain::mock::MockChain::new());
            let engine = Arc::new(ChainEngine::new(
                Arc::clone(&chain) as _,
                chain,
                Arc::new(MemoryOutbox::default()),
                0,
            ));
            let musig = MusigImpl {
                trade_models: Arc::default(),
                trade_wallet: Some(Arc::new(FailingPublish(error))),
                chain_engine: Some(Arc::clone(&engine)),
            };
            let tx = Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: vec![],
                output: vec![],
            };
            for forget_if_refused in [true, false] {
                let published = musig
                    .broadcast_trade_tx("trade", &tx, forget_if_refused)
                    .await;
                assert!(published.is_err());
                let queued = engine.is_queued(tx.compute_txid());
                assert_eq!(queued, stays_queued || !forget_if_refused, "{published:?}");
                engine.forget(tx.compute_txid());
            }
        }
    }

    #[tokio::test]
    async fn the_chain_status_needs_a_chain_engine() {
        let musig = MusigImpl {
            trade_models: Arc::default(),
            trade_wallet: None,
            chain_engine: None,
        };
        let request = Request::new(SubscribeTradeChainStatusRequest {
            trade_id: "trade".to_owned(),
        });
        let Err(status) = musig.subscribe_trade_chain_status(request).await else {
            panic!("no stream without an engine");
        };
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
    }

    /// A chain backend that never gives a tip.
    struct NoChain;

    impl chain::observe::ChainSource for NoChain {
        fn tip(
            &self,
        ) -> chain::observe::BoxFuture<'_, Result<chain::observe::BlockRef, chain::ChainApiError>>
        {
            Box::pin(async { Err(chain_error()) })
        }

        fn header(
            &self,
            _: u32,
        ) -> chain::observe::BoxFuture<
            '_,
            Result<Option<chain::observe::HeaderRef>, chain::ChainApiError>,
        > {
            Box::pin(async { Err(chain_error()) })
        }

        fn block_txs<'a>(
            &'a self,
            _: chain::observe::BlockRef,
            _: &'a [bdk_wallet::bitcoin::ScriptBuf],
        ) -> chain::observe::BoxFuture<'a, Result<Vec<Transaction>, chain::ChainApiError>> {
            Box::pin(async { Err(chain_error()) })
        }
    }

    #[tokio::test]
    async fn sign_deposit_tx_fails_before_any_change_when_the_chain_has_no_tip() {
        let musig = MusigImpl {
            trade_models: Arc::default(),
            trade_wallet: Some(Arc::new(FailingPublish(|_| anyhow::anyhow!("unused")))),
            chain_engine: Some(Arc::new(ChainEngine::new(
                Arc::new(NoChain),
                Arc::new(chain::mock::MockChain::new()),
                Arc::new(MemoryOutbox::default()),
                0,
            ))),
        };
        let trade_id = "no-tip";
        assert!(musig.trade_models.add_trade_model(TradeModel::new(
            trade_id.to_owned(),
            Role::SellerAsMaker,
            Network::Regtest,
        )));
        let err = musig
            .sign_deposit_tx(Request::new(DepositTxSignatureRequest {
                trade_id: trade_id.to_owned(),
                peers_partial_signatures: None,
            }))
            .await
            .expect_err("no tip, no signing");
        // The handler, which would lock the wallet and change the trade, never ran.
        assert_eq!(err.code(), tonic::Code::Unavailable, "{err}");
    }

    #[tokio::test]
    async fn a_trade_first_watched_after_its_deposit_confirmed_still_sees_the_deposit() {
        // SignDepositTx did not track the trade (a bug path): a later subscription tracks it
        // from the engine's base height, so the deposit's block is not missed.
        let trade = crate::protocol::trade_tests::Trade::set_up(true).unwrap();
        let (buyer, seller) = (trade.buyer.model, trade.seller.model);
        let deposit_tx = buyer
            .signed_deposit_tx_with(seller.deposit_psbt().unwrap().clone())
            .unwrap();
        // `Trade` names each model after its role.
        let trade_id = "BuyerAsMaker".to_owned();
        let chain = Arc::new(chain::mock::MockChain::new());
        let engine = Arc::new(ChainEngine::new(
            Arc::clone(&chain) as _,
            Arc::clone(&chain) as _,
            Arc::new(MemoryOutbox::default()),
            chain.tip().height,
        ));
        chain.mine_with(vec![deposit_tx]);
        chain.mine_blocks(10);
        let trade_models = Arc::new(TradeModelMemoryStore::default());
        assert!(trade_models.add_trade_model(buyer));
        let musig = MusigImpl {
            trade_models: Arc::clone(&trade_models),
            trade_wallet: None,
            chain_engine: Some(Arc::clone(&engine)),
        };
        let request = Request::new(SubscribeTradeChainStatusRequest {
            trade_id: trade_id.clone(),
        });
        musig.subscribe_trade_chain_status(request).await.unwrap();
        let driver = ChainDriver {
            engine: Arc::clone(&engine),
            trade_models,
            trade_wallet: None,
        };
        driver.sync_once().await.unwrap();
        let status = engine.subscribe(&trade_id).borrow().clone().unwrap();
        assert_eq!(status.deposit.confirmations, 11);
    }

    #[tokio::test]
    async fn an_early_or_unknown_subscription_is_refused_before_any_chain_call() {
        let musig = MusigImpl {
            trade_models: Arc::default(),
            trade_wallet: None,
            chain_engine: Some(Arc::new(ChainEngine::new(
                Arc::new(NoChain),
                Arc::new(chain::mock::MockChain::new()),
                Arc::new(MemoryOutbox::default()),
                0,
            ))),
        };
        let subscribe = |trade_id: &str| {
            musig.subscribe_trade_chain_status(Request::new(SubscribeTradeChainStatusRequest {
                trade_id: trade_id.to_owned(),
            }))
        };
        // A chain call would fail with UNAVAILABLE.
        let Err(status) = subscribe("unknown").await else {
            panic!("no such trade");
        };
        assert_eq!(status.code(), tonic::Code::NotFound, "{status}");
        assert!(musig.trade_models.add_trade_model(TradeModel::new(
            "early".to_owned(),
            Role::SellerAsMaker,
            Network::Regtest,
        )));
        let Err(status) = subscribe("early").await else {
            panic!("nothing to watch yet");
        };
        assert_eq!(status.code(), tonic::Code::FailedPrecondition, "{status}");
    }

    /// A trade wallet over a test wallet, whose first `publish` has an unknown outcome.
    struct FirstPublishFails {
        wallet: tokio::sync::Mutex<crate::protocol::trade_tests::TestWallet>,
        failed: std::sync::atomic::AtomicBool,
    }

    #[tonic::async_trait]
    impl TradeWallet for FirstPublishFails {
        async fn lock(&self) -> anyhow::Result<TradeWalletGuard<'_>> {
            Ok(tokio::sync::MutexGuard::map(
                self.wallet.lock().await,
                |wallet| wallet as &mut (dyn ProtocolWalletApi + Send),
            ))
        }

        fn network(&self) -> Network {
            Network::Regtest
        }

        fn tip_height(&self) -> Option<u32> {
            None
        }

        async fn publish(&self, tx: &Transaction) -> anyhow::Result<Txid> {
            let txid = tx.compute_txid();
            if self.failed.swap(true, std::sync::atomic::Ordering::SeqCst) {
                return Ok(txid);
            }
            Err(BroadcastFailed {
                txid,
                source: chain_error(),
            }
            .into())
        }

        fn tx_confidence_stream(&self, _: Txid) -> BoxStream<'static, Option<TxConfidence>> {
            stream::empty().boxed()
        }
    }

    /// The seller's side of a trade whose Swap Tx is signed, over an engine on a mock chain.
    fn seller_ready_to_close(
        ready_to_release: bool,
    ) -> (MusigImpl, Arc<ChainEngine>, Arc<MemoryOutbox>) {
        let trade = crate::protocol::trade_tests::trade_with_signed_swap_tx().unwrap();
        let mut seller = trade.seller;
        if ready_to_release {
            seller.model.set_seller_ready_to_release().unwrap();
        }
        let chain = Arc::new(chain::mock::MockChain::new());
        let outbox = Arc::new(MemoryOutbox::default());
        let engine = Arc::new(ChainEngine::new(
            Arc::clone(&chain) as _,
            chain,
            Arc::clone(&outbox) as _,
            0,
        ));
        let trade_models = Arc::new(TradeModelMemoryStore::default());
        assert!(trade_models.add_trade_model(seller.model));
        let musig = MusigImpl {
            trade_models,
            trade_wallet: Some(Arc::new(FirstPublishFails {
                wallet: tokio::sync::Mutex::new(seller.wallet),
                failed: std::sync::atomic::AtomicBool::new(false),
            })),
            chain_engine: Some(Arc::clone(&engine)),
        };
        (musig, engine, outbox)
    }

    /// `CloseTrade` without the peer's key share or a Swap Tx: the seller's forced close.
    fn forced_close() -> Request<CloseTradeRequest> {
        // `Trade` names each model after its role.
        Request::new(CloseTradeRequest {
            trade_id: "SellerAsTaker".to_owned(),
            ..CloseTradeRequest::default()
        })
    }

    #[tokio::test]
    async fn a_forced_close_queues_the_swap_tx_as_it_closes_and_a_retry_publishes_it() {
        // INV-0005-11 on the handler: the state change and the queue entry are one step.
        let (musig, engine, outbox) = seller_ready_to_close(true);
        let err = musig
            .close_trade(forced_close())
            .await
            .expect_err("the first publish has an unknown outcome");
        assert_ne!(err.code(), tonic::Code::Ok);
        let model = musig.trade_model("SellerAsTaker").unwrap();
        let swap_txid = {
            let model = model.lock().unwrap();
            assert!(model.is_closed(), "closed before the broadcast");
            model.signed_swap_tx().unwrap().compute_txid()
        };
        assert!(
            engine.is_queued(swap_txid),
            "queued for the engine all the same"
        );

        let retried = musig
            .close_trade(forced_close())
            .await
            .unwrap()
            .into_inner();
        let swap_tx: Transaction =
            consensus::deserialize(&retried.swap_tx.expect("the Swap Tx")).unwrap();
        assert_eq!(swap_tx.compute_txid(), swap_txid);
        assert_eq!(outbox.entries().len(), 1, "queued once");
    }

    #[tokio::test]
    async fn the_outbox_keeps_the_version_of_a_tx_that_the_node_took() {
        // A first deposit with bad peer signatures went out with an unknown outcome; the retry
        // with good ones has the same txid and is the one to resubmit.
        let chain = Arc::new(chain::mock::MockChain::new());
        let outbox = Arc::new(MemoryOutbox::default());
        let engine = Arc::new(ChainEngine::new(
            Arc::clone(&chain) as _,
            chain,
            Arc::clone(&outbox) as _,
            0,
        ));
        let musig = MusigImpl {
            trade_models: Arc::default(),
            trade_wallet: Some(Arc::new(FirstPublishFails {
                wallet: tokio::sync::Mutex::new(crate::protocol::trade_tests::TestWallet::funded(
                    0,
                )),
                failed: std::sync::atomic::AtomicBool::new(false),
            })),
            chain_engine: Some(Arc::clone(&engine)),
        };
        let with_witness = |byte| Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![bdk_wallet::bitcoin::TxIn {
                witness: bdk_wallet::bitcoin::Witness::from_slice(&[[byte; 64]]),
                ..Default::default()
            }],
            output: vec![],
        };
        let (bad, good) = (with_witness(1), with_witness(2));
        assert_eq!(bad.compute_txid(), good.compute_txid());
        assert!(musig.broadcast_trade_tx("trade", &bad, true).await.is_err());
        musig
            .broadcast_trade_tx("trade", &good, true)
            .await
            .unwrap();
        let queued: Vec<_> = outbox.entries().into_iter().map(|e| e.submission).collect();
        assert_eq!(queued, vec![Submission::Single(good)]);
    }

    #[tokio::test]
    async fn a_refused_forced_close_queues_nothing() {
        let (musig, _, outbox) = seller_ready_to_close(false);
        musig
            .close_trade(forced_close())
            .await
            .expect_err("not ready to release");
        assert_eq!(outbox.entries(), vec![]);
    }

    #[test]
    fn spend_names_on_the_wire_are_pinned() {
        use Party::{Buyer, Seller};
        let outputs = [
            (WatchedOutput::DepositInput, "DepositInput"),
            (WatchedOutput::BuyerPayout, "BuyerPayout"),
            (WatchedOutput::SellerPayout, "SellerPayout"),
            (WatchedOutput::Escrow(Buyer), "Escrow(Buyer)"),
            (WatchedOutput::Escrow(Seller), "Escrow(Seller)"),
        ];
        for (output, name) in outputs {
            assert_eq!(watched_output_name(output), name);
        }
        let classes = [
            (SpendClass::Deposit, "Deposit"),
            (SpendClass::DepositConflicted, "DepositConflicted"),
            (SpendClass::Warning(Buyer), "Warning(Buyer)"),
            (SpendClass::Warning(Seller), "Warning(Seller)"),
            (SpendClass::CustomPayout, "CustomPayout"),
            (SpendClass::Swap, "Swap"),
            (SpendClass::PayoutSweep(Buyer), "PayoutSweep(Buyer)"),
            (SpendClass::PayoutSweep(Seller), "PayoutSweep(Seller)"),
            (SpendClass::Redirect(Buyer), "Redirect(Buyer)"),
            (SpendClass::Redirect(Seller), "Redirect(Seller)"),
            (SpendClass::Claim(Buyer), "Claim(Buyer)"),
            (SpendClass::Claim(Seller), "Claim(Seller)"),
            (SpendClass::Penalty(Buyer), "Penalty(Buyer)"),
            (SpendClass::Penalty(Seller), "Penalty(Seller)"),
            (SpendClass::UnknownSpend, "UnknownSpend"),
        ];
        for (class, name) in classes {
            assert_eq!(spend_class_name(class), name);
        }
    }

    #[test]
    fn the_chain_status_on_the_wire_carries_no_tx_and_no_witness() {
        // INV-0005-29, for the status mapping: a spend's tx stays in the daemon.
        use prost::Message as _;
        let witness_element = [0x5a; 64];
        let spending_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![bdk_wallet::bitcoin::TxIn {
                witness: bdk_wallet::bitcoin::Witness::from_slice(&[witness_element]),
                ..Default::default()
            }],
            output: vec![],
        };
        let txid = spending_tx.compute_txid();
        let status = TradeChainStatus {
            revision: 3,
            tip_height: 7,
            deposit: crate::chain_engine::TxChainStatus {
                txid: Txid::all_zeros(),
                confirmations: 1,
                block_height: Some(7),
            },
            spends: vec![crate::chain_engine::SpendStatus {
                watched: WatchedOutput::SellerPayout,
                class: SpendClass::Swap,
                tx: Arc::new(spending_tx.clone()),
                txid,
                confirmations: 1,
            }],
            alerts: vec![],
        };
        let wire = chain_status_proto(&status).encode_to_vec();
        let contains = |needle: &[u8]| wire.windows(needle.len()).any(|w| w == needle);
        assert!(!contains(&witness_element), "no witness");
        assert!(!contains(&consensus::serialize(&spending_tx)), "no raw tx");
        assert!(contains(&txid.to_byte_array()), "the txid, as 32 bytes");
    }
}
